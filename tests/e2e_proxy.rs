use axum::http::header::{HeaderName, HeaderValue};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nanowaf::config::{AppConfig, GuardMode, RouteConfig};
use nanowaf::pipeline::NanoWafCore;
use nanowaf::proxy::run_proxy_server;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

async fn send_http_full(
    addr: &str,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let stream = TcpStream::connect(addr).await.expect("connect proxy");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .expect("handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", addr);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();

    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status().as_u16();
    let resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    let collected = resp.into_body().collect().await.unwrap().to_bytes();
    (status, resp_headers, collected.to_vec())
}

async fn send_http(
    addr: &str,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, Option<String>) {
    let (status, resp_headers, bytes) = send_http_full(addr, method, uri, headers, body).await;
    let protected = resp_headers
        .iter()
        .find(|(k, _)| k == "x-protected-by")
        .map(|(_, v)| v.clone());
    (
        status,
        String::from_utf8_lossy(&bytes).into_owned(),
        protected,
    )
}

#[tokio::test]
async fn test_e2e_proxy_waf_anti_agent_and_hot_reload() {
    // 1. Start mock upstream server
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_app = Router::new()
        .route("/api/hello", get(|| async { "hello from upstream" }))
        .route("/api/search", get(|| async { "search ok" }))
        .route("/api/submit", post(|body: String| async move { body }))
        .route(
            "/api/leak",
            get(|| async { "root:x:0:0:root:/root:/bin/bash\n" }),
        );

    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_app).await.unwrap();
    });

    // 2. Pick free proxy port & start NanoWAF
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Deceive;
    cfg.server.ip_denylist = vec!["198.51.100.0/24".into()];
    cfg.l2_agent.tarpit_base_ms = 80;
    cfg.l2_agent.tarpit_max_ms = 200;
    cfg.routes = vec![RouteConfig {
        name: "default".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        policy: Default::default(),
    }];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Test A: Clean request passes through with x-protected-by header
    let (st, body, hdr) =
        send_http(&proxy_addr, "GET", "/api/hello", &[("x-forwarded-for", "10.1.1.1")], "").await;
    assert_eq!(st, 200);
    assert_eq!(body, "hello from upstream");
    assert_eq!(hdr.as_deref(), Some("NanoWAF"));

    // Test B: CIDR denylist immediately blocks 198.51.100.42 (via trusted loopback proxy)
    let (st_deny, _, _) =
        send_http(&proxy_addr, "GET", "/api/hello", &[("x-forwarded-for", "198.51.100.42")], "").await;
    assert_eq!(st_deny, 403);

    // Test B2: L3 Response Guard DLP intercepts sensitive file leak even when request itself was clean!
    let (st_leak, body_leak, _) =
        send_http(&proxy_addr, "GET", "/api/leak", &[("x-forwarded-for", "10.1.1.5")], "").await;
    assert_eq!(st_leak, 502);
    assert!(body_leak.contains("L3-RESPONSE-DLP"));

    // Test B3: Untrusted-peer X-Forwarded-For spoofing resistance
    {
        let prev_trusted = core.config.read().server.trusted_proxies.clone();
        core.config.write().server.trusted_proxies.clear();
        // Now 127.0.0.1 is NOT trusted; spoofing a denylisted IP in XFF must NOT affect client_ip (stays 127.0.0.1 -> allowed)
        let (st_untrusted, _, _) = send_http(
            &proxy_addr,
            "GET",
            "/api/hello",
            &[("x-forwarded-for", "198.51.100.42")],
            "",
        )
        .await;
        assert_eq!(
            st_untrusted, 200,
            "Untrusted peer must not be able to spoof X-Forwarded-For"
        );
        core.config.write().server.trusted_proxies = prev_trusted;
    }

    // Test C: SQL AST constant-folding (`' OR (3-2)=(5-4)--`) & JS AST `fromCharCode` blocked
    let (st_sql, body_sql, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/search?q='%20OR%20(3-2)=(5-4)--",
        &[("x-forwarded-for", "10.1.1.2")],
        "",
    )
    .await;
    assert_eq!(st_sql, 403);
    assert!(body_sql.contains("NanoWAF"));

    let (st_js, _, _) = send_http(
        &proxy_addr,
        "POST",
        "/api/submit",
        &[("content-type", "application/json"), ("x-forwarded-for", "10.1.1.3")],
        r#"{"comment":"eval(String.fromCharCode(97,108,101,114,116,40,49,41))"}"#,
    )
    .await;
    assert_eq!(st_js, 403);

    // Test D: 3-step AI Agent adaptive mutation loop triggers Deceive (429 opaque) + async Tarpit + Quarantine!
    let agent_ip = "10.1.1.99";
    let _ = send_http(&proxy_addr, "GET", "/api/search?q=1'%20OR%201=1--", &[("x-forwarded-for", agent_ip)], "").await;
    let _ = send_http(&proxy_addr, "GET", "/api/search?q=1%20UNION%20SELECT%201,2--", &[("x-forwarded-for", agent_ip)], "").await;
    let t0 = std::time::Instant::now();
    let (st3, body3, _) = send_http(&proxy_addr, "GET", "/api/search?q=1'/**/AND/**/SLEEP(5)%23", &[("x-forwarded-for", agent_ip)], "").await;
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(st3, 429, "Expected Deceive 429 on 3rd mutated variant, got {st3}: {body3}");
    assert!(body3.contains("request_cannot_be_processed"));
    assert!(!body3.contains("SQLI"), "Deceive response must not leak rule IDs to AI Agent!");
    assert!(elapsed_ms >= 60, "Expected async tarpit delay >= 60ms, got {elapsed_ms}ms");

    // Quarantined AI Agent is still blocked even on clean endpoints
    let (st4, _, _) = send_http(&proxy_addr, "GET", "/api/hello", &[("x-forwarded-for", agent_ip)], "").await;
    assert_eq!(st4, 429);

    // Test E: Embedded Admin Console, Prometheus /metrics, live Custom Rule & external Rule Pack Hot-Reload
    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap().to_string();
    drop(admin_probe);
    core.config.write().server.admin_listen = admin_addr.clone();
    let admin_core = core.clone();
    tokio::spawn(async move {
        let _ = nanowaf::admin::run_admin_server(admin_core).await;
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let (st_ui, body_ui, _) = send_http(&admin_addr, "GET", "/", &[], "").await;
    assert_eq!(st_ui, 200);
    assert!(body_ui.contains("NanoWAF Console"));

    let (st_metrics, body_metrics, _) = send_http(&admin_addr, "GET", "/metrics", &[], "").await;
    assert_eq!(st_metrics, 200);
    assert!(body_metrics.contains("nanowaf_requests_total"));

    let (st_rule, _, _) = send_http(
        &admin_addr,
        "POST",
        "/api/rules",
        &[("content-type", "application/json")],
        r#"{"id":"block-secret-path","name":"Block internal secret","enabled":true,"target":"path","match_type":"contains","pattern":"/secret-token","action":"block","score":90}"#,
    )
    .await;
    assert_eq!(st_rule, 201);

    let (st_custom_blk, _, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/secret-token",
        &[("x-forwarded-for", "10.1.1.8")],
        "",
    )
    .await;
    assert_eq!(st_custom_blk, 403);

    let (st_bundle, body_bundle, _) = send_http(&admin_addr, "GET", "/api/rules/bundle", &[], "").await;
    assert_eq!(st_bundle, 200);
    assert!(body_bundle.contains("VP-OGNL-STRUTS"));

    let (st_reload, body_reload, _) = send_http(&admin_addr, "POST", "/api/rules/reload", &[], "").await;
    assert_eq!(st_reload, 200);
    assert!(body_reload.contains("\"version\":2"), "Reload response: {body_reload}");

    // Test F: Gen-3 OpenAPI 3.x Positive Security Enforcement + Model Summary Admin API
    let (st_model, body_model, _) = send_http(&admin_addr, "GET", "/api/model/summary", &[], "").await;
    assert_eq!(st_model, 200);
    assert!(body_model.contains("nanoscore-gbdt-v3.0") || body_model.contains("builtin-calibrated"), "Model summary: {body_model}");

    let openapi_spec = r#"{
        "openapi": "3.0.3",
        "paths": {
            "/api/hello": {
                "get": {
                    "parameters": [
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}}
                    ]
                }
            }
        }
    }"#;
    core.config.write().schema.mode = nanowaf::config::SchemaEnforcementMode::Enforce;
    let (st_oa, body_oa, _) = send_http(
        &admin_addr,
        "POST",
        "/api/schemas/openapi",
        &[("content-type", "application/json")],
        openapi_spec,
    )
    .await;
    assert_eq!(st_oa, 200, "OpenAPI upload failed: {body_oa}");

    // Valid integer query param -> 200 OK
    let (st_oa_ok, _, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/hello?limit=25",
        &[("x-forwarded-for", "10.1.1.20")],
        "",
    )
    .await;
    assert_eq!(st_oa_ok, 200);

    // Invalid non-integer 0-day string in `limit` -> 403 Blocked by Positive Security!
    let (st_oa_bad, _, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/hello?limit=unknown_zeroday_token",
        &[("x-forwarded-for", "10.1.1.21")],
        "",
    )
    .await;
    assert_eq!(st_oa_bad, 403);

    // Export auto-discovered OpenAPI 3.0.3 JSON
    let (st_exp, body_exp, _) = send_http(&admin_addr, "GET", "/api/schemas/export", &[], "").await;
    assert_eq!(st_exp, 200);
    assert!(body_exp.contains("\"openapi\":\"3.0.3\""));
}

#[tokio::test]
async fn test_e2e_deception_fingerprint_chaos_yarx_and_cross_ip_sinkhole() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_home = Arc::clone(&upstream_hits);
    let hits_fav = Arc::clone(&upstream_hits);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_app = Router::new()
        .route(
            "/api/home",
            get(move || {
                let c = Arc::clone(&hits_home);
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    (
                        [
                            (HeaderName::from_static("server"), HeaderValue::from_static("RealInternalNginx/1.25.3")),
                            (HeaderName::from_static("x-powered-by"), HeaderValue::from_static("Express-Internal")),
                            (HeaderName::from_static("content-type"), HeaderValue::from_static("text/html; charset=utf-8")),
                        ],
                        "<html><body>Real Home</body></html>",
                    )
                }
            }),
        )
        .route(
            "/favicon.ico",
            get(move || {
                let c = Arc::clone(&hits_fav);
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    (
                        [(HeaderName::from_static("content-type"), HeaderValue::from_static("image/x-icon"))],
                        "REAL_ICO_BYTES",
                    )
                }
            }),
        )
        .route(
            "/api/boom",
            get(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Traceback (most recent call last): psycopg2.OperationalError at line 42",
                )
            }),
        );

    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_app).await.unwrap();
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Deceive;
    cfg.l2_agent.tarpit_base_ms = 20;
    cfg.l2_agent.tarpit_max_ms = 60;
    cfg.routes = vec![RouteConfig {
        name: "default".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        policy: Default::default(),
    }];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Normal real browser: real backend headers stripped, zero chaos cookies/headers, real body & favicon intact!
    let browser_hdrs = [
        ("x-forwarded-for", "10.5.0.1"),
        ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"),
        ("accept-language", "zh-CN,zh;q=0.9"),
        ("sec-fetch-mode", "navigate"),
        ("sec-ch-ua", "\"Chromium\";v=\"131\""),
    ];
    let (st, hdrs, body) = send_http_full(&proxy_addr, "GET", "/api/home", &browser_hdrs, "").await;
    assert_eq!(st, 200);
    assert_eq!(String::from_utf8_lossy(&body), "<html><body>Real Home</body></html>");
    assert!(!hdrs.iter().any(|(k, _)| k == "server"), "Real Server header should be stripped");
    assert!(!hdrs.iter().any(|(k, _)| k == "x-powered-by"), "Real X-Powered-By header should be stripped");
    assert!(!hdrs.iter().any(|(k, _)| k == "set-cookie" || k == "x-jenkins"), "Normal browser must never get chaos headers/cookies");

    let (st_fav_real, _, body_fav_real) = send_http_full(&proxy_addr, "GET", "/favicon.ico", &browser_hdrs, "").await;
    assert_eq!(st_fav_real, 200);
    assert_eq!(body_fav_real, b"REAL_ICO_BYTES");

    // 2. Fingerprint Chaos against scanners (httpx / EHole / WhatWeb): contradictory multi-stack headers, cookies, rotating favicon & chaos 404 HTML!
    let (st_scan, hdrs_scan, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/home",
        &[("x-forwarded-for", "10.5.1.10"), ("user-agent", "httpx - Open-source project")],
        "",
    )
    .await;
    assert_eq!(st_scan, 200);
    let server_hdr = hdrs_scan.iter().find(|(k, _)| k == "server").map(|(_, v)| v.as_str()).unwrap_or("");
    assert!(server_hdr.contains("WebLogic") && server_hdr.contains("Apache-Coyote") && server_hdr.contains("Microsoft-IIS"));
    let xpb_hdr = hdrs_scan.iter().find(|(k, _)| k == "x-powered-by").map(|(_, v)| v.as_str()).unwrap_or("");
    assert!(xpb_hdr.contains("PHP") && xpb_hdr.contains("ThinkPHP") && xpb_hdr.contains("ASP.NET"));
    assert!(hdrs_scan.iter().any(|(k, _)| k == "x-jenkins"));
    assert!(hdrs_scan.iter().any(|(k, _)| k == "x-confluence-request-time"));
    let cookies: Vec<&str> = hdrs_scan.iter().filter(|(k, _)| k == "set-cookie").map(|(_, v)| v.as_str()).collect();
    assert!(cookies.iter().any(|c| c.contains("rememberMe=deleteMe")));
    assert!(cookies.iter().any(|c| c.contains("JSESSIONID=nw_")));
    assert!(cookies.iter().any(|c| c.contains("PHPSESSID=nw_")));
    assert!(!hdrs_scan.iter().any(|(k, _)| k == "x-protected-by"), "Stealth mode must omit x-protected-by when poisoning scanners");

    // Rotating fake /favicon.ico for EHole (upstream NOT hit)
    let hits_before_fav = upstream_hits.load(Ordering::Relaxed);
    let (st_f1, _, ico1) = send_http_full(
        &proxy_addr,
        "GET",
        "/favicon.ico",
        &[("x-forwarded-for", "10.5.1.11"), ("user-agent", "EHole/3.0")],
        "",
    )
    .await;
    let (st_f2, _, ico2) = send_http_full(
        &proxy_addr,
        "GET",
        "/favicon.ico",
        &[("x-forwarded-for", "10.5.1.11"), ("user-agent", "EHole/3.0")],
        "",
    )
    .await;
    assert_eq!(st_f1, 200);
    assert_eq!(st_f2, 200);
    assert_ne!(ico1, b"REAL_ICO_BYTES");
    assert_ne!(ico1, ico2, "Rotating favicon should produce distinct icon hashes per probe");
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_fav);

    // Scanner 404 Chaos HTML + Link canary header
    let (st_404, hdrs_404, body_404) = send_http_full(
        &proxy_addr,
        "GET",
        "/definitely-missing-404",
        &[("x-forwarded-for", "10.5.1.12"), ("user-agent", "WhatWeb/0.5.5")],
        "",
    )
    .await;
    assert_eq!(st_404, 404);
    let html_404 = String::from_utf8_lossy(&body_404);
    assert!(html_404.contains("WebLogic") && html_404.contains("WordPress") && html_404.contains("seeyon"));
    assert!(hdrs_404.iter().any(|(k, v)| k == "link" && v.contains("internal-openapi.yaml?ref=nw_")));

    // 3. Yarx-style reverse POC dynamic echo traps (0 upstream hits!)
    let hits_before_traps = upstream_hits.load(Ordering::Relaxed);
    let (st_tp, _, body_tp) = send_http_full(
        &proxy_addr,
        "POST",
        "/index.php?s=captcha",
        &[
            ("x-forwarded-for", "10.5.2.1"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        "_method=__construct&filter[]=printf&server[REQUEST_METHOD]=NanoEchoProbe42",
    )
    .await;
    assert_eq!(st_tp, 200);
    assert!(String::from_utf8_lossy(&body_tp).contains("NanoEchoProbe421"));

    let (st_md5, _, body_md5) = send_http_full(
        &proxy_addr,
        "GET",
        "/weaver/check?md5=abc",
        &[("x-forwarded-for", "10.5.2.2")],
        "",
    )
    .await;
    assert_eq!(st_md5, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_md5).trim(),
        "900150983cd24fb0d6963f7d28e17f72"
    );

    let (st_mul, _, body_mul) = send_http_full(
        &proxy_addr,
        "GET",
        "/console/probe?x=123*456",
        &[("x-forwarded-for", "10.5.2.3")],
        "",
    )
    .await;
    assert_eq!(st_mul, 200);
    assert_eq!(String::from_utf8_lossy(&body_mul).trim(), "56088");

    let (st_act, _, body_act) = send_http_full(
        &proxy_addr,
        "GET",
        "/actuator/env",
        &[("x-forwarded-for", "10.5.2.4")],
        "",
    )
    .await;
    assert_eq!(st_act, 200);
    let act_str = String::from_utf8_lossy(&body_act);
    assert!(act_str.contains("java.version") && act_str.contains("os.arch"));
    assert_eq!(
        upstream_hits.load(Ordering::Relaxed),
        hits_before_traps,
        "Yarx reverse traps must never forward to upstream"
    );

    // 4. Full AI Agent Cross-IP Canary Correlation -> Silent Sinkhole + Context Drain!
    // Step 4a: AI from IP A hits a 404 and receives Link canary header
    let (st_a, hdrs_a, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/probe-unknown",
        &[("x-forwarded-for", "10.6.1.1"), ("user-agent", "CustomAgent/1.0")],
        "",
    )
    .await;
    assert_eq!(st_a, 404);
    let link_val = hdrs_a
        .iter()
        .find(|(k, _)| k == "link")
        .map(|(_, v)| v.clone())
        .expect("4xx response should contain Link canary lure");
    let tok_start = link_val.find("nw_").expect("canary token in Link header");
    let tok_a = &link_val[tok_start..tok_start + 30];

    // Step 4b: AI rotates to NEW IP B and fetches the decoy OpenAPI spec using tok_a -> enters Sinkhole!
    let (st_b, _, body_b) = send_http_full(
        &proxy_addr,
        "GET",
        &format!("/.well-known/internal-openapi.yaml?ref={tok_a}"),
        &[("x-forwarded-for", "10.6.2.2"), ("user-agent", "RotatedProxyB/2.0")],
        "",
    )
    .await;
    assert_eq!(st_b, 200);
    let openapi_str = String::from_utf8_lossy(&body_b);
    assert!(openapi_str.contains("/export") && openapi_str.contains("decoy_nw_"));
    let key_pos = openapi_str.find("decoy_nw_").unwrap() + "decoy_".len();
    let tok_b = &openapi_str[key_pos..key_pos + 30];

    // Step 4c: AI rotates AGAIN to NEW IP C carrying the decoy key to hit real `/api/home`
    let hits_before_sink = upstream_hits.load(Ordering::Relaxed);
    let (st_c1, _, body_c1) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/home",
        &[
            ("x-forwarded-for", "10.6.3.3"),
            ("user-agent", "RotatedProxyC/3.0"),
            ("x-internal-key", &format!("decoy_{tok_b}")),
        ],
        "",
    )
    .await;
    assert_eq!(st_c1, 200);
    let sink_json = String::from_utf8_lossy(&body_c1);
    assert!(sink_json.contains("partial_response") && sink_json.contains("next_cursor"));
    assert!(!sink_json.contains("Real Home"), "Sinkholed AI must NEVER reach real upstream");
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_sink);

    // Step 4d: IP C drops the canary header on its next request -> STILL stays silently sinkholed!
    let (st_c2, _, body_c2) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/home",
        &[("x-forwarded-for", "10.6.3.3"), ("user-agent", "RotatedProxyC/3.0")],
        "",
    )
    .await;
    assert_eq!(st_c2, 200);
    assert!(String::from_utf8_lossy(&body_c2).contains("partial_response"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_sink);

    // 5. Upstream 5xx error stack trace sanitization for scanner/suspect clients
    let (st_500, _, body_500) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/boom",
        &[("x-forwarded-for", "10.5.9.9"), ("user-agent", "httpx/1.6")],
        "",
    )
    .await;
    assert_eq!(st_500, 500);
    let s500 = String::from_utf8_lossy(&body_500);
    assert!(s500.contains("internal_server_error"));
    assert!(!s500.contains("psycopg2") && !s500.contains("Traceback"));
}
