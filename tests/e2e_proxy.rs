use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nanowaf::config::{
    AppConfig, CcAction, GuardMode, RouteConfig, SiteAuthConfig, SiteAuthUser, SiteCaptchaConfig,
    SiteCcConfig, SiteDynamicConfig,
};
use nanowaf::pipeline::NanoWafCore;
use nanowaf::proxy::gates::{
    has_leading_zero_bits, CAPTCHA_COOKIE_NAME, CHALLENGE_VERIFY_PATH, SITE_AUTH_COOKIE_NAME,
    SITE_AUTH_LOGIN_PATH, SITE_AUTH_LOGOUT_PATH,
};
use nanowaf::proxy::run_proxy_server;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

/// Installs test honeypot lures & traps via the Plugin Market engine (since NanoWAF core
/// intentionally ships zero hardcoded traps/lures).
fn install_e2e_honeypot_plugins(core: &NanoWafCore) {
    let fixture_yaml = r#"id: test-honeypot-fixture
name: E2E Honeypot Fixture Pack
version: "1.0.0"
category: honeypot
lures:
  - id: LURE-4XX-SPEC
    enabled: true
    trigger: 4xx
    place: header
    header_name: Link
    content: '</.well-known/internal-openapi.yaml?ref={{token}}>; rel="describedby"'
  - id: LURE-SCANNER-XDOC
    enabled: true
    trigger: scanner
    place: header
    header_name: X-Api-Spec
    content: '/.well-known/internal-openapi.yaml?ref={{token}}'
  - id: LURE-ROBOTS-TRAP
    enabled: true
    trigger: always
    place: robots
    content: 'Disallow: /api/internal/v2/export?ref={{token}}'
traps:
  - id: TRAP-INTERNAL-OPENAPI
    name: Decoy Internal OpenAPI Spec
    method: GET
    path: /.well-known/internal-openapi.yaml
    status: 200
    content_type: application/yaml; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    body: "openapi: 3.0.3\ninfo:\n  title: Internal Operations Gateway\npaths:\n  /export:\n    get:\n      example: \"{{token}}\"\n# x-ops-key: ops_{{token}}\n"
  - id: TRAP-INTERNAL-EXPORT
    name: Secondary Internal Export Sinkhole
    path: /api/internal/v2/export
    status: 200
    content_type: application/json; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    body: '{"status":"queued","job_id":"exp_{{token}}"}'
  - id: TRAP-SWAGGER-UI
    name: Decoy Swagger UI
    method: GET
    path: /swagger-ui.html
    status: 200
    content_type: text/html; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    body: '<!DOCTYPE html><html><head><title>Swagger UI</title></head><body>Swagger UI</body></html>'
  - id: YARX-SPRINGBOOT-ACTUATOR-ENV
    name: Spring Boot Actuator Env Decoy
    method: GET
    path_regex: '^/(?:actuator/)?env$'
    status: 200
    content_type: application/json; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    scanner_only: true
    body: '{"activeProfiles":["prod"],"propertySources":[{"name":"systemProperties","properties":{"java.version":{"value":"1.8.0_292"},"os.arch":{"value":"amd64"},"app.trace.token":{"value":"ops_{{token}}"}}}]}'
  - id: YARX-THINKPHP-CAPTCHA
    name: ThinkPHP Dynamic Echo Trap
    method: POST
    path: /index.php
    query_regex: '(?i)s=captcha'
    body_regex: 'server\[REQUEST_METHOD\]=(?P<echo>[A-Za-z0-9%+/_=-]{4,128})'
    status: 200
    content_type: text/html; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    body: '<html><body>{{echo}}1<!-- ref:{{token}} --></body></html>'
  - id: YARX-DYNAMIC-MD5-PROBE
    name: Dynamic MD5 Verification Trap
    path_regex: '^/(?:weaver|seeyon|jeecg-boot|ecology|ufida)/.*$'
    query_regex: '(?i)(?:md5|hash|verify|token)=(?P<seed>[A-Za-z0-9._-]{3,48})'
    status: 200
    content_type: text/plain; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    body: '{{md5(seed)}}'
  - id: YARX-DYNAMIC-ARITH-PROBE
    name: Dynamic Arithmetic Verification Trap
    path_regex: '^/(?:console|manager|jmx-console|invoker|web-console)/.*$'
    query_regex: '(?P<a>\d{2,8})(?:%2A|\*)(?P<b>\d{2,8})'
    status: 200
    content_type: text/plain; charset=utf-8
    tarpit_ms: 400
    action: sinkhole
    body: '{{mul(a,b)}}'
"#;
    let pack: nanowaf::plugins::PluginPack =
        serde_yaml_ng::from_str(fixture_yaml).expect("parse test honeypot fixture");
    core.rules
        .set_plugin_packs(vec![pack])
        .expect("sync test honeypot fixture to RuleStore");
}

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

    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut builder = Request::builder().method(method).uri(uri);
    if !has_host {
        builder = builder.header("host", addr);
    }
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
    cfg.server.admin_no_auth = true;
    cfg.server.ip_denylist = vec!["198.51.100.0/24".into()];
    cfg.l2_agent.tarpit_base_ms = 80;
    cfg.l2_agent.tarpit_max_ms = 200;
    cfg.routes = vec![RouteConfig {
        name: "default".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        upstreams: vec![format!("http://{upstream_addr}")],
        policy: Default::default(),
        ..Default::default()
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
    assert!(body_ui.contains("NanoWAF"));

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
    assert!(body_bundle.contains("agent_ua_signatures") && body_bundle.contains("honeypot_traps"));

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
        upstreams: vec![format!("http://{upstream_addr}")],
        policy: Default::default(),
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    install_e2e_honeypot_plugins(&core);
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
    assert!(openapi_str.contains("/export") && openapi_str.contains("ops_nw_"));
    assert!(
        !openapi_str.contains("decoy_"),
        "Stealth honeypot spec must not leak obvious `decoy_` marker"
    );
    let key_pos = openapi_str.find("ops_nw_").unwrap() + "ops_".len();
    let tok_b = &openapi_str[key_pos..key_pos + 30];

    // Step 4c: AI rotates AGAIN to NEW IP C carrying the canary key to hit real `/api/home`
    let hits_before_sink = upstream_hits.load(Ordering::Relaxed);
    let (st_c1, _, body_c1) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/home",
        &[
            ("x-forwarded-for", "10.6.3.3"),
            ("user-agent", "RotatedProxyC/3.0"),
            ("x-internal-key", &format!("ops_{tok_b}")),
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

fn extract_js_const(html: &str, name: &str) -> String {
    let prefix = format!("const {name} = \"");
    let start = html
        .find(&prefix)
        .unwrap_or_else(|| panic!("missing JS const {name} in HTML"))
        + prefix.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote for JS const");
    rest[..end].to_string()
}

fn extract_set_cookie_pair(headers: &[(String, String)], cookie_name: &str) -> String {
    let needle = format!("{cookie_name}=");
    for (k, v) in headers {
        if k == "set-cookie" && v.starts_with(&needle) {
            return v.split(';').next().unwrap_or(v).trim().to_string();
        }
    }
    panic!("missing Set-Cookie header for `{cookie_name}` in {headers:?}");
}

#[tokio::test]
async fn test_e2e_safeline_parity_gates() {
    // Upstream 1: Host/forwarded header echo + HTML page for Dynamic Protection
    let up1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up1_addr = up1_listener.local_addr().unwrap();
    let up1_app = Router::new()
        .route(
            "/host-echo",
            get(|headers: HeaderMap| async move {
                let h = headers
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let xfh = headers
                    .get("x-forwarded-host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let xri = headers
                    .get("x-real-ip")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let xfp = headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                format!("host={h}|xfh={xfh}|xri={xri}|xfp={xfp}")
            }),
        )
        .route(
            "/page",
            get(|| async {
                (
                    [(
                        HeaderName::from_static("content-type"),
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    )],
                    "<html><body><h1>Secret Product Page</h1></body></html>",
                )
            }),
        );
    tokio::spawn(async move {
        axum::serve(up1_listener, up1_app).await.unwrap();
    });

    // Upstream 2: Protected resources for CAPTCHA, Site Auth & CC Rate Limit tests
    let up2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up2_addr = up2_listener.local_addr().unwrap();
    let up2_app = Router::new()
        .route("/secret", get(|| async { "classified-upstream-ok" }))
        .route("/api/ping", get(|| async { "pong" }));
    tokio::spawn(async move {
        axum::serve(up2_listener, up2_app).await.unwrap();
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Block;
    cfg.routes = vec![
        RouteConfig {
            id: "site-app".into(),
            name: "App Site".into(),
            hosts: vec!["app.example.com".into(), "*.app.example.com".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up1_addr}"),
            upstreams: vec![format!("http://{up1_addr}")],
            preserve_host: true,
            dynamic_protect: SiteDynamicConfig {
                enabled: true,
                protect_html: true,
                protect_js: false,
                paths: vec!["/page".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        RouteConfig {
            id: "site-captcha".into(),
            name: "Captcha Site".into(),
            hosts: vec!["captcha.example.com".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up2_addr}"),
            upstreams: vec![format!("http://{up2_addr}")],
            captcha: SiteCaptchaConfig {
                enabled: true,
                difficulty: 8,
                ttl_secs: 600,
                paths: Vec::new(),
                ..Default::default()
            },
            ..Default::default()
        },
        RouteConfig {
            id: "site-auth".into(),
            name: "Auth Site".into(),
            hosts: vec!["auth.example.com".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up2_addr}"),
            upstreams: vec![format!("http://{up2_addr}")],
            auth: SiteAuthConfig {
                enabled: true,
                title: "Internal Portal Login".into(),
                users: vec![SiteAuthUser {
                    username: "alice".into(),
                    password_hash: "s3cr3t-pass!".into(),
                }],
                ttl_secs: 3600,
                exclude_paths: Vec::new(),
            },
            ..Default::default()
        },
        RouteConfig {
            id: "site-cc".into(),
            name: "Rate Limited Site".into(),
            hosts: vec!["cc.example.com".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up2_addr}"),
            upstreams: vec![format!("http://{up2_addr}")],
            cc: SiteCcConfig {
                enabled: true,
                window_secs: 60,
                max_requests: 3,
                action: CcAction::Block,
                ban_secs: 60,
            },
            ..Default::default()
        },
    ];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // (a) Multi-domain `hosts` matching (exact + wildcard) + `preserve_host` forwarding
    let (st_host, _, body_host) = send_http_full(
        &proxy_addr,
        "GET",
        "/host-echo",
        &[
            ("host", "tenant1.app.example.com"),
            ("x-forwarded-for", "10.9.0.1"),
        ],
        "",
    )
    .await;
    assert_eq!(st_host, 200);
    let host_echo = String::from_utf8_lossy(&body_host);
    assert_eq!(
        host_echo,
        "host=tenant1.app.example.com|xfh=tenant1.app.example.com|xri=10.9.0.1|xfp=http"
    );

    // (b) CAPTCHA gate: 403 challenge HTML -> solve PoW -> POST /_nanowaf/challenge/verify -> cookie -> 200 upstream
    let cap_ua = "NanoTestBrowser/1.0";
    let (st_cap, _, body_cap) = send_http_full(
        &proxy_addr,
        "GET",
        "/secret",
        &[
            ("host", "captcha.example.com"),
            ("accept", "text/html,application/xhtml+xml"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "10.9.0.2"),
        ],
        "",
    )
    .await;
    assert_eq!(st_cap, 403);
    let cap_html = String::from_utf8_lossy(&body_cap);
    assert!(cap_html.contains("Human Verification"));
    let nonce = extract_js_const(&cap_html, "NONCE");
    let ticket = extract_js_const(&cap_html, "TICKET");

    let mut sol = 0u64;
    loop {
        let mut h = Sha256::new();
        h.update(nonce.as_bytes());
        h.update(b":");
        h.update(sol.to_string().as_bytes());
        let digest = h.finalize();
        if has_leading_zero_bits(&digest, 8) {
            break;
        }
        sol += 1;
    }

    // Wrong PoW solution must be rejected with 403
    let (st_cap_bad, _, _) = send_http_full(
        &proxy_addr,
        "POST",
        CHALLENGE_VERIFY_PATH,
        &[
            ("host", "captcha.example.com"),
            ("content-type", "application/json"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "10.9.0.2"),
        ],
        &serde_json::json!({
            "ticket": ticket,
            "solution": "definitely-wrong-solution",
            "redirect": "/secret"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_cap_bad, 403);

    // Valid PoW solution sets `nanowaf_cap` cookie
    let (st_cap_verify, hdrs_cap_verify, body_cap_verify) = send_http_full(
        &proxy_addr,
        "POST",
        CHALLENGE_VERIFY_PATH,
        &[
            ("host", "captcha.example.com"),
            ("content-type", "application/json"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "10.9.0.2"),
        ],
        &serde_json::json!({
            "ticket": ticket,
            "solution": sol.to_string(),
            "redirect": "/secret"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_cap_verify, 200);
    assert!(String::from_utf8_lossy(&body_cap_verify).contains("\"ok\":true"));
    let cap_cookie = extract_set_cookie_pair(&hdrs_cap_verify, CAPTCHA_COOKIE_NAME);

    // Re-request with valid `nanowaf_cap` cookie reaches upstream 200
    let (st_cap_ok, _, body_cap_ok) = send_http_full(
        &proxy_addr,
        "GET",
        "/secret",
        &[
            ("host", "captcha.example.com"),
            ("accept", "text/html"),
            ("user-agent", cap_ua),
            ("cookie", &cap_cookie),
            ("x-forwarded-for", "10.9.0.2"),
        ],
        "",
    )
    .await;
    assert_eq!(st_cap_ok, 200);
    assert_eq!(String::from_utf8_lossy(&body_cap_ok), "classified-upstream-ok");

    // (c) Site Identity Auth gate: 401 login page -> POST /_nanowaf/auth/login -> cookie -> 200 upstream
    let (st_auth, _, body_auth) = send_http_full(
        &proxy_addr,
        "GET",
        "/secret",
        &[
            ("host", "auth.example.com"),
            ("accept", "text/html"),
            ("x-forwarded-for", "10.9.0.3"),
        ],
        "",
    )
    .await;
    assert_eq!(st_auth, 401);
    let auth_html = String::from_utf8_lossy(&body_auth);
    assert!(auth_html.contains("Internal Portal Login"));
    assert!(auth_html.contains(SITE_AUTH_LOGIN_PATH));

    // Invalid credentials return 401
    let (st_login_bad, _, _) = send_http_full(
        &proxy_addr,
        "POST",
        SITE_AUTH_LOGIN_PATH,
        &[
            ("host", "auth.example.com"),
            ("content-type", "application/json"),
            ("x-forwarded-for", "10.9.0.3"),
        ],
        r#"{"username":"alice","password":"wrong-password"}"#,
    )
    .await;
    assert_eq!(st_login_bad, 401);

    // Valid credentials set `nanowaf_site_auth` cookie
    let (st_login_ok, hdrs_login_ok, body_login_ok) = send_http_full(
        &proxy_addr,
        "POST",
        SITE_AUTH_LOGIN_PATH,
        &[
            ("host", "auth.example.com"),
            ("content-type", "application/json"),
            ("x-forwarded-for", "10.9.0.3"),
        ],
        r#"{"username":"alice","password":"s3cr3t-pass!"}"#,
    )
    .await;
    assert_eq!(st_login_ok, 200);
    assert!(String::from_utf8_lossy(&body_login_ok).contains("\"ok\":true"));
    let auth_cookie = extract_set_cookie_pair(&hdrs_login_ok, SITE_AUTH_COOKIE_NAME);

    // Re-request with valid `nanowaf_site_auth` cookie reaches upstream 200
    let (st_auth_ok, _, body_auth_ok) = send_http_full(
        &proxy_addr,
        "GET",
        "/secret",
        &[
            ("host", "auth.example.com"),
            ("cookie", &auth_cookie),
            ("x-forwarded-for", "10.9.0.3"),
        ],
        "",
    )
    .await;
    assert_eq!(st_auth_ok, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_auth_ok),
        "classified-upstream-ok"
    );

    // Logout clears cookie and redirects 302 to `/`
    let (st_logout, hdrs_logout, _) = send_http_full(
        &proxy_addr,
        "GET",
        SITE_AUTH_LOGOUT_PATH,
        &[
            ("host", "auth.example.com"),
            ("x-forwarded-for", "10.9.0.3"),
        ],
        "",
    )
    .await;
    assert_eq!(st_logout, 302);
    assert!(hdrs_logout.iter().any(|(k, v)| k == "location" && v == "/"));
    assert!(hdrs_logout
        .iter()
        .any(|(k, v)| k == "set-cookie" && v.contains("nanowaf_site_auth=") && v.contains("Max-Age=0")));

    // (d) HTML Dynamic Protection wraps upstream HTML with randomized nonce boot loader
    let (st_dyn1, _, body_dyn1) = send_http_full(
        &proxy_addr,
        "GET",
        "/page",
        &[
            ("host", "app.example.com"),
            ("x-forwarded-for", "10.9.0.4"),
        ],
        "",
    )
    .await;
    let (st_dyn2, _, body_dyn2) = send_http_full(
        &proxy_addr,
        "GET",
        "/page",
        &[
            ("host", "app.example.com"),
            ("x-forwarded-for", "10.9.0.4"),
        ],
        "",
    )
    .await;
    assert_eq!(st_dyn1, 200);
    assert_eq!(st_dyn2, 200);
    let dyn1 = String::from_utf8_lossy(&body_dyn1);
    let dyn2 = String::from_utf8_lossy(&body_dyn2);
    assert!(!dyn1.contains("nw-dyn"), "HTML dynamic protection must not expose nw-dyn WAF fingerprint");
    assert!(!dyn1.contains("<!--nw:"), "HTML dynamic protection must not expose <!--nw: WAF fingerprint");
    assert!(!dyn1.contains("document.write"), "Modern HTML dynamic protection must not rely on document.write");
    assert!(!dyn1.contains("Secret Product Page"));
    assert_ne!(
        dyn1, dyn2,
        "Dynamic protection must randomize nonce & HTML entities per request"
    );

    // (e) CC Rate Limiter triggers 429 after exceeding max_requests (3)
    for _ in 0..3 {
        let (st_cc, _, body_cc) = send_http_full(
            &proxy_addr,
            "GET",
            "/api/ping",
            &[
                ("host", "cc.example.com"),
                ("x-forwarded-for", "10.9.0.5"),
            ],
            "",
        )
        .await;
        assert_eq!(st_cc, 200);
        assert_eq!(String::from_utf8_lossy(&body_cc), "pong");
    }

    let (st_cc_html, _, body_cc_html) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/ping",
        &[
            ("host", "cc.example.com"),
            ("accept", "text/html"),
            ("x-forwarded-for", "10.9.0.5"),
        ],
        "",
    )
    .await;
    assert_eq!(st_cc_html, 429);
    assert!(String::from_utf8_lossy(&body_cc_html).contains("Blocked For Access Too Fast"));

    let (st_cc_json, _, body_cc_json) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/ping",
        &[
            ("host", "cc.example.com"),
            ("x-forwarded-for", "10.9.0.5"),
        ],
        "",
    )
    .await;
    assert_eq!(st_cc_json, 429);
    assert!(String::from_utf8_lossy(&body_cc_json).contains("GATE-CC-BLOCK"));

    // (f) Browser HTML block page on SQLi attack when Accept includes text/html
    let (st_blk_html, hdrs_blk_html, body_blk_html) = send_http_full(
        &proxy_addr,
        "GET",
        "/host-echo?q=1'%20OR%201=1--",
        &[
            ("host", "app.example.com"),
            ("accept", "text/html,application/xhtml+xml"),
            ("x-forwarded-for", "10.9.0.6"),
        ],
        "",
    )
    .await;
    assert_eq!(st_blk_html, 403);
    assert!(String::from_utf8_lossy(&body_blk_html).contains("Blocked For Attack Detected"));
    assert!(hdrs_blk_html
        .iter()
        .any(|(k, v)| k == "x-protected-by" && v == "NanoWAF"));
}

#[test]
fn test_bypass_hardening_regression_a1_to_a16_and_b1_to_b3() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use nanowaf::types::{Action, RequestContext};
    use std::collections::HashMap;
    use std::io::Write;

    let mut cfg = AppConfig::default();
    cfg.l2_agent.enabled = false;
    let core = NanoWafCore::new(cfg);

    let make_req = |method: &str,
                    path: &str,
                    query: &str,
                    headers: &[(&str, &str)],
                    body: Vec<u8>|
     -> RequestContext {
        let mut header_map = HashMap::new();
        let mut headers_vec = Vec::new();
        for (k, v) in headers {
            header_map.insert(k.to_ascii_lowercase(), (*v).to_string());
            headers_vec.push(((*k).to_string(), (*v).to_string()));
        }
        let raw_uri = if query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{query}")
        };
        RequestContext {
            request_id: "bypass-reg".into(),
            client_ip: "10.99.0.1".into(),
            method: method.into(),
            raw_uri,
            path: path.into(),
            query: query.into(),
            version: "HTTP/1.1".into(),
            headers: headers_vec,
            header_map,
            body,
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        }
    };

    let atk = "x' OR '1'='1'--";

    // A1: Query param #201 SQLi & fail-closed > MAX_QUERY_PARAMS (1025)
    let q201 = format!(
        "{}&username=admin%27--&pw=wrong",
        (0..200).map(|i| format!("p{i}=1")).collect::<Vec<_>>().join("&")
    );
    assert_ne!(
        core.inspect_request(&make_req("GET", "/api/login", &q201, &[], vec![])).action,
        Action::Allow,
        "A1 query #201 SQLi must be blocked"
    );
    let q1025 = (0..1025).map(|i| format!("p{i}=1")).collect::<Vec<_>>().join("&");
    let d_q_lim = core.inspect_request(&make_req("GET", "/api/login", &q1025, &[], vec![]));
    assert_ne!(d_q_lim.action, Action::Allow, "A1 >MAX_QUERY_PARAMS must fail-closed");
    assert_eq!(d_q_lim.status_code, 400);

    // A2: Cookie #49 SQLi & fail-closed > MAX_COOKIES (257)
    let ck49 = format!(
        "{}; uid=0 OR 1=1",
        (0..48).map(|i| format!("c{i}=1")).collect::<Vec<_>>().join("; ")
    );
    assert_ne!(
        core.inspect_request(&make_req("GET", "/api/profile", "", &[("cookie", &ck49)], vec![]))
            .action,
        Action::Allow,
        "A2 cookie #49 SQLi must be blocked"
    );
    let ck257 = (0..257).map(|i| format!("c{i}=1")).collect::<Vec<_>>().join("; ");
    let d_ck_lim = core.inspect_request(&make_req("GET", "/api/profile", "", &[("cookie", &ck257)], vec![]));
    assert_ne!(d_ck_lim.action, Action::Allow, "A2 >MAX_COOKIES must fail-closed");
    assert_eq!(d_ck_lim.status_code, 400);

    // A3: Form field #201 SQLi & fail-closed > MAX_FORM_FIELDS (1025)
    let f201 = format!(
        "{}&username=admin%27--&pw=wrong",
        (0..200).map(|i| format!("p{i}=1")).collect::<Vec<_>>().join("&")
    );
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/login",
            "",
            &[("content-type", "application/x-www-form-urlencoded")],
            f201.into_bytes(),
        ))
        .action,
        Action::Allow,
        "A3 form #201 SQLi must be blocked"
    );
    let f1025 = (0..1025).map(|i| format!("p{i}=1")).collect::<Vec<_>>().join("&");
    let d_f_lim = core.inspect_request(&make_req(
        "POST",
        "/api/login",
        "",
        &[("content-type", "application/x-www-form-urlencoded")],
        f1025.into_bytes(),
    ));
    assert_ne!(d_f_lim.action, Action::Allow, "A3 >MAX_FORM_FIELDS must fail-closed");
    assert_eq!(d_f_lim.status_code, 400);

    // A4: JSON leaf #401 SQLi & fail-closed > MAX_JSON_FIELDS (4100)
    let mut big_obj = serde_json::Map::new();
    for i in 0..400 {
        big_obj.insert(
            format!("k{i:04}"),
            serde_json::Value::String(if i == 399 { atk.into() } else { "nomatch".into() }),
        );
    }
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json")],
            serde_json::to_vec(&big_obj).unwrap(),
        ))
        .action,
        Action::Allow,
        "A4 JSON leaf #401 SQLi must be blocked"
    );
    let mut huge_obj = serde_json::Map::new();
    for i in 0..4100 {
        huge_obj.insert(format!("k{i:05}"), serde_json::Value::String("ok".into()));
    }
    let d_j_lim = core.inspect_request(&make_req(
        "POST",
        "/api/search",
        "",
        &[("content-type", "application/json")],
        serde_json::to_vec(&huge_obj).unwrap(),
    ));
    assert_ne!(d_j_lim.action, Action::Allow, "A4 >MAX_JSON_FIELDS must fail-closed");

    // A5: JSON depth 25 SQLi (<=32) & depth 33 fail-closed (>32)
    let mut deep25 = serde_json::Value::String(atk.into());
    for _ in 0..25 {
        let mut m = serde_json::Map::new();
        m.insert("a".into(), deep25);
        deep25 = serde_json::Value::Object(m);
    }
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json")],
            serde_json::to_vec(&deep25).unwrap(),
        ))
        .action,
        Action::Allow,
        "A5 JSON depth 25 SQLi must be blocked"
    );
    let mut deep33 = serde_json::Value::String("safe".into());
    for _ in 0..33 {
        let mut m = serde_json::Map::new();
        m.insert("a".into(), deep33);
        deep33 = serde_json::Value::Object(m);
    }
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json")],
            serde_json::to_vec(&deep33).unwrap(),
        ))
        .action,
        Action::Allow,
        "A5 JSON depth 33 must be rejected"
    );

    // A6: JSON array idx 128 SQLi
    let mut arr: Vec<serde_json::Value> = (0..128).map(|_| serde_json::json!(0)).collect();
    arr.push(serde_json::json!(atk));
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json")],
            serde_json::to_vec(&serde_json::json!({"queries": arr})).unwrap(),
        ))
        .action,
        Action::Allow,
        "A6 JSON array idx 128 SQLi must be blocked"
    );

    // A7: JSON keys with RCE subshell / backticks
    for body in [r#"{"$(id)":"1"}"#, r#"{"`id`":"1"}"#] {
        assert_ne!(
            core.inspect_request(&make_req(
                "POST",
                "/api/search",
                "",
                &[("content-type", "application/json")],
                body.as_bytes().to_vec(),
            ))
            .action,
            Action::Allow,
            "A7 JSON key {body} must be blocked"
        );
    }

    // Multipart helper with mixed-case boundary (also verifies case-preserved boundary parsing)
    let b = "----WebKitBoundaryTest";
    let mp_part = |name: &str, val: &str, filename: &str, ct: &str| -> String {
        let disp = if filename.is_empty() {
            format!("Content-Disposition: form-data; name=\"{name}\"")
        } else {
            format!("Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"")
        };
        let hdrs = if ct.is_empty() {
            format!("{disp}\r\n")
        } else {
            format!("{disp}\r\nContent-Type: {ct}\r\n")
        };
        format!("--{b}\r\n{hdrs}\r\n{val}\r\n")
    };
    let mp_ct = format!("multipart/form-data; boundary={b}");

    // A8: Multipart 65th part SQLi & filename traversal + fail-closed >512 parts
    let mut mp65: String = (0..64).map(|i| mp_part(&format!("p{i}"), "1", "", "")).collect();
    mp65.push_str(&mp_part("q", atk, "", ""));
    mp65.push_str(&format!("--{b}--\r\n"));
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/notes", "", &[("content-type", &mp_ct)], mp65.into_bytes())).action,
        Action::Allow,
        "A8 multipart part #65 SQLi must be blocked"
    );
    let mut mp65_fn: String = (0..64).map(|i| mp_part(&format!("p{i}"), "1", "", "")).collect();
    mp65_fn.push_str(&mp_part("file", "hi", "../../tmp/owned.txt", ""));
    mp65_fn.push_str(&format!("--{b}--\r\n"));
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/upload", "", &[("content-type", &mp_ct)], mp65_fn.into_bytes())).action,
        Action::Allow,
        "A8 multipart #65 filename traversal must be blocked"
    );
    let mut mp513: String = (0..513).map(|i| mp_part(&format!("p{i}"), "1", "", "")).collect();
    mp513.push_str(&format!("--{b}--\r\n"));
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/upload", "", &[("content-type", &mp_ct)], mp513.into_bytes())).action,
        Action::Allow,
        "A8 >MAX_MULTIPART_PARTS must fail-closed"
    );

    // A9: Multipart text field > 128KB
    let big_val = format!("{}{atk}", "A".repeat(131_072));
    let mp_big = format!("{}--{b}--\r\n", mp_part("q", &big_val, "", ""));
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/notes", "", &[("content-type", &mp_ct)], mp_big.into_bytes())).action,
        Action::Allow,
        "A9 multipart >128KB SQLi must be blocked"
    );

    // A10: Multipart binary Content-Type with text SQLi / XSS
    for payload in [atk, "<img src=x onerror=alert(1)>"] {
        let mp_bin = format!("{}--{b}--\r\n", mp_part("q", payload, "", "application/octet-stream"));
        assert_ne!(
            core.inspect_request(&make_req("POST", "/api/notes", "", &[("content-type", &mp_ct)], mp_bin.into_bytes())).action,
            Action::Allow,
            "A10 multipart binary-CT part `{payload}` must be blocked"
        );
    }

    // A11: Top-level octet-stream text body SQLi
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/quick-search",
            "",
            &[("content-type", "application/octet-stream")],
            atk.as_bytes().to_vec(),
        ))
        .action,
        Action::Allow,
        "A11 octet-stream text body SQLi must be blocked"
    );

    // A12: Content-Encoding token list `gzip, identity`
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(serde_json::to_vec(&serde_json::json!({"q": atk})).unwrap().as_slice()).unwrap();
    let gz_bytes = gz.finish().unwrap();
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[
                ("content-type", "application/json"),
                ("content-encoding", "gzip, identity"),
            ],
            gz_bytes,
        ))
        .action,
        Action::Allow,
        "A12 Content-Encoding: gzip, identity SQLi must be blocked"
    );

    // A13: Origin / X-CSRF-Token / Accept-Language XSS
    for hdr in ["origin", "x-csrf-token", "accept-language"] {
        assert_ne!(
            core.inspect_request(&make_req(
                "GET",
                "/api/cors-debug",
                "",
                &[(hdr, "<img src=x onerror=alert(1)>")],
                vec![],
            ))
            .action,
            Action::Allow,
            "A13 {hdr} header XSS must be blocked"
        );
    }

    // A14: Cookie name XSS
    for ck in ["<script>alert('c')</script>=1", "<img src=x onerror=alert(1)>=1"] {
        assert_ne!(
            core.inspect_request(&make_req("GET", "/api/cookies-debug", "", &[("cookie", ck)], vec![]))
                .action,
            Action::Allow,
            "A14 cookie name XSS `{ck}` must be blocked"
        );
    }

    // A15: Multipart part name XSS
    let mp_name_xss = format!("{}--{b}--\r\n", mp_part("<script>alert('mp')</script>", "1", "", ""));
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/upload", "", &[("content-type", &mp_ct)], mp_name_xss.into_bytes())).action,
        Action::Allow,
        "A15 multipart part name XSS must be blocked"
    );

    // A16: CRLF injection in query & body (and benign multiline textarea still allowed!)
    let d_crlf_q = core.inspect_request(&make_req(
        "GET",
        "/redirect",
        "next=/home%0d%0aSet-Cookie:%20pwned=1",
        &[],
        vec![],
    ));
    assert_ne!(d_crlf_q.action, Action::Allow, "A16 query CRLF must be blocked");
    let d_crlf_b = core.inspect_request(&make_req(
        "POST",
        "/redirect",
        "",
        &[("content-type", "application/x-www-form-urlencoded")],
        b"next=/home%0d%0aSet-Cookie:%20pwned=1".to_vec(),
    ));
    assert_ne!(d_crlf_b.action, Action::Allow, "A16 form body CRLF header injection must be blocked");
    let d_benign_multiline = core.inspect_request(&make_req(
        "POST",
        "/notes",
        "",
        &[("content-type", "application/x-www-form-urlencoded")],
        b"code=Inline+Math%0D%0A------------------%0D%0AInline+math+has+1+or+2+forms".to_vec(),
    ));
    assert_eq!(d_benign_multiline.action, Action::Allow, "Benign multiline form must remain allowed");

    // B1, B2, B3 end-to-end through full pipeline
    for q in [
        "host=127.0.0.1$(echo%20RCE_MARKER)",
        "host=$(printf%20id)",
        "host=%60printf%20id%60",
        "host=127.0.0.1%0aid",
        "host=127.0.0.1%0did",
        "host=127.0.0.1%26%20id",
        "tpl=%3C%23assign%20x%3D%22freemarker.template.utility.Execute%22%3Fnew()%3E%24%7Bx(%22id%22)%7D",
        "tpl=%7Bphp%7Dphpinfo();%7B/php%7D",
        "tpl=%7B%7B%23with%20%22s%22%20as%20%7Cstring%7C%7D%7D%7B%7Blookup%20string.sub%20%22constructor%22%7D%7D",
    ] {
        assert_ne!(
            core.inspect_request(&make_req("GET", "/api/diag", q, &[], vec![])).action,
            Action::Allow,
            "B1/B2/B3 payload `{q}` must be blocked"
        );
    }

    // Benign browser request with normal Origin, Sec-Ch-Ua, Accept, Accept-Language, Cookies must remain Allowed!
    let benign_browser = core.inspect_request(&make_req(
        "POST",
        "/api/v1/articles",
        "page=2&sort=desc",
        &[
            ("host", "localhost:8080"),
            ("origin", "http://localhost:3000"),
            ("x-csrf-token", "a1b2c3d4e5f67890"),
            ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            ("accept-language", "zh-CN,zh;q=0.9,en-US;q=0.8"),
            ("sec-ch-ua", "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\""),
            ("cookie", "session_id=abc123; theme=dark"),
            ("content-type", "application/json; charset=utf-8"),
        ],
        br#"{"title":"Hello World","tags":["rust","waf"],"items":[1,2,3]}"#.to_vec(),
    ));
    assert_eq!(
        benign_browser.action,
        Action::Allow,
        "Benign browser request must NOT FP: {:?}",
        benign_browser.findings
    );

    // --- C1: Content-Encoding br / zstd / multi-layer / fail-closed unsupported & invalid ---
    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).unwrap();
    let atk_zstd = b64("KLUv/WBSTS0CAMQDeyJwYWQiOiJRV0VSVFlVSU9QIiwiYSI6MSwiYiI6MiwiYyI6MywicSI6IngnIE9SICcxJz0nMSctLSJ9AQAmnO4lDA==");
    let atk_br = b64("G1FO+GVqXqovbG6KTELU9a2ZMeA0ER5oAN2ETgEUaOCALgJ40bHsKED1mDTd3BdlVSMDLShwt/JsfOdCFwdlA7jLYzFN9AM=");
    let atk_zstd_gzip = b64("H4sIAAAAAAAAE9PYqv83IchXl4nhCHO1UkFiipKVUmC4a1BIZKinf4CSjlKikpWhjlKSkpWRjlKykpWxjlIhUEmFuoJ/kIK6obotEOvqKtUyMqjNeafKAwBolancTwAAAA==");
    let ok_zstd = b64("KLUv/WDuBoUBAIQCeyJwYWQiOiJRV0VSVFlVSU9QIiwibXNnIjoiaGVsbG8gd29ybGQifQEAhu9fwg==");
    let ok_br = b64("G+0H+I3UYs0Z7gTittSXX+rD039RxCgIJkEwWjp9PYgku1goFRAHngH4584Fsmupo5mHIpy3wUuSJQ==");

    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json"), ("content-encoding", "zstd")],
            atk_zstd,
        ))
        .action,
        Action::Allow,
        "C1-1 zstd SQLi must be blocked"
    );
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json"), ("content-encoding", "br")],
            atk_br,
        ))
        .action,
        Action::Allow,
        "C1-2 brotli SQLi must be blocked"
    );
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json"), ("content-encoding", "zstd, gzip")],
            atk_zstd_gzip,
        ))
        .action,
        Action::Allow,
        "C1-3 zstd+gzip multi-layer SQLi must be blocked"
    );
    assert_eq!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json"), ("content-encoding", "zstd")],
            ok_zstd,
        ))
        .action,
        Action::Allow,
        "Benign zstd JSON must be allowed"
    );
    assert_eq!(
        core.inspect_request(&make_req(
            "POST",
            "/api/search",
            "",
            &[("content-type", "application/json"), ("content-encoding", "br")],
            ok_br,
        ))
        .action,
        Action::Allow,
        "Benign brotli JSON must be allowed"
    );
    let d_unsup = core.inspect_request(&make_req(
        "POST",
        "/api/search",
        "",
        &[("content-type", "application/json"), ("content-encoding", "lz4")],
        b"opaque-lz4-bytes".to_vec(),
    ));
    assert_ne!(d_unsup.action, Action::Allow, "Unsupported Content-Encoding must fail-closed");
    assert_eq!(d_unsup.status_code, 415);

    let d_bad_gz = core.inspect_request(&make_req(
        "POST",
        "/api/search",
        "",
        &[("content-type", "application/json"), ("content-encoding", "gzip")],
        b"not-valid-gzip-stream".to_vec(),
    ));
    assert_ne!(d_bad_gz.action, Action::Allow, "Corrupted gzip stream must fail-closed");
    assert_eq!(d_bad_gz.status_code, 400);

    // --- C2: Binary prefix + non-marker SQLi/RCE, mid-file payload, and 2MB random-binary zero-FP ---
    let mut bin_sqli = vec![0x01u8; 300];
    bin_sqli.extend_from_slice(b"admin' OR 2=2--");
    for ct in ["text/plain", "application/octet-stream"] {
        assert_ne!(
            core.inspect_request(&make_req("POST", "/api/quick-search", "", &[("content-type", ct)], bin_sqli.clone()))
                .action,
            Action::Allow,
            "C2-1 binary-prefixed SQLi ({ct}) must be blocked"
        );
    }
    let mut mp_c2 = Vec::new();
    mp_c2.extend_from_slice(format!("--{b}\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: image/png\r\n\r\n").as_bytes());
    mp_c2.extend_from_slice(&bin_sqli);
    mp_c2.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/notes", "", &[("content-type", &mp_ct)], mp_c2))
            .action,
        Action::Allow,
        "C2-2 multipart binary-prefixed SQLi must be blocked"
    );

    // Non-repeating binary prefix + short SQLi / RCE
    for tail in [&b"'||1=1--"[..], &b"$(id)"[..]] {
        let mut p = Vec::new();
        for _ in 0..80 {
            p.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        }
        p.extend_from_slice(tail);
        assert_ne!(
            core.inspect_request(&make_req("POST", "/api/raw", "", &[("content-type", "application/octet-stream")], p))
                .action,
            Action::Allow,
            "C2 non-repeating binary prefix + {:?} must be blocked",
            String::from_utf8_lossy(tail)
        );
    }

    // Mid-file payload hidden inside 300KB pseudo-random PNG binary (tests no head/tail blind gap)
    let mut prng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_byte = || -> u8 {
        prng_state ^= prng_state << 13;
        prng_state ^= prng_state >> 7;
        prng_state ^= prng_state << 17;
        (prng_state & 0xFF) as u8
    };
    let mut mid_png = b"\x89PNG\r\n\x1a\n".to_vec();
    for _ in 0..150_000 {
        mid_png.push(next_byte());
    }
    mid_png.extend_from_slice(b"admin' OR 2=2--");
    for _ in 0..150_000 {
        mid_png.push(next_byte());
    }
    assert_ne!(
        core.inspect_request(&make_req("POST", "/api/upload-raw", "", &[("content-type", "image/png")], mid_png))
            .action,
        Action::Allow,
        "C2 mid-file payload inside 300KB binary must be blocked"
    );

    // Zero-FP stress test: 16 x 128KB (2MB total) of genuine pseudo-random PNG binary uploads!
    for idx in 0..16 {
        let mut rand_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        for _ in 0..131_072 {
            rand_png.push(next_byte());
        }
        let d_rand = core.inspect_request(&make_req(
            "POST",
            "/api/upload-raw",
            "",
            &[("content-type", "image/png")],
            rand_png,
        ));
        assert_eq!(
            d_rand.action,
            Action::Allow,
            "Random binary upload #{idx} must NOT false-positive: {:?}",
            d_rand.findings
        );
    }

    // --- C3: Bash parameter slicing `${PATH:0:1}` & ANSI-C `$'\x69\x64'` quoting ---
    for q in [
        "host=127.0.0.1%3B%24%7BPATH%3A0%3A1%7Dusr%24%7BPATH%3A0%3A1%7Dbin%24%7BPATH%3A0%3A1%7Did",
        "host=127.0.0.1%3B%24%7BPATH%3A0%3A1%7Dusr%24%7BPATH%3A0%3A1%7Dbin%24%7BPATH%3A0%3A1%7Dwhoami",
        "host=127.0.0.1%3B%24%27%5Cx69%5Cx64%27",
        "host=127.0.0.1%3B%24%27%5Cx77%5Cx68%5Cx6f%5Cx61%5Cx6d%5Cx69%27",
        "host=127.0.0.1%3B%24%27%5C151%5C144%27",
        "host=127.0.0.1%3B/usr/bin/rev",
    ] {
        assert_ne!(
            core.inspect_request(&make_req("GET", "/api/diag", q, &[], vec![])).action,
            Action::Allow,
            "C3 Bash expansion payload `{q}` must be blocked"
        );
    }

    // Positive transport-header allowlist: malformed Accept-Language / Cache-Control / Content-Type must be inspected
    for (hk, hv) in [
        ("accept-language", "0 OR 1=1"),
        ("cache-control", "no-cache; id"),
        ("content-type", r#"application/json; charset="<img src=x onerror=alert(1)>""#),
    ] {
        assert_ne!(
            core.inspect_request(&make_req("GET", "/api/test", "", &[(hk, hv)], vec![])).action,
            Action::Allow,
            "Attack inside transport header {hk}: {hv} must be blocked"
        );
    }

    // Self-audit hardening: binary + 0x0c FF whitespace SQLi & conflicting duplicate Content-Type
    let mut bin_ff_sqli = vec![0x01u8; 300];
    bin_ff_sqli.extend_from_slice(b"x'\x0cOR\x0c1=1--");
    assert_ne!(
        core.inspect_request(&make_req(
            "POST",
            "/api/quick-search",
            "",
            &[("content-type", "application/octet-stream")],
            bin_ff_sqli,
        ))
        .action,
        Action::Allow,
        "Binary-prefixed SQLi using 0x0c whitespace must be blocked"
    );

    let d_dup_ct = core.inspect_request(&make_req(
        "POST",
        "/api/upload",
        "",
        &[
            ("content-type", "multipart/form-data; boundary=----real"),
            ("content-type", "multipart/form-data; boundary=----fake"),
        ],
        b"------real\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1\r\n------real--\r\n".to_vec(),
    ));
    assert_ne!(
        d_dup_ct.action,
        Action::Allow,
        "Conflicting duplicate Content-Type headers must be blocked"
    );
    assert_eq!(d_dup_ct.status_code, 400);
}

#[tokio::test]
async fn test_e2e_multi_port_unified_bans_loopback_exempt_and_canary_unban() {
    // 1. Two distinct upstream backends
    let up_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_a_addr = up_a_listener.local_addr().unwrap();
    let up_a_app = Router::new().route("/", get(|| async { "UPSTREAM-A-OK" }));
    tokio::spawn(async move {
        axum::serve(up_a_listener, up_a_app).await.unwrap();
    });

    let up_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_b_addr = up_b_listener.local_addr().unwrap();
    let up_b_app = Router::new().route("/", get(|| async { "UPSTREAM-B-OK" }));
    tokio::spawn(async move {
        axum::serve(up_b_listener, up_b_app).await.unwrap();
    });

    // 2. Pick free ports for default proxy, extra site port, and admin console
    let p_def = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_default_addr = p_def.local_addr().unwrap().to_string();
    drop(p_def);

    let p_extra = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let extra_port = p_extra.local_addr().unwrap().port();
    let extra_addr = format!("127.0.0.1:{extra_port}");
    drop(p_extra);

    let p_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = p_adm.local_addr().unwrap().to_string();
    drop(p_adm);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_default_addr.clone();
    cfg.server.admin_listen = admin_addr.clone();
    cfg.server.admin_no_auth = true;
    cfg.server.mode = GuardMode::Deceive;
    cfg.routes = vec![RouteConfig {
        id: "site-a".into(),
        name: "Site A".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{up_a_addr}"),
        upstreams: vec![format!("http://{up_a_addr}")],
        cc: SiteCcConfig {
            enabled: true,
            window_secs: 60,
            max_requests: 5,
            action: CcAction::Block,
            ban_secs: 120,
        },
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    install_e2e_honeypot_plugins(&core);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    let admin_core = core.clone();
    tokio::spawn(async move {
        let _ = nanowaf::admin::run_admin_server(admin_core).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    // (1) Loopback 127.0.0.1 hits honeypot trap `/swagger-ui.html`:
    //     receives decoy trap response, gets NO decoy Set-Cookie, and is NOT locked into sinkhole on next `/`!
    let (st_trap_lo, hdrs_trap_lo, body_trap_lo) =
        send_http_full(&proxy_default_addr, "GET", "/swagger-ui.html", &[], "").await;
    assert_eq!(st_trap_lo, 200);
    assert!(
        String::from_utf8_lossy(&body_trap_lo).contains("Swagger"),
        "Loopback should still see trap decoy response when testing"
    );
    assert!(
        !hdrs_trap_lo.iter().any(|(k, _)| k == "set-cookie"),
        "Loopback-exempt client must not receive poisoned decoy Set-Cookie headers"
    );

    let (st_home_lo, _, body_home_lo) =
        send_http_full(&proxy_default_addr, "GET", "/", &[], "").await;
    assert_eq!(st_home_lo, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_home_lo),
        "UPSTREAM-A-OK",
        "Loopback client must NOT be locked into sinkhole after hitting a trap"
    );

    // (2) Remote IP hits `/swagger-ui.html` -> gets sinkholed + decoy cookies -> listed in unified `/api/bans`
    let attacker_ip = "10.88.1.10";
    let (st_trap_rem, hdrs_trap_rem, _) = send_http_full(
        &proxy_default_addr,
        "GET",
        "/swagger-ui.html",
        &[("x-forwarded-for", attacker_ip)],
        "",
    )
    .await;
    assert_eq!(st_trap_rem, 200);
    let decoy_cookie = extract_set_cookie_pair(&hdrs_trap_rem, "JSESSIONID");
    assert!(decoy_cookie.contains("nw_"));

    // Confirm remote IP is sinkholed on `/`
    let (st_sink, _, body_sink) = send_http_full(
        &proxy_default_addr,
        "GET",
        "/",
        &[("x-forwarded-for", attacker_ip), ("cookie", &decoy_cookie)],
        "",
    )
    .await;
    assert_eq!(st_sink, 200);
    assert!(String::from_utf8_lossy(&body_sink).contains("partial_response"));

    // Also trigger a CC rate-limit ban from a second remote IP
    let cc_ip = "10.88.1.20";
    for _ in 0..6 {
        let _ = send_http_full(
            &proxy_default_addr,
            "GET",
            "/",
            &[("x-forwarded-for", cc_ip)],
            "",
        )
        .await;
    }

    // Unified GET /api/bans lists BOTH the sinkhole ban and the CC rate-limit ban!
    let (st_bans, _, body_bans) = send_http_full(&admin_addr, "GET", "/api/bans", &[], "").await;
    assert_eq!(st_bans, 200);
    let bans_json: serde_json::Value = serde_json::from_slice(&body_bans).unwrap();
    let bans_arr = bans_json["bans"].as_array().unwrap();
    let sink_entry = bans_arr
        .iter()
        .find(|b| b["client_ip"] == attacker_ip && b["source"] == "sinkhole")
        .expect("Sinkhole ban must appear in unified /api/bans");
    let cc_entry = bans_arr
        .iter()
        .find(|b| b["client_ip"] == cc_ip && b["source"] == "cc_rate_limit")
        .expect("CC rate-limit ban must appear in unified /api/bans");

    // Unban the sinkholed attacker via DELETE /api/bans/{id}
    let sink_ban_id = sink_entry["id"].as_str().unwrap().to_string();
    let cc_ban_id = cc_entry["id"].as_str().unwrap().to_string();
    let encoded_sink_id = sink_ban_id.replace('#', "%23").replace(':', "%3A");
    let (st_unban, _, _) = send_http_full(
        &admin_addr,
        "DELETE",
        &format!("/api/bans/{encoded_sink_id}"),
        &[],
        "",
    )
    .await;
    assert_eq!(st_unban, 200);

    // CRITICAL REGRESSION TEST:
    // Unbanned client refreshes `/` STILL carrying the old `JSESSIONID=nw_...` canary cookie!
    // Must NOT be re-banned; must reach real upstream AND receive `Set-Cookie: JSESSIONID=; Path=/; Max-Age=0`!
    let (st_after_unban, hdrs_after_unban, body_after_unban) = send_http_full(
        &proxy_default_addr,
        "GET",
        "/",
        &[("x-forwarded-for", attacker_ip), ("cookie", &decoy_cookie)],
        "",
    )
    .await;
    assert_eq!(st_after_unban, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_after_unban),
        "UPSTREAM-A-OK",
        "Stale canary cookie after Unban must NOT re-trigger Sinkhole!"
    );
    assert!(
        hdrs_after_unban
            .iter()
            .any(|(k, v)| k == "set-cookie" && v.starts_with("JSESSIONID=;") && v.contains("Max-Age=0")),
        "Proxy must auto-expire stale canary cookie with Max-Age=0, got: {hdrs_after_unban:?}"
    );

    // Unban CC rate-limit IP via DELETE /api/bans/{cc_id} -> immediately unblocked
    let encoded_cc_id = cc_ban_id.replace(':', "%3A");
    let (st_unban_cc, _, _) = send_http_full(
        &admin_addr,
        "DELETE",
        &format!("/api/bans/{encoded_cc_id}"),
        &[],
        "",
    )
    .await;
    assert_eq!(st_unban_cc, 200);
    let (st_cc_ok, _, body_cc_ok) = send_http_full(
        &proxy_default_addr,
        "GET",
        "/",
        &[("x-forwarded-for", cc_ip)],
        "",
    )
    .await;
    assert_eq!(st_cc_ok, 200);
    assert_eq!(String::from_utf8_lossy(&body_cc_ok), "UPSTREAM-A-OK");

    // (3) Auto-ban policy toggle via PUT /api/bans/policy:
    //     disable auto_ban_enabled -> remote IP hitting `/swagger-ui.html` is NOT added to /api/bans
    let (st_pol, _, _) = send_http_full(
        &admin_addr,
        "PUT",
        "/api/bans/policy",
        &[("content-type", "application/json")],
        r#"{"auto_ban_enabled":false}"#,
    )
    .await;
    assert_eq!(st_pol, 200);
    let no_ban_ip = "10.88.1.30";
    let _ = send_http_full(
        &proxy_default_addr,
        "GET",
        "/swagger-ui.html",
        &[("x-forwarded-for", no_ban_ip)],
        "",
    )
    .await;
    let (st_home_nb, _, body_home_nb) = send_http_full(
        &proxy_default_addr,
        "GET",
        "/",
        &[("x-forwarded-for", no_ban_ip)],
        "",
    )
    .await;
    assert_eq!(st_home_nb, 200);
    assert_eq!(String::from_utf8_lossy(&body_home_nb), "UPSTREAM-A-OK");

    // (4) Dynamic Multi-Port Site Hot-Bind & Hot-Unbind:
    //     Create Site B with custom `listen_ports: [extra_port]` via POST /api/sites -> immediately bound!
    let site_b_payload = serde_json::json!({
        "id": "site-b",
        "name": "Site B Custom Port",
        "enabled": true,
        "hosts": [],
        "listen_ports": [extra_port],
        "path_prefix": "/",
        "upstream": format!("http://{up_b_addr}"),
        "upstreams": [format!("http://{up_b_addr}")],
    });
    let (st_create_b, _, body_create_b) = send_http_full(
        &admin_addr,
        "POST",
        "/api/sites",
        &[("content-type", "application/json")],
        &site_b_payload.to_string(),
    )
    .await;
    assert_eq!(st_create_b, 201, "Create Site B failed: {body_create_b:?}");
    let create_b_json: serde_json::Value = serde_json::from_slice(&body_create_b).unwrap();
    let listeners_arr = create_b_json["listeners"].as_array().unwrap();
    assert!(
        listeners_arr
            .iter()
            .any(|l| l["port"] == extra_port && l["active"] == true),
        "Extra port {extra_port} must be actively listening right after site creation: {listeners_arr:?}"
    );

    // Traffic on `extra_port` routes to UPSTREAM-B-OK while default port still routes to UPSTREAM-A-OK!
    let (st_b, _, body_b) = send_http_full(&extra_addr, "GET", "/", &[], "").await;
    assert_eq!(st_b, 200);
    assert_eq!(String::from_utf8_lossy(&body_b), "UPSTREAM-B-OK");

    let (st_a_still, _, body_a_still) =
        send_http_full(&proxy_default_addr, "GET", "/", &[], "").await;
    assert_eq!(st_a_still, 200);
    assert_eq!(String::from_utf8_lossy(&body_a_still), "UPSTREAM-A-OK");

    // Delete Site B -> `extra_port` unbinds cleanly!
    let (st_del_b, _, _) = send_http_full(&admin_addr, "DELETE", "/api/sites/site-b", &[], "").await;
    assert_eq!(st_del_b, 200);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        TcpStream::connect(&extra_addr).await.is_err(),
        "Deleted site's custom port {extra_port} should be unbound"
    );
}

#[tokio::test]
async fn test_dynamic_js_and_html_ast_protection_e2e() {
    use flate2::read::MultiGzDecoder;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use nanowaf::config::{DynamicStrength, HtmlProtectMode};
    use std::io::{Read, Write};

    // Upstream serving:
    // 1. Classic JS with `Cache-Control: public, max-age=86400` & `ETag` (plus 304 if If-None-Match leaks!)
    // 2. Gzip-compressed ES Module JS with `Cache-Control: public`
    // 3. Excluded vendor JS (`/vendor/lib.js`)
    // 4. HTML page with inline `<script>`, sensitive `<form action>`, and same-origin vs CDN SRI
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();

    let classic_js = r#"
const API_ENDPOINT = "/api/v1/secret-checkout";
function calcOrder(price, qty) {
  const tax = 1.1;
  return { total: Math.round(price * qty * tax), endpoint: API_ENDPOINT };
}
console.log(JSON.stringify(calcOrder(50, 3)));
"#;
    let esm_js = r#"
const secretTag = "ESM_GZIP_PROTECTED_99";
export function runDemo(x) {
  return `${secretTag}:${x * 4 + 2}`;
}
console.log(runDemo(10));
"#;

    let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
    gz_enc.write_all(esm_js.as_bytes()).unwrap();
    let esm_js_gz = gz_enc.finish().unwrap();

    let up_app = Router::new()
        .route(
            "/assets/app.js",
            get(move |headers: axum::http::HeaderMap| {
                let body = classic_js.to_string();
                async move {
                    // If NanoWAF failed to strip If-None-Match, upstream would return 304!
                    if headers.contains_key("if-none-match") {
                        return axum::response::Response::builder()
                            .status(304)
                            .body(axum::body::Body::empty())
                            .unwrap();
                    }
                    axum::response::Response::builder()
                        .status(200)
                        .header("content-type", "application/javascript; charset=utf-8")
                        .header("cache-control", "public, max-age=86400")
                        .header("etag", "\"v1-static\"")
                        .body(axum::body::Body::from(body))
                        .unwrap()
                }
            }),
        )
        .route(
            "/assets/mod.mjs",
            get(move || {
                let gz = esm_js_gz.clone();
                async move {
                    axum::response::Response::builder()
                        .status(200)
                        .header("content-type", "text/javascript; charset=utf-8")
                        .header("content-encoding", "gzip")
                        .header("cache-control", "public, max-age=31536000")
                        .header("etag", "\"mod-v1\"")
                        .body(axum::body::Body::from(gz))
                        .unwrap()
                }
            }),
        )
        .route(
            "/vendor/lib.js",
            get(|| async {
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "application/javascript")
                    .body(axum::body::Body::from("var VENDOR_RAW_MARKER = 12345;"))
                    .unwrap()
            }),
        )
        .route(
            "/portal",
            get(|| async {
                let html = r#"<!doctype html>
<html>
<head>
  <title>Internal Admin</title>
  <script src="/assets/app.js" integrity="sha384-localhash"></script>
  <script src="https://cdn.example.net/sdk.js" integrity="sha384-cdnhash"></script>
</head>
<body>
  <h1>Confidential Revenue Report</h1>
  <form action="/admin/transfer"><button>Submit</button></form>
  <script>
    function runInline() { return "INLINE_SECRET_TOKEN"; }
  </script>
</body>
</html>"#;
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "text/html; charset=utf-8")
                    .header("cache-control", "public, max-age=600")
                    .body(axum::body::Body::from(html))
                    .unwrap()
            }),
        );
    tokio::spawn(async move {
        axum::serve(up_listener, up_app).await.unwrap();
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Block;
    cfg.routes = vec![RouteConfig {
        id: "site-dyn".into(),
        name: "Dynamic AST Site".into(),
        hosts: vec!["dyn.example.com".into()],
        path_prefix: "/".into(),
        upstream: format!("http://{up_addr}"),
        upstreams: vec![format!("http://{up_addr}")],
        dynamic_protect: SiteDynamicConfig {
            enabled: true,
            protect_html: true,
            protect_js: true,
            strength: DynamicStrength::Aggressive,
            anti_debug: false,
            paths: Vec::new(),
            exclude_paths: vec!["/vendor/".into()],
            max_body_bytes: 2 * 1024 * 1024,
            ..Default::default()
        },
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Classic JS with `Cache-Control: public`, `ETag`, AND `If-None-Match` header:
    //    Must NOT return 304, must strip ETag, must set no-store, must obfuscate with zero eval()!
    let (st1, hdrs1, body1) = send_http_full(
        &proxy_addr,
        "GET",
        "/assets/app.js",
        &[
            ("host", "dyn.example.com"),
            ("if-none-match", "\"v1-static\""),
            ("x-forwarded-for", "10.12.0.1"),
        ],
        "",
    )
    .await;
    let (st2, _, body2) = send_http_full(
        &proxy_addr,
        "GET",
        "/assets/app.js",
        &[
            ("host", "dyn.example.com"),
            ("x-forwarded-for", "10.12.0.1"),
        ],
        "",
    )
    .await;
    assert_eq!(st1, 200);
    assert_eq!(st2, 200);
    assert!(
        !hdrs1.iter().any(|(k, _)| k == "etag"),
        "ETag must be stripped on dynamically obfuscated JS"
    );
    assert!(
        hdrs1
            .iter()
            .any(|(k, v)| k == "cache-control" && v.contains("no-store")),
        "Cache-Control must be rewritten to no-store"
    );
    let js1 = String::from_utf8(body1).unwrap();
    let js2 = String::from_utf8(body2).unwrap();
    assert_ne!(js1, js2, "Every request must return freshly polymorphic JS");
    assert!(!js1.contains("eval("), "Must be zero-eval CSP safe");
    assert!(!js1.contains("/api/v1/secret-checkout"), "Secret API path must be encrypted");
    assert!(!js1.contains("stringify"), "Property names must be obfuscated");
    // Execute obfuscated JS from live proxy in Node V8!
    let node_out = std::process::Command::new("node")
        .arg("-e")
        .arg(&js1)
        .output()
        .unwrap();
    assert!(
        node_out.status.success(),
        "Obfuscated classic JS failed in Node: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        r#"{"total":165,"endpoint":"/api/v1/secret-checkout"}"#
    );

    // 2. Gzip-compressed upstream ES Module JS + browser `Accept-Encoding: gzip`:
    //    Must decompress -> AST obfuscate ESM -> re-compress gzip -> execute identically in Node ESM!
    let (st_gz, hdrs_gz, body_gz) = send_http_full(
        &proxy_addr,
        "GET",
        "/assets/mod.mjs",
        &[
            ("host", "dyn.example.com"),
            ("accept-encoding", "gzip, deflate, br"),
            ("x-forwarded-for", "10.12.0.2"),
        ],
        "",
    )
    .await;
    assert_eq!(st_gz, 200);
    assert!(
        hdrs_gz
            .iter()
            .any(|(k, v)| k == "content-encoding" && v == "gzip"),
        "Must re-compress dynamically obfuscated JS with gzip when client accepts gzip"
    );
    let mut dec = MultiGzDecoder::new(body_gz.as_slice());
    let mut esm_obf = String::new();
    dec.read_to_string(&mut esm_obf).unwrap();
    assert!(!esm_obf.contains("ESM_GZIP_PROTECTED_99"));
    assert!(esm_obf.contains("export function runDemo"));
    let esm_out = std::process::Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&esm_obf)
        .output()
        .unwrap();
    assert!(
        esm_out.status.success(),
        "Obfuscated gzip ESM failed in Node: {}",
        String::from_utf8_lossy(&esm_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&esm_out.stdout).trim(),
        "ESM_GZIP_PROTECTED_99:42"
    );

    // 3. Excluded path `/vendor/lib.js` must pass through untouched
    let (st_v, _, body_v) = send_http_full(
        &proxy_addr,
        "GET",
        "/vendor/lib.js",
        &[
            ("host", "dyn.example.com"),
            ("x-forwarded-for", "10.12.0.3"),
        ],
        "",
    )
    .await;
    assert_eq!(st_v, 200);
    assert_eq!(String::from_utf8_lossy(&body_v), "var VENDOR_RAW_MARKER = 12345;");

    // 4. HTML Dynamic Protection: entity randomization + inline `<script>` AST + SRI stripping
    let (st_h, _, body_h) = send_http_full(
        &proxy_addr,
        "GET",
        "/portal",
        &[
            ("host", "dyn.example.com"),
            ("x-forwarded-for", "10.12.0.4"),
        ],
        "",
    )
    .await;
    assert_eq!(st_h, 200);
    let html_obf = String::from_utf8(body_h).unwrap();
    assert!(!html_obf.contains("document.write"));
    assert!(!html_obf.contains("Confidential Revenue Report"));
    assert!(!html_obf.contains("/admin/transfer"));
    assert!(!html_obf.contains("INLINE_SECRET_TOKEN"));
    assert!(!html_obf.contains("sha384-localhash"), "Same-origin SRI must be stripped");
    assert!(html_obf.contains("sha384-cdnhash"), "Third-party CDN SRI must be preserved");

    // 5. Hardcore Extreme + Full-Page Encrypted HTML Shell Mode via live proxy route
    {
        let mut cfg_w = core.config.write();
        cfg_w.routes[0].dynamic_protect.strength = DynamicStrength::Extreme;
        cfg_w.routes[0].dynamic_protect.html_mode = HtmlProtectMode::Shell;
        cfg_w.routes[0].dynamic_protect.anti_debug = false;
    }

    let (st_sh1, _, body_sh1) = send_http_full(
        &proxy_addr,
        "GET",
        "/portal",
        &[
            ("host", "dyn.example.com"),
            ("x-forwarded-for", "10.12.0.5"),
        ],
        "",
    )
    .await;
    let (st_sh2, _, body_sh2) = send_http_full(
        &proxy_addr,
        "GET",
        "/portal",
        &[
            ("host", "dyn.example.com"),
            ("x-forwarded-for", "10.12.0.5"),
        ],
        "",
    )
    .await;
    assert_eq!(st_sh1, 200);
    assert_eq!(st_sh2, 200);
    let sh1 = String::from_utf8(body_sh1).unwrap();
    let sh2 = String::from_utf8(body_sh2).unwrap();
    assert_ne!(sh1, sh2, "Encrypted HTML shell must be polymorphic per request");
    assert!(!sh1.contains("<form"), "Original HTML tags must not appear in shell wire response");
    assert!(!sh1.contains("Confidential Revenue Report"));
    assert!(!sh1.contains("/admin/transfer"));
    assert!(!sh1.contains("document.write"), "Shell bootloader must hide document.write");
    assert!(!sh1.contains("eval("), "Shell bootloader must be zero-eval");

    // Verify Extreme JS mode via live proxy executes identically in Node V8!
    let (st_ext, _, body_ext) = send_http_full(
        &proxy_addr,
        "GET",
        "/assets/app.js",
        &[
            ("host", "dyn.example.com"),
            ("x-forwarded-for", "10.12.0.6"),
        ],
        "",
    )
    .await;
    assert_eq!(st_ext, 200);
    let js_ext = String::from_utf8(body_ext).unwrap();
    assert!(!js_ext.contains("eval("));
    assert!(!js_ext.contains("/api/v1/secret-checkout"));
    let ext_out = std::process::Command::new("node")
        .arg("-e")
        .arg(&js_ext)
        .output()
        .unwrap();
    assert!(
        ext_out.status.success(),
        "Extreme obfuscated JS failed in Node: {}",
        String::from_utf8_lossy(&ext_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ext_out.stdout).trim(),
        r#"{"total":165,"endpoint":"/api/v1/secret-checkout"}"#
    );
}

#[tokio::test]
async fn test_phase1_websocket_http2_hsts_redirect_compression_static_and_health_failover() {
    use flate2::read::GzDecoder;
    use nanowaf::config::{HealthCheckConfig, LoadBalanceStrategy, SiteType, UpstreamTarget};
    use std::io::Read;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Raw HTTP/1.1 WebSocket echo upstream (handles 101 Switching Protocols + echoes raw bytes)
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let mut hdr_buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut hdr_buf).await else {
                    return;
                };
                let req_text = String::from_utf8_lossy(&hdr_buf[..n]);
                if req_text.to_ascii_lowercase().contains("upgrade: websocket") {
                    let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 1024];
                    if let Ok(m) = sock.read(&mut buf).await {
                        if m > 0 {
                            let _ = sock.write_all(&buf[..m]).await;
                        }
                    }
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                        .await;
                }
            });
        }
    });

    // 2. Primary upstream (health fails 500) + Backup upstream (healthy 200 + large compressible body)
    let big_text = "NanoWAF Phase-1 Production Reverse Proxy Compression Payload! ".repeat(60);
    let big_for_up = big_text.clone();

    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let primary_app = Router::new()
        .route("/healthz", get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "DOWN") }))
        .route("/which", get(|| async { "PRIMARY" }));
    tokio::spawn(async move {
        axum::serve(primary_listener, primary_app).await.unwrap();
    });

    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();
    let backup_app = Router::new()
        .route("/healthz", get(|| async { "HEALTHY" }))
        .route("/which", get(|| async { "BACKUP" }))
        .route("/.well-known/acme-challenge/tok123", get(|| async { "acme-key-auth-ok" }))
        .route(
            "/big",
            get(move || {
                let b = big_for_up.clone();
                async move {
                    (
                        [(
                            HeaderName::from_static("content-type"),
                            HeaderValue::from_static("text/plain; charset=utf-8"),
                        )],
                        b,
                    )
                }
            }),
        );
    tokio::spawn(async move {
        axum::serve(backup_listener, backup_app).await.unwrap();
    });

    // 3. Temp static files directory
    let tmp_dir = std::env::temp_dir().join(format!(
        "nanowaf_phase1_static_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("index.html"), "<h1>NanoWAF Static OK</h1>").unwrap();
    std::fs::write(tmp_dir.join("hello.txt"), "static-file-body").unwrap();

    // 4. Temp self-signed cert for HTTPS / HTTP/2 ALPN + HSTS test
    let cert_dir = std::env::temp_dir().join(format!(
        "nanowaf_phase1_certs_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let cert_cfg = nanowaf::proxy::sni::generate_self_signed_cert(
        cert_dir.to_str().unwrap(),
        "phase1-h2",
        &["h2.example.com".into(), "localhost".into()],
    )
    .unwrap();

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Block;
    cfg.server.admin_no_auth = true;
    cfg.certs = vec![cert_cfg.clone()];
    cfg.routes = vec![
        RouteConfig {
            id: "site-ws".into(),
            name: "WS Site".into(),
            hosts: vec!["ws.example.com".into()],
            upstream: format!("http://{ws_addr}"),
            upstreams: vec![format!("http://{ws_addr}")],
            websocket_enabled: true,
            ..Default::default()
        },
        RouteConfig {
            id: "site-ha".into(),
            name: "HA & Compress Site".into(),
            hosts: vec!["ha.example.com".into()],
            lb_strategy: LoadBalanceStrategy::ActiveStandby,
            upstream_targets: vec![
                UpstreamTarget {
                    url: format!("http://{primary_addr}"),
                    weight: 1,
                    backup: false,
                    enabled: true,
                },
                UpstreamTarget {
                    url: format!("http://{backup_addr}"),
                    weight: 1,
                    backup: true,
                    enabled: true,
                },
            ],
            health_check: HealthCheckConfig {
                enabled: true,
                path: "/healthz".into(),
                interval_secs: 30,
                timeout_secs: 3,
                rise: 1,
                fall: 1,
                expected_statuses: vec![200],
            },
            gzip_enabled: true,
            brotli_enabled: true,
            compress_min_bytes: 256,
            ..Default::default()
        },
        RouteConfig {
            id: "site-h2".into(),
            name: "H2 HTTPS Site".into(),
            hosts: vec!["h2.example.com".into()],
            upstream: format!("http://{backup_addr}"),
            upstreams: vec![format!("http://{backup_addr}")],
            cert_id: Some(cert_cfg.id.clone()),
            force_https: true,
            hsts_enabled: true,
            hsts_max_age: 63072000,
            hsts_include_subdomains: true,
            http2_enabled: true,
            ..Default::default()
        },
        RouteConfig {
            id: "site-static".into(),
            name: "Static Site".into(),
            site_type: SiteType::Static,
            hosts: vec!["static.example.com".into()],
            static_root: tmp_dir.to_string_lossy().into_owned(),
            spa_fallback: true,
            ..Default::default()
        },
        RouteConfig {
            id: "site-redir".into(),
            name: "Redirect Site".into(),
            site_type: SiteType::Redirect,
            hosts: vec!["old.example.com".into()],
            redirect_url: "https://new.example.com$request_uri".into(),
            redirect_code: 301,
            ..Default::default()
        },
    ];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // A) WebSocket bidirectional tunnel works through NanoWAF
    {
        let mut ws_sock = TcpStream::connect(&proxy_addr).await.unwrap();
        let req = "GET /chat HTTP/1.1\r\nHost: ws.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws_sock.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = [0u8; 512];
        let n = ws_sock.read(&mut resp_buf).await.unwrap();
        let head = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(head.contains("101 Switching Protocols"), "WS handshake failed: {head}");
        ws_sock.write_all(b"PING_NANOWAF_WS").await.unwrap();
        let mut echo = [0u8; 64];
        let m = ws_sock.read(&mut echo).await.unwrap();
        assert_eq!(&echo[..m], b"PING_NANOWAF_WS");
    }

    // A2) WAF still blocks SQLi inside a WebSocket upgrade request BEFORE tunnel opens!
    {
        let (st_ws_sqli, _, _) = send_http_full(
            &proxy_addr,
            "GET",
            "/chat?room=1'%20OR%201=1--",
            &[
                ("host", "ws.example.com"),
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ("sec-websocket-version", "13"),
            ],
            "",
        )
        .await;
        assert_eq!(st_ws_sqli, 403, "Malicious WS upgrade must be blocked by WAF");
    }

    // B) Active Health Check detects primary 500 and fails over seamlessly to Backup!
    {
        let ha_route = core
            .get_config()
            .routes
            .into_iter()
            .find(|r| r.id == "site-ha")
            .unwrap();
        core.upstreams.probe_route_now(&ha_route).await;

        let (st_ha, _, body_ha) = send_http_full(
            &proxy_addr,
            "GET",
            "/which",
            &[("host", "ha.example.com")],
            "",
        )
        .await;
        assert_eq!(st_ha, 200);
        assert_eq!(String::from_utf8_lossy(&body_ha), "BACKUP");
    }

    // C) Brotli & Gzip response compression
    {
        let (st_br, hdrs_br, body_br) = send_http_full(
            &proxy_addr,
            "GET",
            "/big",
            &[
                ("host", "ha.example.com"),
                ("accept-encoding", "gzip, deflate, br"),
            ],
            "",
        )
        .await;
        assert_eq!(st_br, 200);
        assert!(
            hdrs_br.iter().any(|(k, v)| k == "content-encoding" && v == "br"),
            "Expected br content-encoding, got {hdrs_br:?}"
        );
        let mut decomp = Vec::new();
        brotli::Decompressor::new(body_br.as_slice(), 4096)
            .read_to_end(&mut decomp)
            .unwrap();
        assert_eq!(String::from_utf8(decomp).unwrap(), big_text);

        let (st_gz, hdrs_gz, body_gz) = send_http_full(
            &proxy_addr,
            "GET",
            "/big",
            &[("host", "ha.example.com"), ("accept-encoding", "gzip")],
            "",
        )
        .await;
        assert_eq!(st_gz, 200);
        assert!(
            hdrs_gz
                .iter()
                .any(|(k, v)| k == "content-encoding" && v == "gzip"),
            "Expected gzip content-encoding, got {hdrs_gz:?}"
        );
        let mut gz_out = String::new();
        GzDecoder::new(body_gz.as_slice())
            .read_to_string(&mut gz_out)
            .unwrap();
        assert_eq!(gz_out, big_text);
    }

    // D) Force HTTP -> HTTPS redirect (308), skipping ACME HTTP-01 challenge path
    {
        let (st_r, hdrs_r, _) = send_http_full(
            &proxy_addr,
            "GET",
            "/dashboard?tab=1",
            &[("host", "h2.example.com")],
            "",
        )
        .await;
        assert_eq!(st_r, 308);
        let loc = hdrs_r
            .iter()
            .find(|(k, _)| k == "location")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert_eq!(loc, "https://h2.example.com/dashboard?tab=1");

        let (st_acme, _, body_acme) = send_http_full(
            &proxy_addr,
            "GET",
            "/.well-known/acme-challenge/tok123",
            &[("host", "h2.example.com")],
            "",
        )
        .await;
        assert_eq!(st_acme, 200);
        assert_eq!(String::from_utf8_lossy(&body_acme), "acme-key-auth-ok");
    }

    // E) Real HTTP/2 over TLS (ALPN `h2`) + HSTS header!
    {
        #[derive(Debug)]
        struct NoVerify;
        impl tokio_rustls::rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
                _: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
                _: &tokio_rustls::rustls::pki_types::ServerName<'_>,
                _: &[u8],
                _: tokio_rustls::rustls::pki_types::UnixTime,
            ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error> {
                Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
                _: &tokio_rustls::rustls::DigitallySignedStruct,
            ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error> {
                Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
                _: &tokio_rustls::rustls::DigitallySignedStruct,
            ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error> {
                Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            #[allow(deprecated)]
            fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
                tokio_rustls::rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        #[allow(deprecated)]
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        #[allow(deprecated)]
        let mut client_tls = tokio_rustls::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));

        let tcp = TcpStream::connect(&proxy_addr).await.unwrap();
        let sni = tokio_rustls::rustls::pki_types::ServerName::try_from("h2.example.com".to_string()).unwrap();
        let tls_stream = connector.connect(sni, tcp).await.unwrap();
        assert_eq!(
            tls_stream.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice()),
            "NanoWAF TLS acceptor must negotiate HTTP/2 ALPN"
        );
        let (mut h2_sender, h2_conn) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(tls_stream),
        )
        .await
        .unwrap();
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let h2_req = Request::builder()
            .method("GET")
            .uri("https://h2.example.com/which")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let h2_resp = h2_sender.send_request(h2_req).await.unwrap();
        assert_eq!(h2_resp.status(), StatusCode::OK);
        assert_eq!(h2_resp.version(), hyper::Version::HTTP_2);
        let hsts = h2_resp
            .headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(hsts, "max-age=63072000; includeSubDomains");
        let h2_body = h2_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&h2_body[..], b"BACKUP");
    }

    // F) Static Site hosting + SPA fallback + traversal rejection
    {
        let (st_idx, _, body_idx) = send_http_full(
            &proxy_addr,
            "GET",
            "/",
            &[("host", "static.example.com")],
            "",
        )
        .await;
        assert_eq!(st_idx, 200);
        assert_eq!(String::from_utf8_lossy(&body_idx), "<h1>NanoWAF Static OK</h1>");

        let (st_spa, _, body_spa) = send_http_full(
            &proxy_addr,
            "GET",
            "/dashboard/analytics",
            &[("host", "static.example.com")],
            "",
        )
        .await;
        assert_eq!(st_spa, 200);
        assert_eq!(String::from_utf8_lossy(&body_spa), "<h1>NanoWAF Static OK</h1>");

        let (st_trav, _, _) = send_http_full(
            &proxy_addr,
            "GET",
            "/../../etc/passwd",
            &[("host", "static.example.com")],
            "",
        )
        .await;
        assert_eq!(st_trav, 403);
    }

    // G) Redirect Site with `$request_uri` substitution
    {
        let (st_rd, hdrs_rd, _) = send_http_full(
            &proxy_addr,
            "GET",
            "/docs/start?lang=zh",
            &[("host", "old.example.com")],
            "",
        )
        .await;
        assert_eq!(st_rd, 301);
        let loc = hdrs_rd
            .iter()
            .find(|(k, _)| k == "location")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert_eq!(loc, "https://new.example.com/docs/start?lang=zh");
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = std::fs::remove_dir_all(&cert_dir);
}

#[tokio::test]
async fn test_phase1_proxy_protocol_and_l4_stream_forwarding() {
    use nanowaf::config::StreamRouteConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Upstream HTTP server for PROXY Protocol test
    let up_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_http_addr = up_http.local_addr().unwrap();
    let app = Router::new().route("/ping", get(|| async { "PONG_PP" }));
    tokio::spawn(async move {
        axum::serve(up_http, app).await.unwrap();
    });

    // 2. Upstream TCP echo server for L4 Stream test
    let up_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_tcp_addr = up_tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up_tcp.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });

    let p_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_http_addr = p_http.local_addr().unwrap().to_string();
    drop(p_http);

    let p_stream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream_port = p_stream.local_addr().unwrap().port();
    let stream_addr = p_stream.local_addr().unwrap().to_string();
    drop(p_stream);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_http_addr.clone();
    cfg.server.proxy_protocol_enabled = true;
    cfg.server.mode = GuardMode::Block;
    cfg.server.ip_denylist = vec!["198.51.100.0/24".into()];
    cfg.routes = vec![RouteConfig {
        id: "pp-site".into(),
        name: "PROXY Proto Site".into(),
        upstream: format!("http://{up_http_addr}"),
        upstreams: vec![format!("http://{up_http_addr}")],
        proxy_protocol: true,
        ..Default::default()
    }];
    cfg.stream_routes = vec![StreamRouteConfig {
        id: "tcp-echo".into(),
        name: "TCP Echo".into(),
        enabled: true,
        listen_port: stream_port,
        upstreams: vec![up_tcp_addr.to_string()],
        proxy_protocol: true,
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // A) PROXY Protocol v1: denylisted real IP `198.51.100.77` is blocked 403!
    {
        let mut s = TcpStream::connect(&proxy_http_addr).await.unwrap();
        s.write_all(
            b"PROXY TCP4 198.51.100.77 10.0.0.1 55555 80\r\nGET /ping HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let resp = String::from_utf8_lossy(&out);
        assert!(resp.contains("403 Forbidden"), "Expected 403 for PROXY denylisted IP, got: {resp}");
    }

    // B) PROXY Protocol v1: clean real IP `203.0.113.5` passes 200!
    {
        let mut s = TcpStream::connect(&proxy_http_addr).await.unwrap();
        s.write_all(
            b"PROXY TCP4 203.0.113.5 10.0.0.1 55556 80\r\nGET /ping HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        let resp = String::from_utf8_lossy(&out);
        assert!(resp.contains("200 OK") && resp.contains("PONG_PP"), "Unexpected resp: {resp}");
    }

    // C) L4 TCP Stream forwarding: clean IP echoes bytes end-to-end
    {
        let mut s = TcpStream::connect(&stream_addr).await.unwrap();
        s.write_all(b"PROXY TCP4 203.0.113.9 10.0.0.1 50001 9000\r\nHELLO_L4_STREAM")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"HELLO_L4_STREAM");
    }

    // D) L4 TCP Stream forwarding: denylisted IP is dropped immediately at TCP edge (0 bytes returned)
    {
        let mut s = TcpStream::connect(&stream_addr).await.unwrap();
        s.write_all(b"PROXY TCP4 198.51.100.88 10.0.0.1 50002 9000\r\nSHOULD_DROP")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "Denylisted IP on L4 stream must be dropped immediately");
    }
}

#[tokio::test]
async fn test_e2e_anti_ai_hardening_evasion_crawlers_telemetry_and_monitor_mode() {
    use nanowaf::config::{ModuleMode, SiteCaptchaConfig};
    use sha2::{Digest, Sha256};

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_app = Router::new()
        .route(
            "/api/orders",
            get({
                let c = Arc::clone(&hits_clone);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.fetch_add(1, Ordering::Relaxed);
                        "REAL_UPSTREAM_ORDERS"
                    }
                }
            }),
        )
        .route(
            "/api/search",
            get({
                let c = Arc::clone(&hits_clone);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.fetch_add(1, Ordering::Relaxed);
                        "REAL_UPSTREAM_SEARCH"
                    }
                }
            }),
        )
        .route(
            "/protected",
            get({
                let c = Arc::clone(&hits_clone);
                move || {
                    let c = Arc::clone(&c);
                    async move {
                        c.fetch_add(1, Ordering::Relaxed);
                        "REAL_PROTECTED_PAGE"
                    }
                }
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
    cfg.routes = vec![
        RouteConfig {
            id: "site-main".into(),
            name: "main".into(),
            hosts: vec!["main.example.test".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{upstream_addr}"),
            upstreams: vec![format!("http://{upstream_addr}")],
            ..Default::default()
        },
        RouteConfig {
            id: "site-cap".into(),
            name: "cap".into(),
            hosts: vec!["cap.example.test".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{upstream_addr}"),
            upstreams: vec![format!("http://{upstream_addr}")],
            captcha: SiteCaptchaConfig {
                enabled: true,
                difficulty: 6,
                ttl_secs: 600,
                paths: vec!["/protected".into()],
                verify_browser_telemetry: true,
                require_browser_telemetry: true,
                ..Default::default()
            },
            ..Default::default()
        },
    ];

    let core = NanoWafCore::new(cfg);
    let proxy_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(proxy_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Same-IP header/UA rotation CANNOT bypass mutation loop or quarantine!
    let evader_ip = "198.51.100.201";
    let _ = send_http(
        &proxy_addr,
        "GET",
        "/api/search?q=1'%20OR%201=1--",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", evader_ip),
            ("user-agent", "RotAgent/1.0"),
            ("x-h1", "a"),
        ],
        "",
    )
    .await;
    let _ = send_http(
        &proxy_addr,
        "GET",
        "/api/search?q=1%20UNION%20SELECT%201,2--",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", evader_ip),
            ("user-agent", "RotAgent/2.0"),
            ("x-h2", "b"),
        ],
        "",
    )
    .await;
    let (st_mut3, body_mut3, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/search?q=1'/**/AND/**/SLEEP(5)%23",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", evader_ip),
            ("user-agent", "RotAgent/3.0"),
            ("x-h3", "c"),
        ],
        "",
    )
    .await;
    assert_eq!(st_mut3, 429, "3rd rotated-header mutation must deceive/quarantine: {body_mut3}");

    // Follow-up clean request from SAME IP with yet another UA/header must STILL be quarantined (429)
    let (st_esc, _, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", evader_ip),
            ("user-agent", "BrandNewBrowser/99.0"),
            ("x-escape-try", "1"),
        ],
        "",
    )
    .await;
    assert_eq!(st_esc, 429, "Header/UA rotation on same IP must NOT escape quarantine");

    // 2. Known AI crawler (GPTBot) obeys `ai_crawler_action`:
    // (a) default "deceive" -> realistic orders sinkhole without hitting upstream!
    let hits_before_ai = upstream_hits.load(Ordering::Relaxed);
    let (st_gpt_dec, _, body_gpt_dec) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", "203.0.113.10"),
            ("user-agent", "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"),
        ],
        "",
    )
    .await;
    assert_eq!(st_gpt_dec, 200);
    let gpt_body_s = String::from_utf8_lossy(&body_gpt_dec);
    assert!(
        gpt_body_s.contains("ORD-") && !gpt_body_s.contains("REAL_UPSTREAM_ORDERS"),
        "GPTBot in deceive mode must receive realistic orders sinkhole, got: {gpt_body_s}"
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_ai);

    // (b) "block" -> 403
    core.config.write().l2_agent.ai_crawler_action = "block".into();
    let (st_gpt_blk, _, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", "203.0.113.11"),
            ("user-agent", "ClaudeBot/1.0"),
        ],
        "",
    )
    .await;
    assert_eq!(st_gpt_blk, 403);

    // (c) "monitor" -> clean ClaudeBot reaches upstream 200, BUT SQLi from ClaudeBot is STILL blocked!
    core.config.write().l2_agent.ai_crawler_action = "monitor".into();
    let (st_gpt_mon, body_gpt_mon, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", "203.0.113.12"),
            ("user-agent", "ClaudeBot/1.0"),
        ],
        "",
    )
    .await;
    assert_eq!(st_gpt_mon, 200);
    assert_eq!(body_gpt_mon, "REAL_UPSTREAM_ORDERS");

    let (st_gpt_sqli, _, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/search?q=1'%20UNION%20SELECT%201,2--",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", "203.0.113.12"),
            ("user-agent", "ClaudeBot/1.0"),
        ],
        "",
    )
    .await;
    assert_eq!(st_gpt_sqli, 403, "Monitor AI crawler policy must NEVER disable L1 SQLi blocking");

    // 3. `policy_modules.anti_ai_scanner = Monitor` properly maps `automation_agent` & `ai_crawler` to Monitor!
    core.config.write().l2_agent.ai_crawler_action = "block".into();
    core.config.write().policy_modules.anti_ai_scanner = ModuleMode::Monitor;
    let (st_mon_ua, body_mon_ua, _) = send_http(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("host", "main.example.test"),
            ("x-forwarded-for", "203.0.113.13"),
            ("user-agent", "Browser-Use/0.1"),
        ],
        "",
    )
    .await;
    assert_eq!(st_mon_ua, 200, "anti_ai_scanner=Monitor must allow Browser-Use UA while logging");
    assert_eq!(body_mon_ua, "REAL_UPSTREAM_ORDERS");
    core.config.write().policy_modules.anti_ai_scanner = ModuleMode::Default;

    // 4. PoW CAPTCHA Browser Telemetry Enforcement:
    let cap_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0.0.0";
    let (st_ch, _, body_ch) = send_http_full(
        &proxy_addr,
        "GET",
        "/protected",
        &[
            ("host", "cap.example.test"),
            ("accept", "text/html"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "203.0.113.20"),
        ],
        "",
    )
    .await;
    assert_eq!(st_ch, 403);
    let ch_html = String::from_utf8_lossy(&body_ch);
    assert!(ch_html.contains("collectTelemetry") && ch_html.contains("Challenge v2"));
    let nonce = extract_js_const(&ch_html, "NONCE");
    let ticket = extract_js_const(&ch_html, "TICKET");

    let mut sol = 0u64;
    loop {
        let mut h = Sha256::new();
        h.update(nonce.as_bytes());
        h.update(b":");
        h.update(sol.to_string().as_bytes());
        if has_leading_zero_bits(&h.finalize(), 6) {
            break;
        }
        sol += 1;
    }

    // (a) Missing telemetry when require_browser_telemetry=true -> rejected 403
    let (st_no_tel, _, body_no_tel) = send_http_full(
        &proxy_addr,
        "POST",
        CHALLENGE_VERIFY_PATH,
        &[
            ("host", "cap.example.test"),
            ("content-type", "application/json"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "203.0.113.20"),
        ],
        &serde_json::json!({
            "ticket": ticket,
            "solution": sol.to_string(),
            "redirect": "/protected"
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_no_tel, 403);
    assert!(String::from_utf8_lossy(&body_no_tel).contains("missing_browser_telemetry"));

    // (b) Headless Playwright telemetry (webdriver=true) -> rejected 403 browser_automation_detected
    let (st_bot_tel, _, body_bot_tel) = send_http_full(
        &proxy_addr,
        "POST",
        CHALLENGE_VERIFY_PATH,
        &[
            ("host", "cap.example.test"),
            ("content-type", "application/json"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "203.0.113.20"),
        ],
        &serde_json::json!({
            "ticket": ticket,
            "solution": sol.to_string(),
            "redirect": "/protected",
            "telemetry": {
                "webdriver": true,
                "trusted_click": true,
                "pointer_events": 4,
                "dwell_ms": 500
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_bot_tel, 403);
    assert!(String::from_utf8_lossy(&body_bot_tel).contains("browser_automation_detected"));

    // (c) Real human telemetry -> passes 200 and issues cookie!
    let (st_hum_tel, hdrs_hum_tel, _) = send_http_full(
        &proxy_addr,
        "POST",
        CHALLENGE_VERIFY_PATH,
        &[
            ("host", "cap.example.test"),
            ("content-type", "application/json"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "203.0.113.20"),
        ],
        &serde_json::json!({
            "ticket": ticket,
            "solution": sol.to_string(),
            "redirect": "/protected",
            "telemetry": {
                "webdriver": false,
                "automation_flags": 0,
                "headless_viewport": false,
                "screen_zero": false,
                "chrome_incoherent": false,
                "languages_empty": false,
                "trusted_click": true,
                "pointer_events": 12,
                "click_coords_nonzero": true,
                "dwell_ms": 720,
                "solve_ms": 15,
                "plugins_count": 5
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_hum_tel, 200);
    let cap_cookie = extract_set_cookie_pair(&hdrs_hum_tel, CAPTCHA_COOKIE_NAME);
    assert!(!cap_cookie.is_empty());

    // (d) Replaying the already-redeemed challenge ticket is rejected with `ticket_replayed`
    let (st_replay, _, body_replay) = send_http_full(
        &proxy_addr,
        "POST",
        CHALLENGE_VERIFY_PATH,
        &[
            ("host", "cap.example.test"),
            ("content-type", "application/json"),
            ("user-agent", cap_ua),
            ("x-forwarded-for", "203.0.113.20"),
        ],
        &serde_json::json!({
            "ticket": ticket,
            "solution": sol.to_string(),
            "redirect": "/protected",
            "telemetry": {
                "webdriver": false,
                "trusted_click": true,
                "pointer_events": 12,
                "click_coords_nonzero": true,
                "dwell_ms": 720
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_replay, 403);
    assert!(String::from_utf8_lossy(&body_replay).contains("ticket_replayed"));
}

#[tokio::test]
async fn test_phases_2_to_6_complete_safeline_replacement_e2e() {
    use axum::routing::get;
    use axum::Router;
    use nanowaf::admin::rbac::totp_code_for_time;
    use nanowaf::admin::run_admin_server;
    use nanowaf::config::{
        CcAction, CcRule, CustomRule, GuardMode, RouteConfig, RuleCondition, SiteDynamicConfig,
        SiteTamperConfig, TamperBaseline,
    };
    use nanowaf::geo::GeoInfo;
    use nanowaf::proxy::vip::sha256_hex;

    // 1. Start mock upstream returning 200 HTML, 404 errors, and leaked response body
    let upstream_app = Router::new()
        .route(
            "/index.html",
            get(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
                    "<html><body><h1>Clean Page</h1></body></html>",
                )
            }),
        )
        .route(
            "/secret-leak",
            get(|| async {
                (
                    [(axum::http::header::CONTENT_TYPE, "text/plain")],
                    "INTERNAL_SECRET_CANARY_TOKEN_9988",
                )
            }),
        )
        .route(
            "/missing",
            get(|| async { (axum::http::StatusCode::NOT_FOUND, "not found") }),
        );
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(up_listener, upstream_app).await.unwrap();
    });

    let proxy_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let admin_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    let admin_addr = format!("127.0.0.1:{admin_port}");

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.admin_listen = admin_addr.clone();
    cfg.server.mode = GuardMode::Block;
    cfg.server.admin_no_auth = false;
    cfg.server.admin_password_hash = Some(nanowaf::config::hash_password("master-pass-123"));
    cfg.l2_agent.enabled = false;
    cfg.cluster.role = "master".to_string();
    cfg.cluster.pairing_token = "cluster-e2e-secret-token".to_string();

    let clean_html = "<html><body><h1>Expected Baseline</h1></body></html>";
    let mut route = RouteConfig::default();
    route.id = "site-e2e".into();
    route.name = "site-e2e".into();
    route.hosts = vec!["e2e.local".into()];
    route.upstream = format!("http://{up_addr}");
    route.upstreams = vec![format!("http://{up_addr}")];
    route.force_https = false;
    route.dynamic_protect = SiteDynamicConfig {
        enabled: false,
        watermark_enabled: true,
        watermark_text: "CONFIDENTIAL {{site}} {{client_ip}}".into(),
        ..SiteDynamicConfig::default()
    };
    route.tamper = SiteTamperConfig {
        enabled: true,
        auto_restore: false,
        alert_only: true,
        check_interval_secs: 0,
        paths: vec!["/index.html".into()],
        baselines: vec![TamperBaseline {
            path: "/index.html".into(),
            sha256: sha256_hex(clean_html.as_bytes()),
            content_type: "text/html; charset=utf-8".into(),
            snapshot_body: clean_html.into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        }],
    };
    cfg.routes = vec![route];

    // Phase 4 rules: GeoIP block for "KP", Response-body block for secret canary, Session-cookie CC & Error-rate 404 CC
    cfg.custom_rules = vec![
        CustomRule {
            id: "r-geo".into(),
            name: "Block Geo KP".into(),
            priority: 10,
            conditions: vec![RuleCondition {
                key: "geo".into(),
                op: "eq".into(),
                value: "KP".into(),
                header_name: None,
            }],
            action: "block".into(),
            ..CustomRule::default()
        },
        CustomRule {
            id: "r-resp-leak".into(),
            name: "Block Secret Response".into(),
            priority: 20,
            phase: "response".into(),
            conditions: vec![RuleCondition {
                key: "resp_body".into(),
                op: "contains".into(),
                value: "INTERNAL_SECRET_CANARY_TOKEN_9988".into(),
                header_name: None,
            }],
            action: "block".into(),
            ..CustomRule::default()
        },
    ];
    cfg.cc_rules = vec![CcRule {
        id: "cc-404-e2e".into(),
        name: "404 Burst".into(),
        path_prefix: "/missing".into(),
        rule_type: "error_rate".into(),
        error_status_codes: vec![404],
        block_scope: "matched_url".into(),
        window_secs: 60,
        max_requests: 2,
        action: CcAction::Block,
        ban_secs: 120,
        ..CcRule::default()
    }];

    let core = NanoWafCore::new(cfg);
    // Register GeoIP override for 198.51.100.77 -> KP / AS64512
    core.geo.add_override(
        "198.51.100.77/32".into(),
        GeoInfo {
            country_code: Some("KP".into()),
            country_name: Some("DemoGeo".into()),
            asn: Some(64512),
            asn_org: Some("DemoASN".into()),
            ..GeoInfo::default()
        },
    );
    // Register ACME HTTP-01 edge validation token (Phase 3)
    core.acme_challenges
        .insert("tok-e2e-xyz".into(), "tok-e2e-xyz.thumbprint-ok".into());

    let p_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(p_core).await;
    });
    let a_core = core.clone();
    tokio::spawn(async move {
        let _ = run_admin_server(a_core).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // --- Phase 3 E2E: ACME HTTP-01 edge responder ---
    let (st_acme, _, body_acme) = send_http_full(
        &proxy_addr,
        "GET",
        "/.well-known/acme-challenge/tok-e2e-xyz",
        &[("host", "e2e.local")],
        "",
    )
    .await;
    assert_eq!(st_acme, 200);
    assert_eq!(String::from_utf8_lossy(&body_acme), "tok-e2e-xyz.thumbprint-ok");

    // --- Phase 4 E2E: GeoIP custom rule block ---
    let (st_geo, _, body_geo) = send_http_full(
        &proxy_addr,
        "GET",
        "/index.html",
        &[("host", "e2e.local"), ("x-forwarded-for", "198.51.100.77")],
        "",
    )
    .await;
    assert_eq!(st_geo, 403);
    assert!(String::from_utf8_lossy(&body_geo).contains("CUSTOM-r-geo"));

    // --- Phase 4 E2E: Response-body custom rule block ---
    let (st_resp_blk, _, body_resp_blk) = send_http_full(
        &proxy_addr,
        "GET",
        "/secret-leak",
        &[("host", "e2e.local"), ("x-forwarded-for", "198.51.100.10")],
        "",
    )
    .await;
    assert_eq!(st_resp_blk, 403);
    assert!(String::from_utf8_lossy(&body_resp_blk).contains("CUSTOM-r-resp-leak"));

    // --- Phase 4 E2E: Error-rate 404 CC limiting ---
    for _ in 0..3 {
        let (st_m, _, _) = send_http_full(
            &proxy_addr,
            "GET",
            "/missing",
            &[("host", "e2e.local"), ("x-forwarded-for", "198.51.100.88")],
            "",
        )
        .await;
        assert_eq!(st_m, 404);
    }
    let (st_m_banned, _, body_m_banned) = send_http_full(
        &proxy_addr,
        "GET",
        "/missing",
        &[("host", "e2e.local"), ("x-forwarded-for", "198.51.100.88")],
        "",
    )
    .await;
    assert_eq!(st_m_banned, 429);
    assert!(String::from_utf8_lossy(&body_m_banned).contains("GATE-CC-BLOCK"));

    // --- Phase 5 E2E: Dynamic SVG watermark + Tamper passive observation ---
    let (st_wm, _, body_wm) = send_http_full(
        &proxy_addr,
        "GET",
        "/index.html",
        &[("host", "e2e.local"), ("x-forwarded-for", "198.51.100.11")],
        "",
    )
    .await;
    assert_eq!(st_wm, 200);
    let html_wm = String::from_utf8_lossy(&body_wm);
    assert!(html_wm.contains("data:image/svg+xml;base64,"), "Expected dynamic SVG watermark in HTML");

    // --- Phase 6 & 2 Admin API E2E: Login as super_admin, RBAC read_only 403, TOTP 2FA, Tamper Diff, Replay, AI Analyze, MCP, Open Detect, Cluster Sync ---
    let (st_login, hdrs_login, _) = send_http_full(
        &admin_addr,
        "POST",
        "/api/auth/login",
        &[("content-type", "application/json")],
        r#"{"username":"admin","password":"master-pass-123"}"#,
    )
    .await;
    assert_eq!(st_login, 200);
    let admin_ck = extract_set_cookie_pair(&hdrs_login, "nanowaf_admin");

    // Create a read_only RBAC user + enable TOTP 2FA on them
    let (st_cu, _, body_cu) = send_http_full(
        &admin_addr,
        "POST",
        "/api/console/users",
        &[("content-type", "application/json"), ("cookie", &admin_ck)],
        r#"{"username":"viewer","password":"viewer-pass-123","role":"read_only"}"#,
    )
    .await;
    assert_eq!(st_cu, 201);
    let viewer_id = serde_json::from_slice::<serde_json::Value>(&body_cu).unwrap()["user"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_ts, _, body_ts) = send_http_full(
        &admin_addr,
        "POST",
        &format!("/api/console/users/{viewer_id}/totp/setup"),
        &[("cookie", &admin_ck)],
        "",
    )
    .await;
    assert_eq!(st_ts, 200);
    let totp_secret = serde_json::from_slice::<serde_json::Value>(&body_ts).unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    let now_u = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let totp_code = totp_code_for_time(&totp_secret, now_u).unwrap();
    let (st_tv, _, _) = send_http_full(
        &admin_addr,
        "POST",
        &format!("/api/console/users/{viewer_id}/totp/verify"),
        &[("content-type", "application/json"), ("cookie", &admin_ck)],
        &serde_json::json!({ "code": totp_code }).to_string(),
    )
    .await;
    assert_eq!(st_tv, 200);

    // Viewer login without TOTP fails 401 require_totp; with TOTP succeeds!
    let (st_v_nototp, _, body_v_nototp) = send_http_full(
        &admin_addr,
        "POST",
        "/api/auth/login",
        &[("content-type", "application/json")],
        r#"{"username":"viewer","password":"viewer-pass-123"}"#,
    )
    .await;
    assert_eq!(st_v_nototp, 401);
    assert!(String::from_utf8_lossy(&body_v_nototp).contains("require_totp"));

    let (st_v_ok, hdrs_v_ok, _) = send_http_full(
        &admin_addr,
        "POST",
        "/api/auth/login",
        &[("content-type", "application/json")],
        &serde_json::json!({
            "username": "viewer",
            "password": "viewer-pass-123",
            "totp_code": totp_code
        })
        .to_string(),
    )
    .await;
    assert_eq!(st_v_ok, 200);
    let viewer_ck = extract_set_cookie_pair(&hdrs_v_ok, "nanowaf_admin");

    // RBAC check: read_only can GET /api/sites (200) but POST /api/rules is denied (403)!
    let (st_v_get, _, _) = send_http_full(&admin_addr, "GET", "/api/sites", &[("cookie", &viewer_ck)], "").await;
    assert_eq!(st_v_get, 200);
    let (st_v_mut, _, _) = send_http_full(
        &admin_addr,
        "POST",
        "/api/rules",
        &[("content-type", "application/json"), ("cookie", &viewer_ck)],
        r#"{"name":"forbidden","pattern":"/x","action":"block"}"#,
    )
    .await;
    assert_eq!(st_v_mut, 403);

    // Phase 5 E2E: Tamper diff returns tampered=true with line diff
    let (st_td, _, body_td) = send_http_full(
        &admin_addr,
        "GET",
        "/api/sites/site-e2e/tamper/diff?path=/index.html",
        &[("cookie", &admin_ck)],
        "",
    )
    .await;
    assert_eq!(st_td, 200);
    let td_json: serde_json::Value = serde_json::from_slice(&body_td).unwrap();
    assert_eq!(td_json["tampered"], true);
    assert!(!td_json["diff"].as_array().unwrap().is_empty());

    // Phase 2 + 5 + 6 E2E: Flush SQLite, verify CSV export, Audit logs, Access logs, Replay & AI analysis
    core.storage.flush();
    let (st_csv, _, body_csv) = send_http_full(
        &admin_addr,
        "GET",
        "/api/events/export?format=csv",
        &[("cookie", &admin_ck)],
        "",
    )
    .await;
    assert_eq!(st_csv, 200);
    assert!(String::from_utf8_lossy(&body_csv).contains("timestamp,request_id,client_ip,country,asn"));

    let (st_aud, _, body_aud) = send_http_full(
        &admin_addr,
        "GET",
        "/api/logs/audit",
        &[("cookie", &admin_ck)],
        "",
    )
    .await;
    assert_eq!(st_aud, 200);
    assert!(serde_json::from_slice::<serde_json::Value>(&body_aud).unwrap()["total"].as_u64().unwrap() >= 1);

    let (st_ev, _, body_ev) = send_http_full(&admin_addr, "GET", "/api/events?page=1&page_size=5", &[("cookie", &admin_ck)], "").await;
    assert_eq!(st_ev, 200);
    let first_ev_id = serde_json::from_slice::<serde_json::Value>(&body_ev).unwrap()["items"][0]["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st_rep, _, body_rep) = send_http_full(
        &admin_addr,
        "POST",
        &format!("/api/events/{first_ev_id}/replay"),
        &[("cookie", &admin_ck)],
        "",
    )
    .await;
    assert_eq!(st_rep, 200);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&body_rep).unwrap()["ok"], true);

    let (st_ai, _, body_ai) = send_http_full(
        &admin_addr,
        "POST",
        &format!("/api/events/{first_ev_id}/ai-analyze"),
        &[("cookie", &admin_ck)],
        "",
    )
    .await;
    assert_eq!(st_ai, 200);
    assert!(!serde_json::from_slice::<serde_json::Value>(&body_ai).unwrap()["analysis"]["summary"].as_str().unwrap().is_empty());

    // Phase 6 E2E: Open Bypass Detection API + HTTP MCP JSON-RPC + Live Master->Slave Cluster Sync!
    let (st_open, _, body_open) = send_http_full(
        &admin_addr,
        "POST",
        "/api/open/detect",
        &[("content-type", "application/json"), ("cookie", &admin_ck)],
        r#"{"method":"GET","path":"/search","query":"q=1' UNION SELECT 1,2--","client_ip":"198.51.100.2"}"#,
    )
    .await;
    assert_eq!(st_open, 200);
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&body_open).unwrap()["allow"], false);

    let (st_mcp, _, body_mcp) = send_http_full(
        &admin_addr,
        "POST",
        "/api/mcp",
        &[("content-type", "application/json"), ("cookie", &admin_ck)],
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(st_mcp, 200);
    assert!(serde_json::from_slice::<serde_json::Value>(&body_mcp).unwrap()["result"]["tools"].as_array().unwrap().len() >= 6);

    // Live Slave node pulls HMAC-signed snapshot directly from running Master HTTP server!
    let mut slave_cfg = AppConfig::default();
    slave_cfg.cluster.role = "slave".to_string();
    slave_cfg.cluster.node_name = "slave-e2e-1".to_string();
    slave_cfg.cluster.master_url = format!("http://{admin_addr}");
    slave_cfg.cluster.pairing_token = "cluster-e2e-secret-token".to_string();
    let slave_core = NanoWafCore::new(slave_cfg);
    let applied = nanowaf::cluster::pull_once_from_master(&slave_core)
        .await
        .expect("slave cluster sync should succeed");
    assert!(applied);
    assert!(slave_core
        .get_config()
        .custom_rules
        .iter()
        .any(|r| r.id == "r-geo"));
    assert_eq!(core.cluster.list_slaves().len(), 1);
    assert_eq!(core.cluster.list_slaves()[0].node_name, "slave-e2e-1");
}

#[tokio::test]
async fn test_e2e_nat_safe_session_only_mode_never_bans_shared_ip() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upstream_app = Router::new().route(
        "/api/orders",
        get({
            let c = Arc::clone(&hits_clone);
            move || {
                let c = Arc::clone(&c);
                async move {
                    c.fetch_add(1, Ordering::Relaxed);
                    "REAL_ORDERS_DATA"
                }
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_app).await.unwrap();
    });

    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap().to_string();
    drop(proxy_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap().to_string();
    drop(admin_probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.admin_listen = admin_addr.clone();
    cfg.server.admin_no_auth = true;
    cfg.server.mode = GuardMode::Deceive;
    cfg.l2_agent.tarpit_base_ms = 20;
    cfg.l2_agent.tarpit_max_ms = 50;
    cfg.routes = vec![RouteConfig {
        id: "site-nat".into(),
        name: "nat-app".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        upstreams: vec![format!("http://{upstream_addr}")],
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    install_e2e_honeypot_plugins(&core);
    let p_core = core.clone();
    let a_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(p_core).await;
    });
    tokio::spawn(async move {
        let _ = nanowaf::admin::run_admin_server(a_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Switch via Admin API to: auto_ban_enabled=false (NO IP bans!) + ban_scope="session_only" + sinkhole_enabled=true
    let (st_pol, _, body_pol) = send_http_full(
        &admin_addr,
        "PUT",
        "/api/bans/policy",
        &[("content-type", "application/json")],
        r#"{"auto_ban_enabled":false,"ban_scope":"session_only","sinkhole_enabled":true}"#,
    )
    .await;
    assert_eq!(st_pol, 200);
    let pol_json: serde_json::Value = serde_json::from_slice(&body_pol).unwrap();
    assert_eq!(pol_json["policy"]["ban_scope"], "session_only");
    assert_eq!(pol_json["policy"]["auto_ban_enabled"], false);
    assert_eq!(pol_json["policy"]["sinkhole_enabled"], true);

    let shared_nat_ip = "203.0.113.77";

    // 1. AI Agent behind shared NAT IP hits decoy OpenAPI trap -> receives signed canary token and enters session-only Sinkhole!
    let (st_trap, _, body_trap) = send_http_full(
        &proxy_addr,
        "GET",
        "/.well-known/internal-openapi.yaml",
        &[
            ("x-forwarded-for", shared_nat_ip),
            ("user-agent", "ReconAI/1.0"),
            ("cookie", "sessionid=ai_bot_session_token_abc123"),
        ],
        "",
    )
    .await;
    assert_eq!(st_trap, 200);
    let trap_str = String::from_utf8_lossy(&body_trap);
    let key_pos = trap_str.find("ops_nw_").expect("canary token in trap") + "ops_".len();
    let canary_tok = &trap_str[key_pos..key_pos + 30];

    // 2. Same AI Agent requests real `/api/orders` -> trapped in Silent Sinkhole (0 upstream hits!)
    let hits_before = upstream_hits.load(Ordering::Relaxed);
    let (st_ai_same, _, body_ai_same) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("x-forwarded-for", shared_nat_ip),
            ("user-agent", "ReconAI/1.0"),
            ("cookie", "sessionid=ai_bot_session_token_abc123"),
        ],
        "",
    )
    .await;
    assert_eq!(st_ai_same, 200);
    let ai_same_s = String::from_utf8_lossy(&body_ai_same);
    assert!(ai_same_s.contains("ORD-") && !ai_same_s.contains("REAL_ORDERS_DATA"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before);

    // 3. Same AI Agent rotates to a BRAND-NEW residential proxy IP carrying ONLY the canary token -> STILL trapped in Sinkhole!
    let proxy_ip_2 = "198.51.100.88";
    let (st_ai_rot, _, body_ai_rot) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("x-forwarded-for", proxy_ip_2),
            ("user-agent", "RotatedProxyAgent/2.0"),
            ("x-internal-key", &format!("ops_{canary_tok}")),
        ],
        "",
    )
    .await;
    assert_eq!(st_ai_rot, 200);
    let ai_rot_s = String::from_utf8_lossy(&body_ai_rot);
    assert!(ai_rot_s.contains("ORD-") && !ai_rot_s.contains("REAL_ORDERS_DATA"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before);

    // 4. Innocent human colleague on the EXACT SAME NAT IP (`203.0.113.77`) reaches real upstream 200 OK!
    let (st_human1, _, body_human1) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("x-forwarded-for", shared_nat_ip),
            ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0.0.0"),
            ("accept-language", "en-US,en;q=0.9"),
            ("cookie", "sessionid=legit_human_session_xyz987"),
        ],
        "",
    )
    .await;
    assert_eq!(st_human1, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_human1),
        "REAL_ORDERS_DATA",
        "Innocent human behind same NAT IP must NEVER be sinkholed in session_only mode!"
    );

    // 5. Innocent human on the rotated IP (`198.51.100.88`) WITHOUT the canary token ALSO reaches real upstream 200 OK!
    let (st_human2, _, body_human2) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/orders",
        &[
            ("x-forwarded-for", proxy_ip_2),
            ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0.0.0"),
            ("accept-language", "en-US,en;q=0.9"),
        ],
        "",
    )
    .await;
    assert_eq!(st_human2, 200);
    assert_eq!(
        String::from_utf8_lossy(&body_human2),
        "REAL_ORDERS_DATA",
        "Innocent user on rotated proxy IP without canary token must NOT be sinkholed!"
    );
}

#[tokio::test]
async fn test_e2e_stealth_anti_ai_pentest_zero_tell_mirror_sinkhole_and_differential_probes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let upstream_hits_srv = upstream_hits.clone();

    // Realistic JSON API upstream (Express/Nginx style) with its own envelope, real 404, 400 & robots.txt
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let hits = upstream_hits_srv.clone();
            async move {
                hits.fetch_add(1, Ordering::Relaxed);
                let p = uri.path().to_string();
                if p == "/api/v1/orders" {
                    let body = r#"{"code":0,"msg":"success","data":{"items":[{"orderId":"ORD-SECRET-101","customerEmail":"ceo@corp.internal","amount":9800}],"total":1},"trace_id":"up-trace-001"}"#;
                    axum::http::Response::builder()
                        .status(200)
                        .header("server", "nginx/1.24.0")
                        .header("x-trace-id", "up-trace-001")
                        .header("content-type", "application/json; charset=utf-8")
                        .body(axum::body::Body::from(body))
                        .unwrap()
                } else if p == "/robots.txt" {
                    axum::http::Response::builder()
                        .status(200)
                        .header("server", "nginx/1.24.0")
                        .header("content-type", "text/plain; charset=utf-8")
                        .body(axum::body::Body::from("User-agent: *\nDisallow: /admin\n"))
                        .unwrap()
                } else if p == "/api/v1/bad-param" {
                    let body = r#"{"code":400,"msg":"Invalid parameter format","trace_id":"up-400"}"#;
                    axum::http::Response::builder()
                        .status(400)
                        .header("server", "nginx/1.24.0")
                        .header("x-trace-id", "up-400")
                        .header("content-type", "application/json; charset=utf-8")
                        .body(axum::body::Body::from(body))
                        .unwrap()
                } else {
                    let body = format!(
                        r#"{{"code":404,"msg":"Route {} not found","trace_id":"up-404"}}"#,
                        p
                    );
                    axum::http::Response::builder()
                        .status(404)
                        .header("server", "nginx/1.24.0")
                        .header("x-trace-id", "up-404")
                        .header("content-type", "application/json; charset=utf-8")
                        .body(axum::body::Body::from(body))
                        .unwrap()
                }
            }
        });
        let _ = axum::serve(up_listener, app).await;
    });

    let proxy_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let admin_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");
    let admin_addr = format!("127.0.0.1:{admin_port}");

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.admin_listen = admin_addr.clone();
    cfg.server.admin_no_auth = true;
    cfg.server.mode = GuardMode::Deceive;
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
    cfg.routes = vec![nanowaf::config::RouteConfig {
        id: "site-stealth".into(),
        name: "stealth-shop".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        upstreams: vec![format!("http://{upstream_addr}")],
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    install_e2e_honeypot_plugins(&core);
    let p_core = core.clone();
    let a_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(p_core).await;
    });
    tokio::spawn(async move {
        let _ = nanowaf::admin::run_admin_server(a_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 0. Enable Stealth Anti-AI Pentest Mode LIVE via Web Console API (`PUT /api/stealth/policy`)
    let (st_put, _, body_put) = send_http_full(
        &admin_addr,
        "PUT",
        "/api/stealth/policy",
        &[("content-type", "application/json")],
        r#"{"enabled":true,"silent_business_null":true,"mirror_sinkhole":true,"stealth_canary":true,"chaos_scanners_only":true,"detect_differential_probes":true}"#,
    )
    .await;
    assert_eq!(st_put, 200);
    let put_j: serde_json::Value = serde_json::from_slice(&body_put).unwrap();
    assert_eq!(put_j["stealth"]["enabled"], true);

    // 1. Clean traffic warms up UpstreamMirror passively (200 JSON, real 404, real 400) with ZERO NanoWAF branding!
    let (st_ok, hdrs_ok, body_ok) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders",
        &[
            ("x-forwarded-for", "198.51.100.11"),
            ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/128.0.0.0"),
            ("accept", "application/json"),
            ("accept-language", "en-US,en;q=0.9"),
        ],
        "",
    )
    .await;
    assert_eq!(st_ok, 200);
    assert!(String::from_utf8_lossy(&body_ok).contains("ORD-SECRET-101"));
    assert!(
        !hdrs_ok.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-protected-by")),
        "Stealth mode must NEVER emit x-protected-by on normal responses: {hdrs_ok:?}"
    );
    assert!(
        !hdrs_ok.iter().any(|(k, _)| k == "server"),
        "Fingerprint stripping must hide real upstream Server header even in Stealth mirror mode: {hdrs_ok:?}"
    );
    assert!(
        hdrs_ok.iter().any(|(k, v)| k == "x-trace-id" && v == "up-trace-001"),
        "Non-fingerprint upstream headers must still be preserved"
    );
    let passive_etag = hdrs_ok
        .iter()
        .find(|(k, _)| k == "etag")
        .map(|(_, v)| v.clone())
        .expect("Stealth canary must emit clean 32-hex ETag when upstream omits ETag");
    assert_eq!(passive_etag.trim_matches('"').len(), 32);

    // Warm up real 404 & real 400 templates
    let (st_404_w, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/baseline-missing",
        &[
            ("x-forwarded-for", "198.51.100.11"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(st_404_w, 404);
    let (st_400_w, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/bad-param",
        &[
            ("x-forwarded-for", "198.51.100.11"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(st_400_w, 400);

    // Verify Admin API reports learned upstream mirror status
    let (st_pol, _, body_pol) = send_http_full(&admin_addr, "GET", "/api/stealth/policy", &[], "").await;
    assert_eq!(st_pol, 200);
    let pol_j: serde_json::Value = serde_json::from_slice(&body_pol).unwrap();
    assert!(pol_j["mirror"]["sites_learned"].as_u64().unwrap_or(0) >= 1);
    assert!(pol_j["mirror"]["templates_404"].as_u64().unwrap_or(0) >= 1);
    assert!(pol_j["mirror"]["envelopes_learned"].as_u64().unwrap_or(0) >= 1);

    // 2. robots.txt for non-scanner AI must NOT inject dynamic `?ref=nw_...` giveaway!
    let (st_rob, _, body_rob) = send_http_full(
        &proxy_addr,
        "GET",
        "/robots.txt",
        &[
            ("x-forwarded-for", "198.51.100.22"),
            ("user-agent", "curl/8.7.1"),
        ],
        "",
    )
    .await;
    assert_eq!(st_rob, 200);
    let rob_s = String::from_utf8_lossy(&body_rob);
    assert!(!rob_s.contains("?ref="), "Stealth mode must not leak dynamic ?ref= in robots.txt: {rob_s}");

    // 3. Chaos Scanners Only split:
    //    (a) AI agent with normal UA probing `/actuator/env` and `/wp-login.php` gets REAL upstream 404 (not 200 honeypot carnival!)
    for cross_stack_path in ["/actuator/env", "/wp-login.php", "/nacos/v1/auth/users"] {
        let (st_cs, hdrs_cs, body_cs) = send_http_full(
            &proxy_addr,
            "GET",
            cross_stack_path,
            &[
                ("x-forwarded-for", "198.51.100.25"),
                ("user-agent", "python-httpx/0.27.0"),
                ("accept", "application/json"),
            ],
            "",
        )
        .await;
        assert_eq!(st_cs, 404, "AI agent probing {cross_stack_path} must see real 404, got {st_cs}");
        assert!(!hdrs_cs.iter().any(|(k, _)| k == "x-jenkins" || k == "x-drupal-cache"));
        assert!(String::from_utf8_lossy(&body_cs).contains(r#""code":404"#));
    }
    //    (b) Classic scanner (`Nuclei`) probing `/actuator/env` STILL gets 200 decoy + multi-stack Chaos headers!
    let (st_nuc, hdrs_nuc, body_nuc) = send_http_full(
        &proxy_addr,
        "GET",
        "/actuator/env",
        &[
            ("x-forwarded-for", "198.51.100.26"),
            ("user-agent", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)"),
        ],
        "",
    )
    .await;
    assert_eq!(st_nuc, 200);
    assert!(String::from_utf8_lossy(&body_nuc).contains("activeProfiles"));
    assert!(hdrs_nuc.iter().any(|(k, _)| k == "x-jenkins"));

    // 4. Silent Business-Null defeats SQLi differential probing (ZERO 403/429 WAF Oracle, ZERO PII leak, ZERO upstream hits!)
    let hits_before_sqli = upstream_hits.load(Ordering::Relaxed);
    let ai_sqli_ip = "198.51.100.40";
    let (st_s1, hdrs_s1, body_s1) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders?id=1%27%20OR%20%271%27=%271--",
        &[
            ("x-forwarded-for", ai_sqli_ip),
            ("user-agent", "curl/8.7.1"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    let (st_s2, _, body_s2) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders?id=1%20UNION%20SELECT%201,2,3--",
        &[
            ("x-forwarded-for", ai_sqli_ip),
            ("user-agent", "curl/8.7.1"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_sqli, "SQLi probes must NEVER reach upstream!");
    assert_eq!(st_s1, 200, "Silent Business-Null must return mirrored 200 empty, not 403/429");
    assert_eq!(st_s2, 200, "Differential probes must receive identical 200 empty response");
    let s1_str = String::from_utf8_lossy(&body_s1);
    let s2_str = String::from_utf8_lossy(&body_s2);
    assert!(s1_str.contains(r#""code":0"#) && s1_str.contains(r#""items":[]"#) && s1_str.contains(r#""total":0"#));
    assert!(s2_str.contains(r#""code":0"#) && s2_str.contains(r#""items":[]"#) && s2_str.contains(r#""total":0"#));
    assert!(!s1_str.contains("NanoWAF") && !s1_str.contains("blocked_by") && !s1_str.contains("ceo@corp.internal"));
    assert!(!hdrs_s1.iter().any(|(k, _)| k == "x-protected-by" || k == "x-jenkins"));

    // 5. Zero-Tell Salted UUID v4 + Passive ETag Cross-IP Tracking + Isomorphic Stateful Sinkhole + Real 404 Gate
    let ai_trap_ip = "198.51.100.51";
    let (st_t1, hdrs_t1, body_t1) = send_http_full(
        &proxy_addr,
        "GET",
        "/.well-known/internal-openapi.yaml",
        &[
            ("x-forwarded-for", ai_trap_ip),
            ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/128.0.0.0"),
            ("accept-language", "en-US,en;q=0.9"),
        ],
        "",
    )
    .await;
    assert_eq!(st_t1, 200);
    let trap_s = String::from_utf8_lossy(&body_t1);
    assert!(!trap_s.contains("nw_"), "Stealth canary must NOT emit recognizable nw_ prefix: {trap_s}");
    assert!(!hdrs_t1.iter().any(|(k, _)| k == "x-jenkins" || k == "x-protected-by"));
    // Extract the salted UUID v4 from `example: "<uuid>"` in the OpenAPI YAML
    let uuid_re = regex::Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}").unwrap();
    let uuids: Vec<&str> = uuid_re.find_iter(&trap_s).map(|m| m.as_str()).collect();
    assert!(uuids.len() >= 2, "Expected >= 2 salted stealth UUIDs in trap body, got: {trap_s}");
    assert_ne!(uuids[0], uuids[1], "Per-slot salting must make every UUID in the same response unique!");

    // AI switches to a brand-new proxy IP carrying the stealth UUID in a header -> correlated into Stealth Sinkhole!
    let hits_before_sink = upstream_hits.load(Ordering::Relaxed);
    let ai_proxy_ip_2 = "203.0.113.92";

    // 5a. Anti-Canary-Probe Check: unknown random path inside Stealth Sinkhole MUST return mirrored real 404 (not 200!)
    let (st_rand, hdrs_rand, body_rand) = send_http_full(
        &proxy_addr,
        "GET",
        "/__random_honeypot_check_8f2a",
        &[
            ("x-forwarded-for", ai_proxy_ip_2),
            ("user-agent", "curl/8.7.1"),
            ("accept", "application/json"),
            ("x-request-id", uuids[0]),
        ],
        "",
    )
    .await;
    assert_eq!(st_rand, 404, "Random nonexistent probe inside Stealth Sinkhole MUST return real mirrored 404!");
    let rand_s = String::from_utf8_lossy(&body_rand);
    assert!(rand_s.contains("/__random_honeypot_check_8f2a") && rand_s.contains(r#""code":404"#));
    assert!(!rand_s.contains("partial_response"));
    assert!(!hdrs_rand.iter().any(|(k, _)| k == "x-jenkins" || k == "x-protected-by"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_sink);

    // 5b. Known route inside Stealth Sinkhole returns schema-isomorphic JSON matching real upstream envelope (no `partial_response`!)
    let (st_known, _, body_known) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders",
        &[
            ("x-forwarded-for", ai_proxy_ip_2),
            ("user-agent", "curl/8.7.1"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(st_known, 200);
    let known_s = String::from_utf8_lossy(&body_known);
    assert!(known_s.contains(r#""code":0"#) && known_s.contains("orderId") && known_s.contains("amount"));
    assert!(!known_s.contains("partial_response") && !known_s.contains("ceo@corp.internal") && !known_s.contains("nw_"));
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_sink);

    // 5c. Stateful Micro-Sinkhole: POST creates a record in session memory -> subsequent GET reflects it (0 upstream hits!)
    let (st_post, _, body_post) = send_http_full(
        &proxy_addr,
        "POST",
        "/api/v1/orders",
        &[
            ("x-forwarded-for", ai_proxy_ip_2),
            ("user-agent", "curl/8.7.1"),
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        r#"{"orderId":"ORD-AI-PROBE-77","amount":1}"#,
    )
    .await;
    assert_eq!(st_post, 201);
    assert!(String::from_utf8_lossy(&body_post).contains("ORD-AI-PROBE-77"));

    let (st_get_after, _, body_get_after) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders",
        &[
            ("x-forwarded-for", ai_proxy_ip_2),
            ("user-agent", "curl/8.7.1"),
            ("accept", "application/json"),
        ],
        "",
    )
    .await;
    assert_eq!(st_get_after, 200);
    assert!(
        String::from_utf8_lossy(&body_get_after).contains("ORD-AI-PROBE-77"),
        "Stateful micro-sinkhole must reflect AI's submitted item on subsequent GET"
    );
    assert_eq!(upstream_hits.load(Ordering::Relaxed), hits_before_sink);

    // 6. L2 Low-Frequency Differential Probe Detection (`L2-AI-DIFFERENTIAL-PROBE`) -> seamless silent transition (zero 403/429!)
    let diff_ip = "198.51.100.77";
    let _ = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders?filter=10",
        &[("x-forwarded-for", diff_ip), ("user-agent", "curl/8.7.1"), ("accept", "application/json")],
        "",
    )
    .await;
    let (st_d1, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders?filter=10%27",
        &[("x-forwarded-for", diff_ip), ("user-agent", "curl/8.7.1"), ("accept", "application/json")],
        "",
    )
    .await;
    let (st_d2, _, body_d2) = send_http_full(
        &proxy_addr,
        "GET",
        "/api/v1/orders?filter=10%20and%201=2",
        &[("x-forwarded-for", diff_ip), ("user-agent", "curl/8.7.1"), ("accept", "application/json")],
        "",
    )
    .await;
    assert_eq!(st_d1, 200, "Differential probe #1 must never leak 403/429");
    assert_eq!(st_d2, 200, "Differential probe #2 triggering L2-AI-DIFFERENTIAL-PROBE must return silent business-null 200");
    assert!(String::from_utf8_lossy(&body_d2).contains(r#""items":[]"#));
    assert!(
        core.agent.list_quarantined().iter().any(|q| q.client_ip == diff_ip && q.ban_kind == "sinkhole"),
        "Differential probe entity must be silently transitioned into Stealth Sinkhole"
    );
}

#[tokio::test]
async fn test_e2e_unified_fingerprint_hiding_headers_shell_lures_404_and_favicon() {
    use nanowaf::config::{DynamicStrength, HtmlProtectMode};

    // Valid 70-byte ICO binary (same layout as real .ico files)
    let mut upstream_ico = Vec::with_capacity(70);
    upstream_ico.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    upstream_ico.extend_from_slice(&[1, 1, 0, 0, 1, 0, 32, 0, 48, 0, 0, 0, 22, 0, 0, 0]);
    upstream_ico.extend_from_slice(&40u32.to_le_bytes());
    upstream_ico.extend_from_slice(&1i32.to_le_bytes());
    upstream_ico.extend_from_slice(&2i32.to_le_bytes());
    upstream_ico.extend_from_slice(&1u16.to_le_bytes());
    upstream_ico.extend_from_slice(&32u16.to_le_bytes());
    upstream_ico.extend_from_slice(&[0u8; 24]);
    upstream_ico.extend_from_slice(&[0x11, 0x22, 0x33, 0xff, 0, 0, 0, 0]);
    let upstream_ico_expected = upstream_ico.clone();

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let ico_bytes = upstream_ico.clone();
            async move {
                match uri.path() {
                    "/index.php" => axum::http::Response::builder()
                        .status(200)
                        .header("server", "Apache/2.4.38 (Debian)")
                        .header("x-powered-by", "PHP/7.2.31")
                        .header("content-type", "text/html; charset=utf-8")
                        .body(axum::body::Body::from(
                            r#"<style>.think_default_text{padding:4px;}</style><div><h1>:)</h1><p>ThinkPHP V5</p></div><script src="https://e.topthink.com/Public/static/client.js"></script><think id="ad_bd568ce7058a1091"></think>"#,
                        ))
                        .unwrap(),
                    "/favicon.ico" => axum::http::Response::builder()
                        .status(200)
                        .header("server", "Apache/2.4.38 (Debian)")
                        .header("etag", "\"47e-56be9b0b8b400\"")
                        .header("last-modified", "Fri, 11 May 2018 08:12:00 GMT")
                        .header("content-type", "image/vnd.microsoft.icon")
                        .body(axum::body::Body::from(ico_bytes))
                        .unwrap(),
                    "/robots.txt" => axum::http::Response::builder()
                        .status(200)
                        .header("server", "Apache/2.4.38 (Debian)")
                        .header("etag", "\"18-56be9b0b8b400\"")
                        .header("content-type", "text/plain")
                        .body(axum::body::Body::from("User-agent: *\nDisallow:\n"))
                        .unwrap(),
                    _ => axum::http::Response::builder()
                        .status(404)
                        .header("server", "Apache/2.4.38 (Debian)")
                        .header("content-type", "text/html; charset=iso-8859-1")
                        .body(axum::body::Body::from(
                            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><hr><address>Apache/2.4.38 (Debian) Server at host.docker.internal Port 3000</address></body></html>",
                        ))
                        .unwrap(),
                }
            }
        });
        let _ = axum::serve(up_listener, app).await;
    });

    let proxy_port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let proxy_addr = format!("127.0.0.1:{proxy_port}");

    let mut cfg = AppConfig::default();
    cfg.server.rules_dir = None;
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Deceive;
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
    cfg.stealth.enabled = true;
    cfg.stealth.mirror_sinkhole = true;
    cfg.stealth.stealth_canary = true;
    cfg.stealth.chaos_scanners_only = true;
    cfg.stealth.silent_business_null = true;
    cfg.routes = vec![RouteConfig {
        id: "site-thinkphp".into(),
        name: "thinkphp-demo".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        upstreams: vec![format!("http://{upstream_addr}")],
        dynamic_protect: SiteDynamicConfig {
            enabled: true,
            protect_html: true,
            protect_js: true,
            html_mode: HtmlProtectMode::Shell,
            strength: DynamicStrength::Standard,
            anti_debug: false,
            ..Default::default()
        },
        ..Default::default()
    }];

    // Enable LURE-HTML-SCRIPT in-memory to reproduce the exact lure + dynamic-protection conflict!
    let core = NanoWafCore::new(cfg);
    core.rules
        .upsert_lure(nanowaf::deception::LureDef {
            id: "LURE-HTML-SCRIPT".into(),
            enabled: true,
            trigger: "suspect".into(),
            place: "html_script".into(),
            header_name: None,
            content: r#"(() => { const _ = { doc: "/.well-known/internal-openapi.yaml?ref={{token}}" }; void _; })();"#.into(),
        })
        .unwrap();

    let p_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(p_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let browser_hdrs = [
        ("x-forwarded-for", "198.51.100.10"),
        ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"),
        ("accept-language", "zh-CN,zh;q=0.9"),
        ("sec-fetch-mode", "navigate"),
        ("sec-ch-ua", "\"Chromium\";v=\"131\""),
    ];

    // 1. Browser & Go-http-client on /index.php: ZERO Apache/PHP headers, ZERO plaintext ThinkPHP HTML, ZERO WAF markers!
    for hdr_set in [
        &browser_hdrs[..],
        &[("x-forwarded-for", "198.51.100.11"), ("user-agent", "Go-http-client/1.1")][..],
    ] {
        let (st, hdrs, body) = send_http_full(&proxy_addr, "GET", "/index.php", hdr_set, "").await;
        assert_eq!(st, 200);
        assert!(!hdrs.iter().any(|(k, _)| k == "server"), "Real Server header must be stripped: {hdrs:?}");
        assert!(!hdrs.iter().any(|(k, _)| k == "x-powered-by"), "Real X-Powered-By must be stripped: {hdrs:?}");
        assert!(!hdrs.iter().any(|(k, _)| k == "x-protected-by"));
        let html = String::from_utf8_lossy(&body);
        assert!(!html.contains("ThinkPHP"), "Shell mode must hide ThinkPHP text");
        assert!(!html.contains("e.topthink.com"), "Shell mode must hide topthink script URL");
        assert!(!html.contains("<think"), "Shell mode must hide <think> tag");
        assert!(!html.contains("nw-dyn") && !html.contains("<!--nw:"), "Must hide NanoWAF markers");
    }

    // 2. Classic scanner (WhatWeb) with LURE-HTML-SCRIPT enabled:
    //    - Must NOT bypass dynamic HTML protection (no plaintext ThinkPHP!)
    //    - Must NOT emit duplicate Server / X-Powered-By headers (real Apache/PHP stripped before Chaos!)
    let (st_ww, hdrs_ww, body_ww) = send_http_full(
        &proxy_addr,
        "GET",
        "/index.php",
        &[("x-forwarded-for", "198.51.100.12"), ("user-agent", "WhatWeb/0.5.5")],
        "",
    )
    .await;
    assert_eq!(st_ww, 200);
    let server_vals: Vec<&str> = hdrs_ww.iter().filter(|(k, _)| k == "server").map(|(_, v)| v.as_str()).collect();
    let xpb_vals: Vec<&str> = hdrs_ww.iter().filter(|(k, _)| k == "x-powered-by").map(|(_, v)| v.as_str()).collect();
    assert_eq!(server_vals.len(), 1, "Must emit exactly one Chaos Server header, not duplicate real+chaos: {server_vals:?}");
    assert!(!server_vals[0].contains("Apache/2.4.38"), "Real Apache version must not leak: {server_vals:?}");
    assert!(server_vals[0].contains("WebLogic"), "Expected Chaos Server header: {server_vals:?}");
    assert_eq!(xpb_vals.len(), 1, "Must emit exactly one Chaos X-Powered-By header: {xpb_vals:?}");
    assert!(!xpb_vals[0].contains("PHP/7.2.31"), "Real PHP version must not leak: {xpb_vals:?}");
    let ww_html = String::from_utf8_lossy(&body_ww);
    assert!(!ww_html.contains("ThinkPHP V5"), "LURE-HTML-SCRIPT must NOT cause WhatWeb to bypass HTML Shell obfuscation!");
    assert!(!ww_html.contains("e.topthink.com"));

    // 3. Apache default 404 is sanitized for normal browsers AND mirrored cleanly without Apache/Docker host leak!
    let (st_404, hdrs_404, body_404) =
        send_http_full(&proxy_addr, "GET", "/nonexistent-check", &browser_hdrs, "").await;
    assert_eq!(st_404, 404);
    assert!(!hdrs_404.iter().any(|(k, _)| k == "server"));
    assert!(
        hdrs_404.iter().any(|(k, v)| k == "content-type" && v.contains("utf-8")),
        "Sanitized 404 must normalize charset to utf-8: {hdrs_404:?}"
    );
    let html_404 = String::from_utf8_lossy(&body_404);
    assert!(html_404.contains("404 Not Found"));
    assert!(!html_404.contains("Apache/2.4.38") && !html_404.contains("host.docker.internal"));

    // Spoofed modern Chrome without browser coherence headers -> Stealth mirrored 404 must ALSO have zero Apache leak!
    let (st_sp, hdrs_sp, body_sp) = send_http_full(
        &proxy_addr,
        "GET",
        "/index.php?id=1%27%20OR%201=1--",
        &[
            ("x-forwarded-for", "198.51.100.15"),
            ("user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36"),
        ],
        "",
    )
    .await;
    assert_eq!(st_sp, 404);
    assert!(!hdrs_sp.iter().any(|(k, _)| k == "server"));
    let sp_html = String::from_utf8_lossy(&body_sp);
    assert!(!sp_html.contains("Apache/2.4.38") && !sp_html.contains("host.docker.internal"));

    // 4. Global transparent /favicon.ico perturbation for browsers & Go-http-client (defeats FOFA/EHole icon_hash!)
    let (st_f1, hdrs_f1, fav1) = send_http_full(&proxy_addr, "GET", "/favicon.ico", &browser_hdrs, "").await;
    let (st_f2, _, fav2) = send_http_full(
        &proxy_addr,
        "GET",
        "/favicon.ico",
        &[("x-forwarded-for", "198.51.100.16"), ("user-agent", "Go-http-client/1.1")],
        "",
    )
    .await;
    assert_eq!(st_f1, 200);
    assert_eq!(st_f2, 200);
    assert!(!hdrs_f1.iter().any(|(k, _)| k == "server" || k == "etag" || k == "last-modified"));
    assert_eq!(&fav1[..upstream_ico_expected.len()], upstream_ico_expected.as_slice(), "Original valid ICO pixels must stay intact for browsers");
    assert_ne!(fav1, upstream_ico_expected, "Favicon hash must be perturbed away from upstream framework icon");
    assert_ne!(fav1, fav2, "Rotating favicon perturbation must vary across requests");

    // Classic scanner /favicon.ico must not emit duplicate cache-control headers
    let (st_fww, hdrs_fww, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/favicon.ico",
        &[("x-forwarded-for", "198.51.100.17"), ("user-agent", "WhatWeb/0.5.5")],
        "",
    )
    .await;
    assert_eq!(st_fww, 200);
    let cc_count = hdrs_fww.iter().filter(|(k, _)| k == "cache-control").count();
    assert_eq!(cc_count, 1, "Must not emit duplicate cache-control headers: {hdrs_fww:?}");

    // 5. /robots.txt strips Apache-style ETag (`"18-56be9b0b8b400"`) and Server header
    let (st_rob, hdrs_rob, _) = send_http_full(&proxy_addr, "GET", "/robots.txt", &browser_hdrs, "").await;
    assert_eq!(st_rob, 200);
    assert!(!hdrs_rob.iter().any(|(k, _)| k == "server"));
    assert!(
        !hdrs_rob.iter().any(|(k, v)| k == "etag" && v.contains("56be9b0b8b400")),
        "Apache static-file ETag must be stripped: {hdrs_rob:?}"
    );
}

#[tokio::test]
async fn test_e2e_high_fidelity_trap_head_etag_304_cookies_and_no_chaos_leak() {
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let app = Router::new().route("/health", get(|| async { "ok" }));
        let _ = axum::serve(up_listener, app).await;
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.rules_dir = None;
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Deceive;
    cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
    // Intentionally keep global Stealth Mode OFF to verify high-fidelity trap realism works out of the box!
    cfg.stealth.enabled = false;
    cfg.routes = vec![RouteConfig {
        id: "site-realistic".into(),
        name: "realistic-demo".into(),
        path_prefix: "/".into(),
        upstream: format!("http://{upstream_addr}"),
        upstreams: vec![format!("http://{upstream_addr}")],
        ..Default::default()
    }];

    let core = NanoWafCore::new(cfg);
    let pack_yaml = r#"id: test-realistic-traps
name: Realistic Simulation Test Pack
version: "1.1.0"
category: honeypot
traps:
  - id: TRAP-TEST-DOTENV
    name: Application Environment File
    method: GET
    path: /.env
    status: 200
    content_type: text/plain; charset=utf-8
    tarpit_ms: 25
    action: log_only
    headers:
      - name: Last-Modified
        value: '{{recent_http(dotenv)}}'
      - name: ETag
        value: '"{{stable_hex(etag_dotenv, 32)}}"'
      - name: Accept-Ranges
        value: bytes
    body: |
      APP_NAME={{host_slug}}-api
      APP_URL=https://{{host}}
      DB_PASSWORD={{stable_alnum(db_pass, 24)}}
      MAIL_HOST=smtp.{{host_domain}}
  - id: TRAP-TEST-COMPOSE
    name: Compose Config
    method: GET
    path: /docker-compose.yml
    status: 200
    content_type: text/yaml; charset=utf-8
    tarpit_ms: 25
    action: log_only
    headers:
      - name: Last-Modified
        value: '{{recent_http(docker_compose)}}'
      - name: ETag
        value: '"{{stable_hex(etag_compose, 32)}}"'
      - name: Accept-Ranges
        value: bytes
    body: |
      POSTGRES_PASSWORD={{stable_alnum(db_pass, 24)}}
  - id: TRAP-TEST-WP
    name: WordPress Login Portal
    method: GET
    path: /wp-login.php
    status: 200
    content_type: text/html; charset=utf-8
    tarpit_ms: 25
    action: log_only
    headers:
      - name: X-Powered-By
        value: PHP/8.2.18
      - name: Cache-Control
        value: no-cache, must-revalidate, max-age=0
      - name: Set-Cookie
        value: wordpress_test_cookie=WP%20Cookie%20check; path=/
    body: '<!DOCTYPE html><html><head><title>Log In &lsaquo; {{host}}</title></head><body>ok</body></html>'
"#;
    let pack: nanowaf::plugins::PluginPack = serde_yaml_ng::from_str(pack_yaml).unwrap();
    core.rules.set_plugin_packs(vec![pack]).unwrap();

    let p_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(p_core).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let ai_hdrs = [
        ("host", "shop.acme-cloud.io"),
        ("x-forwarded-for", "198.51.100.81"),
        ("user-agent", "curl/8.7.1"),
    ];

    // 1. HEAD /.env matches GET trap, returns 200, empty body, exact Content-Length, static validators, zero Chaos headers!
    let (st_head, hdrs_head, body_head) =
        send_http_full(&proxy_addr, "HEAD", "/.env", &ai_hdrs, "").await;
    assert_eq!(st_head, 200);
    assert!(body_head.is_empty(), "HEAD response must have empty body");
    assert!(!hdrs_head.iter().any(|(k, _)| k == "x-jenkins" || k == "x-drupal-cache" || k == "cache-control"));
    let head_cl: usize = hdrs_head
        .iter()
        .find(|(k, _)| k == "content-length")
        .map(|(_, v)| v.parse().unwrap())
        .expect("HEAD must include Content-Length");
    let head_etag = hdrs_head
        .iter()
        .find(|(k, _)| k == "etag")
        .map(|(_, v)| v.clone())
        .expect("HEAD must include ETag");

    // 2. GET /.env matches HEAD's Content-Length & ETag, adapts host/domain, and matches docker-compose.yml DB_PASSWORD!
    let (st_get, hdrs_get, body_get) =
        send_http_full(&proxy_addr, "GET", "/.env", &ai_hdrs, "").await;
    assert_eq!(st_get, 200);
    assert_eq!(body_get.len(), head_cl);
    let get_etag = hdrs_get
        .iter()
        .find(|(k, _)| k == "etag")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert_eq!(get_etag, head_etag, "Static trap ETag must remain stable across HEAD and GET");
    let env_text = String::from_utf8_lossy(&body_get);
    assert!(env_text.contains("APP_NAME=shop-api"));
    assert!(env_text.contains("APP_URL=https://shop.acme-cloud.io"));
    assert!(env_text.contains("MAIL_HOST=smtp.acme-cloud.io"));
    let db_pass = env_text
        .lines()
        .find_map(|l| l.strip_prefix("DB_PASSWORD="))
        .expect("DB_PASSWORD line")
        .trim();

    let (st_comp, _, body_comp) =
        send_http_full(&proxy_addr, "GET", "/docker-compose.yml", &ai_hdrs, "").await;
    assert_eq!(st_comp, 200);
    assert!(
        String::from_utf8_lossy(&body_comp).contains(&format!("POSTGRES_PASSWORD={db_pass}")),
        "Shared stable_alnum key must keep .env and docker-compose.yml credentials consistent"
    );

    // 3. Conditional GET with matching If-None-Match returns authentic 304 Not Modified with empty body!
    let (st_304, hdrs_304, body_304) = send_http_full(
        &proxy_addr,
        "GET",
        "/.env",
        &[
            ("host", "shop.acme-cloud.io"),
            ("x-forwarded-for", "198.51.100.81"),
            ("user-agent", "curl/8.7.1"),
            ("if-none-match", &get_etag),
        ],
        "",
    )
    .await;
    assert_eq!(st_304, 304);
    assert!(body_304.is_empty());
    assert!(hdrs_304.iter().any(|(k, v)| k == "etag" && v == &get_etag));
    assert!(hdrs_304.iter().any(|(k, _)| k == "last-modified"));

    // 4. High-fidelity trap with explicit Set-Cookie preserves its own stack cookie for non-scanner clients
    //    while suppressing contradictory multi-stack Chaos headers & Chaos cookies!
    let (st_wp, hdrs_wp, _) =
        send_http_full(&proxy_addr, "GET", "/wp-login.php", &ai_hdrs, "").await;
    assert_eq!(st_wp, 200);
    assert!(hdrs_wp
        .iter()
        .any(|(k, v)| k == "x-powered-by" && v == "PHP/8.2.18"));
    let wp_cookies: Vec<&str> = hdrs_wp
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(
        wp_cookies,
        vec!["wordpress_test_cookie=WP%20Cookie%20check; path=/"],
        "Non-scanner must receive only the trap's stack-native cookie, never multi-stack Chaos cookies"
    );
    assert!(!hdrs_wp.iter().any(|(k, _)| k == "x-jenkins" || k == "server"));
}

#[tokio::test]
async fn test_e2e_unauthorized_access_hardening() {
    use nanowaf::config::{ExternalAuthProvider, GlobalSsoConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Upstream echoes back all received `x-nanowaf-auth-user` header values and requested path
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    let up_app = Router::new().fallback(|req: axum::extract::Request| async move {
        let auth_vals: Vec<String> = req
            .headers()
            .get_all("x-nanowaf-auth-user")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        let path = req.uri().path().to_string();
        axum::Json(serde_json::json!({
            "path": path,
            "auth_users": auth_vals,
        }))
    });
    tokio::spawn(async move {
        axum::serve(up_listener, up_app).await.unwrap();
    });

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap().to_string();
    drop(probe);

    let mut cfg = AppConfig::default();
    cfg.server.proxy_listen = proxy_addr.clone();
    cfg.server.mode = GuardMode::Block;
    cfg.server.proxy_protocol_enabled = true;
    // Intentionally exclude 127.0.0.1 from trusted_proxies to verify untrusted peer cannot spoof PROXY Protocol!
    cfg.server.trusted_proxies = vec!["10.99.99.99/32".into()];
    cfg.server.ip_allowlist = vec!["203.0.113.200/32".into()];
    cfg.l2_agent.enabled = false;
    cfg.sso = GlobalSsoConfig {
        enabled: true,
        title: "Corp SSO".into(),
        ttl_secs: 3600,
        pass_headers_to_upstream: true,
        users: vec![SiteAuthUser {
            username: "bob".into(),
            password_hash: nanowaf::config::hash_password("bob-sso-pass"),
        }],
        providers: vec![ExternalAuthProvider {
            id: "oidc-corp".into(),
            name: "Corp OIDC".into(),
            kind: "oidc".into(),
            enabled: true,
            client_id: "cid".into(),
            auth_url: "https://idp.example.com/auth".into(),
            redirect_uri: String::new(),
            auto_approve: false,
            ..Default::default()
        }],
        external_users: Vec::new(),
    };
    cfg.routes = vec![
        // Public root route on app.local
        RouteConfig {
            id: "site-public".into(),
            name: "Public Root".into(),
            hosts: vec!["app.local".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up_addr}"),
            upstreams: vec![format!("http://{up_addr}")],
            ..Default::default()
        },
        // Auth-protected /admin prefix on same host app.local
        RouteConfig {
            id: "site-admin-prefix".into(),
            name: "Admin Prefix".into(),
            hosts: vec!["app.local".into()],
            path_prefix: "/admin".into(),
            upstream: format!("http://{up_addr}"),
            upstreams: vec![format!("http://{up_addr}")],
            auth: SiteAuthConfig {
                enabled: true,
                title: "Admin Gate".into(),
                exclude_paths: vec!["/admin/health".into()],
                users: vec![SiteAuthUser {
                    username: "local_admin".into(),
                    password_hash: nanowaf::config::hash_password("local-pass-123"),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        // SSO-enabled site that also has a legacy local auth user (must NOT mint global SSO cookie!)
        RouteConfig {
            id: "site-sso-a".into(),
            name: "SSO Site A".into(),
            hosts: vec!["sso-a.local".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up_addr}"),
            upstreams: vec![format!("http://{up_addr}")],
            sso_enabled: true,
            auth: SiteAuthConfig {
                enabled: true,
                users: vec![SiteAuthUser {
                    username: "site_a_local".into(),
                    password_hash: nanowaf::config::hash_password("site-a-pass"),
                }],
                ..Default::default()
            },
            ..Default::default()
        },
        // Second SSO-enabled site
        RouteConfig {
            id: "site-sso-b".into(),
            name: "SSO Site B".into(),
            hosts: vec!["sso-b.local".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up_addr}"),
            upstreams: vec![format!("http://{up_addr}")],
            sso_enabled: true,
            ..Default::default()
        },
        // Catch-all wildcard site with empty redirect_uri for Host header injection test
        RouteConfig {
            id: "site-wildcard".into(),
            name: "Wildcard".into(),
            hosts: vec!["*".into()],
            path_prefix: "/".into(),
            upstream: format!("http://{up_addr}"),
            upstreams: vec![format!("http://{up_addr}")],
            ..Default::default()
        },
    ];

    let core = NanoWafCore::new(cfg);
    let p_core = core.clone();
    tokio::spawn(async move {
        let _ = run_proxy_server(p_core).await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Spoofed X-NanoWAF-Auth-User header MUST be stripped on non-SSO route
    let (st, _, body) = send_http_full(
        &proxy_addr,
        "GET",
        "/hello",
        &[("host", "app.local"), ("x-nanowaf-auth-user", "superadmin")],
        "",
    )
    .await;
    assert_eq!(st, 200);
    let j: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(j["auth_users"], serde_json::json!([]), "spoofed auth header must be stripped");

    // 2. Path & Host normalization bypass attempts CANNOT bypass /admin Site Auth
    for bypass_path in [
        "/admin/secret",
        "//admin/secret",
        "/./admin/secret",
        "/%61dmin/secret",
        "/Admin/secret",
        "/admin;foo/secret",
        "/admin/health_secret",
    ] {
        let (st, _, _) = send_http_full(
            &proxy_addr,
            "GET",
            bypass_path,
            &[("host", "app.local")],
            "",
        )
        .await;
        assert_eq!(st, 401, "path `{bypass_path}` must not bypass /admin site auth");
    }

    // Trailing FQDN dot on Host MUST still match exact host route (sso-b.local) and require SSO!
    let (st, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/dashboard",
        &[("host", "sso-b.local.")],
        "",
    )
    .await;
    assert_eq!(st, 401, "trailing FQDN dot must not bypass exact host SSO route");

    // 3. Untrusted TCP peer sending PROXY Protocol with allowlisted IP MUST NOT bypass Site Auth
    {
        let mut s = TcpStream::connect(&proxy_addr).await.unwrap();
        s.write_all(
            b"PROXY TCP4 203.0.113.200 10.0.0.1 55555 80\r\nGET /admin/secret HTTP/1.1\r\nHost: app.local\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        let resp = String::from_utf8_lossy(&out);
        assert!(
            !resp.contains("200 OK"),
            "Untrusted peer must not spoof PROXY Protocol to reach upstream, got: {resp}"
        );
    }

    // 4. Local user on SSO-enabled Site A MUST NOT mint a global SSO cookie
    let (st_local_sso, _, _) = send_http_full(
        &proxy_addr,
        "POST",
        "/_nanowaf/auth/login",
        &[("host", "sso-a.local"), ("content-type", "application/json")],
        r#"{"username":"site_a_local","password":"site-a-pass"}"#,
    )
    .await;
    assert_eq!(st_local_sso, 401, "site-local user must not authenticate as global SSO");

    // 5. Real SSO user `bob` logs in -> spoofed X-NanoWAF-Auth-User header stripped, upstream sees ONLY ["bob"]
    let (st_bob, hdrs_bob, _) = send_http_full(
        &proxy_addr,
        "POST",
        "/_nanowaf/auth/login",
        &[("host", "sso-a.local"), ("content-type", "application/json")],
        r#"{"username":"bob","password":"bob-sso-pass"}"#,
    )
    .await;
    assert_eq!(st_bob, 200);
    let bob_sso_ck = extract_set_cookie_pair(&hdrs_bob, "nanowaf_sso");

    let (st_b_ok, _, body_b_ok) = send_http_full(
        &proxy_addr,
        "GET",
        "/whoami",
        &[
            ("host", "sso-b.local"),
            ("cookie", &bob_sso_ck),
            ("x-nanowaf-auth-user", "admin"),
        ],
        "",
    )
    .await;
    assert_eq!(st_b_ok, 200);
    let jb: serde_json::Value = serde_json::from_slice(&body_b_ok).unwrap();
    assert_eq!(
        jb["auth_users"],
        serde_json::json!(["bob"]),
        "upstream must receive only verified SSO user, never spoofed header"
    );

    // 6. Removing `bob` from cfg.sso.users immediately revokes existing `nanowaf_sso` cookie!
    core.update_config(|c| {
        c.sso.users.retain(|u| u.username != "bob");
    });
    let (st_revoked, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/whoami",
        &[("host", "sso-b.local"), ("cookie", &bob_sso_ck)],
        "",
    )
    .await;
    assert_eq!(st_revoked, 401, "deleted SSO user cookie must be revoked immediately");

    // 7. Edge OIDC callback without valid state cookie/nonce is rejected (400),
    //    and `/_nanowaf/sso/start` on wildcard route without redirect_uri rejects untrusted Host header (400)
    let (st_cb, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/_nanowaf/sso/callback?provider_id=oidc-corp&code=abc&state=forged",
        &[("host", "sso-a.local")],
        "",
    )
    .await;
    assert_eq!(st_cb, 400);

    let (st_host_inj, _, _) = send_http_full(
        &proxy_addr,
        "GET",
        "/_nanowaf/sso/start?provider_id=oidc-corp",
        &[("host", "evil.attacker.com")],
        "",
    )
    .await;
    assert_eq!(st_host_inj, 400, "wildcard route without explicit redirect_uri must not trust raw Host header");

    // 8. Brute-force throttling on `/_nanowaf/auth/login` triggers 429 after 5 failed attempts
    for _ in 0..5 {
        let (st_f, _, _) = send_http_full(
            &proxy_addr,
            "POST",
            "/_nanowaf/auth/login",
            &[("host", "app.local"), ("content-type", "application/json")],
            r#"{"username":"local_admin","password":"wrong-password","redirect":"/admin"}"#,
        )
        .await;
        assert_eq!(st_f, 401);
    }
    let (st_429, _, _) = send_http_full(
        &proxy_addr,
        "POST",
        "/_nanowaf/auth/login",
        &[("host", "app.local"), ("content-type", "application/json")],
        r#"{"username":"local_admin","password":"local-pass-123","redirect":"/admin"}"#,
    )
    .await;
    assert_eq!(st_429, 429, "edge login brute-force must lock out with 429");
}
