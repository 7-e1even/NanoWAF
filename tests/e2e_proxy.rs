use axum::routing::{get, post};
use axum::Router;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use nanowaf::config::{AppConfig, GuardMode, RouteConfig};
use nanowaf::pipeline::NanoWafCore;
use nanowaf::proxy::run_proxy_server;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

async fn send_http(
    addr: &str,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, Option<String>) {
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
    let protected = resp
        .headers()
        .get("x-protected-by")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let collected = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        String::from_utf8_lossy(&collected).into_owned(),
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
}
