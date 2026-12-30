pub mod dynamic;
pub mod gates;
pub mod ja4;
pub mod sni;
pub mod vip;

use crate::alerts::AlertMessage;
use crate::config::{is_loopback_ip, verify_password, CcAction, GuardMode, RouteConfig};
use crate::deception::{render_template, CompiledDeceptionPack, DeceptionResponse};
use crate::normalize::{ip_matches_any_cidr, resolve_client_ip};
use crate::pipeline::{ListenerStatus, NanoWafCore};
use crate::types::{Action, InspectionDecision, RequestContext};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body as _, Frame, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use parking_lot::Mutex;
use serde::Deserialize;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::server::ResolvesServerCert;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig as TlsServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{error, info, warn};
use xxhash_rust::xxh3::xxh3_64;

type RespBody = BoxBody<Bytes, Infallible>;
type UpstreamKey = (String, String, u16);

const UPSTREAM_POOL_MAX_IDLE_PER_HOST: usize = 128;
const UPSTREAM_POOL_IDLE_TTL: Duration = Duration::from_secs(60);

struct PooledConn {
    sender: SendRequest<Full<Bytes>>,
    last_used: Instant,
}

#[derive(Default)]
struct UpstreamPool {
    idle: DashMap<UpstreamKey, Mutex<Vec<PooledConn>>>,
}

impl UpstreamPool {
    fn take(&self, key: &UpstreamKey) -> Option<SendRequest<Full<Bytes>>> {
        let entry = self.idle.get(key)?;
        let mut list = entry.lock();
        let now = Instant::now();
        while let Some(conn) = list.pop() {
            if now.duration_since(conn.last_used) <= UPSTREAM_POOL_IDLE_TTL
                && !conn.sender.is_closed()
            {
                return Some(conn.sender);
            }
        }
        None
    }

    fn put(&self, key: UpstreamKey, sender: SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let entry = self.idle.entry(key).or_insert_with(|| Mutex::new(Vec::new()));
        let mut list = entry.lock();
        let now = Instant::now();
        list.retain(|c| {
            now.duration_since(c.last_used) <= UPSTREAM_POOL_IDLE_TTL && !c.sender.is_closed()
        });
        if list.len() < UPSTREAM_POOL_MAX_IDLE_PER_HOST {
            list.push(PooledConn {
                sender,
                last_used: now,
            });
        }
    }
}

#[derive(Deserialize)]
struct ChallengeVerifyPayload {
    ticket: String,
    solution: String,
    #[serde(default)]
    redirect: Option<String>,
    #[serde(default)]
    telemetry: Option<gates::ChallengeTelemetry>,
}

#[derive(Deserialize)]
struct SiteAuthLoginPayload {
    username: String,
    password: String,
    #[serde(default)]
    redirect: Option<String>,
}

pub async fn run_proxy_server(core: Arc<NanoWafCore>) -> Result<()> {
    let tls_acceptor = build_tls_acceptor(core.cert_resolver.clone())?;
    let tls_connector = build_tls_connector();
    let upstream_pool = Arc::new(UpstreamPool::default());

    let mut active_listeners: HashMap<String, (u16, tokio::sync::watch::Sender<bool>)> =
        HashMap::new();

    // Initial startup bind: fail fast if the primary `server.proxy_listen` port cannot bind.
    let initial_default = core.get_config().server.proxy_listen.clone();
    let default_listener = TcpListener::bind(&initial_default).await?;
    let default_bound_port = default_listener.local_addr()?.port();
    let (def_tx, def_rx) = tokio::sync::watch::channel(false);
    spawn_listener_task(
        default_listener,
        initial_default.clone(),
        default_bound_port,
        Arc::clone(&core),
        tls_acceptor.clone(),
        tls_connector.clone(),
        Arc::clone(&upstream_pool),
        def_rx,
    );
    active_listeners.insert(initial_default.clone(), (default_bound_port, def_tx));

    reconcile_proxy_listeners(
        &core,
        &tls_acceptor,
        &tls_connector,
        &upstream_pool,
        &mut active_listeners,
    )
    .await;

    // Hot-reload loop: react immediately when sites/listen_ports or `server.proxy_listen` change.
    loop {
        core.listeners_notify.notified().await;
        // Brief coalesce window when multiple rapid edits arrive back-to-back
        tokio::time::sleep(Duration::from_millis(25)).await;
        reconcile_proxy_listeners(
            &core,
            &tls_acceptor,
            &tls_connector,
            &upstream_pool,
            &mut active_listeners,
        )
        .await;
    }
}

async fn reconcile_proxy_listeners(
    core: &Arc<NanoWafCore>,
    tls_acceptor: &TlsAcceptor,
    tls_connector: &TlsConnector,
    upstream_pool: &Arc<UpstreamPool>,
    active_listeners: &mut HashMap<String, (u16, tokio::sync::watch::Sender<bool>)>,
) {
    let desired = core.get_config().desired_proxy_listeners();
    let desired_addrs: std::collections::HashSet<String> =
        desired.iter().map(|(addr, _, _, _)| addr.clone()).collect();

    // 1. Gracefully stop listeners no longer configured by any enabled site or default proxy_listen
    let stale_addrs: Vec<String> = active_listeners
        .keys()
        .filter(|addr| !desired_addrs.contains(*addr))
        .cloned()
        .collect();
    for addr in stale_addrs {
        if let Some((_, tx)) = active_listeners.remove(&addr) {
            let _ = tx.send(true);
            info!("Unbinding removed proxy listener on {addr}");
        }
    }

    // 2. Bind newly added listeners and record live status for every desired address
    let mut statuses = Vec::with_capacity(desired.len());
    for (addr, port, is_default, site_names) in desired {
        if let Some((bound_port, _)) = active_listeners.get(&addr) {
            statuses.push(ListenerStatus {
                listen_addr: addr,
                port: *bound_port,
                is_default,
                active: true,
                site_names,
                error: None,
            });
            continue;
        }
        match TcpListener::bind(&addr).await {
            Ok(listener) => {
                let bound_port = listener
                    .local_addr()
                    .map(|s| s.port())
                    .unwrap_or(port);
                let (tx, rx) = tokio::sync::watch::channel(false);
                spawn_listener_task(
                    listener,
                    addr.clone(),
                    bound_port,
                    Arc::clone(core),
                    tls_acceptor.clone(),
                    tls_connector.clone(),
                    Arc::clone(upstream_pool),
                    rx,
                );
                active_listeners.insert(addr.clone(), (bound_port, tx));
                statuses.push(ListenerStatus {
                    listen_addr: addr,
                    port: bound_port,
                    is_default,
                    active: true,
                    site_names,
                    error: None,
                });
            }
            Err(err) => {
                warn!("Failed to bind proxy listener on {addr}: {err}");
                statuses.push(ListenerStatus {
                    listen_addr: addr,
                    port,
                    is_default,
                    active: false,
                    site_names,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    core.set_listener_statuses(statuses);
}

#[allow(clippy::too_many_arguments)]
fn spawn_listener_task(
    listener: TcpListener,
    listen_addr: String,
    local_port: u16,
    core: Arc<NanoWafCore>,
    tls_acceptor: TlsAcceptor,
    tls_connector: TlsConnector,
    upstream_pool: Arc<UpstreamPool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    if core.cert_resolver.has_any_cert() {
        info!("NanoWAF reverse proxy listening on http(s)://{listen_addr} (TLS SNI auto-detect enabled)");
    } else {
        info!("NanoWAF reverse proxy listening on http://{listen_addr}");
    }

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("NanoWAF proxy listener stopped on {listen_addr}");
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };

            let (stream, peer_addr) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    warn!("Accept error on {listen_addr}: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let core = Arc::clone(&core);
            let tls_connector = tls_connector.clone();
            let tls_acceptor = tls_acceptor.clone();
            let upstream_pool = Arc::clone(&upstream_pool);

            tokio::spawn(async move {
                // Auto-detect TLS ClientHello (`0x16 0x03`) whenever any SNI cert is loaded so
                // plain HTTP (e.g. :80 / :8080) and HTTPS (e.g. :443 / :8443) work seamlessly on every port!
                let use_tls = if core.cert_resolver.has_any_cert() {
                    let mut probe = [0u8; 2];
                    matches!(
                        tokio::time::timeout(Duration::from_millis(50), stream.peek(&mut probe))
                            .await,
                        Ok(Ok(n)) if n >= 2 && probe[0] == 0x16 && probe[1] == 0x03
                    )
                } else {
                    false
                };

                let result = if use_tls {
                    let mut peek_buf = [0u8; 2048];
                    let conn_ja4 = match tokio::time::timeout(
                        Duration::from_millis(50),
                        stream.peek(&mut peek_buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n >= 43 => {
                            ja4::parse_client_hello_ja4(&peek_buf[..n]).map(|fp| fp.ja4)
                        }
                        _ => None,
                    };
                    let ja4_arc = Arc::new(conn_ja4);
                    let svc = service_fn(move |req| {
                        handle_request(
                            req,
                            peer_addr,
                            local_port,
                            Arc::clone(&core),
                            tls_connector.clone(),
                            Arc::clone(&upstream_pool),
                            (*ja4_arc).clone(),
                            true,
                        )
                    });
                    match tls_acceptor.accept(stream).await {
                        Ok(tls_stream) => {
                            let io = TokioIo::new(tls_stream);
                            ServerBuilder::new(TokioExecutor::new())
                                .serve_connection(io, svc)
                                .await
                        }
                        Err(e) => {
                            warn!("TLS handshake failed from {peer_addr} on :{local_port}: {e}");
                            return;
                        }
                    }
                } else {
                    let svc = service_fn(move |req| {
                        handle_request(
                            req,
                            peer_addr,
                            local_port,
                            Arc::clone(&core),
                            tls_connector.clone(),
                            Arc::clone(&upstream_pool),
                            None,
                            false,
                        )
                    });
                    let io = TokioIo::new(stream);
                    ServerBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await
                };
                if let Err(err) = result {
                    let msg = err.to_string();
                    if !msg.contains("connection closed") && !msg.contains("reset by peer") {
                        warn!("Proxy connection error from {peer_addr} on :{local_port}: {msg}");
                    }
                }
            });
        }
    });
}

#[allow(deprecated)]
fn build_tls_acceptor(resolver: Arc<dyn ResolvesServerCert>) -> Result<TlsAcceptor> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = TlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[allow(deprecated)]
fn build_tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

#[allow(clippy::too_many_arguments)]
async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    local_port: u16,
    core: Arc<NanoWafCore>,
    tls_connector: TlsConnector,
    upstream_pool: Arc<UpstreamPool>,
    conn_ja4: Option<String>,
    is_https: bool,
) -> Result<Response<RespBody>, Infallible> {
    let request_id = uuid::Uuid::new_v4().to_string();
    let cfg = core.get_config();

    let (parts, incoming_body) = req.into_parts();
    let method = parts.method.to_string();
    let raw_uri = parts.uri.to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().unwrap_or("").to_string();
    let version = format!("{:?}", parts.version);

    let mut headers_vec = Vec::with_capacity(parts.headers.len());
    let mut header_map = HashMap::with_capacity(parts.headers.len());
    for (name, value) in &parts.headers {
        let k = name.as_str().to_string();
        let v = String::from_utf8_lossy(value.as_bytes()).into_owned();
        header_map.insert(k.to_ascii_lowercase(), v.clone());
        headers_vec.push((k, v));
    }

    let body_bytes = match collect_bounded_body(incoming_body, cfg.server.max_body_bytes + 64).await
    {
        Ok(b) => b,
        Err(e) => {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "invalid_request_body", "detail": e.to_string() }),
            ));
        }
    };

    // Resolve client IP according to configured src_ip_mode ("socket_ip" | "header" | "trusted_proxy")
    let peer_ip = peer_addr.ip().to_string();
    let src_hdr_name = if cfg.server.src_ip_header.trim().is_empty() {
        "x-forwarded-for".to_string()
    } else {
        cfg.server.src_ip_header.trim().to_ascii_lowercase()
    };
    let src_hdr_val = header_map.get(&src_hdr_name).map(|s| s.as_str());
    let client_ip = match cfg.server.src_ip_mode.to_ascii_lowercase().as_str() {
        "socket_ip" => peer_ip.clone(),
        "header" => src_hdr_val
            .and_then(|v| {
                v.split(',')
                    .map(str::trim)
                    .find(|s| !s.is_empty())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| peer_ip.clone()),
        _ => resolve_client_ip(&peer_ip, src_hdr_val, &cfg.server.trusted_proxies),
    };

    let host_hdr = header_map.get("host").map(|s| s.as_str());
    let route = cfg
        .match_route_with_host_and_port(host_hdr, &path, Some(local_port))
        .clone();

    // Handle internal NanoWAF gate endpoints BEFORE edge gates & upstream forwarding
    if parts.method == Method::GET && path == vip::WAITING_ROOM_STATUS_PATH {
        let target_path = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("target="))
            .map(|raw| {
                let decoded = raw.replace("%2F", "/").replace("%2f", "/");
                decoded.split('?').next().unwrap_or("/").to_string()
            })
            .filter(|p| p.starts_with('/'))
            .unwrap_or_else(|| "/".to_string());
        let target_route = cfg
            .match_route_with_host_and_port(host_hdr, &target_path, Some(local_port))
            .clone();
        let cookie_val = header_map.get("cookie").map(|s| s.as_str());
        match core
            .waiting_room
            .evaluate(&target_route.id, &target_route.waiting_room, cookie_val)
        {
            vip::WaitingRoomDecision::Admitted { set_cookie_token } => {
                let body = serde_json::json!({ "ok": true, "admitted": true });
                if let Some(tok) = set_cookie_token {
                    let c = format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                        vip::WAITING_ROOM_COOKIE_NAME,
                        tok,
                        target_route.waiting_room.session_timeout_secs.max(60)
                    );
                    return Ok(json_response_with_cookie(StatusCode::OK, body, &c));
                }
                return Ok(json_response(StatusCode::OK, body));
            }
            vip::WaitingRoomDecision::Queued {
                set_cookie_token,
                position,
                queue_len,
                active_count,
                max_concurrent,
                eta_secs,
            } => {
                let c = format!(
                    "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300",
                    vip::WAITING_ROOM_COOKIE_NAME,
                    set_cookie_token
                );
                return Ok(json_response_with_cookie(
                    StatusCode::OK,
                    serde_json::json!({
                        "ok": true,
                        "admitted": false,
                        "position": position,
                        "queue_len": queue_len,
                        "active_count": active_count,
                        "max_concurrent": max_concurrent,
                        "eta_secs": eta_secs,
                    }),
                    &c,
                ));
            }
        }
    }

    if parts.method == Method::POST && path == gates::CHALLENGE_VERIFY_PATH {
        let ua = header_map.get("user-agent").map(|s| s.as_str()).unwrap_or("");
        match serde_json::from_slice::<ChallengeVerifyPayload>(&body_bytes) {
            Ok(payload) => {
                let target_route = payload
                    .redirect
                    .as_deref()
                    .filter(|r| r.starts_with('/'))
                    .map(|r| {
                        let rpath = r.split('?').next().unwrap_or("/");
                        cfg.match_route_with_host_and_port(host_hdr, rpath, Some(local_port))
                            .clone()
                    })
                    .unwrap_or_else(|| route.clone());
                match gates::verify_challenge_solution(
                    &payload.ticket,
                    &payload.solution,
                    &target_route.id,
                    &client_ip,
                ) {
                    Ok(()) => {
                        if target_route.captcha.require_browser_telemetry
                            && payload.telemetry.is_none()
                        {
                            core.agent
                                .record_automation_signal(&client_ip, &client_ip, 50);
                            core.telemetry.record_http_status(&target_route.name, 403);
                            return Ok(json_response(
                                StatusCode::FORBIDDEN,
                                serde_json::json!({
                                    "ok": false,
                                    "error": "missing_browser_telemetry"
                                }),
                            ));
                        }
                        if target_route.captcha.verify_browser_telemetry {
                            if let Some(ref tel) = payload.telemetry {
                                let verdict = gates::evaluate_challenge_telemetry(tel, ua);
                                if verdict.suspicious {
                                    let tmp_ctx = RequestContext {
                                        request_id: request_id.clone(),
                                        client_ip: client_ip.clone(),
                                        method: method.clone(),
                                        raw_uri: raw_uri.clone(),
                                        path: path.clone(),
                                        query: query.clone(),
                                        version: version.clone(),
                                        headers: headers_vec.clone(),
                                        header_map: header_map.clone(),
                                        body: Vec::new(),
                                        route_name: target_route.name.clone(),
                                        upstream: String::new(),
                                        ja4: conn_ja4.clone(),
                                    };
                                    let cid = core.agent.compute_client_id(&tmp_ctx);
                                    core.agent.record_automation_signal(
                                        &cid,
                                        &client_ip,
                                        verdict.risk_score,
                                    );
                                    core.record_gate_event(
                                        &tmp_ctx,
                                        Action::Block,
                                        403,
                                        "GATE-CAPTCHA-AUTOMATION",
                                        "browser_automation",
                                        format!(
                                            "Browser automation detected during PoW verification (score={}, signals={})",
                                            verdict.risk_score,
                                            verdict.reasons.join(",")
                                        ),
                                    );
                                    core.telemetry.record_http_status(&target_route.name, 403);
                                    return Ok(json_response(
                                        StatusCode::FORBIDDEN,
                                        serde_json::json!({
                                            "ok": false,
                                            "error": "browser_automation_detected",
                                            "signals": verdict.reasons,
                                        }),
                                    ));
                                }
                            }
                        }
                        let ttl = target_route.captcha.ttl_secs.max(60);
                        let token =
                            gates::issue_captcha_cookie(&target_route.id, &client_ip, ua, ttl);
                        let cookie = format!(
                            "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                            gates::CAPTCHA_COOKIE_NAME,
                            token,
                            ttl
                        );
                        core.telemetry.record_http_status(&target_route.name, 200);
                        return Ok(json_response_with_cookie(
                            StatusCode::OK,
                            serde_json::json!({ "ok": true }),
                            &cookie,
                        ));
                    }
                    Err(err) => {
                        core.telemetry.record_http_status(&target_route.name, 403);
                        return Ok(json_response(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({ "ok": false, "error": err }),
                        ));
                    }
                }
            }
            Err(_) => {
                core.telemetry.record_http_status(&route.name, 403);
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({ "ok": false, "error": "invalid_payload" }),
                ));
            }
        }
    }

    if parts.method == Method::POST && path == gates::SITE_AUTH_LOGIN_PATH {
        match serde_json::from_slice::<SiteAuthLoginPayload>(&body_bytes) {
            Ok(payload) => {
                let target_route = payload
                    .redirect
                    .as_deref()
                    .filter(|r| r.starts_with('/'))
                    .map(|r| {
                        let rpath = r.split('?').next().unwrap_or("/");
                        cfg.match_route_with_host_and_port(host_hdr, rpath, Some(local_port))
                            .clone()
                    })
                    .unwrap_or_else(|| route.clone());
                if target_route.sso_enabled && cfg.sso.enabled {
                    let sso_ok = cfg.sso.users.iter().any(|u| {
                        u.username == payload.username
                            && verify_password(&payload.password, &u.password_hash)
                    }) || gates::verify_site_auth_credentials(
                        &target_route.auth,
                        &payload.username,
                        &payload.password,
                    );
                    if sso_ok {
                        let ttl = cfg.sso.ttl_secs.max(300);
                        let token = vip::issue_sso_cookie(&payload.username, ttl);
                        let cookie = format!(
                            "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                            vip::SSO_COOKIE_NAME,
                            token,
                            ttl
                        );
                        core.telemetry.record_http_status(&target_route.name, 200);
                        return Ok(json_response_with_cookie(
                            StatusCode::OK,
                            serde_json::json!({ "ok": true, "sso": true }),
                            &cookie,
                        ));
                    }
                }
                if gates::verify_site_auth_credentials(
                    &target_route.auth,
                    &payload.username,
                    &payload.password,
                ) {
                    let ttl = target_route.auth.ttl_secs.max(300);
                    let token =
                        gates::issue_site_auth_cookie(&target_route.id, &payload.username, ttl);
                    let cookie = format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                        gates::SITE_AUTH_COOKIE_NAME,
                        token,
                        ttl
                    );
                    core.telemetry.record_http_status(&target_route.name, 200);
                    return Ok(json_response_with_cookie(
                        StatusCode::OK,
                        serde_json::json!({ "ok": true }),
                        &cookie,
                    ));
                }
                core.telemetry.record_http_status(&target_route.name, 401);
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "ok": false, "error": "Invalid username or password" }),
                ));
            }
            Err(_) => {
                core.telemetry.record_http_status(&route.name, 401);
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "ok": false, "error": "Invalid username or password" }),
                ));
            }
        }
    }

    if parts.method == Method::GET && path == gates::SITE_AUTH_LOGOUT_PATH {
        let clear_cookie = format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
            gates::SITE_AUTH_COOKIE_NAME
        );
        let clear_sso = format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
            vip::SSO_COOKIE_NAME
        );
        core.telemetry.record_http_status(&route.name, 302);
        return Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "/")
            .header("set-cookie", clear_cookie)
            .header("set-cookie", clear_sso)
            .header("cache-control", "no-store")
            .header("x-protected-by", "NanoWAF")
            .body(full_body(Bytes::new()))
            .unwrap());
    }

    let upstream = core.pick_upstream(&route);

    // Prefer direct TLS-peeked JA4; fall back to `x-ja4-fingerprint` ONLY from trusted upstream edge proxies!
    let effective_ja4 = conn_ja4.or_else(|| {
        if ip_matches_any_cidr(&peer_ip, &cfg.server.trusted_proxies) {
            header_map.get("x-ja4-fingerprint").cloned()
        } else {
            None
        }
    });

    let ctx = RequestContext {
        request_id: request_id.clone(),
        client_ip,
        method,
        raw_uri,
        path,
        query,
        version,
        headers: headers_vec,
        header_map,
        body: body_bytes.to_vec(),
        route_name: route.name.clone(),
        upstream,
        ja4: effective_ja4,
    };

    let wants_html = accepts_html(&ctx.header_map);
    let cookie_hdr = ctx.header("cookie");
    let ua = ctx.header("user-agent").unwrap_or("");
    let allowlist = cfg.effective_allowlist();
    let is_allowlisted =
        !allowlist.is_empty() && ip_matches_any_cidr(&ctx.client_ip, &allowlist);

    // SafeLine-parity + VIP edge gates (skipped when client IP is in effective allowlist)
    let mut waiting_room_set_cookie: Option<String> = None;
    if !is_allowlisted {
        // 0) Application Maintenance Mode
        if route.maintenance_mode {
            core.telemetry.record_http_status(&route.name, 503);
            if wants_html {
                let html = vip::build_maintenance_page(
                    &route.name,
                    &ctx.request_id,
                    &ctx.client_ip,
                    &cfg.error_pages,
                );
                return Ok(html_response(StatusCode::SERVICE_UNAVAILABLE, html));
            }
            return Ok(json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({
                    "blocked_by": "NanoWAF",
                    "request_id": ctx.request_id,
                    "reason": "MAINTENANCE_MODE",
                    "site": route.name,
                }),
            ));
        }

        // 1) Unified SSO / Site Identity Auth Gateway
        let sso_active = route.sso_enabled && cfg.sso.enabled;
        let requires_auth = if sso_active {
            vip::verify_sso_cookie(cookie_hdr).is_none()
        } else {
            gates::site_auth_applies_to_path(&route.auth, &ctx.path)
                && !gates::has_valid_site_auth_cookie(cookie_hdr, &route.id, &route.auth)
        };
        if requires_auth {
            core.record_gate_event(
                &ctx,
                Action::Block,
                401,
                "GATE-SITE-AUTH",
                "unauthorized_access",
                format!(
                    "Site `{}` requires {} authentication for `{}`",
                    route.name,
                    if sso_active { "Unified SSO" } else { "identity" },
                    ctx.path
                ),
            );
            core.telemetry.record_http_status(&route.name, 401);
            if wants_html {
                let title = if sso_active {
                    &cfg.sso.title
                } else {
                    &route.auth.title
                };
                let html = if !cfg.error_pages.auth_467_html.trim().is_empty() {
                    vip::render_custom_html_template(
                        &cfg.error_pages.auth_467_html,
                        &route.name,
                        &ctx.request_id,
                        "GATE-SITE-AUTH",
                        &ctx.client_ip,
                        &cfg.error_pages.accent_color,
                    )
                } else {
                    gates::build_site_auth_page(&route.name, title, &ctx.raw_uri)
                };
                return Ok(html_response(StatusCode::UNAUTHORIZED, html));
            }
            return Ok(json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({
                    "blocked_by": "NanoWAF",
                    "request_id": ctx.request_id,
                    "reason": "GATE-SITE-AUTH",
                    "sso": sso_active,
                    "login_url": gates::SITE_AUTH_LOGIN_PATH,
                }),
            ));
        }

        // 1.5) Waiting Room Gate (Unlimited Concurrency Queue)
        if vip::WaitingRoomManager::applies_to_path(&route.waiting_room, &ctx.path) {
            match core
                .waiting_room
                .evaluate(&route.id, &route.waiting_room, cookie_hdr)
            {
                vip::WaitingRoomDecision::Admitted { set_cookie_token } => {
                    if let Some(tok) = set_cookie_token {
                        waiting_room_set_cookie = Some(format!(
                            "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                            vip::WAITING_ROOM_COOKIE_NAME,
                            tok,
                            route.waiting_room.session_timeout_secs.max(60)
                        ));
                    }
                }
                vip::WaitingRoomDecision::Queued {
                    set_cookie_token,
                    position,
                    queue_len,
                    active_count,
                    max_concurrent,
                    eta_secs,
                } => {
                    core.record_gate_event(
                        &ctx,
                        Action::Challenge,
                        429,
                        "GATE-WAITING-ROOM",
                        "waiting_room",
                        format!(
                            "Site `{}` waiting room active ({active_count}/{max_concurrent}, queued #{position}/{queue_len})",
                            route.name
                        ),
                    );
                    core.telemetry.record_http_status(&route.name, 429);
                    let cookie = format!(
                        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300",
                        vip::WAITING_ROOM_COOKIE_NAME,
                        set_cookie_token
                    );
                    if wants_html {
                        let html = vip::build_waiting_room_page(
                            &route.name,
                            &ctx.request_id,
                            &ctx.client_ip,
                            position,
                            queue_len,
                            active_count,
                            max_concurrent,
                            eta_secs,
                            &ctx.raw_uri,
                            &cfg.error_pages,
                        );
                        return Ok(Response::builder()
                            .status(StatusCode::TOO_MANY_REQUESTS)
                            .header("content-type", "text/html; charset=utf-8")
                            .header("set-cookie", cookie)
                            .header("cache-control", "no-store")
                            .header("x-protected-by", "NanoWAF")
                            .body(full_body(Bytes::from(html)))
                            .unwrap());
                    }
                    return Ok(json_response_with_cookie(
                        StatusCode::TOO_MANY_REQUESTS,
                        serde_json::json!({
                            "blocked_by": "NanoWAF",
                            "request_id": ctx.request_id,
                            "reason": "GATE-WAITING-ROOM",
                            "position": position,
                            "queue_len": queue_len,
                            "active_count": active_count,
                            "max_concurrent": max_concurrent,
                            "eta_secs": eta_secs,
                            "status_url": vip::WAITING_ROOM_STATUS_PATH,
                        }),
                        &cookie,
                    ));
                }
            }
        }

        // 2) Site Interactive CAPTCHA / PoW Challenge
        if gates::captcha_applies_to_path(&route.captcha, &ctx.path)
            && !gates::has_valid_captcha_cookie(cookie_hdr, &route.id, &ctx.client_ip, ua)
        {
            core.record_gate_event(
                &ctx,
                Action::Challenge,
                403,
                "GATE-CAPTCHA",
                "bot_challenge",
                format!(
                    "Site `{}` requires interactive CAPTCHA verification for `{}`",
                    route.name, ctx.path
                ),
            );
            core.telemetry.record_http_status(&route.name, 403);
            if wants_html {
                let html = gates::build_captcha_page(
                    &route.id,
                    &route.name,
                    &ctx.client_ip,
                    route.captcha.difficulty,
                    &ctx.raw_uri,
                );
                return Ok(html_response(StatusCode::FORBIDDEN, html));
            }
            let (nonce, ticket) = gates::issue_challenge_ticket(
                &route.id,
                &ctx.client_ip,
                route.captcha.difficulty,
            );
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "blocked_by": "NanoWAF",
                    "request_id": ctx.request_id,
                    "reason": "GATE-CAPTCHA",
                    "challenge": {
                        "nonce": nonce,
                        "ticket": ticket,
                        "difficulty": route.captcha.difficulty.clamp(6, 20),
                        "verify_url": gates::CHALLENGE_VERIFY_PATH,
                    }
                }),
            ));
        }

        // 3) Fine-Grained CC Rate Limiter
        if let Some(hit) =
            core.cc_limiter
                .evaluate(&route, &ctx.path, &ctx.client_ip, &cfg.cc_rules)
        {
            match hit.action {
                CcAction::Challenge => {
                    if !gates::has_valid_captcha_cookie(cookie_hdr, &route.id, &ctx.client_ip, ua)
                    {
                        core.record_gate_event(
                            &ctx,
                            Action::Challenge,
                            429,
                            "GATE-CC-CHALLENGE",
                            "rate_abuse",
                            format!(
                                "CC rule `{}` exceeded ({}/{} in {}s) — serving CAPTCHA challenge",
                                hit.rule_name, hit.count, hit.limit, hit.window_secs
                            ),
                        );
                        core.telemetry.record_http_status(&route.name, 429);
                        if wants_html {
                            let html = gates::build_captcha_page(
                                &route.id,
                                &route.name,
                                &ctx.client_ip,
                                route.captcha.difficulty,
                                &ctx.raw_uri,
                            );
                            return Ok(html_response(StatusCode::TOO_MANY_REQUESTS, html));
                        }
                        let (nonce, ticket) = gates::issue_challenge_ticket(
                            &route.id,
                            &ctx.client_ip,
                            route.captcha.difficulty,
                        );
                        return Ok(json_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            serde_json::json!({
                                "blocked_by": "NanoWAF",
                                "request_id": ctx.request_id,
                                "reason": "GATE-CC-CHALLENGE",
                                "rule": hit.rule_name,
                                "challenge": {
                                    "nonce": nonce,
                                    "ticket": ticket,
                                    "difficulty": route.captcha.difficulty.clamp(6, 20),
                                    "verify_url": gates::CHALLENGE_VERIFY_PATH,
                                }
                            }),
                        ));
                    }
                }
                CcAction::Block => {
                    core.record_gate_event(
                        &ctx,
                        Action::Block,
                        429,
                        "GATE-CC-BLOCK",
                        "rate_abuse",
                        format!(
                            "CC rule `{}` exceeded ({}/{} in {}s)",
                            hit.rule_name, hit.count, hit.limit, hit.window_secs
                        ),
                    );
                    core.notify_alert(AlertMessage {
                        category: "cc_ban".into(),
                        severity: "high".into(),
                        title: format!("Rate limit blocked · {}", hit.rule_name),
                        site: route.name.clone(),
                        client_ip: ctx.client_ip.clone(),
                        path: ctx.path.clone(),
                        reason: "GATE-CC-BLOCK".into(),
                        details: format!(
                            "Request rate exceeded threshold ({}/{} in {}s); request blocked",
                            hit.count, hit.limit, hit.window_secs
                        ),
                    });
                    core.telemetry.record_http_status(&route.name, 429);
                    if wants_html && !cfg.server.opaque_block_responses {
                        let html = gates::build_html_block_page_with_custom(
                            "Blocked For Access Too Fast",
                            &format!(
                                "Request rate exceeded limit ({}/{} in {}s). Please slow down and try again.",
                                hit.count, hit.limit, hit.window_secs
                            ),
                            &ctx.request_id,
                            &route.name,
                            &ctx.client_ip,
                            "GATE-CC-BLOCK",
                            true,
                            &cfg.error_pages,
                        );
                        return Ok(html_response(StatusCode::TOO_MANY_REQUESTS, html));
                    }
                    return Ok(json_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        serde_json::json!({
                            "blocked_by": "NanoWAF",
                            "request_id": ctx.request_id,
                            "reason": "GATE-CC-BLOCK",
                            "rule": hit.rule_name,
                        }),
                    ));
                }
                CcAction::Tarpit => {
                    if let Some(_guard) = core
                        .agent
                        .try_acquire_tarpit(cfg.l2_agent.max_concurrent_tarpits)
                    {
                        tokio::time::sleep(Duration::from_millis(1200)).await;
                    }
                    core.record_gate_event(
                        &ctx,
                        Action::Tarpit,
                        429,
                        "GATE-CC-TARPIT",
                        "rate_abuse",
                        format!(
                            "CC rule `{}` exceeded ({}/{} in {}s) — tarpit delay applied",
                            hit.rule_name, hit.count, hit.limit, hit.window_secs
                        ),
                    );
                    core.telemetry.record_http_status(&route.name, 429);
                    if wants_html && !cfg.server.opaque_block_responses {
                        let html = gates::build_html_block_page(
                            "Blocked For Access Too Fast",
                            "Too many requests detected. Your connection has been rate-limited.",
                            &ctx.request_id,
                            true,
                        );
                        return Ok(html_response(StatusCode::TOO_MANY_REQUESTS, html));
                    }
                    return Ok(json_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        serde_json::json!({
                            "blocked_by": "NanoWAF",
                            "request_id": ctx.request_id,
                            "reason": "GATE-CC-TARPIT",
                            "rule": hit.rule_name,
                        }),
                    ));
                }
                CcAction::Quarantine => {
                    let allow_auto_ban = cfg.l2_agent.auto_ban_enabled
                        && !(cfg.l2_agent.exempt_loopback_auto_ban
                            && is_loopback_ip(&ctx.client_ip));
                    if allow_auto_ban {
                        core.agent.enter_quarantine(
                            &ctx.client_ip,
                            hit.ban_secs.max(60),
                            hit.rule_name.clone(),
                        );
                    }
                    core.record_gate_event(
                        &ctx,
                        Action::Block,
                        429,
                        "GATE-CC-QUARANTINE",
                        "rate_abuse",
                        format!(
                            "CC rule `{}` exceeded ({}/{} in {}s) — IP quarantined for {}s",
                            hit.rule_name,
                            hit.count,
                            hit.limit,
                            hit.window_secs,
                            hit.ban_secs.max(60)
                        ),
                    );
                    core.telemetry.record_http_status(&route.name, 429);
                    if wants_html && !cfg.server.opaque_block_responses {
                        let html = gates::build_html_block_page(
                            "Blocked For Access Too Fast",
                            "Your IP has been temporarily quarantined due to excessive request rate.",
                            &ctx.request_id,
                            true,
                        );
                        return Ok(html_response(StatusCode::TOO_MANY_REQUESTS, html));
                    }
                    return Ok(json_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        serde_json::json!({
                            "blocked_by": "NanoWAF",
                            "request_id": ctx.request_id,
                            "reason": "GATE-CC-QUARANTINE",
                            "rule": hit.rule_name,
                        }),
                    ));
                }
            }
        }
    }

    // Run NanoWAF L0 -> Canary Cross-IP Binding -> Deception Traps/Sinkhole -> External Rules -> L1 -> L2
    let decision = core.inspect_request(&ctx);
    let bundle = core.rules.snapshot();
    let token_str = decision.canary_token.as_deref().unwrap_or("");
    let eff_mode = route.mode.unwrap_or(cfg.server.mode);
    let include_chaos_cookies =
        !(cfg.l2_agent.exempt_loopback_auto_ban && is_loopback_ip(&ctx.client_ip));

    match decision.action {
        Action::Deceive | Action::Tarpit => {
            if decision.tarpit_ms > 0
                && let Some(_guard) = core
                    .agent
                    .try_acquire_tarpit(cfg.l2_agent.max_concurrent_tarpits)
            {
                tokio::time::sleep(Duration::from_millis(decision.tarpit_ms)).await;
            }
            if let Some(ref dresp) = decision.deception_response {
                core.notify_alert(AlertMessage {
                    category: "honeypot".into(),
                    severity: "high".into(),
                    title: format!("Honeypot trap triggered ({})", dresp.trap_id),
                    site: route.name.clone(),
                    client_ip: ctx.client_ip.clone(),
                    path: ctx.path.clone(),
                    reason: decision.reason.clone(),
                    details: format!("Client triggered deception trap {} (action: {})", dresp.trap_id, dresp.trap_action),
                });
                core.telemetry.record_http_status(&route.name, dresp.status);
                return Ok(build_deception_http_response(
                    dresp,
                    &bundle.deception,
                    token_str,
                    decision.is_scanner_or_suspect,
                    include_chaos_cookies,
                    &decision.clear_cookies,
                ));
            }
            let status =
                StatusCode::from_u16(decision.status_code).unwrap_or(StatusCode::TOO_MANY_REQUESTS);
            core.telemetry
                .record_http_status(&route.name, status.as_u16());
            return Ok(json_response_with_chaos(
                status,
                serde_json::json!({
                    "error": "request_cannot_be_processed",
                    "reference": request_id,
                }),
                &bundle.deception,
                token_str,
                decision.is_scanner_or_suspect
                    && eff_mode == GuardMode::Deceive
                    && route.deceive_enabled,
                include_chaos_cookies,
                false,
                &decision.clear_cookies,
            ));
        }
        Action::Challenge => {
            if !gates::has_valid_captcha_cookie(cookie_hdr, &route.id, &ctx.client_ip, ua) {
                let status =
                    StatusCode::from_u16(decision.status_code).unwrap_or(StatusCode::FORBIDDEN);
                core.telemetry
                    .record_http_status(&route.name, status.as_u16());
                if wants_html {
                    let html = gates::build_captcha_page(
                        &route.id,
                        &route.name,
                        &ctx.client_ip,
                        route.captcha.difficulty,
                        &ctx.raw_uri,
                    );
                    return Ok(html_response(status, html));
                }
                let (nonce, ticket) = gates::issue_challenge_ticket(
                    &route.id,
                    &ctx.client_ip,
                    route.captcha.difficulty,
                );
                return Ok(json_response(
                    status,
                    serde_json::json!({
                        "blocked_by": "NanoWAF",
                        "request_id": request_id,
                        "score": decision.total_score,
                        "reason": decision.reason,
                        "challenge": {
                            "nonce": nonce,
                            "ticket": ticket,
                            "difficulty": route.captcha.difficulty.clamp(6, 20),
                            "verify_url": gates::CHALLENGE_VERIFY_PATH,
                        }
                    }),
                ));
            }
        }
        Action::Block => {
            let status =
                StatusCode::from_u16(decision.status_code).unwrap_or(StatusCode::FORBIDDEN);
            if decision.total_score >= 70 {
                core.notify_alert(AlertMessage {
                    category: "attack".into(),
                    severity: if decision.total_score >= 90 { "critical" } else { "high" }.into(),
                    title: "High-severity web attack blocked".into(),
                    site: route.name.clone(),
                    client_ip: ctx.client_ip.clone(),
                    path: ctx.path.clone(),
                    reason: decision.reason.clone(),
                    details: format!("Risk score {}, request blocked (HTTP {})", decision.total_score, status.as_u16()),
                });
            }
            core.telemetry
                .record_http_status(&route.name, status.as_u16());
            if cfg.server.opaque_block_responses {
                return Ok(json_response_with_chaos(
                    status,
                    serde_json::json!({
                        "error": "request_cannot_be_processed",
                        "reference": request_id,
                    }),
                    &bundle.deception,
                    token_str,
                    false,
                    false,
                    false,
                    &decision.clear_cookies,
                ));
            }
            if wants_html {
                let html = gates::build_html_block_page_with_custom(
                    &cfg.server.custom_block_title,
                    &cfg.server.custom_block_message,
                    &request_id,
                    &route.name,
                    &ctx.client_ip,
                    &decision.reason,
                    status == StatusCode::TOO_MANY_REQUESTS,
                    &cfg.error_pages,
                );
                return Ok(html_response(status, html));
            }
            return Ok(json_response(
                status,
                serde_json::json!({
                    "blocked_by": "NanoWAF",
                    "request_id": request_id,
                    "score": decision.total_score,
                    "reason": decision.reason,
                }),
            ));
        }
        Action::Allow | Action::Monitor => {}
    }

    match forward_to_upstream(
        &parts.method,
        &parts.uri,
        &parts.headers,
        body_bytes,
        &ctx,
        &route,
        &decision,
        &core,
        &tls_connector,
        &upstream_pool,
        is_https,
        waiting_room_set_cookie,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(err) => {
            error!("Upstream forward error for {}: {err}", ctx.upstream);
            core.telemetry
                .record_http_status(&route.name, StatusCode::BAD_GATEWAY.as_u16());
            Ok(json_response(
                StatusCode::BAD_GATEWAY,
                serde_json::json!({
                    "error": "upstream_unavailable",
                    "request_id": request_id,
                    "upstream": ctx.upstream,
                }),
            ))
        }
    }
}

async fn collect_bounded_body(mut body: Incoming, limit: usize) -> Result<Bytes> {
    let mut buf = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res?;
        if let Some(data) = frame.data_ref() {
            buf.extend_from_slice(data);
            if buf.len() > limit {
                break;
            }
        }
    }
    Ok(Bytes::from(buf))
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_upstream(
    method: &Method,
    orig_uri: &Uri,
    orig_headers: &HeaderMap,
    body: Bytes,
    ctx: &RequestContext,
    route: &RouteConfig,
    decision: &InspectionDecision,
    core: &Arc<NanoWafCore>,
    tls_connector: &TlsConnector,
    upstream_pool: &Arc<UpstreamPool>,
    is_https: bool,
    waiting_room_set_cookie: Option<String>,
) -> Result<Response<RespBody>> {
    let client_id = decision.client_id.as_str();
    let cfg = core.get_config();
    let eff_mode = route.mode.unwrap_or(cfg.server.mode);
    let eff_deceive = eff_mode == GuardMode::Deceive && route.deceive_enabled;
    let bundle = core.rules.snapshot();
    let dec = &bundle.deception;
    let token_str = decision.canary_token.as_deref().unwrap_or("");
    let upstream_uri: Uri = ctx.upstream.parse()?;
    let scheme = upstream_uri.scheme_str().unwrap_or("http");
    let host = upstream_uri
        .host()
        .ok_or_else(|| anyhow!("missing upstream host"))?
        .to_string();
    let port = upstream_uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });

    let path_and_query = orig_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    // Proxy-Origin Desync Guard: refuse non-canonical traversal/CRLF URIs when strict_path_forwarding is enabled
    if cfg.server.strict_path_forwarding
        && eff_mode != GuardMode::Monitor
        && (path_and_query.contains("..;")
            || path_and_query.contains('\r')
            || path_and_query.contains('\n'))
    {
        core.telemetry
            .record_http_status(&ctx.route_name, StatusCode::BAD_REQUEST.as_u16());
        return Ok(json_response(
            StatusCode::BAD_REQUEST,
            serde_json::json!({
                "blocked_by": "NanoWAF",
                "request_id": ctx.request_id,
                "reason": "L0-PATH-DESYNC",
            }),
        ));
    }

    let orig_client_host = ctx.header("host").filter(|h| !h.is_empty());
    let preserve_host = route.preserve_host && orig_client_host.is_some();
    let dynamic_path_active = dynamic::dynamic_path_matches(&route.dynamic_protect, &ctx.path);

    let build_upstream_req = |body_clone: Bytes| -> Result<Request<Full<Bytes>>> {
        let mut req_builder = Request::builder().method(method).uri(path_and_query);
        for (k, v) in orig_headers {
            let kl = k.as_str().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "content-length"
            ) {
                continue;
            }
            // Strip conditional cache validators on dynamically protected paths so upstream
            // serves full 200 bodies instead of 304 and every visit gets freshly polymorphic code.
            if dynamic_path_active
                && matches!(kl.as_str(), "if-none-match" | "if-modified-since")
            {
                continue;
            }
            if preserve_host
                && matches!(
                    kl.as_str(),
                    "x-forwarded-host" | "x-real-ip" | "x-forwarded-proto"
                )
            {
                continue;
            }
            req_builder = req_builder.header(k, v);
        }

        if let (true, Some(orig_host)) = (route.preserve_host, orig_client_host) {
            req_builder = req_builder
                .header("host", orig_host)
                .header("x-forwarded-host", orig_host)
                .header("x-real-ip", &ctx.client_ip)
                .header("x-forwarded-proto", if is_https { "https" } else { "http" });
        } else {
            let host_header =
                if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };
            req_builder = req_builder.header("host", host_header);
        }
        req_builder = req_builder
            .header("content-length", body_clone.len().to_string())
            .header("x-nanowaf-request-id", &ctx.request_id);

        let mut req = req_builder.body(Full::new(body_clone))?;
        if !route.header_rules.is_empty() {
            vip::apply_header_rules_to_map(req.headers_mut(), &route.header_rules, "request");
        }
        Ok(req)
    };

    let timeout_dur = Duration::from_secs(cfg.server.upstream_timeout_secs.max(1));
    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.as_str())
        .to_string();
    let pool_key: UpstreamKey = (scheme.to_string(), connect_host.clone(), port);

    // Fast path: reuse an idle keep-alive connection from the upstream pool; transparently retry once on stale socket.
    let mut pooled_sender: Option<SendRequest<Full<Bytes>>> = None;
    let mut pooled_resp: Option<Response<Incoming>> = None;
    while let Some(mut sender) = upstream_pool.take(&pool_key) {
        if sender.ready().await.is_err() {
            continue;
        }
        let req_try = build_upstream_req(body.clone())?;
        match tokio::time::timeout(timeout_dur, sender.send_request(req_try)).await {
            Ok(Ok(resp)) => {
                pooled_sender = Some(sender);
                pooled_resp = Some(resp);
                break;
            }
            Ok(Err(_)) => {
                // Idle keep-alive socket was closed by upstream; try another or dial fresh.
                continue;
            }
            Err(_) => {
                return Err(anyhow!(
                    "upstream {} response timed out after {}s",
                    scheme.to_ascii_uppercase(),
                    timeout_dur.as_secs()
                ));
            }
        }
    }

    let (upstream_sender, upstream_resp): (SendRequest<Full<Bytes>>, Response<Incoming>) =
        if let (Some(sender), Some(resp)) = (pooled_sender, pooled_resp) {
            (sender, resp)
        } else {
            let upstream_req = build_upstream_req(body)?;
            let tcp = tokio::time::timeout(
                timeout_dur,
                TcpStream::connect((connect_host.as_str(), port)),
            )
            .await
            .map_err(|_| {
                anyhow!(
                    "upstream TCP connect timed out after {}s",
                    timeout_dur.as_secs()
                )
            })??;
            let _ = tcp.set_nodelay(true);

            if scheme == "https" {
                let server_name = rustls::pki_types::ServerName::try_from(connect_host.clone())
                    .map_err(|_| anyhow!("invalid TLS server name: {connect_host}"))?;
                let tls_stream =
                    tokio::time::timeout(timeout_dur, tls_connector.connect(server_name, tcp))
                        .await
                        .map_err(|_| anyhow!("upstream TLS handshake timed out"))??;
                let io = TokioIo::new(tls_stream);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let resp = tokio::time::timeout(timeout_dur, sender.send_request(upstream_req))
                    .await
                    .map_err(|_| anyhow!("upstream HTTPS response timed out"))??;
                (sender, resp)
            } else {
                let io = TokioIo::new(tcp);
                let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let resp = tokio::time::timeout(timeout_dur, sender.send_request(upstream_req))
                    .await
                    .map_err(|_| anyhow!("upstream HTTP response timed out"))??;
                (sender, resp)
            }
        };

    let status = upstream_resp.status();
    core.agent.record_upstream_status(client_id, status.as_u16());

    let (resp_parts, mut resp_body) = upstream_resp.into_parts();
    let upstream_wants_close = resp_parts
        .headers
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("close"))
        .unwrap_or(false);
    let resp_ct = resp_parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let is_public_cached = resp_parts
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("public"))
        .unwrap_or(false);

    // 1. Upstream 5xx error sanitization + subtle timing jitter for scanner/suspect clients (Zero-Oracle)
    if cfg.response_guard.enabled
        && cfg.response_guard.sanitize_5xx_errors
        && status.is_server_error()
        && decision.is_scanner_or_suspect
        && eff_mode != GuardMode::Monitor
    {
        let jitter_ms = 25 + (xxh3_64(ctx.request_id.as_bytes()) % 75);
        tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
        core.telemetry
            .record_http_status(&ctx.route_name, StatusCode::INTERNAL_SERVER_ERROR.as_u16());
        return Ok(json_response_with_chaos(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({
                "error": "internal_server_error",
                "reference": ctx.request_id,
            }),
            dec,
            token_str,
            eff_deceive,
            !(cfg.l2_agent.exempt_loopback_auto_ban && is_loopback_ip(&ctx.client_ip)),
            false,
            &decision.clear_cookies,
        ));
    }

    let include_chaos_cookies =
        !(cfg.l2_agent.exempt_loopback_auto_ban && is_loopback_ip(&ctx.client_ip));

    // 2. Scanner/suspect 404 Chaos HTML takeover (poisons Wappalyzer/WhatWeb/EHole/ObserverWard/Nuclei without touching real 200 pages!)
    if eff_deceive
        && status == StatusCode::NOT_FOUND
        && decision.is_scanner_or_suspect
        && dec.fingerprint.enabled
        && dec.fingerprint.chaos_html_on_scanner_4xx
    {
        let empty_vars = HashMap::new();
        let html = render_template(&dec.fingerprint.chaos_html_snippet, &empty_vars, token_str);
        let bytes = Bytes::from(html.into_bytes());
        let mut b = Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("content-type", "text/html; charset=utf-8")
            .header("content-length", bytes.len().to_string())
            .header("cache-control", "no-store");
        if dec.fingerprint.chaos_mode {
            b = append_chaos_headers(b, dec, token_str, include_chaos_cookies);
        }
        b = append_clear_cookies(b, &decision.clear_cookies);
        b = append_matching_lure_headers(b, dec, ctx, status, true, is_public_cached, token_str);
        core.telemetry
            .record_http_status(&ctx.route_name, StatusCode::NOT_FOUND.as_u16());
        return Ok(b.body(full_body(bytes)).unwrap());
    }

    let is_sse = resp_ct
        .as_deref()
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    let resp_encoding = resp_parts
        .headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let is_encoded_resp = resp_encoding.is_some();
    let dynamic_eligible = dynamic_path_active
        && status.is_success()
        && dynamic::content_type_is_dynamic_target(&route.dynamic_protect, resp_ct.as_deref());
    let is_text_ct = resp_ct
        .as_deref()
        .map(|ct| {
            let l = ct.to_ascii_lowercase();
            l.contains("text/")
                || l.contains("json")
                || l.contains("xml")
                || l.contains("html")
                || l.contains("javascript")
                || l.contains("ecmascript")
        })
        .unwrap_or(true);
    let should_buffer_text =
        (cfg.response_guard.enabled || dynamic_eligible || route.tamper.enabled)
            && !is_sse
            && is_text_ct;
    let mut buffer_limit = 0usize;
    if cfg.response_guard.enabled {
        buffer_limit = buffer_limit.max(32_768);
    }
    if route.tamper.enabled {
        buffer_limit = buffer_limit.max(512 * 1024);
    }
    if dynamic_eligible {
        buffer_limit = buffer_limit.max(route.dynamic_protect.effective_max_body_bytes());
    }

    // Peek first chunk(s) on textual responses for L3 DLP, Error-Oracle Guard & Dynamic Protection!
    let mut prefetched: Vec<Frame<Bytes>> = Vec::new();
    let mut inspect_buf = Vec::new();
    let mut stream_exhausted = false;
    if should_buffer_text {
        while inspect_buf.len() <= buffer_limit {
            match resp_body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        inspect_buf.extend_from_slice(data);
                    }
                    prefetched.push(frame);
                }
                Some(Err(_)) | None => {
                    stream_exhausted = true;
                    break;
                }
            }
        }
        if cfg.response_guard.enabled && !inspect_buf.is_empty() {
            let inspect_slice = &inspect_buf[..inspect_buf.len().min(32_768)];
            let guard_res = core.inspect_upstream_response(
                ctx,
                client_id,
                resp_ct.as_deref(),
                inspect_slice,
            );
            if guard_res.should_block_leak && eff_mode != GuardMode::Monitor {
                core.telemetry
                    .record_http_status(&ctx.route_name, StatusCode::BAD_GATEWAY.as_u16());
                return Ok(json_response(
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({
                        "blocked_by": "NanoWAF",
                        "request_id": ctx.request_id,
                        "reason": "L3-RESPONSE-DLP",
                    }),
                ));
            }
        }
    }

    // Optional user-enabled HTML/robots lure injection (only on non-cached, small fully-buffered textual responses)
    let mut mutated_body: Option<Vec<u8>> = None;
    let mut tamper_restored_ct: Option<String> = None;

    // Web Anti-Tamper Integrity Guard (SHA-256 verification + optional automatic snapshot restore)
    if route.tamper.enabled && stream_exhausted && !is_encoded_resp {
        if let vip::TamperCheckResult::Tampered {
            path: t_path,
            expected_sha256,
            actual_sha256,
            auto_restore,
            alert_only,
            restore_body,
            restore_content_type,
        } = vip::check_response_tamper(&route.tamper, &ctx.path, status.as_u16(), &inspect_buf)
        {
            core.record_gate_event(
                ctx,
                if alert_only { Action::Monitor } else { Action::Block },
                if auto_restore && !alert_only { 200 } else if alert_only { status.as_u16() } else { 503 },
                "GATE-TAMPER",
                "web_tamper",
                format!(
                    "Web page `{t_path}` tampered on `{}` (expected {}.., got {}..; {})",
                    route.name,
                    &expected_sha256[..expected_sha256.len().min(12)],
                    &actual_sha256[..actual_sha256.len().min(12)],
                    if alert_only {
                        "alert_only"
                    } else if auto_restore {
                        "auto_restored"
                    } else {
                        "blocked"
                    }
                ),
            );
            core.notify_alert(AlertMessage {
                category: "tamper".into(),
                severity: "critical".into(),
                title: format!("Web tamper alert · {}", route.name),
                site: route.name.clone(),
                client_ip: ctx.client_ip.clone(),
                path: t_path.clone(),
                reason: "GATE-TAMPER".into(),
                details: format!(
                    "Content hash mismatch on `{t_path}` (expected {}.. != actual {}..); action: {}",
                    &expected_sha256[..expected_sha256.len().min(12)],
                    &actual_sha256[..actual_sha256.len().min(12)],
                    if alert_only { "alert only" } else if auto_restore { "restored clean snapshot" } else { "blocked access" }
                ),
            });
            if !alert_only {
                if auto_restore {
                    mutated_body = Some(restore_body.into_bytes());
                    tamper_restored_ct = Some(restore_content_type);
                } else {
                    core.telemetry.record_http_status(&ctx.route_name, 503);
                    let html = vip::build_maintenance_page(
                        &route.name,
                        &ctx.request_id,
                        &ctx.client_ip,
                        &cfg.error_pages,
                    );
                    return Ok(html_response(StatusCode::SERVICE_UNAVAILABLE, html));
                }
            }
        }
    }

    if eff_deceive && stream_exhausted && !is_public_cached && !is_encoded_resp && mutated_body.is_none() {
        let is_html = resp_ct
            .as_deref()
            .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false);
        if let Some(new_body) = apply_body_lures(
            dec,
            ctx,
            status,
            decision.is_scanner_or_suspect,
            is_html,
            &inspect_buf,
            token_str,
        ) {
            mutated_body = Some(new_body);
        }
    }

    // Polymorphic AST-level HTML/JS Dynamic Protection:
    // - Transparently decodes gzip/deflate/br/zstd upstream responses
    // - Protects static JS/HTML even when upstream sets `Cache-Control: public`
    // - Re-compresses with fast gzip if client advertised `Accept-Encoding: gzip`
    let mut dynamic_protected = false;
    let mut mutated_encoding: Option<&'static str> = None;
    if dynamic_eligible && stream_exhausted && mutated_body.is_none() {
        let max_bytes = route.dynamic_protect.effective_max_body_bytes();
        let plain_opt: Option<std::borrow::Cow<'_, [u8]>> = match resp_encoding.as_deref() {
            Some(enc) => dynamic::decompress_response_body(enc, &inspect_buf, max_bytes)
                .map(std::borrow::Cow::Owned),
            None => Some(std::borrow::Cow::Borrowed(&inspect_buf)),
        };
        if let Some(plain_bytes) = plain_opt {
            if let Some(obfuscated) = dynamic::apply_dynamic_protection(
                &route.dynamic_protect,
                &ctx.path,
                resp_ct.as_deref(),
                &plain_bytes,
            ) {
                dynamic_protected = true;
                let client_wants_gzip = dynamic::client_accepts_gzip(ctx.header("accept-encoding"));
                if client_wants_gzip && obfuscated.len() >= 256 {
                    if let Some(gz) = dynamic::gzip_compress_fast(&obfuscated) {
                        mutated_body = Some(gz);
                        mutated_encoding = Some("gzip");
                    } else {
                        mutated_body = Some(obfuscated);
                    }
                } else {
                    mutated_body = Some(obfuscated);
                }
            }
        }
    }

    // Determine whether active Fingerprint Chaos headers should be emitted on this response
    let should_poison_headers = eff_deceive
        && dec.fingerprint.enabled
        && dec.fingerprint.chaos_mode
        && match dec.fingerprint.poison_mode.as_str() {
            "off" => false,
            "all_4xx" => decision.is_scanner_or_suspect || status.is_client_error(),
            _ => decision.is_scanner_or_suspect,
        };

    let mut builder = Response::builder().status(status);
    let mut has_vary_accept_encoding = false;
    for (k, v) in &resp_parts.headers {
        let kl = k.as_str().to_ascii_lowercase();
        // Always strip configured real backend tech headers (zero business impact)
        if dec.fingerprint.enabled && dec.strip_headers_lower.iter().any(|s| s == &kl) {
            continue;
        }
        // If body length changed, replace stale content-length / transfer-encoding
        if mutated_body.is_some() && matches!(kl.as_str(), "content-length" | "transfer-encoding") {
            continue;
        }
        // When dynamic protection rewrote the response, strip stale compression & caching headers
        if dynamic_protected
            && matches!(
                kl.as_str(),
                "content-encoding"
                    | "etag"
                    | "last-modified"
                    | "cache-control"
                    | "expires"
                    | "pragma"
            )
        {
            continue;
        }
        if kl == "vary"
            && v.to_str()
                .map(|s| s.to_ascii_lowercase().contains("accept-encoding"))
                .unwrap_or(false)
        {
            has_vary_accept_encoding = true;
        }
        builder = builder.header(k, v);
    }

    if dynamic_protected {
        builder = builder.header("cache-control", "no-store, no-cache, must-revalidate, private");
        if let Some(enc) = mutated_encoding {
            builder = builder.header("content-encoding", enc);
            if !has_vary_accept_encoding {
                builder = builder.header("vary", "Accept-Encoding");
            }
        }
    }

    if should_poison_headers {
        builder = append_chaos_headers(builder, dec, token_str, include_chaos_cookies);
    }
    if !decision.clear_cookies.is_empty() {
        builder = append_clear_cookies(builder, &decision.clear_cookies);
    }

    if eff_deceive {
        builder = append_matching_lure_headers(
            builder,
            dec,
            ctx,
            status,
            decision.is_scanner_or_suspect,
            is_public_cached,
            token_str,
        );
    }

    // Keep x-protected-by header on normal traffic; omit when actively poisoning scanners to stay stealthy
    if !should_poison_headers {
        builder = builder.header(
            HeaderName::from_static("x-protected-by"),
            HeaderValue::from_static("NanoWAF"),
        );
    }
    if let Some(ref wr_cookie) = waiting_room_set_cookie {
        if let Ok(hv) = HeaderValue::from_str(wr_cookie) {
            builder = builder.header("set-cookie", hv);
        }
    }
    if let Some(ref ct) = tamper_restored_ct {
        if let Ok(hv) = HeaderValue::from_str(ct) {
            builder = builder.header("content-type", hv);
        }
        builder = builder.header("x-nanowaf-tamper-restored", "1");
    }

    core.telemetry
        .record_http_status(&ctx.route_name, status.as_u16());

    if let Some(new_body) = mutated_body {
        if stream_exhausted && !upstream_wants_close {
            upstream_pool.put(pool_key, upstream_sender);
        }
        let bytes = Bytes::from(new_body);
        builder = builder.header("content-length", bytes.len().to_string());
        let mut resp = builder.body(full_body(bytes)).unwrap();
        if !route.header_rules.is_empty() {
            vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
        }
        return Ok(resp);
    }

    // Fast path for already-drained small/empty responses: return Full body directly (no extra spawn) and recycle pooled socket.
    if (stream_exhausted && prefetched.iter().all(|f| f.is_data()))
        || (!should_buffer_text && resp_body.is_end_stream())
    {
        if !upstream_wants_close {
            upstream_pool.put(pool_key, upstream_sender);
        }
        let mut resp = builder.body(full_body(Bytes::from(inspect_buf)))?;
        if !route.header_rules.is_empty() {
            vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
        }
        return Ok(resp);
    }

    // Zero-copy streaming passthrough for remaining frames (and all binary/SSE responses)
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
    let pool_for_stream = Arc::clone(upstream_pool);
    tokio::spawn(async move {
        for frame in prefetched {
            if tx.send(Ok(frame)).await.is_err() {
                return;
            }
        }
        let mut drained_cleanly = true;
        loop {
            match resp_body.frame().await {
                Some(Ok(frame)) => {
                    if tx.send(Ok(frame)).await.is_err() {
                        drained_cleanly = false;
                        break;
                    }
                }
                Some(Err(_)) => {
                    drained_cleanly = false;
                    break;
                }
                None => break,
            }
        }
        if drained_cleanly && !upstream_wants_close {
            pool_for_stream.put(pool_key, upstream_sender);
        }
    });

    let mut resp = builder.body(BodyExt::boxed(StreamBody::new(ReceiverStream::new(rx))))?;
    if !route.header_rules.is_empty() {
        vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
    }
    Ok(resp)
}

fn lure_trigger_matches(
    trigger: &str,
    ctx: &RequestContext,
    status: StatusCode,
    is_scanner_or_suspect: bool,
    is_public_cached: bool,
) -> bool {
    if let Some(prefix) = trigger.strip_prefix("path_prefix:") {
        return !is_public_cached && ctx.path.starts_with(prefix);
    }
    match trigger {
        "4xx" => status.is_client_error(),
        "scanner" | "suspect" => is_scanner_or_suspect && !is_public_cached,
        "always" => !is_public_cached,
        _ => false,
    }
}

fn append_clear_cookies(
    mut builder: http::response::Builder,
    cookie_names: &[String],
) -> http::response::Builder {
    for name in cookie_names {
        let clean = name.trim();
        if clean.is_empty() || clean.contains([';', '\r', '\n', '=']) {
            continue;
        }
        let val = format!("{clean}=; Path=/; Max-Age=0");
        if let Ok(hv) = HeaderValue::from_str(&val) {
            builder = builder.header("set-cookie", hv);
        }
    }
    builder
}

fn append_chaos_headers(
    mut builder: http::response::Builder,
    dec: &CompiledDeceptionPack,
    token: &str,
    include_cookies: bool,
) -> http::response::Builder {
    let empty_vars = HashMap::new();
    for h in &dec.fingerprint.chaos_headers {
        if !include_cookies && h.name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let rendered = render_template(&h.value, &empty_vars, token);
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_str(&rendered),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder
}

fn append_matching_lure_headers(
    mut builder: http::response::Builder,
    dec: &CompiledDeceptionPack,
    ctx: &RequestContext,
    status: StatusCode,
    is_scanner_or_suspect: bool,
    is_public_cached: bool,
    token: &str,
) -> http::response::Builder {
    let empty_vars = HashMap::new();
    for lure in &dec.lures {
        if lure.place != "header" {
            continue;
        }
        if !lure_trigger_matches(&lure.trigger, ctx, status, is_scanner_or_suspect, is_public_cached)
        {
            continue;
        }
        if let Some(ref hn_str) = lure.header_name {
            let rendered = render_template(&lure.content, &empty_vars, token);
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(hn_str.as_bytes()),
                HeaderValue::from_str(&rendered),
            ) {
                builder = builder.header(hn, hv);
            }
        }
    }
    builder
}

fn apply_body_lures(
    dec: &CompiledDeceptionPack,
    ctx: &RequestContext,
    status: StatusCode,
    is_scanner_or_suspect: bool,
    is_html: bool,
    orig_body: &[u8],
    token: &str,
) -> Option<Vec<u8>> {
    let empty_vars = HashMap::new();
    let mut additions = String::new();
    for lure in &dec.lures {
        if !lure_trigger_matches(&lure.trigger, ctx, status, is_scanner_or_suspect, false) {
            continue;
        }
        match lure.place.as_str() {
            "html_comment" if is_html => {
                let c = render_template(&lure.content, &empty_vars, token);
                additions.push_str("\n<!-- ");
                additions.push_str(&c);
                additions.push_str(" -->");
            }
            "html_script" if is_html => {
                let c = render_template(&lure.content, &empty_vars, token);
                additions.push_str("\n<script>");
                additions.push_str(&c);
                additions.push_str("</script>");
            }
            "robots" if ctx.path.eq_ignore_ascii_case("/robots.txt") => {
                let c = render_template(&lure.content, &empty_vars, token);
                additions.push('\n');
                additions.push_str(&c);
            }
            _ => {}
        }
    }
    if additions.is_empty() {
        return None;
    }
    let mut out = String::from_utf8_lossy(orig_body).into_owned();
    if is_html {
        if let Some(idx) = out.to_ascii_lowercase().rfind("</body>") {
            out.insert_str(idx, &additions);
        } else {
            out.push_str(&additions);
        }
    } else {
        out.push_str(&additions);
    }
    Some(out.into_bytes())
}

fn build_deception_http_response(
    dresp: &DeceptionResponse,
    dec: &CompiledDeceptionPack,
    token: &str,
    include_chaos: bool,
    include_chaos_cookies: bool,
    clear_cookies: &[String],
) -> Response<RespBody> {
    let status = StatusCode::from_u16(dresp.status).unwrap_or(StatusCode::OK);
    let bytes = Bytes::from(dresp.body.clone());
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", &dresp.content_type)
        .header("content-length", bytes.len().to_string())
        .header("cache-control", "no-store");

    let mut has_server = false;
    for (k, v) in &dresp.headers {
        if !include_chaos_cookies && k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        if k.eq_ignore_ascii_case("server") {
            has_server = true;
        }
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    // Avoid duplicating chaos headers if build_sinkhole_response already embedded them
    if include_chaos && !has_server && dec.fingerprint.enabled && dec.fingerprint.chaos_mode {
        builder = append_chaos_headers(builder, dec, token, include_chaos_cookies);
    }
    if !clear_cookies.is_empty() {
        builder = append_clear_cookies(builder, clear_cookies);
    }
    builder.body(full_body(bytes)).unwrap()
}

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn accepts_html(header_map: &HashMap<String, String>) -> bool {
    header_map
        .get("accept")
        .map(|v| v.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn html_response(status: StatusCode, html: String) -> Response<RespBody> {
    let bytes = Bytes::from(html.into_bytes());
    Response::builder()
        .status(status)
        .header("content-type", "text/html; charset=utf-8")
        .header("content-length", bytes.len().to_string())
        .header("cache-control", "no-store")
        .header("x-protected-by", "NanoWAF")
        .body(full_body(bytes))
        .unwrap()
}

fn json_response(status: StatusCode, payload: serde_json::Value) -> Response<RespBody> {
    let bytes = Bytes::from(payload.to_string());
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", bytes.len().to_string())
        .header("x-protected-by", "NanoWAF")
        .body(full_body(bytes))
        .unwrap()
}

fn json_response_with_cookie(
    status: StatusCode,
    payload: serde_json::Value,
    set_cookie: &str,
) -> Response<RespBody> {
    let bytes = Bytes::from(payload.to_string());
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", bytes.len().to_string())
        .header("set-cookie", set_cookie)
        .header("cache-control", "no-store")
        .header("x-protected-by", "NanoWAF")
        .body(full_body(bytes))
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn json_response_with_chaos(
    status: StatusCode,
    payload: serde_json::Value,
    dec: &CompiledDeceptionPack,
    token: &str,
    include_chaos: bool,
    include_chaos_cookies: bool,
    include_branding: bool,
    clear_cookies: &[String],
) -> Response<RespBody> {
    let bytes = Bytes::from(payload.to_string());
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .header("content-length", bytes.len().to_string())
        .header("cache-control", "no-store");
    if include_branding {
        builder = builder.header("x-protected-by", "NanoWAF");
    }
    if include_chaos && dec.fingerprint.enabled && dec.fingerprint.chaos_mode {
        builder = append_chaos_headers(builder, dec, token, include_chaos_cookies);
    }
    if !clear_cookies.is_empty() {
        builder = append_clear_cookies(builder, clear_cookies);
    }
    builder.body(full_body(bytes)).unwrap()
}
