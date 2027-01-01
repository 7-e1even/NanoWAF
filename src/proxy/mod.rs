pub mod acme;
pub mod bot_verify;
pub mod dynamic;
pub mod gates;
pub mod ja4;
pub mod proxy_protocol;
pub mod sni;
pub mod sso_ext;
pub mod stream;
pub mod upstream;
pub mod vip;

use crate::alerts::AlertMessage;
use crate::config::{
    is_loopback_ip, strip_host_port, verify_password, AppConfig, CcAction, GuardMode, RouteConfig,
    SiteType,
};
use crate::deception::{
    is_server_signature_etag, perturb_favicon_bytes, render_template, request_template_vars,
    sanitize_default_error_page_html, CompiledDeceptionPack, DeceptionResponse,
};
use crate::normalize::resolve_client_ip_with_set;
use crate::pipeline::{ListenerStatus, NanoWafCore};
use crate::types::{Action, InspectionDecision, RequestContext};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use dashmap::DashMap;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body as _, Frame, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Component, Path as FsPath, PathBuf};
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
    let initial_cfg = core.get_config();
    let tls_acceptor = Arc::new(RwLock::new(build_tls_acceptor_from_config(
        core.cert_resolver.clone(),
        &initial_cfg,
    )?));
    let tls_connector = build_tls_connector(false);
    let tls_connector_h2 = build_tls_connector(true);
    let upstream_pool = Arc::new(UpstreamPool::default());

    // Spawn background active health checker, L4 TCP stream proxy, ACME renewal & retention/report schedulers
    upstream::spawn_health_check_loop(Arc::clone(&core));
    tokio::spawn(stream::run_stream_proxy_manager(Arc::clone(&core)));
    acme::spawn_acme_renewal_loop(Arc::clone(&core));
    core.spawn_background_schedulers();

    // Hot-rebuild TlsAcceptor when global SSL protocol settings or HTTP/2 flags change
    {
        let core_tls = Arc::clone(&core);
        let acceptor_slot = Arc::clone(&tls_acceptor);
        tokio::spawn(async move {
            loop {
                core_tls.tls_reload_notify.notified().await;
                let cfg = core_tls.get_config();
                match build_tls_acceptor_from_config(core_tls.cert_resolver.clone(), &cfg) {
                    Ok(next) => {
                        *acceptor_slot.write() = next;
                        info!("Reloaded TLS acceptor (protocols={:?})", cfg.server.ssl_protocols);
                    }
                    Err(e) => warn!("Failed to reload TLS acceptor: {e}"),
                }
            }
        });
    }

    let mut active_listeners: HashMap<String, (u16, tokio::sync::watch::Sender<bool>)> =
        HashMap::new();

    // Initial startup bind: fail fast if the primary `server.proxy_listen` port cannot bind.
    let initial_default = initial_cfg.server.proxy_listen.clone();
    let default_listener = TcpListener::bind(&initial_default).await?;
    let default_bound_port = default_listener.local_addr()?.port();
    let (def_tx, def_rx) = tokio::sync::watch::channel(false);
    spawn_listener_task(
        default_listener,
        initial_default.clone(),
        default_bound_port,
        Arc::clone(&core),
        Arc::clone(&tls_acceptor),
        tls_connector.clone(),
        tls_connector_h2.clone(),
        Arc::clone(&upstream_pool),
        def_rx,
    );
    active_listeners.insert(initial_default.clone(), (default_bound_port, def_tx));

    reconcile_proxy_listeners(
        &core,
        &tls_acceptor,
        &tls_connector,
        &tls_connector_h2,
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
            &tls_connector_h2,
            &upstream_pool,
            &mut active_listeners,
        )
        .await;
    }
}

async fn reconcile_proxy_listeners(
    core: &Arc<NanoWafCore>,
    tls_acceptor: &Arc<RwLock<TlsAcceptor>>,
    tls_connector: &TlsConnector,
    tls_connector_h2: &TlsConnector,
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
                    Arc::clone(tls_acceptor),
                    tls_connector.clone(),
                    tls_connector_h2.clone(),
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
    tls_acceptor: Arc<RwLock<TlsAcceptor>>,
    tls_connector: TlsConnector,
    tls_connector_h2: TlsConnector,
    upstream_pool: Arc<UpstreamPool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    if core.cert_resolver.has_any_cert() {
        info!("NanoWAF reverse proxy listening on http(s)://{listen_addr} (TLS SNI + HTTP/2 ALPN + WS enabled)");
    } else {
        info!("NanoWAF reverse proxy listening on http://{listen_addr} (HTTP/1.1 + WS enabled)");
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
            let tls_connector_h2 = tls_connector_h2.clone();
            let tls_acceptor = Arc::clone(&tls_acceptor);
            let upstream_pool = Arc::clone(&upstream_pool);

            tokio::spawn(async move {
                let peer_ip_str = peer_addr.ip().to_string();
                let cfg_now = core.get_config();
                let ip_idx_now = core.ip_index_for(&cfg_now);
                // PROXY Protocol v1/v2 is ONLY trusted when the direct TCP peer is in `trusted_proxies`.
                let use_proxy_proto = cfg_now.port_uses_proxy_protocol(local_port)
                    && !ip_idx_now.trusted_proxies.is_empty()
                    && ip_idx_now.trusted_proxies.contains_str(&peer_ip_str);
                let has_certs = core.cert_resolver.has_any_cert();
                let acceptor_now = tls_acceptor.read().clone();

                let result = if use_proxy_proto {
                    let (pp_hdr, mut prefixed) = match proxy_protocol::parse_proxy_protocol_stream(
                        stream,
                        Duration::from_secs(3),
                    )
                    .await
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!("PROXY protocol parse error from {peer_addr} on :{local_port}: {e}");
                            return;
                        }
                    };
                    let effective_peer = pp_hdr.and_then(|h| h.src_addr).unwrap_or(peer_addr);
                    let use_tls = if has_certs {
                        let peek = prefixed.peek_up_to(2, Duration::from_millis(50)).await;
                        peek.len() >= 2 && peek[0] == 0x16 && peek[1] == 0x03
                    } else {
                        false
                    };
                    if use_tls {
                        let peek = prefixed.peek_up_to(2048, Duration::from_millis(50)).await;
                        let conn_ja4 = if peek.len() >= 43 {
                            ja4::parse_client_hello_ja4(peek).map(|fp| fp.ja4)
                        } else {
                            None
                        };
                        let ja4_arc = Arc::new(conn_ja4);
                        let svc = service_fn(move |req| {
                            handle_request(
                                req,
                                effective_peer,
                                local_port,
                                Arc::clone(&core),
                                tls_connector.clone(),
                                tls_connector_h2.clone(),
                                Arc::clone(&upstream_pool),
                                (*ja4_arc).clone(),
                                true,
                            )
                        });
                        match acceptor_now.accept(prefixed).await {
                            Ok(tls_stream) => {
                                let io = TokioIo::new(tls_stream);
                                ServerBuilder::new(TokioExecutor::new())
                                    .serve_connection_with_upgrades(io, svc)
                                    .await
                            }
                            Err(e) => {
                                warn!("TLS handshake failed from {effective_peer} on :{local_port}: {e}");
                                return;
                            }
                        }
                    } else {
                        let svc = service_fn(move |req| {
                            handle_request(
                                req,
                                effective_peer,
                                local_port,
                                Arc::clone(&core),
                                tls_connector.clone(),
                                tls_connector_h2.clone(),
                                Arc::clone(&upstream_pool),
                                None,
                                false,
                            )
                        });
                        let io = TokioIo::new(prefixed);
                        ServerBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await
                    }
                } else {
                    // Fast path (no PROXY protocol wrapper): zero overhead
                    let use_tls = if has_certs {
                        let mut probe = [0u8; 2];
                        matches!(
                            tokio::time::timeout(Duration::from_millis(50), stream.peek(&mut probe))
                                .await,
                            Ok(Ok(n)) if n >= 2 && probe[0] == 0x16 && probe[1] == 0x03
                        )
                    } else {
                        false
                    };

                    if use_tls {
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
                                tls_connector_h2.clone(),
                                Arc::clone(&upstream_pool),
                                (*ja4_arc).clone(),
                                true,
                            )
                        });
                        match acceptor_now.accept(stream).await {
                            Ok(tls_stream) => {
                                let io = TokioIo::new(tls_stream);
                                ServerBuilder::new(TokioExecutor::new())
                                    .serve_connection_with_upgrades(io, svc)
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
                                tls_connector_h2.clone(),
                                Arc::clone(&upstream_pool),
                                None,
                                false,
                            )
                        });
                        let io = TokioIo::new(stream);
                        ServerBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await
                    }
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
fn build_tls_acceptor_from_config(
    resolver: Arc<dyn ResolvesServerCert>,
    app_cfg: &AppConfig,
) -> Result<TlsAcceptor> {
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut versions: Vec<&'static tokio_rustls::rustls::SupportedProtocolVersion> = Vec::new();
    for proto in &app_cfg.server.ssl_protocols {
        match proto.trim().to_ascii_lowercase().as_str() {
            "tlsv1.3" | "tls1.3" | "1.3" => {
                if !versions.contains(&&tokio_rustls::rustls::version::TLS13) {
                    versions.push(&tokio_rustls::rustls::version::TLS13);
                }
            }
            "tlsv1.2" | "tls1.2" | "1.2" => {
                if !versions.contains(&&tokio_rustls::rustls::version::TLS12) {
                    versions.push(&tokio_rustls::rustls::version::TLS12);
                }
            }
            _ => {}
        }
    }
    if versions.is_empty() {
        versions.push(&tokio_rustls::rustls::version::TLS13);
        versions.push(&tokio_rustls::rustls::version::TLS12);
    }

    let mut cfg = TlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)?
        .with_no_client_auth()
        .with_cert_resolver(resolver);

    let any_h2 = app_cfg
        .routes
        .iter()
        .any(|r| r.enabled && r.http2_enabled);
    cfg.alpn_protocols = if any_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

#[allow(deprecated)]
fn build_tls_connector(enable_h2: bool) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    if enable_h2 {
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    } else {
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    TlsConnector::from(Arc::new(cfg))
}

#[allow(clippy::too_many_arguments)]
async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    local_port: u16,
    core: Arc<NanoWafCore>,
    tls_connector: TlsConnector,
    tls_connector_h2: TlsConnector,
    upstream_pool: Arc<UpstreamPool>,
    conn_ja4: Option<String>,
    is_https: bool,
) -> Result<Response<RespBody>, Infallible> {
    let stealth_on = core.config.read().stealth.enabled;
    let Ok(mut resp) = handle_request_inner(
        req,
        peer_addr,
        local_port,
        core,
        tls_connector,
        tls_connector_h2,
        upstream_pool,
        conn_ja4,
        is_https,
    )
    .await;
    if stealth_on {
        resp.headers_mut().remove("x-protected-by");
        resp.headers_mut().remove("x-nanowaf-tamper-restored");
    }
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn handle_request_inner(
    mut req: Request<Incoming>,
    peer_addr: SocketAddr,
    local_port: u16,
    core: Arc<NanoWafCore>,
    tls_connector: TlsConnector,
    tls_connector_h2: TlsConnector,
    upstream_pool: Arc<UpstreamPool>,
    conn_ja4: Option<String>,
    is_https: bool,
) -> Result<Response<RespBody>, Infallible> {
    let req_started = Instant::now();
    let request_id = uuid::Uuid::new_v4().to_string();
    let cfg = core.get_config();

    let on_client_upgrade: Option<OnUpgrade> = if is_websocket_upgrade(req.headers()) {
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let (parts, incoming_body) = req.into_parts();
    let method = parts.method.to_string();
    let raw_uri = parts.uri.to_string();
    let orig_path = parts.uri.path().to_string();
    // Accept neutral stealth edge prefix (e.g. `/_v/...`) seamlessly alongside `/_nanowaf/...`
    let edge_prefix = cfg.stealth.normalized_edge_prefix();
    let path = if cfg.stealth.enabled && orig_path.starts_with(&edge_prefix) {
        let rest = &orig_path[edge_prefix.len()..];
        if rest.starts_with("/challenge/")
            || rest.starts_with("/auth/")
            || rest.starts_with("/sso/")
            || rest.starts_with("/waiting-room/")
        {
            format!("/_nanowaf{rest}")
        } else {
            orig_path
        }
    } else {
        orig_path
    };
    let query = parts.uri.query().unwrap_or("").to_string();
    let version = format!("{:?}", parts.version);

    let mut headers_vec = Vec::with_capacity(parts.headers.len() + 1);
    let mut header_map = HashMap::with_capacity(parts.headers.len() + 1);
    for (name, value) in &parts.headers {
        let k = name.as_str().to_string();
        let v = String::from_utf8_lossy(value.as_bytes()).into_owned();
        header_map.insert(k.to_ascii_lowercase(), v.clone());
        headers_vec.push((k, v));
    }
    // HTTP/2 carries the target host in the `:authority` pseudo-header (`parts.uri.authority()`) rather than `Host`.
    if !header_map.contains_key("host") {
        if let Some(auth) = parts.uri.authority() {
            let auth_str = auth.as_str().to_string();
            header_map.insert("host".to_string(), auth_str.clone());
            headers_vec.push(("host".to_string(), auth_str));
        }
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
    let ip_index = core.ip_index_for(&cfg);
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
        _ => resolve_client_ip_with_set(&peer_ip, src_hdr_val, &ip_index.trusted_proxies),
    };

    let host_hdr = header_map.get("host").map(|s| s.as_str());

    // Serve ACME HTTP-01 validation tokens directly at edge before HTTPS redirects / auth / WAF
    if parts.method == Method::GET {
        if let Some(tok) = path.strip_prefix(acme::ACME_CHALLENGE_PREFIX) {
            if let Some(key_auth) = core.acme_challenges.get(tok) {
                return Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain; charset=utf-8")
                    .header("cache-control", "no-store")
                    .body(full_body(Bytes::from(key_auth)))
                    .unwrap());
            }
        }
    }

    let route = cfg
        .match_route_with_host_and_port(host_hdr, &path, Some(local_port))
        .clone();

    // Automatic HTTP -> HTTPS redirect (skips ACME HTTP-01 verification paths)
    if !is_https && route.force_https && !path.starts_with("/.well-known/acme-challenge/") {
        let host_clean = host_hdr
            .map(strip_host_port)
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "localhost".to_string());
        let target_authority = match route.https_port {
            Some(p) if p != 443 => format!("{host_clean}:{p}"),
            _ => host_clean,
        };
        let pq = gates::normalize_safe_redirect_uri(
            parts
                .uri
                .path_and_query()
                .map(|x| x.as_str())
                .unwrap_or("/"),
        );
        let location = format!("https://{target_authority}{pq}");
        core.telemetry.record_http_status(&route.name, 308);
        return Ok(Response::builder()
            .status(StatusCode::PERMANENT_REDIRECT)
            .header("location", location)
            .header("cache-control", "no-store")
            .header("x-protected-by", "NanoWAF")
            .body(full_body(Bytes::new()))
            .unwrap());
    }

    // Handle internal NanoWAF gate endpoints BEFORE edge gates & upstream forwarding
    if parts.method == Method::GET && path == vip::WAITING_ROOM_STATUS_PATH {
        let target_path = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("target="))
            .map(|raw| {
                let decoded = raw.replace("%2F", "/").replace("%2f", "/");
                let safe = gates::normalize_safe_redirect_uri(&decoded);
                safe.split('?').next().unwrap_or("/").to_string()
            })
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
        if let Some(retry_after) = core.check_edge_challenge_lockout(&client_ip) {
            core.telemetry.record_http_status(&route.name, 429);
            return Ok(Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("content-type", "application/json; charset=utf-8")
                .header("retry-after", retry_after.to_string())
                .header("cache-control", "no-store")
                .header("x-protected-by", "NanoWAF")
                .body(full_body(Bytes::from(
                    serde_json::json!({
                        "ok": false,
                        "error": "too_many_challenge_failures",
                        "retry_after_secs": retry_after,
                    })
                    .to_string(),
                )))
                .unwrap());
        }
        let ua = header_map.get("user-agent").map(|s| s.as_str()).unwrap_or("");
        match serde_json::from_slice::<ChallengeVerifyPayload>(&body_bytes) {
            Ok(payload) => {
                let target_route = payload
                    .redirect
                    .as_deref()
                    .map(gates::normalize_safe_redirect_uri)
                    .map(|r| {
                        let rpath = r.split('?').next().unwrap_or("/");
                        cfg.match_route_with_host_and_port(host_hdr, rpath, Some(local_port))
                            .clone()
                    })
                    .unwrap_or_else(|| route.clone());
                match gates::check_challenge_solution_with_mode(
                    &payload.ticket,
                    &payload.solution,
                    &target_route.id,
                    &client_ip,
                ) {
                    Ok((verified_mode, verified_nonce)) => {
                        let needs_slide = verified_mode == "slide" || verified_mode == "strict";
                        if (target_route.captcha.require_browser_telemetry || needs_slide)
                            && payload.telemetry.is_none()
                        {
                            core.record_edge_challenge_failure(&client_ip);
                            core.agent
                                .record_automation_signal(&client_ip, &client_ip, 50);
                            core.record_challenge_log(
                                &request_id,
                                "captcha",
                                &client_ip,
                                &target_route.name,
                                host_hdr.unwrap_or(""),
                                &path,
                                "",
                                "failed",
                                "Missing required browser anti-automation telemetry".into(),
                            );
                            core.telemetry.record_http_status(&target_route.name, 403);
                            return Ok(json_response(
                                StatusCode::FORBIDDEN,
                                serde_json::json!({
                                    "ok": false,
                                    "error": "missing_browser_telemetry"
                                }),
                            ));
                        }
                        if needs_slide {
                            if let Some(ref tel) = payload.telemetry {
                                if let Err(slide_err) = gates::evaluate_slide_telemetry(tel) {
                                    core.record_edge_challenge_failure(&client_ip);
                                    core.record_challenge_log(
                                        &request_id,
                                        "captcha",
                                        &client_ip,
                                        &target_route.name,
                                        host_hdr.unwrap_or(""),
                                        &path,
                                        "",
                                        "failed",
                                        format!("Slide verification rejected: {slide_err}"),
                                    );
                                    core.telemetry.record_http_status(&target_route.name, 403);
                                    return Ok(json_response(
                                        StatusCode::FORBIDDEN,
                                        serde_json::json!({
                                            "ok": false,
                                            "error": slide_err
                                        }),
                                    ));
                                }
                            }
                        }
                        if target_route.captcha.verify_browser_telemetry {
                            if let Some(ref tel) = payload.telemetry {
                                let verdict = gates::evaluate_challenge_telemetry(tel, ua);
                                if verdict.suspicious {
                                    core.record_edge_challenge_failure(&client_ip);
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
                                    core.record_challenge_log(
                                        &request_id,
                                        "captcha",
                                        &client_ip,
                                        &target_route.name,
                                        host_hdr.unwrap_or(""),
                                        &path,
                                        "",
                                        "failed",
                                        format!(
                                            "Browser automation detected ({})",
                                            verdict.reasons.join(",")
                                        ),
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
                        if !gates::consume_challenge_nonce(&verified_nonce) {
                            core.record_edge_challenge_failure(&client_ip);
                            core.telemetry.record_http_status(&target_route.name, 403);
                            return Ok(json_response(
                                StatusCode::FORBIDDEN,
                                serde_json::json!({ "ok": false, "error": "ticket_replayed" }),
                            ));
                        }
                        core.record_edge_challenge_success(&client_ip);
                        let ttl = target_route.captcha.ttl_secs.max(60);
                        let token = gates::issue_captcha_cookie_with_mode(
                            &target_route.id,
                            verified_mode,
                            &client_ip,
                            ua,
                            ttl,
                        );
                        let cookie = format!(
                            "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                            gates::CAPTCHA_COOKIE_NAME,
                            token,
                            ttl
                        );
                        core.record_challenge_log(
                            &request_id,
                            "captcha",
                            &client_ip,
                            &target_route.name,
                            host_hdr.unwrap_or(""),
                            &path,
                            "",
                            "passed",
                            "Challenge verification passed".into(),
                        );
                        core.telemetry.record_http_status(&target_route.name, 200);
                        return Ok(json_response_with_cookie(
                            StatusCode::OK,
                            serde_json::json!({ "ok": true }),
                            &cookie,
                        ));
                    }
                    Err(err) => {
                        core.record_edge_challenge_failure(&client_ip);
                        core.record_challenge_log(
                            &request_id,
                            "captcha",
                            &client_ip,
                            &target_route.name,
                            host_hdr.unwrap_or(""),
                            &path,
                            "",
                            "failed",
                            format!("Challenge verification failed: {err}"),
                        );
                        core.telemetry.record_http_status(&target_route.name, 403);
                        return Ok(json_response(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({ "ok": false, "error": err }),
                        ));
                    }
                }
            }
            Err(_) => {
                core.record_edge_challenge_failure(&client_ip);
                core.telemetry.record_http_status(&route.name, 403);
                return Ok(json_response(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({ "ok": false, "error": "invalid_payload" }),
                ));
            }
        }
    }

    if parts.method == Method::POST && path == gates::SITE_AUTH_LOGIN_PATH {
        if let Some(retry_after) = core.check_edge_login_lockout(&client_ip) {
            core.telemetry.record_http_status(&route.name, 429);
            return Ok(Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("content-type", "application/json; charset=utf-8")
                .header("retry-after", retry_after.to_string())
                .header("cache-control", "no-store")
                .body(full_body(Bytes::from(
                    serde_json::json!({
                        "ok": false,
                        "error": format!("Too many failed login attempts. Try again in {retry_after}s."),
                        "retry_after_secs": retry_after,
                    })
                    .to_string(),
                )))
                .unwrap());
        }
        match serde_json::from_slice::<SiteAuthLoginPayload>(&body_bytes) {
            Ok(payload) => {
                let target_route = payload
                    .redirect
                    .as_deref()
                    .map(gates::normalize_safe_redirect_uri)
                    .map(|r| {
                        let rpath = r.split('?').next().unwrap_or("/");
                        cfg.match_route_with_host_and_port(host_hdr, rpath, Some(local_port))
                            .clone()
                    })
                    .unwrap_or_else(|| route.clone());
                if target_route.sso_enabled && cfg.sso.enabled {
                    // Only global `cfg.sso.users` may mint a cross-site `nanowaf_sso` cookie.
                    // Per-site `target_route.auth.users` must NEVER be elevated to a global SSO session.
                    let sso_ok = cfg.sso.users.iter().any(|u| {
                        u.username == payload.username
                            && !u.password_hash.is_empty()
                            && verify_password(&payload.password, &u.password_hash)
                    });
                    if sso_ok {
                        core.record_edge_login_success(&client_ip);
                        core.record_challenge_log(
                            &request_id,
                            "auth",
                            &client_ip,
                            &target_route.name,
                            host_hdr.unwrap_or(""),
                            &path,
                            &payload.username,
                            "passed",
                            "Unified SSO login succeeded".into(),
                        );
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
                    core.record_edge_login_failure(&client_ip);
                    core.record_challenge_log(
                        &request_id,
                        "auth",
                        &client_ip,
                        &target_route.name,
                        host_hdr.unwrap_or(""),
                        &path,
                        &payload.username,
                        "failed",
                        "Invalid SSO username or password".into(),
                    );
                    core.telemetry.record_http_status(&target_route.name, 401);
                    return Ok(json_response(
                        StatusCode::UNAUTHORIZED,
                        serde_json::json!({ "ok": false, "error": "Invalid username or password" }),
                    ));
                }
                if gates::verify_site_auth_credentials(
                    &target_route.auth,
                    &payload.username,
                    &payload.password,
                ) {
                    core.record_edge_login_success(&client_ip);
                    core.record_challenge_log(
                        &request_id,
                        "auth",
                        &client_ip,
                        &target_route.name,
                        host_hdr.unwrap_or(""),
                        &path,
                        &payload.username,
                        "passed",
                        "Site identity login succeeded".into(),
                    );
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
                core.record_edge_login_failure(&client_ip);
                core.record_challenge_log(
                    &request_id,
                    "auth",
                    &client_ip,
                    &target_route.name,
                    host_hdr.unwrap_or(""),
                    &path,
                    &payload.username,
                    "failed",
                    "Invalid username or password".into(),
                );
                core.telemetry.record_http_status(&target_route.name, 401);
                return Ok(json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "ok": false, "error": "Invalid username or password" }),
                ));
            }
            Err(_) => {
                core.record_edge_login_failure(&client_ip);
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

    // External Business SSO provider endpoints (OIDC / CAS / LDAP / GitHub / WeCom / DingTalk)
    if path.starts_with("/_nanowaf/sso/") {
        let cookie_hdr = header_map.get("cookie").map(|s| s.as_str());
        if let Some(sso_resp) = handle_external_sso_edge(
            &parts.method,
            &path,
            &query,
            &body_bytes,
            cookie_hdr,
            &core,
            &route,
            &client_ip,
            host_hdr,
        )
        .await
        {
            return Ok(sso_resp);
        }
    }

    let upstream_candidates = core.pick_upstream_candidates(&route, &client_ip);
    let upstream = upstream_candidates
        .first()
        .cloned()
        .unwrap_or_else(|| core.pick_upstream(&route));

    // Prefer direct TLS-peeked JA4; fall back to `x-ja4-fingerprint` ONLY from trusted upstream edge proxies!
    let effective_ja4 = conn_ja4.or_else(|| {
        if ip_index.trusted_proxies.contains_str(&peer_ip) {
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
    let is_allowlisted =
        !ip_index.allowlist.is_empty() && ip_index.allowlist.contains_str(&ctx.client_ip);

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
            vip::verify_sso_cookie_for_config(cookie_hdr, &cfg.sso).is_none()
        } else {
            gates::site_auth_applies_to_path(&route.auth, &ctx.path)
                && !gates::has_valid_site_auth_cookie(cookie_hdr, &route.id, &route.auth)
        };
        if requires_auth {
            core.record_challenge_log(
                &ctx.request_id,
                "auth",
                &ctx.client_ip,
                &route.name,
                ctx.header("host").unwrap_or(""),
                &ctx.path,
                "",
                "issued",
                format!(
                    "Site `{}` requires {} authentication",
                    route.name,
                    if sso_active { "Unified SSO" } else { "identity" }
                ),
            );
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

        // 1.25) Async FCrDNS Friendly Search-Engine Bot Verification (exempts verified SEO crawlers from
        // Waiting Room / CAPTCHA / CC; in `strict` mode blocks spoofed crawler User-Agents with 403)
        let mut is_verified_friendly_bot = false;
        if cfg.server.verify_bot.is_enabled() {
            match core
                .bot_verifier
                .verify(ua, &ctx.client_ip, &cfg.server.verify_bot)
                .await
            {
                bot_verify::BotVerifyOutcome::RealBot { bot_name, hostname } => {
                    is_verified_friendly_bot = true;
                    core.record_challenge_log(
                        &ctx.request_id,
                        "verify_bot",
                        &ctx.client_ip,
                        &route.name,
                        ctx.header("host").unwrap_or(""),
                        &ctx.path,
                        "",
                        "passed",
                        format!("Verified real {bot_name} via FCrDNS ({hostname})"),
                    );
                }
                bot_verify::BotVerifyOutcome::FakeBot { bot_name, reason } => {
                    core.record_challenge_log(
                        &ctx.request_id,
                        "verify_bot",
                        &ctx.client_ip,
                        &route.name,
                        ctx.header("host").unwrap_or(""),
                        &ctx.path,
                        "",
                        "failed",
                        format!("Fake {bot_name} detected via FCrDNS ({reason})"),
                    );
                    if cfg.server.verify_bot.is_strict() {
                        core.record_gate_event(
                            &ctx,
                            Action::Block,
                            403,
                            "GATE-FAKE-BOT",
                            "fake_crawler",
                            format!("Spoofed {bot_name} User-Agent failed FCrDNS verification ({reason})"),
                        );
                        core.telemetry.record_http_status(&route.name, 403);
                        if wants_html && !cfg.server.opaque_block_responses {
                            let html = gates::build_html_block_page_with_custom(
                                "Blocked Fake Crawler",
                                &format!("Client IP failed official {bot_name} FCrDNS verification."),
                                &ctx.request_id,
                                &route.name,
                                &ctx.client_ip,
                                "GATE-FAKE-BOT",
                                false,
                                &cfg.error_pages,
                            );
                            return Ok(html_response(StatusCode::FORBIDDEN, html));
                        }
                        return Ok(json_response(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({
                                "blocked_by": "NanoWAF",
                                "request_id": ctx.request_id,
                                "reason": "GATE-FAKE-BOT",
                                "bot": bot_name,
                            }),
                        ));
                    }
                }
                bot_verify::BotVerifyOutcome::NotClaimed
                | bot_verify::BotVerifyOutcome::LookupError { .. } => {}
            }
        }

        // 1.5) Waiting Room Gate (Unlimited Concurrency Queue)
        if !is_verified_friendly_bot
            && vip::WaitingRoomManager::applies_to_path(&route.waiting_room, &ctx.path)
        {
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
                    core.record_challenge_log(
                        &ctx.request_id,
                        "waiting_room",
                        &ctx.client_ip,
                        &route.name,
                        ctx.header("host").unwrap_or(""),
                        &ctx.path,
                        "",
                        "queued",
                        format!("Queued #{position}/{queue_len} (active {active_count}/{max_concurrent})"),
                    );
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

        // 2) Site Interactive CAPTCHA / PoW / Behavioral Slide Challenge
        let captcha_exempt = is_verified_friendly_bot
            || (!route.captcha.exempt_conditions.is_empty()
                && core.eval_rule_conditions(&ctx, &route.captcha.exempt_conditions, "any"));
        let captcha_triggered = route.captcha.trigger_conditions.is_empty()
            || core.eval_rule_conditions(&ctx, &route.captcha.trigger_conditions, "all");
        if gates::captcha_applies_to_path(&route.captcha, &ctx.path)
            && !captcha_exempt
            && captcha_triggered
            && !gates::has_valid_captcha_cookie_for_mode(
                cookie_hdr,
                &route.id,
                &route.captcha.mode,
                &ctx.client_ip,
                ua,
            )
        {
            core.record_challenge_log(
                &ctx.request_id,
                "captcha",
                &ctx.client_ip,
                &route.name,
                ctx.header("host").unwrap_or(""),
                &ctx.path,
                "",
                "issued",
                format!("Issued {} challenge for `{}`", route.captcha.mode, ctx.path),
            );
            core.record_gate_event(
                &ctx,
                Action::Challenge,
                403,
                "GATE-CAPTCHA",
                "bot_challenge",
                format!(
                    "Site `{}` requires interactive CAPTCHA ({}) verification for `{}`",
                    route.name, route.captcha.mode, ctx.path
                ),
            );
            core.telemetry.record_http_status(&route.name, 403);
            if wants_html {
                let html = gates::build_captcha_page_with_mode(
                    &route.id,
                    &route.name,
                    &route.captcha.mode,
                    &ctx.client_ip,
                    route.captcha.difficulty,
                    &ctx.raw_uri,
                );
                return Ok(html_response(StatusCode::FORBIDDEN, html));
            }
            let (nonce, ticket) = gates::issue_challenge_ticket_with_mode(
                &route.id,
                &route.captcha.mode,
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
                        "mode": gates::normalize_challenge_mode(&route.captcha.mode),
                        "nonce": nonce,
                        "ticket": ticket,
                        "difficulty": route.captcha.difficulty.clamp(6, 20),
                        "verify_url": gates::CHALLENGE_VERIFY_PATH,
                    }
                }),
            ));
        }

        // 3) Fine-Grained CC Rate Limiter (Session-aware, Error-Rate ban enforced, Radix-Trie IP-Group exempt)
        if !is_verified_friendly_bot {
        if let Some(hit) = core.cc_limiter.evaluate_rich_with_index(
            &route,
            &ctx.path,
            &ctx.client_ip,
            ua,
            cookie_hdr,
            &ctx.header_map,
            &ctx.query,
            &cfg.cc_rules,
            &cfg.ip_groups,
            Some(&ip_index),
        ) {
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
                    let retry_after = hit.ban_secs.max(hit.window_secs).max(1);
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
                        return Ok(with_retry_after(
                            html_response(StatusCode::TOO_MANY_REQUESTS, html),
                            retry_after,
                        ));
                    }
                    return Ok(with_retry_after(
                        json_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            serde_json::json!({
                                "blocked_by": "NanoWAF",
                                "request_id": ctx.request_id,
                                "reason": "GATE-CC-BLOCK",
                                "rule": hit.rule_name,
                                "retry_after_secs": retry_after,
                            }),
                        ),
                        retry_after,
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
                    let retry_after = hit.ban_secs.max(hit.window_secs).max(1);
                    if wants_html && !cfg.server.opaque_block_responses {
                        let html = gates::build_html_block_page(
                            "Blocked For Access Too Fast",
                            "Too many requests detected. Your connection has been rate-limited.",
                            &ctx.request_id,
                            true,
                        );
                        return Ok(with_retry_after(
                            html_response(StatusCode::TOO_MANY_REQUESTS, html),
                            retry_after,
                        ));
                    }
                    return Ok(with_retry_after(
                        json_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            serde_json::json!({
                                "blocked_by": "NanoWAF",
                                "request_id": ctx.request_id,
                                "reason": "GATE-CC-TARPIT",
                                "rule": hit.rule_name,
                                "retry_after_secs": retry_after,
                            }),
                        ),
                        retry_after,
                    ));
                }
                CcAction::Quarantine => {
                    let allow_auto_ban = cfg.l2_agent.auto_ban_enabled
                        && !(cfg.l2_agent.exempt_loopback_auto_ban
                            && is_loopback_ip(&ctx.client_ip));
                    let session_only = cfg.l2_agent.is_session_only_ban();
                    if allow_auto_ban {
                        if session_only {
                            let entity_id = core.agent.compute_client_id(&ctx);
                            core.agent.enter_quarantine_scoped(
                                &entity_id,
                                hit.ban_secs.max(60),
                                hit.rule_name.clone(),
                                false,
                            );
                        } else {
                            core.agent.enter_quarantine(
                                &ctx.client_ip,
                                hit.ban_secs.max(60),
                                hit.rule_name.clone(),
                            );
                        }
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
                    let retry_after = hit.ban_secs.max(60);
                    if wants_html && !cfg.server.opaque_block_responses {
                        let html = gates::build_html_block_page(
                            "Blocked For Access Too Fast",
                            "Your IP has been temporarily quarantined due to excessive request rate.",
                            &ctx.request_id,
                            true,
                        );
                        return Ok(with_retry_after(
                            html_response(StatusCode::TOO_MANY_REQUESTS, html),
                            retry_after,
                        ));
                    }
                    return Ok(with_retry_after(
                        json_response(
                            StatusCode::TOO_MANY_REQUESTS,
                            serde_json::json!({
                                "blocked_by": "NanoWAF",
                                "request_id": ctx.request_id,
                                "reason": "GATE-CC-QUARANTINE",
                                "rule": hit.rule_name,
                                "retry_after_secs": retry_after,
                            }),
                        ),
                        retry_after,
                    ));
                }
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
    let allow_chaos_for_client = if cfg.stealth.active_chaos_scanners_only() {
        decision.is_classic_scanner
    } else {
        decision.is_scanner_or_suspect
    };

    match decision.action {
        Action::Deceive | Action::Tarpit => {
            let is_stealth_synth = decision
                .deception_response
                .as_ref()
                .map(|r| r.trap_id.starts_with("STEALTH-"))
                .unwrap_or(false);
            if decision.tarpit_ms > 0
                && let Some(_guard) = core
                    .agent
                    .try_acquire_tarpit(cfg.l2_agent.max_concurrent_tarpits)
            {
                let sleep_ms = compute_jittered_tarpit_ms(
                    decision.tarpit_ms,
                    is_stealth_synth,
                    &ctx.request_id,
                );
                tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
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
                // High-fidelity traps that explicitly declare stack-appropriate response headers
                // should never be contaminated with multi-stack Chaos headers for non-scanner clients
                // (AI agents / browsers / curl), even when global Stealth Mode is not toggled on.
                let suppress_chaos_for_non_scanner = is_stealth_synth
                    || (!dresp.headers.is_empty() && !decision.is_classic_scanner);
                let is_head = ctx.method.eq_ignore_ascii_case("HEAD");
                let resp = build_deception_http_response(
                    dresp,
                    &bundle.deception,
                    token_str,
                    !suppress_chaos_for_non_scanner && allow_chaos_for_client,
                    include_chaos_cookies,
                    &decision.clear_cookies,
                    is_head,
                    ctx.header("if-none-match"),
                );
                core.telemetry
                    .record_http_status(&route.name, resp.status().as_u16());
                return Ok(resp);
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
                allow_chaos_for_client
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
                    let mut html = gates::build_captcha_page(
                        &route.id,
                        &route.name,
                        &ctx.client_ip,
                        route.captcha.difficulty,
                        &ctx.raw_uri,
                    );
                    if cfg.stealth.enabled {
                        html = scrub_stealth_html(&html, &cfg.stealth.normalized_edge_prefix());
                    }
                    return Ok(html_response(status, html));
                }
                let (nonce, ticket) = gates::issue_challenge_ticket(
                    &route.id,
                    &ctx.client_ip,
                    route.captcha.difficulty,
                );
                let verify_url = if cfg.stealth.enabled {
                    format!("{}/challenge/verify", cfg.stealth.normalized_edge_prefix())
                } else {
                    gates::CHALLENGE_VERIFY_PATH.to_string()
                };
                if cfg.stealth.enabled || cfg.server.opaque_block_responses {
                    return Ok(json_response(
                        status,
                        serde_json::json!({
                            "error": "verification_required",
                            "challenge": {
                                "nonce": nonce,
                                "ticket": ticket,
                                "difficulty": route.captcha.difficulty.clamp(6, 20),
                                "verify_url": verify_url,
                            }
                        }),
                    ));
                }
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
                            "verify_url": verify_url,
                        }
                    }),
                ));
            }
        }
        Action::Block => {
            let status =
                StatusCode::from_u16(decision.status_code).unwrap_or(StatusCode::FORBIDDEN);
            core.record_access_log(
                &route,
                &ctx,
                status.as_u16(),
                true,
                0,
                req_started.elapsed().as_millis() as u64,
            );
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
            if cfg.stealth.enabled || cfg.server.opaque_block_responses {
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

    // Dispatch by SiteType: Redirect / Static / WebSocket Upgrade / ReverseProxy
    match route.site_type {
        SiteType::Redirect => {
            let resp = serve_redirect_response(
                &route,
                &parts.uri,
                is_https,
                waiting_room_set_cookie,
            );
            core.telemetry
                .record_http_status(&route.name, resp.status().as_u16());
            return Ok(resp);
        }
        SiteType::Static => {
            let resp = serve_static_response(
                &core,
                &route,
                &ctx,
                is_https,
                waiting_room_set_cookie,
            )
            .await;
            core.telemetry
                .record_http_status(&route.name, resp.status().as_u16());
            return Ok(resp);
        }
        SiteType::ReverseProxy => {}
    }

    // WebSocket bidirectional upgrade tunnel (protected by all edge gates & WAF inspection above)
    if let Some(client_upgrade) = on_client_upgrade {
        if !route.websocket_enabled {
            core.telemetry
                .record_http_status(&route.name, StatusCode::FORBIDDEN.as_u16());
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "blocked_by": "NanoWAF",
                    "request_id": request_id,
                    "reason": "WEBSOCKET_DISABLED",
                }),
            ));
        }
        match proxy_websocket_upgrade(
            client_upgrade,
            &parts.method,
            &parts.uri,
            &parts.headers,
            &ctx,
            &route,
            &upstream_candidates,
            &core,
            &tls_connector,
            is_https,
        )
        .await
        {
            Ok(resp) => {
                core.telemetry
                    .record_http_status(&route.name, resp.status().as_u16());
                return Ok(resp);
            }
            Err(err) => {
                error!("WebSocket upstream upgrade error: {err}");
                core.telemetry
                    .record_http_status(&route.name, StatusCode::BAD_GATEWAY.as_u16());
                return Ok(json_response(
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({
                        "error": "websocket_upstream_unavailable",
                        "request_id": request_id,
                    }),
                ));
            }
        }
    }

    match forward_to_upstream(
        &parts.method,
        &parts.uri,
        &parts.headers,
        body_bytes,
        &ctx,
        &route,
        &upstream_candidates,
        &decision,
        &core,
        &tls_connector,
        &tls_connector_h2,
        &upstream_pool,
        is_https,
        waiting_room_set_cookie,
    )
    .await
    {
        Ok(resp) => {
            let content_len = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            core.record_access_log(
                &route,
                &ctx,
                resp.status().as_u16(),
                false,
                content_len,
                req_started.elapsed().as_millis() as u64,
            );
            Ok(resp)
        }
        Err(err) => {
            error!("Upstream forward error for {}: {err}", ctx.upstream);
            core.record_access_log(
                &route,
                &ctx,
                StatusCode::BAD_GATEWAY.as_u16(),
                true,
                0,
                req_started.elapsed().as_millis() as u64,
            );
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
    upstream_candidates: &[String],
    decision: &InspectionDecision,
    core: &Arc<NanoWafCore>,
    tls_connector: &TlsConnector,
    tls_connector_h2: &TlsConnector,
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

    let path_and_query = orig_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    // Proxy-Origin Desync Guard: refuse non-canonical traversal/CRLF/matrix-param URIs when strict_path_forwarding is enabled
    let raw_uri_path = orig_uri.path();
    let raw_path_l = raw_uri_path.to_ascii_lowercase();
    if cfg.server.strict_path_forwarding
        && eff_mode != GuardMode::Monitor
        && (path_and_query.contains("..;")
            || path_and_query.contains('\r')
            || path_and_query.contains('\n')
            || raw_uri_path.contains("//")
            || raw_uri_path.contains("/./")
            || raw_uri_path.ends_with("/.")
            || raw_uri_path.contains("/../")
            || raw_uri_path.ends_with("/..")
            || raw_uri_path.contains('\\')
            || raw_uri_path.contains(';')
            || raw_path_l.contains("%2e%2e")
            || raw_path_l.contains("%252e")
            || raw_path_l.contains("%2f"))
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
    let favicon_path_active = dec.fingerprint.enabled
        && dec.fingerprint.fake_favicon_enabled
        && dec.fingerprint.rotate_favicon
        && {
            let pl = ctx.path.to_ascii_lowercase();
            pl == "/favicon.ico"
                || pl.ends_with("/favicon.ico")
                || pl.ends_with("/favicon.png")
                || pl.ends_with("/favicon.svg")
        };
    let timeout_dur = Duration::from_secs(cfg.server.upstream_timeout_secs.max(1));
    let is_idempotent = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);

    let candidates: Vec<String> = if upstream_candidates.is_empty() {
        vec![ctx.upstream.clone()]
    } else {
        upstream_candidates.to_vec()
    };

    let upstream_started = Instant::now();
    let mut chosen_result: Option<(
        UpstreamKey,
        Option<SendRequest<Full<Bytes>>>,
        Response<Incoming>,
        upstream::ActiveConnGuard,
    )> = None;
    let mut last_err: Option<anyhow::Error> = None;

    for (attempt_idx, cand_url) in candidates.iter().enumerate() {
        let upstream_uri: Uri = match cand_url.parse() {
            Ok(u) => u,
            Err(e) => {
                last_err = Some(anyhow!("invalid upstream URL `{cand_url}`: {e}"));
                continue;
            }
        };
        let scheme = upstream_uri.scheme_str().unwrap_or("http");
        let Some(host) = upstream_uri.host().map(|h| h.to_string()) else {
            last_err = Some(anyhow!("missing upstream host in `{cand_url}`"));
            continue;
        };
        let port = upstream_uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });

        let build_upstream_req = |body_clone: Bytes, for_h2: bool| -> Result<Request<Full<Bytes>>> {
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
                        | "upgrade"
                        | "x-nanowaf-auth-user"
                        | "x-nanowaf-request-id"
                ) {
                    continue;
                }
                if (dynamic_path_active || favicon_path_active)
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

            let eff_host = if let (true, Some(orig_host)) = (route.preserve_host, orig_client_host)
            {
                req_builder = req_builder
                    .header("x-forwarded-host", orig_host)
                    .header("x-real-ip", &ctx.client_ip)
                    .header("x-forwarded-proto", if is_https { "https" } else { "http" });
                orig_host.to_string()
            } else if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                host.clone()
            } else {
                format!("{host}:{port}")
            };

            if for_h2 {
                let full_uri = format!("{scheme}://{eff_host}{path_and_query}");
                req_builder = req_builder.uri(full_uri);
            } else {
                req_builder = req_builder.header("host", eff_host);
            }

            req_builder = req_builder
                .header("content-length", body_clone.len().to_string())
                .header("x-nanowaf-request-id", &ctx.request_id);

            // Inject verified Unified SSO username header to upstream when enabled
            if route.sso_enabled && cfg.sso.enabled && cfg.sso.pass_headers_to_upstream {
                if let Some(sso_user) =
                    vip::verify_sso_cookie_for_config(ctx.header("cookie"), &cfg.sso)
                {
                    req_builder = req_builder.header("x-nanowaf-auth-user", sso_user);
                }
            }

            let mut req = req_builder.body(Full::new(body_clone))?;
            if !route.header_rules.is_empty() {
                vip::apply_header_rules_to_map(req.headers_mut(), &route.header_rules, "request");
            }
            Ok(req)
        };

        let connect_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host.as_str())
            .to_string();
        let pool_key: UpstreamKey = (scheme.to_string(), connect_host.clone(), port);
        let conn_guard = core.upstreams.acquire_conn(&route.id, cand_url);

        // Fast path: reuse an idle HTTP/1.1 keep-alive connection from pool (skip if dynamic_resolve wants fresh DNS)
        let mut pooled_sender: Option<SendRequest<Full<Bytes>>> = None;
        let mut pooled_resp: Option<Response<Incoming>> = None;
        if !(scheme == "https" && route.upstream_http2) {
            while let Some(mut sender) = upstream_pool.take(&pool_key) {
                if sender.ready().await.is_err() {
                    continue;
                }
                let req_try = match build_upstream_req(body.clone(), false) {
                    Ok(r) => r,
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                };
                match tokio::time::timeout(timeout_dur, sender.send_request(req_try)).await {
                    Ok(Ok(resp)) => {
                        pooled_sender = Some(sender);
                        pooled_resp = Some(resp);
                        break;
                    }
                    Ok(Err(_)) => continue,
                    Err(_) => {
                        last_err = Some(anyhow!(
                            "upstream {} response timed out after {}s",
                            scheme.to_ascii_uppercase(),
                            timeout_dur.as_secs()
                        ));
                        break;
                    }
                }
            }
        }

        let dial_res: Result<(Option<SendRequest<Full<Bytes>>>, Response<Incoming>)> =
            if let (Some(sender), Some(resp)) = (pooled_sender, pooled_resp) {
                Ok((Some(sender), resp))
            } else {
                let tcp = dial_upstream_tcp(
                    &core.upstreams,
                    &connect_host,
                    port,
                    route.dynamic_resolve,
                    timeout_dur,
                )
                .await;
                match tcp {
                    Ok(tcp) => {
                        if scheme == "https" {
                            let server_name =
                                rustls::pki_types::ServerName::try_from(connect_host.clone())
                                    .map_err(|_| anyhow!("invalid TLS server name: {connect_host}"))?;
                            let connector = if route.upstream_http2 {
                                tls_connector_h2
                            } else {
                                tls_connector
                            };
                            match tokio::time::timeout(
                                timeout_dur,
                                connector.connect(server_name, tcp),
                            )
                            .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    let negotiated_h2 = route.upstream_http2
                                        && tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                                    if negotiated_h2 {
                                        let upstream_req = build_upstream_req(body.clone(), true)?;
                                        let io = TokioIo::new(tls_stream);
                                        let (mut sender, conn) =
                                            hyper::client::conn::http2::handshake(
                                                TokioExecutor::new(),
                                                io,
                                            )
                                            .await?;
                                        tokio::spawn(async move {
                                            let _ = conn.await;
                                        });
                                        let resp = tokio::time::timeout(
                                            timeout_dur,
                                            sender.send_request(upstream_req),
                                        )
                                        .await
                                        .map_err(|_| {
                                            anyhow!("upstream HTTPS/2 response timed out")
                                        })??;
                                        Ok((None, resp))
                                    } else {
                                        let upstream_req = build_upstream_req(body.clone(), false)?;
                                        let io = TokioIo::new(tls_stream);
                                        let (mut sender, conn) =
                                            hyper::client::conn::http1::handshake(io).await?;
                                        tokio::spawn(async move {
                                            let _ = conn.await;
                                        });
                                        let resp = tokio::time::timeout(
                                            timeout_dur,
                                            sender.send_request(upstream_req),
                                        )
                                        .await
                                        .map_err(|_| {
                                            anyhow!("upstream HTTPS response timed out")
                                        })??;
                                        Ok((Some(sender), resp))
                                    }
                                }
                                Ok(Err(e)) => Err(anyhow!("upstream TLS handshake failed: {e}")),
                                Err(_) => Err(anyhow!("upstream TLS handshake timed out")),
                            }
                        } else {
                            let upstream_req = build_upstream_req(body.clone(), false)?;
                            let io = TokioIo::new(tcp);
                            let (mut sender, conn) =
                                hyper::client::conn::http1::handshake(io).await?;
                            tokio::spawn(async move {
                                let _ = conn.await;
                            });
                            let resp = tokio::time::timeout(
                                timeout_dur,
                                sender.send_request(upstream_req),
                            )
                            .await
                            .map_err(|_| anyhow!("upstream HTTP response timed out"))??;
                            Ok((Some(sender), resp))
                        }
                    }
                    Err(e) => Err(e),
                }
            };

        match dial_res {
            Ok((sender_opt, resp)) => {
                let code = resp.status().as_u16();
                let should_failover = is_idempotent
                    && matches!(code, 502 | 503 | 504)
                    && attempt_idx + 1 < candidates.len();
                if should_failover {
                    core.upstreams.record_passive_failure(
                        &route.id,
                        cand_url,
                        route.health_check.fall.max(2),
                        format!("HTTP {code}"),
                    );
                    last_err = Some(anyhow!("upstream `{cand_url}` returned HTTP {code}"));
                    continue;
                }
                core.upstreams.record_passive_success(&route.id, cand_url);
                chosen_result = Some((pool_key, sender_opt, resp, conn_guard));
                break;
            }
            Err(err) => {
                core.upstreams.record_passive_failure(
                    &route.id,
                    cand_url,
                    route.health_check.fall.max(1),
                    err.to_string(),
                );
                warn!(
                    "Upstream `{cand_url}` failed for site `{}` (attempt {}/{}): {err}",
                    route.name,
                    attempt_idx + 1,
                    candidates.len()
                );
                last_err = Some(err);
                if attempt_idx + 1 >= candidates.len() {
                    break;
                }
            }
        }
    }

    let (pool_key, upstream_sender, upstream_resp, _active_conn_guard) = match chosen_result {
        Some(res) => res,
        None => {
            return Err(last_err.unwrap_or_else(|| anyhow!("all upstream targets unavailable")));
        }
    };

    let status = upstream_resp.status();
    core.agent.record_upstream_status(client_id, status.as_u16());
    let err_ip_index = core.ip_index_for(&cfg);
    if let Some(err_hit) = core.cc_limiter.record_upstream_status_for_error_cc_with_index(
        route,
        &ctx.path,
        status.as_u16(),
        &ctx.client_ip,
        ctx.header("user-agent").unwrap_or(""),
        ctx.header("cookie"),
        &ctx.header_map,
        &ctx.query,
        &cfg.cc_rules,
        &cfg.ip_groups,
        Some(&err_ip_index),
    ) {
        core.record_gate_event(
            ctx,
            Action::Block,
            status.as_u16(),
            "GATE-CC-ERROR-RATE",
            "rate_abuse",
            format!(
                "Error-rate CC rule `{}` triggered ({}/{} HTTP {} in {}s; ban {}s)",
                err_hit.rule_name,
                err_hit.count,
                err_hit.limit,
                status.as_u16(),
                err_hit.window_secs,
                err_hit.ban_secs
            ),
        );
    }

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

    let include_chaos_cookies =
        !(cfg.l2_agent.exempt_loopback_auto_ban && is_loopback_ip(&ctx.client_ip));
    let allow_chaos_for_client = if cfg.stealth.active_chaos_scanners_only() {
        decision.is_classic_scanner
    } else {
        decision.is_scanner_or_suspect
    };
    let upstream_latency_ms = upstream_started.elapsed().as_millis() as u64;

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
            eff_deceive && allow_chaos_for_client,
            include_chaos_cookies && allow_chaos_for_client,
            false,
            &decision.clear_cookies,
        ));
    }

    // 2. Scanner/suspect 404 Chaos HTML takeover (poisons Wappalyzer/WhatWeb/EHole/ObserverWard/Nuclei without touching real 200 pages!)
    if eff_deceive
        && status == StatusCode::NOT_FOUND
        && allow_chaos_for_client
        && dec.fingerprint.enabled
        && dec.fingerprint.chaos_html_on_scanner_4xx
    {
        let req_vars = request_template_vars(ctx);
        let html = render_template(&dec.fingerprint.chaos_html_snippet, &req_vars, token_str);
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
    let has_response_custom_rules = cfg
        .custom_rules
        .iter()
        .any(|r| r.enabled && r.is_response_phase());
    let wants_compression =
        (route.gzip_enabled || route.brotli_enabled) && !is_encoded_resp && !is_sse && is_text_ct;
    let wants_mirror_sample = route.deceive_enabled && is_text_ct && !is_sse;
    let wants_error_sanitize = dec.fingerprint.enabled
        && (status.is_client_error() || status.is_server_error())
        && !is_encoded_resp
        && !is_sse
        && resp_ct
            .as_deref()
            .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false);
    let is_favicon_resp = {
        let pl = ctx.path.to_ascii_lowercase();
        pl == "/favicon.ico"
            || pl.ends_with("/favicon.ico")
            || pl.ends_with("/favicon.png")
            || pl.ends_with("/favicon.svg")
            || resp_ct
                .as_deref()
                .map(|ct| {
                    let l = ct.to_ascii_lowercase();
                    l.contains("image/x-icon") || l.contains("image/vnd.microsoft.icon")
                })
                .unwrap_or(false)
    };
    let wants_favicon_perturb = dec.fingerprint.enabled
        && dec.fingerprint.fake_favicon_enabled
        && status == StatusCode::OK
        && !is_encoded_resp
        && !is_sse
        && is_favicon_resp;
    let should_buffer_text = (cfg.response_guard.enabled
        || dynamic_eligible
        || route.tamper.enabled
        || wants_compression
        || has_response_custom_rules
        || wants_mirror_sample
        || wants_error_sanitize)
        && !is_sse
        && is_text_ct;
    let should_buffer_body = should_buffer_text || wants_favicon_perturb;
    let mut buffer_limit = 0usize;
    if wants_mirror_sample || wants_error_sanitize {
        buffer_limit = buffer_limit.max(16_384);
    }
    if cfg.response_guard.enabled {
        buffer_limit = buffer_limit.max(32_768);
    }
    if wants_favicon_perturb {
        buffer_limit = buffer_limit.max(256 * 1024);
    }
    if has_response_custom_rules {
        buffer_limit = buffer_limit.max(512 * 1024);
    }
    if route.tamper.enabled {
        buffer_limit = buffer_limit.max(512 * 1024);
    }
    if wants_compression {
        buffer_limit = buffer_limit.max(1024 * 1024);
    }
    if dynamic_eligible {
        buffer_limit = buffer_limit.max(route.dynamic_protect.effective_max_body_bytes());
    }

    // Peek first chunk(s) on textual responses (and favicon binaries) for L3 DLP, Error-Oracle Guard,
    // default server error-page sanitization, favicon hash perturbation & Dynamic Protection!
    let mut prefetched: Vec<Frame<Bytes>> = Vec::new();
    let mut inspect_buf = Vec::new();
    let mut stream_exhausted = false;
    if should_buffer_body {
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
        if should_buffer_text && cfg.response_guard.enabled && !inspect_buf.is_empty() {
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
                if cfg.stealth.enabled || cfg.server.opaque_block_responses {
                    return Ok(json_response(
                        StatusCode::BAD_GATEWAY,
                        serde_json::json!({ "error": "upstream_error" }),
                    ));
                }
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
        if has_response_custom_rules {
            if let Some((resp_act, resp_finding)) = core.evaluate_response_custom_rules(
                ctx,
                status.as_u16(),
                &resp_parts.headers,
                &inspect_buf,
            ) {
                if resp_act == Action::Block && eff_mode != GuardMode::Monitor {
                    core.telemetry
                        .record_http_status(&ctx.route_name, StatusCode::FORBIDDEN.as_u16());
                    if cfg.stealth.enabled || cfg.server.opaque_block_responses {
                        return Ok(json_response(
                            StatusCode::FORBIDDEN,
                            serde_json::json!({ "error": "forbidden" }),
                        ));
                    }
                    return Ok(json_response(
                        StatusCode::FORBIDDEN,
                        serde_json::json!({
                            "blocked_by": "NanoWAF",
                            "request_id": ctx.request_id,
                            "reason": resp_finding.rule_id,
                        }),
                    ));
                }
            }
        }
    }

    // Optional user-enabled HTML/robots lure injection (only on non-cached, small fully-buffered textual responses)
    let mut mutated_body: Option<Vec<u8>> = None;
    let mut tamper_restored_ct: Option<String> = None;
    let mut sanitized_error_ct: Option<&'static str> = None;
    let mut favicon_perturbed = false;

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
            core.record_tamper_observed(
                &route.id,
                &t_path,
                actual_sha256.clone(),
                String::from_utf8_lossy(&inspect_buf).into_owned(),
            );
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

    // Sanitize default web-server/framework HTML error banners (Apache/Nginx/IIS/Tomcat/ThinkPHP/Spring)
    // BEFORE passive UpstreamMirror learning so neither direct probes nor Stealth Mirror 404s leak server info.
    if wants_error_sanitize && stream_exhausted && mutated_body.is_none() {
        if let Some(clean_err_html) =
            sanitize_default_error_page_html(status.as_u16(), resp_ct.as_deref(), &inspect_buf)
        {
            mutated_body = Some(clean_err_html);
            sanitized_error_ct = Some("text/html; charset=utf-8");
        }
    }

    // Transparently perturb real favicon binaries (ICO/PNG/SVG) for ALL clients so browsers render
    // the exact real site icon while FOFA/Shodan/EHole `icon_hash` databases can never match upstream.
    if wants_favicon_perturb && stream_exhausted && mutated_body.is_none() && !inspect_buf.is_empty() {
        if let Some(perturbed) =
            perturb_favicon_bytes(&inspect_buf, dec.fingerprint.rotate_favicon, &route.name)
        {
            mutated_body = Some(perturbed);
            favicon_perturbed = true;
        }
    }

    // Passively feed sanitized upstream response characteristics into UpstreamMirror (zero extra upstream calls, zero PII stored)
    if route.deceive_enabled && is_text_ct && status.as_u16() < 500 {
        let (route_tpl, _) = crate::normalize::normalize_route_template(&ctx.path);
        let raw_hdrs: Vec<(String, String)> = resp_parts
            .headers
            .iter()
            .filter_map(|(k, v)| {
                let kl = k.as_str().to_ascii_lowercase();
                if dec.fingerprint.enabled && dec.strip_headers_lower.iter().any(|s| s == &kl) {
                    return None;
                }
                v.to_str()
                    .ok()
                    .map(|vs| (k.as_str().to_string(), vs.to_string()))
            })
            .collect();
        let mirror_ct = sanitized_error_ct.or(resp_ct.as_deref());
        let mirror_body_owned: Option<Vec<u8>> = if sanitized_error_ct.is_some() {
            mutated_body.clone()
        } else if stream_exhausted && !inspect_buf.is_empty() {
            if let Some(ref enc) = resp_encoding {
                if inspect_buf.len() <= 16_384 {
                    dynamic::decompress_response_body(enc, &inspect_buf, 16_384)
                } else {
                    None
                }
            } else if inspect_buf.len() <= 16_384 {
                Some(inspect_buf.clone())
            } else {
                None
            }
        } else {
            None
        };
        core.mirror.observe_response(
            &route.name,
            &ctx.path,
            &route_tpl,
            status.as_u16(),
            &raw_hdrs,
            mirror_ct,
            mirror_body_owned.as_deref(),
            upstream_latency_ms,
            decision.findings.is_empty(),
        );
    }

    if eff_deceive && stream_exhausted && !is_public_cached && !is_encoded_resp && mutated_body.is_none() {
        let is_html = resp_ct
            .as_deref()
            .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false);
        let suppress_robots_lure =
            cfg.stealth.active_stealth_canary() && !decision.is_classic_scanner;
        if let Some(new_body) = apply_body_lures(
            dec,
            ctx,
            status,
            decision.is_scanner_or_suspect,
            is_html,
            &inspect_buf,
            token_str,
            suppress_robots_lure,
        ) {
            mutated_body = Some(new_body);
        }
    }

    // Polymorphic AST-level HTML/JS Dynamic Protection:
    // - Transparently decodes gzip/deflate/br/zstd upstream responses
    // - Composes cleanly with body lures (never skipped for scanners/suspects when HTML lures ran!)
    // - Protects static JS/HTML even when upstream sets `Cache-Control: public`
    // - Re-compresses with fast gzip if client advertised `Accept-Encoding: gzip`
    let mut dynamic_protected = false;
    let mut mutated_encoding: Option<&'static str> = None;
    if dynamic_eligible
        && stream_exhausted
        && tamper_restored_ct.is_none()
        && sanitized_error_ct.is_none()
        && !favicon_perturbed
    {
        let max_bytes = route.dynamic_protect.effective_max_body_bytes();
        let plain_opt: Option<std::borrow::Cow<'_, [u8]>> = if let Some(ref lured_body) = mutated_body {
            Some(std::borrow::Cow::Borrowed(lured_body.as_slice()))
        } else {
            match resp_encoding.as_deref() {
                Some(enc) => dynamic::decompress_response_body(enc, &inspect_buf, max_bytes)
                    .map(std::borrow::Cow::Owned),
                None => Some(std::borrow::Cow::Borrowed(&inspect_buf)),
            }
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

    // Optional dynamic SVG text watermark overlay on buffered HTML responses
    if route.dynamic_protect.watermark_enabled
        && !route.dynamic_protect.watermark_text.trim().is_empty()
        && stream_exhausted
        && mutated_encoding.is_none()
        && !is_encoded_resp
        && resp_ct
            .as_deref()
            .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false)
    {
        let src_bytes: &[u8] = mutated_body.as_deref().unwrap_or(&inspect_buf);
        if let Some(wm) = vip::inject_html_watermark(
            src_bytes,
            &route.dynamic_protect.watermark_text,
            &route.name,
            &ctx.client_ip,
        ) {
            mutated_body = Some(wm);
        }
    }

    // Optional Gzip / Brotli response compression for eligible buffered responses
    if wants_compression && stream_exhausted && mutated_encoding.is_none() {
        let source_bytes: &[u8] = mutated_body.as_deref().unwrap_or(&inspect_buf);
        if let Some((enc, compressed)) =
            maybe_compress_bytes(route, ctx.header("accept-encoding"), resp_ct.as_deref(), source_bytes)
        {
            mutated_body = Some(compressed);
            mutated_encoding = Some(enc);
        }
    }

    // Determine whether active Fingerprint Chaos headers should be emitted on this response
    let should_poison_headers = eff_deceive
        && dec.fingerprint.enabled
        && dec.fingerprint.chaos_mode
        && match dec.fingerprint.poison_mode.as_str() {
            "off" => false,
            "all_4xx" => allow_chaos_for_client || (!cfg.stealth.active_chaos_scanners_only() && status.is_client_error()),
            _ => allow_chaos_for_client,
        };

    let mut builder = Response::builder().status(status);
    let mut has_vary_accept_encoding = false;
    let mut has_upstream_etag = false;
    for (k, v) in &resp_parts.headers {
        let kl = k.as_str().to_ascii_lowercase();
        // Always strip configured real backend tech headers (zero business impact).
        // Because UpstreamMirror also observes stripped headers, Stealth Mirror responses stay 100% consistent
        // while Chaos responses never emit duplicate real + fake Server/X-Powered-By headers.
        if dec.fingerprint.enabled && dec.strip_headers_lower.iter().any(|s| s == &kl) {
            continue;
        }
        if kl == "etag" {
            if dec.fingerprint.enabled
                && v.to_str().map(is_server_signature_etag).unwrap_or(false)
            {
                continue;
            }
            has_upstream_etag = true;
        }
        // If body length changed, replace stale content-length / transfer-encoding
        if mutated_body.is_some() && matches!(kl.as_str(), "content-length" | "transfer-encoding") {
            continue;
        }
        // Replace upstream content-type when we rewrote a server error page or restored a tamper snapshot
        if (sanitized_error_ct.is_some() || tamper_restored_ct.is_some()) && kl == "content-type" {
            continue;
        }
        // Strip stale validators/range headers when favicon bytes were transparently perturbed
        if favicon_perturbed
            && matches!(kl.as_str(), "etag" | "last-modified" | "accept-ranges")
        {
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

    if let Some(ct) = sanitized_error_ct {
        builder = builder.header("content-type", ct);
    }

    if dynamic_protected {
        builder = builder.header("cache-control", "no-store, no-cache, must-revalidate, private");
    }
    if let Some(enc) = mutated_encoding {
        builder = builder.header("content-encoding", enc);
        if !has_vary_accept_encoding {
            builder = builder.header("vary", "Accept-Encoding");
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

    // Passive zero-tell ETag cross-IP canary tracking on normal responses when stealth_canary is active
    if eff_deceive
        && cfg.stealth.active_stealth_canary()
        && !has_upstream_etag
        && !favicon_perturbed
        && !dynamic_protected
        && matches!(status.as_u16(), 200 | 404)
    {
        if let Some(ref et_hex) = decision.stealth_etag {
            let hv_str = format!("\"{et_hex}\"");
            if let Ok(hv) = HeaderValue::from_str(&hv_str) {
                builder = builder.header("etag", hv);
            }
        }
    }

    // Keep x-protected-by header on normal traffic; omit in Stealth Mode or when actively poisoning scanners
    if !should_poison_headers && !cfg.stealth.enabled {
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
            if let Some(sender) = upstream_sender {
                upstream_pool.put(pool_key, sender);
            }
        }
        let bytes = Bytes::from(new_body);
        builder = builder.header("content-length", bytes.len().to_string());
        let mut resp = builder.body(full_body(bytes)).unwrap();
        apply_hsts_if_enabled(route, is_https, resp.headers_mut());
        if !route.header_rules.is_empty() {
            vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
        }
        return Ok(resp);
    }

    // Fast path for already-drained small/empty responses: return Full body directly (no extra spawn) and recycle pooled socket.
    if (stream_exhausted && prefetched.iter().all(|f| f.is_data()))
        || (!should_buffer_body && resp_body.is_end_stream())
    {
        if !upstream_wants_close {
            if let Some(sender) = upstream_sender {
                upstream_pool.put(pool_key, sender);
            }
        }
        let mut resp = builder.body(full_body(Bytes::from(inspect_buf)))?;
        apply_hsts_if_enabled(route, is_https, resp.headers_mut());
        if !route.header_rules.is_empty() {
            vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
        }
        return Ok(resp);
    }

    // Zero-copy streaming passthrough for remaining frames (and all binary/SSE responses)
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
    let pool_for_stream = Arc::clone(upstream_pool);
    tokio::spawn(async move {
        let _keep_guard = _active_conn_guard;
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
            if let Some(sender) = upstream_sender {
                pool_for_stream.put(pool_key, sender);
            }
        }
    });

    let mut resp = builder.body(BodyExt::boxed(StreamBody::new(ReceiverStream::new(rx))))?;
    apply_hsts_if_enabled(route, is_https, resp.headers_mut());
    if !route.header_rules.is_empty() {
        vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
    }
    Ok(resp)
}

async fn dial_upstream_tcp(
    mgr: &upstream::UpstreamManager,
    connect_host: &str,
    port: u16,
    dynamic_resolve: bool,
    timeout_dur: Duration,
) -> Result<TcpStream> {
    if !dynamic_resolve {
        let tcp = tokio::time::timeout(timeout_dur, TcpStream::connect((connect_host, port)))
            .await
            .map_err(|_| {
                anyhow!(
                    "upstream TCP connect timed out after {}s",
                    timeout_dur.as_secs()
                )
            })??;
        let _ = tcp.set_nodelay(true);
        return Ok(tcp);
    }

    let addrs = mgr
        .resolve_connect_addrs(connect_host, port, true, false)
        .await?;
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout_dur, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Ok(Err(e)) => last_err = Some(anyhow!("connect to {addr} failed: {e}")),
            Err(_) => {
                last_err = Some(anyhow!(
                    "upstream TCP connect to {addr} timed out after {}s",
                    timeout_dur.as_secs()
                ))
            }
        }
    }

    // Force-refresh DNS once if cached IPs failed (e.g. cloud/container upstream IP rotated)
    mgr.invalidate_dns(connect_host, port);
    if let Ok(fresh_addrs) = mgr
        .resolve_connect_addrs(connect_host, port, true, true)
        .await
    {
        for addr in fresh_addrs {
            if let Ok(Ok(tcp)) = tokio::time::timeout(timeout_dur, TcpStream::connect(addr)).await {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to connect to {connect_host}:{port}")))
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let has_ws_upgrade = headers
        .get("upgrade")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let has_conn_upgrade = headers
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_ws_upgrade && has_conn_upgrade
}

#[allow(clippy::too_many_arguments)]
async fn proxy_websocket_upgrade(
    client_upgrade: OnUpgrade,
    method: &Method,
    orig_uri: &Uri,
    orig_headers: &HeaderMap,
    ctx: &RequestContext,
    route: &RouteConfig,
    upstream_candidates: &[String],
    core: &Arc<NanoWafCore>,
    tls_connector: &TlsConnector,
    is_https: bool,
) -> Result<Response<RespBody>> {
    let cfg = core.get_config();
    let eff_mode = route.mode.unwrap_or(cfg.server.mode);
    let timeout_dur = Duration::from_secs(cfg.server.upstream_timeout_secs.max(1));
    let path_and_query = orig_uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let raw_uri_path = orig_uri.path();
    let raw_path_l = raw_uri_path.to_ascii_lowercase();
    if cfg.server.strict_path_forwarding
        && eff_mode != GuardMode::Monitor
        && (path_and_query.contains("..;")
            || path_and_query.contains('\r')
            || path_and_query.contains('\n')
            || raw_uri_path.contains("//")
            || raw_uri_path.contains("/./")
            || raw_uri_path.ends_with("/.")
            || raw_uri_path.contains("/../")
            || raw_uri_path.ends_with("/..")
            || raw_uri_path.contains('\\')
            || raw_uri_path.contains(';')
            || raw_path_l.contains("%2e%2e")
            || raw_path_l.contains("%252e")
            || raw_path_l.contains("%2f"))
    {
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

    let candidates: Vec<String> = if upstream_candidates.is_empty() {
        vec![ctx.upstream.clone()]
    } else {
        upstream_candidates.to_vec()
    };

    let mut last_err = None;
    for cand_url in &candidates {
        let upstream_uri: Uri = match cand_url.parse() {
            Ok(u) => u,
            Err(e) => {
                last_err = Some(anyhow!("invalid upstream URL `{cand_url}`: {e}"));
                continue;
            }
        };
        let scheme = match upstream_uri.scheme_str().unwrap_or("http") {
            "wss" | "https" => "https",
            _ => "http",
        };
        let Some(host) = upstream_uri.host().map(|h| h.to_string()) else {
            last_err = Some(anyhow!("missing upstream host in `{cand_url}`"));
            continue;
        };
        let port = upstream_uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let connect_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host.as_str())
            .to_string();

        let tcp = match dial_upstream_tcp(
            &core.upstreams,
            &connect_host,
            port,
            route.dynamic_resolve,
            timeout_dur,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let mut req_builder = Request::builder().method(method).uri(path_and_query);
        for (k, v) in orig_headers {
            let kl = k.as_str().to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "x-nanowaf-auth-user"
                    | "x-nanowaf-request-id"
            ) {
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
        req_builder = req_builder.header("x-nanowaf-request-id", &ctx.request_id);
        if route.sso_enabled && cfg.sso.enabled && cfg.sso.pass_headers_to_upstream {
            if let Some(sso_user) =
                vip::verify_sso_cookie_for_config(ctx.header("cookie"), &cfg.sso)
            {
                req_builder = req_builder.header("x-nanowaf-auth-user", sso_user);
            }
        }
        let mut up_req = req_builder.body(Full::new(Bytes::new()))?;
        if !route.header_rules.is_empty() {
            vip::apply_header_rules_to_map(up_req.headers_mut(), &route.header_rules, "request");
        }

        let resp_res: Result<Response<Incoming>> = if scheme == "https" {
            let server_name = rustls::pki_types::ServerName::try_from(connect_host.clone())
                .map_err(|_| anyhow!("invalid TLS server name: {connect_host}"))?;
            let tls_stream = tokio::time::timeout(timeout_dur, tls_connector.connect(server_name, tcp))
                .await
                .map_err(|_| anyhow!("upstream WS TLS handshake timed out"))??;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            tokio::time::timeout(timeout_dur, sender.send_request(up_req))
                .await
                .map_err(|_| anyhow!("upstream WS handshake timed out"))?
                .map_err(Into::into)
        } else {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
            tokio::time::timeout(timeout_dur, sender.send_request(up_req))
                .await
                .map_err(|_| anyhow!("upstream WS handshake timed out"))?
                .map_err(Into::into)
        };

        let mut up_resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };

        let status = up_resp.status();
        let mut out_builder = Response::builder().status(status);
        for (k, v) in up_resp.headers() {
            out_builder = out_builder.header(k, v);
        }
        if status == StatusCode::SWITCHING_PROTOCOLS {
            let upstream_upgrade = hyper::upgrade::on(&mut up_resp);
            let conn_guard = core.upstreams.acquire_conn(&route.id, cand_url);
            tokio::spawn(async move {
                let _guard = conn_guard;
                match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok((c_up, u_up)) => {
                        let mut c_io = TokioIo::new(c_up);
                        let mut u_io = TokioIo::new(u_up);
                        let _ = tokio::io::copy_bidirectional(&mut c_io, &mut u_io).await;
                    }
                    Err(e) => {
                        warn!("WebSocket tunnel upgrade error: {e}");
                    }
                }
            });
            let mut resp = out_builder.body(full_body(Bytes::new()))?;
            apply_hsts_if_enabled(route, is_https, resp.headers_mut());
            return Ok(resp);
        } else {
            let err_bytes = up_resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            let mut resp = out_builder.body(full_body(err_bytes))?;
            apply_hsts_if_enabled(route, is_https, resp.headers_mut());
            return Ok(resp);
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("all WebSocket upstreams unavailable")))
}

fn serve_redirect_response(
    route: &RouteConfig,
    orig_uri: &Uri,
    is_https: bool,
    waiting_room_set_cookie: Option<String>,
) -> Response<RespBody> {
    let status = StatusCode::from_u16(route.redirect_code)
        .ok()
        .filter(|s| matches!(s.as_u16(), 301 | 302 | 307 | 308))
        .unwrap_or(StatusCode::MOVED_PERMANENTLY);
    let pq = orig_uri
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/");
    let raw_target = route.redirect_url.trim();
    let location = if raw_target.is_empty() {
        "/".to_string()
    } else if raw_target.contains("$request_uri") {
        raw_target.replace("$request_uri", pq)
    } else {
        raw_target.to_string()
    };

    let mut builder = Response::builder()
        .status(status)
        .header("location", location)
        .header("cache-control", "no-store")
        .header("x-protected-by", "NanoWAF");
    if let Some(ref wr) = waiting_room_set_cookie {
        if let Ok(hv) = HeaderValue::from_str(wr) {
            builder = builder.header("set-cookie", hv);
        }
    }
    let mut resp = builder.body(full_body(Bytes::new())).unwrap();
    apply_hsts_if_enabled(route, is_https, resp.headers_mut());
    if !route.header_rules.is_empty() {
        vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
    }
    resp
}

async fn serve_static_response(
    core: &NanoWafCore,
    route: &RouteConfig,
    ctx: &RequestContext,
    is_https: bool,
    waiting_room_set_cookie: Option<String>,
) -> Response<RespBody> {
    if !matches!(ctx.method.as_str(), "GET" | "HEAD") {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            serde_json::json!({ "error": "method_not_allowed" }),
        );
    }
    let root_raw = route.static_root.trim();
    if root_raw.is_empty() {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "static_root_not_configured" }),
        );
    }
    let Ok(canonical_root) = tokio::fs::canonicalize(FsPath::new(root_raw)).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "static_root_missing" }),
        );
    };

    let stripped = if route.path_prefix != "/" && ctx.path.starts_with(&route.path_prefix) {
        &ctx.path[route.path_prefix.len()..]
    } else {
        ctx.path.as_str()
    };

    let Some(rel_path) = sanitize_relative_static_path(stripped) else {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "blocked_by": "NanoWAF",
                "reason": "STATIC-PATH-TRAVERSAL",
            }),
        );
    };

    let mut candidate = canonical_root.join(&rel_path);
    let mut resolved_file: Option<PathBuf> = None;

    if let Ok(meta) = tokio::fs::metadata(&candidate).await {
        if meta.is_dir() {
            for idx in &route.index_files {
                let try_path = candidate.join(idx);
                if tokio::fs::metadata(&try_path)
                    .await
                    .map(|m| m.is_file())
                    .unwrap_or(false)
                {
                    candidate = try_path;
                    resolved_file = Some(candidate);
                    break;
                }
            }
        } else if meta.is_file() {
            resolved_file = Some(candidate);
        }
    } else if route.spa_fallback {
        if let Some(first_idx) = route.index_files.first() {
            let fallback = canonical_root.join(first_idx);
            if tokio::fs::metadata(&fallback)
                .await
                .map(|m| m.is_file())
                .unwrap_or(false)
            {
                resolved_file = Some(fallback);
            }
        }
    }

    let Some(target) = resolved_file else {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "not_found" }),
        );
    };

    // Strict canonical jail check: block symlink escape outside `static_root`
    let Ok(canonical_target) = tokio::fs::canonicalize(&target).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "not_found" }),
        );
    };
    if !canonical_target.starts_with(&canonical_root) {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "blocked_by": "NanoWAF",
                "reason": "STATIC-SYMLINK-ESCAPE",
            }),
        );
    }

    // Defense-in-depth: never serve NanoWAF internal databases, configs, or private keys via Static sites
    let cfg_static = core.get_config();
    let target_name_l = canonical_target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_sensitive_file = target_name_l.ends_with(".key")
        || target_name_l.ends_with(".pk8")
        || target_name_l == "nanowaf.db"
        || target_name_l == "nanowaf.db-wal"
        || target_name_l == "nanowaf.db-shm"
        || target_name_l == "nanowaf.toml"
        || target_name_l == ".env";
    let in_certs_dir = std::fs::canonicalize(FsPath::new(&cfg_static.server.certs_dir))
        .map(|cd| canonical_target.starts_with(&cd))
        .unwrap_or(false);
    let matches_config_file = core
        .config_path
        .read()
        .as_ref()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map(|cp| canonical_target == cp)
        .unwrap_or(false);
    if is_sensitive_file || in_certs_dir || matches_config_file {
        return json_response(
            StatusCode::FORBIDDEN,
            serde_json::json!({
                "blocked_by": "NanoWAF",
                "reason": "STATIC-SENSITIVE-FILE-DENIED",
            }),
        );
    }

    let Ok(data) = tokio::fs::read(&canonical_target).await else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "static_read_failed" }),
        );
    };

    let mime = mime_guess::from_path(&canonical_target)
        .first_or_octet_stream()
        .to_string();
    let etag = format!("\"{:016x}\"", xxh3_64(&data));

    let (body_vec, content_enc) = match maybe_compress_bytes(
        route,
        ctx.header("accept-encoding"),
        Some(&mime),
        &data,
    ) {
        Some((enc, comp)) => (comp, Some(enc)),
        None => (data, None),
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", mime)
        .header("etag", etag)
        .header("content-length", body_vec.len().to_string())
        .header("x-protected-by", "NanoWAF");
    if let Some(enc) = content_enc {
        builder = builder
            .header("content-encoding", enc)
            .header("vary", "Accept-Encoding");
    }
    if let Some(ref wr) = waiting_room_set_cookie {
        if let Ok(hv) = HeaderValue::from_str(wr) {
            builder = builder.header("set-cookie", hv);
        }
    }
    let out_bytes = if ctx.method == "HEAD" {
        Bytes::new()
    } else {
        Bytes::from(body_vec)
    };
    let mut resp = builder.body(full_body(out_bytes)).unwrap();
    apply_hsts_if_enabled(route, is_https, resp.headers_mut());
    if !route.header_rules.is_empty() {
        vip::apply_header_rules_to_map(resp.headers_mut(), &route.header_rules, "response");
    }
    resp
}

fn sanitize_relative_static_path(raw: &str) -> Option<PathBuf> {
    if raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let trimmed = raw.trim_start_matches('/');
    let mut out = PathBuf::new();
    for comp in FsPath::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn maybe_compress_bytes(
    route: &RouteConfig,
    accept_encoding: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> Option<(&'static str, Vec<u8>)> {
    if (!route.gzip_enabled && !route.brotli_enabled)
        || body.len() < route.compress_min_bytes.max(64)
    {
        return None;
    }
    let ae = accept_encoding?.to_ascii_lowercase();
    if let Some(ct) = content_type {
        let ctl = ct.to_ascii_lowercase();
        let compressible = ctl.contains("text/")
            || ctl.contains("json")
            || ctl.contains("javascript")
            || ctl.contains("ecmascript")
            || ctl.contains("xml")
            || ctl.contains("svg");
        if !compressible {
            return None;
        }
    }

    if route.brotli_enabled && ae.contains("br") {
        let mut out = Vec::with_capacity(body.len() / 2);
        {
            let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
            writer.write_all(body).ok()?;
            writer.flush().ok()?;
        }
        if out.len() < body.len() {
            return Some(("br", out));
        }
    }

    if route.gzip_enabled && ae.contains("gzip") {
        let mut encoder = GzEncoder::new(Vec::with_capacity(body.len() / 2), Compression::fast());
        encoder.write_all(body).ok()?;
        let out = encoder.finish().ok()?;
        if out.len() < body.len() {
            return Some(("gzip", out));
        }
    }

    None
}

fn apply_hsts_if_enabled(route: &RouteConfig, is_https: bool, headers: &mut HeaderMap) {
    if !is_https || !route.hsts_enabled {
        return;
    }
    let max_age = route.hsts_max_age.max(300);
    let val = if route.hsts_include_subdomains {
        format!("max-age={max_age}; includeSubDomains")
    } else {
        format!("max-age={max_age}")
    };
    if let Ok(hv) = HeaderValue::from_str(&val) {
        headers.insert(HeaderName::from_static("strict-transport-security"), hv);
    }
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
    let req_vars = request_template_vars(ctx);
    for lure in &dec.lures {
        if lure.place != "header" {
            continue;
        }
        if !lure_trigger_matches(&lure.trigger, ctx, status, is_scanner_or_suspect, is_public_cached)
        {
            continue;
        }
        if let Some(ref hn_str) = lure.header_name {
            let rendered = render_template(&lure.content, &req_vars, token);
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

#[allow(clippy::too_many_arguments)]
fn apply_body_lures(
    dec: &CompiledDeceptionPack,
    ctx: &RequestContext,
    status: StatusCode,
    is_scanner_or_suspect: bool,
    is_html: bool,
    orig_body: &[u8],
    token: &str,
    suppress_robots_lure: bool,
) -> Option<Vec<u8>> {
    let req_vars = request_template_vars(ctx);
    let mut additions = String::new();
    for lure in &dec.lures {
        if !lure_trigger_matches(&lure.trigger, ctx, status, is_scanner_or_suspect, false) {
            continue;
        }
        match lure.place.as_str() {
            "html_comment" if is_html => {
                let c = render_template(&lure.content, &req_vars, token);
                additions.push_str("\n<!-- ");
                additions.push_str(&c);
                additions.push_str(" -->");
            }
            "html_script" if is_html => {
                let c = render_template(&lure.content, &req_vars, token);
                additions.push_str("\n<script>");
                additions.push_str(&c);
                additions.push_str("</script>");
            }
            "robots" if !suppress_robots_lure && ctx.path.eq_ignore_ascii_case("/robots.txt") => {
                let c = render_template(&lure.content, &req_vars, token);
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

fn scrub_stealth_html(html: &str, edge_prefix: &str) -> String {
    html.replace("/_nanowaf/", &format!("{edge_prefix}/"))
        .replace("Protected by NanoWAF • Anti-Bot", "Security Verification")
        .replace("Protected by NanoWAF • Challenge v2", "Security Verification")
        .replace("Protected by NanoWAF • Access Gateway", "Access Verification")
        .replace("Protected by NanoWAF Waiting Room", "Traffic Queue")
        .replace("NanoWAF Access Auth", "Access Verification")
        .replace("NanoWAF", "Gateway")
}

fn compute_jittered_tarpit_ms(base_ms: u64, already_jittered: bool, seed: &str) -> u64 {
    if base_ms == 0 || already_jittered {
        return base_ms;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let h = xxhash_rust::xxh3::xxh3_64(format!("{seed}:{nanos}:{base_ms}").as_bytes());
    // Randomize within [78%..126%] of base_ms to eliminate flat constant-delay timing cliffs
    // while keeping E2E lower-bound expectations intact.
    let pct = 78 + (h % 49);
    ((base_ms.saturating_mul(pct)) / 100).max(1)
}

fn etag_matches_if_none_match(etag: &str, if_none_match: &str) -> bool {
    fn norm(s: &str) -> &str {
        let t = s.trim();
        let t = t.strip_prefix("W/").or_else(|| t.strip_prefix("w/")).unwrap_or(t);
        t.trim().trim_matches('"')
    }
    let target = norm(etag);
    if target.is_empty() {
        return false;
    }
    if_none_match.split(',').any(|cand| {
        let c = cand.trim();
        c == "*" || norm(c) == target
    })
}

#[allow(clippy::too_many_arguments)]
fn build_deception_http_response(
    dresp: &DeceptionResponse,
    dec: &CompiledDeceptionPack,
    token: &str,
    include_chaos: bool,
    allow_set_cookies: bool,
    clear_cookies: &[String],
    is_head: bool,
    if_none_match: Option<&str>,
) -> Response<RespBody> {
    let status = StatusCode::from_u16(dresp.status).unwrap_or(StatusCode::OK);
    let is_stealth_synth = dresp.trap_id.starts_with("STEALTH-");

    // RFC 9110 §15.4.5: return authentic `304 Not Modified` when client validates a static trap's ETag.
    if !is_stealth_synth && status == StatusCode::OK {
        if let Some(inm) = if_none_match {
            if let Some((_, etag_val)) = dresp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("etag"))
            {
                if etag_matches_if_none_match(etag_val, inm) {
                    let mut b = Response::builder().status(StatusCode::NOT_MODIFIED);
                    for (k, v) in &dresp.headers {
                        if matches!(
                            k.to_ascii_lowercase().as_str(),
                            "etag" | "last-modified" | "cache-control" | "vary" | "expires"
                        ) {
                            if let (Ok(hn), Ok(hv)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(v),
                            ) {
                                b = b.header(hn, hv);
                            }
                        }
                    }
                    if !clear_cookies.is_empty() {
                        b = append_clear_cookies(b, clear_cookies);
                    }
                    return b.body(full_body(Bytes::new())).unwrap();
                }
            }
        }
    }

    let bytes = Bytes::from(dresp.body.clone());
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", &dresp.content_type)
        .header("content-length", bytes.len().to_string());
    let has_dresp_cache_control = dresp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
    let has_static_validator = dresp.headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("last-modified") || k.eq_ignore_ascii_case("accept-ranges")
    });
    if !is_stealth_synth && !has_dresp_cache_control && !has_static_validator {
        builder = builder.header("cache-control", "no-store");
    }

    let mut has_server = false;
    for (k, v) in &dresp.headers {
        if !allow_set_cookies && k.eq_ignore_ascii_case("set-cookie") {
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
        builder = append_chaos_headers(builder, dec, token, allow_set_cookies);
    }
    if !clear_cookies.is_empty() {
        builder = append_clear_cookies(builder, clear_cookies);
    }
    let body = if is_head { Bytes::new() } else { bytes };
    builder.body(full_body(body)).unwrap()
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

fn with_retry_after(mut resp: Response<RespBody>, secs: u64) -> Response<RespBody> {
    if let Ok(val) = HeaderValue::from_str(&secs.max(1).to_string()) {
        resp.headers_mut()
            .insert(HeaderName::from_static("retry-after"), val);
    }
    resp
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

const SSO_STATE_COOKIE_NAME: &str = "nanowaf_sso_state";

#[allow(clippy::too_many_arguments)]
fn finalize_external_sso_login(
    core: &Arc<NanoWafCore>,
    route: &RouteConfig,
    prov: &crate::config::ExternalAuthProvider,
    ident: &sso_ext::ExternalIdentity,
    totp_code: Option<&str>,
    client_ip: &str,
    host_hdr: Option<&str>,
    path: &str,
    redirect_response: bool,
) -> Response<RespBody> {
    let cfg = core.get_config();
    let existing = cfg.sso.external_users.iter().find(|u| {
        u.provider_id == prov.id && u.username.eq_ignore_ascii_case(&ident.username)
    });

    // Explicitly rejected external users are ALWAYS blocked, even when `auto_approve` is enabled.
    if let Some(u) = existing {
        if u.status.eq_ignore_ascii_case("rejected") {
            return json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "ok": false,
                    "error": "Account has been rejected by administrator",
                    "username": ident.username,
                }),
            );
        }
    }

    // Enforce administrator approval when provider does not auto-approve
    if !prov.auto_approve {
        let approved = existing
            .map(|u| u.status.eq_ignore_ascii_case("approved"))
            .unwrap_or(false);
        if !approved {
            core.update_config(|c| {
                if !c.sso.external_users.iter().any(|u| {
                    u.provider_id == prov.id && u.username.eq_ignore_ascii_case(&ident.username)
                }) {
                    c.sso.external_users.push(crate::config::SsoUserApproval {
                        id: format!(
                            "extu-{}",
                            &uuid::Uuid::new_v4().simple().to_string()[..8]
                        ),
                        username: ident.username.clone(),
                        email: ident.email.clone(),
                        provider_id: prov.id.clone(),
                        status: "pending".to_string(),
                        totp_secret: None,
                        totp_enabled: false,
                        created_at: chrono::Utc::now().to_rfc3339(),
                    });
                }
            });
            return json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "ok": false,
                    "error": "Account pending administrator approval",
                    "username": ident.username,
                }),
            );
        }
    } else if existing.is_none() {
        // Track auto-approved external users so admins can subsequently reject/revoke their sessions immediately.
        core.update_config(|c| {
            if !c.sso.external_users.iter().any(|u| {
                u.provider_id == prov.id && u.username.eq_ignore_ascii_case(&ident.username)
            }) {
                c.sso.external_users.push(crate::config::SsoUserApproval {
                    id: format!(
                        "extu-{}",
                        &uuid::Uuid::new_v4().simple().to_string()[..8]
                    ),
                    username: ident.username.clone(),
                    email: ident.email.clone(),
                    provider_id: prov.id.clone(),
                    status: "approved".to_string(),
                    totp_secret: None,
                    totp_enabled: false,
                    created_at: chrono::Utc::now().to_rfc3339(),
                });
            }
        });
    }

    // Enforce TOTP 2FA if required by provider or enabled on the external user record
    let user_totp_enabled = existing.map(|u| u.totp_enabled).unwrap_or(false);
    if prov.require_totp || user_totp_enabled {
        let secret = existing
            .and_then(|u| u.totp_secret.as_deref())
            .unwrap_or("");
        let code = totp_code.unwrap_or("").trim();
        if secret.is_empty() {
            return json_response(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "ok": false,
                    "require_totp": true,
                    "error": "Two-factor authentication is required for this SSO provider but not enrolled for this account",
                }),
            );
        }
        if code.is_empty() {
            return json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({
                    "ok": false,
                    "require_totp": true,
                    "error": "Two-factor authentication code required",
                }),
            );
        }
        if !crate::admin::rbac::verify_totp_code(secret, code) {
            core.record_edge_login_failure(client_ip);
            return json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({
                    "ok": false,
                    "require_totp": true,
                    "error": "Invalid 2FA verification code",
                }),
            );
        }
    }

    let ttl = cfg.sso.ttl_secs.max(300);
    let tok = vip::issue_sso_cookie(&ident.username, ttl);
    let cookie = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
        vip::SSO_COOKIE_NAME,
        tok,
        ttl
    );
    core.record_edge_login_success(client_ip);
    core.record_challenge_log(
        &uuid::Uuid::new_v4().to_string(),
        "auth",
        client_ip,
        &route.name,
        host_hdr.unwrap_or(""),
        path,
        &ident.username,
        "passed",
        format!("External SSO ({}) login succeeded", prov.name),
    );
    if redirect_response {
        let clear_state = format!("{SSO_STATE_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
        Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "/")
            .header("set-cookie", cookie)
            .header("set-cookie", clear_state)
            .header("cache-control", "no-store")
            .body(full_body(Bytes::new()))
            .unwrap()
    } else {
        json_response_with_cookie(
            StatusCode::OK,
            serde_json::json!({ "ok": true, "username": ident.username, "sso": true }),
            &cookie,
        )
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_external_sso_edge(
    method: &Method,
    path: &str,
    query: &str,
    body_bytes: &[u8],
    cookie_hdr: Option<&str>,
    core: &Arc<NanoWafCore>,
    route: &RouteConfig,
    client_ip: &str,
    host_hdr: Option<&str>,
) -> Option<Response<RespBody>> {
    let cfg = core.get_config();
    if !cfg.sso.enabled {
        return None;
    }

    let get_q = |key: &str| -> Option<String> {
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k == key {
                Some(v.replace("%2F", "/").replace("%3A", ":"))
            } else {
                None
            }
        })
    };

    if *method == Method::GET && path == "/_nanowaf/sso/providers" {
        let providers: Vec<serde_json::Value> = cfg
            .sso
            .providers
            .iter()
            .filter(|p| p.enabled)
            .map(|p| {
                serde_json::json!({
                    "id": p.id,
                    "name": p.name,
                    "kind": p.kind,
                })
            })
            .collect();
        return Some(json_response(
            StatusCode::OK,
            serde_json::json!({ "providers": providers }),
        ));
    }

    if *method == Method::GET && path == "/_nanowaf/sso/start" {
        let pid = get_q("provider_id").unwrap_or_default();
        let Some(prov) = cfg
            .sso
            .providers
            .iter()
            .find(|p| p.enabled && p.id == pid)
        else {
            return Some(json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "ok": false, "error": "SSO provider not found" }),
            ));
        };
        // Never trust an arbitrary client Host header for OAuth redirect_uri (prevents Host Header Injection)
        let redir_uri = if !prov.redirect_uri.trim().is_empty() {
            prov.redirect_uri.trim().to_string()
        } else {
            let configured_host = route
                .hosts
                .iter()
                .map(|h| strip_host_port(h))
                .find(|h| !h.is_empty() && !h.contains('*') && h != "_");
            let Some(safe_host) = configured_host else {
                return Some(json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({
                        "ok": false,
                        "error": "SSO provider redirect_uri must be explicitly configured"
                    }),
                ));
            };
            format!("https://{safe_host}/_nanowaf/sso/callback?provider_id={}", prov.id)
        };
        let state_tok = core.issue_edge_oauth_state(&prov.id);
        let target = sso_ext::build_authorize_url(
            &prov.kind,
            &prov.auth_url,
            &prov.client_id,
            &redir_uri,
            &prov.scopes,
            &state_tok,
        );
        let state_cookie = format!(
            "{SSO_STATE_COOKIE_NAME}={state_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300"
        );
        return Some(
            Response::builder()
                .status(StatusCode::FOUND)
                .header("location", target)
                .header("set-cookie", state_cookie)
                .header("cache-control", "no-store")
                .body(full_body(Bytes::new()))
                .unwrap(),
        );
    }

    if *method == Method::GET && path == "/_nanowaf/sso/callback" {
        let pid = get_q("provider_id").unwrap_or_default();
        let Some(prov) = cfg
            .sso
            .providers
            .iter()
            .find(|p| p.enabled && p.id == pid)
            .cloned()
        else {
            return Some(json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "ok": false, "error": "SSO provider not found" }),
            ));
        };
        // Enforce single-use anti-CSRF OAuth2/OIDC `state` validation bound to browser cookie
        if prov.kind != "cas" {
            let state_param = get_q("state").unwrap_or_default();
            let cookie_state = gates::extract_cookie(cookie_hdr, SSO_STATE_COOKIE_NAME).unwrap_or("");
            if state_param.is_empty()
                || cookie_state.is_empty()
                || !crate::config::constant_time_eq(state_param.as_bytes(), cookie_state.as_bytes())
                || !core.consume_edge_oauth_state(&state_param, &prov.id)
            {
                return Some(json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "ok": false, "error": "Invalid or expired OAuth state parameter" }),
                ));
            }
        }
        let ident_res = if prov.kind == "cas" {
            let ticket = get_q("ticket").unwrap_or_default();
            sso_ext::validate_cas_ticket(&prov.auth_url, &prov.redirect_uri, &ticket).await
        } else {
            let code = get_q("code").unwrap_or_default();
            sso_ext::exchange_oauth2_code(
                &prov.kind,
                &prov.token_url,
                &prov.userinfo_url,
                &prov.client_id,
                &prov.client_secret,
                &prov.redirect_uri,
                &code,
            )
            .await
        };
        match ident_res {
            Ok(ident) => {
                return Some(finalize_external_sso_login(
                    core,
                    route,
                    &prov,
                    &ident,
                    get_q("totp_code").as_deref(),
                    client_ip,
                    host_hdr,
                    path,
                    true,
                ));
            }
            Err(e) => {
                return Some(json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "ok": false, "error": e.to_string() }),
                ));
            }
        }
    }

    if *method == Method::POST && path == "/_nanowaf/sso/ldap/login" {
        if let Some(retry_after) = core.check_edge_login_lockout(client_ip) {
            return Some(
                Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header("content-type", "application/json; charset=utf-8")
                    .header("retry-after", retry_after.to_string())
                    .header("cache-control", "no-store")
                    .body(full_body(Bytes::from(
                        serde_json::json!({
                            "ok": false,
                            "error": format!("Too many failed login attempts. Try again in {retry_after}s."),
                            "retry_after_secs": retry_after,
                        })
                        .to_string(),
                    )))
                    .unwrap(),
            );
        }
        #[derive(serde::Deserialize)]
        struct LdapLoginReq {
            provider_id: String,
            username: String,
            password: String,
            #[serde(default)]
            totp_code: Option<String>,
        }
        let Ok(req_p) = serde_json::from_slice::<LdapLoginReq>(body_bytes) else {
            return Some(json_response(
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "ok": false, "error": "Invalid LDAP login payload" }),
            ));
        };
        let Some(prov) = cfg
            .sso
            .providers
            .iter()
            .find(|p| p.enabled && p.kind == "ldap" && p.id == req_p.provider_id)
            .cloned()
        else {
            return Some(json_response(
                StatusCode::NOT_FOUND,
                serde_json::json!({ "ok": false, "error": "LDAP provider not found" }),
            ));
        };
        match sso_ext::ldap_simple_bind_authenticate(&prov, &req_p.username, &req_p.password).await {
            Ok(ident) => {
                return Some(finalize_external_sso_login(
                    core,
                    route,
                    &prov,
                    &ident,
                    req_p.totp_code.as_deref(),
                    client_ip,
                    host_hdr,
                    path,
                    false,
                ));
            }
            Err(e) => {
                core.record_edge_login_failure(client_ip);
                return Some(json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "ok": false, "error": e.to_string() }),
                ));
            }
        }
    }

    None
}
