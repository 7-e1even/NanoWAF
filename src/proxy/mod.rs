use crate::config::GuardMode;
use crate::normalize::resolve_client_ip;
use crate::pipeline::NanoWafCore;
use crate::types::{Action, RequestContext};
use anyhow::{anyhow, Result};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig as TlsServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{error, info, warn};

type RespBody = BoxBody<Bytes, Infallible>;

pub async fn run_proxy_server(core: Arc<NanoWafCore>) -> Result<()> {
    let srv_cfg = core.get_config().server;
    let listen_addr = srv_cfg.proxy_listen.clone();
    let listener = TcpListener::bind(&listen_addr).await?;
    let tls_acceptor = match (&srv_cfg.tls_cert_path, &srv_cfg.tls_key_path) {
        (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => {
            let acc = build_tls_acceptor(cert, key)?;
            info!("NanoWAF reverse proxy listening on https://{listen_addr} (TLS enabled)");
            Some(acc)
        }
        _ => {
            info!("NanoWAF reverse proxy listening on http://{listen_addr}");
            None
        }
    };

    let tls_connector = build_tls_connector();

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let core = Arc::clone(&core);
        let tls_connector = tls_connector.clone();
        let tls_acceptor = tls_acceptor.clone();

        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                handle_request(req, peer_addr, Arc::clone(&core), tls_connector.clone())
            });
            let result = if let Some(acceptor) = tls_acceptor {
                match acceptor.accept(stream).await {
                    Ok(tls_stream) => {
                        let io = TokioIo::new(tls_stream);
                        ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await
                    }
                    Err(e) => {
                        warn!("TLS handshake failed from {peer_addr}: {e}");
                        return;
                    }
                }
            } else {
                let io = TokioIo::new(stream);
                ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await
            };
            if let Err(err) = result {
                let msg = err.to_string();
                if !msg.contains("connection closed") && !msg.contains("reset by peer") {
                    warn!("Proxy connection error from {peer_addr}: {msg}");
                }
            }
        });
    }
}

#[allow(deprecated)]
fn build_tls_acceptor(cert_path: &str, key_path: &str) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_path)?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = TlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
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

async fn handle_request(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    core: Arc<NanoWafCore>,
    tls_connector: TlsConnector,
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

    // Anti-spoofing trusted-proxy X-Forwarded-For resolution (walks right-to-left)
    let peer_ip = peer_addr.ip().to_string();
    let client_ip = resolve_client_ip(
        &peer_ip,
        header_map.get("x-forwarded-for").map(|s| s.as_str()),
        &cfg.server.trusted_proxies,
    );

    let route = cfg.match_route(&path).clone();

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
        upstream: route.upstream.clone(),
    };

    // Run NanoWAF L0 -> Canonicalization DAG -> External Rules -> L1 (Semantic AST) -> L2 (Anti-AI Agent)
    let decision = core.inspect_request(&ctx);

    match decision.action {
        Action::Deceive | Action::Tarpit => {
            if decision.tarpit_ms > 0 {
                if let Some(_guard) = core
                    .agent
                    .try_acquire_tarpit(cfg.l2_agent.max_concurrent_tarpits)
                {
                    tokio::time::sleep(Duration::from_millis(decision.tarpit_ms)).await;
                }
            }
            return Ok(json_response(
                StatusCode::from_u16(decision.status_code).unwrap_or(StatusCode::TOO_MANY_REQUESTS),
                serde_json::json!({
                    "error": "request_cannot_be_processed",
                    "reference": request_id,
                }),
            ));
        }
        Action::Block | Action::Challenge => {
            let status =
                StatusCode::from_u16(decision.status_code).unwrap_or(StatusCode::FORBIDDEN);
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
        &decision.client_id,
        &core,
        &tls_connector,
    )
    .await
    {
        Ok(resp) => Ok(resp),
        Err(err) => {
            error!("Upstream forward error for {}: {err}", ctx.upstream);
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
    client_id: &str,
    core: &Arc<NanoWafCore>,
    tls_connector: &TlsConnector,
) -> Result<Response<RespBody>> {
    let cfg = core.get_config();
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
        && cfg.server.mode != GuardMode::Monitor
        && (path_and_query.contains("..;")
            || path_and_query.contains('\r')
            || path_and_query.contains('\n'))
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
        req_builder = req_builder.header(k, v);
    }

    let host_header = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    req_builder = req_builder
        .header("host", host_header)
        .header("content-length", body.len().to_string())
        .header("x-nanowaf-request-id", &ctx.request_id);

    let upstream_req = req_builder.body(Full::new(body))?;

    let timeout_dur = Duration::from_secs(cfg.server.upstream_timeout_secs.max(1));
    let tcp = tokio::time::timeout(timeout_dur, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| {
            anyhow!(
                "upstream TCP connect timed out after {}s",
                timeout_dur.as_secs()
            )
        })??;

    let upstream_resp: Response<Incoming> = if scheme == "https" {
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS server name: {host}"))?;
        let tls_stream = tokio::time::timeout(timeout_dur, tls_connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("upstream TLS handshake timed out"))??;
        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(timeout_dur, sender.send_request(upstream_req))
            .await
            .map_err(|_| anyhow!("upstream HTTPS response timed out"))??
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(timeout_dur, sender.send_request(upstream_req))
            .await
            .map_err(|_| anyhow!("upstream HTTP response timed out"))??
    };

    let status = upstream_resp.status();
    core.agent.record_upstream_status(client_id, status.as_u16());

    let (resp_parts, mut resp_body) = upstream_resp.into_parts();
    let resp_ct = resp_parts
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let is_sse = resp_ct
        .as_deref()
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false);
    let is_inspectable_text = cfg.response_guard.enabled
        && !is_sse
        && resp_ct
            .as_deref()
            .map(|ct| {
                let l = ct.to_ascii_lowercase();
                l.contains("text/")
                    || l.contains("json")
                    || l.contains("xml")
                    || l.contains("html")
                    || l.contains("javascript")
            })
            .unwrap_or(true);

    // Peek first chunk(s) up to 32KB on textual responses for L3 DLP & Error-Oracle Guard!
    let mut prefetched: Vec<Frame<Bytes>> = Vec::new();
    if is_inspectable_text {
        let mut inspect_buf = Vec::new();
        while inspect_buf.len() < 32_768 {
            match resp_body.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref() {
                        inspect_buf.extend_from_slice(data);
                    }
                    prefetched.push(frame);
                }
                Some(Err(_)) | None => break,
            }
        }
        if !inspect_buf.is_empty() {
            let guard_res = core.inspect_upstream_response(
                ctx,
                client_id,
                resp_ct.as_deref(),
                &inspect_buf,
            );
            if guard_res.should_block_leak && cfg.server.mode != GuardMode::Monitor {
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

    let mut builder = Response::builder().status(status);
    for (k, v) in &resp_parts.headers {
        builder = builder.header(k, v);
    }
    builder = builder.header(
        HeaderName::from_static("x-protected-by"),
        HeaderValue::from_static("NanoWAF"),
    );

    // Zero-copy streaming passthrough for remaining frames (and all binary/SSE responses)
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(32);
    tokio::spawn(async move {
        for frame in prefetched {
            if tx.send(Ok(frame)).await.is_err() {
                return;
            }
        }
        while let Some(Ok(frame)) = resp_body.frame().await {
            if tx.send(Ok(frame)).await.is_err() {
                break;
            }
        }
    });

    Ok(builder.body(BodyExt::boxed(StreamBody::new(ReceiverStream::new(rx))))?)
}

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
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
