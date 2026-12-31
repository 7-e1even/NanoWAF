//! Hot-reloadable L4 TCP Stream Proxy with IP Allow/Deny ACL, optional PROXY Protocol, and failover LB.

use crate::config::{
    format_host_port, parse_listen_host_port, LoadBalanceStrategy, StreamRouteConfig,
};
use crate::normalize::ip_matches_any_cidr;
use crate::pipeline::NanoWafCore;
use crate::proxy::proxy_protocol::parse_proxy_protocol_stream;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};
use xxhash_rust::xxh3::xxh3_64;

#[derive(Debug, Clone, Serialize)]
pub struct StreamListenerStatus {
    pub id: String,
    pub name: String,
    pub listen_addr: String,
    pub port: u16,
    pub active: bool,
    pub active_conns: usize,
    pub error: Option<String>,
}

struct ActiveStreamListener {
    listen_addr: String,
    port: u16,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
}

pub async fn run_stream_proxy_manager(core: Arc<NanoWafCore>) {
    let mut active: HashMap<String, ActiveStreamListener> = HashMap::new();
    let rr = Arc::new(AtomicUsize::new(0));

    reconcile_stream_listeners(&core, &mut active, &rr).await;

    loop {
        core.stream_listeners_notify.notified().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        reconcile_stream_listeners(&core, &mut active, &rr).await;
    }
}

async fn reconcile_stream_listeners(
    core: &Arc<NanoWafCore>,
    active: &mut HashMap<String, ActiveStreamListener>,
    rr: &Arc<AtomicUsize>,
) {
    let cfg = core.get_config();
    let (default_host, _) = parse_listen_host_port(&cfg.server.proxy_listen);
    let admin_port = parse_listen_host_port(&cfg.server.admin_listen).1;

    let mut desired_ids = HashSet::new();
    for sr in &cfg.stream_routes {
        if sr.enabled && sr.listen_port > 0 && sr.listen_port != admin_port && !sr.upstreams.is_empty() {
            desired_ids.insert(sr.id.clone());
        }
    }

    // Stop removed, disabled, or port-changed listeners
    let stale: Vec<String> = active
        .iter()
        .filter(|(id, handle)| {
            if !desired_ids.contains(*id) {
                return true;
            }
            cfg.stream_routes
                .iter()
                .find(|r| &r.id == *id)
                .map(|r| r.listen_port != handle.port)
                .unwrap_or(true)
        })
        .map(|(id, _)| id.clone())
        .collect();

    for id in stale {
        if let Some(handle) = active.remove(&id) {
            let _ = handle.shutdown_tx.send(true);
            info!("Stopped L4 stream listener `{id}` on {}", handle.listen_addr);
        }
    }

    let mut statuses = Vec::new();
    for sr in &cfg.stream_routes {
        if !sr.enabled || sr.listen_port == 0 || sr.upstreams.is_empty() {
            continue;
        }
        let addr = format_host_port(&default_host, sr.listen_port);
        if sr.listen_port == admin_port {
            statuses.push(StreamListenerStatus {
                id: sr.id.clone(),
                name: sr.name.clone(),
                listen_addr: addr,
                port: sr.listen_port,
                active: false,
                active_conns: 0,
                error: Some("Port reserved by Admin Console".into()),
            });
            continue;
        }

        if let Some(handle) = active.get(&sr.id) {
            statuses.push(StreamListenerStatus {
                id: sr.id.clone(),
                name: sr.name.clone(),
                listen_addr: handle.listen_addr.clone(),
                port: handle.port,
                active: true,
                active_conns: handle.active_conns.load(Ordering::Relaxed),
                error: None,
            });
            continue;
        }

        match TcpListener::bind(&addr).await {
            Ok(listener) => {
                let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(sr.listen_port);
                let (tx, rx) = tokio::sync::watch::channel(false);
                let conns = Arc::new(AtomicUsize::new(0));
                spawn_stream_task(
                    listener,
                    sr.id.clone(),
                    addr.clone(),
                    Arc::clone(core),
                    Arc::clone(rr),
                    Arc::clone(&conns),
                    rx,
                );
                info!("NanoWAF L4 TCP stream proxy `{}` listening on {addr}", sr.name);
                active.insert(
                    sr.id.clone(),
                    ActiveStreamListener {
                        listen_addr: addr.clone(),
                        port: bound_port,
                        shutdown_tx: tx,
                        active_conns: Arc::clone(&conns),
                    },
                );
                statuses.push(StreamListenerStatus {
                    id: sr.id.clone(),
                    name: sr.name.clone(),
                    listen_addr: addr,
                    port: bound_port,
                    active: true,
                    active_conns: 0,
                    error: None,
                });
            }
            Err(err) => {
                warn!("Failed to bind L4 stream `{}` on {addr}: {err}", sr.name);
                statuses.push(StreamListenerStatus {
                    id: sr.id.clone(),
                    name: sr.name.clone(),
                    listen_addr: addr,
                    port: sr.listen_port,
                    active: false,
                    active_conns: 0,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    core.set_stream_listener_statuses(statuses);
}

fn spawn_stream_task(
    listener: TcpListener,
    route_id: String,
    listen_addr: String,
    core: Arc<NanoWafCore>,
    rr: Arc<AtomicUsize>,
    active_conns: Arc<AtomicUsize>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };

            let (stream, peer_addr) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    warn!("L4 stream accept error on {listen_addr}: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);

            let core = Arc::clone(&core);
            let route_id = route_id.clone();
            let rr = Arc::clone(&rr);
            let conns = Arc::clone(&active_conns);

            tokio::spawn(async move {
                conns.fetch_add(1, Ordering::Relaxed);
                let _guard = StreamConnGuard(conns);

                let cfg = core.get_config();
                let Some(route) = cfg.stream_routes.iter().find(|r| r.id == route_id).cloned() else {
                    return;
                };
                if !route.enabled || route.upstreams.is_empty() {
                    return;
                }

                // Optional PROXY Protocol parsing (ONLY trusted when direct TCP peer is in trusted_proxies!)
                let peer_ip_str = peer_addr.ip().to_string();
                let trust_proxy_proto = route.proxy_protocol
                    && !cfg.server.trusted_proxies.is_empty()
                    && ip_matches_any_cidr(&peer_ip_str, &cfg.server.trusted_proxies);
                let (client_ip, mut client_io) = if trust_proxy_proto {
                    match parse_proxy_protocol_stream(stream, Duration::from_secs(3)).await {
                        Ok((hdr, prefixed)) => {
                            let ip = hdr
                                .and_then(|h| h.src_addr)
                                .map(|a| a.ip().to_string())
                                .unwrap_or_else(|| peer_ip_str.clone());
                            (ip, StreamClient::Prefixed(prefixed))
                        }
                        Err(_) => return,
                    }
                } else {
                    (peer_ip_str, StreamClient::Plain(stream))
                };

                // Enforce NanoWAF IP allowlist / denylist at L4 edge
                let allowlist = cfg.effective_allowlist();
                let allowed = !allowlist.is_empty() && ip_matches_any_cidr(&client_ip, &allowlist);
                if !allowed {
                    let denylist = cfg.effective_denylist();
                    if !denylist.is_empty() && ip_matches_any_cidr(&client_ip, &denylist) {
                        warn!(
                            "L4 stream `{}` dropped connection from denylisted IP {client_ip}",
                            route.name
                        );
                        return;
                    }
                }

                let ordered = order_stream_upstreams(&route, &client_ip, &rr);
                let timeout = Duration::from_secs(route.connect_timeout_secs.clamp(1, 60));

                let mut upstream_stream = None;
                for target in ordered {
                    let clean = target
                        .trim()
                        .trim_start_matches("tcp://")
                        .trim_start_matches("http://")
                        .trim_start_matches("https://");
                    match tokio::time::timeout(timeout, TcpStream::connect(clean)).await {
                        Ok(Ok(s)) => {
                            let _ = s.set_nodelay(true);
                            upstream_stream = Some(s);
                            break;
                        }
                        Ok(Err(e)) => {
                            warn!("L4 stream `{}` connect to `{clean}` failed: {e}", route.name);
                        }
                        Err(_) => {
                            warn!("L4 stream `{}` connect to `{clean}` timed out", route.name);
                        }
                    }
                }

                let Some(mut up) = upstream_stream else {
                    return;
                };

                match &mut client_io {
                    StreamClient::Plain(s) => {
                        let _ = tokio::io::copy_bidirectional(s, &mut up).await;
                    }
                    StreamClient::Prefixed(s) => {
                        let _ = tokio::io::copy_bidirectional(s, &mut up).await;
                    }
                }
            });
        }
    });
}

enum StreamClient {
    Plain(TcpStream),
    Prefixed(crate::proxy::proxy_protocol::PrefixedStream<TcpStream>),
}

struct StreamConnGuard(Arc<AtomicUsize>);

impl Drop for StreamConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn order_stream_upstreams(
    route: &StreamRouteConfig,
    client_ip: &str,
    rr: &AtomicUsize,
) -> Vec<String> {
    let n = route.upstreams.len();
    if n <= 1 {
        return route.upstreams.clone();
    }
    let start = match route.lb_strategy {
        LoadBalanceStrategy::ActiveStandby => 0,
        LoadBalanceStrategy::IpHash => (xxh3_64(client_ip.as_bytes()) as usize) % n,
        LoadBalanceStrategy::RoundRobin | LoadBalanceStrategy::LeastConn => {
            rr.fetch_add(1, Ordering::Relaxed) % n
        }
    };
    (0..n)
        .map(|off| route.upstreams[(start + off) % n].clone())
        .collect()
}
