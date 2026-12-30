//! Production-grade Upstream Load Balancer, Active/Passive Health Checker, and Dynamic DNS Resolver.
//!
//! Features:
//! - Strategies: Weighted Round-Robin, Active-Standby (primary/backup), IP Hash, Least Connections
//! - Ordered failover candidate lists (automatically tries next healthy upstream on error)
//! - Background active HTTP/HTTPS health checks with configurable path, interval, rise/fall thresholds
//! - Passive failure detection & automatic recovery
//! - Periodic dynamic DNS resolution with TTL caching for domain-based upstreams

use crate::config::{HealthCheckConfig, LoadBalanceStrategy, RouteConfig, SiteType};
use crate::pipeline::NanoWafCore;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use http::Uri;
use http_body_util::Full;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};
use xxhash_rust::xxh3::xxh3_64;

const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct UpstreamHealthState {
    pub healthy: bool,
    pub consecutive_ok: u32,
    pub consecutive_fail: u32,
    pub last_status: Option<u16>,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_checked_at: Option<String>,
    pub marked_unhealthy_at: Option<Instant>,
}

impl Default for UpstreamHealthState {
    fn default() -> Self {
        Self {
            healthy: true,
            consecutive_ok: 0,
            consecutive_fail: 0,
            last_status: None,
            last_latency_ms: None,
            last_error: None,
            last_checked_at: None,
            marked_unhealthy_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamHealthStatus {
    pub site_id: String,
    pub site_name: String,
    pub url: String,
    pub weight: u32,
    pub backup: bool,
    pub enabled: bool,
    pub healthy: bool,
    pub active_conns: usize,
    pub last_status: Option<u16>,
    pub last_latency_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_checked_at: Option<String>,
}

/// RAII connection counter guard for `least_conn` load balancing.
pub struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
pub struct UpstreamManager {
    health: DashMap<(String, String), UpstreamHealthState>,
    active_conns: DashMap<(String, String), Arc<AtomicUsize>>,
    rr_counters: DashMap<String, AtomicUsize>,
    dns_cache: DashMap<(String, u16), (Vec<SocketAddr>, Instant)>,
    last_site_probe: DashMap<String, Instant>,
}

impl UpstreamManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn acquire_conn(&self, site_id: &str, url: &str) -> ActiveConnGuard {
        let key = (site_id.to_string(), url.to_string());
        let counter = self
            .active_conns
            .entry(key)
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .clone();
        counter.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard { counter }
    }

    pub fn active_count(&self, site_id: &str, url: &str) -> usize {
        self.active_conns
            .get(&(site_id.to_string(), url.to_string()))
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn is_healthy(&self, site_id: &str, url: &str, passive_retry_secs: u64) -> bool {
        let key = (site_id.to_string(), url.to_string());
        if let Some(st) = self.health.get(&key) {
            if st.healthy {
                return true;
            }
            // If active checks are disabled and the node was passively ejected, allow half-open retry after cooldown
            if let Some(since) = st.marked_unhealthy_at {
                if passive_retry_secs > 0
                    && since.elapsed() >= Duration::from_secs(passive_retry_secs)
                {
                    return true;
                }
            }
            return false;
        }
        true
    }

    pub fn record_probe_result(
        &self,
        site_id: &str,
        url: &str,
        hc: &HealthCheckConfig,
        ok: bool,
        status: Option<u16>,
        latency_ms: u64,
        error: Option<String>,
    ) {
        let key = (site_id.to_string(), url.to_string());
        let mut st = self.health.entry(key).or_default();
        st.last_status = status;
        st.last_latency_ms = Some(latency_ms);
        st.last_error = error;
        st.last_checked_at = Some(Utc::now().to_rfc3339());

        if ok {
            st.consecutive_fail = 0;
            st.consecutive_ok = st.consecutive_ok.saturating_add(1);
            if !st.healthy && st.consecutive_ok >= hc.rise.max(1) {
                st.healthy = true;
                st.marked_unhealthy_at = None;
                info!("Upstream recovered: site=`{site_id}` url=`{url}`");
            }
        } else {
            st.consecutive_ok = 0;
            st.consecutive_fail = st.consecutive_fail.saturating_add(1);
            if st.healthy && st.consecutive_fail >= hc.fall.max(1) {
                st.healthy = false;
                st.marked_unhealthy_at = Some(Instant::now());
                warn!(
                    "Upstream marked unhealthy: site=`{site_id}` url=`{url}` (fails={})",
                    st.consecutive_fail
                );
            }
        }
    }

    pub fn record_passive_success(&self, site_id: &str, url: &str) {
        let key = (site_id.to_string(), url.to_string());
        if let Some(mut st) = self.health.get_mut(&key) {
            st.consecutive_fail = 0;
            if !st.healthy {
                st.healthy = true;
                st.marked_unhealthy_at = None;
                st.last_error = None;
            }
        }
    }

    pub fn record_passive_failure(
        &self,
        site_id: &str,
        url: &str,
        fall_threshold: u32,
        err: String,
    ) {
        let key = (site_id.to_string(), url.to_string());
        let mut st = self.health.entry(key).or_default();
        st.consecutive_ok = 0;
        st.consecutive_fail = st.consecutive_fail.saturating_add(1);
        st.last_error = Some(err);
        st.last_checked_at = Some(Utc::now().to_rfc3339());
        if st.healthy && st.consecutive_fail >= fall_threshold.max(1) {
            st.healthy = false;
            st.marked_unhealthy_at = Some(Instant::now());
        }
    }

    /// Compute an ordered list of upstream URLs to attempt (primary selection + failover backups).
    pub fn select_candidates(&self, route: &RouteConfig, client_ip: &str) -> Vec<String> {
        let targets = route.effective_targets();
        if targets.is_empty() {
            return Vec::new();
        }
        if targets.len() == 1 {
            return vec![targets[0].url.clone()];
        }

        // Only apply passive cooldown half-open recovery when active health checks are off
        let passive_retry = if route.health_check.enabled { 0 } else { 15 };

        let mut healthy_primaries = Vec::new();
        let mut unhealthy_primaries = Vec::new();
        let mut healthy_backups = Vec::new();
        let mut unhealthy_backups = Vec::new();

        for t in targets {
            let ok = self.is_healthy(&route.id, &t.url, passive_retry);
            match (t.backup, ok) {
                (false, true) => healthy_primaries.push(t),
                (false, false) => unhealthy_primaries.push(t),
                (true, true) => healthy_backups.push(t),
                (true, false) => unhealthy_backups.push(t),
            }
        }

        let ordered_primaries = self.order_group(&route.id, route.lb_strategy, &healthy_primaries, client_ip);
        let ordered_backups = self.order_group(&route.id, route.lb_strategy, &healthy_backups, client_ip);

        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for url in ordered_primaries
            .into_iter()
            .chain(ordered_backups.into_iter())
            .chain(unhealthy_primaries.into_iter().map(|t| t.url))
            .chain(unhealthy_backups.into_iter().map(|t| t.url))
        {
            if seen.insert(url.clone()) {
                out.push(url);
            }
        }
        out
    }

    fn order_group(
        &self,
        site_id: &str,
        strategy: LoadBalanceStrategy,
        targets: &[crate::config::UpstreamTarget],
        client_ip: &str,
    ) -> Vec<String> {
        if targets.is_empty() {
            return Vec::new();
        }
        if targets.len() == 1 {
            return vec![targets[0].url.clone()];
        }

        match strategy {
            LoadBalanceStrategy::ActiveStandby => targets.iter().map(|t| t.url.clone()).collect(),
            LoadBalanceStrategy::LeastConn => {
                let mut scored: Vec<(f64, usize, String)> = targets
                    .iter()
                    .enumerate()
                    .map(|(i, t)| {
                        let c = self.active_count(site_id, &t.url) as f64;
                        let w = (t.weight.max(1)) as f64;
                        (c / w, i, t.url.clone())
                    })
                    .collect();
                scored.sort_by(|a, b| {
                    a.0.partial_cmp(&b.0)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| a.1.cmp(&b.1))
                });
                scored.into_iter().map(|(_, _, u)| u).collect()
            }
            LoadBalanceStrategy::IpHash => {
                let slots = build_weighted_slots(targets);
                let h = xxh3_64(client_ip.as_bytes()) as usize;
                let start = h % slots.len();
                dedup_rotated(&slots, start)
            }
            LoadBalanceStrategy::RoundRobin => {
                let slots = build_weighted_slots(targets);
                let counter = self
                    .rr_counters
                    .entry(site_id.to_string())
                    .or_insert_with(|| AtomicUsize::new(0));
                let start = counter.fetch_add(1, Ordering::Relaxed) % slots.len();
                dedup_rotated(&slots, start)
            }
        }
    }

    /// Resolve `(host, port)` with optional TTL-based dynamic DNS caching.
    pub async fn resolve_connect_addrs(
        &self,
        host: &str,
        port: u16,
        dynamic_resolve: bool,
        force_refresh: bool,
    ) -> Result<Vec<SocketAddr>> {
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        if dynamic_resolve && !force_refresh {
            let key = (clean_host.to_ascii_lowercase(), port);
            if let Some(entry) = self.dns_cache.get(&key) {
                if entry.1.elapsed() < DNS_CACHE_TTL && !entry.0.is_empty() {
                    return Ok(entry.0.clone());
                }
            }
        }

        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((clean_host, port))
            .await
            .map_err(|e| anyhow!("DNS resolve failed for `{clean_host}:{port}`: {e}"))?
            .collect();
        if resolved.is_empty() {
            return Err(anyhow!("DNS resolve returned no addresses for `{clean_host}`"));
        }
        if dynamic_resolve {
            self.dns_cache.insert(
                (clean_host.to_ascii_lowercase(), port),
                (resolved.clone(), Instant::now()),
            );
        }
        Ok(resolved)
    }

    pub fn invalidate_dns(&self, host: &str, port: u16) {
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        self.dns_cache.remove(&(clean_host.to_ascii_lowercase(), port));
    }

    /// Return a live health & active-connection snapshot for all configured routes and targets.
    pub fn snapshot_for_routes(&self, routes: &[RouteConfig]) -> Vec<UpstreamHealthStatus> {
        let mut out = Vec::new();
        for route in routes {
            if route.site_type != SiteType::ReverseProxy {
                continue;
            }
            let targets = if !route.upstream_targets.is_empty() {
                route.upstream_targets.clone()
            } else {
                route.effective_targets()
            };
            for t in targets {
                let key = (route.id.clone(), t.url.clone());
                let st = self.health.get(&key).map(|v| v.clone()).unwrap_or_default();
                let active = self.active_count(&route.id, &t.url);
                out.push(UpstreamHealthStatus {
                    site_id: route.id.clone(),
                    site_name: route.name.clone(),
                    url: t.url,
                    weight: t.weight.max(1),
                    backup: t.backup,
                    enabled: t.enabled,
                    healthy: st.healthy,
                    active_conns: active,
                    last_status: st.last_status,
                    last_latency_ms: st.last_latency_ms,
                    last_error: st.last_error,
                    last_checked_at: st.last_checked_at,
                });
            }
        }
        out
    }

    /// Force an immediate active health probe for all targets of `route`.
    pub async fn probe_route_now(&self, route: &RouteConfig) {
        if route.site_type != SiteType::ReverseProxy || !route.enabled {
            return;
        }
        let targets = route.effective_targets();
        let hc = route.health_check.clone();
        for t in targets {
            let (ok, status, latency_ms, err) =
                probe_http_upstream(&t.url, &hc, route.dynamic_resolve, self).await;
            self.record_probe_result(&route.id, &t.url, &hc, ok, status, latency_ms, err);
        }
    }
}

fn build_weighted_slots(targets: &[crate::config::UpstreamTarget]) -> Vec<String> {
    let mut slots = Vec::new();
    for t in targets {
        let w = t.weight.clamp(1, 100) as usize;
        for _ in 0..w {
            slots.push(t.url.clone());
        }
    }
    if slots.is_empty() && !targets.is_empty() {
        slots.push(targets[0].url.clone());
    }
    slots
}

fn dedup_rotated(slots: &[String], start: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let n = slots.len();
    for offset in 0..n {
        let u = &slots[(start + offset) % n];
        if seen.insert(u.clone()) {
            out.push(u.clone());
        }
    }
    out
}

/// Spawn the background active health-check scheduler for all sites with `health_check.enabled`.
pub fn spawn_health_check_loop(core: Arc<NanoWafCore>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let routes = core.get_config().routes;
            let now = Instant::now();
            for route in routes {
                if !route.enabled
                    || route.site_type != SiteType::ReverseProxy
                    || !route.health_check.enabled
                {
                    continue;
                }
                let interval = Duration::from_secs(route.health_check.interval_secs.clamp(5, 3600));
                let due = core
                    .upstreams
                    .last_site_probe
                    .get(&route.id)
                    .map(|prev| now.duration_since(*prev) >= interval)
                    .unwrap_or(true);
                if !due {
                    continue;
                }
                core.upstreams.last_site_probe.insert(route.id.clone(), now);
                let core_cloned = Arc::clone(&core);
                tokio::spawn(async move {
                    debug!("Running active health check for site `{}`", route.name);
                    core_cloned.upstreams.probe_route_now(&route).await;
                });
            }
        }
    });
}

async fn probe_http_upstream(
    raw_url: &str,
    hc: &HealthCheckConfig,
    dynamic_resolve: bool,
    mgr: &UpstreamManager,
) -> (bool, Option<u16>, u64, Option<String>) {
    let start = Instant::now();
    let uri: Uri = match raw_url.parse() {
        Ok(u) => u,
        Err(e) => return (false, None, 0, Some(format!("invalid upstream URL: {e}"))),
    };
    let scheme = uri.scheme_str().unwrap_or("http");
    let Some(host) = uri.host().map(|h| h.to_string()) else {
        return (false, None, 0, Some("missing host in upstream URL".into()));
    };
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });

    let timeout = Duration::from_secs(hc.timeout_secs.clamp(1, 60));
    let addrs = match mgr
        .resolve_connect_addrs(&host, port, dynamic_resolve, false)
        .await
    {
        Ok(a) => a,
        Err(e) => {
            return (
                false,
                None,
                start.elapsed().as_millis() as u64,
                Some(e.to_string()),
            )
        }
    };

    let mut tcp_res = None;
    let mut last_err = String::new();
    for addr in addrs {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                tcp_res = Some(s);
                break;
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = format!("TCP connect timeout ({}s)", timeout.as_secs()),
        }
    }
    let Some(tcp) = tcp_res else {
        if dynamic_resolve {
            mgr.invalidate_dns(&host, port);
        }
        return (
            false,
            None,
            start.elapsed().as_millis() as u64,
            Some(last_err),
        );
    };

    let check_path = if hc.path.starts_with('/') {
        hc.path.clone()
    } else {
        format!("/{}", hc.path)
    };
    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = match Request::builder()
        .method("GET")
        .uri(&check_path)
        .header("Host", host_hdr)
        .header("User-Agent", "NanoWAF-HealthCheck/1.0")
        .header("Connection", "close")
        .body(Full::new(Bytes::new()))
    {
        Ok(r) => r,
        Err(e) => return (false, None, start.elapsed().as_millis() as u64, Some(e.to_string())),
    };

    let resp_res = if scheme == "https" {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let tls_cfg = match ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        {
            Ok(b) => b.with_root_certificates(roots).with_no_client_auth(),
            Err(e) => {
                return (
                    false,
                    None,
                    start.elapsed().as_millis() as u64,
                    Some(e.to_string()),
                )
            }
        };
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let clean_host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&host)
            .to_string();
        let Ok(sni) = ServerName::try_from(clean_host) else {
            return (
                false,
                None,
                start.elapsed().as_millis() as u64,
                Some("invalid TLS server name".into()),
            );
        };
        let tls = match tokio::time::timeout(timeout, connector.connect(sni, tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return (
                    false,
                    None,
                    start.elapsed().as_millis() as u64,
                    Some(format!("TLS handshake failed: {e}")),
                )
            }
            Err(_) => {
                return (
                    false,
                    None,
                    start.elapsed().as_millis() as u64,
                    Some("TLS handshake timeout".into()),
                )
            }
        };
        match hyper::client::conn::http1::handshake(TokioIo::new(tls)).await {
            Ok((mut sender, conn)) => {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                tokio::time::timeout(timeout, sender.send_request(req)).await
            }
            Err(e) => {
                return (
                    false,
                    None,
                    start.elapsed().as_millis() as u64,
                    Some(e.to_string()),
                )
            }
        }
    } else {
        match hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await {
            Ok((mut sender, conn)) => {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                tokio::time::timeout(timeout, sender.send_request(req)).await
            }
            Err(e) => {
                return (
                    false,
                    None,
                    start.elapsed().as_millis() as u64,
                    Some(e.to_string()),
                )
            }
        }
    };

    let latency_ms = start.elapsed().as_millis() as u64;
    match resp_res {
        Ok(Ok(resp)) => {
            let code = resp.status().as_u16();
            let ok = if hc.expected_statuses.is_empty() {
                (200..400).contains(&code)
            } else {
                hc.expected_statuses.contains(&code)
            };
            (
                ok,
                Some(code),
                latency_ms,
                if ok {
                    None
                } else {
                    Some(format!("unexpected HTTP {code}"))
                },
            )
        }
        Ok(Err(e)) => (false, None, latency_ms, Some(e.to_string())),
        Err(_) => (
            false,
            None,
            latency_ms,
            Some(format!("health check timeout ({}s)", timeout.as_secs())),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamTarget;

    fn sample_route(strategy: LoadBalanceStrategy) -> RouteConfig {
        RouteConfig {
            id: "s1".into(),
            name: "s1".into(),
            lb_strategy: strategy,
            upstream_targets: vec![
                UpstreamTarget {
                    url: "http://10.0.0.1:80".into(),
                    weight: 3,
                    backup: false,
                    enabled: true,
                },
                UpstreamTarget {
                    url: "http://10.0.0.2:80".into(),
                    weight: 1,
                    backup: false,
                    enabled: true,
                },
                UpstreamTarget {
                    url: "http://10.0.0.3:80".into(),
                    weight: 1,
                    backup: true,
                    enabled: true,
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn test_weighted_round_robin_and_backup_ordering() {
        let mgr = UpstreamManager::new();
        let route = sample_route(LoadBalanceStrategy::RoundRobin);

        let mut first_hits = std::collections::HashMap::new();
        for _ in 0..8 {
            let cands = mgr.select_candidates(&route, "1.2.3.4");
            // Backup node must always come after healthy primaries
            assert_eq!(cands.last().unwrap(), "http://10.0.0.3:80");
            *first_hits.entry(cands[0].clone()).or_insert(0usize) += 1;
        }
        assert_eq!(first_hits["http://10.0.0.1:80"], 6);
        assert_eq!(first_hits["http://10.0.0.2:80"], 2);
    }

    #[test]
    fn test_active_standby_failover_to_backup() {
        let mgr = UpstreamManager::new();
        let mut route = sample_route(LoadBalanceStrategy::ActiveStandby);
        route.health_check.enabled = true;
        route.health_check.fall = 2;

        // Primary 1 selected first
        assert_eq!(
            mgr.select_candidates(&route, "1.2.3.4")[0],
            "http://10.0.0.1:80"
        );

        // Fail primary 1 twice -> primary 2 promoted
        mgr.record_probe_result("s1", "http://10.0.0.1:80", &route.health_check, false, None, 10, Some("down".into()));
        mgr.record_probe_result("s1", "http://10.0.0.1:80", &route.health_check, false, None, 10, Some("down".into()));
        assert_eq!(
            mgr.select_candidates(&route, "1.2.3.4")[0],
            "http://10.0.0.2:80"
        );

        // Fail primary 2 twice -> backup 3 promoted
        mgr.record_probe_result("s1", "http://10.0.0.2:80", &route.health_check, false, None, 10, Some("down".into()));
        mgr.record_probe_result("s1", "http://10.0.0.2:80", &route.health_check, false, None, 10, Some("down".into()));
        assert_eq!(
            mgr.select_candidates(&route, "1.2.3.4")[0],
            "http://10.0.0.3:80"
        );
    }

    #[test]
    fn test_ip_hash_and_least_conn() {
        let mgr = UpstreamManager::new();
        let ip_route = sample_route(LoadBalanceStrategy::IpHash);
        let first = mgr.select_candidates(&ip_route, "203.0.113.55")[0].clone();
        for _ in 0..10 {
            assert_eq!(mgr.select_candidates(&ip_route, "203.0.113.55")[0], first);
        }

        let lc_route = sample_route(LoadBalanceStrategy::LeastConn);
        let _g1 = mgr.acquire_conn("s1", "http://10.0.0.1:80");
        let _g2 = mgr.acquire_conn("s1", "http://10.0.0.1:80");
        let _g3 = mgr.acquire_conn("s1", "http://10.0.0.1:80");
        let _g4 = mgr.acquire_conn("s1", "http://10.0.0.1:80");
        // Now node1 has load 4/3 = 1.33, node2 has load 0/1 = 0 -> node2 selected!
        assert_eq!(
            mgr.select_candidates(&lc_route, "1.2.3.4")[0],
            "http://10.0.0.2:80"
        );
    }
}
