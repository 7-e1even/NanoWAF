use crate::storage::{PersistedMinuteMetric, StorageBackend};
use crate::types::{Action, Layer, SecurityEvent};
use chrono::{TimeZone, Utc};
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_RECENT_EVENTS: usize = 1000;
const MAX_LATENCY_SAMPLES: usize = 4096;
const MAX_TRACKED_IPS: usize = 50_000;
const MAX_TOP_KEYS: usize = 2000;

#[derive(Default)]
struct MinuteBucket {
    requests: u64,
    blocked: u64,
    deceived: u64,
    attack: u64,
    acl: u64,
    cc: u64,
    waiting_room: u64,
    captcha: u64,
    auth: u64,
    tamper: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SiteTrafficCounter {
    pub access: u64,
    pub blocked: u64,
    pub deceived: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
}

#[derive(Default)]
struct AnalyticsInner {
    last_prune_sec: u64,
    /// unix_sec -> request count (rolling 90s for 1s QPS chart)
    qps_sec_buckets: BTreeMap<u64, u64>,
    /// unix_min -> { requests, blocked, deceived } (rolling 1440m = 24h)
    minute_buckets: BTreeMap<u64, MinuteBucket>,
    visitor_ips: HashSet<String>,
    attacker_ips: HashSet<String>,
    status_counts: HashMap<u16, u64>,
    os_counts: HashMap<&'static str, u64>,
    browser_counts: HashMap<&'static str, u64>,
    site_counters: HashMap<String, SiteTrafficCounter>,
    popular_sites: HashMap<String, u64>,
    popular_paths: HashMap<String, u64>,
    referers: HashMap<String, u64>,
    attack_ips_top: HashMap<String, u64>,
    attack_categories: HashMap<String, u64>,
    attack_pages: HashMap<String, u64>,
    attack_domains: HashMap<String, u64>,
    acl_rule_hits: HashMap<String, u64>,
    captcha_ips: HashMap<String, u64>,
    cc_ips: HashMap<String, u64>,
    scope_attack: u64,
    scope_acl: u64,
    scope_cc: u64,
    scope_waiting_room: u64,
    scope_captcha: u64,
    scope_auth: u64,
    scope_tamper: u64,
    status_4xx: u64,
    status_5xx: u64,
}

pub struct TelemetryStore {
    pub total_requests: AtomicU64,
    pub allowed_requests: AtomicU64,
    pub blocked_requests: AtomicU64,
    pub deceived_requests: AtomicU64,
    pub monitored_alerts: AtomicU64,
    pub l0_hits: AtomicU64,
    pub l1_web_hits: AtomicU64,
    pub l2_agent_hits: AtomicU64,
    pub l3_response_hits: AtomicU64,
    latencies_us: RwLock<VecDeque<u64>>,
    recent_events: RwLock<VecDeque<SecurityEvent>>,
    audit_log_path: RwLock<Option<PathBuf>>,
    analytics: RwLock<AnalyticsInner>,
    storage: RwLock<Option<Arc<dyn StorageBackend>>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub blocked_requests: u64,
    pub deceived_requests: u64,
    pub monitored_alerts: u64,
    pub l0_hits: u64,
    pub l1_web_hits: u64,
    pub l2_agent_hits: u64,
    pub l3_response_hits: u64,
    pub p50_latency_us: u64,
    pub p95_latency_us: u64,
    pub p99_latency_us: u64,
    pub avg_latency_us: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeriesPoint {
    pub label: String,
    pub requests: u64,
    pub blocked: u64,
    pub deceived: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct QpsPoint {
    pub label: String,
    pub value: u64,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct RankedItem {
    pub name: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardAnalytics {
    pub access_total: u64,
    pub visitor_ips: usize,
    pub blocked_total: u64,
    pub deceived_total: u64,
    pub attack_ips: usize,
    pub error_4xx_rate: f64,
    pub error_5xx_rate: f64,
    pub current_qps: u64,
    pub qps_series: Vec<QpsPoint>,
    pub traffic_series: Vec<SeriesPoint>,
    pub status_breakdown: Vec<RankedItem>,
    pub client_os: Vec<RankedItem>,
    pub client_browsers: Vec<RankedItem>,
    pub top_attack_ips: Vec<RankedItem>,
    pub top_attack_categories: Vec<RankedItem>,
    pub top_sites: Vec<RankedItem>,
    pub top_paths: Vec<RankedItem>,
    pub top_referers: Vec<RankedItem>,
    pub site_stats: HashMap<String, SiteTrafficCounter>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PagedEventsResponse {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub items: Vec<SecurityEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventGroupSummary {
    pub client_ip: String,
    pub route_name: String,
    pub host: String,
    pub count: usize,
    pub blocked_count: usize,
    pub deceived_count: usize,
    pub max_score: u32,
    pub top_category: String,
    pub first_seen: String,
    pub last_seen: String,
    pub duration_secs: u64,
    pub latest_request_id: String,
    pub latest_path: String,
    pub latest_action: Action,
}

#[derive(Debug, Clone, Serialize)]
pub struct PagedEventGroupsResponse {
    pub total: usize,
    pub page: usize,
    pub page_size: usize,
    pub items: Vec<EventGroupSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PostureSeriesPoint {
    pub label: String,
    pub attack: u64,
    pub acl: u64,
    pub cc: u64,
    pub waiting_room: u64,
    pub captcha: u64,
    pub auth: u64,
    pub tamper: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityPosture {
    pub attack_count: u64,
    pub acl_count: u64,
    pub cc_count: u64,
    pub waiting_room_count: u64,
    pub captcha_count: u64,
    pub auth_count: u64,
    pub tamper_count: u64,
    pub series: Vec<PostureSeriesPoint>,
    pub web_attack_distribution: Vec<RankedItem>,
    pub acl_rule_distribution: Vec<RankedItem>,
    pub top_attack_pages: Vec<RankedItem>,
    pub top_attack_domains: Vec<RankedItem>,
    pub top_attack_ips: Vec<RankedItem>,
    pub top_captcha_ips: Vec<RankedItem>,
    pub top_cc_ips: Vec<RankedItem>,
    pub realtime_events: Vec<SecurityEvent>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct SavedReport {
    pub id: String,
    pub name: String,
    pub site_filter: Option<String>,
    pub window_mins: usize,
    pub created_at: String,
    pub total_requests: u64,
    pub blocked_total: u64,
    pub deceived_total: u64,
    pub visitor_ips: usize,
    pub attack_ips: usize,
    pub error_4xx_rate: f64,
    pub error_5xx_rate: f64,
    pub attack_count: u64,
    pub acl_count: u64,
    pub cc_count: u64,
    pub waiting_room_count: u64,
    pub captcha_count: u64,
    pub auth_count: u64,
    pub tamper_count: u64,
    pub top_attack_ips: Vec<RankedItem>,
    pub top_attack_categories: Vec<RankedItem>,
    pub top_attack_pages: Vec<RankedItem>,
    pub top_attack_domains: Vec<RankedItem>,
    pub top_sites: Vec<RankedItem>,
}

impl Default for TelemetryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryStore {
    pub fn new() -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            allowed_requests: AtomicU64::new(0),
            blocked_requests: AtomicU64::new(0),
            deceived_requests: AtomicU64::new(0),
            monitored_alerts: AtomicU64::new(0),
            l0_hits: AtomicU64::new(0),
            l1_web_hits: AtomicU64::new(0),
            l2_agent_hits: AtomicU64::new(0),
            l3_response_hits: AtomicU64::new(0),
            latencies_us: RwLock::new(VecDeque::with_capacity(MAX_LATENCY_SAMPLES)),
            recent_events: RwLock::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            audit_log_path: RwLock::new(None),
            analytics: RwLock::new(AnalyticsInner::default()),
            storage: RwLock::new(None),
        }
    }

    pub fn attach_storage(&self, store: Arc<dyn StorageBackend>) {
        // Hydrate recent events ring buffer from persistent SQLite so restarts preserve recent visibility
        let recent = store.load_recent_security_events(MAX_RECENT_EVENTS);
        if !recent.is_empty() {
            let mut evs = self.recent_events.write();
            for ev in recent {
                if evs.len() >= MAX_RECENT_EVENTS {
                    evs.pop_front();
                }
                evs.push_back(ev);
            }
        }
        *self.storage.write() = Some(store);
    }

    pub fn set_audit_log_path(&self, path: Option<PathBuf>) {
        *self.audit_log_path.write() = path;
    }

    fn append_audit_jsonl(&self, event: &SecurityEvent) {
        let Some(path) = self.audit_log_path.read().clone() else {
            return;
        };
        if let Ok(line) = serde_json::to_string(event) {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = writeln!(file, "{line}");
            }
        }
    }

    /// Record actual HTTP response status emitted to the client (for accurate 2xx/4xx/5xx metrics).
    pub fn record_http_status(&self, route_name: &str, status_code: u16) {
        let mut a = self.analytics.write();
        *a.status_counts.entry(status_code).or_insert(0) += 1;
        if (400..500).contains(&status_code) {
            a.status_4xx += 1;
            a.site_counters
                .entry(route_name.to_string())
                .or_default()
                .status_4xx += 1;
        } else if status_code >= 500 {
            a.status_5xx += 1;
            a.site_counters
                .entry(route_name.to_string())
                .or_default()
                .status_5xx += 1;
        }
    }

    /// Zero-allocation hot path for clean `Action::Allow` requests with zero findings.
    /// Avoids constructing & discarding a full `SecurityEvent`, running GeoIP lookups,
    /// formatting RFC3339 timestamps, or cloning header/body previews.
    #[allow(clippy::too_many_arguments)]
    pub fn record_clean_allow(
        &self,
        client_ip: &str,
        route_name: &str,
        host: &str,
        path: &str,
        user_agent: &str,
        referer: &str,
        status_code: u16,
        latency_us: u64,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.allowed_requests.fetch_add(1, Ordering::Relaxed);

        {
            let mut lats = self.latencies_us.write();
            if lats.len() >= MAX_LATENCY_SAMPLES {
                lats.pop_front();
            }
            lats.push_back(latency_us);
        }

        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now_min = now_sec / 60;

        {
            let mut a = self.analytics.write();
            *a.qps_sec_buckets.entry(now_sec).or_insert(0) += 1;
            let mb = a.minute_buckets.entry(now_min).or_default();
            mb.requests += 1;

            if now_sec != a.last_prune_sec {
                a.last_prune_sec = now_sec;
                let min_sec = now_sec.saturating_sub(120);
                a.qps_sec_buckets.retain(|&k, _| k >= min_sec);
                let min_m = now_min.saturating_sub(1440);
                a.minute_buckets.retain(|&k, _| k >= min_m);
            }

            if a.visitor_ips.len() < MAX_TRACKED_IPS && !a.visitor_ips.contains(client_ip) {
                a.visitor_ips.insert(client_ip.to_string());
            }

            if let Some(sc) = a.site_counters.get_mut(route_name) {
                sc.access += 1;
            } else {
                let mut sc = SiteTrafficCounter::default();
                sc.access = 1;
                a.site_counters.insert(route_name.to_string(), sc);
            }

            let site_key = if !host.is_empty() { host } else { route_name };
            inc_bounded_ref(&mut a.popular_sites, site_key);
            inc_bounded_ref(&mut a.popular_paths, path);
            if !referer.is_empty() {
                inc_bounded_ref(&mut a.referers, referer);
            }

            let (os, browser) = classify_ua(user_agent);
            *a.os_counts.entry(os).or_insert(0) += 1;
            *a.browser_counts.entry(browser).or_insert(0) += 1;
        }

        if let Some(ref store) = *self.storage.read() {
            let mut delta = PersistedMinuteMetric {
                minute_bucket: now_min as i64,
                route_name: route_name.to_string(),
                requests: 1,
                blocked: 0,
                deceived: 0,
                waf_4xx: 0,
                origin_4xx: 0,
                origin_5xx: 0,
                attack: 0,
                acl: 0,
                cc: 0,
                waiting_room: 0,
                captcha: 0,
                auth: 0,
                tamper: 0,
            };
            if (400..500).contains(&status_code) {
                delta.origin_4xx = 1;
            } else if status_code >= 500 {
                delta.origin_5xx = 1;
            }
            store.enqueue_minute_metric(delta);
        }
    }

    pub fn record(&self, event: SecurityEvent) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        let is_blocked = matches!(event.action, Action::Block | Action::Challenge);
        let is_deceived = matches!(event.action, Action::Deceive | Action::Tarpit);
        match event.action {
            Action::Allow => {
                self.allowed_requests.fetch_add(1, Ordering::Relaxed);
            }
            Action::Block | Action::Challenge => {
                self.blocked_requests.fetch_add(1, Ordering::Relaxed);
            }
            Action::Deceive | Action::Tarpit => {
                self.deceived_requests.fetch_add(1, Ordering::Relaxed);
            }
            Action::Monitor => {
                self.monitored_alerts.fetch_add(1, Ordering::Relaxed);
            }
        }

        let mut layers_seen = [false; 4];
        for f in &event.findings {
            let idx = match f.layer {
                Layer::L0Protocol => 0,
                Layer::L1WebSemantic => 1,
                Layer::L2AntiAgent => 2,
                Layer::L3ResponseGuard => 3,
            };
            if !layers_seen[idx] {
                layers_seen[idx] = true;
                match f.layer {
                    Layer::L0Protocol => self.l0_hits.fetch_add(1, Ordering::Relaxed),
                    Layer::L1WebSemantic => self.l1_web_hits.fetch_add(1, Ordering::Relaxed),
                    Layer::L2AntiAgent => self.l2_agent_hits.fetch_add(1, Ordering::Relaxed),
                    Layer::L3ResponseGuard => self.l3_response_hits.fetch_add(1, Ordering::Relaxed),
                };
            }
        }

        {
            let mut lats = self.latencies_us.write();
            if lats.len() >= MAX_LATENCY_SAMPLES {
                lats.pop_front();
            }
            lats.push_back(event.latency_us);
        }

        // Update rich time-series & breakdown analytics
        {
            let now_sec = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let now_min = now_sec / 60;
            let mut a = self.analytics.write();

            *a.qps_sec_buckets.entry(now_sec).or_insert(0) += 1;
            let mb = a.minute_buckets.entry(now_min).or_default();
            mb.requests += 1;
            if is_blocked {
                mb.blocked += 1;
            }
            if is_deceived {
                mb.deceived += 1;
            }
            if now_sec != a.last_prune_sec {
                a.last_prune_sec = now_sec;
                let min_sec = now_sec.saturating_sub(120);
                a.qps_sec_buckets.retain(|&k, _| k >= min_sec);
                let min_m = now_min.saturating_sub(1440);
                a.minute_buckets.retain(|&k, _| k >= min_m);
            }

            if a.visitor_ips.len() < MAX_TRACKED_IPS {
                a.visitor_ips.insert(event.client_ip.clone());
            }
            if (is_blocked || is_deceived || !event.findings.is_empty())
                && a.attacker_ips.len() < MAX_TRACKED_IPS
            {
                a.attacker_ips.insert(event.client_ip.clone());
            }

            let sc = a.site_counters.entry(event.route_name.clone()).or_default();
            sc.access += 1;
            if is_blocked {
                sc.blocked += 1;
            }
            if is_deceived {
                sc.deceived += 1;
            }

            let site_key = if !event.host.is_empty() {
                event.host.clone()
            } else {
                event.route_name.clone()
            };
            inc_bounded(&mut a.popular_sites, site_key);
            inc_bounded(&mut a.popular_paths, event.path.clone());
            if !event.referer.is_empty() {
                inc_bounded(&mut a.referers, event.referer.clone());
            }

            let (os, browser) = classify_ua(&event.user_agent);
            *a.os_counts.entry(os).or_insert(0) += 1;
            *a.browser_counts.entry(browser).or_insert(0) += 1;

            if is_blocked || is_deceived || !event.findings.is_empty() {
                inc_bounded(&mut a.attack_ips_top, event.client_ip.clone());
                inc_bounded(&mut a.attack_pages, event.path.clone());
                let domain_key = if !event.host.is_empty() {
                    event.host.clone()
                } else {
                    event.route_name.clone()
                };
                inc_bounded(&mut a.attack_domains, domain_key);
                if let Some(first) = event.findings.first() {
                    inc_bounded(&mut a.attack_categories, first.category.clone());
                } else {
                    inc_bounded(&mut a.attack_categories, event.reason.clone());
                }

                // 7-dimension Security Posture tracking
                if matches_scope(&event, Some("tamper")) {
                    a.scope_tamper += 1;
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.tamper += 1;
                    }
                } else if matches_scope(&event, Some("waiting_room")) {
                    a.scope_waiting_room += 1;
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.waiting_room += 1;
                    }
                } else if matches_scope(&event, Some("auth")) {
                    a.scope_auth += 1;
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.auth += 1;
                    }
                } else if matches_scope(&event, Some("cc")) {
                    a.scope_cc += 1;
                    inc_bounded(&mut a.cc_ips, event.client_ip.clone());
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.cc += 1;
                    }
                } else if matches_scope(&event, Some("captcha")) {
                    a.scope_captcha += 1;
                    inc_bounded(&mut a.captcha_ips, event.client_ip.clone());
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.captcha += 1;
                    }
                } else if matches_scope(&event, Some("acl")) {
                    a.scope_acl += 1;
                    for f in &event.findings {
                        if is_acl_finding(f) {
                            inc_bounded(&mut a.acl_rule_hits, f.rule_id.clone());
                        }
                    }
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.acl += 1;
                    }
                } else {
                    a.scope_attack += 1;
                    if let Some(mb) = a.minute_buckets.get_mut(&now_min) {
                        mb.attack += 1;
                    }
                }
            }
        }

        let now_min_i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() / 60) as i64)
            .unwrap_or(0);
        let scope_label = classify_event_scope(&event);

        // Persist minute metrics delta asynchronously to SQLite WAL
        if let Some(ref store) = *self.storage.read() {
            let is_sec = is_blocked || is_deceived || !event.findings.is_empty();
            let mut delta = PersistedMinuteMetric {
                minute_bucket: now_min_i64,
                route_name: event.route_name.clone(),
                requests: 1,
                blocked: u64::from(is_blocked),
                deceived: u64::from(is_deceived),
                waf_4xx: u64::from((is_blocked || is_deceived) && (400..500).contains(&event.status_code)),
                origin_4xx: 0,
                origin_5xx: 0,
                attack: u64::from(is_sec && scope_label == "attack"),
                acl: u64::from(is_sec && scope_label == "acl"),
                cc: u64::from(is_sec && scope_label == "cc"),
                waiting_room: u64::from(is_sec && scope_label == "waiting_room"),
                captcha: u64::from(is_sec && scope_label == "captcha"),
                auth: u64::from(is_sec && scope_label == "auth"),
                tamper: u64::from(is_sec && scope_label == "tamper"),
            };
            if event.action == Action::Allow && (400..500).contains(&event.status_code) {
                delta.origin_4xx = 1;
            } else if event.action == Action::Allow && event.status_code >= 500 {
                delta.origin_5xx = 1;
            }
            store.enqueue_minute_metric(delta);

            for f in &event.findings {
                if f.rule_id.starts_with("CUSTOM-")
                    || f.rule_id.starts_with("VP-")
                    || f.rule_id.starts_with("PLG-")
                {
                    store.enqueue_rule_hit(&f.rule_id);
                }
            }
            if !event.findings.is_empty() || event.action != Action::Allow {
                store.enqueue_security_event(event.clone(), scope_label);
            }
        }

        if !event.findings.is_empty() || event.action != Action::Allow {
            self.append_audit_jsonl(&event);
            let mut evs = self.recent_events.write();
            if evs.len() >= MAX_RECENT_EVENTS {
                evs.pop_front();
            }
            evs.push_back(event);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let mut sorted: Vec<u64> = self.latencies_us.read().iter().copied().collect();
        sorted.sort_unstable();
        let (p50, p95, p99, avg) = if sorted.is_empty() {
            (0, 0, 0, 0)
        } else {
            let n = sorted.len();
            let sum: u64 = sorted.iter().sum();
            (
                sorted[(n * 50 / 100).min(n - 1)],
                sorted[(n * 95 / 100).min(n - 1)],
                sorted[(n * 99 / 100).min(n - 1)],
                sum / n as u64,
            )
        };

        TelemetrySnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            allowed_requests: self.allowed_requests.load(Ordering::Relaxed),
            blocked_requests: self.blocked_requests.load(Ordering::Relaxed),
            deceived_requests: self.deceived_requests.load(Ordering::Relaxed),
            monitored_alerts: self.monitored_alerts.load(Ordering::Relaxed),
            l0_hits: self.l0_hits.load(Ordering::Relaxed),
            l1_web_hits: self.l1_web_hits.load(Ordering::Relaxed),
            l2_agent_hits: self.l2_agent_hits.load(Ordering::Relaxed),
            l3_response_hits: self.l3_response_hits.load(Ordering::Relaxed),
            p50_latency_us: p50,
            p95_latency_us: p95,
            p99_latency_us: p99,
            avg_latency_us: avg,
        }
    }

    pub fn dashboard_analytics(&self, window_mins: usize) -> DashboardAnalytics {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now_min = now_sec / 60;
        let win = window_mins.clamp(15, 43_200) as u64;
        let total = self.total_requests.load(Ordering::Relaxed);
        let blocked = self.blocked_requests.load(Ordering::Relaxed);
        let deceived = self.deceived_requests.load(Ordering::Relaxed);

        let a = self.analytics.read();

        let mut qps_series = Vec::with_capacity(60);
        for offset in (0..60u64).rev() {
            let s = now_sec.saturating_sub(offset);
            let label = Utc
                .timestamp_opt(s as i64, 0)
                .single()
                .map(|dt| dt.format("%H:%M:%S").to_string())
                .unwrap_or_default();
            let v = *a.qps_sec_buckets.get(&s).unwrap_or(&0);
            qps_series.push(QpsPoint { label, value: v });
        }
        let current_qps = qps_series.last().map(|p| p.value).unwrap_or(0);

        // Downsample minute buckets cleanly to <= 48 chart points (uses SQLite for multi-day 7d/30d windows!)
        let step = (win / 48).max(1);
        let mut traffic_series = Vec::new();
        let start_min = now_min.saturating_sub(win);
        let persisted_map: Option<HashMap<u64, PersistedMinuteMetric>> = if win > 1440 {
            self.storage.read().as_ref().map(|s| {
                s.query_minute_metrics(start_min as i64, now_min as i64, None)
                    .into_iter()
                    .map(|m| (m.minute_bucket.max(0) as u64, m))
                    .collect()
            })
        } else {
            None
        };
        let mut m = start_min;
        while m <= now_min {
            let mut reqs = 0u64;
            let mut blks = 0u64;
            let mut decs = 0u64;
            for k in m..(m + step).min(now_min + 1) {
                if let Some(ref pm) = persisted_map {
                    if let Some(b) = pm.get(&k) {
                        reqs += b.requests;
                        blks += b.blocked;
                        decs += b.deceived;
                    }
                } else if let Some(b) = a.minute_buckets.get(&k) {
                    reqs += b.requests;
                    blks += b.blocked;
                    decs += b.deceived;
                }
            }
            let fmt = if win > 1440 { "%m-%d %H:%M" } else { "%H:%M" };
            let label = Utc
                .timestamp_opt((m * 60) as i64, 0)
                .single()
                .map(|dt| dt.format(fmt).to_string())
                .unwrap_or_default();
            traffic_series.push(SeriesPoint {
                label,
                requests: reqs,
                blocked: blks,
                deceived: decs,
            });
            m += step;
        }

        let status_total: u64 = a.status_counts.values().sum::<u64>().max(total).max(1);
        let error_4xx_rate = (a.status_4xx as f64 / status_total as f64) * 100.0;
        let error_5xx_rate = (a.status_5xx as f64 / status_total as f64) * 100.0;

        let mut status_breakdown: Vec<RankedItem> = a
            .status_counts
            .iter()
            .map(|(code, &count)| RankedItem {
                name: code.to_string(),
                count,
            })
            .collect();
        status_breakdown.sort_by(|x, y| y.count.cmp(&x.count));
        status_breakdown.truncate(8);

        let client_os = top_static_map(&a.os_counts, 6);
        let client_browsers = top_static_map(&a.browser_counts, 6);

        DashboardAnalytics {
            access_total: total,
            visitor_ips: a.visitor_ips.len(),
            blocked_total: blocked,
            deceived_total: deceived,
            attack_ips: a.attacker_ips.len(),
            error_4xx_rate: (error_4xx_rate * 100.0).round() / 100.0,
            error_5xx_rate: (error_5xx_rate * 100.0).round() / 100.0,
            current_qps,
            qps_series,
            traffic_series,
            status_breakdown,
            client_os,
            client_browsers,
            top_attack_ips: top_owned_map(&a.attack_ips_top, 10),
            top_attack_categories: top_owned_map(&a.attack_categories, 10),
            top_sites: top_owned_map(&a.popular_sites, 8),
            top_paths: top_owned_map(&a.popular_paths, 8),
            top_referers: top_owned_map(&a.referers, 8),
            site_stats: a.site_counters.clone(),
        }
    }

    pub fn security_posture(&self, window_mins: usize) -> SecurityPosture {
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now_min = now_sec / 60;
        let win = window_mins.clamp(15, 1440) as u64;
        let step = (win / 48).max(1);
        let start_min = now_min.saturating_sub(win);

        let a = self.analytics.read();
        let mut series = Vec::new();
        let mut m = start_min;
        while m <= now_min {
            let mut pt = PostureSeriesPoint {
                label: Utc
                    .timestamp_opt((m * 60) as i64, 0)
                    .single()
                    .map(|dt| dt.format("%H:%M").to_string())
                    .unwrap_or_default(),
                attack: 0,
                acl: 0,
                cc: 0,
                waiting_room: 0,
                captcha: 0,
                auth: 0,
                tamper: 0,
            };
            for k in m..(m + step).min(now_min + 1) {
                if let Some(b) = a.minute_buckets.get(&k) {
                    pt.attack += b.attack;
                    pt.acl += b.acl;
                    pt.cc += b.cc;
                    pt.waiting_room += b.waiting_room;
                    pt.captcha += b.captcha;
                    pt.auth += b.auth;
                    pt.tamper += b.tamper;
                }
            }
            series.push(pt);
            m += step;
        }

        let posture = SecurityPosture {
            attack_count: a.scope_attack,
            acl_count: a.scope_acl,
            cc_count: a.scope_cc,
            waiting_room_count: a.scope_waiting_room,
            captcha_count: a.scope_captcha,
            auth_count: a.scope_auth,
            tamper_count: a.scope_tamper,
            series,
            web_attack_distribution: top_owned_map(&a.attack_categories, 10),
            acl_rule_distribution: top_owned_map(&a.acl_rule_hits, 10),
            top_attack_pages: top_owned_map(&a.attack_pages, 10),
            top_attack_domains: top_owned_map(&a.attack_domains, 10),
            top_attack_ips: top_owned_map(&a.attack_ips_top, 10),
            top_captcha_ips: top_owned_map(&a.captcha_ips, 10),
            top_cc_ips: top_owned_map(&a.cc_ips, 10),
            realtime_events: self.recent_events(25),
        };
        posture
    }

    pub fn build_report(&self, name: String, site_filter: Option<String>, window_mins: usize) -> SavedReport {
        let dash = self.dashboard_analytics(window_mins);
        let posture = self.security_posture(window_mins);
        SavedReport {
            id: format!("rpt-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            name,
            site_filter,
            window_mins,
            created_at: Utc::now().to_rfc3339(),
            total_requests: dash.access_total,
            blocked_total: dash.blocked_total,
            deceived_total: dash.deceived_total,
            visitor_ips: dash.visitor_ips,
            attack_ips: dash.attack_ips,
            error_4xx_rate: dash.error_4xx_rate,
            error_5xx_rate: dash.error_5xx_rate,
            attack_count: posture.attack_count,
            acl_count: posture.acl_count,
            cc_count: posture.cc_count,
            waiting_room_count: posture.waiting_room_count,
            captcha_count: posture.captcha_count,
            auth_count: posture.auth_count,
            tamper_count: posture.tamper_count,
            top_attack_ips: posture.top_attack_ips,
            top_attack_categories: posture.web_attack_distribution,
            top_attack_pages: posture.top_attack_pages,
            top_attack_domains: posture.top_attack_domains,
            top_sites: dash.top_sites,
        }
    }

    pub fn site_stats(&self) -> HashMap<String, SiteTrafficCounter> {
        self.analytics.read().site_counters.clone()
    }

    pub fn recent_events(&self, limit: usize) -> Vec<SecurityEvent> {
        let evs = self.recent_events.read();
        evs.iter().rev().take(limit).cloned().collect()
    }

    pub fn get_event(&self, request_id: &str) -> Option<SecurityEvent> {
        let evs = self.recent_events.read();
        evs.iter()
            .rev()
            .find(|e| e.request_id == request_id)
            .cloned()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn query_events(
        &self,
        page: usize,
        page_size: usize,
        ip: Option<&str>,
        path: Option<&str>,
        site: Option<&str>,
        action: Option<&str>,
        category: Option<&str>,
        scope: Option<&str>,
    ) -> PagedEventsResponse {
        let evs = self.recent_events.read();
        let filtered: Vec<SecurityEvent> = evs
            .iter()
            .rev()
            .filter(|e| {
                if !matches_scope(e, scope) {
                    return false;
                }
                if let Some(q) = ip.filter(|s| !s.is_empty()) {
                    if !e.client_ip.contains(q) && !e.client_id.contains(q) {
                        return false;
                    }
                }
                if let Some(q) = path.filter(|s| !s.is_empty()) {
                    if !e.path.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
                        && !e.query.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
                    {
                        return false;
                    }
                }
                if let Some(q) = site.filter(|s| !s.is_empty()) {
                    if !e.route_name.eq_ignore_ascii_case(q)
                        && !e.host.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
                    {
                        return false;
                    }
                }
                if let Some(q) = action.filter(|s| !s.is_empty() && *s != "all") {
                    let act_str = format!("{:?}", e.action).to_ascii_lowercase();
                    if act_str != q.to_ascii_lowercase() {
                        return false;
                    }
                }
                if let Some(q) = category.filter(|s| !s.is_empty()) {
                    let ql = q.to_ascii_lowercase();
                    let matches_reason = e.reason.to_ascii_lowercase().contains(&ql);
                    let matches_finding = e.findings.iter().any(|f| {
                        f.category.to_ascii_lowercase().contains(&ql)
                            || f.rule_id.to_ascii_lowercase().contains(&ql)
                    });
                    if !matches_reason && !matches_finding {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        let total = filtered.len();
        let p = page.max(1);
        let ps = page_size.clamp(1, 200);
        let start = (p - 1) * ps;
        let items = filtered.into_iter().skip(start).take(ps).collect();
        PagedEventsResponse {
            total,
            page: p,
            page_size: ps,
            items,
        }
    }

    pub fn query_event_groups(
        &self,
        page: usize,
        page_size: usize,
        ip: Option<&str>,
        site: Option<&str>,
        scope: Option<&str>,
    ) -> PagedEventGroupsResponse {
        struct GroupAcc {
            client_ip: String,
            route_name: String,
            host: String,
            count: usize,
            blocked_count: usize,
            deceived_count: usize,
            max_score: u32,
            categories: HashMap<String, usize>,
            first_seen: String,
            first_ts: Option<i64>,
            last_seen: String,
            last_ts: Option<i64>,
            latest_request_id: String,
            latest_path: String,
            latest_action: Action,
        }

        let evs = self.recent_events.read();
        let mut groups: HashMap<(String, String), GroupAcc> = HashMap::new();

        for e in evs.iter() {
            if !matches_scope(e, scope) {
                continue;
            }
            if let Some(q) = ip.filter(|s| !s.is_empty()) {
                if !e.client_ip.contains(q) && !e.client_id.contains(q) {
                    continue;
                }
            }
            if let Some(q) = site.filter(|s| !s.is_empty()) {
                if !e.route_name.eq_ignore_ascii_case(q)
                    && !e.host.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
                {
                    continue;
                }
            }

            let ts_epoch = chrono::DateTime::parse_from_rfc3339(&e.timestamp)
                .ok()
                .map(|dt| dt.timestamp());
            let cat = e
                .findings
                .first()
                .map(|f| f.category.clone())
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| e.reason.clone());
            let is_blocked = matches!(e.action, Action::Block | Action::Challenge);
            let is_deceived = matches!(e.action, Action::Deceive | Action::Tarpit);

            let key = (e.client_ip.clone(), e.route_name.clone());
            groups
                .entry(key)
                .and_modify(|g| {
                    g.count += 1;
                    if is_blocked {
                        g.blocked_count += 1;
                    }
                    if is_deceived {
                        g.deceived_count += 1;
                    }
                    g.max_score = g.max_score.max(e.total_score);
                    *g.categories.entry(cat.clone()).or_insert(0) += 1;

                    let is_earlier = match (ts_epoch, g.first_ts) {
                        (Some(cur), Some(first)) => cur < first,
                        _ => e.timestamp < g.first_seen,
                    };
                    if is_earlier {
                        g.first_seen = e.timestamp.clone();
                        g.first_ts = ts_epoch;
                    }

                    let is_later_or_eq = match (ts_epoch, g.last_ts) {
                        (Some(cur), Some(last)) => cur >= last,
                        _ => e.timestamp >= g.last_seen,
                    };
                    if is_later_or_eq {
                        g.last_seen = e.timestamp.clone();
                        g.last_ts = ts_epoch;
                        g.latest_request_id = e.request_id.clone();
                        g.latest_path = e.path.clone();
                        g.latest_action = e.action;
                        if !e.host.is_empty() {
                            g.host = e.host.clone();
                        }
                    } else if g.host.is_empty() && !e.host.is_empty() {
                        g.host = e.host.clone();
                    }
                })
                .or_insert_with(|| {
                    let mut categories = HashMap::new();
                    categories.insert(cat, 1);
                    GroupAcc {
                        client_ip: e.client_ip.clone(),
                        route_name: e.route_name.clone(),
                        host: e.host.clone(),
                        count: 1,
                        blocked_count: usize::from(is_blocked),
                        deceived_count: usize::from(is_deceived),
                        max_score: e.total_score,
                        categories,
                        first_seen: e.timestamp.clone(),
                        first_ts: ts_epoch,
                        last_seen: e.timestamp.clone(),
                        last_ts: ts_epoch,
                        latest_request_id: e.request_id.clone(),
                        latest_path: e.path.clone(),
                        latest_action: e.action,
                    }
                });
        }

        let mut summaries: Vec<EventGroupSummary> = groups
            .into_values()
            .map(|g| {
                let top_category = g
                    .categories
                    .into_iter()
                    .max_by(|(k1, c1), (k2, c2)| c1.cmp(c2).then_with(|| k2.cmp(k1)))
                    .map(|(k, _)| k)
                    .unwrap_or_else(|| "unknown".to_string());
                let duration_secs = match (g.first_ts, g.last_ts) {
                    (Some(first), Some(last)) => (last - first).max(0) as u64,
                    _ => 0,
                };
                EventGroupSummary {
                    client_ip: g.client_ip,
                    route_name: g.route_name,
                    host: g.host,
                    count: g.count,
                    blocked_count: g.blocked_count,
                    deceived_count: g.deceived_count,
                    max_score: g.max_score,
                    top_category,
                    first_seen: g.first_seen,
                    last_seen: g.last_seen,
                    duration_secs,
                    latest_request_id: g.latest_request_id,
                    latest_path: g.latest_path,
                    latest_action: g.latest_action,
                }
            })
            .collect();

        summaries.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then_with(|| b.count.cmp(&a.count))
        });

        let total = summaries.len();
        let p = page.max(1);
        let ps = page_size.clamp(1, 200);
        let start = (p - 1) * ps;
        let items = summaries.into_iter().skip(start).take(ps).collect();
        PagedEventGroupsResponse {
            total,
            page: p,
            page_size: ps,
            items,
        }
    }
}

fn is_acl_finding(f: &crate::types::Finding) -> bool {
    f.rule_id == "L0-IP-DENY"
        || f.rule_id == "L0-JA4-BLACKLIST"
        || f.category == "ip_denylist"
        || f.category == "ja4_blacklist"
        || f.category == "custom_rule"
        || f.rule_id.starts_with("CUSTOM-")
}

fn is_cc_finding(f: &crate::types::Finding) -> bool {
    f.category == "rate_abuse" || f.rule_id.starts_with("GATE-CC")
}

fn is_captcha_finding(f: &crate::types::Finding) -> bool {
    f.category == "bot_challenge" || f.rule_id == "GATE-CAPTCHA"
}

fn is_auth_finding(f: &crate::types::Finding) -> bool {
    f.category == "unauthorized_access" || f.rule_id == "GATE-SITE-AUTH"
}

fn is_waiting_room_finding(f: &crate::types::Finding) -> bool {
    f.category == "waiting_room" || f.rule_id == "GATE-WAITING-ROOM"
}

fn is_tamper_finding(f: &crate::types::Finding) -> bool {
    f.category == "web_tamper" || f.rule_id == "GATE-TAMPER"
}

pub fn classify_event_scope(event: &SecurityEvent) -> &'static str {
    if matches_scope(event, Some("tamper")) {
        "tamper"
    } else if matches_scope(event, Some("waiting_room")) {
        "waiting_room"
    } else if matches_scope(event, Some("auth")) {
        "auth"
    } else if matches_scope(event, Some("cc")) {
        "cc"
    } else if matches_scope(event, Some("captcha")) {
        "captcha"
    } else if matches_scope(event, Some("acl")) {
        "acl"
    } else {
        "attack"
    }
}

pub fn matches_scope(event: &SecurityEvent, scope: Option<&str>) -> bool {
    let Some(raw) = scope.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    match raw.to_ascii_lowercase().as_str() {
        "all" => true,
        "acl" => event.findings.iter().any(is_acl_finding),
        "cc" => event.findings.iter().any(is_cc_finding),
        "waiting_room" => event.findings.iter().any(is_waiting_room_finding),
        "tamper" => event.findings.iter().any(is_tamper_finding),
        "captcha" => {
            (event.action == Action::Challenge
                && !event.findings.iter().any(is_waiting_room_finding))
                || event.findings.iter().any(is_captcha_finding)
        }
        "auth" => event.findings.iter().any(is_auth_finding),
        "attack" => {
            if event.findings.is_empty() {
                event.action != Action::Challenge
            } else {
                event.findings.iter().any(|f| {
                    !is_acl_finding(f)
                        && !is_cc_finding(f)
                        && !is_captcha_finding(f)
                        && !is_auth_finding(f)
                        && !is_waiting_room_finding(f)
                        && !is_tamper_finding(f)
                })
            }
        }
        _ => true,
    }
}

fn inc_bounded(map: &mut HashMap<String, u64>, key: String) {
    if let Some(v) = map.get_mut(&key) {
        *v += 1;
    } else if map.len() < MAX_TOP_KEYS {
        map.insert(key, 1);
    }
}

#[inline]
fn inc_bounded_ref(map: &mut HashMap<String, u64>, key: &str) {
    if let Some(v) = map.get_mut(key) {
        *v += 1;
    } else if map.len() < MAX_TOP_KEYS {
        map.insert(key.to_string(), 1);
    }
}

fn top_owned_map(map: &HashMap<String, u64>, n: usize) -> Vec<RankedItem> {
    let mut v: Vec<RankedItem> = map
        .iter()
        .map(|(k, &count)| RankedItem {
            name: k.clone(),
            count,
        })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count));
    v.truncate(n);
    v
}

fn top_static_map(map: &HashMap<&'static str, u64>, n: usize) -> Vec<RankedItem> {
    let mut v: Vec<RankedItem> = map
        .iter()
        .map(|(&k, &count)| RankedItem {
            name: k.to_string(),
            count,
        })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count));
    v.truncate(n);
    v
}

fn classify_ua(ua: &str) -> (&'static str, &'static str) {
    use crate::normalize::contains_ascii_ignore_case as has;
    let os = if has(ua, "mac os") || has(ua, "macintosh") {
        "macOS"
    } else if has(ua, "windows") {
        "Windows"
    } else if has(ua, "android") {
        "Android"
    } else if has(ua, "iphone") || has(ua, "ipad") || has(ua, "ios") {
        "iOS"
    } else if has(ua, "linux") || has(ua, "ubuntu") {
        "Linux"
    } else if ua.is_empty()
        || has(ua, "sqlmap")
        || has(ua, "nuclei")
        || has(ua, "curl")
        || has(ua, "python")
        || has(ua, "go-http")
        || has(ua, "bot")
        || has(ua, "scanner")
    {
        "Bot / CLI"
    } else {
        "Other"
    };

    let browser = if has(ua, "sqlmap")
        || has(ua, "nuclei")
        || has(ua, "nikto")
        || has(ua, "xray")
        || has(ua, "zgrab")
        || has(ua, "gobuster")
        || has(ua, "ffuf")
    {
        "Scanner"
    } else if has(ua, "curl")
        || has(ua, "python")
        || has(ua, "go-http")
        || has(ua, "httpx")
        || has(ua, "wget")
    {
        "Script / CLI"
    } else if has(ua, "edg/") {
        "Edge"
    } else if has(ua, "chrome/") || has(ua, "chromium") {
        "Chrome"
    } else if has(ua, "firefox/") {
        "Firefox"
    } else if has(ua, "safari/") {
        "Safari"
    } else if has(ua, "nanowaf") {
        "Playground"
    } else {
        "Other"
    };

    (os, browser)
}
