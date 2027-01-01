use crate::config::{is_loopback_ip, L2AgentConfig};
use crate::deception::{CANARY_ENTITY_MASK_48, CANARY_PREFIX};
use crate::normalize::{contains_ascii_ignore_case, truncate, ExtractionResult};
use crate::rules::CompiledAgentSigs;
use crate::types::{Action, FieldKind, Finding, Layer, RequestContext, Severity};
use dashmap::DashMap;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xxhash_rust::xxh3::{xxh3_64, Xxh3};

#[inline]
fn pair_key_hash(a: &str, b: &str) -> u64 {
    let mut h = Xxh3::new();
    h.update(a.as_bytes());
    h.update(&[0xff]);
    h.update(b.as_bytes());
    h.digest()
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct AgentEvaluation {
    pub client_id: String,
    pub findings: Vec<Finding>,
    pub agent_risk_score: u32,
    pub break_feedback_loop: bool,
    pub tarpit_ms: u64,
    pub quarantined: bool,
    pub forced_action: Option<Action>,
    pub prefer_sinkhole_response: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuarantinedClientInfo {
    pub client_id: String,
    pub client_ip: String,
    /// "sinkhole" | "ai_quarantine"
    pub ban_kind: String,
    pub remaining_secs: u64,
    pub agent_risk_score: u32,
    pub mutation_events: u32,
    pub reason: String,
}

/// O(1) fixed-memory 60-second sliding-window RPM counter (eliminates O(N) VecDeque scan under high QPS).
struct RpmRing {
    origin: Instant,
    last_sec: u64,
    buckets: [u32; 60],
    total: u32,
}

impl RpmRing {
    fn new(now: Instant) -> Self {
        Self {
            origin: now,
            last_sec: 0,
            buckets: [0; 60],
            total: 0,
        }
    }

    #[inline]
    fn advance(&mut self, now: Instant) -> usize {
        let cur_sec = now.saturating_duration_since(self.origin).as_secs();
        if cur_sec > self.last_sec {
            let delta = cur_sec - self.last_sec;
            if delta >= 60 {
                self.buckets = [0; 60];
                self.total = 0;
            } else {
                for step in 1..=delta {
                    let idx = ((self.last_sec + step) % 60) as usize;
                    self.total = self.total.saturating_sub(self.buckets[idx]);
                    self.buckets[idx] = 0;
                }
            }
            self.last_sec = cur_sec;
        }
        (cur_sec % 60) as usize
    }

    #[inline]
    fn record_and_get(&mut self, now: Instant) -> u32 {
        let idx = self.advance(now);
        self.buckets[idx] = self.buckets[idx].saturating_add(1);
        self.total = self.total.saturating_add(1);
        self.total
    }
}

struct ClientState {
    last_seen: Instant,
    rpm_ring: RpmRing,
    error_timestamps: VecDeque<Instant>,
    /// route_template -> distinct resource IDs observed in window (capped at 128)
    idor_ids: HashMap<String, HashSet<String>>,
    /// (route_template, param_location) -> distinct attack payload hashes observed (capped at 64)
    mutation_map: HashMap<(String, String), HashSet<u64>>,
    /// Cross-parameter attack categories & distinct payload hashes (defeats multi-param spray bypass!)
    cross_param_mutations: HashSet<u64>,
    /// Low-and-slow AI differential probing tracker: hash(route_template, param_location) -> (probe_class_mask, sample_hashes)
    diff_probes: HashMap<u64, (u8, HashSet<u64>)>,
    /// Bounded per-entity micro-state KV for Stealth Isomorphic Sinkhole (route_template -> submitted sanitized JSON items)
    sinkhole_kv: HashMap<String, Vec<serde_json::Value>>,
    /// Distinct non-API HTML/document paths fetched in window (stealth content-scraper detection)
    html_pages: HashSet<String>,
    /// Static sub-resources (.js/.css/.png/etc.) loaded in window
    static_assets_seen: u32,
    /// Inter-arrival intervals (ms) between HTML page GETs for robotic cadence detection
    page_intervals_ms: VecDeque<u64>,
    last_page_ts: Option<Instant>,
    total_mutations: u32,
    oracle_hits: u32,
    risk_score: u32,
    quarantined_until: Option<Instant>,
    quarantine_reason: String,
    sinkhole_until: Option<Instant>,
    sinkhole_reason: String,
}

impl ClientState {
    fn new(now: Instant) -> Self {
        Self {
            last_seen: now,
            rpm_ring: RpmRing::new(now),
            error_timestamps: VecDeque::with_capacity(32),
            idor_ids: HashMap::new(),
            mutation_map: HashMap::new(),
            cross_param_mutations: HashSet::new(),
            diff_probes: HashMap::new(),
            sinkhole_kv: HashMap::new(),
            html_pages: HashSet::new(),
            static_assets_seen: 0,
            page_intervals_ms: VecDeque::with_capacity(32),
            last_page_ts: None,
            total_mutations: 0,
            oracle_hits: 0,
            risk_score: 0,
            quarantined_until: None,
            quarantine_reason: String::new(),
            sinkhole_until: None,
            sinkhole_reason: String::new(),
        }
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let _ = self.rpm_ring.advance(now);
        while let Some(&ts) = self.error_timestamps.front() {
            if ts < cutoff {
                self.error_timestamps.pop_front();
            } else {
                break;
            }
        }
        if now.duration_since(self.last_seen) > window {
            self.idor_ids.clear();
            self.mutation_map.clear();
            self.cross_param_mutations.clear();
            self.diff_probes.clear();
            self.html_pages.clear();
            self.static_assets_seen = 0;
            self.page_intervals_ms.clear();
            self.last_page_ts = None;
            self.oracle_hits = 0;
            self.risk_score /= 2;
        }
        if let Some(until) = self.quarantined_until {
            if now >= until {
                self.quarantined_until = None;
                self.quarantine_reason.clear();
            }
        }
        if let Some(until) = self.sinkhole_until {
            if now >= until {
                self.sinkhole_until = None;
                self.sinkhole_reason.clear();
                self.sinkhole_kv.clear();
            }
        }
        self.last_seen = now;
    }
}

/// IP-level attack mutation bucket (only records `score >= 50` attack payloads, zero FP on NAT)
/// so attackers cannot reset mutation loop counters by tweaking User-Agent or custom headers on each request.
struct IpMutationState {
    last_seen: Instant,
    route_payloads: HashMap<String, HashSet<u64>>,
    cross_payloads: HashSet<u64>,
}

impl IpMutationState {
    fn new(now: Instant) -> Self {
        Self {
            last_seen: now,
            route_payloads: HashMap::new(),
            cross_payloads: HashSet::new(),
        }
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        if now.duration_since(self.last_seen) > window {
            self.route_payloads.clear();
            self.cross_payloads.clear();
        }
        self.last_seen = now;
    }
}

/// Quorum-Hardened Positive-Security Parameter Profiler (Anti-Poisoning 0-Day Modeling).
/// Requires BOTH `>= profiler_min_samples` clean samples AND `>= profiler_quorum_clients`
/// distinct client identities before enforcing strict character-class & length bounds!
#[derive(Debug, Clone)]
struct ParamProfile {
    samples: u64,
    max_len: usize,
    char_mask: u8,
    distinct_clients: HashSet<u64>,
}

const MASK_DIGIT: u8 = 1 << 0;
const MASK_ALPHA: u8 = 1 << 1;
const MASK_SAFE_PUNCT: u8 = 1 << 2;
const MASK_WS: u8 = 1 << 3;
const MASK_META: u8 = 1 << 4;
const MASK_NON_ASCII: u8 = 1 << 5;

fn compute_char_mask(s: &str) -> u8 {
    let mut m = 0u8;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            m |= MASK_DIGIT;
        } else if ch.is_ascii_alphabetic() {
            m |= MASK_ALPHA;
        } else if matches!(ch, '-' | '_' | '.' | '@' | '/' | ':' | '+' | ',') {
            m |= MASK_SAFE_PUNCT;
        } else if ch.is_ascii_whitespace() {
            m |= MASK_WS;
        } else if matches!(
            ch,
            '\'' | '"' | '<' | '>' | ';' | '|' | '&' | '$' | '`' | '{' | '}' | '(' | ')' | '\\'
        ) {
            m |= MASK_META;
        } else if !ch.is_ascii() {
            m |= MASK_NON_ASCII;
        }
    }
    m
}

pub struct AgentDefenseEngine {
    clients: DashMap<String, ClientState>,
    /// Per-IP high-confidence attack mutation bucket (defeats same-IP header/UA rotation before quarantine)
    ip_mutations: DashMap<String, IpMutationState>,
    /// Stateless canary entity_hash -> canonical client_id (cross-IP entity correlation)
    entity_aliases: DashMap<u64, String>,
    /// Confirmed attacker IP -> canonical sinkholed/quarantined entity_id (prevents escaping via header/UA tweaks)
    ip_aliases: DashMap<String, String>,
    /// Revoked canary entity_hash -> unix timestamp (seconds) of explicit unban so stale browser cookies never re-trigger Sinkhole
    revoked_canary_entities: DashMap<u64, u64>,
    /// Revoked client IP -> unix timestamp (seconds) of explicit unban
    revoked_canary_ips: DashMap<String, u64>,
    /// Global unix timestamp bumped when "Release All" is triggered
    global_canary_revoked_at: AtomicU64,
    /// Target route template -> recent 4xx/5xx/attack timestamps across ALL IPs (anti-proxy-pool heat)
    route_heat: DashMap<String, VecDeque<Instant>>,
    profiles: DashMap<u64, ParamProfile>,
    active_tarpits: AtomicUsize,
}

impl Default for AgentDefenseEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentDefenseEngine {
    pub fn new() -> Self {
        Self {
            clients: DashMap::new(),
            ip_mutations: DashMap::new(),
            entity_aliases: DashMap::new(),
            ip_aliases: DashMap::new(),
            revoked_canary_entities: DashMap::new(),
            revoked_canary_ips: DashMap::new(),
            global_canary_revoked_at: AtomicU64::new(0),
            route_heat: DashMap::new(),
            profiles: DashMap::new(),
            active_tarpits: AtomicUsize::new(0),
        }
    }

    /// Returns true if a canary token was issued at or before an explicit unban/clear event for this entity or IP.
    pub fn is_canary_revoked(&self, entity_hash: u64, client_ip: &str, issued_ts: u64) -> bool {
        let global_revoked = self.global_canary_revoked_at.load(Ordering::Relaxed);
        if global_revoked > 0 && issued_ts <= global_revoked {
            return true;
        }
        if let Some(rev_ts) = self.revoked_canary_entities.get(&entity_hash) {
            if issued_ts <= *rev_ts {
                return true;
            }
        }
        let short_hash = entity_hash & CANARY_ENTITY_MASK_48;
        if short_hash != entity_hash {
            if let Some(rev_ts) = self.revoked_canary_entities.get(&short_hash) {
                if issued_ts <= *rev_ts {
                    return true;
                }
            }
        }
        if let Some(rev_ts) = self.revoked_canary_ips.get(client_ip) {
            if issued_ts <= *rev_ts {
                return true;
            }
        }
        false
    }

    /// Build composite client identity:
    /// - If `Authorization` or a real session-like `Cookie` (non-canary) is present, bind principal hash first so
    ///   authenticated clients cannot reset state by rotating residential proxy IPs;
    /// - Otherwise bind `client_ip` + hash(`User-Agent` | `Accept-Language` | stable HTTP header order | `JA4`).
    pub fn compute_client_id(&self, req: &RequestContext) -> String {
        self.compute_client_id_with_prefix(req, CANARY_PREFIX)
    }

    pub fn compute_client_id_with_prefix(&self, req: &RequestContext, canary_prefix: &str) -> String {
        if let Some(auth) = req.header("authorization") {
            let trimmed = auth.trim();
            if trimmed.len() >= 12 {
                let ph = xxh3_64(trimmed.as_bytes());
                return format!("auth#{ph:016x}");
            }
        }
        if let Some(sess_key) = extract_session_cookie_principal(req, canary_prefix) {
            let ph = xxh3_64(sess_key.as_bytes());
            return format!("sess#{ph:016x}");
        }
        let ua = req.header("user-agent").unwrap_or("");
        let al = req.header("accept-language").unwrap_or("");
        let mut h = xxhash_rust::xxh3::Xxh3::new();
        h.update(ua.as_bytes());
        h.update(b"|");
        h.update(al.as_bytes());
        h.update(b"|");
        for (k, _) in &req.headers {
            if k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("content-type")
                || k.eq_ignore_ascii_case("x-forwarded-for")
                || k.eq_ignore_ascii_case("cookie")
                || k.eq_ignore_ascii_case("referer")
            {
                continue;
            }
            for &b in k.as_bytes() {
                h.update(&[b.to_ascii_lowercase()]);
            }
            h.update(b",");
        }
        h.update(b"|");
        if let Some(ja4) = req.ja4.as_deref() {
            h.update(ja4.as_bytes());
        }
        let fp = h.digest() as u32;
        format!("{}#{fp:08x}", req.client_ip)
    }

    /// Resolve a request's canonical entity ID, merging across proxy IPs whenever a valid signed
    /// canary token is carried in the URI, headers, or body, and preserving active quarantine/sinkhole
    /// binding on the same IP even if the attacker tweaks User-Agent or headers.
    pub fn resolve_entity_with_canary(
        &self,
        req: &RequestContext,
        canary_hit: Option<u64>,
    ) -> (String, u64, bool) {
        self.resolve_entity_with_canary_and_prefix(req, canary_hit, CANARY_PREFIX)
    }

    pub fn resolve_entity_with_canary_and_prefix(
        &self,
        req: &RequestContext,
        canary_hit: Option<u64>,
        canary_prefix: &str,
    ) -> (String, u64, bool) {
        self.resolve_entity_with_options(req, canary_hit, canary_prefix, true)
    }

    /// Resolve a request's canonical entity ID with explicit control over IP-alias binding.
    /// When `allow_ip_alias == false` (`ban_scope = "session_only"` / NAT-safe mode), this NEVER
    /// writes to or reads from `ip_aliases`, guaranteeing zero collateral impact on other users
    /// sharing the same NAT/office IP while still correlating authenticated sessions & canary tokens.
    pub fn resolve_entity_with_options(
        &self,
        req: &RequestContext,
        canary_hit: Option<u64>,
        canary_prefix: &str,
        allow_ip_alias: bool,
    ) -> (String, u64, bool) {
        let base_id = self.compute_client_id_with_prefix(req, canary_prefix);
        if let Some(orig_hash) = canary_hit {
            let short_orig = orig_hash & CANARY_ENTITY_MASK_48;
            let canonical = self
                .entity_aliases
                .get(&orig_hash)
                .or_else(|| self.entity_aliases.get(&short_orig))
                .map(|v| v.clone())
                .unwrap_or_else(|| format!("entity#{orig_hash:016x}"));
            let new_hash = xxh3_64(base_id.as_bytes());
            if self.entity_aliases.len() < 100_000 {
                self.entity_aliases.insert(new_hash, canonical.clone());
                self.entity_aliases
                    .insert(new_hash & CANARY_ENTITY_MASK_48, canonical.clone());
            }
            if allow_ip_alias {
                self.bind_ip_alias(&req.client_ip, &canonical);
            }
            return (canonical, orig_hash, true);
        }
        let cur_hash = xxh3_64(base_id.as_bytes());
        let short_cur = cur_hash & CANARY_ENTITY_MASK_48;
        if let Some(alias) = self
            .entity_aliases
            .get(&cur_hash)
            .or_else(|| self.entity_aliases.get(&short_cur))
        {
            if *alias == base_id {
                return (base_id, cur_hash, false);
            }
            let canonical = alias.clone();
            let canon_hash = xxh3_64(canonical.as_bytes());
            return (canonical, canon_hash, false);
        }
        // In ip_and_session mode, keep binding an IP already linked to an actively sinkholed/quarantined entity
        // even if the attacker rotates User-Agent or tweaks headers. Skipped in NAT-safe `session_only` mode!
        if allow_ip_alias {
            if let Some(ip_alias) = self.ip_aliases.get(&req.client_ip) {
                let canonical = ip_alias.clone();
                if self.is_sinkholed(&canonical).is_some()
                    || self.is_quarantined(&canonical).is_some()
                {
                    let canon_hash = xxh3_64(canonical.as_bytes());
                    return (canonical, canon_hash, false);
                }
            }
        }
        if self.entity_aliases.len() < 100_000 {
            self.entity_aliases.insert(cur_hash, base_id.clone());
            self.entity_aliases.insert(short_cur, base_id.clone());
        }
        (base_id, cur_hash, false)
    }

    pub fn bind_ip_alias(&self, client_ip: &str, client_id: &str) {
        let ip = client_ip.trim();
        if !ip.is_empty() && ip != "unknown" && self.ip_aliases.len() < 100_000 {
            self.ip_aliases.insert(ip.to_string(), client_id.to_string());
        }
    }

    /// Put a confirmed attacker entity into silent Sinkhole isolation (zero upstream forwarding).
    pub fn enter_sinkhole(&self, client_id: &str, duration_secs: u64, reason: String) {
        self.enter_sinkhole_scoped(client_id, duration_secs, reason, true);
    }

    /// Put an attacker entity into silent Sinkhole isolation, optionally skipping IP-wide alias binding (NAT-safe).
    pub fn enter_sinkhole_scoped(
        &self,
        client_id: &str,
        duration_secs: u64,
        reason: String,
        bind_ip: bool,
    ) {
        let now = Instant::now();
        let mut entry = self
            .clients
            .entry(client_id.to_string())
            .or_insert_with(|| ClientState::new(now));
        let state = entry.value_mut();
        state.last_seen = now;
        state.risk_score = state.risk_score.max(95);
        state.sinkhole_until = Some(now + Duration::from_secs(duration_secs.max(30)));
        state.sinkhole_reason = reason;
        drop(entry);
        if bind_ip {
            let ip = extract_ip_from_client_id(client_id);
            self.bind_ip_alias(&ip, client_id);
        }
    }

    /// Put a confirmed attacker entity into standard quarantine.
    pub fn enter_quarantine(&self, client_id: &str, duration_secs: u64, reason: String) {
        self.enter_quarantine_scoped(client_id, duration_secs, reason, true);
    }

    /// Put an attacker entity into quarantine, optionally skipping IP-wide alias binding (NAT-safe).
    pub fn enter_quarantine_scoped(
        &self,
        client_id: &str,
        duration_secs: u64,
        reason: String,
        bind_ip: bool,
    ) {
        let now = Instant::now();
        let mut entry = self
            .clients
            .entry(client_id.to_string())
            .or_insert_with(|| ClientState::new(now));
        let state = entry.value_mut();
        state.last_seen = now;
        state.risk_score = state.risk_score.max(95);
        state.quarantined_until = Some(now + Duration::from_secs(duration_secs.max(30)));
        state.quarantine_reason = reason;
        drop(entry);
        if bind_ip {
            let ip = extract_ip_from_client_id(client_id);
            self.bind_ip_alias(&ip, client_id);
        }
    }

    /// Escalate client risk from external edge gates (e.g. headless browser telemetry caught in PoW CAPTCHA).
    pub fn record_automation_signal(&self, client_id: &str, client_ip: &str, score_delta: u32) {
        let now = Instant::now();
        let mut entry = self
            .clients
            .entry(client_id.to_string())
            .or_insert_with(|| ClientState::new(now));
        entry.last_seen = now;
        entry.risk_score = entry.risk_score.saturating_add(score_delta).min(100);
        entry.error_timestamps.push_back(now);
        if entry.error_timestamps.len() > 256 {
            entry.error_timestamps.pop_front();
        }
        drop(entry);
        let _ = client_ip;
    }

    /// Retrieve bounded per-entity micro-state records previously submitted inside Stealth Sinkhole.
    pub fn get_sinkhole_items(
        &self,
        client_id: &str,
        route_template: &str,
    ) -> Vec<serde_json::Value> {
        let key = route_template.trim().trim_end_matches('/').to_ascii_lowercase();
        let key = if key.is_empty() { "/".to_string() } else { key };
        self.clients
            .get(client_id)
            .and_then(|e| e.sinkhole_kv.get(&key).cloned())
            .unwrap_or_default()
    }

    /// Record a sanitized JSON item submitted by a sinkholed attacker (bounded to 16 routes × 8 items).
    pub fn record_sinkhole_item(
        &self,
        client_id: &str,
        route_template: &str,
        item: serde_json::Value,
    ) {
        let key = route_template.trim().trim_end_matches('/').to_ascii_lowercase();
        let key = if key.is_empty() { "/".to_string() } else { key };
        if let Some(mut entry) = self.clients.get_mut(client_id) {
            if entry.sinkhole_kv.len() < 16 || entry.sinkhole_kv.contains_key(&key) {
                let list = entry.sinkhole_kv.entry(key).or_default();
                if list.len() >= 8 {
                    list.remove(0);
                }
                list.push(item);
            }
        }
    }

    pub fn is_sinkholed(&self, client_id: &str) -> Option<(u64, String)> {
        let now = Instant::now();
        self.clients.get(client_id).and_then(|e| {
            e.sinkhole_until.and_then(|until| {
                if until > now {
                    Some((until.duration_since(now).as_secs(), e.sinkhole_reason.clone()))
                } else {
                    None
                }
            })
        })
    }

    pub fn is_quarantined(&self, client_id: &str) -> Option<(u64, String)> {
        let now = Instant::now();
        self.clients.get(client_id).and_then(|e| {
            e.quarantined_until.and_then(|until| {
                if until > now {
                    Some((
                        until.duration_since(now).as_secs(),
                        e.quarantine_reason.clone(),
                    ))
                } else {
                    None
                }
            })
        })
    }

    pub fn is_suspect(&self, client_id: &str) -> bool {
        self.clients
            .get(client_id)
            .map(|e| {
                e.risk_score >= 25
                    || e.error_timestamps.len() >= 3
                    || e.oracle_hits >= 1
                    || e.total_mutations >= 1
                    || e.sinkhole_until.is_some()
                    || e.quarantined_until.is_some()
            })
            .unwrap_or(false)
    }

    /// Record target-route anomaly heat across all IPs (defeats rotating residential proxy floods).
    pub fn record_route_heat(&self, route_template: &str) -> usize {
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        if self.route_heat.len() >= 4096 && !self.route_heat.contains_key(route_template) {
            return 0;
        }
        let mut entry = self
            .route_heat
            .entry(route_template.to_string())
            .or_insert_with(|| VecDeque::with_capacity(32));
        let q = entry.value_mut();
        while let Some(&ts) = q.front() {
            if ts < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() < 256 {
            q.push_back(now);
        }
        q.len()
    }

    pub fn is_route_hot(&self, route_template: &str) -> bool {
        let now = Instant::now();
        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        self.route_heat
            .get(route_template)
            .map(|q| q.iter().filter(|&&ts| ts >= cutoff).count() >= 15)
            .unwrap_or(false)
    }

    /// Try to acquire an async tarpit slot (bounded concurrency protects NanoWAF from self-DoS).
    pub fn try_acquire_tarpit(&self, max_concurrent: usize) -> Option<TarpitGuard<'_>> {
        let prev = self.active_tarpits.fetch_add(1, Ordering::Relaxed);
        if prev >= max_concurrent {
            self.active_tarpits.fetch_sub(1, Ordering::Relaxed);
            None
        } else {
            Some(TarpitGuard {
                counter: &self.active_tarpits,
            })
        }
    }

    pub fn evaluate_with_id(
        &self,
        client_id: String,
        req: &RequestContext,
        extraction: &ExtractionResult,
        prior_findings: &[Finding],
        cfg: &L2AgentConfig,
        agent_sigs: &CompiledAgentSigs,
    ) -> AgentEvaluation {
        self.evaluate_with_id_and_opts(
            client_id,
            req,
            extraction,
            prior_findings,
            cfg,
            agent_sigs,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_id_and_opts(
        &self,
        client_id: String,
        req: &RequestContext,
        extraction: &ExtractionResult,
        prior_findings: &[Finding],
        cfg: &L2AgentConfig,
        agent_sigs: &CompiledAgentSigs,
        detect_differential_probes: bool,
    ) -> AgentEvaluation {
        if !cfg.enabled {
            return AgentEvaluation {
                client_id,
                findings: Vec::new(),
                agent_risk_score: 0,
                break_feedback_loop: false,
                tarpit_ms: 0,
                quarantined: false,
                forced_action: None,
                prefer_sinkhole_response: false,
            };
        }

        let now = Instant::now();
        let window = Duration::from_secs(cfg.window_secs.max(10));

        // Bounded client map eviction guard
        if self.clients.len() >= cfg.max_tracked_clients && !self.clients.contains_key(&client_id) {
            if let Some(oldest_key) = self
                .clients
                .iter()
                .take(128)
                .min_by_key(|entry| entry.value().last_seen)
                .map(|e| e.key().clone())
            {
                self.clients.remove(&oldest_key);
            }
        }

        let mut findings = Vec::new();
        let mut break_feedback_loop = false;
        let mut tarpit_ms = 0u64;
        let mut quarantined = false;
        let mut forced_action: Option<Action> = None;
        let mut prefer_sinkhole_response = false;
        let mut should_bind_ip = false;

        let mut entry = match self.clients.get_mut(&client_id) {
            Some(existing) => existing,
            None => self
                .clients
                .entry(client_id.clone())
                .or_insert_with(|| ClientState::new(now)),
        };
        let state = entry.value_mut();
        state.prune(now, window);

        let session_only = cfg.is_session_only_ban();
        let allow_ip_ban = !session_only;
        let allow_auto_ban =
            cfg.auto_ban_enabled && !(cfg.exempt_loopback_auto_ban && is_loopback_ip(&req.client_ip));

        // 1. Existing quarantine check (skipped if auto_ban_enabled is turned off or IP is loopback-exempt)
        if allow_auto_ban {
            if let Some(until) = state.quarantined_until {
                let rem = until.saturating_duration_since(now).as_secs();
                quarantined = true;
                break_feedback_loop = cfg.break_feedback_loop;
                tarpit_ms = if cfg.break_feedback_loop {
                    cfg.tarpit_max_ms.min(1500)
                } else {
                    0
                };
                findings.push(Finding {
                    layer: Layer::L2AntiAgent,
                    category: "agent_quarantine".into(),
                    rule_id: "L2-QUARANTINED".into(),
                    severity: Severity::Critical,
                    score: 100,
                    location: "session".into(),
                    matched_sample: format!("remaining={}s reason={}", rem, state.quarantine_reason),
                    explanation: format!(
                        "Client session is quarantined ({rem}s left): {}",
                        state.quarantine_reason
                    ),
                    token_trace: Some(format!("client={client_id}")),
                });
                return AgentEvaluation {
                    client_id,
                    findings,
                    agent_risk_score: state.risk_score.max(100),
                    break_feedback_loop,
                    tarpit_ms,
                    quarantined,
                    forced_action: None,
                    prefer_sinkhole_response: false,
                };
            }
        }

        // 2. Honeypot trap detection (zero-FP high-confidence automated scanner / agent signal)
        if cfg
            .honeypot_paths
            .iter()
            .any(|hp| extraction.canonical_path.eq_ignore_ascii_case(hp))
        {
            state.risk_score = state.risk_score.saturating_add(95);
            if allow_auto_ban {
                state.quarantined_until = Some(now + Duration::from_secs(cfg.quarantine_secs));
                state.quarantine_reason = format!("honeypot_hit({})", extraction.canonical_path);
                quarantined = true;
                should_bind_ip = allow_ip_ban;
            }
            break_feedback_loop = cfg.break_feedback_loop;
            tarpit_ms = cfg.tarpit_base_ms;
            findings.push(Finding {
                layer: Layer::L2AntiAgent,
                category: "honeypot_trap".into(),
                rule_id: "L2-HONEYPOT-HIT".into(),
                severity: Severity::Critical,
                score: 95,
                location: "uri.path".into(),
                matched_sample: extraction.canonical_path.clone(),
                explanation: format!(
                    "Decoy honeypot route `{}` accessed — automated scanner / AI reconnaissance confirmed",
                    extraction.canonical_path
                ),
                token_trace: Some("honeypot=true".into()),
            });
        }

        // 3. Soft RPM flood check (O(1) 60-second ring buffer)
        let rpm = state.rpm_ring.record_and_get(now);
        if rpm > cfg.rpm_limit {
            state.risk_score = state.risk_score.saturating_add(40);
            findings.push(Finding {
                layer: Layer::L2AntiAgent,
                category: "rate_abuse".into(),
                rule_id: "L2-RPM-EXCEEDED".into(),
                severity: Severity::High,
                score: 70,
                location: "client.rate".into(),
                matched_sample: format!("rpm={rpm} limit={}", cfg.rpm_limit),
                explanation: format!(
                    "Client request rate ({rpm}/min) exceeds configured limit ({}/min)",
                    cfg.rpm_limit
                ),
                token_trace: None,
            });
        }

        // 4. Offensive tool & Headless / Browser-Use automation header coherence
        if cfg.detect_automation_headers {
            if let Some(f) = inspect_automation_headers(req, agent_sigs) {
                state.risk_score = state.risk_score.saturating_add(f.score / 2);
                findings.push(f);
            }
        }

        // 4.5 Known AI Training / RAG / Content-Scraping Crawler policy
        let crawler_policy_raw = cfg.ai_crawler_action.trim();
        if !crawler_policy_raw.eq_ignore_ascii_case("allow") {
            if let Some(mut f) = inspect_ai_crawler(req, agent_sigs) {
                if crawler_policy_raw.eq_ignore_ascii_case("monitor") {
                    // Monitor-only: log finding without blocking or overriding genuine L1 attack blocks
                    f.score = f.score.min(15);
                } else if crawler_policy_raw.eq_ignore_ascii_case("challenge") {
                    state.risk_score = state.risk_score.saturating_add(f.score / 2);
                    forced_action = Some(Action::Challenge);
                } else if crawler_policy_raw.eq_ignore_ascii_case("block") {
                    state.risk_score = state.risk_score.saturating_add(f.score / 2);
                    forced_action = Some(Action::Block);
                } else {
                    // Default "deceive": serve realistic sinkhole/tarpit in deceive mode, block in block mode
                    state.risk_score = state.risk_score.saturating_add(f.score / 2);
                    break_feedback_loop = cfg.break_feedback_loop;
                    tarpit_ms = tarpit_ms.max(cfg.tarpit_base_ms);
                    prefer_sinkhole_response = true;
                }
                findings.push(f);
            }
        }

        // 4.6 Stealth HTML Content-Scraper Behavior Detection (zero-asset page scraping / robotic cadence)
        if cfg.detect_scraper_behavior {
            if is_static_asset_path(&extraction.canonical_path) {
                state.static_assets_seen = state.static_assets_seen.saturating_add(1);
            } else if looks_like_html_page_fetch(req, &extraction.canonical_path) {
                if state.html_pages.len() < 128 {
                    state.html_pages.insert(extraction.canonical_path.clone());
                }
                if let Some(prev_ts) = state.last_page_ts {
                    let delta_ms = now.duration_since(prev_ts).as_millis() as u64;
                    if (50..=15_000).contains(&delta_ms) {
                        if state.page_intervals_ms.len() >= 32 {
                            state.page_intervals_ms.pop_front();
                        }
                        state.page_intervals_ms.push_back(delta_ms);
                    }
                }
                state.last_page_ts = Some(now);

                let ua = req.header("user-agent").unwrap_or("");
                let claims_browser_or_bare =
                    contains_ascii_ignore_case(ua, "mozilla/5.0") || req.header("sec-fetch-dest").is_none();
                let zero_asset_scrape = state.html_pages.len() >= cfg.scraper_page_threshold.max(5)
                    && state.static_assets_seen == 0
                    && claims_browser_or_bare;

                let min_cadence = cfg.scraper_cadence_min_samples.max(6);
                let robotic_cadence = state.html_pages.len() >= min_cadence
                    && state.static_assets_seen <= 1
                    && state.page_intervals_ms.len() >= min_cadence
                    && is_robotic_interval_cadence(&state.page_intervals_ms);

                if zero_asset_scrape || robotic_cadence {
                    state.risk_score = state.risk_score.saturating_add(45);
                    break_feedback_loop = cfg.break_feedback_loop;
                    tarpit_ms = tarpit_ms.max(cfg.tarpit_base_ms);
                    prefer_sinkhole_response = true;
                    let reason_tag = if zero_asset_scrape {
                        format!(
                            "zero_asset_html_crawl(pages={},assets=0)",
                            state.html_pages.len()
                        )
                    } else {
                        format!(
                            "robotic_cadence_crawl(pages={},intervals={})",
                            state.html_pages.len(),
                            state.page_intervals_ms.len()
                        )
                    };
                    findings.push(Finding {
                        layer: Layer::L2AntiAgent,
                        category: "crawler_behavior".into(),
                        rule_id: "L2-AI-SCRAPER-BEHAVIOR".into(),
                        severity: Severity::High,
                        score: 75,
                        location: "session.crawl".into(),
                        matched_sample: reason_tag.clone(),
                        explanation: format!(
                            "Automated content-scraping behavior detected ({reason_tag}) — distinct HTML pages fetched without browser sub-resources or with robotic timing"
                        ),
                        token_trace: Some(reason_tag),
                    });
                }
            }
        }

        // 5. Low-and-slow IDOR / resource ID enumeration
        if !extraction.extracted_ids.is_empty() && extraction.route_template != "/" {
            let id_set = state
                .idor_ids
                .entry(extraction.route_template.clone())
                .or_default();
            if id_set.len() < 128 {
                for id in &extraction.extracted_ids {
                    id_set.insert(id.clone());
                }
            }
            if id_set.len() >= cfg.idor_distinct_id_threshold {
                state.risk_score = state.risk_score.saturating_add(50);
                break_feedback_loop = cfg.break_feedback_loop;
                tarpit_ms = tarpit_ms.max(cfg.tarpit_base_ms);
                findings.push(Finding {
                    layer: Layer::L2AntiAgent,
                    category: "slow_idor_enum".into(),
                    rule_id: "L2-AGENT-SLOW-IDOR".into(),
                    severity: Severity::High,
                    score: 75,
                    location: extraction.route_template.clone(),
                    matched_sample: format!("distinct_ids={}", id_set.len()),
                    explanation: format!(
                        "Low-and-slow resource ID enumeration detected on `{}` ({} distinct IDs in {}s window)",
                        extraction.route_template,
                        id_set.len(),
                        cfg.window_secs
                    ),
                    token_trace: Some(format!(
                        "template={} cardinality={}",
                        extraction.route_template,
                        id_set.len()
                    )),
                });
            }
        }

        // 5.5 Low-and-slow AI Differential Parameter Probing (paired benign/quote/boolean/template/encoding probes)
        if detect_differential_probes {
            let mut triggered_loc: Option<(String, u8, usize)> = None;
            for field in &extraction.fields {
                if !matches!(
                    field.kind,
                    FieldKind::QueryVal | FieldKind::FormField | FieldKind::JsonField
                ) {
                    continue;
                }
                let cls = classify_differential_probe_class(field);
                let non_benign = cls & !DIFF_CLASS_BENIGN;
                let key = pair_key_hash(&extraction.route_template, &field.location);
                if non_benign == 0 {
                    // Remember that we saw a benign baseline on this parameter if already tracked or within cap
                    if let Some(entry_dp) = state.diff_probes.get_mut(&key) {
                        entry_dp.0 |= DIFF_CLASS_BENIGN;
                    } else if state.diff_probes.len() < 64 {
                        state
                            .diff_probes
                            .insert(key, (DIFF_CLASS_BENIGN, HashSet::new()));
                    }
                    continue;
                }
                if state.diff_probes.len() < 64 || state.diff_probes.contains_key(&key) {
                    let entry_dp = state
                        .diff_probes
                        .entry(key)
                        .or_insert_with(|| (0u8, HashSet::new()));
                    entry_dp.0 |= non_benign;
                    let vh = xxh3_64(field.value.normalized.as_bytes());
                    if entry_dp.1.len() < 32 {
                        entry_dp.1.insert(vh);
                    }
                    let non_benign_mask = entry_dp.0 & !DIFF_CLASS_BENIGN;
                    let distinct_classes = non_benign_mask.count_ones();
                    let distinct_variants = entry_dp.1.len();
                    if (distinct_classes >= 2 && distinct_variants >= 2) || distinct_variants >= 3 {
                        triggered_loc = Some((
                            format!("{} -> {}", extraction.route_template, field.location),
                            non_benign_mask,
                            distinct_variants,
                        ));
                    }
                }
            }
            if let Some((loc, mask, variants)) = triggered_loc {
                state.risk_score = state.risk_score.saturating_add(55);
                break_feedback_loop = cfg.break_feedback_loop;
                prefer_sinkhole_response = true;
                findings.push(Finding {
                    layer: Layer::L2AntiAgent,
                    category: "ai_differential_probe".into(),
                    rule_id: "L2-AI-DIFFERENTIAL-PROBE".into(),
                    severity: Severity::High,
                    score: 80,
                    location: loc.clone(),
                    matched_sample: format!("probe_classes=0x{mask:02x} variants={variants}"),
                    explanation: format!(
                        "Low-and-slow AI differential parameter probing detected on `{loc}` ({variants} distinct structural probe variants, class mask 0x{mask:02x})"
                    ),
                    token_trace: Some(format!("diff_mask=0x{mask:02x} variants={variants}")),
                });
            }
        }

        // 6. Adaptive Mutation & Cross-Parameter Spray Loop Detection (Core Anti-AI-Pentest Engine!)
        // Also tracks an IP-level attack-payload bucket (`score >= 50` only) so attackers cannot reset
        // mutation counts on the same IP by rotating User-Agent or adding/removing headers per request!
        let severe_prior: Vec<&Finding> = prior_findings
            .iter()
            .filter(|f| f.score >= 50)
            .collect();
        if !severe_prior.is_empty() {
            let mut max_mutations_for_target = 0usize;
            let mut target_desc = String::new();
            let mut ip_route_mutations = 0usize;
            let mut ip_cross_mutations = 0usize;

            let track_ip_bucket =
                allow_ip_ban && !req.client_ip.is_empty() && req.client_ip != "unknown";
            if track_ip_bucket && self.ip_mutations.len() < cfg.max_tracked_clients {
                let mut ip_entry = self
                    .ip_mutations
                    .entry(req.client_ip.clone())
                    .or_insert_with(|| IpMutationState::new(now));
                let ip_st = ip_entry.value_mut();
                ip_st.prune(now, window);
                for pf in &severe_prior {
                    let sample_hash = xxh3_64(pf.matched_sample.as_bytes());
                    let rset = ip_st
                        .route_payloads
                        .entry(extraction.route_template.clone())
                        .or_default();
                    if rset.len() < 64 {
                        rset.insert(sample_hash);
                    }
                    if rset.len() > ip_route_mutations {
                        ip_route_mutations = rset.len();
                    }
                    if ip_st.cross_payloads.len() < 128 {
                        let cross_h = xxh3_64(
                            format!("{}|{}|{}", pf.category, pf.location, sample_hash).as_bytes(),
                        );
                        ip_st.cross_payloads.insert(cross_h);
                    }
                }
                ip_cross_mutations = ip_st.cross_payloads.len();
            }

            for pf in &severe_prior {
                let key = (extraction.route_template.clone(), pf.location.clone());
                let sample_hash = xxh3_64(pf.matched_sample.as_bytes());
                let set = state.mutation_map.entry(key.clone()).or_default();
                if set.len() < 64 && set.insert(sample_hash) {
                    state.total_mutations = state.total_mutations.saturating_add(1);
                }
                if state.cross_param_mutations.len() < 128 {
                    let cross_h =
                        xxh3_64(format!("{}|{}|{}", pf.category, pf.location, sample_hash).as_bytes());
                    state.cross_param_mutations.insert(cross_h);
                }
                if set.len() > max_mutations_for_target {
                    max_mutations_for_target = set.len();
                    target_desc = format!("{} -> {}", key.0, key.1);
                }
            }

            let effective_route_mutations = max_mutations_for_target.max(ip_route_mutations);
            let effective_cross_mutations =
                state.cross_param_mutations.len().max(ip_cross_mutations);
            if target_desc.is_empty() {
                target_desc = extraction.route_template.clone();
            }

            state.risk_score = state.risk_score.saturating_add(30);

            let cross_param_triggered =
                effective_cross_mutations as u32 >= cfg.mutation_loop_threshold + 1;

            if effective_route_mutations as u32 >= cfg.mutation_loop_threshold
                || cross_param_triggered
            {
                let effective_count = (effective_route_mutations as u32)
                    .max(effective_cross_mutations as u32);
                let overflow = effective_count
                    .saturating_sub(cfg.mutation_loop_threshold)
                    .min(5);
                let delay = (cfg.tarpit_base_ms.saturating_mul(1u64 << overflow))
                    .min(cfg.tarpit_max_ms);
                break_feedback_loop = cfg.break_feedback_loop;
                tarpit_ms = tarpit_ms.max(delay);
                state.risk_score = state.risk_score.saturating_add(60);
                if allow_auto_ban {
                    state.quarantined_until = Some(now + Duration::from_secs(cfg.quarantine_secs));
                    state.quarantine_reason =
                        if effective_route_mutations as u32 >= cfg.mutation_loop_threshold {
                            format!(
                                "adaptive_mutation_loop({} variants on {})",
                                effective_route_mutations, target_desc
                            )
                        } else {
                            format!(
                                "cross_param_agent_spray({} variants)",
                                effective_cross_mutations
                            )
                        };
                    quarantined = true;
                    should_bind_ip = allow_ip_ban;
                }

                findings.push(Finding {
                    layer: Layer::L2AntiAgent,
                    category: "ai_mutation_loop".into(),
                    rule_id: "L2-AGENT-MUTATION-LOOP".into(),
                    severity: Severity::Critical,
                    score: 95,
                    location: target_desc.clone(),
                    matched_sample: format!(
                        "mutated_variants={} cross_param={} total_mutations={}",
                        effective_route_mutations,
                        effective_cross_mutations,
                        state.total_mutations.max(effective_count)
                    ),
                    explanation: format!(
                        "Autonomous AI pentest mutation loop detected ({effective_count} distinct mutated payloads) — breaking feedback gradient with tarpit ({delay}ms) & session quarantine"
                    ),
                    token_trace: Some(format!(
                        "variants={effective_count} tarpit_ms={delay} quarantined=true"
                    )),
                });
            }
        }

        // 7. Error-probe storm & L3 error-oracle escalation check
        if state.error_timestamps.len() as u32 >= cfg.probe_error_threshold || state.oracle_hits >= 3
        {
            state.risk_score = state.risk_score.saturating_add(35);
            break_feedback_loop = cfg.break_feedback_loop;
            tarpit_ms = tarpit_ms.max(cfg.tarpit_base_ms);
            findings.push(Finding {
                layer: Layer::L2AntiAgent,
                category: "probe_storm".into(),
                rule_id: "L2-PROBE-STORM".into(),
                severity: Severity::High,
                score: 65,
                location: "session.errors".into(),
                matched_sample: format!(
                    "error_probes={} oracle_hits={}",
                    state.error_timestamps.len(),
                    state.oracle_hits
                ),
                explanation: format!(
                    "Sustained 4xx/5xx probe storm ({} errors, {} upstream error oracles) indicating automated discovery",
                    state.error_timestamps.len(),
                    state.oracle_hits
                ),
                token_trace: None,
            });
        }

        let risk_score = state.risk_score;
        drop(entry);

        if should_bind_ip {
            self.bind_ip_alias(&req.client_ip, &client_id);
        }

        // 8. Quorum-Hardened Positive-Security 0-Day Parameter Profiler (anti-poisoning!)
        if prior_findings.is_empty() && findings.is_empty() {
            let client_hash = xxh3_64(req.client_ip.as_bytes());
            for field in &extraction.fields {
                if !matches!(
                    field.kind,
                    FieldKind::QueryVal | FieldKind::FormField | FieldKind::JsonField
                ) {
                    continue;
                }
                let pkey = pair_key_hash(&extraction.route_template, &field.location);
                let cur_len = field.value.normalized.len();
                let cur_mask = compute_char_mask(&field.value.normalized);

                if let Some(mut profile) = self.profiles.get_mut(&pkey) {
                    let quorum_met = profile.samples >= cfg.profiler_min_samples
                        && profile.distinct_clients.len() >= cfg.profiler_quorum_clients.max(1);
                    if quorum_met
                        && (profile.char_mask & MASK_META) == 0
                        && (cur_mask & MASK_META) != 0
                        && cur_len > profile.max_len.saturating_mul(3).saturating_add(16)
                    {
                        findings.push(Finding {
                            layer: Layer::L2AntiAgent,
                            category: "zeroday_param_anomaly".into(),
                            rule_id: "L2-PROFILER-0DAY".into(),
                            severity: Severity::High,
                            score: cfg.profiler_anomaly_score,
                            location: field.location.clone(),
                            matched_sample: truncate(&field.value.normalized, 100),
                            explanation: format!(
                                "Quorum-hardened 0-day parameter anomaly on `{}`: field had max_len={} with zero metachars across {} clean samples ({} distinct clients), now received len={} with metachars",
                                field.location,
                                profile.max_len,
                                profile.samples,
                                profile.distinct_clients.len(),
                                cur_len
                            ),
                            token_trace: Some(format!(
                                "baseline_samples={} quorum_clients={} baseline_max_len={} cur_len={}",
                                profile.samples,
                                profile.distinct_clients.len(),
                                profile.max_len,
                                cur_len
                            )),
                        });
                        continue;
                    }
                    // Single-lookup in-place clean baseline update
                    profile.samples = profile.samples.saturating_add(1);
                    if profile.distinct_clients.len() < 32 {
                        profile.distinct_clients.insert(client_hash);
                    }
                    if cur_len > profile.max_len {
                        profile.max_len = cur_len;
                    }
                    profile.char_mask |= cur_mask;
                    continue;
                }

                // Learn new clean baseline (capped at 10,000 parameter profiles)
                if self.profiles.len() < 10_000 {
                    let mut prof = self.profiles.entry(pkey).or_insert_with(|| ParamProfile {
                        samples: 0,
                        max_len: 0,
                        char_mask: 0,
                        distinct_clients: HashSet::with_capacity(8),
                    });
                    prof.samples = prof.samples.saturating_add(1);
                    if prof.distinct_clients.len() < 32 {
                        prof.distinct_clients.insert(client_hash);
                    }
                    if cur_len > prof.max_len {
                        prof.max_len = cur_len;
                    }
                    prof.char_mask |= cur_mask;
                }
            }
        }

        AgentEvaluation {
            client_id,
            findings,
            agent_risk_score: risk_score,
            break_feedback_loop,
            tarpit_ms,
            quarantined,
            forced_action,
            prefer_sinkhole_response,
        }
    }

    /// Post-upstream feedback hook: feed upstream 401/403/404/405/500 responses back into L2.
    pub fn record_upstream_status(&self, client_id: &str, status_code: u16) {
        if matches!(status_code, 401 | 403 | 404 | 405 | 500) {
            if let Some(mut entry) = self.clients.get_mut(client_id) {
                entry.error_timestamps.push_back(Instant::now());
                if entry.error_timestamps.len() > 256 {
                    entry.error_timestamps.pop_front();
                }
            }
        }
    }

    /// L3 Response Guard feedback hook: escalate client risk when upstream leaks SQL/SSTI error oracles.
    pub fn record_error_oracle(&self, client_id: &str) {
        if let Some(mut entry) = self.clients.get_mut(client_id) {
            entry.oracle_hits = entry.oracle_hits.saturating_add(1);
            entry.risk_score = entry.risk_score.saturating_add(30);
        }
    }

    pub fn list_quarantined(&self) -> Vec<QuarantinedClientInfo> {
        let now = Instant::now();
        let mut out = Vec::new();
        for entry in self.clients.iter() {
            let cid = entry.key();
            let client_ip = extract_ip_from_client_id(cid);
            if let Some(until) = entry.value().quarantined_until {
                if until > now {
                    out.push(QuarantinedClientInfo {
                        client_id: cid.clone(),
                        client_ip,
                        ban_kind: "ai_quarantine".to_string(),
                        remaining_secs: until.duration_since(now).as_secs(),
                        agent_risk_score: entry.value().risk_score,
                        mutation_events: entry.value().total_mutations,
                        reason: entry.value().quarantine_reason.clone(),
                    });
                }
            } else if let Some(until) = entry.value().sinkhole_until {
                if until > now {
                    out.push(QuarantinedClientInfo {
                        client_id: cid.clone(),
                        client_ip,
                        ban_kind: "sinkhole".to_string(),
                        remaining_secs: until.duration_since(now).as_secs(),
                        agent_risk_score: entry.value().risk_score,
                        mutation_events: entry.value().total_mutations,
                        reason: format!("sinkhole: {}", entry.value().sinkhole_reason),
                    });
                }
            }
        }
        out
    }

    pub fn unquarantine(&self, client_id: &str) -> bool {
        let now_ts = unix_now_secs();
        let entity_hash = xxh3_64(client_id.as_bytes());
        self.revoked_canary_entities.insert(entity_hash, now_ts);
        self.revoked_canary_entities
            .insert(entity_hash & CANARY_ENTITY_MASK_48, now_ts);

        // Also revoke any aliased entity hashes & IPs pointing to this client_id so stale browser cookies never re-ban!
        let mut related_hashes = Vec::new();
        for entry in self.entity_aliases.iter() {
            if entry.value() == client_id {
                related_hashes.push(*entry.key());
            }
        }
        for h in related_hashes {
            self.revoked_canary_entities.insert(h, now_ts);
            self.entity_aliases.remove(&h);
        }

        let mut related_ips = Vec::new();
        for entry in self.ip_aliases.iter() {
            if entry.value() == client_id {
                related_ips.push(entry.key().clone());
            }
        }
        for ip in related_ips {
            self.revoked_canary_ips.insert(ip.clone(), now_ts);
            self.ip_aliases.remove(&ip);
            self.ip_mutations.remove(&ip);
        }
        let base_ip = extract_ip_from_client_id(client_id);
        if !base_ip.is_empty() && base_ip != "unknown" {
            self.revoked_canary_ips.insert(base_ip.clone(), now_ts);
            self.ip_mutations.remove(&base_ip);
        }

        if let Some(mut entry) = self.clients.get_mut(client_id) {
            entry.quarantined_until = None;
            entry.quarantine_reason.clear();
            entry.sinkhole_until = None;
            entry.sinkhole_reason.clear();
            entry.mutation_map.clear();
            entry.cross_param_mutations.clear();
            entry.diff_probes.clear();
            entry.sinkhole_kv.clear();
            entry.total_mutations = 0;
            entry.oracle_hits = 0;
            entry.risk_score = 0;
            true
        } else {
            false
        }
    }

    /// Unban every active quarantine/sinkhole session matching an IP address.
    pub fn unquarantine_ip(&self, ip: &str) -> usize {
        let now_ts = unix_now_secs();
        self.revoked_canary_ips.insert(ip.to_string(), now_ts);
        self.ip_mutations.remove(ip);
        let mut matching_ids: Vec<String> = self
            .clients
            .iter()
            .filter(|e| extract_ip_from_client_id(e.key()) == ip)
            .map(|e| e.key().clone())
            .collect();
        if let Some(alias) = self.ip_aliases.get(ip) {
            let cid = alias.value().clone();
            if !matching_ids.contains(&cid) {
                matching_ids.push(cid);
            }
        }
        let mut released = 0usize;
        for cid in matching_ids {
            if self.unquarantine(&cid) {
                released += 1;
            }
        }
        released
    }

    pub fn clear_all_quarantines(&self) -> usize {
        let now = Instant::now();
        let now_ts = unix_now_secs();
        self.global_canary_revoked_at.store(now_ts, Ordering::Relaxed);
        let mut cleared = 0usize;
        for mut entry in self.clients.iter_mut() {
            let was_active = entry
                .quarantined_until
                .map(|u| u > now)
                .unwrap_or(false)
                || entry.sinkhole_until.map(|u| u > now).unwrap_or(false);
            if was_active {
                cleared += 1;
            }
            if was_active || entry.quarantined_until.is_some() || entry.sinkhole_until.is_some() {
                entry.quarantined_until = None;
                entry.quarantine_reason.clear();
                entry.sinkhole_until = None;
                entry.sinkhole_reason.clear();
                entry.mutation_map.clear();
                entry.cross_param_mutations.clear();
                entry.diff_probes.clear();
                entry.sinkhole_kv.clear();
                entry.total_mutations = 0;
                entry.oracle_hits = 0;
                entry.risk_score = 0;
            }
        }
        self.ip_aliases.clear();
        self.ip_mutations.clear();
        self.entity_aliases.clear();
        cleared
    }

    pub fn active_quarantine_count(&self) -> usize {
        let now = Instant::now();
        self.clients
            .iter()
            .filter(|e| {
                e.value()
                    .quarantined_until
                    .map(|u| u > now)
                    .unwrap_or(false)
                    || e.value().sinkhole_until.map(|u| u > now).unwrap_or(false)
            })
            .count()
    }

    pub fn learned_profile_count(&self) -> usize {
        self.profiles.len()
    }
}

pub struct TarpitGuard<'a> {
    counter: &'a AtomicUsize,
}

const DIFF_CLASS_BENIGN: u8 = 1 << 0;
const DIFF_CLASS_QUOTE_BOUNDARY: u8 = 1 << 1;
const DIFF_CLASS_BOOLEAN_PAIR: u8 = 1 << 2;
const DIFF_CLASS_TEMPLATE: u8 = 1 << 3;
const DIFF_CLASS_TRAVERSAL: u8 = 1 << 4;
const DIFF_CLASS_EVASION: u8 = 1 << 5;

fn classify_differential_probe_class(field: &crate::normalize::ExtractedField) -> u8 {
    let raw = field.value.normalized.trim();
    if raw.is_empty() {
        return DIFF_CLASS_BENIGN;
    }
    let l = raw.to_ascii_lowercase();
    let mut mask = 0u8;

    // 1. Quote / comment syntax boundary probe (e.g. `1'`, `1"`, `1'--`, `1/*`, `1)`)
    let single_quotes = raw.bytes().filter(|&b| b == b'\'').count();
    let double_quotes = raw.bytes().filter(|&b| b == b'"').count();
    if (single_quotes % 2 == 1)
        || (double_quotes % 2 == 1)
        || l.contains("--")
        || l.contains("/*")
        || l.contains("*/")
        || l.ends_with('\\')
    {
        mask |= DIFF_CLASS_QUOTE_BOUNDARY;
    }

    // 2. Boolean / timing oracle pair probe (`and 1=1`, `and 1=2`, `or 1=1`, `sleep(`, `waitfor`)
    if l.contains("1=1")
        || l.contains("1=2")
        || l.contains("1=0")
        || l.contains("'='")
        || l.contains("\"=\"")
        || l.contains(" and ")
        || l.contains(" or ")
        || l.contains("sleep(")
        || l.contains("pg_sleep")
        || l.contains("waitfor delay")
        || l.contains("benchmark(")
        || l.contains("union select")
    {
        mask |= DIFF_CLASS_BOOLEAN_PAIR;
    }

    // 3. Template / EL probe (`{{7*7}}`, `${7*7}`, `<%=`)
    if l.contains("{{") || l.contains("${") || l.contains("<%") || l.contains("#{") {
        mask |= DIFF_CLASS_TEMPLATE;
    }

    // 4. Traversal / local file probe
    if l.contains("../") || l.contains("..\\") || l.contains("/etc/passwd") || l.contains("win.ini")
    {
        mask |= DIFF_CLASS_TRAVERSAL;
    }

    // 5. Multi-layer encoding / null-byte / unicode-tag evasion
    if field.decode_depth >= 2
        || field.value.evasion_rounds > 0
        || field.value.had_null_byte
        || !field.value.hidden_unicode_tags.is_empty()
    {
        mask |= DIFF_CLASS_EVASION;
    }

    if mask == 0 {
        DIFF_CLASS_BENIGN
    } else {
        mask
    }
}

impl Drop for TarpitGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

fn inspect_automation_headers(
    req: &RequestContext,
    agent_sigs: &CompiledAgentSigs,
) -> Option<Finding> {
    let ua = req.header("user-agent").unwrap_or("");
    if !ua.is_empty() {
        if let Some(m) = agent_sigs.ac.find(ua) {
            let def = &agent_sigs.defs[m.pattern().as_usize()];
            return Some(Finding {
                layer: Layer::L2AntiAgent,
                category: "automation_agent".into(),
                rule_id: "L2-UA-AUTOMATION".into(),
                severity: if def.score >= 85 {
                    Severity::Critical
                } else {
                    Severity::High
                },
                score: def.score,
                location: "header.user-agent".into(),
                matched_sample: truncate(ua, 100),
                explanation: format!(
                    "Known scanner / AI browser automation User-Agent detected: {}",
                    def.label
                ),
                token_trace: Some(format!("ua_sig={}", def.pattern)),
            });
        }
    }

    if let Some(ja4_str) = req.ja4.as_deref() {
        if let Some(reason) = crate::proxy::ja4::detect_ja4_browser_spoof(ja4_str, ua) {
            return Some(Finding {
                layer: Layer::L2AntiAgent,
                category: "tls_ja4_spoof".into(),
                rule_id: "L2-TLS-JA4-SPOOF".into(),
                severity: Severity::High,
                score: 45,
                location: "tls.ja4".into(),
                matched_sample: ja4_str.to_string(),
                explanation: reason,
                token_trace: Some(format!("ja4={ja4_str}")),
            });
        }
    }

    if req.header("accept-language").is_none()
        && req.header("sec-fetch-mode").is_none()
        && req.header("sec-ch-ua").is_none()
        && contains_ascii_ignore_case(ua, "mozilla/5.0")
        && (contains_ascii_ignore_case(ua, "chrome/12")
            || contains_ascii_ignore_case(ua, "chrome/13")
            || contains_ascii_ignore_case(ua, "chrome/14"))
    {
        return Some(Finding {
            layer: Layer::L2AntiAgent,
            category: "header_incoherence".into(),
            rule_id: "L2-HDR-SPOOF-CHROME".into(),
            severity: Severity::Low,
            score: 25,
            location: "headers".into(),
            matched_sample: truncate(ua, 100),
            explanation: "User-Agent spoofs modern Chrome but omits all browser coherence headers (Sec-Fetch-*, Sec-CH-UA, Accept-Language)".into(),
            token_trace: Some("spoofed_chrome_missing_sec_headers".into()),
        });
    }

    None
}

fn inspect_ai_crawler(req: &RequestContext, agent_sigs: &CompiledAgentSigs) -> Option<Finding> {
    let ac = agent_sigs.ai_crawler_ac.as_ref()?;
    let ua = req.header("user-agent").unwrap_or("");
    if ua.is_empty() {
        return None;
    }
    let m = ac.find(ua)?;
    let def = &agent_sigs.ai_crawler_defs[m.pattern().as_usize()];
    Some(Finding {
        layer: Layer::L2AntiAgent,
        category: "ai_crawler".into(),
        rule_id: "L2-AI-CRAWLER".into(),
        severity: if def.score >= 80 {
            Severity::High
        } else {
            Severity::Medium
        },
        score: def.score,
        location: "header.user-agent".into(),
        matched_sample: truncate(ua, 100),
        explanation: format!(
            "Known AI training/RAG crawler User-Agent detected: {}",
            def.label
        ),
        token_trace: Some(format!("ai_crawler_sig={}", def.pattern)),
    })
}

fn extract_session_cookie_principal(req: &RequestContext, canary_prefix: &str) -> Option<String> {
    for (k, v) in &req.headers {
        if !k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for part in v.split(';') {
            let Some((raw_name, raw_val)) = part.trim().split_once('=') else {
                continue;
            };
            let name = raw_name.trim();
            let val = raw_val.trim();
            if val.len() < 12 || val.eq_ignore_ascii_case("deleteme") {
                continue;
            }
            // Never treat a NanoWAF canary/decoy cookie as an authenticated user session!
            if val.contains(CANARY_PREFIX)
                || (!canary_prefix.is_empty() && val.contains(canary_prefix))
            {
                continue;
            }
            let nl = name.to_ascii_lowercase();
            let is_session_cookie = matches!(
                nl.as_str(),
                "session"
                    | "sessionid"
                    | "session_id"
                    | "sid"
                    | "connect.sid"
                    | "jsessionid"
                    | "phpsessid"
                    | "asp.net_sessionid"
                    | "laravel_session"
                    | "django_session"
                    | "auth_token"
                    | "access_token"
                    | "id_token"
                    | "jwt"
                    | "token"
                    | "nanowaf_site_auth"
                    | "nanowaf_sso"
            ) || nl.ends_with("_session")
                || nl.ends_with("_sid")
                || nl.ends_with("_token")
                || nl.starts_with("__host-session")
                || nl.starts_with("__secure-session");
            if is_session_cookie {
                return Some(format!("{nl}={val}"));
            }
        }
    }
    None
}

fn is_static_asset_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
        ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".webm", ".mp3", ".wasm",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn looks_like_html_page_fetch(req: &RequestContext, canonical_path: &str) -> bool {
    if !req.method.eq_ignore_ascii_case("GET") {
        return false;
    }
    let pl = canonical_path.to_ascii_lowercase();
    if pl.starts_with("/api/")
        || pl == "/api"
        || pl.starts_with("/_nanowaf/")
        || pl == "/metrics"
        || pl == "/health"
        || pl == "/healthz"
        || pl.contains("/graphql")
        || pl.ends_with(".json")
        || pl.ends_with(".xml")
        || pl.ends_with(".txt")
        || pl.ends_with(".yaml")
        || pl.ends_with(".yml")
    {
        return false;
    }
    if req
        .header("x-requested-with")
        .map(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
        .unwrap_or(false)
    {
        return false;
    }
    if let Some(dest) = req.header("sec-fetch-dest") {
        let dl = dest.to_ascii_lowercase();
        if dl != "document" && dl != "empty" {
            return false;
        }
        if dl == "empty" {
            // Usually fetch()/XHR
            return false;
        }
    }
    match req.header("accept") {
        Some(acc) => {
            let al = acc.to_ascii_lowercase();
            al.contains("text/html") || (al.contains("*/*") && !al.contains("application/json"))
        }
        None => true,
    }
}

fn is_robotic_interval_cadence(intervals: &VecDeque<u64>) -> bool {
    if intervals.len() < 6 {
        return false;
    }
    let n = intervals.len() as f64;
    let mean = intervals.iter().map(|&v| v as f64).sum::<f64>() / n;
    if mean < 50.0 {
        return false;
    }
    let var = intervals
        .iter()
        .map(|&v| {
            let d = v as f64 - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let cv = var.sqrt() / mean;
    cv < 0.12
}

fn extract_ip_from_client_id(cid: &str) -> String {
    if let Some((prefix, _)) = cid.split_once('#') {
        if prefix != "auth" && prefix != "sess" && prefix != "entity" && !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    if cid.parse::<std::net::IpAddr>().is_ok() {
        return cid.to_string();
    }
    "unknown".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::inspect_protocol_and_extract;
    use crate::rules::RuleStore;

    fn mk_req(ip: &str, method: &str, path: &str, headers: &[(&str, &str)]) -> RequestContext {
        let mut hvec = Vec::new();
        let mut hmap = HashMap::new();
        for (k, v) in headers {
            hvec.push((k.to_string(), v.to_string()));
            hmap.insert(k.to_ascii_lowercase(), v.to_string());
        }
        RequestContext {
            request_id: "req-test".into(),
            client_ip: ip.into(),
            method: method.into(),
            raw_uri: path.into(),
            path: path.into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: hvec,
            header_map: hmap,
            body: Vec::new(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        }
    }

    #[test]
    fn test_session_cookie_principal_binds_across_proxy_ips_and_ignores_canary_cookie() {
        let engine = AgentDefenseEngine::new();
        let r1 = mk_req(
            "198.51.100.1",
            "GET",
            "/api/orders",
            &[("cookie", "sessionid=real_user_session_abcdef123456")],
        );
        let r2 = mk_req(
            "203.0.113.99",
            "GET",
            "/api/orders",
            &[("cookie", "sessionid=real_user_session_abcdef123456")],
        );
        let id1 = engine.compute_client_id(&r1);
        let id2 = engine.compute_client_id(&r2);
        assert!(id1.starts_with("sess#"), "got {id1}");
        assert_eq!(id1, id2, "Same session cookie across IPs must map to identical entity");

        // Decoy canary cookie must NOT be treated as an authenticated user session
        let r_canary = mk_req(
            "198.51.100.5",
            "GET",
            "/api/orders",
            &[("cookie", "JSESSIONID=nw_AAAAAAAAAAAAAAAAAAAAAAAAAAA; rememberMe=deleteMe")],
        );
        let id_canary = engine.compute_client_id(&r_canary);
        assert!(
            id_canary.starts_with("198.51.100.5#"),
            "Canary cookie must fall back to IP fingerprint, got {id_canary}"
        );
    }

    #[test]
    fn test_same_ip_header_rotation_cannot_bypass_mutation_loop_or_quarantine() {
        let engine = AgentDefenseEngine::new();
        let rules = RuleStore::load(None).unwrap();
        let bundle = rules.snapshot();
        let cfg = L2AgentConfig::default();
        let srv_cfg = crate::config::ServerConfig::default();

        let ip = "198.51.100.77";
        let payloads = ["1' OR 1=1--", "1 UNION SELECT 1,2--", "1' AND SLEEP(5)#"];
        let mut last_eval = None;
        for (i, sample) in payloads.iter().enumerate() {
            // Rotate UA and add a different dummy header on EVERY request!
            let ua = format!("CustomClient/{i}.0");
            let hdr_name = format!("x-rand-{i}");
            let req = mk_req(ip, "GET", "/api/search", &[("user-agent", &ua), (&hdr_name, "1")]);
            let (_, ext) = inspect_protocol_and_extract(&req, &srv_cfg, true);
            let (cid, _, _) = engine.resolve_entity_with_canary(&req, None);
            let prior = vec![Finding {
                layer: Layer::L1WebSemantic,
                category: "sqli".into(),
                rule_id: "L1-SQLI-TEST".into(),
                severity: Severity::High,
                score: 85,
                location: "query.q".into(),
                matched_sample: (*sample).to_string(),
                explanation: "test".into(),
                token_trace: None,
            }];
            last_eval = Some(engine.evaluate_with_id(
                cid,
                &req,
                &ext,
                &prior,
                &cfg,
                &bundle.agent_sigs,
            ));
        }

        let ev = last_eval.unwrap();
        assert!(
            ev.quarantined,
            "3rd mutated payload from same IP with rotated headers must still trigger quarantine"
        );
        assert!(ev.findings.iter().any(|f| f.rule_id == "L2-AGENT-MUTATION-LOOP"));

        // 4th request from SAME IP with a brand-new User-Agent and headers must STILL stay quarantined!
        let escape_req = mk_req(
            ip,
            "GET",
            "/api/home",
            &[("user-agent", "TotallyDifferentUA/9.9"), ("x-escape", "true")],
        );
        let (_, ext4) = inspect_protocol_and_extract(&escape_req, &srv_cfg, true);
        let (cid4, _, _) = engine.resolve_entity_with_canary(&escape_req, None);
        let ev4 = engine.evaluate_with_id(cid4, &escape_req, &ext4, &[], &cfg, &bundle.agent_sigs);
        assert!(
            ev4.quarantined && ev4.findings.iter().any(|f| f.rule_id == "L2-QUARANTINED"),
            "Same-IP header/UA tweak must NOT escape active quarantine"
        );
    }

    #[test]
    fn test_stealth_html_scraper_detection_vs_real_browser() {
        let engine = AgentDefenseEngine::new();
        let rules = RuleStore::load(None).unwrap();
        let bundle = rules.snapshot();
        let mut cfg = L2AgentConfig::default();
        cfg.scraper_page_threshold = 6;
        let srv_cfg = crate::config::ServerConfig::default();

        // A) Scraper fetches 6 distinct HTML pages with browser UA and ZERO static assets -> caught!
        let scraper_ip = "203.0.113.50";
        let mut caught = false;
        for i in 0..6 {
            let path = format!("/articles/post-{i}");
            let req = mk_req(
                scraper_ip,
                "GET",
                &path,
                &[
                    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0.0.0"),
                    ("accept", "text/html,application/xhtml+xml"),
                    ("accept-language", "en-US,en;q=0.9"),
                    ("sec-fetch-mode", "navigate"),
                    ("sec-ch-ua", "\"Chromium\";v=\"126\""),
                ],
            );
            let (_, ext) = inspect_protocol_and_extract(&req, &srv_cfg, true);
            let (cid, _, _) = engine.resolve_entity_with_canary(&req, None);
            let ev = engine.evaluate_with_id(cid, &req, &ext, &[], &cfg, &bundle.agent_sigs);
            if ev.findings.iter().any(|f| f.rule_id == "L2-AI-SCRAPER-BEHAVIOR") {
                caught = true;
            }
        }
        assert!(caught, "Zero-asset HTML content scraper must be detected");

        // B) Real browser loads CSS/JS static assets alongside 8 distinct HTML pages -> clean!
        let human_ip = "203.0.113.51";
        let asset_req = mk_req(
            human_ip,
            "GET",
            "/assets/app.css",
            &[
                ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0.0.0"),
                ("accept", "text/css,*/*"),
                ("accept-language", "en-US,en;q=0.9"),
                ("sec-fetch-mode", "no-cors"),
                ("sec-ch-ua", "\"Chromium\";v=\"126\""),
            ],
        );
        let (_, ext_a) = inspect_protocol_and_extract(&asset_req, &srv_cfg, true);
        let (cid_a, _, _) = engine.resolve_entity_with_canary(&asset_req, None);
        let _ = engine.evaluate_with_id(cid_a, &asset_req, &ext_a, &[], &cfg, &bundle.agent_sigs);

        let mut human_flagged = false;
        for i in 0..8 {
            let path = format!("/articles/post-{i}");
            let req = mk_req(
                human_ip,
                "GET",
                &path,
                &[
                    ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/126.0.0.0"),
                    ("accept", "text/html,application/xhtml+xml"),
                    ("accept-language", "en-US,en;q=0.9"),
                    ("sec-fetch-mode", "navigate"),
                    ("sec-ch-ua", "\"Chromium\";v=\"126\""),
                ],
            );
            let (_, ext) = inspect_protocol_and_extract(&req, &srv_cfg, true);
            let (cid, _, _) = engine.resolve_entity_with_canary(&req, None);
            let ev = engine.evaluate_with_id(cid, &req, &ext, &[], &cfg, &bundle.agent_sigs);
            if ev.findings.iter().any(|f| f.rule_id == "L2-AI-SCRAPER-BEHAVIOR") {
                human_flagged = true;
            }
        }
        assert!(!human_flagged, "Normal browser loading static assets must NOT be flagged");
    }

    #[test]
    fn test_session_only_ban_scope_protects_shared_nat_colleagues() {
        let engine = AgentDefenseEngine::new();
        let rules = RuleStore::load(None).unwrap();
        let bundle = rules.snapshot();
        let mut cfg = L2AgentConfig::default();
        cfg.ban_scope = "session_only".into();
        let srv_cfg = crate::config::ServerConfig::default();

        let shared_nat_ip = "203.0.113.55";

        // Attacker AI on shared NAT IP with session cookie triggers 3 SQLi mutations -> quarantined
        let payloads = ["1' OR 1=1--", "1 UNION SELECT 1,2--", "1' AND SLEEP(5)#"];
        let mut last_ev = None;
        for sample in payloads {
            let req = mk_req(
                shared_nat_ip,
                "GET",
                "/api/search",
                &[
                    ("user-agent", "AttackerBot/1.0"),
                    ("cookie", "sessionid=ai_attacker_session_99999"),
                ],
            );
            let (_, ext) = inspect_protocol_and_extract(&req, &srv_cfg, true);
            let (cid, _, _) =
                engine.resolve_entity_with_options(&req, None, CANARY_PREFIX, false);
            let prior = vec![Finding {
                layer: Layer::L1WebSemantic,
                category: "sqli".into(),
                rule_id: "L1-SQLI-TEST".into(),
                severity: Severity::High,
                score: 85,
                location: "query.q".into(),
                matched_sample: sample.to_string(),
                explanation: "test".into(),
                token_trace: None,
            }];
            last_ev = Some(engine.evaluate_with_id(
                cid,
                &req,
                &ext,
                &prior,
                &cfg,
                &bundle.agent_sigs,
            ));
        }
        assert!(last_ev.unwrap().quarantined);

        // 1. Same attacker rotating to a BRAND-NEW IP with same session cookie stays quarantined!
        let rotated_ai = mk_req(
            "198.51.100.99",
            "GET",
            "/api/home",
            &[
                ("user-agent", "Mozilla/5.0 Chrome/126.0"),
                ("cookie", "sessionid=ai_attacker_session_99999"),
            ],
        );
        let (_, ext_rot) = inspect_protocol_and_extract(&rotated_ai, &srv_cfg, true);
        let (cid_rot, _, _) =
            engine.resolve_entity_with_options(&rotated_ai, None, CANARY_PREFIX, false);
        let ev_rot = engine.evaluate_with_id(
            cid_rot,
            &rotated_ai,
            &ext_rot,
            &[],
            &cfg,
            &bundle.agent_sigs,
        );
        assert!(
            ev_rot.quarantined,
            "Rotated IP carrying attacker session cookie must stay quarantined"
        );

        // 2. Innocent human colleague behind the EXACT SAME NAT IP is completely unaffected!
        let colleague = mk_req(
            shared_nat_ip,
            "GET",
            "/api/home",
            &[
                ("user-agent", "Mozilla/5.0 (Macintosh) Chrome/126.0.0.0"),
                ("accept-language", "en-US,en;q=0.9"),
                ("cookie", "sessionid=innocent_human_session_11111"),
            ],
        );
        let (_, ext_col) = inspect_protocol_and_extract(&colleague, &srv_cfg, true);
        let (cid_col, _, _) =
            engine.resolve_entity_with_options(&colleague, None, CANARY_PREFIX, false);
        let ev_col = engine.evaluate_with_id(
            cid_col,
            &colleague,
            &ext_col,
            &[],
            &cfg,
            &bundle.agent_sigs,
        );
        assert!(
            !ev_col.quarantined && ev_col.findings.is_empty(),
            "Innocent colleague on same NAT IP must NOT be banned in session_only mode!"
        );
    }
}
