use crate::config::{is_loopback_ip, L2AgentConfig};
use crate::normalize::{truncate, ExtractionResult};
use crate::rules::CompiledAgentSigs;
use crate::types::{FieldKind, Finding, Layer, RequestContext, Severity};
use dashmap::DashMap;
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use xxhash_rust::xxh3::xxh3_64;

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

struct ClientState {
    last_seen: Instant,
    req_timestamps: VecDeque<Instant>,
    error_timestamps: VecDeque<Instant>,
    /// route_template -> distinct resource IDs observed in window (capped at 128)
    idor_ids: HashMap<String, HashSet<String>>,
    /// (route_template, param_location) -> distinct attack payload hashes observed (capped at 64)
    mutation_map: HashMap<(String, String), HashSet<u64>>,
    /// Cross-parameter attack categories & distinct payload hashes (defeats multi-param spray bypass!)
    cross_param_mutations: HashSet<u64>,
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
            req_timestamps: VecDeque::with_capacity(64),
            error_timestamps: VecDeque::with_capacity(32),
            idor_ids: HashMap::new(),
            mutation_map: HashMap::new(),
            cross_param_mutations: HashSet::new(),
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
        while let Some(&ts) = self.req_timestamps.front() {
            if ts < cutoff {
                self.req_timestamps.pop_front();
            } else {
                break;
            }
        }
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
            }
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
    profiles: DashMap<(String, String), ParamProfile>,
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
        if let Some(rev_ts) = self.revoked_canary_ips.get(client_ip) {
            if issued_ts <= *rev_ts {
                return true;
            }
        }
        false
    }

    /// Build composite client identity:
    /// - If `Authorization` or session-like `Cookie` is present, bind principal hash first so
    ///   authenticated clients cannot reset state by rotating residential proxy IPs;
    /// - Otherwise bind `client_ip` + hash(`User-Agent` | `Accept-Language` | stable HTTP header order).
    pub fn compute_client_id(&self, req: &RequestContext) -> String {
        if let Some(auth) = req.header("authorization") {
            let trimmed = auth.trim();
            if trimmed.len() >= 12 {
                let ph = xxh3_64(trimmed.as_bytes());
                return format!("auth#{ph:016x}");
            }
        }
        let ua = req.header("user-agent").unwrap_or("");
        let al = req.header("accept-language").unwrap_or("");
        let mut hdr_order = String::with_capacity(64);
        for (k, _) in &req.headers {
            let kl = k.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "content-length" | "content-type" | "x-forwarded-for" | "cookie" | "referer"
            ) {
                continue;
            }
            hdr_order.push_str(&kl);
            hdr_order.push(',');
        }
        let ja4 = req.ja4.as_deref().unwrap_or("");
        let fp_src = format!("{ua}|{al}|{hdr_order}|{ja4}");
        let fp = xxh3_64(fp_src.as_bytes()) as u32;
        format!("{}#{fp:08x}", req.client_ip)
    }

    /// Resolve a request's canonical entity ID, merging across proxy IPs whenever a valid signed
    /// `nw_...` canary token is carried in the URI, headers, or body.
    pub fn resolve_entity_with_canary(
        &self,
        req: &RequestContext,
        canary_hit: Option<u64>,
    ) -> (String, u64, bool) {
        let base_id = self.compute_client_id(req);
        if let Some(orig_hash) = canary_hit {
            let canonical = self
                .entity_aliases
                .get(&orig_hash)
                .map(|v| v.clone())
                .unwrap_or_else(|| format!("entity#{orig_hash:016x}"));
            let new_hash = xxh3_64(base_id.as_bytes());
            if self.entity_aliases.len() < 100_000 {
                self.entity_aliases.insert(new_hash, canonical.clone());
            }
            if self.ip_aliases.len() < 100_000 {
                self.ip_aliases.insert(req.client_ip.clone(), canonical.clone());
            }
            return (canonical, orig_hash, true);
        }
        let cur_hash = xxh3_64(base_id.as_bytes());
        if let Some(alias) = self.entity_aliases.get(&cur_hash) {
            let canonical = alias.clone();
            let canon_hash = xxh3_64(canonical.as_bytes());
            return (canonical, canon_hash, false);
        }
        // If this IP was previously correlated via canary replay into an actively sinkholed/quarantined entity,
        // keep binding it even if the attacker changes User-Agent or drops custom headers!
        if let Some(ip_alias) = self.ip_aliases.get(&req.client_ip) {
            let canonical = ip_alias.clone();
            if self.is_sinkholed(&canonical).is_some() {
                let canon_hash = xxh3_64(canonical.as_bytes());
                return (canonical, canon_hash, false);
            }
        }
        if self.entity_aliases.len() < 100_000 {
            self.entity_aliases.insert(cur_hash, base_id.clone());
        }
        (base_id, cur_hash, false)
    }

    /// Put a confirmed attacker entity into silent Sinkhole isolation (zero upstream forwarding).
    pub fn enter_sinkhole(&self, client_id: &str, duration_secs: u64, reason: String) {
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
    }

    /// Put a confirmed attacker entity into standard quarantine.
    pub fn enter_quarantine(&self, client_id: &str, duration_secs: u64, reason: String) {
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
        if !cfg.enabled {
            return AgentEvaluation {
                client_id,
                findings: Vec::new(),
                agent_risk_score: 0,
                break_feedback_loop: false,
                tarpit_ms: 0,
                quarantined: false,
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

        let mut entry = self
            .clients
            .entry(client_id.clone())
            .or_insert_with(|| ClientState::new(now));
        let state = entry.value_mut();
        state.prune(now, window);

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
                };
            }
        }

        // 2. Honeypot trap detection (zero-FP high-confidence automated scanner / agent signal)
        let canon_lower = extraction.canonical_path.to_ascii_lowercase();
        if cfg
            .honeypot_paths
            .iter()
            .any(|hp| canon_lower == hp.to_ascii_lowercase())
        {
            state.risk_score = state.risk_score.saturating_add(95);
            if allow_auto_ban {
                state.quarantined_until = Some(now + Duration::from_secs(cfg.quarantine_secs));
                state.quarantine_reason = format!("honeypot_hit({})", extraction.canonical_path);
                quarantined = true;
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

        // 3. Soft RPM flood check
        state.req_timestamps.push_back(now);
        let one_min_ago = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let rpm = state
            .req_timestamps
            .iter()
            .rev()
            .take_while(|&&ts| ts >= one_min_ago)
            .count() as u32;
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

        // 6. Adaptive Mutation & Cross-Parameter Spray Loop Detection (Core Anti-AI-Pentest Engine!)
        let severe_prior: Vec<&Finding> = prior_findings
            .iter()
            .filter(|f| f.score >= 50)
            .collect();
        if !severe_prior.is_empty() {
            let mut max_mutations_for_target = 0usize;
            let mut target_desc = String::new();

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

            state.risk_score = state.risk_score.saturating_add(30);

            let cross_param_triggered =
                state.cross_param_mutations.len() as u32 >= cfg.mutation_loop_threshold + 1;

            if max_mutations_for_target as u32 >= cfg.mutation_loop_threshold || cross_param_triggered
            {
                let effective_count = (max_mutations_for_target as u32)
                    .max(state.cross_param_mutations.len() as u32);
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
                    state.quarantine_reason = if max_mutations_for_target as u32 >= cfg.mutation_loop_threshold {
                        format!(
                            "adaptive_mutation_loop({} variants on {})",
                            max_mutations_for_target, target_desc
                        )
                    } else {
                        format!(
                            "cross_param_agent_spray({} variants)",
                            state.cross_param_mutations.len()
                        )
                    };
                    quarantined = true;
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
                        max_mutations_for_target,
                        state.cross_param_mutations.len(),
                        state.total_mutations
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
                let pkey = (extraction.route_template.clone(), field.location.clone());
                let cur_len = field.value.normalized.len();
                let cur_mask = compute_char_mask(&field.value.normalized);

                if let Some(profile) = self.profiles.get(&pkey) {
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
                }

                // Learn clean baseline (capped at 10,000 parameter profiles)
                if self.profiles.len() < 10_000 || self.profiles.contains_key(&pkey) {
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
        }
        let base_ip = extract_ip_from_client_id(client_id);
        if !base_ip.is_empty() && base_ip != "unknown" {
            self.revoked_canary_ips.insert(base_ip, now_ts);
        }

        if let Some(mut entry) = self.clients.get_mut(client_id) {
            entry.quarantined_until = None;
            entry.quarantine_reason.clear();
            entry.sinkhole_until = None;
            entry.sinkhole_reason.clear();
            entry.mutation_map.clear();
            entry.cross_param_mutations.clear();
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
                entry.total_mutations = 0;
                entry.oracle_hits = 0;
                entry.risk_score = 0;
            }
        }
        self.ip_aliases.clear();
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

    let ua_lower = ua.to_ascii_lowercase();
    if ua_lower.contains("mozilla/5.0")
        && (ua_lower.contains("chrome/12")
            || ua_lower.contains("chrome/13")
            || ua_lower.contains("chrome/14"))
        && req.header("accept-language").is_none()
        && req.header("sec-fetch-mode").is_none()
        && req.header("sec-ch-ua").is_none()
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

fn extract_ip_from_client_id(cid: &str) -> String {
    if let Some((prefix, _)) = cid.split_once('#') {
        if prefix != "auth" && prefix != "entity" && !prefix.is_empty() {
            return prefix.to_string();
        }
    }
    if cid.parse::<std::net::IpAddr>().is_ok() {
        return cid.to_string();
    }
    "unknown".to_string()
}
