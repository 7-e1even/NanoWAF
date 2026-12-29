use crate::agent::AgentDefenseEngine;
use crate::config::{AppConfig, CustomRule, GuardMode};
use crate::engine::inspect_web_request;
use crate::engine::response::{inspect_response_body, ResponseInspection};
use crate::normalize::{check_protocol_anomalies, extract_fields, ip_matches_any_cidr, truncate};
use crate::rules::{evaluate_web_rules, RuleStore};
use crate::telemetry::TelemetryStore;
use crate::types::{
    Action, Finding, InspectionDecision, Layer, RequestContext, SecurityEvent, Severity,
};
use chrono::Utc;
use parking_lot::RwLock;
use regex::Regex;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

pub struct NanoWafCore {
    pub config: RwLock<AppConfig>,
    pub rules: Arc<RuleStore>,
    pub agent: AgentDefenseEngine,
    pub telemetry: TelemetryStore,
}

impl NanoWafCore {
    pub fn new(mut config: AppConfig) -> Arc<Self> {
        config.ensure_defaults();
        let rules_dir = config
            .server
            .rules_dir
            .as_ref()
            .map(PathBuf::from)
            .filter(|p| p.is_dir());
        let rules = RuleStore::load(rules_dir)
            .unwrap_or_else(|_| RuleStore::load(None).expect("embedded default rule packs valid"));
        let telemetry = TelemetryStore::new();
        telemetry.set_audit_log_path(config.server.audit_log_path.as_ref().map(PathBuf::from));
        Arc::new(Self {
            config: RwLock::new(config),
            rules,
            agent: AgentDefenseEngine::new(),
            telemetry,
        })
    }

    pub fn get_config(&self) -> AppConfig {
        self.config.read().clone()
    }

    pub fn set_mode(&self, mode: GuardMode) {
        self.config.write().server.mode = mode;
    }

    pub fn add_custom_rule(&self, rule: CustomRule) {
        let mut cfg = self.config.write();
        cfg.custom_rules.retain(|r| r.id != rule.id);
        cfg.custom_rules.push(rule);
    }

    pub fn delete_custom_rule(&self, id: &str) -> bool {
        let mut cfg = self.config.write();
        let before = cfg.custom_rules.len();
        cfg.custom_rules.retain(|r| r.id != id);
        cfg.custom_rules.len() < before
    }

    /// Execute the full L0 -> Canonicalization DAG -> External Rules -> L1 (Context-Aware Semantic AST) -> L2 pipeline.
    pub fn inspect_request(&self, req: &RequestContext) -> InspectionDecision {
        let start = Instant::now();
        let cfg = self.config.read().clone();
        let bundle = self.rules.snapshot();
        let client_id = self.agent.compute_client_id(req);
        let route_policy = cfg.match_route(&req.path).policy.clone();

        // -1. Fast IP / CIDR Allowlist & Denylist (< 1 μs)
        if !cfg.server.ip_allowlist.is_empty()
            && ip_matches_any_cidr(&req.client_ip, &cfg.server.ip_allowlist)
        {
            let latency_us = start.elapsed().as_micros() as u64;
            let decision = InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            self.record_decision(req, &decision);
            return decision;
        }
        if !cfg.server.ip_denylist.is_empty()
            && ip_matches_any_cidr(&req.client_ip, &cfg.server.ip_denylist)
        {
            let latency_us = start.elapsed().as_micros() as u64;
            let finding = Finding {
                layer: Layer::L0Protocol,
                category: "ip_denylist".into(),
                rule_id: "L0-IP-DENY".into(),
                severity: Severity::Critical,
                score: 100,
                location: "client.ip".into(),
                matched_sample: req.client_ip.clone(),
                explanation: format!(
                    "Client IP `{}` matched configured ip_denylist CIDR",
                    req.client_ip
                ),
                token_trace: None,
            };
            let decision = InspectionDecision {
                request_id: req.request_id.clone(),
                action: if cfg.server.mode == GuardMode::Monitor {
                    Action::Monitor
                } else {
                    Action::Block
                },
                total_score: 100,
                tarpit_ms: 0,
                status_code: if cfg.server.mode == GuardMode::Monitor {
                    200
                } else {
                    403
                },
                reason: "L0-IP-DENY(ip_denylist)".into(),
                latency_us,
                findings: vec![finding],
                client_id,
                agent_risk_score: 100,
            };
            self.record_decision(req, &decision);
            return decision;
        }

        // 0. Live runtime custom rules (API/config override)
        let (custom_allow, custom_findings, mut forced_action) =
            evaluate_custom_rules(req, &cfg.custom_rules);
        if custom_allow {
            let latency_us = start.elapsed().as_micros() as u64;
            let decision = InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            self.record_decision(req, &decision);
            return decision;
        }

        // 1. L0 Protocol Smuggling, Decompression Bomb & Limits
        let mut findings = check_protocol_anomalies(req, &cfg.server);
        findings.extend(custom_findings);

        // 2. Full Surface Extraction & Recursive Decode-Parse-Unwrap DAG
        let extraction = extract_fields(req);

        // 2.5 External hot-reloadable declarative rule packs (`rules/web_patches.toml` + custom `*.toml`)
        let (pack_allow, pack_findings, pack_forced) =
            evaluate_web_rules(&bundle, req, &extraction);
        if pack_allow {
            let latency_us = start.elapsed().as_micros() as u64;
            let decision = InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            self.record_decision(req, &decision);
            return decision;
        }
        if forced_action.is_none() {
            forced_action = pack_forced;
        }
        findings.extend(pack_findings);

        // 3. L1 Context-Aware Deterministic Lexical + SQL/JS/HTML5/Shell/EL AST Engines
        findings.extend(inspect_web_request(&extraction, &cfg.l1_web, &route_policy));

        // 4. L2 Stateful Anti-AI-Agent Engine & Quorum-Hardened 0-Day Parameter Profiler
        let agent_eval = self.agent.evaluate(
            req,
            &extraction,
            &findings,
            &cfg.l2_agent,
            &bundle.agent_sigs,
        );
        findings.extend(agent_eval.findings);

        // 5. Score Aggregation & Action Selection (with per-route threshold support)
        let total_score: u32 = findings
            .iter()
            .map(|f| f.score)
            .fold(0u32, |acc, s| acc.saturating_add(s))
            .min(100);

        let max_single_score = findings.iter().map(|f| f.score).max().unwrap_or(0);
        let threshold = route_policy
            .block_threshold
            .unwrap_or(cfg.l1_web.block_threshold);
        let triggered = total_score >= threshold
            || max_single_score >= threshold
            || agent_eval.quarantined
            || forced_action.is_some();

        let (action, status_code, tarpit_ms, reason) = if !triggered {
            (Action::Allow, 200, 0, "clean".to_string())
        } else if cfg.server.mode == GuardMode::Monitor {
            (Action::Monitor, 200, 0, summarize_findings(&findings))
        } else if let Some(forced) = forced_action {
            let code = match forced {
                Action::Deceive | Action::Tarpit => 429,
                Action::Block => 403,
                _ => 200,
            };
            (
                forced,
                code,
                agent_eval.tarpit_ms,
                summarize_findings(&findings),
            )
        } else if cfg.server.mode == GuardMode::Deceive && agent_eval.break_feedback_loop {
            (
                Action::Deceive,
                429,
                agent_eval.tarpit_ms,
                summarize_findings(&findings),
            )
        } else {
            let status = if findings.iter().any(|f| {
                f.rule_id == "L0-BODY-SIZE" || f.rule_id == "L0-DECOMPRESS-BOMB"
            }) {
                413
            } else if findings.iter().any(|f| {
                f.layer == Layer::L0Protocol && f.category == "http_smuggling"
            }) {
                400
            } else if findings.iter().any(|f| f.category == "rate_abuse") {
                429
            } else {
                403
            };
            (Action::Block, status, 0, summarize_findings(&findings))
        };

        let latency_us = start.elapsed().as_micros() as u64;
        let decision = InspectionDecision {
            request_id: req.request_id.clone(),
            action,
            total_score,
            tarpit_ms,
            status_code,
            reason,
            latency_us,
            findings,
            client_id: agent_eval.client_id,
            agent_risk_score: agent_eval.agent_risk_score,
        };

        self.record_decision(req, &decision);
        decision
    }

    /// L3 Response Guard: inspect upstream response header/body chunk for sensitive leaks or error oracles.
    pub fn inspect_upstream_response(
        &self,
        req: &RequestContext,
        client_id: &str,
        content_type: Option<&str>,
        body_chunk: &[u8],
    ) -> ResponseInspection {
        let cfg = self.config.read().response_guard.clone();
        let res = inspect_response_body(content_type, body_chunk, &cfg);
        if res.is_error_oracle {
            self.agent.record_error_oracle(client_id);
        }
        if let Some(ref f) = res.finding {
            let action = if res.should_block_leak {
                Action::Block
            } else {
                Action::Monitor
            };
            self.telemetry.record(SecurityEvent {
                timestamp: Utc::now().to_rfc3339(),
                request_id: req.request_id.clone(),
                client_ip: req.client_ip.clone(),
                client_id: client_id.to_string(),
                method: req.method.clone(),
                path: req.path.clone(),
                route_name: req.route_name.clone(),
                action,
                status_code: if res.should_block_leak { 502 } else { 200 },
                total_score: f.score,
                agent_risk_score: 0,
                latency_us: 0,
                reason: format!("{}({})", f.rule_id, f.category),
                findings: vec![f.clone()],
            });
        }
        res
    }

    fn record_decision(&self, req: &RequestContext, d: &InspectionDecision) {
        self.telemetry.record(SecurityEvent {
            timestamp: Utc::now().to_rfc3339(),
            request_id: d.request_id.clone(),
            client_ip: req.client_ip.clone(),
            client_id: d.client_id.clone(),
            method: req.method.clone(),
            path: req.path.clone(),
            route_name: req.route_name.clone(),
            action: d.action,
            status_code: d.status_code,
            total_score: d.total_score,
            agent_risk_score: d.agent_risk_score,
            latency_us: d.latency_us,
            reason: d.reason.clone(),
            findings: d.findings.clone(),
        });
    }
}

fn summarize_findings(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "policy_triggered".into();
    }
    let mut parts = Vec::new();
    for f in findings.iter().take(3) {
        parts.push(format!("{}({})", f.rule_id, f.category));
    }
    parts.join(", ")
}

fn evaluate_custom_rules(
    req: &RequestContext,
    rules: &[CustomRule],
) -> (bool, Vec<Finding>, Option<Action>) {
    let mut findings = Vec::new();
    let mut forced_action: Option<Action> = None;

    for rule in rules {
        if !rule.enabled || rule.pattern.is_empty() {
            continue;
        }
        let body_cow = req.body_str();
        let target_text: &str = match rule.target.as_str() {
            "path" => &req.path,
            "query" => &req.query,
            "body" => &body_cow,
            "header" => rule
                .header_name
                .as_deref()
                .and_then(|h| req.header(&h.to_ascii_lowercase()))
                .unwrap_or(""),
            _ => &req.raw_uri,
        };

        let matched = match rule.match_type.as_str() {
            "exact" => target_text == rule.pattern,
            "contains" => target_text
                .to_ascii_lowercase()
                .contains(&rule.pattern.to_ascii_lowercase()),
            "regex" => Regex::new(&rule.pattern)
                .map(|re| re.is_match(target_text))
                .unwrap_or(false),
            _ => false,
        };

        if matched {
            if rule.action.eq_ignore_ascii_case("allow") {
                return (true, Vec::new(), None);
            }
            let act = match rule.action.to_ascii_lowercase().as_str() {
                "monitor" => Action::Monitor,
                "deceive" => Action::Deceive,
                _ => Action::Block,
            };
            if act != Action::Monitor {
                forced_action = Some(act);
            }
            findings.push(Finding {
                layer: Layer::L1WebSemantic,
                category: "custom_rule".into(),
                rule_id: format!("CUSTOM-{}", rule.id),
                severity: Severity::High,
                score: rule.score,
                location: format!("custom.{}", rule.target),
                matched_sample: truncate(target_text, 100),
                explanation: format!("Matched custom rule `{}` ({})", rule.name, rule.pattern),
                token_trace: None,
            });
        }
    }

    (false, findings, forced_action)
}
