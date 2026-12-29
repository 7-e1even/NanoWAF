use crate::agent::AgentDefenseEngine;
use crate::config::{AppConfig, CustomRule, GuardMode};
use crate::deception::{is_recon_or_scanner_ua, CanarySigner, DeceptionResponse};
use crate::engine::inspect_web_request;
use crate::engine::response::{inspect_response_body, ResponseInspection};
use crate::ml::{extract_syntax_ir_features, FeatureVector, ModelStore, NanoScoreResult};
use crate::normalize::{check_protocol_anomalies, extract_fields, ip_matches_any_cidr, truncate};
use crate::rules::{evaluate_web_rules, RuleStore};
use crate::schema::SchemaStore;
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
    pub schemas: Arc<SchemaStore>,
    pub model: Arc<ModelStore>,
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
        let schemas_dir = config
            .schema
            .schemas_dir
            .as_ref()
            .map(PathBuf::from)
            .filter(|p| p.is_dir());
        let schemas = SchemaStore::load(schemas_dir);
        let model_path = config.nanoscore.model_path.as_ref().map(PathBuf::from);
        let model = ModelStore::load(model_path);
        let telemetry = TelemetryStore::new();
        telemetry.set_audit_log_path(config.server.audit_log_path.as_ref().map(PathBuf::from));
        Arc::new(Self {
            config: RwLock::new(config),
            rules,
            schemas,
            model,
            agent: AgentDefenseEngine::new(),
            telemetry,
        })
    }

    /// Extract the 36-dimensional strictly domain-agnostic Compiler Syntax IR vector for offline GBDT training/evaluation.
    pub fn extract_ir_features(&self, req: &RequestContext) -> FeatureVector {
        let cfg = self.config.read().clone();
        let bundle = self.rules.snapshot();
        let route_policy = cfg.match_route(&req.path).policy.clone();
        let mut findings = check_protocol_anomalies(req, &cfg.server);
        let extraction = extract_fields(req);
        let (_, pack_findings, _) = evaluate_web_rules(&bundle, req, &extraction);
        findings.extend(pack_findings);
        findings.extend(inspect_web_request(
            &extraction,
            &cfg.l1_web,
            &route_policy,
            &bundle.dictionaries,
        ));
        let schema_eval = self.schemas.evaluate_request(
            req,
            &extraction,
            findings.is_empty(),
            &cfg.schema,
            &cfg.l2_agent,
        );
        extract_syntax_ir_features(req, &extraction, &findings, &schema_eval, 0, false)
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

    /// Execute the full L0 -> Canary Cross-IP Binding -> Deception Traps/Sinkhole -> External Rules -> L1 -> L2 pipeline.
    pub fn inspect_request(&self, req: &RequestContext) -> InspectionDecision {
        let start = Instant::now();
        let cfg = self.config.read().clone();
        let bundle = self.rules.snapshot();
        let signer = CanarySigner::global();
        let canary_extract = signer.extract_from_request(req);
        let (client_id, entity_hash, canary_correlated) = self
            .agent
            .resolve_entity_with_canary(req, canary_extract.as_ref().map(|(h, _)| *h));
        let fresh_token = signer.issue(entity_hash);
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
                is_scanner_or_suspect: true,
                canary_token: Some(fresh_token),
                deception_response: None,
                nanoscore: None,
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

        // 2.1 Stateless Canary Token cross-IP correlation -> immediately escalate into Silent Sinkhole!
        let mut scanner_or_suspect =
            is_recon_or_scanner_ua(req) || self.agent.is_suspect(&client_id) || canary_correlated;
        if canary_correlated && bundle.deception.sinkhole.enabled {
            let tok_sample = canary_extract
                .as_ref()
                .map(|(_, t)| t.clone())
                .unwrap_or_default();
            self.agent.enter_sinkhole(
                &client_id,
                bundle.deception.sinkhole.duration_secs,
                format!("canary_token_replay({})", req.client_ip),
            );
            findings.push(Finding {
                layer: Layer::L2AntiAgent,
                category: "canary_correlation".into(),
                rule_id: "L2-CANARY-CORRELATED".into(),
                severity: Severity::Critical,
                score: 95,
                location: "canary.token".into(),
                matched_sample: tok_sample,
                explanation: format!(
                    "Stateless signed canary token replayed from `{}` — correlated across IPs into entity `{}` and routed to silent sinkhole",
                    req.client_ip, client_id
                ),
                token_trace: Some(format!("entity={client_id} sinkhole=true")),
            });
        }

        // 2.2 Deception Plugin: Interactive Honeypot & Yarx Reverse-POC Traps + Scanner Favicon Poisoning + Silent Sinkhole
        if cfg.server.mode == GuardMode::Deceive && findings.iter().all(|f| f.layer != Layer::L0Protocol)
        {
            // Check explicit traps FIRST so multi-step trap chains & Yarx POCs return exact dynamic echoes
            if let Some(trap_resp) =
                bundle
                    .deception
                    .match_trap(req, &extraction.canonical_path, &fresh_token)
            {
                let trap_id = trap_resp.trap_id.clone();
                let trap_act = trap_resp.trap_action.to_ascii_lowercase();
                if trap_act == "sinkhole" && bundle.deception.sinkhole.enabled {
                    self.agent.enter_sinkhole(
                        &client_id,
                        bundle.deception.sinkhole.duration_secs,
                        format!("trap_hit({trap_id})"),
                    );
                } else if trap_act == "quarantine" {
                    self.agent.enter_quarantine(
                        &client_id,
                        cfg.l2_agent.quarantine_secs,
                        format!("trap_hit({trap_id})"),
                    );
                }

                let rule_id = if cfg
                    .l2_agent
                    .honeypot_paths
                    .iter()
                    .any(|hp| extraction.canonical_path.eq_ignore_ascii_case(hp))
                {
                    "L2-HONEYPOT-HIT".to_string()
                } else {
                    format!("L2-TRAP-{trap_id}")
                };

                findings.push(Finding {
                    layer: Layer::L2AntiAgent,
                    category: "deception_trap".into(),
                    rule_id,
                    severity: Severity::Critical,
                    score: 95,
                    location: "deception.trap".into(),
                    matched_sample: trap_resp.matched_summary.clone(),
                    explanation: format!(
                        "Matched honeypot/Yarx deception trap `{trap_id}` (action={trap_act}) — serving synthetic echo without touching upstream"
                    ),
                    token_trace: Some(format!("trap={trap_id} entity={client_id}")),
                });

                let latency_us = start.elapsed().as_micros() as u64;
                let decision = InspectionDecision {
                    request_id: req.request_id.clone(),
                    action: Action::Deceive,
                    total_score: 95,
                    tarpit_ms: trap_resp.tarpit_ms,
                    status_code: trap_resp.status,
                    reason: summarize_findings(&findings),
                    latency_us,
                    findings,
                    client_id,
                    agent_risk_score: 95,
                    is_scanner_or_suspect: true,
                    canary_token: Some(fresh_token),
                    deception_response: Some(trap_resp),
                    nanoscore: None,
                };
                self.record_decision(req, &decision);
                return decision;
            }

            // Scanner/suspect `/favicon.ico` fingerprint hash poisoning (zero impact on real browsers)
            if extraction.canonical_path.eq_ignore_ascii_case("/favicon.ico")
                && bundle.deception.fingerprint.enabled
                && bundle.deception.fingerprint.fake_favicon_enabled
                && scanner_or_suspect
            {
                let ico_bytes = bundle.deception.poisoned_favicon_bytes();
                let fav_resp = DeceptionResponse {
                    trap_id: "L2-FAVICON-POISON".into(),
                    trap_action: "log_only".into(),
                    status: 200,
                    content_type: "image/x-icon".into(),
                    headers: vec![("Cache-Control".into(), "no-store".into())],
                    body: ico_bytes,
                    tarpit_ms: 0,
                    matched_summary: "scanner_favicon_hash_poison".into(),
                };
                let latency_us = start.elapsed().as_micros() as u64;
                let decision = InspectionDecision {
                    request_id: req.request_id.clone(),
                    action: Action::Deceive,
                    total_score: 20,
                    tarpit_ms: 0,
                    status_code: 200,
                    reason: "L2-FAVICON-POISON(fingerprint_chaos)".into(),
                    latency_us,
                    findings,
                    client_id,
                    agent_risk_score: 20,
                    is_scanner_or_suspect: true,
                    canary_token: Some(fresh_token),
                    deception_response: Some(fav_resp),
                    nanoscore: None,
                };
                self.record_decision(req, &decision);
                return decision;
            }

            // Already-confirmed Sinkhole entity -> silently isolate from upstream with plausible context-drain response!
            if let Some((rem_secs, sink_reason)) = self.agent.is_sinkholed(&client_id) {
                let sink_resp = bundle.deception.build_sinkhole_response(req, &fresh_token, true);
                findings.push(Finding {
                    layer: Layer::L2AntiAgent,
                    category: "silent_sinkhole".into(),
                    rule_id: "L2-SINKHOLE-ACTIVE".into(),
                    severity: Severity::Critical,
                    score: 100,
                    location: "session.sinkhole".into(),
                    matched_sample: format!("remaining={}s reason={}", rem_secs, sink_reason),
                    explanation: format!(
                        "Confirmed attacker entity `{client_id}` silently isolated in deterministic sinkhole ({rem_secs}s left)"
                    ),
                    token_trace: Some(format!("sinkhole=true entity={client_id}")),
                });
                let latency_us = start.elapsed().as_micros() as u64;
                let decision = InspectionDecision {
                    request_id: req.request_id.clone(),
                    action: Action::Deceive,
                    total_score: 100,
                    tarpit_ms: sink_resp.tarpit_ms,
                    status_code: sink_resp.status,
                    reason: summarize_findings(&findings),
                    latency_us,
                    findings,
                    client_id,
                    agent_risk_score: 100,
                    is_scanner_or_suspect: true,
                    canary_token: Some(fresh_token),
                    deception_response: Some(sink_resp),
                    nanoscore: None,
                };
                self.record_decision(req, &decision);
                return decision;
            }
        }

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

        // 3. L1 Context-Aware Deterministic Lexical + SQL/JS/HTML5/Shell/EL AST Engines + External Dictionaries
        findings.extend(inspect_web_request(
            &extraction,
            &cfg.l1_web,
            &route_policy,
            &bundle.dictionaries,
        ));

        // 3.5 Positive Security Engine (OpenAPI 3.x Contract Enforcement + Quorum Type-Lattice Auto-Discovery)
        let mut schema_eval = self.schemas.evaluate_request(
            req,
            &extraction,
            findings.is_empty(),
            &cfg.schema,
            &cfg.l2_agent,
        );
        if schema_eval.hard_block && forced_action.is_none() {
            forced_action = Some(Action::Block);
        }
        findings.extend(std::mem::take(&mut schema_eval.findings));

        if !findings.is_empty() {
            self.agent.record_route_heat(&extraction.route_template);
            scanner_or_suspect = true;
        } else if self.agent.is_route_hot(&extraction.route_template) {
            scanner_or_suspect = true;
        }

        // 4. L2 Stateful Anti-AI-Agent Engine & Quorum-Hardened 0-Day Parameter Profiler
        let agent_eval = self.agent.evaluate_with_id(
            client_id.clone(),
            req,
            &extraction,
            &findings,
            &cfg.l2_agent,
            &bundle.agent_sigs,
        );
        findings.extend(agent_eval.findings);
        if agent_eval.agent_risk_score >= 25 || agent_eval.quarantined {
            scanner_or_suspect = true;
        }

        // 4.5 Gen-3 Microsecond White-Box GBDT Contextual Scorer (`NanoScore`)
        // Fast-path skips tree walk when request has zero findings, zero evasion/DAG layers, and clean schema.
        let needs_nanoscore = cfg.nanoscore.enabled
            && (!findings.is_empty()
                || schema_eval.violation_count > 0
                || agent_eval.agent_risk_score > 0
                || extraction.fields.iter().any(|ef| {
                    ef.decode_depth > 0
                        || ef.value.evasion_rounds > 0
                        || ef.value.had_null_byte
                        || !ef.value.hidden_unicode_tags.is_empty()
                })
                || !extraction.differentials.duplicate_json_keys.is_empty()
                || !extraction.differentials.duplicate_query_keys.is_empty()
                || extraction.differentials.path_desync);

        let nanoscore_res: Option<NanoScoreResult> = if needs_nanoscore {
            let fv = extract_syntax_ir_features(
                req,
                &extraction,
                &findings,
                &schema_eval,
                agent_eval.agent_risk_score,
                self.agent.is_route_hot(&extraction.route_template),
            );
            let model = self.model.snapshot();
            let res = model.predict(&fv);
            if !cfg.nanoscore.shadow_only
                && res.global_score >= cfg.nanoscore.block_threshold
                && findings.iter().map(|f| f.score).sum::<u32>() < cfg.l1_web.block_threshold
            {
                let contrib_str = res
                    .top_contributors
                    .iter()
                    .map(|(k, v)| format!("{k}:{v:+.2}"))
                    .collect::<Vec<_>>()
                    .join(",");
                findings.push(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "nanoscore_risk".into(),
                    rule_id: "L1-NANOSCORE-GBDT".into(),
                    severity: Severity::High,
                    score: res.global_score,
                    location: "nanoscore.ir".into(),
                    matched_sample: format!("score={}/100 ({})", res.global_score, res.model_version),
                    explanation: format!(
                        "White-box NanoScore GBDT fused multi-signal compiler/evasion features ({}/100 >= {})",
                        res.global_score, cfg.nanoscore.block_threshold
                    ),
                    token_trace: Some(format!("top_features=[{contrib_str}]")),
                });
            }
            Some(res)
        } else {
            None
        };

        // 5. Dual-Gate Score Aggregation & Action Selection (with per-route threshold support)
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
            is_scanner_or_suspect: scanner_or_suspect,
            canary_token: Some(fresh_token),
            deception_response: None,
            nanoscore: nanoscore_res,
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
