use crate::agent::AgentDefenseEngine;
use crate::alerts::{AlertDispatcher, AlertMessage};
use crate::config::{
    hash_password, is_loopback_ip, strip_host_port, verify_password, AlertConfig, ApiTokenConfig,
    AppConfig, CcRule, ConsoleSecurityConfig, CustomErrorPagesConfig, CustomRule, GlobalSsoConfig,
    GuardMode, IpFeedGroup, IpListEntry, Ja4BlacklistEntry, ModuleMode, PolicyModulesConfig,
    RouteConfig, RuleCondition, SslCertConfig, TamperBaseline,
};
use crate::deception::{is_recon_or_scanner_ua, CanarySigner, DeceptionResponse};
use crate::engine::inspect_web_request;
use crate::engine::response::{inspect_response_body, ResponseInspection};
use crate::ml::{extract_syntax_ir_features, FeatureVector, ModelStore, NanoScoreResult};
use crate::normalize::{inspect_protocol_and_extract, ip_matches_any_cidr, truncate};
use crate::proxy::gates::CcLimiter;
use crate::proxy::sni::DynamicCertResolver;
use crate::proxy::vip::{normalize_tamper_path, sha256_hex, WaitingRoomManager};
use crate::rules::{evaluate_web_rules, RuleStore};
use crate::schema::SchemaStore;
use crate::telemetry::{SavedReport, TelemetryStore};
use crate::types::{
    Action, Finding, InspectionDecision, Layer, RequestContext, SecurityEvent, Severity,
};
use anyhow::Result;
use chrono::Utc;
use parking_lot::RwLock;
use regex::Regex;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ListenerStatus {
    pub listen_addr: String,
    pub port: u16,
    pub is_default: bool,
    pub active: bool,
    pub site_names: Vec<String>,
    pub error: Option<String>,
}

pub struct NanoWafCore {
    pub config: RwLock<AppConfig>,
    pub config_path: RwLock<Option<PathBuf>>,
    pub rules: Arc<RuleStore>,
    pub schemas: Arc<SchemaStore>,
    pub model: Arc<ModelStore>,
    pub cert_resolver: Arc<DynamicCertResolver>,
    pub cc_limiter: CcLimiter,
    pub waiting_room: WaitingRoomManager,
    pub alerts: Arc<AlertDispatcher>,
    pub agent: AgentDefenseEngine,
    pub telemetry: TelemetryStore,
    pub listeners_notify: Arc<tokio::sync::Notify>,
    pub listener_statuses: RwLock<Vec<ListenerStatus>>,
    reports: RwLock<Vec<SavedReport>>,
    admin_password_hash: RwLock<String>,
    generated_admin_password: RwLock<Option<String>>,
    rr_counter: AtomicUsize,
}

impl NanoWafCore {
    pub fn new(config: AppConfig) -> Arc<Self> {
        Self::with_config_path(config, None)
    }

    pub fn with_config_path(mut config: AppConfig, config_path: Option<PathBuf>) -> Arc<Self> {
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

        let cert_resolver = DynamicCertResolver::new();
        let _ = cert_resolver.reload_from_config(
            config.server.tls_cert_path.as_deref(),
            config.server.tls_key_path.as_deref(),
            &config.certs,
        );

        let telemetry = TelemetryStore::new();
        telemetry.set_audit_log_path(config.server.audit_log_path.as_ref().map(PathBuf::from));

        let (pw_hash, gen_pw) = if let Ok(env_pw) = std::env::var("NANOWAF_ADMIN_PASSWORD") {
            if !env_pw.trim().is_empty() {
                (hash_password(env_pw.trim()), None)
            } else {
                let g = format!("nw-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
                (hash_password(&g), Some(g))
            }
        } else if let Some(ref existing) = config.server.admin_password_hash {
            if !existing.trim().is_empty() {
                (existing.clone(), None)
            } else {
                let g = format!("nw-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
                (hash_password(&g), Some(g))
            }
        } else {
            let g = format!("nw-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
            (hash_password(&g), Some(g))
        };

        Arc::new(Self {
            config: RwLock::new(config),
            config_path: RwLock::new(config_path),
            rules,
            schemas,
            model,
            cert_resolver,
            cc_limiter: CcLimiter::new(),
            waiting_room: WaitingRoomManager::new(),
            alerts: Arc::new(AlertDispatcher::new()),
            agent: AgentDefenseEngine::new(),
            telemetry,
            listeners_notify: Arc::new(tokio::sync::Notify::new()),
            listener_statuses: RwLock::new(Vec::new()),
            reports: RwLock::new(Vec::new()),
            admin_password_hash: RwLock::new(pw_hash),
            generated_admin_password: RwLock::new(gen_pw),
            rr_counter: AtomicUsize::new(0),
        })
    }

    pub fn notify_listeners_changed(&self) {
        self.listeners_notify.notify_one();
    }

    pub fn get_listener_statuses(&self) -> Vec<ListenerStatus> {
        let current = self.listener_statuses.read().clone();
        if !current.is_empty() {
            return current;
        }
        // Fallback before proxy starts: show desired listeners
        self.config
            .read()
            .desired_proxy_listeners()
            .into_iter()
            .map(|(listen_addr, port, is_default, site_names)| ListenerStatus {
                listen_addr,
                port,
                is_default,
                active: false,
                site_names,
                error: None,
            })
            .collect()
    }

    pub fn set_listener_statuses(&self, statuses: Vec<ListenerStatus>) {
        *self.listener_statuses.write() = statuses;
    }

    pub fn total_active_bans(&self) -> usize {
        self.agent.active_quarantine_count() + self.cc_limiter.active_ban_count()
    }

    pub fn generated_admin_password(&self) -> Option<String> {
        self.generated_admin_password.read().clone()
    }

    pub fn verify_admin_password(&self, plain: &str) -> bool {
        verify_password(plain, &self.admin_password_hash.read())
    }

    pub fn set_admin_password(&self, new_plain: &str) -> Result<()> {
        let hashed = hash_password(new_plain);
        *self.admin_password_hash.write() = hashed.clone();
        *self.generated_admin_password.write() = None;
        self.config.write().server.admin_password_hash = Some(hashed);
        self.persist_config()
    }

    pub fn persist_config(&self) -> Result<()> {
        let Some(path) = self.config_path.read().clone() else {
            return Ok(());
        };
        let cfg = self.config.read().clone();
        cfg.save_to_file(&path)
    }

    pub fn reload_certs(&self) -> Result<usize> {
        let cfg = self.config.read().clone();
        self.cert_resolver.reload_from_config(
            cfg.server.tls_cert_path.as_deref(),
            cfg.server.tls_key_path.as_deref(),
            &cfg.certs,
        )
    }

    pub fn pick_upstream(&self, route: &RouteConfig) -> String {
        if route.upstreams.len() > 1 {
            let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % route.upstreams.len();
            route.upstreams[idx].clone()
        } else if !route.upstreams.is_empty() {
            route.upstreams[0].clone()
        } else {
            route.upstream.clone()
        }
    }

    /// Extract the 36-dimensional strictly domain-agnostic Compiler Syntax IR vector for offline GBDT training/evaluation.
    pub fn extract_ir_features(&self, req: &RequestContext) -> FeatureVector {
        let cfg = self.config.read().clone();
        let bundle = self.rules.snapshot();
        let route_policy = cfg
            .match_route_with_host(req.header("host"), &req.path)
            .policy
            .clone();
        let (mut findings, extraction) = inspect_protocol_and_extract(req, &cfg.server, true);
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
        let _ = self.persist_config();
    }

    pub fn notify_alert(&self, msg: AlertMessage) {
        let alert_cfg = self.config.read().alerts.clone();
        self.alerts.notify_async(alert_cfg, msg);
    }

    pub fn list_reports(&self) -> Vec<SavedReport> {
        self.reports.read().clone()
    }

    pub fn generate_report(
        &self,
        name: String,
        site_filter: Option<String>,
        window_mins: usize,
    ) -> SavedReport {
        let report = self.telemetry.build_report(name, site_filter, window_mins);
        let mut list = self.reports.write();
        list.insert(0, report.clone());
        if list.len() > 50 {
            list.truncate(50);
        }
        report
    }

    pub fn get_report(&self, id: &str) -> Option<SavedReport> {
        self.reports.read().iter().find(|r| r.id == id).cloned()
    }

    pub fn delete_report(&self, id: &str) -> bool {
        let mut list = self.reports.write();
        let before = list.len();
        list.retain(|r| r.id != id);
        list.len() < before
    }

    pub fn update_sso(&self, mut sso: GlobalSsoConfig) {
        {
            let mut cfg = self.config.write();
            let existing = cfg.sso.users.clone();
            for u in &mut sso.users {
                if u.password_hash.is_empty() {
                    if let Some(prev) = existing.iter().find(|p| p.username == u.username) {
                        u.password_hash = prev.password_hash.clone();
                    }
                } else if !u.password_hash.starts_with("sha256$") {
                    u.password_hash = hash_password(&u.password_hash);
                }
            }
            cfg.sso = sso;
        }
        let _ = self.persist_config();
    }

    pub fn update_alerts(&self, alerts: AlertConfig) {
        self.config.write().alerts = alerts;
        let _ = self.persist_config();
    }

    pub fn update_error_pages(&self, pages: CustomErrorPagesConfig) {
        self.config.write().error_pages = pages;
        let _ = self.persist_config();
    }

    pub fn update_console_security(&self, sec: ConsoleSecurityConfig) {
        self.config.write().console_security = sec;
        let _ = self.persist_config();
    }

    pub fn upsert_ja4_entry(&self, mut entry: Ja4BlacklistEntry) -> Ja4BlacklistEntry {
        if entry.id.trim().is_empty() {
            entry.id = format!("ja4-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        if entry.created_at.trim().is_empty() {
            entry.created_at = Utc::now().to_rfc3339();
        }
        entry.ja4 = entry.ja4.trim().to_ascii_lowercase();
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.ja4_blacklist.iter().position(|e| e.id == entry.id) {
                cfg.ja4_blacklist[pos] = entry.clone();
            } else {
                cfg.ja4_blacklist.push(entry.clone());
            }
        }
        let _ = self.persist_config();
        entry
    }

    pub fn toggle_ja4_entry(&self, id: &str, enabled: bool) -> bool {
        let updated = {
            let mut cfg = self.config.write();
            if let Some(e) = cfg.ja4_blacklist.iter_mut().find(|e| e.id == id) {
                e.enabled = enabled;
                true
            } else {
                false
            }
        };
        if updated {
            let _ = self.persist_config();
        }
        updated
    }

    pub fn delete_ja4_entry(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.ja4_blacklist.len();
            cfg.ja4_blacklist.retain(|e| e.id != id);
            cfg.ja4_blacklist.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn upsert_ip_group(&self, mut group: IpFeedGroup) -> IpFeedGroup {
        if group.id.trim().is_empty() {
            group.id = format!("ipg-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        group.updated_at = Utc::now().to_rfc3339();
        group.cidrs = group
            .cidrs
            .into_iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty() && !c.starts_with('#'))
            .collect();
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.ip_groups.iter().position(|g| g.id == group.id) {
                cfg.ip_groups[pos] = group.clone();
            } else {
                cfg.ip_groups.push(group.clone());
            }
        }
        let _ = self.persist_config();
        group
    }

    pub fn delete_ip_group(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.ip_groups.len();
            cfg.ip_groups.retain(|g| g.id != id);
            cfg.ip_groups.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn create_api_token(&self, name: String) -> (String, ApiTokenConfig) {
        let raw_token = format!(
            "nw_api_{}{}",
            uuid::Uuid::new_v4().simple(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let prefix = format!("{}...", &raw_token[..14]);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let entry = ApiTokenConfig {
            id: format!("tok-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
            name: if name.trim().is_empty() {
                "API Token".to_string()
            } else {
                name.trim().to_string()
            },
            prefix,
            token_hash,
            enabled: true,
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
        };
        self.config.write().api_tokens.push(entry.clone());
        let _ = self.persist_config();
        (raw_token, entry)
    }

    pub fn verify_api_token(&self, raw: &str) -> bool {
        let hash = sha256_hex(raw.trim().as_bytes());
        let mut matched_id: Option<String> = None;
        {
            let cfg = self.config.read();
            for tok in &cfg.api_tokens {
                if tok.enabled && crate::config::constant_time_eq(tok.token_hash.as_bytes(), hash.as_bytes()) {
                    matched_id = Some(tok.id.clone());
                    break;
                }
            }
        }
        if let Some(id) = matched_id {
            let mut cfg = self.config.write();
            if let Some(tok) = cfg.api_tokens.iter_mut().find(|t| t.id == id) {
                tok.last_used_at = Some(Utc::now().to_rfc3339());
            }
            return true;
        }
        false
    }

    pub fn delete_api_token(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.api_tokens.len();
            cfg.api_tokens.retain(|t| t.id != id);
            cfg.api_tokens.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn upsert_tamper_baseline(&self, site_id: &str, mut baseline: TamperBaseline) -> bool {
        baseline.path = normalize_tamper_path(&baseline.path);
        baseline.updated_at = Utc::now().to_rfc3339();
        let updated = {
            let mut cfg = self.config.write();
            if let Some(site) = cfg.routes.iter_mut().find(|r| r.id == site_id) {
                if !site
                    .tamper
                    .paths
                    .iter()
                    .any(|p| normalize_tamper_path(p) == baseline.path)
                {
                    site.tamper.paths.push(baseline.path.clone());
                }
                if let Some(pos) = site
                    .tamper
                    .baselines
                    .iter()
                    .position(|b| normalize_tamper_path(&b.path) == baseline.path)
                {
                    site.tamper.baselines[pos] = baseline;
                } else {
                    site.tamper.baselines.push(baseline);
                }
                true
            } else {
                false
            }
        };
        if updated {
            let _ = self.persist_config();
        }
        updated
    }

    pub fn delete_tamper_baseline(&self, site_id: &str, path: &str) -> bool {
        let norm = normalize_tamper_path(path);
        let updated = {
            let mut cfg = self.config.write();
            if let Some(site) = cfg.routes.iter_mut().find(|r| r.id == site_id) {
                let before = site.tamper.baselines.len();
                site.tamper
                    .baselines
                    .retain(|b| normalize_tamper_path(&b.path) != norm);
                site.tamper.baselines.len() < before
            } else {
                false
            }
        };
        if updated {
            let _ = self.persist_config();
        }
        updated
    }

    pub fn create_site(&self, mut site: RouteConfig) -> std::result::Result<RouteConfig, String> {
        site.id = site.id.trim().to_string();
        normalize_route_upstreams(&mut site);
        {
            let mut cfg = self.config.write();
            if site.id.is_empty() {
                site.id = generate_unique_site_id(&cfg.routes);
            } else if cfg.routes.iter().any(|r| r.id == site.id) {
                return Err(format!(
                    "Site with id `{}` already exists; use PUT /api/sites/{} to update",
                    site.id, site.id
                ));
            }
            for u in &mut site.auth.users {
                if !u.password_hash.starts_with("sha256$") {
                    u.password_hash = hash_password(&u.password_hash);
                }
            }
            cfg.routes.push(site.clone());
        }
        let _ = self.persist_config();
        self.notify_listeners_changed();
        Ok(site)
    }

    pub fn upsert_site(&self, mut site: RouteConfig) -> RouteConfig {
        site.id = site.id.trim().to_string();
        normalize_route_upstreams(&mut site);
        {
            let mut cfg = self.config.write();
            if site.id.is_empty() {
                site.id = generate_unique_site_id(&cfg.routes);
            }
            if let Some(pos) = cfg.routes.iter().position(|r| r.id == site.id) {
                // Preserve existing password hashes if client sent empty placeholder for unchanged user
                let existing_users = cfg.routes[pos].auth.users.clone();
                for u in &mut site.auth.users {
                    if u.password_hash.is_empty() {
                        if let Some(prev) = existing_users.iter().find(|p| p.username == u.username)
                        {
                            u.password_hash = prev.password_hash.clone();
                        }
                    } else if !u.password_hash.starts_with("sha256$") {
                        u.password_hash = hash_password(&u.password_hash);
                    }
                }
                cfg.routes[pos] = site.clone();
            } else {
                for u in &mut site.auth.users {
                    if !u.password_hash.starts_with("sha256$") {
                        u.password_hash = hash_password(&u.password_hash);
                    }
                }
                cfg.routes.push(site.clone());
            }
        }
        let _ = self.persist_config();
        self.notify_listeners_changed();
        site
    }

    pub fn delete_site(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            if cfg.routes.len() <= 1 {
                return false;
            }
            let before = cfg.routes.len();
            cfg.routes.retain(|r| r.id != id && r.name != id);
            cfg.routes.len() < before
        };
        if deleted {
            let _ = self.persist_config();
            self.notify_listeners_changed();
        }
        deleted
    }

    pub fn add_cert(&self, cert: SslCertConfig) {
        {
            let mut cfg = self.config.write();
            cfg.certs.retain(|c| c.id != cert.id);
            cfg.certs.push(cert);
        }
        let _ = self.reload_certs();
        let _ = self.persist_config();
    }

    pub fn delete_cert(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.certs.len();
            cfg.certs.retain(|c| c.id != id);
            for r in &mut cfg.routes {
                if r.cert_id.as_deref() == Some(id) {
                    r.cert_id = None;
                }
            }
            cfg.certs.len() < before
        };
        if deleted {
            let _ = self.reload_certs();
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn add_custom_rule(&self, mut rule: CustomRule) {
        if rule.id.trim().is_empty() {
            rule.id = format!("rule-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.custom_rules.iter().position(|r| r.id == rule.id) {
                cfg.custom_rules[pos] = rule;
            } else {
                cfg.custom_rules.push(rule);
            }
        }
        let _ = self.persist_config();
    }

    pub fn toggle_custom_rule(&self, id: &str, enabled: bool) -> bool {
        let found = {
            let mut cfg = self.config.write();
            if let Some(r) = cfg.custom_rules.iter_mut().find(|r| r.id == id) {
                r.enabled = enabled;
                true
            } else {
                false
            }
        };
        if found {
            let _ = self.persist_config();
        }
        found
    }

    pub fn delete_custom_rule(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.custom_rules.len();
            cfg.custom_rules.retain(|r| r.id != id);
            cfg.custom_rules.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn upsert_ip_entry(&self, mut entry: IpListEntry) -> IpListEntry {
        if entry.id.trim().is_empty() {
            entry.id = format!("ip-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        if entry.created_at.trim().is_empty() {
            entry.created_at = Utc::now().to_rfc3339();
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg
                .ip_lists
                .iter()
                .position(|e| e.id == entry.id || (e.cidr == entry.cidr && e.list_type == entry.list_type))
            {
                cfg.ip_lists[pos] = entry.clone();
            } else {
                cfg.ip_lists.push(entry.clone());
            }
            sync_legacy_ip_lists(&mut cfg);
        }
        let _ = self.persist_config();
        entry
    }

    pub fn delete_ip_entry(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.ip_lists.len();
            cfg.ip_lists.retain(|e| e.id != id && e.cidr != id);
            let changed = cfg.ip_lists.len() < before;
            if changed {
                sync_legacy_ip_lists(&mut cfg);
            }
            changed
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn upsert_cc_rule(&self, mut rule: CcRule) -> CcRule {
        if rule.id.trim().is_empty() {
            rule.id = format!("cc-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        if rule.path_prefix.trim().is_empty() {
            rule.path_prefix = "/".to_string();
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.cc_rules.iter().position(|r| r.id == rule.id) {
                cfg.cc_rules[pos] = rule.clone();
            } else {
                cfg.cc_rules.push(rule.clone());
            }
        }
        let _ = self.persist_config();
        rule
    }

    pub fn delete_cc_rule(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.cc_rules.len();
            cfg.cc_rules.retain(|r| r.id != id);
            cfg.cc_rules.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn set_policy_modules(&self, modules: PolicyModulesConfig) {
        {
            let mut cfg = self.config.write();
            cfg.l1_web.sqli = modules.sqli != ModuleMode::Disable;
            cfg.l1_web.xss = modules.xss != ModuleMode::Disable;
            cfg.l1_web.rce = modules.rce != ModuleMode::Disable;
            cfg.l1_web.path_traversal = modules.path_traversal != ModuleMode::Disable;
            cfg.l1_web.ssti = modules.ssti != ModuleMode::Disable;
            cfg.l1_web.ssrf = modules.ssrf != ModuleMode::Disable;
            cfg.response_guard.enabled = modules.response_dlp != ModuleMode::Disable;
            cfg.policy_modules = modules;
        }
        let _ = self.persist_config();
    }

    pub fn update_config<F: FnOnce(&mut AppConfig)>(&self, f: F) {
        let prev_listen = self.config.read().server.proxy_listen.clone();
        let next_listen = {
            let mut cfg = self.config.write();
            f(&mut cfg);
            self.telemetry
                .set_audit_log_path(cfg.server.audit_log_path.as_ref().map(PathBuf::from));
            cfg.server.proxy_listen.clone()
        };
        let _ = self.persist_config();
        if prev_listen != next_listen {
            self.notify_listeners_changed();
        }
    }

    /// Execute the full L0 -> Canary Cross-IP Binding -> Deception Traps/Sinkhole -> External Rules -> L1 -> L2 pipeline.
    pub fn inspect_request(&self, req: &RequestContext) -> InspectionDecision {
        let start = Instant::now();
        let cfg = self.config.read().clone();
        let bundle = self.rules.snapshot();
        let signer = CanarySigner::global();
        let is_loopback_exempt =
            cfg.l2_agent.exempt_loopback_auto_ban && is_loopback_ip(&req.client_ip);
        let allow_auto_ban = cfg.l2_agent.auto_ban_enabled && !is_loopback_exempt;
        let effective_sinkhole_enabled =
            allow_auto_ban && cfg.l2_agent.sinkhole_enabled && bundle.deception.sinkhole.enabled;
        let effective_sinkhole_secs = cfg
            .l2_agent
            .sinkhole_duration_secs
            .max(30);

        let canary_prefix = bundle.deception.sinkhole.effective_canary_prefix();
        let raw_canary = signer.extract_from_request_with_ts_and_prefix(req, &canary_prefix);
        // Any canary token issued before an explicit Unban/Clear — or carried by a loopback-exempt/auto-ban-disabled client —
        // must NEVER trigger re-banning; instead mark those cookie names for automatic browser cleanup (`Max-Age=0`).
        let canary_is_stale_or_ignored = match raw_canary {
            Some((eh, ts, _)) => {
                !allow_auto_ban || self.agent.is_canary_revoked(eh, &req.client_ip, ts)
            }
            None => false,
        };
        let clear_cookies: Vec<String> = if canary_is_stale_or_ignored {
            signer.find_stale_canary_cookie_names_with_prefix(req, &canary_prefix, |eh, ts| {
                !allow_auto_ban || self.agent.is_canary_revoked(eh, &req.client_ip, ts)
            })
        } else {
            Vec::new()
        };
        let canary_extract = if canary_is_stale_or_ignored {
            None
        } else {
            raw_canary.map(|(eh, _, tok)| (eh, tok))
        };

        let (client_id, entity_hash, canary_correlated) = self
            .agent
            .resolve_entity_with_canary_and_prefix(
                req,
                canary_extract.as_ref().map(|(h, _)| *h),
                &canary_prefix,
            );
        let fresh_token = signer.issue_with_prefix(entity_hash, &canary_prefix);

        let route = cfg
            .routes
            .iter()
            .find(|r| r.enabled && r.name == req.route_name)
            .unwrap_or_else(|| cfg.match_route_with_host(req.header("host"), &req.path))
            .clone();
        let route_policy = route.policy.clone();
        let eff_mode = route.mode.unwrap_or(cfg.server.mode);

        // -1. Fast IP / CIDR Allowlist & Denylist (< 1 μs)
        let allowlist = cfg.effective_allowlist();
        if !allowlist.is_empty() && ip_matches_any_cidr(&req.client_ip, &allowlist) {
            let latency_us = start.elapsed().as_micros() as u64;
            let mut decision =
                InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            decision.clear_cookies = clear_cookies;
            self.record_decision(req, &decision);
            return decision;
        }
        let denylist = cfg.effective_denylist();
        if !denylist.is_empty() && ip_matches_any_cidr(&req.client_ip, &denylist) {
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
                action: if eff_mode == GuardMode::Monitor {
                    Action::Monitor
                } else {
                    Action::Block
                },
                total_score: 100,
                tarpit_ms: 0,
                status_code: if eff_mode == GuardMode::Monitor {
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
                clear_cookies: Vec::new(),
            };
            self.record_decision(req, &decision);
            return decision;
        }

        // 0.0 Malicious JA4 TLS Fingerprint Blacklist
        if let Some(ref req_ja4) = req.ja4 {
            let req_ja4_l = req_ja4.trim().to_ascii_lowercase();
            if let Some(hit) = cfg.ja4_blacklist.iter().find(|entry| {
                entry.enabled
                    && !entry.ja4.trim().is_empty()
                    && (req_ja4_l == entry.ja4.to_ascii_lowercase()
                        || req_ja4_l.starts_with(&entry.ja4.to_ascii_lowercase()))
            }) {
                let act = match hit.action.to_ascii_lowercase().as_str() {
                    "challenge" => Action::Challenge,
                    "deceive" => Action::Deceive,
                    "monitor" => Action::Monitor,
                    _ => Action::Block,
                };
                let finding = Finding {
                    layer: Layer::L0Protocol,
                    category: "ja4_blacklist".into(),
                    rule_id: "L0-JA4-BLACKLIST".into(),
                    severity: Severity::High,
                    score: 92,
                    location: "tls.ja4".into(),
                    matched_sample: req_ja4.clone(),
                    explanation: format!("Matched JA4 fingerprint blacklist `{}` ({})", hit.id, hit.label),
                    token_trace: Some(format!("ja4={req_ja4}")),
                };
                let latency_us = start.elapsed().as_micros() as u64;
                let decision = InspectionDecision {
                    request_id: req.request_id.clone(),
                    action: act,
                    total_score: 92,
                    tarpit_ms: 0,
                    status_code: if act == Action::Monitor { 200 } else { 403 },
                    reason: format!("L0-JA4-BLACKLIST: {}", hit.label),
                    latency_us,
                    findings: vec![finding],
                    client_id: client_id.clone(),
                    agent_risk_score: 90,
                    is_scanner_or_suspect: true,
                    canary_token: Some(fresh_token.clone()),
                    deception_response: None,
                    nanoscore: None,
                    clear_cookies: Vec::new(),
                };
                self.record_decision(req, &decision);
                if act != Action::Monitor {
                    return decision;
                }
            }
        }

        // 0. Live runtime custom rules (API/config override)
        let (custom_allow, custom_findings, mut forced_action) =
            evaluate_custom_rules(req, &cfg.custom_rules);
        if custom_allow {
            let latency_us = start.elapsed().as_micros() as u64;
            let mut decision =
                InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            decision.clear_cookies = clear_cookies;
            self.record_decision(req, &decision);
            return decision;
        }

        // 1-2. Single-pass L0 Protocol Checks + Surface Extraction & Recursive Canonicalization DAG
        let check_protocol = cfg.policy_modules.protocol != ModuleMode::Disable;
        let (mut findings, extraction) =
            inspect_protocol_and_extract(req, &cfg.server, check_protocol);
        findings.extend(custom_findings);

        // 2.1 Stateless Canary Token cross-IP correlation -> immediately escalate into Silent Sinkhole!
        let mut scanner_or_suspect =
            is_recon_or_scanner_ua(req) || self.agent.is_suspect(&client_id) || canary_correlated;
        if canary_correlated && effective_sinkhole_enabled {
            let tok_sample = canary_extract
                .as_ref()
                .map(|(_, t)| t.clone())
                .unwrap_or_default();
            self.agent.enter_sinkhole(
                &client_id,
                effective_sinkhole_secs,
                format!("canary_token_replay({})", req.client_ip),
            );
            self.agent.bind_ip_alias(&req.client_ip, &client_id);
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
        if eff_mode == GuardMode::Deceive
            && route.deceive_enabled
            && matches!(
                cfg.policy_modules.anti_ai_scanner,
                ModuleMode::Default | ModuleMode::Strict
            )
            && findings.iter().all(|f| f.layer != Layer::L0Protocol)
        {
            if let Some(trap_resp) =
                bundle
                    .deception
                    .match_trap(req, &extraction.canonical_path, &fresh_token)
            {
                let trap_id = trap_resp.trap_id.clone();
                let trap_act = trap_resp.trap_action.to_ascii_lowercase();
                if trap_act == "sinkhole" && effective_sinkhole_enabled {
                    self.agent.enter_sinkhole(
                        &client_id,
                        effective_sinkhole_secs,
                        format!("trap_hit({trap_id})"),
                    );
                    self.agent.bind_ip_alias(&req.client_ip, &client_id);
                } else if trap_act == "quarantine" && allow_auto_ban {
                    self.agent.enter_quarantine(
                        &client_id,
                        cfg.l2_agent.quarantine_secs,
                        format!("trap_hit({trap_id})"),
                    );
                    self.agent.bind_ip_alias(&req.client_ip, &client_id);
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
                    clear_cookies,
                };
                self.record_decision(req, &decision);
                return decision;
            }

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
                    clear_cookies,
                };
                self.record_decision(req, &decision);
                return decision;
            }

            if effective_sinkhole_enabled {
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
                        clear_cookies,
                    };
                    self.record_decision(req, &decision);
                    return decision;
                }
            }
        }

        // 2.5 External hot-reloadable declarative rule packs (`rules/web_patches.toml` + custom `*.toml`)
        let (pack_allow, pack_findings, pack_forced) =
            evaluate_web_rules(&bundle, req, &extraction);
        if pack_allow {
            let latency_us = start.elapsed().as_micros() as u64;
            let mut decision =
                InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            decision.clear_cookies = clear_cookies;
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
        let mut eff_schema_cfg = cfg.schema.clone();
        if let Some(ov) = route.schema_enabled {
            eff_schema_cfg.enabled = ov;
        }
        let mut schema_eval = self.schemas.evaluate_request(
            req,
            &extraction,
            findings.is_empty(),
            &eff_schema_cfg,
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
        let mut eff_l2_cfg = cfg.l2_agent.clone();
        if cfg.policy_modules.anti_ai_scanner == ModuleMode::Disable {
            eff_l2_cfg.enabled = false;
        }
        let agent_input_findings: Vec<Finding> = findings
            .iter()
            .filter(|f| {
                !matches!(
                    module_mode_for_category(&f.category, &cfg.policy_modules),
                    ModuleMode::Disable | ModuleMode::Monitor
                )
            })
            .cloned()
            .collect();
        let agent_eval = self.agent.evaluate_with_id(
            client_id.clone(),
            req,
            &extraction,
            &agent_input_findings,
            &eff_l2_cfg,
            &bundle.agent_sigs,
        );
        findings.extend(agent_eval.findings);
        if agent_eval.agent_risk_score >= 25
            || agent_eval.quarantined
            || agent_eval.prefer_sinkhole_response
        {
            scanner_or_suspect = true;
        }
        if forced_action.is_none()
            && cfg.policy_modules.anti_ai_scanner != ModuleMode::Monitor
        {
            forced_action = agent_eval.forced_action;
        }

        // Apply SafeLine-style 4-tier per-module Strict / Default / Monitor / Disable adjustments
        let mut monitor_indices = apply_policy_module_modes(&mut findings, &cfg.policy_modules);
        if cfg.l2_agent.ai_crawler_action.eq_ignore_ascii_case("monitor") {
            for (idx, f) in findings.iter().enumerate() {
                if f.rule_id == "L2-AI-CRAWLER" {
                    monitor_indices.insert(idx);
                }
            }
        }
        let has_blocking_pre_nanoscore = findings
            .iter()
            .enumerate()
            .any(|(i, _)| !monitor_indices.contains(&i));
        let only_monitor_findings = !findings.is_empty() && !has_blocking_pre_nanoscore;

        // 4.5 Gen-3 Microsecond White-Box GBDT Contextual Scorer (`NanoScore`)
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
                && !only_monitor_findings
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

        // 5. Dual-Gate Score Aggregation & Action Selection (with per-route threshold & Monitor-tier support)
        let mut blocking_total_score: u32 = 0;
        let mut blocking_max_score: u32 = 0;
        let mut monitor_total_score: u32 = 0;
        let mut monitor_max_score: u32 = 0;
        let mut has_monitor_finding = false;

        for (idx, f) in findings.iter().enumerate() {
            if monitor_indices.contains(&idx) {
                has_monitor_finding = true;
                monitor_total_score = monitor_total_score.saturating_add(f.score).min(100);
                monitor_max_score = monitor_max_score.max(f.score);
            } else {
                blocking_total_score = blocking_total_score.saturating_add(f.score).min(100);
                blocking_max_score = blocking_max_score.max(f.score);
            }
        }

        let total_score: u32 = findings
            .iter()
            .map(|f| f.score)
            .fold(0u32, |acc, s| acc.saturating_add(s))
            .min(100);

        let threshold = route_policy
            .block_threshold
            .unwrap_or(cfg.l1_web.block_threshold);
        let anti_ai_monitor_only = cfg.policy_modules.anti_ai_scanner == ModuleMode::Monitor;
        let blocking_triggered = blocking_total_score >= threshold
            || blocking_max_score >= threshold
            || (agent_eval.quarantined && !anti_ai_monitor_only)
            || matches!(
                forced_action,
                Some(Action::Block | Action::Challenge | Action::Deceive | Action::Tarpit)
            );
        let monitor_only_triggered = !blocking_triggered
            && ((has_monitor_finding
                && (monitor_total_score >= threshold || monitor_max_score >= threshold))
                || forced_action == Some(Action::Monitor));

        let mut deception_response = None;
        let (action, status_code, tarpit_ms, reason) = if !blocking_triggered
            && !monitor_only_triggered
        {
            (Action::Allow, 200, 0, "clean".to_string())
        } else if monitor_only_triggered || eff_mode == GuardMode::Monitor {
            (Action::Monitor, 200, 0, summarize_findings(&findings))
        } else if let Some(forced) = forced_action {
            let code = match forced {
                Action::Deceive | Action::Tarpit => 429,
                Action::Block => 403,
                Action::Challenge => 403,
                _ => 200,
            };
            (
                forced,
                code,
                agent_eval.tarpit_ms,
                summarize_findings(&findings),
            )
        } else if eff_mode == GuardMode::Deceive
            && route.deceive_enabled
            && agent_eval.prefer_sinkhole_response
            && !anti_ai_monitor_only
        {
            let sink_resp = bundle
                .deception
                .build_sinkhole_response(req, &fresh_token, true);
            let st = sink_resp.status;
            let tp = agent_eval.tarpit_ms.max(sink_resp.tarpit_ms);
            deception_response = Some(sink_resp);
            (Action::Deceive, st, tp, summarize_findings(&findings))
        } else if eff_mode == GuardMode::Deceive
            && route.deceive_enabled
            && agent_eval.break_feedback_loop
        {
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
            } else if findings
                .iter()
                .any(|f| f.rule_id == "L0-CONTENT-ENCODING-UNSUPPORTED")
            {
                415
            } else if findings.iter().any(|f| {
                f.layer == Layer::L0Protocol
                    && (f.category == "http_smuggling" || f.category == "protocol_limit")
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
            deception_response,
            nanoscore: nanoscore_res,
            clear_cookies,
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
        let (cfg, dlp_mode) = {
            let guard = self.config.read();
            (guard.response_guard.clone(), guard.policy_modules.response_dlp)
        };
        let mut res = inspect_response_body(content_type, body_chunk, &cfg);
        if dlp_mode == ModuleMode::Monitor {
            res.should_block_leak = false;
        }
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
                host: req.header("host").unwrap_or("").to_string(),
                query: req.query.clone(),
                user_agent: req.header("user-agent").unwrap_or("").to_string(),
                referer: req.header("referer").unwrap_or("").to_string(),
                req_headers: req.headers.iter().take(40).cloned().collect(),
                req_body_preview: truncate(&req.body_str(), 4096),
                ja4: req.ja4.clone(),
                nanoscore: None,
                nanoscore_top: Vec::new(),
            });
        }
        res
    }

    pub fn record_gate_event(
        &self,
        req: &RequestContext,
        action: Action,
        status_code: u16,
        rule_id: &str,
        category: &str,
        explanation: String,
    ) {
        let finding = Finding {
            layer: Layer::L2AntiAgent,
            category: category.to_string(),
            rule_id: rule_id.to_string(),
            severity: Severity::High,
            score: 80,
            location: "edge.gate".into(),
            matched_sample: req.path.clone(),
            explanation,
            token_trace: None,
        };
        self.telemetry.record(SecurityEvent {
            timestamp: Utc::now().to_rfc3339(),
            request_id: req.request_id.clone(),
            client_ip: req.client_ip.clone(),
            client_id: req.client_ip.clone(),
            method: req.method.clone(),
            path: req.path.clone(),
            route_name: req.route_name.clone(),
            action,
            status_code,
            total_score: 80,
            agent_risk_score: 50,
            latency_us: 50,
            reason: format!("{rule_id}({category})"),
            findings: vec![finding],
            host: req.header("host").unwrap_or("").to_string(),
            query: req.query.clone(),
            user_agent: req.header("user-agent").unwrap_or("").to_string(),
            referer: req.header("referer").unwrap_or("").to_string(),
            req_headers: req.headers.iter().take(40).cloned().collect(),
            req_body_preview: truncate(&req.body_str(), 4096),
            ja4: req.ja4.clone(),
            nanoscore: None,
            nanoscore_top: Vec::new(),
        });
    }

    fn record_decision(&self, req: &RequestContext, d: &InspectionDecision) {
        let (ns_score, ns_top) = match &d.nanoscore {
            Some(ns) => (Some(ns.global_score), ns.top_contributors.clone()),
            None => (None, Vec::new()),
        };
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
            host: req.header("host").unwrap_or("").to_string(),
            query: req.query.clone(),
            user_agent: req.header("user-agent").unwrap_or("").to_string(),
            referer: req.header("referer").unwrap_or("").to_string(),
            req_headers: req.headers.iter().take(40).cloned().collect(),
            req_body_preview: truncate(&req.body_str(), 4096),
            ja4: req.ja4.clone(),
            nanoscore: ns_score,
            nanoscore_top: ns_top,
        });
    }
}

fn sync_legacy_ip_lists(cfg: &mut AppConfig) {
    cfg.server.ip_allowlist = cfg
        .ip_lists
        .iter()
        .filter(|e| e.enabled && e.list_type == "allow")
        .map(|e| e.cidr.clone())
        .collect();
    cfg.server.ip_denylist = cfg
        .ip_lists
        .iter()
        .filter(|e| e.enabled && e.list_type == "deny")
        .map(|e| e.cidr.clone())
        .collect();
}

fn module_mode_for_category(category: &str, pm: &PolicyModulesConfig) -> ModuleMode {
    match category {
        "sqli" => pm.sqli,
        "xss" => pm.xss,
        "rce" | "command_injection" | "code_injection" => pm.rce,
        "path_traversal" | "lfi" => pm.path_traversal,
        "ssti" | "el_injection" | "log4shell" => pm.ssti,
        "ssrf" => pm.ssrf,
        "xxe" => pm.xxe,
        "deserialization" => pm.deserialization,
        "graphql_abuse" => pm.graphql,
        "http_smuggling"
        | "protocol_limit"
        | "protocol_anomaly"
        | "json_dos"
        | "parser_differential"
        | "unicode_smuggling" => {
            pm.protocol
        }
        "response_dlp" | "info_leak" => pm.response_dlp,
        "ai_agent_loop"
        | "ai_mutation_loop"
        | "automation_agent"
        | "bot_scanner"
        | "ai_crawler"
        | "crawler_behavior"
        | "browser_automation"
        | "tls_ja4_spoof"
        | "header_incoherence"
        | "idor_enumeration"
        | "slow_idor_enum"
        | "probe_storm"
        | "honeypot_trap"
        | "agent_quarantine"
        | "zeroday_param_anomaly"
        | "deception_trap"
        | "canary_correlation"
        | "silent_sinkhole"
        | "rate_abuse" => pm.anti_ai_scanner,
        _ => ModuleMode::Default,
    }
}

/// Applies 4-tier module modes (`Strict`, `Default`, `Monitor`, `Disable`) to `findings`,
/// returning the set of indices in the retained `findings` slice that belong to `Monitor`-mode modules.
fn apply_policy_module_modes(
    findings: &mut Vec<Finding>,
    pm: &PolicyModulesConfig,
) -> std::collections::HashSet<usize> {
    findings.retain_mut(|f| match module_mode_for_category(&f.category, pm) {
        ModuleMode::Disable => false,
        ModuleMode::Strict => {
            f.score = f.score.saturating_add(20).min(100);
            true
        }
        ModuleMode::Default | ModuleMode::Monitor => true,
    });

    findings
        .iter()
        .enumerate()
        .filter_map(|(idx, f)| {
            (module_mode_for_category(&f.category, pm) == ModuleMode::Monitor).then_some(idx)
        })
        .collect()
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

fn eval_single_condition(req: &RequestContext, cond: &RuleCondition) -> (bool, String) {
    let body_cow = req.body_str();
    let host_clean = req.header("host").map(strip_host_port).unwrap_or_default();
    let target_text: String = match cond.key.as_str() {
        "src_ip" => req.client_ip.clone(),
        "host" => host_clean,
        "path" | "uri" => req.path.clone(),
        "query" => req.query.clone(),
        "method" => req.method.clone(),
        "user_agent" => req.header("user-agent").unwrap_or("").to_string(),
        "body" => body_cow.into_owned(),
        "header" => cond
            .header_name
            .as_deref()
            .and_then(|h| req.header(&h.to_ascii_lowercase()))
            .unwrap_or("")
            .to_string(),
        _ => format!("{} {}", req.raw_uri, body_cow),
    };

    let matched = match cond.op.as_str() {
        "eq" | "exact" => target_text.eq_ignore_ascii_case(&cond.value),
        "neq" => !target_text.eq_ignore_ascii_case(&cond.value),
        "prefix" => target_text
            .to_ascii_lowercase()
            .starts_with(&cond.value.to_ascii_lowercase()),
        "contains" | "has" | "match" => target_text
            .to_ascii_lowercase()
            .contains(&cond.value.to_ascii_lowercase()),
        "cidr" => ip_matches_any_cidr(&target_text, std::slice::from_ref(&cond.value)),
        "regex" | "re" => Regex::new(&cond.value)
            .map(|re| re.is_match(&target_text))
            .unwrap_or(false),
        _ => false,
    };
    (matched, target_text)
}

fn evaluate_custom_rules(
    req: &RequestContext,
    rules: &[CustomRule],
) -> (bool, Vec<Finding>, Option<Action>) {
    let mut findings = Vec::new();
    let mut forced_action: Option<Action> = None;

    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let (matched, sample, loc) = if !rule.conditions.is_empty() {
            let is_any = rule.match_mode.eq_ignore_ascii_case("any");
            let mut last_sample = String::new();
            let mut all_ok = true;
            let mut any_ok = false;
            for cond in &rule.conditions {
                let (ok, val) = eval_single_condition(req, cond);
                if ok {
                    any_ok = true;
                    last_sample = val;
                } else {
                    all_ok = false;
                }
            }
            let hit = if is_any { any_ok } else { all_ok };
            (hit, last_sample, "custom.multi".to_string())
        } else {
            if rule.pattern.is_empty() {
                continue;
            }
            let cond = RuleCondition {
                key: rule.target.clone(),
                op: rule.match_type.clone(),
                value: rule.pattern.clone(),
                header_name: rule.header_name.clone(),
            };
            let (ok, val) = eval_single_condition(req, &cond);
            (ok, val, format!("custom.{}", rule.target))
        };

        if matched {
            if rule.action.eq_ignore_ascii_case("allow") {
                return (true, Vec::new(), None);
            }
            let act = match rule.action.to_ascii_lowercase().as_str() {
                "monitor" => Action::Monitor,
                "deceive" => Action::Deceive,
                "challenge" => Action::Challenge,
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
                location: loc,
                matched_sample: truncate(&sample, 100),
                explanation: format!(
                    "Matched custom rule `{}`{}",
                    rule.name,
                    if rule.comment.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", rule.comment)
                    }
                ),
                token_trace: None,
            });
        }
    }

    (false, findings, forced_action)
}

fn normalize_route_upstreams(site: &mut RouteConfig) {
    if site.path_prefix.trim().is_empty() {
        site.path_prefix = "/".to_string();
    }
    site.upstreams.retain(|u| !u.trim().is_empty());
    if site.upstreams.is_empty() && !site.upstream.trim().is_empty() {
        site.upstreams.push(site.upstream.trim().to_string());
    } else if !site.upstreams.is_empty() {
        site.upstream = site.upstreams[0].clone();
    }
}

fn generate_unique_site_id(existing: &[RouteConfig]) -> String {
    loop {
        let candidate = format!("site-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        if !existing.iter().any(|r| r.id == candidate) {
            return candidate;
        }
    }
}
