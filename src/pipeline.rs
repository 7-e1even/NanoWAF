use crate::agent::AgentDefenseEngine;
use crate::alerts::{AlertDispatcher, AlertMessage};
use crate::cluster::ClusterRegistry;
use crate::config::{
    hash_password, is_loopback_ip, strip_host_port, verify_password, AlertConfig, ApiTokenConfig,
    AppConfig, CcRule, ConsoleSecurityConfig, CustomErrorPagesConfig, CustomRule,
    DnsProviderConfig, GlobalSsoConfig, GuardMode, IpFeedGroup, IpListEntry, Ja4BlacklistEntry,
    ModuleMode, PluginRegistryConfig, PolicyModulesConfig, ReportSchedule, RouteConfig,
    RuleCondition, RuleSubscription, SiteGroup, SslCertConfig, StorageConfig, StreamRouteConfig,
    TamperBaseline,
};
use crate::deception::{
    is_classic_fingerprint_scanner_ua, CanarySigner, DeceptionResponse,
};
use crate::engine::inspect_web_request;
use crate::engine::response::{inspect_response_body, ResponseInspection};
use crate::geo::{asn_matches, geo_matches, GeoStore};
use crate::mirror::UpstreamMirror;
use crate::ml::{extract_syntax_ir_features, FeatureVector, ModelStore, NanoScoreResult};
use crate::normalize::{
    inspect_protocol_and_extract, ip_matches_any_cidr, truncate, CompiledIpIndex,
};
use crate::plugins::{PluginStore, RemoteIndexFile};
use crate::proxy::acme::AcmeChallengeStore;
use crate::proxy::bot_verify::FriendlyBotVerifier;
use crate::proxy::gates::CcLimiter;
use crate::proxy::sni::DynamicCertResolver;
use crate::proxy::stream::StreamListenerStatus;
use crate::proxy::upstream::UpstreamManager;
use crate::proxy::vip::{normalize_tamper_path, sha256_hex, WaitingRoomManager};
use crate::rules::{evaluate_web_rules, RuleStore};
use crate::schema::SchemaStore;
use crate::storage::{
    now_unix_i64, AccessLogEntry, AuditLogEntry, ChallengeLogEntry, SqliteStorage, StorageBackend,
};
use crate::telemetry::{SavedReport, TelemetryStore};
use crate::types::{
    Action, Finding, InspectionDecision, Layer, RequestContext, SecurityEvent, Severity,
};
use crate::updater::UpgradeManager;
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
    /// Precompiled IPv4/IPv6 Radix Trie index for trusted_proxies, allowlist, denylist, and ip_groups.
    ip_index: RwLock<Arc<CompiledIpIndex>>,
    pub rules: Arc<RuleStore>,
    pub plugins: Arc<PluginStore>,
    pub schemas: Arc<SchemaStore>,
    pub model: Arc<ModelStore>,
    pub cert_resolver: Arc<DynamicCertResolver>,
    pub acme_challenges: Arc<AcmeChallengeStore>,
    pub geo: Arc<GeoStore>,
    pub upstreams: Arc<UpstreamManager>,
    pub cc_limiter: CcLimiter,
    pub bot_verifier: FriendlyBotVerifier,
    pub waiting_room: WaitingRoomManager,
    pub alerts: Arc<AlertDispatcher>,
    pub agent: AgentDefenseEngine,
    pub mirror: UpstreamMirror,
    pub telemetry: TelemetryStore,
    pub storage: Arc<dyn StorageBackend>,
    pub cluster: Arc<ClusterRegistry>,
    pub updater: Arc<UpgradeManager>,
    /// Last observed tampered response per `(site_id, normalized_path) -> (actual_sha256, body, observed_at)`
    pub tamper_last_observed: dashmap::DashMap<(String, String), (String, String, String)>,
    /// Per-IP brute-force tracking for edge Site Auth / LDAP login endpoints
    edge_login_attempts: dashmap::DashMap<String, (std::collections::VecDeque<Instant>, Option<Instant>)>,
    /// Per-IP brute-force tracking for `/_nanowaf/challenge/verify` anti-bot challenge submissions
    edge_challenge_attempts: dashmap::DashMap<String, (std::collections::VecDeque<Instant>, Option<Instant>)>,
    /// Single-use OAuth2/OIDC anti-CSRF state tokens for edge SSO (`state -> (provider_id, expires_at)`)
    edge_oauth_states: dashmap::DashMap<String, (String, Instant)>,
    pub listeners_notify: Arc<tokio::sync::Notify>,
    pub listener_statuses: RwLock<Vec<ListenerStatus>>,
    pub stream_listeners_notify: Arc<tokio::sync::Notify>,
    pub stream_listener_statuses: RwLock<Vec<StreamListenerStatus>>,
    pub tls_reload_notify: Arc<tokio::sync::Notify>,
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
        let rules = RuleStore::load(rules_dir.clone())
            .unwrap_or_else(|_| RuleStore::load(None).expect("embedded default rule packs valid"));
        let plugins = Arc::new(PluginStore::load(rules_dir.as_deref()));
        let installed_packs = plugins.installed_packs();
        if !installed_packs.is_empty() {
            let _ = rules.set_plugin_packs(installed_packs);
        }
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
        let geo = GeoStore::new();
        geo.load_from_paths(
            config.geo.city_db_path.as_deref(),
            config.geo.asn_db_path.as_deref(),
        );

        let env_db_path = std::env::var("NANOWAF_DB_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let use_file_db = config.storage.enabled
            && (env_db_path.is_some()
                || (config_path.is_some() && !config.storage.db_path.trim().is_empty()));
        let storage: Arc<dyn StorageBackend> = if use_file_db {
            let db_p = PathBuf::from(
                env_db_path.unwrap_or_else(|| config.storage.db_path.clone()),
            );
            match SqliteStorage::open_file(&db_p) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("Failed to open SQLite DB `{}` ({e}); falling back to in-memory SQLite", db_p.display());
                    SqliteStorage::open_in_memory().expect("in-memory sqlite")
                }
            }
        } else {
            SqliteStorage::open_in_memory().expect("in-memory sqlite")
        };

        let telemetry = TelemetryStore::new();
        telemetry.set_audit_log_path(config.server.audit_log_path.as_ref().map(PathBuf::from));
        telemetry.attach_storage(Arc::clone(&storage));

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

        // Seed default super_admin user into SQLite RBAC `users` table if absent
        if storage.get_user_by_username("admin").is_none() {
            let _ = storage.upsert_user(&crate::storage::ConsoleUserRecord {
                id: "user-admin".to_string(),
                username: "admin".to_string(),
                password_hash: pw_hash.clone(),
                role: "super_admin".to_string(),
                enabled: true,
                totp_secret: None,
                totp_enabled: false,
                must_change_password: false,
                created_at: Utc::now().to_rfc3339(),
                last_login_at: None,
            });
        }

        let ip_index = Arc::new(CompiledIpIndex::from_config(&config));
        Arc::new(Self {
            config: RwLock::new(config),
            config_path: RwLock::new(config_path),
            ip_index: RwLock::new(ip_index),
            rules,
            plugins,
            schemas,
            model,
            cert_resolver,
            acme_challenges: Arc::new(AcmeChallengeStore::new()),
            geo,
            upstreams: Arc::new(UpstreamManager::new()),
            cc_limiter: CcLimiter::new(),
            bot_verifier: FriendlyBotVerifier::new(),
            waiting_room: WaitingRoomManager::new(),
            alerts: Arc::new(AlertDispatcher::new()),
            agent: AgentDefenseEngine::new(),
            mirror: UpstreamMirror::new(),
            telemetry,
            storage,
            cluster: Arc::new(ClusterRegistry::new()),
            updater: Arc::new(UpgradeManager::new()),
            tamper_last_observed: dashmap::DashMap::new(),
            edge_login_attempts: dashmap::DashMap::new(),
            edge_challenge_attempts: dashmap::DashMap::new(),
            edge_oauth_states: dashmap::DashMap::new(),
            listeners_notify: Arc::new(tokio::sync::Notify::new()),
            listener_statuses: RwLock::new(Vec::new()),
            stream_listeners_notify: Arc::new(tokio::sync::Notify::new()),
            stream_listener_statuses: RwLock::new(Vec::new()),
            tls_reload_notify: Arc::new(tokio::sync::Notify::new()),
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

    pub fn notify_stream_listeners_changed(&self) {
        self.stream_listeners_notify.notify_one();
    }

    pub fn get_stream_listener_statuses(&self) -> Vec<StreamListenerStatus> {
        self.stream_listener_statuses.read().clone()
    }

    pub fn set_stream_listener_statuses(&self, statuses: Vec<StreamListenerStatus>) {
        *self.stream_listener_statuses.write() = statuses;
    }

    pub fn notify_tls_config_changed(&self) {
        self.tls_reload_notify.notify_one();
    }

    pub fn pick_upstream_candidates(&self, route: &RouteConfig, client_ip: &str) -> Vec<String> {
        self.upstreams.select_candidates(route, client_ip)
    }

    pub fn upsert_site_group(&self, mut group: SiteGroup) -> SiteGroup {
        if group.id.trim().is_empty() {
            group.id = format!("grp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        group.name = group.name.trim().to_string();
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.site_groups.iter().position(|g| g.id == group.id) {
                cfg.site_groups[pos] = group.clone();
            } else {
                cfg.site_groups.push(group.clone());
            }
            cfg.site_groups.sort_by_key(|g| g.sort_order);
        }
        let _ = self.persist_config();
        group
    }

    pub fn delete_site_group(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.site_groups.len();
            cfg.site_groups.retain(|g| g.id != id);
            for r in &mut cfg.routes {
                if r.group_id.as_deref() == Some(id) {
                    r.group_id = None;
                }
            }
            cfg.site_groups.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn upsert_stream_route(&self, mut route: StreamRouteConfig) -> StreamRouteConfig {
        if route.id.trim().is_empty() {
            route.id = format!("stream-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        route.name = route.name.trim().to_string();
        if route.name.is_empty() {
            route.name = format!("tcp-{}", route.listen_port);
        }
        route.upstreams = route
            .upstreams
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        route.connect_timeout_secs = route.connect_timeout_secs.clamp(1, 60);
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.stream_routes.iter().position(|s| s.id == route.id) {
                cfg.stream_routes[pos] = route.clone();
            } else {
                cfg.stream_routes.push(route.clone());
            }
        }
        let _ = self.persist_config();
        self.notify_stream_listeners_changed();
        route
    }

    pub fn delete_stream_route(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.stream_routes.len();
            cfg.stream_routes.retain(|s| s.id != id);
            cfg.stream_routes.len() < before
        };
        if deleted {
            let _ = self.persist_config();
            self.notify_stream_listeners_changed();
        }
        deleted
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

    pub fn current_admin_password_hash(&self) -> String {
        self.admin_password_hash.read().clone()
    }

    pub fn set_admin_password(&self, new_plain: &str) -> Result<()> {
        let hashed = hash_password(new_plain);
        *self.admin_password_hash.write() = hashed.clone();
        *self.generated_admin_password.write() = None;
        self.config.write().server.admin_password_hash = Some(hashed.clone());
        if let Some(mut admin_user) = self.storage.get_user_by_username("admin") {
            admin_user.password_hash = hashed;
            let _ = self.storage.upsert_user(&admin_user);
        }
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

    /// Rebuild and atomically swap the precompiled IPv4/IPv6 Radix Trie index from current config.
    pub fn refresh_ip_index(&self) {
        let cfg = self.config.read();
        let next = Arc::new(CompiledIpIndex::from_config(&cfg));
        *self.ip_index.write() = next;
    }

    /// Return the precompiled IPv4/IPv6 Radix Trie index matching `cfg` (O(1) hot path; transparently
    /// rebuilds if `core.config` was mutated out-of-band without calling `refresh_ip_index`).
    pub fn ip_index_for(&self, cfg: &AppConfig) -> Arc<CompiledIpIndex> {
        {
            let guard = self.ip_index.read();
            if guard.matches_config(cfg) {
                return Arc::clone(&guard);
            }
        }
        let next = Arc::new(CompiledIpIndex::from_config(cfg));
        *self.ip_index.write() = Arc::clone(&next);
        next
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
        let mut from_db = self.storage.list_reports();
        if !from_db.is_empty() {
            return from_db;
        }
        from_db.extend(self.reports.read().clone());
        from_db
    }

    pub fn generate_report(
        &self,
        name: String,
        site_filter: Option<String>,
        window_mins: usize,
    ) -> SavedReport {
        let report = self.telemetry.build_report(name, site_filter, window_mins);
        self.storage.save_report(report.clone());
        let mut list = self.reports.write();
        list.insert(0, report.clone());
        if list.len() > 50 {
            list.truncate(50);
        }
        report
    }

    pub fn get_report(&self, id: &str) -> Option<SavedReport> {
        if let Some(r) = self.reports.read().iter().find(|r| r.id == id).cloned() {
            return Some(r);
        }
        self.storage.get_report(id)
    }

    pub fn delete_report(&self, id: &str) -> bool {
        let mem_deleted = {
            let mut list = self.reports.write();
            let before = list.len();
            list.retain(|r| r.id != id);
            list.len() < before
        };
        let existed_in_db = self.storage.get_report(id).is_some();
        self.storage.delete_report(id);
        mem_deleted || existed_in_db
    }

    pub fn upsert_report_schedule(&self, mut sched: ReportSchedule) -> ReportSchedule {
        if sched.id.trim().is_empty() {
            sched.id = format!("rsched-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        sched.hour_utc = sched.hour_utc.min(23);
        if !matches!(sched.frequency.as_str(), "daily" | "weekly" | "monthly") {
            sched.frequency = "daily".to_string();
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.report_schedules.iter().position(|s| s.id == sched.id) {
                cfg.report_schedules[pos] = sched.clone();
            } else {
                cfg.report_schedules.push(sched.clone());
            }
        }
        let _ = self.persist_config();
        sched
    }

    pub fn delete_report_schedule(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.report_schedules.len();
            cfg.report_schedules.retain(|s| s.id != id);
            cfg.report_schedules.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn update_storage_config(&self, mut sc: StorageConfig) {
        sc.retention_days = sc.retention_days.clamp(1, 365);
        sc.access_log_retention_days = sc.access_log_retention_days.clamp(1, 90);
        sc.max_db_mb = sc.max_db_mb.clamp(64, 100_000);
        self.config.write().storage = sc;
        let _ = self.persist_config();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_access_log(
        &self,
        route: &RouteConfig,
        ctx: &RequestContext,
        status_code: u16,
        is_waf_response: bool,
        bytes_sent: u64,
        latency_ms: u64,
    ) {
        let cfg = self.config.read();
        let enabled = route
            .access_log_enabled
            .unwrap_or(cfg.storage.access_log_enabled);
        if !cfg.storage.enabled || !enabled {
            return;
        }
        drop(cfg);
        let g = self.geo.lookup(&ctx.client_ip);
        self.storage.enqueue_access_log(AccessLogEntry {
            id: 0,
            ts_unix: now_unix_i64(),
            timestamp: Utc::now().to_rfc3339(),
            request_id: ctx.request_id.clone(),
            client_ip: ctx.client_ip.clone(),
            country: g.country_code.or(g.country_name),
            asn: g.asn,
            method: ctx.method.clone(),
            host: ctx.header("host").unwrap_or("").to_string(),
            path: ctx.path.clone(),
            query: ctx.query.clone(),
            route_name: route.name.clone(),
            status_code,
            is_waf_response,
            bytes_sent,
            latency_ms,
            user_agent: ctx.header("user-agent").unwrap_or("").to_string(),
            referer: ctx.header("referer").unwrap_or("").to_string(),
            protocol: ctx.version.clone(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_challenge_log(
        &self,
        request_id: &str,
        kind: &str,
        client_ip: &str,
        route_name: &str,
        host: &str,
        path: &str,
        username: &str,
        outcome: &str,
        detail: String,
    ) {
        self.storage.enqueue_challenge_log(ChallengeLogEntry {
            id: 0,
            ts_unix: now_unix_i64(),
            timestamp: Utc::now().to_rfc3339(),
            request_id: request_id.to_string(),
            kind: kind.to_string(),
            client_ip: client_ip.to_string(),
            route_name: route_name.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            username: username.to_string(),
            outcome: outcome.to_string(),
            detail,
        });
    }

    pub fn record_audit_log(
        &self,
        actor: &str,
        actor_role: &str,
        client_ip: &str,
        action: &str,
        resource: &str,
        detail: String,
        status: &str,
    ) {
        self.storage.enqueue_audit_log(AuditLogEntry {
            id: 0,
            ts_unix: now_unix_i64(),
            timestamp: Utc::now().to_rfc3339(),
            actor: actor.to_string(),
            actor_role: actor_role.to_string(),
            client_ip: client_ip.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
            detail,
            status: status.to_string(),
        });
    }

    pub fn record_tamper_observed(
        &self,
        site_id: &str,
        path: &str,
        actual_sha256: String,
        body: String,
    ) {
        let norm = normalize_tamper_path(path);
        let preview = if body.len() > 256 * 1024 {
            body.chars().take(256 * 1024).collect()
        } else {
            body
        };
        self.tamper_last_observed.insert(
            (site_id.to_string(), norm),
            (actual_sha256, preview, Utc::now().to_rfc3339()),
        );
    }

    pub fn eval_rule_conditions(
        &self,
        req: &RequestContext,
        conditions: &[RuleCondition],
        match_mode: &str,
    ) -> bool {
        if conditions.is_empty() {
            return false;
        }
        let cfg = self.config.read().clone();
        let ip_index = self.ip_index_for(&cfg);
        let is_any = match_mode.eq_ignore_ascii_case("any");
        let mut all_ok = true;
        let mut any_ok = false;
        for c in conditions {
            let (ok, _) = eval_single_condition(req, c, &self.geo, &ip_index);
            if ok {
                any_ok = true;
            } else {
                all_ok = false;
            }
        }
        if is_any {
            any_ok
        } else {
            all_ok
        }
    }

    /// Spawn background retention cleanup and scheduled daily/weekly/monthly report generator.
    pub fn spawn_background_schedulers(self: &Arc<Self>) {
        let core = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            let mut ticks: u64 = 0;
            let mut tamper_last_poll: std::collections::HashMap<String, Instant> =
                std::collections::HashMap::new();
            loop {
                tick.tick().await;
                ticks += 1;

                // Periodic in-memory CC window/ban & FCrDNS cache pruning to keep RSS bounded during idle periods
                if ticks % 5 == 0 {
                    core.cc_limiter.prune_expired();
                    core.bot_verifier.prune_expired();
                }

                // Hourly retention cleanup
                if ticks % 60 == 1 {
                    let st = core.config.read().storage.clone();
                    if st.enabled {
                        core.storage
                            .cleanup_expired(st.retention_days, st.access_log_retention_days);
                    }
                }

                // Scheduled reports (daily / weekly / monthly)
                let now = Utc::now();
                let schedules = core.config.read().report_schedules.clone();
                let mut ran_ids = Vec::new();
                for s in schedules {
                    if !s.enabled {
                        continue;
                    }
                    use chrono::{Datelike, Timelike};
                    if now.hour() as u8 != s.hour_utc {
                        continue;
                    }
                    let due_period = match s.frequency.as_str() {
                        "weekly" => now.weekday() == chrono::Weekday::Mon,
                        "monthly" => now.day() == 1,
                        _ => true,
                    };
                    if !due_period {
                        continue;
                    }
                    let already_ran_today = s
                        .last_run_at
                        .as_deref()
                        .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
                        .map(|prev| prev.date_naive() == now.date_naive())
                        .unwrap_or(false);
                    if already_ran_today {
                        continue;
                    }
                    let win_mins = match s.frequency.as_str() {
                        "weekly" => 7 * 1440,
                        "monthly" => 30 * 1440,
                        _ => 1440,
                    };
                    let title = format!("{} ({})", s.name, now.format("%Y-%m-%d"));
                    let rpt = core.generate_report(title.clone(), s.site_filter.clone(), win_mins);
                    if s.notify_alerts {
                        core.notify_alert(AlertMessage {
                            category: "report".into(),
                            severity: "info".into(),
                            title: format!("Scheduled Report Ready · {title}"),
                            site: s.site_filter.clone().unwrap_or_else(|| "All Sites".into()),
                            client_ip: "system".into(),
                            path: format!("/api/reports/{}/export?format=html", rpt.id),
                            reason: "SCHEDULED-REPORT".into(),
                            details: format!(
                                "Total: {}, Blocked: {}, Deceived: {}, Attack IPs: {}",
                                rpt.total_requests,
                                rpt.blocked_total,
                                rpt.deceived_total,
                                rpt.attack_ips
                            ),
                        });
                    }
                    ran_ids.push(s.id);
                }
                if !ran_ids.is_empty() {
                    let ts = now.to_rfc3339();
                    {
                        let mut cfg = core.config.write();
                        for s in &mut cfg.report_schedules {
                            if ran_ids.contains(&s.id) {
                                s.last_run_at = Some(ts.clone());
                            }
                        }
                    }
                    let _ = core.persist_config();
                }

                // Periodic rule subscription sync
                let subs = core.config.read().rule_subscriptions.clone();
                for sub in subs {
                    if !sub.enabled || sub.url.trim().is_empty() {
                        continue;
                    }
                    let interval = sub.interval_mins.clamp(5, 10_080);
                    let due = match sub
                        .last_sync_at
                        .as_deref()
                        .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
                    {
                        None => true,
                        Some(prev) => (now - prev.with_timezone(&Utc)).num_minutes() >= interval as i64,
                    };
                    if due {
                        let _ = core.sync_rule_subscription(&sub.id).await;
                    }
                }

                // Active background Web Anti-Tamper polling for routes with `check_interval_secs > 0`
                let routes = core.config.read().routes.clone();
                let now_inst = Instant::now();
                for r in routes {
                    if !r.enabled
                        || !r.tamper.enabled
                        || r.tamper.check_interval_secs == 0
                        || r.tamper.baselines.is_empty()
                    {
                        continue;
                    }
                    let interval =
                        std::time::Duration::from_secs(r.tamper.check_interval_secs.clamp(30, 86_400));
                    let due = tamper_last_poll
                        .get(&r.id)
                        .map(|prev| now_inst.duration_since(*prev) >= interval)
                        .unwrap_or(true);
                    if !due {
                        continue;
                    }
                    tamper_last_poll.insert(r.id.clone(), now_inst);
                    let base_up = r.upstream.trim_end_matches('/').to_string();
                    if base_up.is_empty() {
                        continue;
                    }
                    for b in &r.tamper.baselines {
                        let p = normalize_tamper_path(&b.path);
                        let url = format!("{base_up}{p}");
                        if let Ok((st, _, body)) =
                            crate::admin::fetch_url_text(&url, 512 * 1024).await
                        {
                            if let crate::proxy::vip::TamperCheckResult::Tampered {
                                path: t_path,
                                expected_sha256,
                                actual_sha256,
                                ..
                            } = crate::proxy::vip::check_response_tamper(
                                &r.tamper,
                                &p,
                                st,
                                body.as_bytes(),
                            ) {
                                core.record_tamper_observed(
                                    &r.id,
                                    &t_path,
                                    actual_sha256.clone(),
                                    body,
                                );
                                core.notify_alert(AlertMessage {
                                    category: "tamper".into(),
                                    severity: "critical".into(),
                                    title: format!("Active tamper probe mismatch · {}", r.name),
                                    site: r.name.clone(),
                                    client_ip: "active-probe".into(),
                                    path: t_path.clone(),
                                    reason: "ACTIVE-TAMPER-PROBE".into(),
                                    details: format!(
                                        "Active integrity probe detected hash change on `{t_path}` ({}.. -> {}..)",
                                        &expected_sha256[..expected_sha256.len().min(12)],
                                        &actual_sha256[..actual_sha256.len().min(12)]
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        });
    }

    pub fn check_edge_login_lockout(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        if let Some(mut entry) = self.edge_login_attempts.get_mut(ip) {
            if let Some(until) = entry.1 {
                if now < until {
                    return Some(until.duration_since(now).as_secs().max(1));
                }
                entry.1 = None;
            }
        }
        None
    }

    pub fn record_edge_login_failure(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(300);
        let cutoff = now.checked_sub(window).unwrap_or(now);
        if self.edge_login_attempts.len() >= 10_000 && !self.edge_login_attempts.contains_key(ip) {
            self.edge_login_attempts.retain(|_, (fails, locked)| {
                locked.map(|u| now < u).unwrap_or(false)
                    || fails.back().map(|&ts| ts >= cutoff).unwrap_or(false)
            });
            // Hard bound fallback under distributed spoofed-IP brute-force flood
            if self.edge_login_attempts.len() >= 10_000 {
                let to_drop: Vec<String> = self
                    .edge_login_attempts
                    .iter()
                    .take(self.edge_login_attempts.len() - 8_000)
                    .map(|e| e.key().clone())
                    .collect();
                for k in to_drop {
                    self.edge_login_attempts.remove(&k);
                }
            }
        }
        let mut entry = self
            .edge_login_attempts
            .entry(ip.to_string())
            .or_insert_with(|| (std::collections::VecDeque::with_capacity(6), None));
        while let Some(&ts) = entry.0.front() {
            if ts < cutoff {
                entry.0.pop_front();
            } else {
                break;
            }
        }
        entry.0.push_back(now);
        if entry.0.len() >= 5 {
            let lock_secs = 60u64;
            entry.1 = Some(now + std::time::Duration::from_secs(lock_secs));
            entry.0.clear();
            return Some(lock_secs);
        }
        None
    }

    pub fn record_edge_login_success(&self, ip: &str) {
        self.edge_login_attempts.remove(ip);
    }

    pub fn check_edge_challenge_lockout(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        if let Some(mut entry) = self.edge_challenge_attempts.get_mut(ip) {
            if let Some(until) = entry.1 {
                if now < until {
                    return Some(until.duration_since(now).as_secs().max(1));
                }
                entry.1 = None;
            }
        }
        None
    }

    /// Record a failed `/_nanowaf/challenge/verify` attempt; after 15 failures in 5 minutes,
    /// temporarily lock out the client IP for 60s (429 + Retry-After) to prevent verification flooding.
    pub fn record_edge_challenge_failure(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let window = std::time::Duration::from_secs(300);
        let cutoff = now.checked_sub(window).unwrap_or(now);
        if self.edge_challenge_attempts.len() >= 20_000
            && !self.edge_challenge_attempts.contains_key(ip)
        {
            self.edge_challenge_attempts.retain(|_, (fails, locked)| {
                locked.map(|u| now < u).unwrap_or(false)
                    || fails.back().map(|&ts| ts >= cutoff).unwrap_or(false)
            });
            if self.edge_challenge_attempts.len() >= 20_000 {
                let to_drop: Vec<String> = self
                    .edge_challenge_attempts
                    .iter()
                    .take(self.edge_challenge_attempts.len() - 16_000)
                    .map(|e| e.key().clone())
                    .collect();
                for k in to_drop {
                    self.edge_challenge_attempts.remove(&k);
                }
            }
        }
        let mut entry = self
            .edge_challenge_attempts
            .entry(ip.to_string())
            .or_insert_with(|| (std::collections::VecDeque::with_capacity(16), None));
        while let Some(&ts) = entry.0.front() {
            if ts < cutoff {
                entry.0.pop_front();
            } else {
                break;
            }
        }
        entry.0.push_back(now);
        if entry.0.len() >= 15 {
            let lock_secs = 60u64;
            entry.1 = Some(now + std::time::Duration::from_secs(lock_secs));
            entry.0.clear();
            return Some(lock_secs);
        }
        None
    }

    pub fn record_edge_challenge_success(&self, ip: &str) {
        self.edge_challenge_attempts.remove(ip);
    }

    pub fn issue_edge_oauth_state(&self, provider_id: &str) -> String {
        let now = Instant::now();
        if self.edge_oauth_states.len() > 4096 {
            self.edge_oauth_states.retain(|_, (_, exp)| *exp > now);
            if self.edge_oauth_states.len() > 4096 {
                let to_drop: Vec<String> = self
                    .edge_oauth_states
                    .iter()
                    .take(self.edge_oauth_states.len() - 3072)
                    .map(|e| e.key().clone())
                    .collect();
                for k in to_drop {
                    self.edge_oauth_states.remove(&k);
                }
            }
        }
        let tok = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            &uuid::Uuid::new_v4().simple().to_string()[..16]
        );
        self.edge_oauth_states.insert(
            tok.clone(),
            (
                provider_id.to_string(),
                now + std::time::Duration::from_secs(300),
            ),
        );
        tok
    }

    pub fn consume_edge_oauth_state(&self, state: &str, provider_id: &str) -> bool {
        let Some((_, (pid, exp))) = self.edge_oauth_states.remove(state.trim()) else {
            return false;
        };
        Instant::now() <= exp && pid == provider_id
    }

    pub fn update_sso(&self, mut sso: GlobalSsoConfig) -> std::result::Result<(), String> {
        {
            let mut cfg = self.config.write();
            let existing_users = cfg.sso.users.clone();
            let existing_providers = cfg.sso.providers.clone();
            let existing_ext_users = cfg.sso.external_users.clone();

            sso.users.retain(|u| !u.username.trim().is_empty());
            for u in &mut sso.users {
                u.username = u.username.trim().to_string();
                if u.password_hash.trim().is_empty() {
                    if let Some(prev) = existing_users.iter().find(|p| p.username == u.username) {
                        u.password_hash = prev.password_hash.clone();
                    } else {
                        return Err(format!(
                            "Password is required for new SSO user `{}`",
                            u.username
                        ));
                    }
                } else if !u.password_hash.starts_with("sha256$") {
                    u.password_hash = hash_password(&u.password_hash);
                }
            }

            // Preserve redacted secrets on existing external providers
            for p in &mut sso.providers {
                if let Some(prev) = existing_providers.iter().find(|ep| ep.id == p.id) {
                    if p.client_secret == "••••••••" || p.client_secret.trim().is_empty() {
                        p.client_secret = prev.client_secret.clone();
                    }
                    if p.ldap_bind_password == "••••••••" || p.ldap_bind_password.trim().is_empty() {
                        p.ldap_bind_password = prev.ldap_bind_password.clone();
                    }
                }
            }

            // Preserve existing TOTP secrets on external users when redacted
            for eu in &mut sso.external_users {
                if eu.totp_secret.is_none() || eu.totp_secret.as_deref() == Some("••••••••") {
                    if let Some(prev) = existing_ext_users.iter().find(|x| {
                        (!eu.id.is_empty() && x.id == eu.id)
                            || (x.provider_id == eu.provider_id
                                && x.username.eq_ignore_ascii_case(&eu.username))
                    }) {
                        eu.totp_secret = prev.totp_secret.clone();
                    }
                }
            }

            cfg.sso = sso;
        }
        let _ = self.persist_config();
        Ok(())
    }

    pub fn update_alerts(&self, mut alerts: AlertConfig) {
        {
            let mut cfg = self.config.write();
            let existing = cfg.alerts.channels.clone();
            for ch in &mut alerts.channels {
                if let Some(prev) = existing.iter().find(|e| e.id == ch.id) {
                    if ch.secret.as_deref() == Some("••••••••") {
                        ch.secret = prev.secret.clone();
                    }
                    if ch.kind.eq_ignore_ascii_case("telegram") && ch.endpoint == "••••••••" {
                        ch.endpoint = prev.endpoint.clone();
                    }
                }
            }
            cfg.alerts = alerts;
        }
        let _ = self.persist_config();
    }

    pub fn update_error_pages(&self, pages: CustomErrorPagesConfig) {
        self.config.write().error_pages = pages;
        let _ = self.persist_config();
    }

    pub fn update_console_security(&self, mut sec: ConsoleSecurityConfig) {
        {
            let mut cfg = self.config.write();
            if sec.oidc_client_secret == "••••••••" || sec.oidc_client_secret.trim().is_empty() {
                sec.oidc_client_secret = cfg.console_security.oidc_client_secret.clone();
            }
            cfg.console_security = sec;
        }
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
        self.refresh_ip_index();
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
            self.refresh_ip_index();
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn create_api_token(&self, name: String) -> (String, ApiTokenConfig) {
        self.create_api_token_with_role(name, "admin".to_string())
    }

    pub fn create_api_token_with_role(
        &self,
        name: String,
        role: String,
    ) -> (String, ApiTokenConfig) {
        let raw_token = format!(
            "nw_api_{}{}",
            uuid::Uuid::new_v4().simple(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let prefix = format!("{}...", &raw_token[..14]);
        let token_hash = sha256_hex(raw_token.as_bytes());
        let norm_role = crate::admin::rbac::normalize_role(&role);
        let entry = ApiTokenConfig {
            id: format!("tok-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
            name: if name.trim().is_empty() {
                "API Token".to_string()
            } else {
                name.trim().to_string()
            },
            prefix,
            token_hash,
            role: norm_role,
            enabled: true,
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
        };
        self.config.write().api_tokens.push(entry.clone());
        let _ = self.persist_config();
        (raw_token, entry)
    }

    pub fn verify_api_token(&self, raw: &str) -> bool {
        self.verify_api_token_with_role(raw).is_some()
    }

    pub fn verify_api_token_with_role(&self, raw: &str) -> Option<(String, String)> {
        let hash = sha256_hex(raw.trim().as_bytes());
        let mut matched: Option<(String, String, String)> = None;
        {
            let cfg = self.config.read();
            for tok in &cfg.api_tokens {
                if tok.enabled
                    && crate::config::constant_time_eq(tok.token_hash.as_bytes(), hash.as_bytes())
                {
                    let role = if tok.role.trim().is_empty() {
                        "admin".to_string()
                    } else {
                        crate::admin::rbac::normalize_role(&tok.role)
                    };
                    matched = Some((tok.id.clone(), tok.name.clone(), role));
                    break;
                }
            }
        }
        if let Some((id, name, role)) = matched {
            let mut cfg = self.config.write();
            if let Some(tok) = cfg.api_tokens.iter_mut().find(|t| t.id == id) {
                tok.last_used_at = Some(Utc::now().to_rfc3339());
            }
            return Some((name, role));
        }
        None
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

    pub fn upsert_dns_provider(&self, mut prov: DnsProviderConfig) -> DnsProviderConfig {
        if prov.id.trim().is_empty() {
            prov.id = format!("dns-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        if prov.created_at.trim().is_empty() {
            prov.created_at = Utc::now().to_rfc3339();
        }
        prov.name = prov.name.trim().to_string();
        prov.provider = prov.provider.trim().to_ascii_lowercase();
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.dns_providers.iter().position(|p| p.id == prov.id) {
                // Preserve existing secrets if client submitted redacted empty strings
                let prev = cfg.dns_providers[pos].clone();
                if prov.api_token.trim().is_empty() {
                    prov.api_token = prev.api_token;
                }
                if prov.access_key_secret.trim().is_empty() {
                    prov.access_key_secret = prev.access_key_secret;
                }
                cfg.dns_providers[pos] = prov.clone();
            } else {
                cfg.dns_providers.push(prov.clone());
            }
        }
        let _ = self.persist_config();
        prov
    }

    pub fn delete_dns_provider(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.dns_providers.len();
            cfg.dns_providers.retain(|p| p.id != id);
            cfg.dns_providers.len() < before
        };
        if deleted {
            let _ = self.persist_config();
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
        if rule.author.trim().is_empty() {
            rule.author = "admin".to_string();
        }
        if rule.phase.trim().is_empty() {
            rule.phase = "request".to_string();
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.custom_rules.iter().position(|r| r.id == rule.id) {
                cfg.custom_rules[pos] = rule;
            } else {
                if rule.priority == 0 && !cfg.custom_rules.is_empty() {
                    let max_p = cfg
                        .custom_rules
                        .iter()
                        .map(|r| r.priority)
                        .max()
                        .unwrap_or(0);
                    rule.priority = max_p + 10;
                }
                cfg.custom_rules.push(rule);
            }
            cfg.custom_rules.sort_by_key(|r| r.priority);
        }
        let _ = self.persist_config();
    }

    pub fn reorder_custom_rules(&self, ordered_ids: &[String]) {
        {
            let mut cfg = self.config.write();
            let mut rank: std::collections::HashMap<&str, i32> = std::collections::HashMap::new();
            for (idx, id) in ordered_ids.iter().enumerate() {
                rank.insert(id.as_str(), (idx as i32 + 1) * 10);
            }
            let tail_base = (ordered_ids.len() as i32 + 1) * 10;
            for (idx, r) in cfg.custom_rules.iter_mut().enumerate() {
                if let Some(&p) = rank.get(r.id.as_str()) {
                    r.priority = p;
                } else {
                    r.priority = tail_base + (idx as i32 + 1) * 10;
                }
            }
            cfg.custom_rules.sort_by_key(|r| r.priority);
        }
        let _ = self.persist_config();
    }

    pub fn import_custom_rules(&self, rules: Vec<CustomRule>, replace: bool) -> usize {
        let mut count = 0usize;
        {
            let mut cfg = self.config.write();
            if replace {
                cfg.custom_rules.clear();
            }
            for mut r in rules {
                if r.id.trim().is_empty() {
                    r.id = format!("rule-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
                }
                if let Some(pos) = cfg.custom_rules.iter().position(|x| x.id == r.id) {
                    cfg.custom_rules[pos] = r;
                } else {
                    cfg.custom_rules.push(r);
                }
                count += 1;
            }
            cfg.custom_rules.sort_by_key(|r| r.priority);
        }
        let _ = self.persist_config();
        count
    }

    pub fn upsert_rule_subscription(&self, mut sub: RuleSubscription) -> RuleSubscription {
        if sub.id.trim().is_empty() {
            sub.id = format!("sub-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        sub.interval_mins = sub.interval_mins.clamp(5, 10_080);
        if !matches!(sub.kind.as_str(), "ip_group" | "ja4" | "web_rules") {
            sub.kind = "ip_group".to_string();
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.rule_subscriptions.iter().position(|s| s.id == sub.id) {
                cfg.rule_subscriptions[pos] = sub.clone();
            } else {
                cfg.rule_subscriptions.push(sub.clone());
            }
        }
        let _ = self.persist_config();
        sub
    }

    pub fn delete_rule_subscription(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.rule_subscriptions.len();
            cfg.rule_subscriptions.retain(|s| s.id != id);
            cfg.rule_subscriptions.len() < before
        };
        if deleted {
            let _ = self.persist_config();
        }
        deleted
    }

    pub fn sync_plugins_to_rules(&self) -> Result<crate::rules::RuleBundleSummary> {
        let packs = self.plugins.installed_packs();
        self.rules.set_plugin_packs(packs)
    }

    pub fn upsert_plugin_registry(&self, mut reg: PluginRegistryConfig) -> PluginRegistryConfig {
        if reg.id.trim().is_empty() {
            reg.id = format!("preg-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        }
        reg.name = reg.name.trim().to_string();
        reg.index_url = reg.index_url.trim().to_string();
        if reg.name.is_empty() {
            reg.name = reg.index_url.clone();
        }
        {
            let mut cfg = self.config.write();
            if let Some(pos) = cfg.plugin_registries.iter().position(|r| r.id == reg.id) {
                cfg.plugin_registries[pos] = reg.clone();
            } else {
                cfg.plugin_registries.push(reg.clone());
            }
        }
        let _ = self.persist_config();
        reg
    }

    pub fn delete_plugin_registry(&self, id: &str) -> bool {
        let deleted = {
            let mut cfg = self.config.write();
            let before = cfg.plugin_registries.len();
            cfg.plugin_registries.retain(|r| r.id != id);
            cfg.plugin_registries.len() < before
        };
        if deleted {
            self.plugins.remove_remote_cache(id);
            let _ = self.persist_config();
        }
        deleted
    }

    pub async fn sync_plugin_registry(&self, id: &str) -> Result<(PluginRegistryConfig, usize)> {
        let reg = {
            let cfg = self.config.read();
            cfg.plugin_registries
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("插件仓库源「{id}」不存在"))?
        };
        let now_str = Utc::now().to_rfc3339();
        let candidates = crate::plugins::github_raw_fallback_urls(&reg.index_url);
        let mut last_err: Option<String> = None;

        for candidate_url in &candidates {
            match crate::admin::fetch_url_text(candidate_url, 2 * 1024 * 1024).await {
                Ok((status, _, body)) if (200..300).contains(&status) => {
                    let parsed: RemoteIndexFile = serde_json::from_str(&body)
                        .map_err(|e| anyhow::anyhow!("仓库索引 index.json 解析失败: {e}"))?;
                    let count = self.plugins.store_remote_index(
                        &reg.id,
                        &reg.name,
                        candidate_url,
                        parsed,
                    );
                    let mut updated = reg;
                    updated.last_sync_at = Some(now_str);
                    updated.last_error = None;
                    updated.plugin_count = count;
                    let saved = self.upsert_plugin_registry(updated);
                    return Ok((saved, count));
                }
                Ok((status, _, _)) => {
                    last_err = Some(format!("远程索引返回 HTTP {status} ({candidate_url})"));
                }
                Err(e) => {
                    last_err = Some(format!("拉取失败: {e}"));
                }
            }
        }

        let msg = last_err.unwrap_or_else(|| "拉取远程索引失败".to_string());
        let mut updated = reg;
        updated.last_sync_at = Some(now_str);
        updated.last_error = Some(msg.clone());
        let _ = self.upsert_plugin_registry(updated);
        anyhow::bail!("{msg}");
    }

    pub async fn install_plugin_by_id(
        &self,
        id: &str,
    ) -> Result<(crate::plugins::PluginPack, crate::rules::RuleBundleSummary)> {
        let id = id.trim();
        if id.is_empty() {
            anyhow::bail!("规则包 ID 不能为空");
        }
        let (url, reg_name) = self
            .plugins
            .resolve_remote_download_url(id)
            .ok_or_else(|| {
                anyhow::anyhow!("未在已同步仓库中找到规则包「{id}」，请先从 GitHub 同步或直接导入 YAML")
            })?;
        let yaml = crate::admin::fetch_plugin_url_with_fallback(&url, 2 * 1024 * 1024).await?;
        let pack = self.plugins.install_from_yaml(&yaml, &reg_name)?;
        match self.sync_plugins_to_rules() {
            Ok(summary) => Ok((pack, summary)),
            Err(e) => {
                let _ = self.plugins.uninstall(&pack.id);
                anyhow::bail!("规则编译失败已回滚: {e}");
            }
        }
    }

    /// Sync enabled registries (if not yet cached) and install all `recommended: true` essential packs.
    pub async fn install_recommended_plugins(&self) -> (Vec<String>, Vec<String>) {
        let reg_ids: Vec<String> = self
            .config
            .read()
            .plugin_registries
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.id.clone())
            .collect();

        let mut errors = Vec::new();
        for rid in &reg_ids {
            if !self.plugins.has_remote_cache_for(rid) {
                if let Err(e) = self.sync_plugin_registry(rid).await {
                    errors.push(format!("{rid}: {e}"));
                }
            }
        }

        let to_install = self.plugins.recommended_uninstalled_ids();
        let mut installed = Vec::new();
        for pid in to_install {
            match self.install_plugin_by_id(&pid).await {
                Ok((pack, _)) => installed.push(pack.id),
                Err(e) => errors.push(format!("{pid}: {e}")),
            }
        }
        if !installed.is_empty() {
            self.plugins.mark_bootstrapped();
        }
        (installed, errors)
    }

    /// On first run (no `.bootstrapped` marker and no installed packs), asynchronously pull and
    /// install essential `recommended: true` packs from configured GitHub registries without blocking boot.
    pub fn spawn_plugin_bootstrap(self: &Arc<Self>) {
        if self.plugins.has_bootstrapped() || !self.plugins.installed_packs().is_empty() {
            return;
        }
        let has_enabled_reg = self
            .config
            .read()
            .plugin_registries
            .iter()
            .any(|r| r.enabled);
        if !has_enabled_reg {
            return;
        }
        let core = Arc::clone(self);
        tokio::spawn(async move {
            let (installed, errors) = core.install_recommended_plugins().await;
            if !installed.is_empty() {
                tracing::info!(
                    "Rule Hub bootstrap installed {} essential rule pack(s): {}",
                    installed.len(),
                    installed.join(", ")
                );
            } else if !errors.is_empty() {
                tracing::info!(
                    "Rule Hub bootstrap skipped (remote repo unreachable; sync manually or import YAML in Rule Hub): {}",
                    errors.join("; ")
                );
            }
        });
    }

    pub async fn sync_rule_subscription(&self, id: &str) -> Result<RuleSubscription> {
        let sub = {
            let cfg = self.config.read();
            cfg.rule_subscriptions
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("rule subscription `{id}` not found"))?
        };
        let fetch_res = crate::admin::fetch_url_text(&sub.url, 4 * 1024 * 1024).await;
        let now_str = Utc::now().to_rfc3339();
        match fetch_res {
            Ok((status, _, body)) if (200..300).contains(&status) => {
                let mut item_count = 0usize;
                match sub.kind.as_str() {
                    "ip_group" => {
                        let cidrs: Vec<String> = body
                            .lines()
                            .map(|l| l.split('#').next().unwrap_or("").trim())
                            .filter(|l| {
                                !l.is_empty()
                                    && (l.parse::<std::net::IpAddr>().is_ok()
                                        || l.split_once('/')
                                            .map(|(ip, p)| {
                                                ip.parse::<std::net::IpAddr>().is_ok()
                                                    && p.parse::<u8>().is_ok()
                                            })
                                            .unwrap_or(false))
                            })
                            .take(20_000)
                            .map(|s| s.to_string())
                            .collect();
                        item_count = cidrs.len();
                        self.upsert_ip_group(IpFeedGroup {
                            id: format!("sub-{}", sub.id),
                            name: format!("Sub: {}", sub.name),
                            list_type: "deny".to_string(),
                            source_url: Some(sub.url.clone()),
                            enabled: true,
                            updated_at: now_str.clone(),
                            comment: format!("Synced from subscription {}", sub.name),
                            cidrs,
                        });
                    }
                    "ja4" => {
                        for line in body.lines().take(2000) {
                            let clean = line.split('#').next().unwrap_or("").trim();
                            if clean.is_empty() {
                                continue;
                            }
                            let (fp, label) = clean
                                .split_once(',')
                                .map(|(a, b)| (a.trim(), b.trim()))
                                .unwrap_or((clean, sub.name.as_str()));
                            if fp.len() >= 10 {
                                self.upsert_ja4_entry(Ja4BlacklistEntry {
                                    id: format!("sub-{}-{}", sub.id, item_count),
                                    ja4: fp.to_string(),
                                    label: label.to_string(),
                                    action: "block".to_string(),
                                    enabled: true,
                                    created_at: now_str.clone(),
                                });
                                item_count += 1;
                            }
                        }
                    }
                    "web_rules" => {
                        if let Ok(rules) = serde_json::from_str::<Vec<CustomRule>>(&body) {
                            item_count = self.import_custom_rules(rules, false);
                        } else {
                            // Try TOML `{ custom_rules = [...] }`
                            #[derive(serde::Deserialize)]
                            struct TomlRules {
                                #[serde(default)]
                                custom_rules: Vec<CustomRule>,
                            }
                            if let Ok(parsed) = toml::from_str::<TomlRules>(&body) {
                                item_count = self.import_custom_rules(parsed.custom_rules, false);
                            }
                        }
                    }
                    _ => {}
                }
                let updated = {
                    let mut cfg = self.config.write();
                    if let Some(s) = cfg.rule_subscriptions.iter_mut().find(|s| s.id == id) {
                        s.last_sync_at = Some(now_str);
                        s.last_error = None;
                        s.item_count = item_count;
                        s.clone()
                    } else {
                        sub
                    }
                };
                let _ = self.persist_config();
                Ok(updated)
            }
            Ok((status, _, _)) => {
                let err_msg = format!("Remote subscription returned HTTP {status}");
                {
                    let mut cfg = self.config.write();
                    if let Some(s) = cfg.rule_subscriptions.iter_mut().find(|s| s.id == id) {
                        s.last_error = Some(err_msg.clone());
                    }
                }
                let _ = self.persist_config();
                Err(anyhow::anyhow!(err_msg))
            }
            Err(e) => {
                let err_msg = format!("Subscription fetch failed: {e}");
                {
                    let mut cfg = self.config.write();
                    if let Some(s) = cfg.rule_subscriptions.iter_mut().find(|s| s.id == id) {
                        s.last_error = Some(err_msg.clone());
                    }
                }
                let _ = self.persist_config();
                Err(anyhow::anyhow!(err_msg))
            }
        }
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
        self.refresh_ip_index();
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
            self.refresh_ip_index();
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
        let (prev_listen, prev_ssl_protos) = {
            let cfg = self.config.read();
            (cfg.server.proxy_listen.clone(), cfg.server.ssl_protocols.clone())
        };
        let (next_listen, next_ssl_protos) = {
            let mut cfg = self.config.write();
            f(&mut cfg);
            self.telemetry
                .set_audit_log_path(cfg.server.audit_log_path.as_ref().map(PathBuf::from));
            (cfg.server.proxy_listen.clone(), cfg.server.ssl_protocols.clone())
        };
        self.refresh_ip_index();
        let _ = self.persist_config();
        if prev_listen != next_listen {
            self.notify_listeners_changed();
        }
        if prev_ssl_protos != next_ssl_protos {
            self.notify_tls_config_changed();
        }
    }

    /// Execute the full L0 -> Canary Cross-IP Binding -> Deception Traps/Sinkhole -> External Rules -> L1 -> L2 pipeline.
    pub fn inspect_request(&self, req: &RequestContext) -> InspectionDecision {
        let start = Instant::now();
        let cfg_guard = self.config.read();
        let cfg: &AppConfig = &cfg_guard;
        let bundle = self.rules.snapshot();
        let signer = CanarySigner::global();
        let session_only = cfg.l2_agent.is_session_only_ban();
        let is_loopback_exempt =
            cfg.l2_agent.exempt_loopback_auto_ban && is_loopback_ip(&req.client_ip);
        let allow_auto_ban = cfg.l2_agent.auto_ban_enabled && !is_loopback_exempt;
        // In NAT-safe `session_only` mode, Sinkhole never bans an IP (only isolates the session/token/fingerprint),
        // so it can stay active even when `auto_ban_enabled = false`!
        let effective_sinkhole_enabled = (allow_auto_ban || (session_only && !is_loopback_exempt))
            && cfg.l2_agent.sinkhole_enabled
            && bundle.deception.sinkhole.enabled;
        let allow_canary_tracking = allow_auto_ban || effective_sinkhole_enabled;
        let effective_sinkhole_secs = cfg
            .l2_agent
            .sinkhole_duration_secs
            .max(30);

        let canary_prefix = bundle.deception.sinkhole.effective_canary_prefix();
        let stealth_canary = cfg.stealth.active_stealth_canary();
        let stealth_scanners_only = cfg.stealth.active_chaos_scanners_only();
        let stealth_mirror_sinkhole = cfg.stealth.active_mirror_sinkhole();
        let stealth_business_null = cfg.stealth.active_silent_business_null();
        let is_classic_scanner = is_classic_fingerprint_scanner_ua(req);

        let raw_canary =
            signer.extract_from_request_with_stealth(req, &canary_prefix, stealth_canary);
        // Any canary token issued before an explicit Unban/Clear — or carried when tracking is disabled/loopback-exempt —
        // must NEVER trigger re-banning; instead mark those cookie names for automatic browser cleanup (`Max-Age=0`).
        let canary_is_stale_or_ignored = match raw_canary {
            Some((eh, ts, _)) => {
                !allow_canary_tracking || self.agent.is_canary_revoked(eh, &req.client_ip, ts)
            }
            None => false,
        };
        let clear_cookies: Vec<String> = if canary_is_stale_or_ignored {
            signer.find_stale_canary_cookie_names_with_prefix(req, &canary_prefix, |eh, ts| {
                !allow_canary_tracking || self.agent.is_canary_revoked(eh, &req.client_ip, ts)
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
            .resolve_entity_with_options(
                req,
                canary_extract.as_ref().map(|(h, _)| *h),
                &canary_prefix,
                !session_only,
            );
        let (fresh_token, stealth_etag) = if stealth_canary {
            let (u, h) = signer.issue_stealth_pair(entity_hash);
            (u, Some(h))
        } else {
            (signer.issue_with_prefix(entity_hash, &canary_prefix), None)
        };

        let route = cfg
            .routes
            .iter()
            .find(|r| r.enabled && r.name == req.route_name)
            .unwrap_or_else(|| cfg.match_route_with_host(req.header("host"), &req.path));
        let route_policy = &route.policy;
        let eff_mode = route.mode.unwrap_or(cfg.server.mode);

        // -1. Fast IP / CIDR Allowlist & Denylist via compiled IPv4/IPv6 Radix Trie (O(32)/O(128))
        let ip_index = self.ip_index_for(&cfg);
        if !ip_index.allowlist.is_empty() && ip_index.allowlist.contains_str(&req.client_ip) {
            let latency_us = start.elapsed().as_micros() as u64;
            let mut decision =
                InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            decision.clear_cookies = clear_cookies;
            self.record_decision(req, &decision);
            return decision;
        }
        if !ip_index.denylist.is_empty() && ip_index.denylist.contains_str(&req.client_ip) {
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
                is_classic_scanner,
                canary_token: Some(fresh_token),
                stealth_etag: stealth_etag.clone(),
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
                    is_classic_scanner,
                    canary_token: Some(fresh_token.clone()),
                    stealth_etag: stealth_etag.clone(),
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

        // 0. Live runtime custom rules (API/config override, priority-ordered, Geo/ASN/JA4/IP-Group aware)
        let (custom_allow, custom_findings, mut forced_action) =
            evaluate_custom_rules(req, &cfg.custom_rules, &self.geo, &ip_index);
        if custom_allow {
            let latency_us = start.elapsed().as_micros() as u64;
            let mut decision =
                InspectionDecision::allow(req.request_id.clone(), client_id, latency_us);
            decision.clear_cookies = clear_cookies;
            self.record_decision(req, &decision);
            return decision;
        }

        // 1-2. Single-pass L0 Protocol Checks + Surface Extraction & Recursive Canonicalization DAG
        let eff_modules = route
            .policy_modules
            .as_ref()
            .unwrap_or(&cfg.policy_modules);
        let check_protocol = eff_modules.protocol != ModuleMode::Disable;
        let (mut findings, extraction) =
            inspect_protocol_and_extract(req, &cfg.server, check_protocol);
        findings.extend(custom_findings);

        // Optional CSRF Origin/Referer vs Host verification on cookie-bearing state-changing requests
        if eff_modules.csrf != ModuleMode::Disable
            && matches!(req.method.as_str(), "POST" | "PUT" | "DELETE" | "PATCH")
            && req.header("cookie").is_some()
        {
            let host_clean = req.header("host").map(strip_host_port).unwrap_or_default();
            let src_hdr = req.header("origin").or_else(|| req.header("referer"));
            if !host_clean.is_empty() {
                if let Some(src) = src_hdr {
                    if let Ok(src_uri) = src.parse::<http::Uri>() {
                        if let Some(src_host) = src_uri.host() {
                            if !src_host.eq_ignore_ascii_case(&host_clean) {
                                findings.push(Finding {
                                    layer: Layer::L1WebSemantic,
                                    category: "csrf".into(),
                                    rule_id: "L1-CSRF-ORIGIN-MISMATCH".into(),
                                    severity: Severity::High,
                                    score: 85,
                                    location: "header.origin".into(),
                                    matched_sample: truncate(src, 120),
                                    explanation: format!(
                                        "Cross-site state-changing request origin `{src_host}` does not match target host `{host_clean}`"
                                    ),
                                    token_trace: Some(format!("origin={src_host} host={host_clean}")),
                                });
                            }
                        }
                    }
                }
            }
        }

        // 2.1 Stateless Canary Token cross-IP correlation -> immediately escalate into Silent Sinkhole!
        let mut scanner_or_suspect = is_classic_scanner
            || crate::deception::is_headless_or_spoofed_ua(req)
            || self.agent.is_suspect(&client_id)
            || canary_correlated;
        if canary_correlated && effective_sinkhole_enabled {
            let tok_sample = canary_extract
                .as_ref()
                .map(|(_, t)| t.clone())
                .unwrap_or_default();
            self.agent.enter_sinkhole_scoped(
                &client_id,
                effective_sinkhole_secs,
                format!("canary_token_replay({})", req.client_ip),
                !session_only,
            );
            if !session_only {
                self.agent.bind_ip_alias(&req.client_ip, &client_id);
            }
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
            let mut next_tok = || {
                if stealth_canary {
                    signer.issue_stealth_uuid(entity_hash)
                } else {
                    fresh_token.clone()
                }
            };
            if let Some(trap_resp) = bundle.deception.match_trap_with_options(
                req,
                &extraction.canonical_path,
                &mut next_tok,
                stealth_scanners_only,
                is_classic_scanner,
            ) {
                let trap_id = trap_resp.trap_id.clone();
                let trap_act = trap_resp.trap_action.to_ascii_lowercase();
                if trap_act == "sinkhole" && effective_sinkhole_enabled {
                    self.agent.enter_sinkhole_scoped(
                        &client_id,
                        effective_sinkhole_secs,
                        format!("trap_hit({trap_id})"),
                        !session_only,
                    );
                    if !session_only {
                        self.agent.bind_ip_alias(&req.client_ip, &client_id);
                    }
                } else if trap_act == "quarantine" && allow_auto_ban {
                    self.agent.enter_quarantine_scoped(
                        &client_id,
                        cfg.l2_agent.quarantine_secs,
                        format!("trap_hit({trap_id})"),
                        !session_only,
                    );
                    if !session_only {
                        self.agent.bind_ip_alias(&req.client_ip, &client_id);
                    }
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
                    is_classic_scanner,
                    canary_token: Some(fresh_token),
                    stealth_etag,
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
                && if stealth_scanners_only {
                    is_classic_scanner
                } else {
                    scanner_or_suspect
                }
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
                    is_classic_scanner,
                    canary_token: Some(fresh_token),
                    stealth_etag,
                    deception_response: Some(fav_resp),
                    nanoscore: None,
                    clear_cookies,
                };
                self.record_decision(req, &decision);
                return decision;
            }

            if effective_sinkhole_enabled {
                if let Some((rem_secs, sink_reason)) = self.agent.is_sinkholed(&client_id) {
                    let sink_resp = if stealth_mirror_sinkhole && !is_classic_scanner {
                        let micro_items = self
                            .agent
                            .get_sinkhole_items(&client_id, &extraction.route_template);
                        let mut next_tok = || {
                            if stealth_canary {
                                signer.issue_stealth_uuid(entity_hash)
                            } else {
                                fresh_token.clone()
                            }
                        };
                        let has_injection_query = !req.query.is_empty() && {
                            let ql = req.query.to_ascii_lowercase();
                            ql.contains('\'')
                                || ql.contains("%27")
                                || ql.contains("union")
                                || ql.contains("select")
                                || ql.contains("sleep(")
                                || ql.contains("--")
                                || ql.contains("../")
                                || ql.contains("{{")
                                || ql.contains("${")
                        };
                        if stealth_business_null && has_injection_query {
                            self.mirror.build_business_null_response(
                                &route.name,
                                req,
                                &extraction.route_template,
                                &mut next_tok,
                                stealth_etag.as_deref(),
                            )
                        } else {
                            let (resp, created_item) =
                                self.mirror.build_isomorphic_sinkhole_response(
                                    &route.name,
                                    req,
                                    &extraction.route_template,
                                    &mut next_tok,
                                    stealth_etag.as_deref(),
                                    &micro_items,
                                    false,
                                    bundle.deception.sinkhole.context_drain_entries,
                                );
                            if let Some(item) = created_item {
                                self.agent.record_sinkhole_item(
                                    &client_id,
                                    &extraction.route_template,
                                    item,
                                );
                            }
                            resp
                        }
                    } else {
                        bundle.deception.build_sinkhole_response(
                            req,
                            &fresh_token,
                            !stealth_scanners_only || is_classic_scanner,
                        )
                    };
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
                        is_classic_scanner,
                        canary_token: Some(fresh_token),
                        stealth_etag,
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
            route_policy,
            &bundle.dictionaries,
        ));

        // 3.5 Positive Security Engine (OpenAPI 3.x Contract Enforcement + Quorum Type-Lattice Auto-Discovery)
        let eff_schema_cfg: std::borrow::Cow<'_, crate::config::SchemaConfig> =
            if let Some(ov) = route.schema_enabled {
                let mut sc = cfg.schema.clone();
                sc.enabled = ov;
                std::borrow::Cow::Owned(sc)
            } else {
                std::borrow::Cow::Borrowed(&cfg.schema)
            };
        let mut schema_eval = self.schemas.evaluate_request(
            req,
            &extraction,
            findings.is_empty(),
            eff_schema_cfg.as_ref(),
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
        let need_l2_override = eff_modules.anti_ai_scanner == ModuleMode::Disable
            || (stealth_scanners_only && !is_classic_scanner);
        let eff_l2_cfg: std::borrow::Cow<'_, crate::config::L2AgentConfig> = if need_l2_override {
            let mut l2 = cfg.l2_agent.clone();
            if eff_modules.anti_ai_scanner == ModuleMode::Disable {
                l2.enabled = false;
            }
            // In Stealth `chaos_scanners_only` mode, don't fire generic cross-stack `honeypot_paths`
            // (such as `/wp-login.php` or `/actuator/env`) for non-scanners so AI agents see authentic 404s.
            if stealth_scanners_only && !is_classic_scanner {
                l2.honeypot_paths.retain(|hp| {
                    let hp_l = hp.to_ascii_lowercase();
                    !matches!(
                        hp_l.as_str(),
                        "/wp-login.php" | "/actuator/env" | "/phpinfo.php" | "/druid/index.html"
                    )
                });
            }
            std::borrow::Cow::Owned(l2)
        } else {
            std::borrow::Cow::Borrowed(&cfg.l2_agent)
        };
        let agent_input_findings: Vec<Finding> = if findings.is_empty() {
            Vec::new()
        } else {
            findings
                .iter()
                .filter(|f| {
                    !matches!(
                        module_mode_for_category(&f.category, eff_modules),
                        ModuleMode::Disable | ModuleMode::Monitor
                    )
                })
                .cloned()
                .collect()
        };
        let agent_eval = self.agent.evaluate_with_id_and_opts(
            client_id.clone(),
            req,
            &extraction,
            &agent_input_findings,
            eff_l2_cfg.as_ref(),
            &bundle.agent_sigs,
            cfg.stealth.active_differential_probes(),
        );
        findings.extend(agent_eval.findings);
        if agent_eval.agent_risk_score >= 25
            || agent_eval.quarantined
            || agent_eval.prefer_sinkhole_response
        {
            scanner_or_suspect = true;
        }
        if forced_action.is_none()
            && eff_modules.anti_ai_scanner != ModuleMode::Monitor
        {
            forced_action = agent_eval.forced_action;
        }

        // Apply SafeLine-style 4-tier per-module Strict / Default / Monitor / Disable adjustments
        let mut monitor_indices = apply_policy_module_modes(&mut findings, eff_modules);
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

        let is_hard_l0_protocol = findings.iter().any(|f| {
            f.layer == Layer::L0Protocol
                && (matches!(
                    f.rule_id.as_str(),
                    "L0-BODY-SIZE" | "L0-DECOMPRESS-BOMB" | "L0-CONTENT-ENCODING-UNSUPPORTED" | "L0-PATH-DESYNC"
                ) || matches!(f.category.as_str(), "http_smuggling" | "protocol_limit"))
        });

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
            let triggered_diff_probe = findings
                .iter()
                .any(|f| f.rule_id == "L2-AI-DIFFERENTIAL-PROBE");
            if triggered_diff_probe && effective_sinkhole_enabled && stealth_mirror_sinkhole {
                self.agent.enter_sinkhole_scoped(
                    &agent_eval.client_id,
                    effective_sinkhole_secs,
                    "ai_differential_probe".into(),
                    !session_only,
                );
                if !session_only {
                    self.agent.bind_ip_alias(&req.client_ip, &agent_eval.client_id);
                }
            }
            let sink_resp = if stealth_mirror_sinkhole && !is_classic_scanner {
                let mut next_tok = || {
                    if stealth_canary {
                        signer.issue_stealth_uuid(entity_hash)
                    } else {
                        fresh_token.clone()
                    }
                };
                if triggered_diff_probe && stealth_business_null {
                    // Answer the triggering differential probe with silent business-null so the transition is seamless!
                    self.mirror.build_business_null_response(
                        &route.name,
                        req,
                        &extraction.route_template,
                        &mut next_tok,
                        stealth_etag.as_deref(),
                    )
                } else {
                    let micro_items = self
                        .agent
                        .get_sinkhole_items(&agent_eval.client_id, &extraction.route_template);
                    let (resp, created_item) = self.mirror.build_isomorphic_sinkhole_response(
                        &route.name,
                        req,
                        &extraction.route_template,
                        &mut next_tok,
                        stealth_etag.as_deref(),
                        &micro_items,
                        false,
                        bundle.deception.sinkhole.context_drain_entries,
                    );
                    if let Some(item) = created_item {
                        self.agent.record_sinkhole_item(
                            &agent_eval.client_id,
                            &extraction.route_template,
                            item,
                        );
                    }
                    resp
                }
            } else {
                bundle.deception.build_sinkhole_response(
                    req,
                    &fresh_token,
                    !stealth_scanners_only || is_classic_scanner,
                )
            };
            let st = sink_resp.status;
            let tp = if stealth_mirror_sinkhole && !is_classic_scanner {
                sink_resp.tarpit_ms
            } else {
                agent_eval.tarpit_ms.max(sink_resp.tarpit_ms)
            };
            deception_response = Some(sink_resp);
            (Action::Deceive, st, tp, summarize_findings(&findings))
        } else if eff_mode == GuardMode::Deceive
            && route.deceive_enabled
            && stealth_business_null
            && !is_hard_l0_protocol
            && !is_classic_scanner
        {
            // Stealth Silent Business-Null: answer L1/L2 attack probes with upstream-isomorphic empty 200 / 400 / 401 / 404
            // + natural skewed jitter so AI pentest agents observe zero WAF 403/429 feedback oracle!
            let mut next_tok = || {
                if stealth_canary {
                    signer.issue_stealth_uuid(entity_hash)
                } else {
                    fresh_token.clone()
                }
            };
            let null_resp = self.mirror.build_business_null_response(
                &route.name,
                req,
                &extraction.route_template,
                &mut next_tok,
                stealth_etag.as_deref(),
            );
            let st = null_resp.status;
            let tp = null_resp.tarpit_ms;
            deception_response = Some(null_resp);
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
            is_classic_scanner,
            canary_token: Some(fresh_token),
            stealth_etag,
            deception_response,
            nanoscore: nanoscore_res,
            clear_cookies,
        };

        self.record_decision(req, &decision);
        decision
    }

    /// Evaluate response-phase custom rules (`phase == "response"` or matching `resp_header`, `full_resp_headers`, `resp_body`, `status_code`).
    pub fn evaluate_response_custom_rules(
        &self,
        req: &RequestContext,
        status_code: u16,
        resp_headers: &http::HeaderMap,
        resp_body: &[u8],
    ) -> Option<(Action, Finding)> {
        let cfg = self.config.read().clone();
        let mut resp_rules: Vec<&CustomRule> = cfg
            .custom_rules
            .iter()
            .filter(|r| r.enabled && r.is_response_phase())
            .collect();
        if resp_rules.is_empty() {
            return None;
        }
        resp_rules.sort_by_key(|r| r.priority);
        let ip_index = self.ip_index_for(&cfg);

        let full_resp_hdrs = {
            let mut s = String::new();
            for (k, v) in resp_headers {
                s.push_str(k.as_str());
                s.push_str(": ");
                s.push_str(&String::from_utf8_lossy(v.as_bytes()));
                s.push('\n');
            }
            s
        };
        let resp_body_str = String::from_utf8_lossy(resp_body);

        for rule in resp_rules {
            let (matched, sample) = if !rule.conditions.is_empty() {
                let is_any = rule.match_mode.eq_ignore_ascii_case("any");
                let mut all_ok = true;
                let mut any_ok = false;
                let mut last_sample = String::new();
                for cond in &rule.conditions {
                    let (ok, val) = eval_response_or_req_condition(
                        req,
                        status_code,
                        resp_headers,
                        &full_resp_hdrs,
                        &resp_body_str,
                        cond,
                        &self.geo,
                        &ip_index,
                    );
                    if ok {
                        any_ok = true;
                        last_sample = val;
                    } else {
                        all_ok = false;
                    }
                }
                (if is_any { any_ok } else { all_ok }, last_sample)
            } else if !rule.pattern.is_empty() {
                let cond = RuleCondition {
                    key: rule.target.clone(),
                    op: rule.match_type.clone(),
                    value: rule.pattern.clone(),
                    header_name: rule.header_name.clone(),
                };
                eval_response_or_req_condition(
                    req,
                    status_code,
                    resp_headers,
                    &full_resp_hdrs,
                    &resp_body_str,
                    &cond,
                    &self.geo,
                    &ip_index,
                )
            } else {
                (false, String::new())
            };

            if matched {
                if rule.action.eq_ignore_ascii_case("allow") {
                    return None;
                }
                let act = match rule.action.to_ascii_lowercase().as_str() {
                    "monitor" => Action::Monitor,
                    "deceive" => Action::Deceive,
                    "challenge" => Action::Challenge,
                    _ => Action::Block,
                };
                let finding = Finding {
                    layer: Layer::L3ResponseGuard,
                    category: "custom_response_rule".into(),
                    rule_id: format!("CUSTOM-{}", rule.id),
                    severity: Severity::High,
                    score: rule.score.max(70),
                    location: "custom.response".into(),
                    matched_sample: truncate(&sample, 120),
                    explanation: format!("Matched response-phase custom rule `{}`", rule.name),
                    token_trace: Some(format!("status={status_code}")),
                };
                let g = self.geo.lookup(&req.client_ip);
                self.telemetry.record(SecurityEvent {
                    timestamp: Utc::now().to_rfc3339(),
                    request_id: req.request_id.clone(),
                    client_ip: req.client_ip.clone(),
                    client_id: req.client_ip.clone(),
                    method: req.method.clone(),
                    path: req.path.clone(),
                    route_name: req.route_name.clone(),
                    action: act,
                    status_code: if act == Action::Block { 403 } else { status_code },
                    total_score: finding.score,
                    agent_risk_score: 0,
                    latency_us: 0,
                    reason: format!("{}(custom_response_rule)", finding.rule_id),
                    findings: vec![finding.clone()],
                    host: req.header("host").unwrap_or("").to_string(),
                    query: req.query.clone(),
                    user_agent: req.header("user-agent").unwrap_or("").to_string(),
                    referer: req.header("referer").unwrap_or("").to_string(),
                    req_headers: req.headers.iter().take(40).cloned().collect(),
                    req_body_preview: truncate(&req.body_str(), 4096),
                    ja4: req.ja4.clone(),
                    nanoscore: None,
                    nanoscore_top: Vec::new(),
                    country: g.country_code.or(g.country_name),
                    province: g.province,
                    city: g.city,
                    asn: g.asn,
                    asn_org: g.asn_org,
                });
                return Some((act, finding));
            }
        }
        None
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
            let g = self.geo.lookup(&req.client_ip);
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
                country: g.country_code.or(g.country_name),
                province: g.province,
                city: g.city,
                asn: g.asn,
                asn_org: g.asn_org,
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
        let g = self.geo.lookup(&req.client_ip);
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
            country: g.country_code.or(g.country_name),
            province: g.province,
            city: g.city,
            asn: g.asn,
            asn_org: g.asn_org,
        });
    }

    fn record_decision(&self, req: &RequestContext, d: &InspectionDecision) {
        if d.action == Action::Allow && d.findings.is_empty() {
            self.telemetry.record_clean_allow(
                &req.client_ip,
                &req.route_name,
                req.header("host").unwrap_or(""),
                &req.path,
                req.header("user-agent").unwrap_or(""),
                req.header("referer").unwrap_or(""),
                d.status_code,
                d.latency_us,
            );
            return;
        }
        let (ns_score, ns_top) = match &d.nanoscore {
            Some(ns) => (Some(ns.global_score), ns.top_contributors.clone()),
            None => (None, Vec::new()),
        };
        let g = self.geo.lookup(&req.client_ip);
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
            country: g.country_code.or(g.country_name),
            province: g.province,
            city: g.city,
            asn: g.asn,
            asn_org: g.asn_org,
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
        "rce" | "command_injection" => pm.rce,
        "code_injection" | "expression_injection" => pm.code_injection,
        "path_traversal" => pm.path_traversal,
        "lfi" | "file_include" => pm.file_include,
        "file_upload" | "webshell" | "webshell_bypass" => pm.file_upload,
        "ssti" | "el_injection" | "log4shell" => pm.ssti,
        "ssrf" => pm.ssrf,
        "xxe" => pm.xxe,
        "deserialization" => pm.deserialization,
        "dotnet_deser" => pm.dotnet_deser,
        "graphql_abuse" => pm.graphql,
        "csrf" => pm.csrf,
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
        | "ai_differential_probe"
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

fn match_string_op(op: &str, target_text: &str, value: &str) -> bool {
    match op {
        "eq" | "exact" => target_text.eq_ignore_ascii_case(value),
        "neq" => !target_text.eq_ignore_ascii_case(value),
        "prefix" => target_text
            .to_ascii_lowercase()
            .starts_with(&value.to_ascii_lowercase()),
        "contains" | "has" | "match" => target_text
            .to_ascii_lowercase()
            .contains(&value.to_ascii_lowercase()),
        "not_contains" => !target_text
            .to_ascii_lowercase()
            .contains(&value.to_ascii_lowercase()),
        "cidr" => ip_matches_any_cidr(target_text, std::slice::from_ref(&value.to_string())),
        "regex" | "re" => Regex::new(value)
            .map(|re| re.is_match(target_text))
            .unwrap_or(false),
        _ => false,
    }
}

fn eval_single_condition(
    req: &RequestContext,
    cond: &RuleCondition,
    geo: &GeoStore,
    ip_index: &CompiledIpIndex,
) -> (bool, String) {
    match cond.key.as_str() {
        "geo" | "country" => {
            let info = geo.lookup(&req.client_ip);
            let sample = format!(
                "{}/{}/{}",
                info.country_code.as_deref().unwrap_or("-"),
                info.province.as_deref().unwrap_or("-"),
                info.city.as_deref().unwrap_or("-")
            );
            let hit = geo_matches(&info, &cond.value);
            let negated = matches!(cond.op.as_str(), "neq" | "not_contains" | "geo_not_eq");
            return (if negated { !hit } else { hit }, sample);
        }
        "asn" => {
            let info = geo.lookup(&req.client_ip);
            let sample = info
                .asn
                .map(|a| format!("AS{a} {}", info.asn_org.as_deref().unwrap_or("")))
                .unwrap_or_else(|| "AS-".to_string());
            let hit = asn_matches(&info, &cond.value);
            let negated = matches!(cond.op.as_str(), "neq" | "not_contains" | "asn_not_eq");
            return (if negated { !hit } else { hit }, sample);
        }
        "ip_group" => {
            let in_grp = cond
                .value
                .split([',', ';'])
                .any(|gid| ip_index.matches_group(&req.client_ip, gid));
            let negated = matches!(cond.op.as_str(), "neq" | "not_in_group" | "not_contains");
            return (if negated { !in_grp } else { in_grp }, req.client_ip.clone());
        }
        _ => {}
    }

    let body_cow = req.body_str();
    let host_clean = req.header("host").map(strip_host_port).unwrap_or_default();
    let target_text: String = match cond.key.as_str() {
        "src_ip" => req.client_ip.clone(),
        "host" => host_clean,
        "path" | "uri" => req.path.clone(),
        "query" => req.query.clone(),
        "method" => req.method.clone(),
        "user_agent" => req.header("user-agent").unwrap_or("").to_string(),
        "referer" => req.header("referer").unwrap_or("").to_string(),
        "ja4" => req.ja4.clone().unwrap_or_default(),
        "cookie" => {
            let raw_ck = req.header("cookie").unwrap_or("");
            if let Some(ref cname) = cond.header_name {
                if !cname.trim().is_empty() {
                    crate::proxy::gates::extract_cookie(Some(raw_ck), cname.trim())
                        .unwrap_or("")
                        .to_string()
                } else {
                    raw_ck.to_string()
                }
            } else {
                raw_ck.to_string()
            }
        }
        "full_req_headers" => req
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        "body" => body_cow.into_owned(),
        "header" => cond
            .header_name
            .as_deref()
            .and_then(|h| req.header(&h.to_ascii_lowercase()))
            .unwrap_or("")
            .to_string(),
        _ => format!("{} {}", req.raw_uri, body_cow),
    };

    let matched = match_string_op(cond.op.as_str(), &target_text, &cond.value);
    (matched, target_text)
}

#[allow(clippy::too_many_arguments)]
fn eval_response_or_req_condition(
    req: &RequestContext,
    status_code: u16,
    resp_headers: &http::HeaderMap,
    full_resp_hdrs: &str,
    resp_body: &str,
    cond: &RuleCondition,
    geo: &GeoStore,
    ip_index: &CompiledIpIndex,
) -> (bool, String) {
    match cond.key.as_str() {
        "status_code" => {
            let sc = status_code.to_string();
            (match_string_op(cond.op.as_str(), &sc, &cond.value), sc)
        }
        "resp_header" => {
            let val = cond
                .header_name
                .as_deref()
                .and_then(|name| resp_headers.get(name.trim().to_ascii_lowercase()))
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            (match_string_op(cond.op.as_str(), &val, &cond.value), val)
        }
        "full_resp_headers" => (
            match_string_op(cond.op.as_str(), full_resp_hdrs, &cond.value),
            truncate(full_resp_hdrs, 120),
        ),
        "resp_body" => (
            match_string_op(cond.op.as_str(), resp_body, &cond.value),
            truncate(resp_body, 120),
        ),
        _ => eval_single_condition(req, cond, geo, ip_index),
    }
}

fn evaluate_custom_rules(
    req: &RequestContext,
    rules: &[CustomRule],
    geo: &GeoStore,
    ip_index: &CompiledIpIndex,
) -> (bool, Vec<Finding>, Option<Action>) {
    if rules.is_empty() {
        return (false, Vec::new(), None);
    }
    let mut findings = Vec::new();
    let mut forced_action: Option<Action> = None;

    let mut ordered: Vec<&CustomRule> = rules
        .iter()
        .filter(|r| r.enabled && !r.is_response_phase())
        .collect();
    ordered.sort_by_key(|r| r.priority);

    for rule in ordered {
        let (matched, sample, loc) = if !rule.conditions.is_empty() {
            let is_any = rule.match_mode.eq_ignore_ascii_case("any");
            let mut last_sample = String::new();
            let mut all_ok = true;
            let mut any_ok = false;
            for cond in &rule.conditions {
                let (ok, val) = eval_single_condition(req, cond, geo, ip_index);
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
            let (ok, val) = eval_single_condition(req, &cond, geo, ip_index);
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
    site.sync_upstreams();
}

fn generate_unique_site_id(existing: &[RouteConfig]) -> String {
    loop {
        let candidate = format!("site-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        if !existing.iter().any(|r| r.id == candidate) {
            return candidate;
        }
    }
}
