use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    Deceive,
    Block,
    Monitor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// "path" | "query" | "header" | "body" | "any"
    pub target: String,
    #[serde(default)]
    pub header_name: Option<String>,
    /// "contains" | "exact" | "regex"
    pub match_type: String,
    pub pattern: String,
    /// "block" | "allow" | "monitor" | "deceive"
    pub action: String,
    #[serde(default = "default_rule_score")]
    pub score: u32,
}

fn default_rule_score() -> u32 {
    85
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaEnforcementMode {
    Off,
    Shadow,
    Enforce,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SchemaConfig {
    pub enabled: bool,
    /// Directory containing OpenAPI 3.0 / 3.1 JSON files (`schemas/*.json`)
    pub schemas_dir: Option<String>,
    /// "off" | "shadow" (soft risk signal) | "enforce" (hard-block schema violations)
    pub mode: SchemaEnforcementMode,
    /// Reject requests to paths not documented in loaded OpenAPI specs (Shadow API guard)
    pub block_undocumented_paths: bool,
    /// Reject undeclared query or JSON parameters when an OpenAPI spec matches
    pub strict_unknown_params: bool,
    /// Enable Quorum Type-Lattice auto-discovery & OpenAPI export when no spec exists
    pub auto_discovery: bool,
}

impl Default for SchemaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            schemas_dir: Some("schemas".to_string()),
            mode: SchemaEnforcementMode::Shadow,
            block_undocumented_paths: false,
            strict_unknown_params: false,
            auto_discovery: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NanoScoreConfig {
    /// Enable Gen-3 microsecond white-box GBDT contextual risk scorer (`NanoScore`)
    pub enabled: bool,
    /// Optional hot-reloadable JSON model file (`models/nanoscore.json`)
    pub model_path: Option<String>,
    /// Continuous NanoScore (0..100) threshold to escalate borderline multi-signal evasions
    pub block_threshold: u32,
    /// Shadow-only mode (computes & logs NanoScore without altering block decisions)
    pub shadow_only: bool,
}

impl Default for NanoScoreConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            model_path: Some("models/nanoscore.json".to_string()),
            block_threshold: 72,
            shadow_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default = "default_routes")]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub l1_web: L1WebConfig,
    #[serde(default)]
    pub l2_agent: L2AgentConfig,
    #[serde(default)]
    pub schema: SchemaConfig,
    #[serde(default)]
    pub nanoscore: NanoScoreConfig,
    #[serde(default)]
    pub response_guard: ResponseGuardConfig,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            routes: default_routes(),
            l1_web: L1WebConfig::default(),
            l2_agent: L2AgentConfig::default(),
            schema: SchemaConfig::default(),
            nanoscore: NanoScoreConfig::default(),
            response_guard: ResponseGuardConfig::default(),
            custom_rules: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let mut cfg: Self = toml::from_str(&raw)?;
        cfg.ensure_defaults();
        Ok(cfg)
    }

    pub fn ensure_defaults(&mut self) {
        if self.routes.is_empty() {
            self.routes = default_routes();
        }
    }

    pub fn match_route(&self, path: &str) -> &RouteConfig {
        self.routes
            .iter()
            .filter(|r| path.starts_with(&r.path_prefix))
            .max_by_key(|r| r.path_prefix.len())
            .unwrap_or(&self.routes[0])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub proxy_listen: String,
    pub admin_listen: String,
    pub mode: GuardMode,
    pub rules_dir: Option<String>,
    /// Optional path to write persistent JSONL security audit logs
    pub audit_log_path: Option<String>,
    /// Optional HTTPS TLS certificate & private key PEM paths for direct TLS termination
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    /// Upstream TCP/HTTP response timeout in seconds
    pub upstream_timeout_secs: u64,
    /// IP / CIDR allowlist (e.g. ["127.0.0.1/32", "10.0.0.0/8"]) — bypasses WAF
    pub ip_allowlist: Vec<String>,
    /// IP / CIDR denylist (e.g. ["203.0.113.0/24"]) — immediately blocked at L0
    pub ip_denylist: Vec<String>,
    /// Trusted reverse-proxy CIDRs whose X-Forwarded-For headers may be trusted (right-to-left).
    /// External untrusted peers cannot spoof client IP via X-Forwarded-For!
    pub trusted_proxies: Vec<String>,
    /// Enforce canonical path safety before forwarding to upstream (prevents Proxy-Origin Desync)
    pub strict_path_forwarding: bool,
    /// When true, strip rule IDs/scores/WAF branding from hard Block (403) responses as well (Zero-Oracle)
    pub opaque_block_responses: bool,
    pub max_body_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_json_depth: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            proxy_listen: "0.0.0.0:8080".to_string(),
            admin_listen: "127.0.0.1:9090".to_string(),
            mode: GuardMode::Deceive,
            rules_dir: Some("rules".to_string()),
            audit_log_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            upstream_timeout_secs: 30,
            ip_allowlist: Vec::new(),
            ip_denylist: Vec::new(),
            trusted_proxies: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            strict_path_forwarding: true,
            opaque_block_responses: false,
            max_body_bytes: 2 * 1024 * 1024,
            max_headers: 100,
            max_header_bytes: 16384,
            max_json_depth: 32,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutePolicy {
    /// Optional per-route block threshold override
    pub block_threshold: Option<u32>,
    /// Field names explicitly permitted to contain raw HTML/JSX (e.g. rich-text / IDE editors)
    pub allow_html_fields: Vec<String>,
    /// Field names explicitly permitted to contain source code / PoC / Markdown snippets
    pub allow_code_fields: Vec<String>,
    /// Rule IDs disabled on this route
    pub disabled_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    pub name: String,
    pub path_prefix: String,
    pub upstream: String,
    #[serde(default)]
    pub policy: RoutePolicy,
}

fn default_routes() -> Vec<RouteConfig> {
    vec![RouteConfig {
        name: "default".to_string(),
        path_prefix: "/".to_string(),
        upstream: "http://127.0.0.1:3000".to_string(),
        policy: RoutePolicy::default(),
    }]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseGuardConfig {
    pub enabled: bool,
    /// Block or redact upstream responses leaking sensitive system files / credentials
    pub block_sensitive_leaks: bool,
    /// Detect & feed upstream SQL/template error oracles back into L2 anti-agent engine
    pub detect_error_oracles: bool,
    /// Collapse verbose upstream 5xx stack traces / error bodies for scanner or suspect clients
    pub sanitize_5xx_errors: bool,
}

impl Default for ResponseGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_sensitive_leaks: true,
            detect_error_oracles: true,
            sanitize_5xx_errors: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct L1WebConfig {
    pub enabled: bool,
    pub block_threshold: u32,
    pub sqli: bool,
    pub xss: bool,
    pub rce: bool,
    pub path_traversal: bool,
    pub ssti: bool,
    pub ssrf: bool,
    pub graphql_max_depth: usize,
    pub graphql_max_aliases: usize,
    pub graphql_block_introspection: bool,
}

impl Default for L1WebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_threshold: 60,
            sqli: true,
            xss: true,
            rce: true,
            path_traversal: true,
            ssti: true,
            ssrf: true,
            graphql_max_depth: 10,
            graphql_max_aliases: 20,
            graphql_block_introspection: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct L2AgentConfig {
    pub enabled: bool,
    pub window_secs: u64,
    pub mutation_loop_threshold: u32,
    pub break_feedback_loop: bool,
    pub tarpit_base_ms: u64,
    pub tarpit_max_ms: u64,
    pub max_concurrent_tarpits: usize,
    pub idor_distinct_id_threshold: usize,
    pub probe_error_threshold: u32,
    pub rpm_limit: u32,
    pub quarantine_secs: u64,
    pub detect_automation_headers: bool,
    pub max_tracked_clients: usize,
    /// Minimum distinct clients required before hardening a learned 0-day parameter profile (anti-poisoning quorum)
    pub profiler_quorum_clients: usize,
    /// Minimum clean samples required before activating a parameter profile
    pub profiler_min_samples: u64,
    /// Risk score assigned when a hardened typed parameter receives anomalous metacharacters
    pub profiler_anomaly_score: u32,
    pub honeypot_paths: Vec<String>,
}

impl Default for L2AgentConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 300,
            mutation_loop_threshold: 3,
            break_feedback_loop: true,
            tarpit_base_ms: 250,
            tarpit_max_ms: 3500,
            max_concurrent_tarpits: 512,
            idor_distinct_id_threshold: 25,
            probe_error_threshold: 20,
            rpm_limit: 240,
            quarantine_secs: 600,
            detect_automation_headers: true,
            max_tracked_clients: 100_000,
            profiler_quorum_clients: 3,
            profiler_min_samples: 30,
            profiler_anomaly_score: 65,
            honeypot_paths: vec![
                "/.env".to_string(),
                "/.env.bak".to_string(),
                "/.git/config".to_string(),
                "/_internal/debug".to_string(),
                "/api/v1/admin/export".to_string(),
                "/wp-login.php".to_string(),
                "/actuator/env".to_string(),
            ],
        }
    }
}
