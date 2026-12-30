use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardMode {
    Deceive,
    Block,
    Monitor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ModuleMode {
    Strict,
    #[default]
    Default,
    Monitor,
    Disable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CcAction {
    #[default]
    Challenge,
    Block,
    Tarpit,
    Quarantine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyModulesConfig {
    pub sqli: ModuleMode,
    pub xss: ModuleMode,
    pub rce: ModuleMode,
    pub path_traversal: ModuleMode,
    pub ssti: ModuleMode,
    pub ssrf: ModuleMode,
    pub xxe: ModuleMode,
    pub deserialization: ModuleMode,
    pub graphql: ModuleMode,
    pub protocol: ModuleMode,
    pub response_dlp: ModuleMode,
    pub anti_ai_scanner: ModuleMode,
}

impl Default for PolicyModulesConfig {
    fn default() -> Self {
        Self {
            sqli: ModuleMode::Default,
            xss: ModuleMode::Default,
            rce: ModuleMode::Default,
            path_traversal: ModuleMode::Default,
            ssti: ModuleMode::Default,
            ssrf: ModuleMode::Default,
            xxe: ModuleMode::Default,
            deserialization: ModuleMode::Default,
            graphql: ModuleMode::Default,
            protocol: ModuleMode::Default,
            response_dlp: ModuleMode::Default,
            anti_ai_scanner: ModuleMode::Default,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCondition {
    /// "src_ip" | "host" | "path" | "query" | "method" | "header" | "body" | "user_agent" | "any"
    pub key: String,
    /// "eq" | "neq" | "contains" | "prefix" | "cidr" | "regex"
    pub op: String,
    pub value: String,
    #[serde(default)]
    pub header_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Legacy single-condition target: "path" | "query" | "header" | "body" | "any"
    #[serde(default = "default_rule_target")]
    pub target: String,
    #[serde(default)]
    pub header_name: Option<String>,
    /// Legacy single-condition match_type: "contains" | "exact" | "regex"
    #[serde(default = "default_rule_match_type")]
    pub match_type: String,
    #[serde(default)]
    pub pattern: String,
    /// Multi-condition SafeLine-style selector (if non-empty, overrides legacy target/pattern)
    #[serde(default)]
    pub conditions: Vec<RuleCondition>,
    /// "all" (AND) | "any" (OR)
    #[serde(default = "default_match_mode")]
    pub match_mode: String,
    /// "block" | "allow" | "challenge" | "monitor" | "deceive"
    pub action: String,
    #[serde(default = "default_rule_score")]
    pub score: u32,
    #[serde(default)]
    pub comment: String,
}

fn default_rule_target() -> String {
    "any".to_string()
}

fn default_rule_match_type() -> String {
    "contains".to_string()
}

fn default_match_mode() -> String {
    "all".to_string()
}

fn default_rule_score() -> u32 {
    85
}

fn default_true() -> bool {
    true
}

fn default_root_path() -> String {
    "/".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpListEntry {
    pub id: String,
    pub cidr: String,
    /// "allow" | "deny"
    pub list_type: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CcRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub site_id: Option<String>,
    #[serde(default = "default_root_path")]
    pub path_prefix: String,
    #[serde(default = "default_cc_window")]
    pub window_secs: u64,
    #[serde(default = "default_cc_max")]
    pub max_requests: u32,
    #[serde(default)]
    pub action: CcAction,
    #[serde(default = "default_cc_ban")]
    pub ban_secs: u64,
    #[serde(default)]
    pub comment: String,
}

fn default_cc_window() -> u64 {
    60
}

fn default_cc_max() -> u32 {
    120
}

fn default_cc_ban() -> u64 {
    600
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslCertConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub domains: Vec<String>,
    pub cert_path: String,
    pub key_path: String,
    #[serde(default)]
    pub self_signed: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteCaptchaConfig {
    pub enabled: bool,
    /// Leading zero bits for SHA-256 PoW (8..20, default 12 ≈ 10-40ms in browser)
    pub difficulty: u8,
    /// Validity of signed challenge cookie in seconds
    pub ttl_secs: u64,
    /// Optional path prefixes; empty means whole site
    pub paths: Vec<String>,
    /// Inspect browser anti-automation telemetry (webdriver, CDP markers, Event.isTrusted, viewport) when submitted
    pub verify_browser_telemetry: bool,
    /// Require browser telemetry payload on HTML challenge verifications (blocks raw HTTP PoW solvers)
    pub require_browser_telemetry: bool,
}

impl Default for SiteCaptchaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            difficulty: 12,
            ttl_secs: 3600,
            paths: Vec::new(),
            verify_browser_telemetry: true,
            require_browser_telemetry: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteAuthUser {
    pub username: String,
    /// Stored as "sha256$<salt>$<hex>" (if supplied plaintext via config/API, auto-hashed on save)
    pub password_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteAuthConfig {
    pub enabled: bool,
    pub title: String,
    pub users: Vec<SiteAuthUser>,
    pub ttl_secs: u64,
    pub exclude_paths: Vec<String>,
}

impl Default for SiteAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            title: "Protected Area — Identity Verification".to_string(),
            users: Vec::new(),
            ttl_secs: 86_400,
            exclude_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DynamicStrength {
    /// Fast AST string encryption, member property obfuscation, numeric MBA, and HTML entity/inline-JS protection
    Light,
    /// (Default) Adds semantic scope-safe identifier mangling, multi-wrapper rotating RC4 string vault, and opaque predicates
    #[default]
    Standard,
    /// Adds switch-based control-flow flattening, double-indirection decoders, and heavier dead-code chaff
    Aggressive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteDynamicConfig {
    pub enabled: bool,
    pub protect_html: bool,
    pub protect_js: bool,
    /// Polymorphic AST obfuscation depth ("light" | "standard" | "aggressive")
    pub strength: DynamicStrength,
    /// Inject CSP-safe anti-DevTools & anti-beautify runtime guard into obfuscated JS
    pub anti_debug: bool,
    /// Target path prefixes (empty = entire site)
    pub paths: Vec<String>,
    /// Excluded path prefixes that bypass dynamic obfuscation (e.g. ["/static/vendor/"])
    pub exclude_paths: Vec<String>,
    /// Maximum uncompressed response body size to obfuscate (default 2 MiB)
    pub max_body_bytes: usize,
}

impl SiteDynamicConfig {
    pub fn effective_max_body_bytes(&self) -> usize {
        if self.max_body_bytes == 0 {
            2 * 1024 * 1024
        } else {
            self.max_body_bytes.clamp(16 * 1024, 8 * 1024 * 1024)
        }
    }
}

impl Default for SiteDynamicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protect_html: true,
            protect_js: false,
            strength: DynamicStrength::Standard,
            anti_debug: false,
            paths: Vec::new(),
            exclude_paths: Vec::new(),
            max_body_bytes: 2 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteCcConfig {
    pub enabled: bool,
    pub window_secs: u64,
    pub max_requests: u32,
    pub action: CcAction,
    pub ban_secs: u64,
}

impl Default for SiteCcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_secs: 60,
            max_requests: 120,
            action: CcAction::Challenge,
            ban_secs: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteWaitingRoomConfig {
    pub enabled: bool,
    /// Maximum concurrent active users permitted simultaneously (no artificial VIP cap)
    pub max_concurrent: usize,
    /// Idle timeout in seconds before an active slot is released
    pub session_timeout_secs: u64,
    /// Optional path prefixes; empty means whole site
    pub paths: Vec<String>,
}

impl Default for SiteWaitingRoomConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_concurrent: 500,
            session_timeout_secs: 300,
            paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TamperBaseline {
    pub path: String,
    pub sha256: String,
    #[serde(default = "default_html_ct")]
    pub content_type: String,
    #[serde(default)]
    pub snapshot_body: String,
    #[serde(default)]
    pub updated_at: String,
}

fn default_html_ct() -> String {
    "text/html; charset=utf-8".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteTamperConfig {
    pub enabled: bool,
    /// Automatically serve the verified baseline snapshot when tampering is detected
    pub auto_restore: bool,
    /// When true, log & alert on tampering without replacing/blocking the response
    pub alert_only: bool,
    /// Protected exact paths (e.g. ["/", "/index.html"])
    pub paths: Vec<String>,
    /// Verified SHA-256 + snapshot baselines (kept last for TOML serialization)
    pub baselines: Vec<TamperBaseline>,
}

impl Default for SiteTamperConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_restore: true,
            alert_only: false,
            paths: vec!["/".to_string()],
            baselines: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteHeaderRule {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "request" | "response"
    #[serde(default = "default_response_phase")]
    pub phase: String,
    /// "set" | "add" | "remove"
    #[serde(default = "default_set_action")]
    pub action: String,
    pub name: String,
    #[serde(default)]
    pub value: String,
}

fn default_response_phase() -> String {
    "response".to_string()
}

fn default_set_action() -> String {
    "set".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalSsoConfig {
    pub enabled: bool,
    pub title: String,
    pub ttl_secs: u64,
    pub users: Vec<SiteAuthUser>,
}

impl Default for GlobalSsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            title: "NanoWAF Single Sign-On".to_string(),
            ttl_secs: 86_400,
            users: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertChannel {
    pub id: String,
    pub name: String,
    /// "dingtalk" | "feishu" | "wecom" | "webhook" | "syslog"
    pub kind: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Webhook URL or "host:port" for Syslog UDP
    pub endpoint: String,
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertConfig {
    pub enabled: bool,
    pub cooldown_secs: u64,
    pub on_high_attack: bool,
    pub on_tamper: bool,
    pub on_cc_ban: bool,
    pub on_honeypot: bool,
    pub channels: Vec<AlertChannel>,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cooldown_secs: 60,
            on_high_attack: true,
            on_tamper: true,
            on_cc_ban: true,
            on_honeypot: true,
            channels: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomErrorPagesConfig {
    pub accent_color: String,
    pub block_403_html: String,
    pub rate_limit_429_html: String,
    pub maintenance_503_html: String,
    pub captcha_468_html: String,
    pub waiting_room_465_html: String,
    pub auth_467_html: String,
}

impl Default for CustomErrorPagesConfig {
    fn default() -> Self {
        Self {
            accent_color: "#ea580c".to_string(),
            block_403_html: String::new(),
            rate_limit_429_html: String::new(),
            maintenance_503_html: String::new(),
            captcha_468_html: String::new(),
            waiting_room_465_html: String::new(),
            auth_467_html: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ja4BlacklistEntry {
    pub id: String,
    pub ja4: String,
    pub label: String,
    /// "block" | "challenge" | "deceive" | "monitor"
    #[serde(default = "default_ja4_action")]
    pub action: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: String,
}

fn default_ja4_action() -> String {
    "block".to_string()
}

pub fn default_ja4_blacklist() -> Vec<Ja4BlacklistEntry> {
    let ts = "2026-01-01T00:00:00Z".to_string();
    vec![
        Ja4BlacklistEntry {
            id: "ja4-sliver-c2".into(),
            ja4: "t13d190900_9dc949149365_97f8aa674fd9".into(),
            label: "Sliver C2 Implant TLS Fingerprint".into(),
            action: "block".into(),
            enabled: true,
            created_at: ts.clone(),
        },
        Ja4BlacklistEntry {
            id: "ja4-cobaltstrike".into(),
            ja4: "t12d1516h1_8daaf6152771_02713d6af862".into(),
            label: "Cobalt Strike Beacon HTTP/S Profile".into(),
            action: "block".into(),
            enabled: true,
            created_at: ts.clone(),
        },
        Ja4BlacklistEntry {
            id: "ja4-metasploit".into(),
            ja4: "t12d130900_5b57614c22b0_3d5424432f57".into(),
            label: "Metasploit Meterpreter HTTPS".into(),
            action: "block".into(),
            enabled: true,
            created_at: ts.clone(),
        },
        Ja4BlacklistEntry {
            id: "ja4-zgrab2".into(),
            ja4: "t13d1516h2_8daaf6152771_b0da82dd1658".into(),
            label: "ZGrab2 Internet Scanner".into(),
            action: "deceive".into(),
            enabled: true,
            created_at: ts.clone(),
        },
        Ja4BlacklistEntry {
            id: "ja4-scrapy-bot".into(),
            ja4: "t13d1715h2_5b57614c22b0_5c2c66f702b0".into(),
            label: "Scrapy / Twisted Automated Crawler".into(),
            action: "challenge".into(),
            enabled: true,
            created_at: ts.clone(),
        },
        Ja4BlacklistEntry {
            id: "ja4-sqlmap-py".into(),
            ja4: "t13d190900_9dc949149365_e7eca2baf445".into(),
            label: "Python urllib3 / SQLMap High-Risk Profile".into(),
            action: "challenge".into(),
            enabled: false,
            created_at: ts,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpFeedGroup {
    pub id: String,
    pub name: String,
    /// "deny" | "allow"
    #[serde(default = "default_deny_type")]
    pub list_type: String,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

fn default_deny_type() -> String {
    "deny".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenConfig {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub token_hash: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleSecurityConfig {
    pub brand_name: String,
    pub max_login_failures: usize,
    pub lockout_secs: u64,
    pub session_ttl_hours: u64,
    /// Optional IP/CIDR allowlist restricting access to the Admin Console (empty = unrestricted)
    pub allow_ips: Vec<String>,
}

impl Default for ConsoleSecurityConfig {
    fn default() -> Self {
        Self {
            brand_name: "NanoWAF".to_string(),
            max_login_failures: 5,
            lockout_secs: 60,
            session_ttl_hours: 24,
            allow_ips: Vec::new(),
        }
    }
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
    pub certs: Vec<SslCertConfig>,
    #[serde(default)]
    pub l1_web: L1WebConfig,
    #[serde(default)]
    pub policy_modules: PolicyModulesConfig,
    #[serde(default)]
    pub l2_agent: L2AgentConfig,
    #[serde(default)]
    pub schema: SchemaConfig,
    #[serde(default)]
    pub nanoscore: NanoScoreConfig,
    #[serde(default)]
    pub response_guard: ResponseGuardConfig,
    #[serde(default)]
    pub sso: GlobalSsoConfig,
    #[serde(default)]
    pub alerts: AlertConfig,
    #[serde(default)]
    pub error_pages: CustomErrorPagesConfig,
    #[serde(default)]
    pub console_security: ConsoleSecurityConfig,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default)]
    pub ip_lists: Vec<IpListEntry>,
    #[serde(default)]
    pub ip_groups: Vec<IpFeedGroup>,
    #[serde(default = "default_ja4_blacklist")]
    pub ja4_blacklist: Vec<Ja4BlacklistEntry>,
    #[serde(default)]
    pub cc_rules: Vec<CcRule>,
    #[serde(default)]
    pub api_tokens: Vec<ApiTokenConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            routes: default_routes(),
            certs: Vec::new(),
            l1_web: L1WebConfig::default(),
            policy_modules: PolicyModulesConfig::default(),
            l2_agent: L2AgentConfig::default(),
            schema: SchemaConfig::default(),
            nanoscore: NanoScoreConfig::default(),
            response_guard: ResponseGuardConfig::default(),
            sso: GlobalSsoConfig::default(),
            alerts: AlertConfig::default(),
            error_pages: CustomErrorPagesConfig::default(),
            console_security: ConsoleSecurityConfig::default(),
            custom_rules: Vec::new(),
            ip_lists: Vec::new(),
            ip_groups: Vec::new(),
            ja4_blacklist: default_ja4_blacklist(),
            cc_rules: Vec::new(),
            api_tokens: Vec::new(),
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

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let serialized = toml::to_string_pretty(self)?;
        let tmp_path = path.with_extension("toml.tmp");
        std::fs::write(&tmp_path, serialized)?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn ensure_defaults(&mut self) {
        if self.routes.is_empty() {
            self.routes = default_routes();
        }
        let mut seen_ids = std::collections::HashSet::<String>::new();
        for (idx, r) in self.routes.iter_mut().enumerate() {
            let trimmed_id = r.id.trim().to_string();
            if !trimmed_id.is_empty() && !seen_ids.contains(&trimmed_id) {
                r.id = trimmed_id;
            } else {
                let name_slug = slugify_site_id(&r.name);
                let base = if !name_slug.is_empty() && !seen_ids.contains(&name_slug) {
                    name_slug
                } else if !trimmed_id.is_empty() {
                    trimmed_id
                } else if !name_slug.is_empty() {
                    name_slug
                } else {
                    format!("site-{}", idx + 1)
                };
                let mut candidate = base.clone();
                let mut suffix = 2usize;
                while seen_ids.contains(&candidate) {
                    candidate = format!("{base}-{suffix}");
                    suffix += 1;
                }
                r.id = candidate;
            }
            seen_ids.insert(r.id.clone());

            if r.path_prefix.trim().is_empty() {
                r.path_prefix = "/".to_string();
            }
            if r.upstreams.is_empty() && !r.upstream.trim().is_empty() {
                r.upstreams.push(r.upstream.clone());
            } else if r.upstream.trim().is_empty() && !r.upstreams.is_empty() {
                r.upstream = r.upstreams[0].clone();
            }
            for u in &mut r.auth.users {
                if !u.password_hash.starts_with("sha256$") {
                    u.password_hash = hash_password(&u.password_hash);
                }
            }
        }
        for u in &mut self.sso.users {
            if !u.password_hash.starts_with("sha256$") {
                u.password_hash = hash_password(&u.password_hash);
            }
        }
        // Sync legacy server.ip_allowlist / ip_denylist into ip_lists if ip_lists doesn't already contain them
        for cidr in &self.server.ip_allowlist {
            if !self
                .ip_lists
                .iter()
                .any(|e| e.list_type == "allow" && e.cidr == *cidr)
            {
                self.ip_lists.push(IpListEntry {
                    id: format!("allow-{}", cidr.replace(['/', ':', '.'], "-")),
                    cidr: cidr.clone(),
                    list_type: "allow".to_string(),
                    comment: "Imported from server.ip_allowlist".to_string(),
                    enabled: true,
                    created_at: chrono::Utc::now().to_rfc3339(),
                });
            }
        }
        for cidr in &self.server.ip_denylist {
            if !self
                .ip_lists
                .iter()
                .any(|e| e.list_type == "deny" && e.cidr == *cidr)
            {
                self.ip_lists.push(IpListEntry {
                    id: format!("deny-{}", cidr.replace(['/', ':', '.'], "-")),
                    cidr: cidr.clone(),
                    list_type: "deny".to_string(),
                    comment: "Imported from server.ip_denylist".to_string(),
                    enabled: true,
                    created_at: chrono::Utc::now().to_rfc3339(),
                });
            }
        }
    }

    pub fn effective_allowlist(&self) -> Vec<String> {
        let mut out = self.server.ip_allowlist.clone();
        for e in &self.ip_lists {
            if e.enabled && e.list_type == "allow" && !out.contains(&e.cidr) {
                out.push(e.cidr.clone());
            }
        }
        for g in &self.ip_groups {
            if g.enabled && g.list_type == "allow" {
                for cidr in &g.cidrs {
                    if !out.contains(cidr) {
                        out.push(cidr.clone());
                    }
                }
            }
        }
        out
    }

    pub fn effective_denylist(&self) -> Vec<String> {
        let mut out = self.server.ip_denylist.clone();
        for e in &self.ip_lists {
            if e.enabled && e.list_type == "deny" && !out.contains(&e.cidr) {
                out.push(e.cidr.clone());
            }
        }
        for g in &self.ip_groups {
            if g.enabled && g.list_type == "deny" {
                for cidr in &g.cidrs {
                    if !out.contains(cidr) {
                        out.push(cidr.clone());
                    }
                }
            }
        }
        out
    }

    pub fn match_route(&self, path: &str) -> &RouteConfig {
        self.match_route_with_host(None, path)
    }

    /// SafeLine-grade multi-domain Host (exact > wildcard > catch-all) + longest `path_prefix` matching.
    pub fn match_route_with_host(&self, raw_host: Option<&str>, path: &str) -> &RouteConfig {
        self.match_route_with_host_and_port(raw_host, path, None)
    }

    /// Multi-port + multi-domain Host (exact > wildcard > catch-all) + longest `path_prefix` matching.
    /// A site with empty `listen_ports` listens on the default `server.proxy_listen` port.
    pub fn match_route_with_host_and_port(
        &self,
        raw_host: Option<&str>,
        path: &str,
        local_port: Option<u16>,
    ) -> &RouteConfig {
        let norm_host = raw_host.map(strip_host_port);
        let default_port = parse_listen_host_port(&self.server.proxy_listen).1;
        let mut best: Option<(&RouteConfig, u8, u8, usize)> = None;

        for route in &self.routes {
            if !route.enabled {
                continue;
            }
            let port_rank: u8 = match local_port {
                Some(port) => {
                    if !route.listen_ports.is_empty() {
                        if route.listen_ports.contains(&port) {
                            2 // explicit port match
                        } else {
                            continue;
                        }
                    } else if port == default_port {
                        1 // default global listen port match
                    } else {
                        continue;
                    }
                }
                None => 1,
            };
            if !path.starts_with(&route.path_prefix) {
                continue;
            }
            let host_rank = match_host_rank(&route.hosts, norm_host.as_deref());
            if host_rank == 0 {
                continue;
            }
            let prefix_len = route.path_prefix.len();
            let replace = match best {
                None => true,
                Some((_, best_port_rank, best_host_rank, best_len)) => {
                    port_rank > best_port_rank
                        || (port_rank == best_port_rank && host_rank > best_host_rank)
                        || (port_rank == best_port_rank
                            && host_rank == best_host_rank
                            && prefix_len > best_len)
                }
            };
            if replace {
                best = Some((route, port_rank, host_rank, prefix_len));
            }
        }

        if let Some((r, _, _, _)) = best {
            return r;
        }
        // Fallback: if local_port was specified, prefer any enabled route bound to that port first
        if let Some(port) = local_port {
            if let Some(r) = self.routes.iter().find(|r| {
                r.enabled
                    && ((!r.listen_ports.is_empty() && r.listen_ports.contains(&port))
                        || (r.listen_ports.is_empty() && port == default_port))
            }) {
                return r;
            }
        }
        self.routes
            .iter()
            .find(|r| r.enabled)
            .unwrap_or(&self.routes[0])
    }

    /// Compute the deduplicated list of (bind_addr, port, is_default, site_names) for all active proxy listeners.
    pub fn desired_proxy_listeners(&self) -> Vec<(String, u16, bool, Vec<String>)> {
        let (default_host, default_port) = parse_listen_host_port(&self.server.proxy_listen);
        let mut by_port: std::collections::BTreeMap<u16, (String, bool, Vec<String>)> =
            std::collections::BTreeMap::new();

        by_port.insert(
            default_port,
            (self.server.proxy_listen.clone(), true, Vec::new()),
        );

        for route in &self.routes {
            if !route.enabled {
                continue;
            }
            if route.listen_ports.is_empty() {
                if let Some(entry) = by_port.get_mut(&default_port) {
                    entry.2.push(route.name.clone());
                }
            } else {
                for &port in &route.listen_ports {
                    if port == 0 {
                        continue;
                    }
                    let entry = by_port.entry(port).or_insert_with(|| {
                        let addr = format_host_port(&default_host, port);
                        (addr, port == default_port, Vec::new())
                    });
                    if !entry.2.contains(&route.name) {
                        entry.2.push(route.name.clone());
                    }
                }
            }
        }

        by_port
            .into_iter()
            .map(|(port, (addr, is_default, sites))| (addr, port, is_default, sites))
            .collect()
    }
}

pub fn parse_listen_host_port(addr: &str) -> (String, u16) {
    let trimmed = addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return (sock.ip().to_string(), sock.port());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(8080);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        if let Ok(port) = port_s.parse::<u16>() {
            let h = if host.is_empty() { "0.0.0.0" } else { host };
            return (h.to_string(), port);
        }
    }
    ("0.0.0.0".to_string(), 8080)
}

pub fn format_host_port(host: &str, port: u16) -> String {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else if clean.is_empty() {
        format!("0.0.0.0:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

pub fn is_loopback_ip(raw_ip: &str) -> bool {
    let trimmed = raw_ip.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let clean = trimmed.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

pub fn strip_host_port(host: &str) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[..=end].to_string();
        }
        return trimmed;
    }
    match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            h.to_string()
        }
        _ => trimmed,
    }
}

/// Returns host match specificity: 3 = exact domain, 2 = wildcard (`*.example.com`), 1 = catch-all (`*`/empty), 0 = no match.
pub fn match_host_rank(patterns: &[String], req_host: Option<&str>) -> u8 {
    if patterns.is_empty() {
        return 1;
    }
    let mut best = 0u8;
    for pat in patterns {
        let p = pat.trim().to_ascii_lowercase();
        if p.is_empty() || p == "*" || p == "_" {
            best = best.max(1);
            continue;
        }
        let Some(h) = req_host else {
            continue;
        };
        if p == h {
            return 3;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if h.ends_with(suffix)
                && h.len() > suffix.len()
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
            {
                best = best.max(2);
            }
        }
    }
    best
}

pub fn hash_password(plain: &str) -> String {
    let salt = uuid::Uuid::new_v4().simple().to_string();
    let digest = salted_sha256_rounds(&salt, plain);
    format!("sha256${salt}${digest}")
}

pub fn verify_password(plain: &str, stored: &str) -> bool {
    if let Some(rest) = stored.strip_prefix("sha256$") {
        if let Some((salt, expected_hex)) = rest.split_once('$') {
            let actual = salted_sha256_rounds(salt, plain);
            return constant_time_eq(actual.as_bytes(), expected_hex.as_bytes());
        }
    }
    constant_time_eq(plain.as_bytes(), stored.as_bytes())
}

fn salted_sha256_rounds(salt: &str, plain: &str) -> String {
    let mut buf = format!("{salt}:{plain}").into_bytes();
    for _ in 0..4096 {
        let mut h = Sha256::new();
        h.update(&buf);
        h.update(salt.as_bytes());
        buf = h.finalize().to_vec();
    }
    bytes_to_hex(&buf)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub proxy_listen: String,
    pub admin_listen: String,
    pub mode: GuardMode,
    pub rules_dir: Option<String>,
    /// Directory storing uploaded or self-signed SSL certificates (`certs/`)
    pub certs_dir: String,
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
    /// Client source IP mode: "trusted_proxy" (default safe XFF) | "socket_ip" | "header"
    pub src_ip_mode: String,
    /// Header name used when src_ip_mode == "header" or "trusted_proxy" (default "X-Forwarded-For")
    pub src_ip_header: String,
    /// Trusted reverse-proxy CIDRs whose X-Forwarded-For headers may be trusted (right-to-left).
    /// External untrusted peers cannot spoof client IP via X-Forwarded-For!
    pub trusted_proxies: Vec<String>,
    /// Enforce canonical path safety before forwarding to upstream (prevents Proxy-Origin Desync)
    pub strict_path_forwarding: bool,
    /// When true, strip rule IDs/scores/WAF branding from hard Block (403) responses as well (Zero-Oracle)
    pub opaque_block_responses: bool,
    /// Custom title & subtitle on browser HTML block pages
    pub custom_block_title: String,
    pub custom_block_message: String,
    /// Persisted admin console password hash (salted SHA-256); auto-generated if omitted
    pub admin_password_hash: Option<String>,
    /// Disable admin authentication (only for trusted local debugging)
    pub admin_no_auth: bool,
    pub max_body_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_json_depth: usize,
    pub max_query_params: usize,
    pub max_cookies: usize,
    pub max_form_fields: usize,
    pub max_json_fields: usize,
    pub max_json_nodes: usize,
    pub max_multipart_parts: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            proxy_listen: "0.0.0.0:8080".to_string(),
            admin_listen: "127.0.0.1:9090".to_string(),
            mode: GuardMode::Deceive,
            rules_dir: Some("rules".to_string()),
            certs_dir: "certs".to_string(),
            audit_log_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            upstream_timeout_secs: 30,
            ip_allowlist: Vec::new(),
            ip_denylist: Vec::new(),
            src_ip_mode: "trusted_proxy".to_string(),
            src_ip_header: "X-Forwarded-For".to_string(),
            trusted_proxies: vec!["127.0.0.1/32".to_string(), "::1/128".to_string()],
            strict_path_forwarding: true,
            opaque_block_responses: false,
            custom_block_title: "Blocked For Attack Detected".to_string(),
            custom_block_message: "This request was intercepted by NanoWAF security protection."
                .to_string(),
            admin_password_hash: None,
            admin_no_auth: false,
            max_body_bytes: 2 * 1024 * 1024,
            max_headers: 100,
            max_header_bytes: 16384,
            max_json_depth: 32,
            max_query_params: 1024,
            max_cookies: 256,
            max_form_fields: 1024,
            max_json_fields: 4096,
            max_json_nodes: 16_384,
            max_multipart_parts: 512,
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
#[serde(default)]
pub struct RouteConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub comment: String,
    /// Domain patterns (e.g. ["example.com", "*.example.com"]); empty or ["*"] matches all hosts
    pub hosts: Vec<String>,
    /// Optional per-site custom listen ports (e.g. [80, 443] or [8081]); empty inherits global `server.proxy_listen`
    pub listen_ports: Vec<u16>,
    pub path_prefix: String,
    pub upstream: String,
    /// Optional multiple upstream URLs for round-robin load balancing
    pub upstreams: Vec<String>,
    /// Forward original client `Host` header + `X-Forwarded-Host`/`X-Forwarded-Proto`
    pub preserve_host: bool,
    /// Optional per-site guard mode override (None = inherit global mode)
    pub mode: Option<GuardMode>,
    /// Optional bound SSL certificate ID from `certs`
    pub cert_id: Option<String>,
    /// Enable Anti-AI deception & honeypot behaviors on this site
    pub deceive_enabled: bool,
    /// Optional per-site OpenAPI schema validation toggle
    pub schema_enabled: Option<bool>,
    /// Put this application into Maintenance Mode (returns customizable 503 maintenance page)
    pub maintenance_mode: bool,
    /// Join Unified SSO Authentication Center (shares session across all SSO-enabled sites)
    pub sso_enabled: bool,
    pub policy: RoutePolicy,
    /// SafeLine-parity per-site interactive CAPTCHA challenge
    pub captcha: SiteCaptchaConfig,
    /// SafeLine-parity per-site identity authentication gateway
    pub auth: SiteAuthConfig,
    /// SafeLine-parity per-site HTML/JS dynamic protection
    pub dynamic_protect: SiteDynamicConfig,
    /// SafeLine-parity per-site CC / rate limiting
    pub cc: SiteCcConfig,
    /// SafeLine VIP-parity Waiting Room (unlimited concurrency queueing)
    pub waiting_room: SiteWaitingRoomConfig,
    /// SafeLine Commercial-parity Web Anti-Tamper Integrity Guard
    pub tamper: SiteTamperConfig,
    /// Per-site HTTP Request / Response Header rewrite rules
    pub header_rules: Vec<SiteHeaderRule>,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "default".to_string(),
            enabled: true,
            comment: String::new(),
            hosts: Vec::new(),
            listen_ports: Vec::new(),
            path_prefix: "/".to_string(),
            upstream: "http://127.0.0.1:3000".to_string(),
            upstreams: Vec::new(),
            preserve_host: false,
            mode: None,
            cert_id: None,
            deceive_enabled: true,
            schema_enabled: None,
            maintenance_mode: false,
            sso_enabled: false,
            policy: RoutePolicy::default(),
            captcha: SiteCaptchaConfig::default(),
            auth: SiteAuthConfig::default(),
            dynamic_protect: SiteDynamicConfig::default(),
            cc: SiteCcConfig::default(),
            waiting_room: SiteWaitingRoomConfig::default(),
            tamper: SiteTamperConfig::default(),
            header_rules: Vec::new(),
        }
    }
}

fn default_routes() -> Vec<RouteConfig> {
    vec![RouteConfig {
        id: "default".to_string(),
        upstreams: vec!["http://127.0.0.1:3000".to_string()],
        ..RouteConfig::default()
    }]
}

pub fn slugify_site_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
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
    /// Master toggle for automatic IP quarantine / sinkhole banning (false = inspect/block per request only, never persist IP bans)
    pub auto_ban_enabled: bool,
    /// Enable silent Sinkhole isolation when honeypot traps or canary replays are triggered
    pub sinkhole_enabled: bool,
    /// Duration in seconds for Sinkhole isolation (default 900s)
    pub sinkhole_duration_secs: u64,
    /// Never auto-ban/quarantine/sinkhole loopback IPs (`127.0.0.1` / `::1`) so local testing does not lock out the operator
    pub exempt_loopback_auto_ban: bool,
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
    /// Policy for known AI training/RAG/search crawlers (`rules/agent_signatures.toml` `[[ai_crawlers]]`):
    /// "deceive" | "block" | "challenge" | "monitor" | "allow"
    pub ai_crawler_action: String,
    /// Detect stealth HTML content scrapers (many distinct pages with zero static assets or robotic cadence)
    pub detect_scraper_behavior: bool,
    /// Distinct HTML pages fetched in window with zero static sub-resources before flagging scraper behavior
    pub scraper_page_threshold: usize,
    /// Minimum page-fetch intervals required before evaluating robotic timing cadence
    pub scraper_cadence_min_samples: usize,
    pub honeypot_paths: Vec<String>,
}

impl Default for L2AgentConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_ban_enabled: true,
            sinkhole_enabled: true,
            sinkhole_duration_secs: 900,
            exempt_loopback_auto_ban: true,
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
            ai_crawler_action: "deceive".to_string(),
            detect_scraper_behavior: true,
            scraper_page_threshold: 15,
            scraper_cadence_min_samples: 10,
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
