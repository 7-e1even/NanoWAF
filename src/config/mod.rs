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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SiteType {
    #[default]
    ReverseProxy,
    Static,
    Redirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    #[default]
    RoundRobin,
    ActiveStandby,
    IpHash,
    LeastConn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamTarget {
    pub url: String,
    pub weight: u32,
    pub backup: bool,
    pub enabled: bool,
}

impl Default for UpstreamTarget {
    fn default() -> Self {
        Self {
            url: String::new(),
            weight: 1,
            backup: false,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthCheckConfig {
    pub enabled: bool,
    pub path: String,
    /// Active health check interval in seconds (10..3600)
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub rise: u32,
    pub fall: u32,
    /// Accepted HTTP status codes; empty accepts 200..400
    pub expected_statuses: Vec<u16>,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "/".to_string(),
            interval_secs: 30,
            timeout_secs: 5,
            rise: 1,
            fall: 3,
            expected_statuses: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteGroup {
    pub id: String,
    pub name: String,
    pub comment: String,
    pub sort_order: i32,
}

impl Default for SiteGroup {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            comment: String::new(),
            sort_order: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamRouteConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub listen_port: u16,
    /// Target host:port list (e.g. ["127.0.0.1:5432"])
    pub upstreams: Vec<String>,
    pub lb_strategy: LoadBalanceStrategy,
    pub proxy_protocol: bool,
    pub connect_timeout_secs: u64,
    pub comment: String,
}

impl Default for StreamRouteConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "tcp-stream".to_string(),
            enabled: true,
            listen_port: 0,
            upstreams: Vec::new(),
            lb_strategy: LoadBalanceStrategy::RoundRobin,
            proxy_protocol: false,
            connect_timeout_secs: 10,
            comment: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyModulesConfig {
    pub sqli: ModuleMode,
    pub xss: ModuleMode,
    pub rce: ModuleMode,
    pub code_injection: ModuleMode,
    pub path_traversal: ModuleMode,
    pub file_include: ModuleMode,
    pub file_upload: ModuleMode,
    pub ssti: ModuleMode,
    pub ssrf: ModuleMode,
    pub xxe: ModuleMode,
    pub deserialization: ModuleMode,
    pub dotnet_deser: ModuleMode,
    pub graphql: ModuleMode,
    pub protocol: ModuleMode,
    pub csrf: ModuleMode,
    pub response_dlp: ModuleMode,
    pub anti_ai_scanner: ModuleMode,
}

impl Default for PolicyModulesConfig {
    fn default() -> Self {
        Self {
            sqli: ModuleMode::Default,
            xss: ModuleMode::Default,
            rce: ModuleMode::Default,
            code_injection: ModuleMode::Default,
            path_traversal: ModuleMode::Default,
            file_include: ModuleMode::Default,
            file_upload: ModuleMode::Default,
            ssti: ModuleMode::Default,
            ssrf: ModuleMode::Default,
            xxe: ModuleMode::Default,
            deserialization: ModuleMode::Default,
            dotnet_deser: ModuleMode::Default,
            graphql: ModuleMode::Default,
            protocol: ModuleMode::Default,
            csrf: ModuleMode::Disable,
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
    /// Execution priority (lower runs first; drag-and-drop reorderable)
    #[serde(default)]
    pub priority: i32,
    /// Creator / last modifier username
    #[serde(default = "default_rule_author")]
    pub author: String,
    /// Evaluation phase: "request" (default) | "response" (for resp_header/resp_body/status_code rules)
    #[serde(default = "default_rule_phase")]
    pub phase: String,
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

impl Default for CustomRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            priority: 0,
            author: default_rule_author(),
            phase: default_rule_phase(),
            target: default_rule_target(),
            header_name: None,
            match_type: default_rule_match_type(),
            pattern: String::new(),
            conditions: Vec::new(),
            match_mode: default_match_mode(),
            action: "block".to_string(),
            score: default_rule_score(),
            comment: String::new(),
        }
    }
}

impl CustomRule {
    pub fn is_response_phase(&self) -> bool {
        if self.phase.eq_ignore_ascii_case("response") {
            return true;
        }
        self.conditions.iter().any(|c| {
            matches!(
                c.key.as_str(),
                "resp_header" | "full_resp_headers" | "resp_body" | "status_code"
            )
        })
    }
}

fn default_rule_author() -> String {
    "admin".to_string()
}

fn default_rule_phase() -> String {
    "request".to_string()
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
    /// "rate" (request rate) | "error_rate" (high-frequency error status code limiting)
    #[serde(default = "default_cc_rule_type")]
    pub rule_type: String,
    /// Custom HTTP status codes tracked when `rule_type == "error_rate"` (empty = all 4xx/5xx)
    #[serde(default)]
    pub error_status_codes: Vec<u16>,
    /// Counting dimension: "ip" | "session_cookie" | "session_header" | "session_query"
    #[serde(default = "default_cc_count_by")]
    pub count_by: String,
    /// Cookie/Header/Query parameter name when `count_by != "ip"`
    #[serde(default)]
    pub session_key: String,
    /// Block scope: "site" (whole site) | "matched_url" (only URLs matching `path_prefix`)
    #[serde(default = "default_cc_block_scope")]
    pub block_scope: String,
    /// Optional User-Agent substring condition
    #[serde(default)]
    pub user_agent_contains: String,
    /// Optional IP Group ID condition (rule applies only to IPs in this group)
    #[serde(default)]
    pub ip_group_id: Option<String>,
    /// Exempt IP Group IDs skipped by this rule
    #[serde(default)]
    pub exempt_ip_groups: Vec<String>,
    /// Counting window in seconds (1..=1800, up to 30 minutes)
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

impl Default for CcRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "CC Rate Rule".to_string(),
            enabled: true,
            site_id: None,
            path_prefix: default_root_path(),
            rule_type: default_cc_rule_type(),
            error_status_codes: Vec::new(),
            count_by: default_cc_count_by(),
            session_key: String::new(),
            block_scope: default_cc_block_scope(),
            user_agent_contains: String::new(),
            ip_group_id: None,
            exempt_ip_groups: Vec::new(),
            window_secs: default_cc_window(),
            max_requests: default_cc_max(),
            action: CcAction::Challenge,
            ban_secs: default_cc_ban(),
            comment: String::new(),
        }
    }
}

fn default_cc_rule_type() -> String {
    "rate".to_string()
}

fn default_cc_count_by() -> String {
    "ip".to_string()
}

fn default_cc_block_scope() -> String {
    "site".to_string()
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
#[serde(default)]
pub struct DnsProviderConfig {
    pub id: String,
    pub name: String,
    /// "cloudflare" | "aliyun" | "dnspod"
    pub provider: String,
    /// Cloudflare API Token (or blank for Aliyun/DNSPod)
    pub api_token: String,
    /// Aliyun AccessKeyId / Tencent Cloud SecretId
    pub access_key_id: String,
    /// Aliyun AccessKeySecret / Tencent Cloud SecretKey
    pub access_key_secret: String,
    pub comment: String,
    pub created_at: String,
}

impl Default for DnsProviderConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            provider: "cloudflare".to_string(),
            api_token: String::new(),
            access_key_id: String::new(),
            access_key_secret: String::new(),
            comment: String::new(),
            created_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SslCertConfig {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub cert_path: String,
    pub key_path: String,
    pub self_signed: bool,
    /// "upload" | "self_signed" | "acme"
    pub source: String,
    /// Public key algorithm label (e.g. "ECDSA P-256", "RSA 2048")
    pub key_algorithm: String,
    pub issuer: String,
    pub fingerprint_sha256: String,
    pub acme_directory: Option<String>,
    pub acme_email: Option<String>,
    /// "http-01" | "dns-01"
    pub challenge_type: Option<String>,
    pub dns_provider_id: Option<String>,
    pub auto_renew: bool,
    pub last_renew_error: Option<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
}

impl Default for SslCertConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            domains: Vec::new(),
            cert_path: String::new(),
            key_path: String::new(),
            self_signed: false,
            source: "upload".to_string(),
            key_algorithm: String::new(),
            issuer: String::new(),
            fingerprint_sha256: String::new(),
            acme_directory: None,
            acme_email: None,
            challenge_type: None,
            dns_provider_id: None,
            auto_renew: false,
            last_renew_error: None,
            created_at: String::new(),
            expires_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteCaptchaConfig {
    pub enabled: bool,
    /// Challenge mode: "pow" (PoW click/auto) | "slide" (behavioral trajectory + PoW) | "strict" (slide + telemetry + higher difficulty)
    pub mode: String,
    /// Leading zero bits for SHA-256 PoW (8..20, default 12 ≈ 10-40ms in browser)
    pub difficulty: u8,
    /// Validity of signed challenge cookie in seconds
    pub ttl_secs: u64,
    /// Optional path prefixes; empty means whole site
    pub paths: Vec<String>,
    /// Optional trigger conditions (when non-empty, only challenge matching requests)
    pub trigger_conditions: Vec<RuleCondition>,
    /// Optional exempt conditions (matching requests bypass challenge)
    pub exempt_conditions: Vec<RuleCondition>,
    /// Inspect browser anti-automation telemetry (webdriver, CDP markers, Event.isTrusted, viewport) when submitted
    pub verify_browser_telemetry: bool,
    /// Require browser telemetry payload on HTML challenge verifications (blocks raw HTTP PoW solvers)
    pub require_browser_telemetry: bool,
}

impl Default for SiteCaptchaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "pow".to_string(),
            difficulty: 12,
            ttl_secs: 3600,
            paths: Vec::new(),
            trigger_conditions: Vec::new(),
            exempt_conditions: Vec::new(),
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
    /// (Default) Adds semantic scope-safe identifier mangling, multi-wrapper rotating dual-cipher string vault, string sharding, operator proxies, and opaque predicates
    #[default]
    Standard,
    /// Adds dynamic branching state-machine control-flow flattening, runtime-seeded MBA, double-indirection decoders, and self-obfuscated runtime
    Aggressive,
    /// Maximum anti-reverse-engineering: full dynamic branching CFF, heavy operator/call proxies, variable-dependent bitwise MBA, multi-shard strings, runtime self-obfuscation, and decoy CFG webs
    Extreme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HtmlProtectMode {
    /// SSR-hydration & strict-CSP safe: randomized HTML entities, attribute/tag polymorphism, and inline `<script>` AST obfuscation
    #[default]
    Entity,
    /// Hardcore full-page encrypted shell (surpasses SafeLine Chaos): scatters dual-cipher encrypted HTML shards across decoy DOM nodes and decrypts via an AST-obfuscated bootloader
    Shell,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteDynamicConfig {
    pub enabled: bool,
    pub protect_html: bool,
    pub protect_js: bool,
    /// HTML protection mode ("entity" = SSR/CSP safe | "shell" = full-page encrypted vault shell)
    pub html_mode: HtmlProtectMode,
    /// Polymorphic AST obfuscation depth ("light" | "standard" | "aggressive" | "extreme")
    pub strength: DynamicStrength,
    /// Inject cryptographic anti-beautify key binding + CSP-safe anti-DevTools & anti-hook runtime guard
    pub anti_debug: bool,
    /// Inject a subtle dynamic SVG text watermark overlay into HTML responses
    pub watermark_enabled: bool,
    /// Watermark text template (supports `{{client_ip}}` and `{{site}}`)
    pub watermark_text: String,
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
            html_mode: HtmlProtectMode::Entity,
            strength: DynamicStrength::Standard,
            anti_debug: false,
            watermark_enabled: false,
            watermark_text: String::new(),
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
    /// Active background upstream polling interval in seconds (0 = passive on-traffic check only)
    pub check_interval_secs: u64,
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
            check_interval_secs: 0,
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
pub struct ExternalAuthProvider {
    pub id: String,
    pub name: String,
    /// "oidc" | "cas" | "ldap" | "github" | "wecom" | "dingtalk"
    pub kind: String,
    pub enabled: bool,
    pub client_id: String,
    pub client_secret: String,
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: String,
    pub redirect_uri: String,
    pub scopes: String,
    pub ldap_url: String,
    pub ldap_base_dn: String,
    pub ldap_bind_dn: String,
    pub ldap_bind_password: String,
    pub ldap_user_filter: String,
    pub outbound_proxy: String,
    pub auto_approve: bool,
    pub require_totp: bool,
}

impl Default for ExternalAuthProvider {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: "oidc".to_string(),
            enabled: true,
            client_id: String::new(),
            client_secret: String::new(),
            auth_url: String::new(),
            token_url: String::new(),
            userinfo_url: String::new(),
            redirect_uri: String::new(),
            scopes: "openid profile email".to_string(),
            ldap_url: String::new(),
            ldap_base_dn: String::new(),
            ldap_bind_dn: String::new(),
            ldap_bind_password: String::new(),
            ldap_user_filter: "(uid={username})".to_string(),
            outbound_proxy: String::new(),
            auto_approve: true,
            require_totp: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SsoUserApproval {
    pub id: String,
    pub username: String,
    pub email: String,
    pub provider_id: String,
    /// "pending" | "approved" | "rejected"
    pub status: String,
    pub totp_secret: Option<String>,
    pub totp_enabled: bool,
    pub created_at: String,
}

impl Default for SsoUserApproval {
    fn default() -> Self {
        Self {
            id: String::new(),
            username: String::new(),
            email: String::new(),
            provider_id: String::new(),
            status: "pending".to_string(),
            totp_secret: None,
            totp_enabled: false,
            created_at: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GlobalSsoConfig {
    pub enabled: bool,
    pub title: String,
    pub ttl_secs: u64,
    pub pass_headers_to_upstream: bool,
    pub users: Vec<SiteAuthUser>,
    pub providers: Vec<ExternalAuthProvider>,
    pub external_users: Vec<SsoUserApproval>,
}

impl Default for GlobalSsoConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            title: "NanoWAF Single Sign-On".to_string(),
            ttl_secs: 86_400,
            pass_headers_to_upstream: true,
            users: Vec::new(),
            providers: Vec::new(),
            external_users: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertChannel {
    pub id: String,
    pub name: String,
    /// "dingtalk" | "feishu" | "wecom" | "webhook" | "syslog" | "email" | "telegram" | "discord"
    pub kind: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Webhook URL, "host:port" for Syslog UDP, SMTP host:port for email, or Bot token for Telegram
    pub endpoint: String,
    #[serde(default)]
    pub secret: Option<String>,
    /// Optional site names/IDs filter (empty = all sites)
    #[serde(default)]
    pub site_ids: Vec<String>,
    /// Optional alert categories filter (empty = all categories)
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub smtp_username: String,
    #[serde(default)]
    pub smtp_from: String,
    #[serde(default)]
    pub smtp_to: Vec<String>,
    #[serde(default)]
    pub smtp_use_tls: bool,
    #[serde(default)]
    pub telegram_chat_id: String,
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
    pub on_bot: bool,
    pub on_auth: bool,
    pub on_waiting_room: bool,
    pub on_report: bool,
    pub on_system: bool,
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
            on_bot: false,
            on_auth: false,
            on_waiting_room: false,
            on_report: true,
            on_system: true,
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
    #[serde(default = "default_api_token_role")]
    pub role: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

fn default_api_token_role() -> String {
    "admin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleSecurityConfig {
    pub brand_name: String,
    pub login_subtitle: String,
    pub accent_color: String,
    pub logo_light_data_url: String,
    pub logo_dark_data_url: String,
    pub favicon_data_url: String,
    pub login_captcha_enabled: bool,
    pub max_login_failures: usize,
    pub lockout_secs: u64,
    pub session_ttl_hours: u64,
    /// Optional IP/CIDR allowlist restricting access to the Admin Console (empty = unrestricted)
    pub allow_ips: Vec<String>,
    /// Require Admin authentication (session cookie or API token) for `/metrics`
    pub metrics_require_auth: bool,
    /// Optional Console OIDC third-party login
    pub oidc_enabled: bool,
    pub oidc_auth_url: String,
    pub oidc_token_url: String,
    pub oidc_userinfo_url: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_redirect_uri: String,
    pub oidc_default_role: String,
    /// Optional Console CAS third-party login
    pub cas_enabled: bool,
    pub cas_server_url: String,
    pub cas_service_url: String,
    pub cas_default_role: String,
}

impl Default for ConsoleSecurityConfig {
    fn default() -> Self {
        Self {
            brand_name: "NanoWAF".to_string(),
            login_subtitle: "Single-binary Rust Web Application Firewall".to_string(),
            accent_color: "#ea580c".to_string(),
            logo_light_data_url: String::new(),
            logo_dark_data_url: String::new(),
            favicon_data_url: String::new(),
            login_captcha_enabled: false,
            max_login_failures: 5,
            lockout_secs: 60,
            session_ttl_hours: 24,
            allow_ips: Vec::new(),
            metrics_require_auth: false,
            oidc_enabled: false,
            oidc_auth_url: String::new(),
            oidc_token_url: String::new(),
            oidc_userinfo_url: String::new(),
            oidc_client_id: String::new(),
            oidc_client_secret: String::new(),
            oidc_redirect_uri: String::new(),
            oidc_default_role: "operator".to_string(),
            cas_enabled: false,
            cas_server_url: String::new(),
            cas_service_url: String::new(),
            cas_default_role: "operator".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterConfig {
    /// "standalone" | "master" | "slave"
    pub role: String,
    pub node_id: String,
    pub node_name: String,
    /// Master Admin Console base URL (when role == "slave"), e.g. "http://10.0.0.1:9090"
    pub master_url: String,
    /// Shared HMAC/Bearer pairing token between Master and Slaves
    pub pairing_token: String,
    /// Slave pull interval in seconds (5..3600)
    pub sync_interval_secs: u64,
    pub sync_sites: bool,
    pub sync_certs: bool,
    pub sync_rules: bool,
    pub last_sync_at: Option<String>,
    pub last_sync_error: Option<String>,
    pub last_snapshot_hash: Option<String>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            role: "standalone".to_string(),
            node_id: format!("node-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
            node_name: "nanowaf-node".to_string(),
            master_url: String::new(),
            pairing_token: String::new(),
            sync_interval_secs: 30,
            sync_sites: true,
            sync_certs: true,
            sync_rules: true,
            last_sync_at: None,
            last_sync_error: None,
            last_snapshot_hash: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    pub enabled: bool,
    /// OpenAI-compatible API base URL (e.g. "https://api.openai.com/v1")
    pub api_base_url: String,
    pub api_key: String,
    pub model: String,
    /// Enable built-in HTTP MCP JSON-RPC endpoint (`POST /api/mcp`)
    pub mcp_enabled: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_base_url: "https://api.openai.com/v1".to_string(),
            api_key: String::new(),
            model: "gpt-4o-mini".to_string(),
            mcp_enabled: true,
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
#[serde(default)]
pub struct StorageConfig {
    pub enabled: bool,
    /// Path to embedded SQLite WAL database (empty = in-memory only)
    pub db_path: String,
    /// Retention period in days for security events, challenge logs, metrics & audit logs
    pub retention_days: u32,
    /// Retention period in days for full access logs
    pub access_log_retention_days: u32,
    /// Record per-request access logs to SQLite (can be overridden per site)
    pub access_log_enabled: bool,
    /// Soft maximum DB size in MB before triggering aggressive cleanup
    pub max_db_mb: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            db_path: "data/nanowaf.db".to_string(),
            retention_days: 30,
            access_log_retention_days: 7,
            access_log_enabled: true,
            max_db_mb: 2048,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportSchedule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// "daily" | "weekly" | "monthly"
    pub frequency: String,
    /// UTC hour (0..23) when the scheduled report triggers
    pub hour_utc: u8,
    pub site_filter: Option<String>,
    /// Also push a report summary notification through enabled Alert channels
    pub notify_alerts: bool,
    pub last_run_at: Option<String>,
}

impl Default for ReportSchedule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: "Scheduled Security Report".to_string(),
            enabled: true,
            frequency: "daily".to_string(),
            hour_utc: 8,
            site_filter: None,
            notify_alerts: true,
            last_run_at: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoConfig {
    pub city_db_path: Option<String>,
    pub asn_db_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSubscription {
    pub id: String,
    pub name: String,
    /// "ip_group" | "ja4" | "web_rules"
    pub kind: String,
    pub url: String,
    pub enabled: bool,
    pub interval_mins: u64,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
    pub item_count: usize,
}

impl Default for RuleSubscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            kind: "ip_group".to_string(),
            url: String::new(),
            enabled: true,
            interval_mins: 360,
            last_sync_at: None,
            last_error: None,
            item_count: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginRegistryConfig {
    pub id: String,
    pub name: String,
    /// Remote repository `index.json` URL (e.g. GitHub raw or internal HTTP server)
    pub index_url: String,
    pub enabled: bool,
    pub last_sync_at: Option<String>,
    pub last_error: Option<String>,
    pub plugin_count: usize,
}

impl Default for PluginRegistryConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            index_url: String::new(),
            enabled: true,
            last_sync_at: None,
            last_error: None,
            plugin_count: 0,
        }
    }
}

pub fn default_plugin_registries() -> Vec<PluginRegistryConfig> {
    vec![PluginRegistryConfig {
        id: "official-github".to_string(),
        name: "NanoWAF 官方插件市场 (GitHub)".to_string(),
        index_url: crate::plugins::OFFICIAL_GITHUB_INDEX_URL.to_string(),
        enabled: true,
        last_sync_at: None,
        last_error: None,
        plugin_count: 9,
    }]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub geo: GeoConfig,
    #[serde(default)]
    pub report_schedules: Vec<ReportSchedule>,
    #[serde(default)]
    pub rule_subscriptions: Vec<RuleSubscription>,
    #[serde(default = "default_routes")]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub site_groups: Vec<SiteGroup>,
    #[serde(default)]
    pub stream_routes: Vec<StreamRouteConfig>,
    #[serde(default)]
    pub certs: Vec<SslCertConfig>,
    #[serde(default)]
    pub dns_providers: Vec<DnsProviderConfig>,
    #[serde(default)]
    pub l1_web: L1WebConfig,
    #[serde(default)]
    pub policy_modules: PolicyModulesConfig,
    #[serde(default)]
    pub l2_agent: L2AgentConfig,
    #[serde(default)]
    pub stealth: StealthAntiAiConfig,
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
    pub cluster: ClusterConfig,
    #[serde(default)]
    pub ai: AiConfig,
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
    #[serde(default = "default_plugin_registries")]
    pub plugin_registries: Vec<PluginRegistryConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            storage: StorageConfig::default(),
            geo: GeoConfig::default(),
            report_schedules: Vec::new(),
            rule_subscriptions: Vec::new(),
            routes: default_routes(),
            site_groups: Vec::new(),
            stream_routes: Vec::new(),
            certs: Vec::new(),
            dns_providers: Vec::new(),
            l1_web: L1WebConfig::default(),
            policy_modules: PolicyModulesConfig::default(),
            l2_agent: L2AgentConfig::default(),
            stealth: StealthAntiAiConfig::default(),
            schema: SchemaConfig::default(),
            nanoscore: NanoScoreConfig::default(),
            response_guard: ResponseGuardConfig::default(),
            sso: GlobalSsoConfig::default(),
            alerts: AlertConfig::default(),
            error_pages: CustomErrorPagesConfig::default(),
            console_security: ConsoleSecurityConfig::default(),
            cluster: ClusterConfig::default(),
            ai: AiConfig::default(),
            custom_rules: Vec::new(),
            ip_lists: Vec::new(),
            ip_groups: Vec::new(),
            ja4_blacklist: default_ja4_blacklist(),
            cc_rules: Vec::new(),
            api_tokens: Vec::new(),
            plugin_registries: default_plugin_registries(),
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
            r.sync_upstreams();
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
        let mut seen = std::collections::HashSet::with_capacity(
            self.server.ip_allowlist.len() + self.ip_lists.len(),
        );
        let mut out = Vec::with_capacity(self.server.ip_allowlist.len());
        for cidr in &self.server.ip_allowlist {
            if seen.insert(cidr.as_str()) {
                out.push(cidr.clone());
            }
        }
        for e in &self.ip_lists {
            if e.enabled && e.list_type == "allow" && seen.insert(e.cidr.as_str()) {
                out.push(e.cidr.clone());
            }
        }
        for g in &self.ip_groups {
            if g.enabled && g.list_type == "allow" {
                for cidr in &g.cidrs {
                    if seen.insert(cidr.as_str()) {
                        out.push(cidr.clone());
                    }
                }
            }
        }
        out
    }

    pub fn effective_denylist(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::with_capacity(
            self.server.ip_denylist.len() + self.ip_lists.len(),
        );
        let mut out = Vec::with_capacity(self.server.ip_denylist.len());
        for cidr in &self.server.ip_denylist {
            if seen.insert(cidr.as_str()) {
                out.push(cidr.clone());
            }
        }
        for e in &self.ip_lists {
            if e.enabled && e.list_type == "deny" && seen.insert(e.cidr.as_str()) {
                out.push(e.cidr.clone());
            }
        }
        for g in &self.ip_groups {
            if g.enabled && g.list_type == "deny" {
                for cidr in &g.cidrs {
                    if seen.insert(cidr.as_str()) {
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
        let canon_path = crate::normalize::canonicalize_path(path);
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
            if !path_matches_prefix(&canon_path, &route.path_prefix) {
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

    /// Returns true if incoming connections on `port` should parse HAProxy PROXY Protocol v1/v2.
    pub fn port_uses_proxy_protocol(&self, port: u16) -> bool {
        let default_port = parse_listen_host_port(&self.server.proxy_listen).1;
        if port == default_port && self.server.proxy_protocol_enabled {
            return true;
        }
        self.routes.iter().any(|r| {
            r.enabled
                && r.proxy_protocol
                && ((!r.listen_ports.is_empty() && r.listen_ports.contains(&port))
                    || (r.listen_ports.is_empty() && port == default_port))
        })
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

/// Canonical, segment-boundary-aware path prefix match (ASCII case-insensitive).
/// Prevents bypasses via `//`, `/./`, `/%61dmin`, `/admin;param`, `/Admin`, or `/public_secret` matching `/public`.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_raw = prefix.trim();
    if p_raw.is_empty() {
        return false;
    }
    let canon_path = crate::normalize::canonicalize_path(path);
    let path_l = canon_path.to_ascii_lowercase();
    if p_raw == "/" {
        return path_l.starts_with('/');
    }
    let explicit_trailing_slash = p_raw.ends_with('/');
    let canon_prefix = crate::normalize::canonicalize_path(p_raw);
    let pref_l = canon_prefix.to_ascii_lowercase();
    if pref_l == "/" {
        return path_l.starts_with('/');
    }
    if explicit_trailing_slash {
        let with_slash = format!("{pref_l}/");
        path_l.starts_with(&with_slash)
    } else {
        path_l == pref_l
            || (path_l.starts_with(&pref_l) && path_l.as_bytes().get(pref_l.len()) == Some(&b'/'))
    }
}

pub fn strip_host_port(host: &str) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed.starts_with('[') {
        if let Some(end) = trimmed.find(']') {
            return trimmed[..=end].to_string();
        }
        return trimmed;
    }
    let without_port = match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => trimmed.as_str(),
    };
    without_port.trim_end_matches('.').to_string()
}

/// Returns host match specificity: 3 = exact domain, 2 = wildcard (`*.example.com`), 1 = catch-all (`*`/empty), 0 = no match.
pub fn match_host_rank(patterns: &[String], req_host: Option<&str>) -> u8 {
    if patterns.is_empty() {
        return 1;
    }
    let mut best = 0u8;
    for pat in patterns {
        let p = pat.trim().to_ascii_lowercase().trim_end_matches('.').to_string();
        if p.is_empty() || p == "*" || p == "_" {
            best = best.max(1);
            continue;
        }
        let Some(h_raw) = req_host else {
            continue;
        };
        let h = h_raw.trim_end_matches('.');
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
    if plain.is_empty() || stored.is_empty() {
        return false;
    }
    if let Some(rest) = stored.strip_prefix("sha256$") {
        if let Some((salt, expected_hex)) = rest.split_once('$') {
            if salt.is_empty() || expected_hex.is_empty() {
                return false;
            }
            let actual = salted_sha256_rounds(salt, plain);
            return constant_time_eq(actual.as_bytes(), expected_hex.as_bytes());
        }
        return false;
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

/// Async Forward-Confirmed Reverse DNS (FCrDNS) friendly search-engine crawler verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifyBotConfig {
    /// "off" (default) | "allow" (exempt verified real bots from CAPTCHA/CC/WaitingRoom, log fakes)
    /// | "strict" (exempt verified real bots and block spoofed crawler UAs with 403)
    pub mode: String,
    /// Enabled search-engine crawlers: ["google", "bing", "baidu", "yandex", "sogou", "apple"]
    pub bots: Vec<String>,
    /// Optional explicit DNS resolver address (e.g. "8.8.8.8:53"); empty uses /etc/resolv.conf
    pub dns_server: Option<String>,
    /// Per-lookup DNS timeout in milliseconds (clamped 200..=5000)
    pub timeout_ms: u64,
    /// Positive FCrDNS cache TTL in seconds (clamped 60..=86400; negative cache uses TTL/6)
    pub cache_ttl_secs: u64,
}

impl VerifyBotConfig {
    pub fn is_enabled(&self) -> bool {
        matches!(
            self.mode.trim().to_ascii_lowercase().as_str(),
            "allow" | "on" | "strict"
        )
    }

    pub fn is_strict(&self) -> bool {
        self.mode.trim().eq_ignore_ascii_case("strict")
    }
}

impl Default for VerifyBotConfig {
    fn default() -> Self {
        Self {
            mode: "off".to_string(),
            bots: vec![
                "google".to_string(),
                "bing".to_string(),
                "baidu".to_string(),
                "yandex".to_string(),
                "sogou".to_string(),
            ],
            dns_server: None,
            timeout_ms: 1500,
            cache_ttl_secs: 3600,
        }
    }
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
    /// Optional base directory restricting `static_root` for Static sites created via Admin API
    pub static_base_dir: Option<String>,
    /// Optional path to write persistent JSONL security audit logs
    pub audit_log_path: Option<String>,
    /// Optional HTTPS TLS certificate & private key PEM paths for direct TLS termination
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
    /// Global enabled TLS protocol versions (default: ["TLSv1.2", "TLSv1.3"])
    pub ssl_protocols: Vec<String>,
    /// Global TLS cipher profile: "modern" | "intermediate" | "compatible"
    pub ssl_cipher_profile: String,
    /// Enable HAProxy PROXY Protocol v1/v2 parsing on the default proxy listener
    pub proxy_protocol_enabled: bool,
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
    /// Async FCrDNS friendly search-engine crawler verification (Googlebot, Bingbot, Baiduspider, etc.)
    pub verify_bot: VerifyBotConfig,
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
            static_base_dir: None,
            audit_log_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            ssl_protocols: vec!["TLSv1.2".to_string(), "TLSv1.3".to_string()],
            ssl_cipher_profile: "intermediate".to_string(),
            proxy_protocol_enabled: false,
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
            verify_bot: VerifyBotConfig::default(),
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
    /// Application delivery mode: "reverse_proxy" | "static" | "redirect"
    pub site_type: SiteType,
    /// Optional site group ID for organizing applications
    pub group_id: Option<String>,
    /// Domain patterns (e.g. ["example.com", "*.example.com"]); empty or ["*"] matches all hosts
    pub hosts: Vec<String>,
    /// Optional per-site custom listen ports (e.g. [80, 443] or [8081]); empty inherits global `server.proxy_listen`
    pub listen_ports: Vec<u16>,
    pub path_prefix: String,
    pub upstream: String,
    /// Optional multiple upstream URLs for load balancing
    pub upstreams: Vec<String>,
    /// Rich upstream targets with weight, backup (active-standby) and enabled flags
    pub upstream_targets: Vec<UpstreamTarget>,
    /// Load balancing strategy: "round_robin" | "active_standby" | "ip_hash" | "least_conn"
    pub lb_strategy: LoadBalanceStrategy,
    /// Active upstream HTTP/TCP health check policy
    pub health_check: HealthCheckConfig,
    /// Enable periodic dynamic DNS resolution for domain-based upstreams
    pub dynamic_resolve: bool,
    /// Root directory when `site_type == Static`
    pub static_root: String,
    /// Directory index file names for static sites
    pub index_files: Vec<String>,
    /// Fall back to first index file on 404 (for SPA apps) when `site_type == Static`
    pub spa_fallback: bool,
    /// Target URL when `site_type == Redirect`
    pub redirect_url: String,
    /// HTTP status code when `site_type == Redirect` (301/302/307/308)
    pub redirect_code: u16,
    /// Forward original client `Host` header + `X-Forwarded-Host`/`X-Forwarded-Proto`
    pub preserve_host: bool,
    /// Automatically redirect plain HTTP traffic to HTTPS (skips `/.well-known/acme-challenge/`)
    pub force_https: bool,
    /// Optional custom HTTPS port for HTTP -> HTTPS redirect (None = 443)
    pub https_port: Option<u16>,
    /// Emit Strict-Transport-Security header on HTTPS responses
    pub hsts_enabled: bool,
    pub hsts_max_age: u64,
    pub hsts_include_subdomains: bool,
    /// Advertise HTTP/2 via TLS ALPN and accept HTTP/2 requests
    pub http2_enabled: bool,
    /// Use HTTP/2 when connecting to HTTPS upstreams (falls back to HTTP/1.1 if unsupported)
    pub upstream_http2: bool,
    /// Permit WebSocket (`Upgrade: websocket`) bidirectional tunneling
    pub websocket_enabled: bool,
    /// Compress eligible text responses with gzip when accepted by client
    pub gzip_enabled: bool,
    /// Compress eligible text responses with brotli when accepted by client
    pub brotli_enabled: bool,
    /// Minimum response size in bytes before applying gzip/brotli compression
    pub compress_min_bytes: usize,
    /// Accept HAProxy PROXY Protocol v1/v2 on this site's listener port(s)
    pub proxy_protocol: bool,
    /// Optional per-site SSL protocol override (empty inherits global `server.ssl_protocols`)
    pub ssl_protocols: Vec<String>,
    /// Optional per-site access log override (None inherits `storage.access_log_enabled`)
    pub access_log_enabled: Option<bool>,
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
    /// Optional per-site semantic protection module overrides (None inherits global `policy_modules`)
    pub policy_modules: Option<PolicyModulesConfig>,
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
            site_type: SiteType::ReverseProxy,
            group_id: None,
            hosts: Vec::new(),
            listen_ports: Vec::new(),
            path_prefix: "/".to_string(),
            upstream: "http://127.0.0.1:3000".to_string(),
            upstreams: Vec::new(),
            upstream_targets: Vec::new(),
            lb_strategy: LoadBalanceStrategy::RoundRobin,
            health_check: HealthCheckConfig::default(),
            dynamic_resolve: false,
            static_root: String::new(),
            index_files: vec!["index.html".to_string(), "index.htm".to_string()],
            spa_fallback: false,
            redirect_url: String::new(),
            redirect_code: 301,
            preserve_host: false,
            force_https: false,
            https_port: None,
            hsts_enabled: false,
            hsts_max_age: 31_536_000,
            hsts_include_subdomains: false,
            http2_enabled: true,
            upstream_http2: false,
            websocket_enabled: true,
            gzip_enabled: false,
            brotli_enabled: false,
            compress_min_bytes: 1024,
            proxy_protocol: false,
            ssl_protocols: Vec::new(),
            access_log_enabled: None,
            mode: None,
            cert_id: None,
            deceive_enabled: true,
            schema_enabled: None,
            maintenance_mode: false,
            sso_enabled: false,
            policy_modules: None,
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

impl RouteConfig {
    /// Keep legacy `upstream`, `upstreams`, and rich `upstream_targets` consistently synchronized.
    pub fn sync_upstreams(&mut self) {
        self.upstream_targets
            .retain(|t| !t.url.trim().is_empty());
        for t in &mut self.upstream_targets {
            t.url = t.url.trim().to_string();
            if t.weight == 0 {
                t.weight = 1;
            }
        }
        self.upstreams.retain(|u| !u.trim().is_empty());
        for u in &mut self.upstreams {
            *u = u.trim().to_string();
        }
        self.upstream = self.upstream.trim().to_string();

        if !self.upstream_targets.is_empty() {
            let urls: Vec<String> = self
                .upstream_targets
                .iter()
                .filter(|t| t.enabled)
                .map(|t| t.url.clone())
                .collect();
            if !urls.is_empty() {
                self.upstreams = urls;
                self.upstream = self.upstreams[0].clone();
            } else {
                self.upstreams = self.upstream_targets.iter().map(|t| t.url.clone()).collect();
                self.upstream = self.upstream_targets[0].url.clone();
            }
        } else {
            if self.upstreams.is_empty() && !self.upstream.is_empty() {
                self.upstreams.push(self.upstream.clone());
            } else if self.upstream.is_empty() && !self.upstreams.is_empty() {
                self.upstream = self.upstreams[0].clone();
            }
            self.upstream_targets = self
                .upstreams
                .iter()
                .map(|u| UpstreamTarget {
                    url: u.clone(),
                    weight: 1,
                    backup: false,
                    enabled: true,
                })
                .collect();
        }
        if self.index_files.is_empty() {
            self.index_files = vec!["index.html".to_string(), "index.htm".to_string()];
        }
        if !matches!(self.redirect_code, 301 | 302 | 307 | 308) {
            self.redirect_code = 301;
        }
        if self.health_check.path.trim().is_empty() {
            self.health_check.path = "/".to_string();
        }
        self.health_check.interval_secs = self.health_check.interval_secs.clamp(5, 3600);
        self.health_check.timeout_secs = self.health_check.timeout_secs.clamp(1, 60);
        self.health_check.rise = self.health_check.rise.max(1);
        self.health_check.fall = self.health_check.fall.max(1);
    }

    pub fn effective_targets(&self) -> Vec<UpstreamTarget> {
        if !self.upstream_targets.is_empty() {
            let enabled: Vec<UpstreamTarget> = self
                .upstream_targets
                .iter()
                .filter(|t| t.enabled && !t.url.trim().is_empty())
                .cloned()
                .collect();
            if !enabled.is_empty() {
                return enabled;
            }
            return self.upstream_targets.clone();
        }
        if !self.upstreams.is_empty() {
            return self
                .upstreams
                .iter()
                .filter(|u| !u.trim().is_empty())
                .map(|u| UpstreamTarget {
                    url: u.clone(),
                    weight: 1,
                    backup: false,
                    enabled: true,
                })
                .collect();
        }
        if !self.upstream.trim().is_empty() {
            return vec![UpstreamTarget {
                url: self.upstream.clone(),
                weight: 1,
                backup: false,
                enabled: true,
            }];
        }
        Vec::new()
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
    /// Isolation scope for quarantine & silent sinkhole:
    /// - "ip_and_session" (default): correlate IP aliases + session/token/fingerprint (prevents same-IP header rotation)
    /// - "session_only" (NAT-safe / never ban by IP): isolate strictly by Authorization/session Cookie,
    ///   canary token, or exact client fingerprint without ever binding IP-wide aliases; also lets
    ///   session/canary sinkhole keep running even when `auto_ban_enabled = false`.
    pub ban_scope: String,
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
            ban_scope: "ip_and_session".to_string(),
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

impl L2AgentConfig {
    /// Returns true when configured for NAT-safe IP-free isolation (`ban_scope = "session_only"`).
    pub fn is_session_only_ban(&self) -> bool {
        self.ban_scope.trim().eq_ignore_ascii_case("session_only")
    }

    pub fn normalized_ban_scope(&self) -> &'static str {
        if self.is_session_only_ban() {
            "session_only"
        } else {
            "ip_and_session"
        }
    }
}

/// Stealth Anti-AI Pentest Configuration (`[stealth]`).
/// Eliminates WAF & honeypot tells that strong LLM pentest agents spot immediately,
/// while preserving all existing Chaos/Yarx/Sinkhole capabilities for traditional scanners.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StealthAntiAiConfig {
    /// Master switch: hide all WAF branding (`x-protected-by`, `blocked_by`, rule IDs/scores)
    /// and enable stealth anti-AI pentest defense.
    pub enabled: bool,
    /// In `deceive` mode, answer L1/L2 attack probes with upstream-mirrored "business-null"
    /// responses (empty 200 / 400 validation / 401 / 404 + natural jitter) instead of 403/429.
    pub silent_business_null: bool,
    /// Passively mirror real upstream headers, 404/400/200 JSON envelopes, known routes, and latency
    /// so Sinkhole returns real 404 on unknown random probe paths and schema-isomorphic stateful JSON on known routes.
    pub mirror_sinkhole: bool,
    /// Issue zero-tell salted encrypted RFC 4122 UUID v4 / 32-char hex canary tokens and passive ETag tracking
    /// (still verifies legacy `nw_` / custom-prefix tokens).
    pub stealth_canary: bool,
    /// Restrict multi-stack Chaos headers/HTML and cross-stack generic traps strictly to classic fingerprint/vuln scanners
    /// (Nuclei/EHole/WhatWeb/ObserverWard/Xray/fscan); never emit contradictory multi-stack headers to AI agents.
    pub chaos_scanners_only: bool,
    /// Detect low-and-slow AI differential parameter probing (paired benign/quote/boolean/encoding probes)
    /// and silently route to stealth isolation without raising 403/429 alarms.
    pub detect_differential_probes: bool,
    /// Neutral internal edge path prefix when stealth mode is active (legacy `/_nanowaf/...` remains accepted).
    pub edge_path_prefix: String,
    /// Neutral edge cookie prefix when stealth mode is active (e.g. `_v` instead of `nanowaf`).
    pub cookie_prefix: String,
}

impl Default for StealthAntiAiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            silent_business_null: true,
            mirror_sinkhole: true,
            stealth_canary: true,
            chaos_scanners_only: true,
            detect_differential_probes: true,
            edge_path_prefix: "/_v".to_string(),
            cookie_prefix: "_v".to_string(),
        }
    }
}

impl StealthAntiAiConfig {
    pub fn active_silent_business_null(&self) -> bool {
        self.enabled && self.silent_business_null
    }

    pub fn active_mirror_sinkhole(&self) -> bool {
        self.enabled && self.mirror_sinkhole
    }

    pub fn active_stealth_canary(&self) -> bool {
        self.enabled && self.stealth_canary
    }

    pub fn active_chaos_scanners_only(&self) -> bool {
        self.enabled && self.chaos_scanners_only
    }

    pub fn active_differential_probes(&self) -> bool {
        self.enabled && self.detect_differential_probes
    }

    pub fn normalized_edge_prefix(&self) -> String {
        let trimmed = self.edge_path_prefix.trim().trim_end_matches('/');
        if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.contains("..") {
            "/_v".to_string()
        } else {
            trimmed.to_string()
        }
    }
}
