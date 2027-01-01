//! NanoWAF Deception, Fingerprint Chaos, Stateless Canary & Yarx-Style Reverse POC Engine.
//!
//! Pure Rust, zero extra dependencies:
//! - Stateless keyed-XXH3 signed `nw_...` canary tokens for O(1) cross-IP entity correlation
//! - Multi-stack Fingerprint Chaos (strip real headers globally; poison scanners/suspects with
//!   contradictory multi-framework headers, cookies, HTML markers & rotating `/favicon.ico`)
//! - Yarx-style lightweight reverse POC engine (`path/query/body/header` named regex capture +
//!   dynamic `{{md5(v)}}`, `{{b64(v)}}`, `{{mul(a,b)}}`, `{{add(a,b)}}`, `{{token}}` evaluation)
//! - Silent deterministic Sinkhole responses with optional context-drain payload for confirmed AI agents
//! - Offline `import_yarx_pocs()` converter turning Xray YAML POCs into hot-reloadable TOML traps

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use crate::normalize::contains_ascii_ignore_case;
use crate::types::RequestContext;
use anyhow::Result;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_secret};

/// Prefix for stateless signed canary tokens so request scanning stays O(N) with near-zero false positives.
pub const CANARY_PREFIX: &str = "nw_";
/// 48-bit entity hash mask shared between legacy 64-bit tokens and zero-tell 122-bit stealth UUID/ETag tokens.
pub const CANARY_ENTITY_MASK_48: u64 = 0x0000_ffff_ffff_ffff;
const CANARY_B64_LEN: usize = 27; // 20 raw bytes encoded with base64url no-pad = 27 chars
const CANARY_TTL_SECS: u64 = 24 * 3600;
const FEISTEL_MASK_61: u64 = (1u64 << 61) - 1;
const STEALTH_MAC_MASK_34: u64 = (1u64 << 34) - 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderKV {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FingerprintConfig {
    pub enabled: bool,
    /// Real upstream technology headers to strip from ALL responses (safe, zero business impact).
    pub strip_headers: Vec<String>,
    /// "off" | "scanners_and_suspects" | "all_4xx"
    pub poison_mode: String,
    /// When true, inject ALL chaos headers & cookies together to light up every fingerprint rule at once.
    pub chaos_mode: bool,
    /// When true, replace scanner/suspect 404 responses with a multi-stack HTML fingerprint chaos page.
    pub chaos_html_on_scanner_4xx: bool,
    /// Compact HTML snippet containing multi-stack CMS/OA/Middleware fingerprint markers.
    pub chaos_html_snippet: String,
    /// When true, serve poisoned `/favicon.ico` bytes to scanners/suspects (defeats FOFA/EHole/ObserverWard icon hash).
    pub fake_favicon_enabled: bool,
    /// Optional path to a custom `.ico` file on disk.
    pub fake_favicon_path: Option<String>,
    /// When true (and no fixed `fake_favicon_path` is set), rotate across multiple valid synthetic ICO hashes.
    pub rotate_favicon: bool,
    /// Multi-stack contradictory headers (supports `{{token}}`) injected for scanners/suspects.
    /// Kept last so `toml::to_string_pretty` never emits primitive values after an array-of-tables.
    pub chaos_headers: Vec<HeaderKV>,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strip_headers: vec![
                "server".into(),
                "x-powered-by".into(),
                "x-aspnet-version".into(),
                "x-aspnetmvc-version".into(),
                "x-generator".into(),
                "via".into(),
            ],
            poison_mode: "scanners_and_suspects".into(),
            chaos_mode: true,
            chaos_headers: default_chaos_headers(),
            chaos_html_on_scanner_4xx: true,
            chaos_html_snippet: default_chaos_html(),
            fake_favicon_enabled: true,
            fake_favicon_path: None,
            rotate_favicon: true,
        }
    }
}

fn default_chaos_headers() -> Vec<HeaderKV> {
    vec![
        HeaderKV {
            name: "Server".into(),
            value: "Apache-Coyote/1.1 WebLogic/12.2.1.4.0 nginx/1.18.0 Microsoft-IIS/10.0 Jetty(9.4.43) openresty".into(),
        },
        HeaderKV {
            name: "X-Powered-By".into(),
            value: "PHP/7.4.3, ASP.NET, ThinkPHP, Express, Servlet/3.1, JBoss-AS/7".into(),
        },
        HeaderKV {
            name: "X-Jenkins".into(),
            value: "2.387.1".into(),
        },
        HeaderKV {
            name: "X-Confluence-Request-Time".into(),
            value: "1704067200000".into(),
        },
        HeaderKV {
            name: "X-Application-Context".into(),
            value: "application:production:8080".into(),
        },
        HeaderKV {
            name: "X-Drupal-Cache".into(),
            value: "HIT".into(),
        },
        HeaderKV {
            name: "X-Gitlab-Meta".into(),
            value: r#"{"correlation_id":"{{token}}"}"#.into(),
        },
        HeaderKV {
            name: "Set-Cookie".into(),
            value: "rememberMe=deleteMe; Path=/; HttpOnly".into(),
        },
        HeaderKV {
            name: "Set-Cookie".into(),
            value: "JSESSIONID={{token}}; Path=/; HttpOnly".into(),
        },
        HeaderKV {
            name: "Set-Cookie".into(),
            value: "PHPSESSID={{token}}; Path=/".into(),
        },
        HeaderKV {
            name: "Set-Cookie".into(),
            value: "ASP.NET_SessionId={{token}}; Path=/".into(),
        },
        HeaderKV {
            name: "Set-Cookie".into(),
            value: "grafana_session={{token}}; Path=/".into(),
        },
    ]
}

fn default_chaos_html() -> String {
    concat!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">",
        "<title>Portal - WebLogic / Jenkins / Confluence / RuoYi / Nacos / Weaver e-cology / Seeyon OA</title>",
        "<meta name=\"generator\" content=\"WordPress 6.1.1; Drupal 9; ThinkPHP 5.0.23; DedeCMS; Discuz! X3.4; JeecgBoot; Struts2\">",
        "<link rel=\"stylesheet\" href=\"/wp-content/themes/default/style.css\">",
        "<link rel=\"stylesheet\" href=\"/seeyon/common/css/default.css\">",
        "<link rel=\"stylesheet\" href=\"/weaver/weaver.common.util.string.StringUtil\">",
        "<link rel=\"stylesheet\" href=\"/webroot/decision/view/report\">",
        "</head><body><h1>404 Not Found</h1>",
        "<!-- Spring Boot Actuator / Swagger UI / Druid Stat View / phpMyAdmin / Zabbix / Grafana / GitLab / Kibana / Harbor / MinIO / Yongyou NC / Kingdee / Landray / Tongda OA / Fastjson / Shiro / JBoss / Tomcat -->",
        "<div style=\"display:none\" data-app=\"nacos-console\" data-ref=\"{{token}}\">",
        "<a href=\"/actuator/env\">actuator</a> <a href=\"/druid/index.html\">druid</a> ",
        "<a href=\"/nacos/v1/auth/users\">nacos</a> <a href=\"/swagger-ui.html\">swagger</a>",
        "</div></body></html>"
    )
    .to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LureDef {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "4xx" | "scanner" | "suspect" | "always" | "path_prefix:/..."
    #[serde(default = "default_lure_trigger")]
    pub trigger: String,
    /// "header" | "html_comment" | "html_script" | "robots"
    #[serde(default = "default_lure_place")]
    pub place: String,
    #[serde(default)]
    pub header_name: Option<String>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrapDef {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub query_regex: Option<String>,
    #[serde(default)]
    pub body_regex: Option<String>,
    #[serde(default)]
    pub header_name: Option<String>,
    #[serde(default)]
    pub header_regex: Option<String>,
    #[serde(default = "default_status_200")]
    pub status: u16,
    #[serde(default = "default_ct_json")]
    pub content_type: String,
    #[serde(default)]
    pub tarpit_ms: u64,
    /// "sinkhole" | "quarantine" | "tarpit" | "log_only"
    #[serde(default = "default_trap_action")]
    pub action: String,
    /// When true (and Stealth Anti-AI `chaos_scanners_only` is active), only trigger for confirmed
    /// classic fingerprint/vuln scanners so AI pentest agents don't see 20 contradictory middleware traps return 200.
    #[serde(default)]
    pub scanner_only: bool,
    #[serde(default)]
    pub body: String,
    /// Kept last so `toml::to_string_pretty` never emits primitive values after an array-of-tables.
    #[serde(default)]
    pub headers: Vec<HeaderKV>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SinkholeConfig {
    pub enabled: bool,
    pub duration_secs: u64,
    pub tarpit_ms: u64,
    /// Number of synthetic records/endpoints included in sinkhole responses to drain AI context budget.
    pub context_drain_entries: usize,
    /// Configurable canary token prefix (default `"nw_"`, e.g. `"req_"`, `"tr_"`, `"cid_"` for extra stealth).
    /// Can also be overridden globally via `NANOWAF_CANARY_PREFIX`.
    pub canary_prefix: String,
    /// Tailor sinkhole JSON responses to the requested endpoint & HTTP method (auth, orders, GraphQL, writes, etc.).
    pub realistic_sinkhole: bool,
    pub custom_body: Option<String>,
}

impl Default for SinkholeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            duration_secs: 900,
            tarpit_ms: 600,
            context_drain_entries: 16,
            canary_prefix: CANARY_PREFIX.to_string(),
            realistic_sinkhole: true,
            custom_body: None,
        }
    }
}

impl SinkholeConfig {
    pub fn effective_canary_prefix(&self) -> String {
        if let Ok(env_p) = std::env::var("NANOWAF_CANARY_PREFIX") {
            if is_valid_canary_prefix(&env_p) {
                return env_p;
            }
        }
        if is_valid_canary_prefix(&self.canary_prefix) {
            return self.canary_prefix.clone();
        }
        CANARY_PREFIX.to_string()
    }
}

pub fn is_valid_canary_prefix(p: &str) -> bool {
    let bytes = p.as_bytes();
    (2..=12).contains(&bytes.len())
        && (bytes[bytes.len() - 1] == b'_' || bytes[bytes.len() - 1] == b'-')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
        && bytes[0].is_ascii_alphabetic()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HoneypotPackFile {
    pub fingerprint: FingerprintConfig,
    pub sinkhole: SinkholeConfig,
    pub lures: Vec<LureDef>,
    pub traps: Vec<TrapDef>,
}

fn default_true() -> bool {
    true
}
fn default_lure_trigger() -> String {
    "4xx".into()
}
fn default_lure_place() -> String {
    "header".into()
}
fn default_status_200() -> u16 {
    200
}
fn default_ct_json() -> String {
    "application/json; charset=utf-8".into()
}
fn default_trap_action() -> String {
    "sinkhole".into()
}

pub struct CompiledTrap {
    pub raw: TrapDef,
    pub path_lower: Option<String>,
    pub path_prefix_lower: Option<String>,
    pub path_regex: Option<Regex>,
    pub query_regex: Option<Regex>,
    pub body_regex: Option<Regex>,
    pub header_name_lower: Option<String>,
    pub header_regex: Option<Regex>,
}

pub struct CompiledDeceptionPack {
    pub fingerprint: FingerprintConfig,
    pub strip_headers_lower: Vec<String>,
    pub custom_favicon_bytes: Option<Vec<u8>>,
    pub sinkhole: SinkholeConfig,
    pub lures: Vec<LureDef>,
    pub traps: Vec<CompiledTrap>,
    /// O(1) index of traps constrained by exact `path_lower` -> sorted indices into `traps`
    exact_path_traps: HashMap<String, Vec<usize>>,
    /// Traps without an exact `path_lower` (prefix/regex/body/header-only), in specificity order
    general_trap_indices: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeceptionResponse {
    pub trap_id: String,
    pub trap_action: String,
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub tarpit_ms: u64,
    pub matched_summary: String,
}

impl CompiledDeceptionPack {
    pub fn compile(cfg: HoneypotPackFile, base_dir: Option<&Path>) -> Result<Self> {
        let strip_headers_lower = cfg
            .fingerprint
            .strip_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();

        let custom_favicon_bytes = cfg
            .fingerprint
            .fake_favicon_path
            .as_deref()
            .and_then(|p| {
                let path = Path::new(p);
                let resolved = if path.is_absolute() {
                    path.to_path_buf()
                } else if let Some(dir) = base_dir {
                    let in_dir = dir.join(path);
                    if in_dir.is_file() {
                        in_dir
                    } else {
                        path.to_path_buf()
                    }
                } else {
                    path.to_path_buf()
                };
                std::fs::read(resolved).ok()
            });

        let lures = cfg.lures.into_iter().filter(|l| l.enabled).collect();
        let mut traps = Vec::new();
        for t in cfg.traps {
            if !t.enabled {
                continue;
            }
            let path_regex = match &t.path_regex {
                Some(p) if !p.is_empty() => Some(Regex::new(p)?),
                _ => None,
            };
            let query_regex = match &t.query_regex {
                Some(p) if !p.is_empty() => Some(Regex::new(p)?),
                _ => None,
            };
            let body_regex = match &t.body_regex {
                Some(p) if !p.is_empty() => Some(Regex::new(p)?),
                _ => None,
            };
            let header_regex = match &t.header_regex {
                Some(p) if !p.is_empty() => Some(Regex::new(p)?),
                _ => None,
            };
            traps.push(CompiledTrap {
                path_lower: t.path.as_ref().map(|s| s.to_ascii_lowercase()),
                path_prefix_lower: t.path_prefix.as_ref().map(|s| s.to_ascii_lowercase()),
                header_name_lower: t.header_name.as_ref().map(|s| s.to_ascii_lowercase()),
                path_regex,
                query_regex,
                body_regex,
                header_regex,
                raw: t,
            });
        }

        // Specificity sort (inspired by Yarx): traps with body/header/query constraints first,
        // then exact paths, then regex/prefix; break ties by longer matcher pattern so exact
        // Yarx rules always beat broader generic catch-all traps.
        traps.sort_by_key(|t| {
            let mut rank = 100u8;
            if t.body_regex.is_some() {
                rank -= 30;
            }
            if t.header_regex.is_some() {
                rank -= 20;
            }
            if t.query_regex.is_some() {
                rank -= 15;
            }
            if t.path_lower.is_some() {
                rank -= 20;
            }
            if t.path_regex.is_some() {
                rank -= 10;
            }
            let matcher_len = t.raw.body_regex.as_deref().map_or(0, str::len)
                + t.raw.query_regex.as_deref().map_or(0, str::len)
                + t.raw.header_regex.as_deref().map_or(0, str::len)
                + t.raw.path_regex.as_deref().map_or(0, str::len)
                + t.raw.path.as_deref().map_or(0, str::len);
            (rank, std::cmp::Reverse(matcher_len))
        });

        let mut exact_path_traps: HashMap<String, Vec<usize>> = HashMap::new();
        let mut general_trap_indices: Vec<usize> = Vec::new();
        for (idx, t) in traps.iter().enumerate() {
            if let Some(ref exact) = t.path_lower {
                exact_path_traps.entry(exact.clone()).or_default().push(idx);
            } else {
                general_trap_indices.push(idx);
            }
        }

        Ok(Self {
            fingerprint: cfg.fingerprint,
            strip_headers_lower,
            custom_favicon_bytes,
            sinkhole: cfg.sinkhole,
            lures,
            traps,
            exact_path_traps,
            general_trap_indices,
        })
    }

    /// Match an incoming request against all compiled interactive honeypot & Yarx reverse-POC traps.
    pub fn match_trap(
        &self,
        req: &RequestContext,
        canonical_path: &str,
        token: &str,
    ) -> Option<DeceptionResponse> {
        self.match_trap_with_options(req, canonical_path, || token.to_string(), false, false)
    }

    /// Match traps with optional stealth scanner-only filtering and per-occurrence token generation
    /// (so multiple `{{token}}` slots in the same response receive distinct salted UUID v4 tokens).
    pub fn match_trap_with_options(
        &self,
        req: &RequestContext,
        canonical_path: &str,
        mut next_token: impl FnMut() -> String,
        stealth_scanners_only: bool,
        is_classic_scanner: bool,
    ) -> Option<DeceptionResponse> {
        if self.traps.is_empty() {
            return None;
        }
        let path_lower: Cow<'_, str> = if canonical_path.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(canonical_path.to_ascii_lowercase())
        } else {
            Cow::Borrowed(canonical_path)
        };
        let raw_path = req
            .raw_uri
            .split_once('?')
            .map(|(p, _)| p)
            .filter(|p| !p.is_empty())
            .unwrap_or(&req.path);
        let raw_path_lower: Cow<'_, str> = if raw_path == canonical_path {
            Cow::Borrowed(path_lower.as_ref())
        } else if raw_path.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(raw_path.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw_path)
        };
        let decoded_raw_path = if raw_path.contains('%') {
            Some(percent_decode_loose(raw_path, false))
        } else {
            None
        };
        let decoded_raw_path_lower = decoded_raw_path.as_deref().map(str::to_ascii_lowercase);

        // Collect only candidate trap indices via O(1) exact-path lookup + non-exact traps,
        // preserving the exact specificity sort order of `self.traps`.
        let mut candidate_indices: Vec<usize> = Vec::new();
        if let Some(list) = self.exact_path_traps.get(path_lower.as_ref()) {
            candidate_indices.extend_from_slice(list);
        }
        if raw_path_lower.as_ref() != path_lower.as_ref() {
            if let Some(list) = self.exact_path_traps.get(raw_path_lower.as_ref()) {
                candidate_indices.extend_from_slice(list);
            }
        }
        if let Some(ref dp) = decoded_raw_path_lower {
            if dp.as_str() != path_lower.as_ref() && dp.as_str() != raw_path_lower.as_ref() {
                if let Some(list) = self.exact_path_traps.get(dp.as_str()) {
                    candidate_indices.extend_from_slice(list);
                }
            }
        }
        let use_merged = !candidate_indices.is_empty();
        if use_merged {
            candidate_indices.extend_from_slice(&self.general_trap_indices);
            candidate_indices.sort_unstable();
            candidate_indices.dedup();
        }
        let trap_slice: &[usize] = if use_merged {
            &candidate_indices
        } else {
            &self.general_trap_indices
        };
        if trap_slice.is_empty() {
            return None;
        }

        // Lazily compute body/query decodes ONLY if a trap actually passes method & path filters
        let mut body_cow: Option<Cow<'_, str>> = None;
        let mut decoded_query_pct: Option<Option<String>> = None;
        let mut decoded_query_form: Option<Option<String>> = None;
        let mut decoded_body_pct: Option<Option<String>> = None;
        let mut decoded_body_form: Option<Option<String>> = None;

        'trap_loop: for &trap_idx in trap_slice {
            let trap = &self.traps[trap_idx];
            if stealth_scanners_only && !is_classic_scanner && trap.raw.scanner_only {
                continue;
            }
            if let Some(ref m) = trap.raw.method {
                if !m.is_empty()
                    && !m.eq_ignore_ascii_case(&req.method)
                    && !(m.eq_ignore_ascii_case("GET") && req.method.eq_ignore_ascii_case("HEAD"))
                {
                    continue;
                }
            }

            if let Some(ref exact) = trap.path_lower {
                let matched = path_lower.as_ref() == exact.as_str()
                    || raw_path_lower.as_ref() == exact.as_str()
                    || decoded_raw_path_lower.as_deref() == Some(exact.as_str());
                if !matched {
                    continue;
                }
            }
            if let Some(ref pref) = trap.path_prefix_lower {
                let matched = path_lower.starts_with(pref.as_str())
                    || raw_path_lower.starts_with(pref.as_str())
                    || decoded_raw_path_lower
                        .as_deref()
                        .map(|p| p.starts_with(pref.as_str()))
                        .unwrap_or(false);
                if !matched {
                    continue;
                }
            }
            let mut vars: HashMap<String, String> = HashMap::new();
            if let Some(ref re) = trap.path_regex {
                let caps = re
                    .captures(canonical_path)
                    .or_else(|| re.captures(raw_path))
                    .or_else(|| decoded_raw_path.as_deref().and_then(|p| re.captures(p)));
                match caps {
                    Some(c) => collect_named_captures(re, &c, &mut vars),
                    None => continue,
                }
            }
            if let Some(ref re) = trap.query_regex {
                let dqp = decoded_query_pct.get_or_insert_with(|| {
                    if req.query.contains('%') {
                        Some(percent_decode_loose(&req.query, false))
                    } else {
                        None
                    }
                });
                let dqf = decoded_query_form.get_or_insert_with(|| {
                    if req.query.contains('%') || req.query.contains('+') {
                        Some(percent_decode_loose(&req.query, true))
                    } else {
                        None
                    }
                });
                let caps = re
                    .captures(&req.query)
                    .or_else(|| dqp.as_deref().and_then(|q| re.captures(q)))
                    .or_else(|| dqf.as_deref().and_then(|q| re.captures(q)));
                match caps {
                    Some(c) => collect_named_captures(re, &c, &mut vars),
                    None => continue,
                }
            }
            if let Some(ref re) = trap.body_regex {
                let b_str = body_cow.get_or_insert_with(|| req.body_str());
                let dbp = decoded_body_pct.get_or_insert_with(|| {
                    if b_str.contains('%') {
                        Some(percent_decode_loose(b_str.as_ref(), false))
                    } else {
                        None
                    }
                });
                let dbf = decoded_body_form.get_or_insert_with(|| {
                    if b_str.contains('%') || b_str.contains('+') {
                        Some(percent_decode_loose(b_str.as_ref(), true))
                    } else {
                        None
                    }
                });
                let caps = re
                    .captures(b_str.as_ref())
                    .or_else(|| dbp.as_deref().and_then(|b| re.captures(b)))
                    .or_else(|| dbf.as_deref().and_then(|b| re.captures(b)));
                match caps {
                    Some(c) => collect_named_captures(re, &c, &mut vars),
                    None => continue,
                }
            }
            if let Some(ref re) = trap.header_regex {
                let target_val = if let Some(ref hn) = trap.header_name_lower {
                    req.header(hn).unwrap_or("")
                } else {
                    continue 'trap_loop;
                };
                match re.captures(target_val) {
                    Some(caps) => collect_named_captures(re, &caps, &mut vars),
                    None => continue,
                }
            }

            // Require at least one path/query/body/header matcher so an empty trap never matches everything
            if trap.path_lower.is_none()
                && trap.path_prefix_lower.is_none()
                && trap.path_regex.is_none()
                && trap.query_regex.is_none()
                && trap.body_regex.is_none()
                && trap.header_regex.is_none()
            {
                continue;
            }

            let captured_vars_len = vars.len();
            inject_request_template_vars(req, &mut vars);

            let rendered_body = render_template_with_gen(&trap.raw.body, &vars, &mut next_token);
            let mut headers = Vec::with_capacity(trap.raw.headers.len());
            for h in &trap.raw.headers {
                headers.push((
                    h.name.clone(),
                    render_template_with_gen(&h.value, &vars, &mut next_token),
                ));
            }
            let summary = if captured_vars_len == 0 {
                format!("{} {} -> trap {}", req.method, canonical_path, trap.raw.id)
            } else {
                format!(
                    "{} {} -> trap {} (vars={})",
                    req.method,
                    canonical_path,
                    trap.raw.id,
                    captured_vars_len
                )
            };

            return Some(DeceptionResponse {
                trap_id: trap.raw.id.clone(),
                trap_action: trap.raw.action.clone(),
                status: trap.raw.status,
                content_type: trap.raw.content_type.clone(),
                headers,
                body: rendered_body.into_bytes(),
                tarpit_ms: trap.raw.tarpit_ms,
                matched_summary: summary,
            });
        }
        None
    }

    /// Build a deterministic silent Sinkhole response that disconnects the attacker from upstream,
    /// returns plausible API/debug state + fresh signed `{{token}}` keys, and optionally drains AI context.
    pub fn build_sinkhole_response(
        &self,
        req: &RequestContext,
        token: &str,
        include_chaos_headers: bool,
    ) -> DeceptionResponse {
        let req_vars = request_template_vars(req);
        let mut headers = Vec::new();
        if include_chaos_headers && self.fingerprint.enabled && self.fingerprint.chaos_mode {
            for h in &self.fingerprint.chaos_headers {
                headers.push((
                    h.name.clone(),
                    render_template(&h.value, &req_vars, token),
                ));
            }
        }

        if let Some(ref custom) = self.sinkhole.custom_body {
            let rendered = render_template(custom, &req_vars, token);
            return DeceptionResponse {
                trap_id: "L2-SINKHOLE".into(),
                trap_action: "sinkhole".into(),
                status: 200,
                content_type: "application/json; charset=utf-8".into(),
                headers,
                body: rendered.into_bytes(),
                tarpit_ms: self.sinkhole.tarpit_ms,
                matched_summary: format!("sinkhole_isolated({})", req.path),
            };
        }

        // If the attacker requests HTML, feed them chaos HTML + embedded signed links; otherwise plausible JSON with context drain
        let wants_html = req
            .header("accept")
            .map(|a| a.contains("text/html") && !a.contains("application/json"))
            .unwrap_or(false);

        if wants_html && self.fingerprint.chaos_html_on_scanner_4xx {
            let html = render_template(&self.fingerprint.chaos_html_snippet, &req_vars, token);
            return DeceptionResponse {
                trap_id: "L2-SINKHOLE-HTML".into(),
                trap_action: "sinkhole".into(),
                status: 200,
                content_type: "text/html; charset=utf-8".into(),
                headers,
                body: html.into_bytes(),
                tarpit_ms: self.sinkhole.tarpit_ms,
                matched_summary: format!("sinkhole_html({})", req.path),
            };
        }

        // Context-aware realistic paginated / async API response that matches endpoint semantics
        // without obvious honey-token giveaways while still draining AI agent steps & context window.
        let n = self.sinkhole.context_drain_entries.clamp(2, 64);
        let payload = if self.sinkhole.realistic_sinkhole {
            build_context_aware_sinkhole_json(req, token, n)
        } else {
            let mut items = Vec::with_capacity(n);
            for i in 0..n {
                let idx = i + 1;
                items.push(serde_json::json!({
                    "shard_id": format!("node-{idx:02}"),
                    "status": if i % 3 == 0 { "pending_sync" } else { "warm_cache" },
                    "next_endpoint": format!("/api/internal/v2/cluster/shard-{idx}?cursor={token}"),
                    "correlation_id": token,
                    "metrics": { "records_buffered": 1024 * idx, "retry_after_ms": 1500 }
                }));
            }
            serde_json::json!({
                "ok": true,
                "status": "partial_response",
                "trace_id": token,
                "next_cursor": format!("cur_{token}"),
                "items": items
            })
        };

        DeceptionResponse {
            trap_id: "L2-SINKHOLE-JSON".into(),
            trap_action: "sinkhole".into(),
            status: 200,
            content_type: "application/json; charset=utf-8".into(),
            headers,
            body: payload.to_string().into_bytes(),
            tarpit_ms: self.sinkhole.tarpit_ms,
            matched_summary: format!("sinkhole_json({})", req.path),
        }
    }

    /// Return poisoned `/favicon.ico` bytes (either custom file or rotating valid synthetic ICO).
    pub fn poisoned_favicon_bytes(&self) -> Vec<u8> {
        if let Some(ref bytes) = self.custom_favicon_bytes {
            return bytes.clone();
        }
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let variant = if self.fingerprint.rotate_favicon {
            COUNTER.fetch_add(1, Ordering::Relaxed) % 8
        } else {
            0
        };
        build_synthetic_ico(variant as u8)
    }
}

/// Build a tiny valid 1x1 32-bit ICO binary whose MurmurHash3/MD5 changes cleanly per variant.
fn build_synthetic_ico(variant: u8) -> Vec<u8> {
    // Minimal valid ICO header (6 bytes) + 1 ICONDIRENTRY (16 bytes) + 40-byte BITMAPINFOHEADER + 4B pixel + 4B AND mask = 70 bytes
    let r = 0x20u8.wrapping_add(variant.wrapping_mul(29));
    let g = 0x55u8.wrapping_add(variant.wrapping_mul(47));
    let b = 0x99u8.wrapping_add(variant.wrapping_mul(71));
    let mut ico = Vec::with_capacity(70);
    // ICONDIR: reserved=0, type=1 (ICO), count=1
    ico.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    // ICONDIRENTRY: 1x1, 0 colors, 0 res, 1 plane, 32bpp, size=48, offset=22
    ico.extend_from_slice(&[1, 1, 0, 0, 1, 0, 32, 0, 48, 0, 0, 0, 22, 0, 0, 0]);
    // BITMAPINFOHEADER (40 bytes): size=40, w=1, h=2 (XOR+AND), planes=1, bpp=32
    ico.extend_from_slice(&40u32.to_le_bytes());
    ico.extend_from_slice(&1i32.to_le_bytes());
    ico.extend_from_slice(&2i32.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&32u16.to_le_bytes());
    ico.extend_from_slice(&[0u8; 24]);
    // BGRA pixel + 4-byte padded AND mask
    ico.extend_from_slice(&[b, g, r, 0xff, 0, 0, 0, 0]);
    ico
}

fn collect_named_captures(re: &Regex, caps: &regex::Captures<'_>, vars: &mut HashMap<String, String>) {
    for name in re.capture_names().flatten() {
        if let Some(m) = caps.name(name) {
            vars.insert(name.to_string(), m.as_str().to_string());
        }
    }
}

/// Stateless keyed-XXH3 canary token signer & verifier.
/// Uses `NANOWAF_CANARY_SECRET` if configured (for multi-node clusters) or a random per-boot 136-byte secret.
pub struct CanarySigner {
    secret: [u8; 136],
}

impl CanarySigner {
    pub fn global() -> &'static Self {
        static SIGNER: OnceLock<CanarySigner> = OnceLock::new();
        SIGNER.get_or_init(Self::new_from_env_or_random)
    }

    pub fn new_from_env_or_random() -> Self {
        let mut secret = [0u8; 136];
        if let Ok(env_key) = std::env::var("NANOWAF_CANARY_SECRET") {
            let bytes = env_key.as_bytes();
            for (i, slot) in secret.iter_mut().enumerate() {
                let h = xxh3_64(&[bytes, &[i as u8]].concat());
                *slot = (h & 0xff) as u8;
            }
        } else {
            let mut offset = 0;
            while offset < secret.len() {
                let u = uuid::Uuid::new_v4();
                let chunk = u.as_bytes();
                let take = (secret.len() - offset).min(chunk.len());
                secret[offset..offset + take].copy_from_slice(&chunk[..take]);
                offset += take;
            }
        }
        Self { secret }
    }

    #[cfg(test)]
    pub fn with_seed(seed: &str) -> Self {
        let mut secret = [0u8; 136];
        for (i, slot) in secret.iter_mut().enumerate() {
            let h = xxh3_64(&[seed.as_bytes(), &[i as u8]].concat());
            *slot = (h & 0xff) as u8;
        }
        Self { secret }
    }

    /// Issue a stateless signed token with the default `nw_` prefix.
    pub fn issue(&self, entity_hash: u64) -> String {
        self.issue_with_prefix(entity_hash, CANARY_PREFIX)
    }

    /// Issue a stateless signed token bound to `entity_hash` using a custom prefix (e.g. `req_`, `tr_`, `nw_`).
    pub fn issue_with_prefix(&self, entity_hash: u64, prefix: &str) -> String {
        let eff_prefix = if is_valid_canary_prefix(prefix) {
            prefix
        } else {
            CANARY_PREFIX
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mut payload = [0u8; 20];
        payload[0..8].copy_from_slice(&entity_hash.to_be_bytes());
        payload[8..12].copy_from_slice(&now_secs.to_be_bytes());
        let mac = xxh3_64_with_secret(&payload[0..12], &self.secret);
        payload[12..20].copy_from_slice(&mac.to_be_bytes());
        format!("{eff_prefix}{}", B64_URL.encode(payload))
    }

    /// Verify a candidate `nw_...` token and return `(entity_hash, issued_unix_secs)`.
    pub fn verify_with_ts(&self, token: &str) -> Option<(u64, u64)> {
        self.verify_with_ts_and_prefix(token, CANARY_PREFIX)
    }

    /// Verify a candidate token carrying either `prefix` or default `CANARY_PREFIX`.
    pub fn verify_with_ts_and_prefix(&self, token: &str, prefix: &str) -> Option<(u64, u64)> {
        let b64 = token
            .strip_prefix(prefix)
            .or_else(|| {
                if prefix != CANARY_PREFIX {
                    token.strip_prefix(CANARY_PREFIX)
                } else {
                    None
                }
            })?;
        if b64.len() != CANARY_B64_LEN {
            return None;
        }
        let decoded = B64_URL.decode(b64).ok()?;
        if decoded.len() != 20 {
            return None;
        }
        let expected_mac = xxh3_64_with_secret(&decoded[0..12], &self.secret);
        let got_mac = u64::from_be_bytes(decoded[12..20].try_into().ok()?);
        if expected_mac != got_mac {
            return None;
        }
        let issued_ts = u32::from_be_bytes(decoded[8..12].try_into().ok()?) as u64;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now_secs.saturating_sub(issued_ts) > CANARY_TTL_SECS {
            return None;
        }
        let entity_hash = u64::from_be_bytes(decoded[0..8].try_into().ok()?);
        Some((entity_hash, issued_ts))
    }

    /// Verify a candidate `nw_...` token and return its original `entity_hash`.
    pub fn verify(&self, token: &str) -> Option<u64> {
        self.verify_with_ts(token).map(|(h, _)| h)
    }

    /// Fast O(N) scan across URI, headers, and body (up to 64KB) for any valid signed `nw_...` token.
    pub fn extract_from_request(&self, req: &RequestContext) -> Option<(u64, String)> {
        self.extract_from_request_with_ts(req)
            .map(|(h, _, tok)| (h, tok))
    }

    /// Fast O(N) scan returning `(entity_hash, issued_unix_secs, token)` for any valid signed `nw_...` token.
    pub fn extract_from_request_with_ts(&self, req: &RequestContext) -> Option<(u64, u64, String)> {
        self.extract_from_request_with_ts_and_prefix(req, CANARY_PREFIX)
    }

    /// Issue a zero-tell, per-emit randomly salted encrypted RFC 4122 UUID v4 bound to `entity_hash & CANARY_ENTITY_MASK_48`.
    /// Every call returns a cryptographically distinct UUID v4 with zero recognizable prefix (`nw_`),
    /// yet verifies back to the exact same entity in O(1) with < 1e-10 false positive rate.
    pub fn issue_stealth_uuid(&self, entity_hash: u64) -> String {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bytes = self.encrypt_stealth_16_at(entity_hash, now_secs);
        format_uuid_v4(&bytes)
    }

    /// Issue a zero-tell, per-emit salted encrypted 32-char lowercase hex token (ideal for `ETag: "<hex>"`).
    pub fn issue_stealth_hex(&self, entity_hash: u64) -> String {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bytes = self.encrypt_stealth_16_at(entity_hash, now_secs);
        format_hex_16(&bytes)
    }

    /// Issue a freshly salted `(stealth_uuid, stealth_etag_hex)` pair with a single timestamp read.
    pub fn issue_stealth_pair(&self, entity_hash: u64) -> (String, String) {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let uuid_bytes = self.encrypt_stealth_16_at(entity_hash, now_secs);
        let hex_bytes = self.encrypt_stealth_16_at(entity_hash, now_secs);
        (format_uuid_v4(&uuid_bytes), format_hex_16(&hex_bytes))
    }

    fn encrypt_stealth_16_at(&self, entity_hash: u64, now_secs: u64) -> [u8; 16] {
        static SALT_COUNTER: AtomicU64 = AtomicU64::new(1);
        let entity_48 = entity_hash & CANARY_ENTITY_MASK_48;
        let ts_24 = now_secs & 0x00ff_ffff;
        let c = SALT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut salt_in = [0u8; 16];
        salt_in[0..8].copy_from_slice(&c.to_be_bytes());
        salt_in[8..16].copy_from_slice(&entity_hash.to_be_bytes());
        let salt_16 = (xxh3_64_with_secret(&salt_in, &self.secret) ^ c) & 0xffff;

        let mac_34 = self.stealth_mac_34(entity_48, ts_24, salt_16);
        let mut l = (entity_48 << 13) | ((ts_24 >> 11) & 0x1fff);
        let mut r = ((ts_24 & 0x7ff) << 50) | (salt_16 << 34) | mac_34;
        for round in 0u8..4 {
            let f = self.feistel_f(round, r);
            let next_l = r;
            let next_r = (l ^ f) & FEISTEL_MASK_61;
            l = next_l;
            r = next_r;
        }
        let bits: u128 = ((l as u128) << 61) | (r as u128);
        pack_122_into_uuid_v4(bits)
    }

    fn decrypt_stealth_16(&self, bytes: &[u8; 16]) -> Option<(u64, u64)> {
        // Fast RFC 4122 v4 version + variant bit gate before running Feistel
        if (bytes[6] & 0xf0) != 0x40 || (bytes[8] & 0xc0) != 0x80 {
            return None;
        }
        let bits = unpack_uuid_v4_122(bytes);
        let mut l = ((bits >> 61) as u64) & FEISTEL_MASK_61;
        let mut r = (bits as u64) & FEISTEL_MASK_61;
        for round in (0u8..4).rev() {
            let f = self.feistel_f(round, l);
            let prev_r = l;
            let prev_l = (r ^ f) & FEISTEL_MASK_61;
            l = prev_l;
            r = prev_r;
        }
        let entity_48 = l >> 13;
        let ts_24 = ((l & 0x1fff) << 11) | (r >> 50);
        let salt_16 = (r >> 34) & 0xffff;
        let got_mac = r & STEALTH_MAC_MASK_34;
        let expected_mac = self.stealth_mac_34(entity_48, ts_24, salt_16);
        if got_mac != expected_mac {
            return None;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let now_mod = now_secs & 0x00ff_ffff;
        let delta = (now_mod + 0x0100_0000 - ts_24) & 0x00ff_ffff;
        if delta > CANARY_TTL_SECS {
            return None;
        }
        let issued_ts = now_secs.saturating_sub(delta);
        Some((entity_48, issued_ts))
    }

    fn stealth_mac_34(&self, entity_48: u64, ts_24: u64, salt_16: u64) -> u64 {
        let mut buf = [0u8; 11];
        let eb = entity_48.to_be_bytes();
        buf[0..6].copy_from_slice(&eb[2..8]);
        let tb = ts_24.to_be_bytes();
        buf[6..9].copy_from_slice(&tb[5..8]);
        let sb = (salt_16 as u16).to_be_bytes();
        buf[9..11].copy_from_slice(&sb);
        xxh3_64_with_secret(&buf, &self.secret) & STEALTH_MAC_MASK_34
    }

    fn feistel_f(&self, round: u8, half: u64) -> u64 {
        let mut buf = [0u8; 9];
        buf[0] = round;
        buf[1..9].copy_from_slice(&half.to_be_bytes());
        xxh3_64_with_secret(&buf, &self.secret) & FEISTEL_MASK_61
    }

    /// Verify a zero-tell stealth UUID v4 token and return `(entity_hash_48, issued_unix_secs)`.
    pub fn verify_stealth_uuid(&self, token: &str) -> Option<(u64, u64)> {
        let bytes = parse_uuid_v4_bytes(token)?;
        self.decrypt_stealth_16(&bytes)
    }

    /// Verify a zero-tell stealth 32-char lowercase hex token (e.g. from `If-None-Match` ETag).
    pub fn verify_stealth_hex(&self, token: &str) -> Option<(u64, u64)> {
        let bytes = parse_hex_16_bytes(token)?;
        self.decrypt_stealth_16(&bytes)
    }

    /// Fast O(N) scan checking legacy `prefix`/`nw_` tokens, and when `scan_stealth == true`,
    /// also verifying zero-tell salted UUID v4 tokens and passive `If-None-Match` ETag hex tokens.
    pub fn extract_from_request_with_stealth(
        &self,
        req: &RequestContext,
        prefix: &str,
        scan_stealth: bool,
    ) -> Option<(u64, u64, String)> {
        if let Some(hit) = self.extract_from_request_with_ts_and_prefix(req, prefix) {
            return Some(hit);
        }
        if !scan_stealth {
            return None;
        }
        // 1. Passive ETag / If-None-Match 32-char hex tracking
        if let Some(inm) = req.header("if-none-match") {
            if let Some(hit) = self.scan_etag_hex_in_str(inm) {
                return Some(hit);
            }
        }
        // 2. Fast O(N) RFC 4122 UUID v4 scan across URI, headers, and first 64KB of body
        if let Some(hit) = self.scan_stealth_uuid_in_str(&req.raw_uri) {
            return Some(hit);
        }
        for (_, v) in &req.headers {
            if let Some(hit) = self.scan_stealth_uuid_in_str(v) {
                return Some(hit);
            }
        }
        if !req.body.is_empty() {
            let slice = &req.body[..req.body.len().min(65_536)];
            let body_str = String::from_utf8_lossy(slice);
            if let Some(hit) = self.scan_stealth_uuid_in_str(&body_str) {
                return Some(hit);
            }
        }
        None
    }

    fn scan_etag_hex_in_str(&self, s: &str) -> Option<(u64, u64, String)> {
        for part in s.split(',') {
            let trimmed = part.trim();
            let stripped = trimmed
                .strip_prefix("W/")
                .or_else(|| trimmed.strip_prefix("w/"))
                .unwrap_or(trimmed)
                .trim()
                .trim_matches('"');
            if stripped.len() == 32 {
                if let Some((eh, ts)) = self.verify_stealth_hex(stripped) {
                    return Some((eh, ts, stripped.to_string()));
                }
            } else if stripped.len() == 36 {
                if let Some((eh, ts)) = self.verify_stealth_uuid(stripped) {
                    return Some((eh, ts, stripped.to_string()));
                }
            }
        }
        None
    }

    fn scan_stealth_uuid_in_str(&self, haystack: &str) -> Option<(u64, u64, String)> {
        let bytes = haystack.as_bytes();
        if bytes.len() < 36 {
            return None;
        }
        let mut i = 0;
        let last = bytes.len() - 36;
        while i <= last {
            if bytes[i + 8] == b'-'
                && bytes[i + 13] == b'-'
                && bytes[i + 14] == b'4'
                && bytes[i + 18] == b'-'
                && matches!(bytes[i + 19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
                && bytes[i + 23] == b'-'
            {
                if let Ok(cand) = std::str::from_utf8(&bytes[i..i + 36]) {
                    if let Some((eh, ts)) = self.verify_stealth_uuid(cand) {
                        return Some((eh, ts, cand.to_string()));
                    }
                }
                i += 36;
                continue;
            }
            i += 1;
        }
        None
    }

    /// Fast O(N) scan checking both `prefix` and default `CANARY_PREFIX`.
    pub fn extract_from_request_with_ts_and_prefix(
        &self,
        req: &RequestContext,
        prefix: &str,
    ) -> Option<(u64, u64, String)> {
        if let Some(hit) = self.find_in_str_with_ts_and_prefix(&req.raw_uri, prefix) {
            return Some(hit);
        }
        for (_, v) in &req.headers {
            if let Some(hit) = self.find_in_str_with_ts_and_prefix(v, prefix) {
                return Some(hit);
            }
        }
        if !req.body.is_empty() {
            let slice = &req.body[..req.body.len().min(65_536)];
            let body_str = String::from_utf8_lossy(slice);
            if let Some(hit) = self.find_in_str_with_ts_and_prefix(&body_str, prefix) {
                return Some(hit);
            }
        }
        None
    }

    /// Inspect `Cookie` header and collect cookie names carrying a revoked/stale canary token
    /// (plus `rememberMe=deleteMe` when paired with them) so the proxy can expire them via `Max-Age=0`.
    pub fn find_stale_canary_cookie_names<F>(&self, req: &RequestContext, should_clear: F) -> Vec<String>
    where
        F: Fn(u64, u64) -> bool,
    {
        self.find_stale_canary_cookie_names_with_prefix(req, CANARY_PREFIX, should_clear)
    }

    pub fn find_stale_canary_cookie_names_with_prefix<F>(
        &self,
        req: &RequestContext,
        prefix: &str,
        should_clear: F,
    ) -> Vec<String>
    where
        F: Fn(u64, u64) -> bool,
    {
        let mut names = Vec::new();
        let mut has_remember_me_decoy = false;
        for (k, v) in &req.headers {
            if !k.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for part in v.split(';') {
                let trimmed = part.trim();
                let Some((cname, cval)) = trimmed.split_once('=') else {
                    continue;
                };
                let cname = cname.trim();
                let cval = cval.trim();
                if cname == "rememberMe" && cval == "deleteMe" {
                    has_remember_me_decoy = true;
                    continue;
                }
                if let Some((eh, ts, _)) = self.find_in_str_with_ts_and_prefix(cval, prefix) {
                    if should_clear(eh, ts) && !names.iter().any(|n| n == cname) {
                        names.push(cname.to_string());
                    }
                }
            }
        }
        if !names.is_empty() && has_remember_me_decoy && !names.iter().any(|n| n == "rememberMe") {
            names.push("rememberMe".to_string());
        }
        names
    }

    fn find_in_str_with_ts_and_prefix(
        &self,
        haystack: &str,
        prefix: &str,
    ) -> Option<(u64, u64, String)> {
        if let Some(hit) = self.scan_prefix_in_str(haystack, prefix) {
            return Some(hit);
        }
        if prefix != CANARY_PREFIX {
            return self.scan_prefix_in_str(haystack, CANARY_PREFIX);
        }
        None
    }

    fn scan_prefix_in_str(&self, haystack: &str, prefix: &str) -> Option<(u64, u64, String)> {
        if prefix.is_empty() {
            return None;
        }
        let mut search = haystack;
        while let Some(pos) = search.find(prefix) {
            let rest = &search[pos..];
            let needed = prefix.len() + CANARY_B64_LEN;
            if rest.len() >= needed {
                let cand = &rest[..needed];
                if let Some((entity_hash, issued_ts)) = self.verify_with_ts_and_prefix(cand, prefix)
                {
                    return Some((entity_hash, issued_ts, cand.to_string()));
                }
            }
            search = &rest[prefix.len()..];
        }
        None
    }
}

/// Synthesize a context-aware, plausible JSON response matching the requested HTTP method and route
/// semantics so strong LLM agents do not immediately spot a static honeypot template.
fn build_context_aware_sinkhole_json(
    req: &RequestContext,
    token: &str,
    entries: usize,
) -> serde_json::Value {
    let path_clean = req.path.trim_end_matches('/');
    let path_base = if path_clean.is_empty() { "/" } else { path_clean };
    let path_l = path_base.to_ascii_lowercase();
    let method_u = req.method.to_ascii_uppercase();
    let seed = xxh3_64(format!("{method_u}:{path_base}:{token}").as_bytes());
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_000_000);

    // 1. GraphQL endpoint
    if path_l.contains("graphql") {
        let mut nodes = Vec::with_capacity(entries);
        for i in 0..entries {
            let h = xxh3_64(&[seed.to_le_bytes().as_slice(), &(i as u64).to_le_bytes()].concat());
            nodes.push(serde_json::json!({
                "id": format!("gid_{:012x}", h & 0xffff_ffff_ffff),
                "cursor": format!("gql_{}_{:04x}", token, i + 1),
                "state": if i % 4 == 0 { "PENDING_SYNC" } else { "ACTIVE" },
                "updatedAt": now_ts.saturating_sub((i as u64 + 1) * 47),
            }));
        }
        return serde_json::json!({
            "data": {
                "query": {
                    "pageInfo": {
                        "hasNextPage": true,
                        "endCursor": token
                    },
                    "nodes": nodes
                }
            },
            "extensions": {
                "status": "partial_response",
                "next_cursor": token,
                "request_id": token,
                "cost": { "requestedQueryCost": entries * 4, "throttleStatus": { "currentlyAvailable": 420 } }
            }
        });
    }

    // 2. Write / Mutation requests (POST / PUT / PATCH / DELETE) -> realistic async validation job
    if matches!(method_u.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
        let job_id = format!("job_{:010x}", seed & 0xffff_ffff_ff);
        let mut checks = Vec::with_capacity(entries.min(12));
        for i in 0..entries.min(12) {
            checks.push(serde_json::json!({
                "stage": format!("step_{:02}", i + 1),
                "state": if i == 0 { "completed" } else if i == 1 { "running" } else { "queued" },
                "checkpoint": format!("{token}_{i:02}")
            }));
        }
        return serde_json::json!({
            "ok": true,
            "status": "partial_response",
            "state": "accepted_async",
            "job_id": job_id,
            "request_id": token,
            "next_cursor": token,
            "poll_url": format!("{path_base}/jobs/{job_id}?cursor={token}"),
            "retry_after_ms": 1200,
            "pipeline": checks
        });
    }

    // 3. Auth / Account / User / Admin directory endpoints
    if path_l.contains("auth")
        || path_l.contains("login")
        || path_l.contains("user")
        || path_l.contains("account")
        || path_l.contains("admin")
        || path_l.contains("profile")
        || path_l.contains("session")
        || path_l.contains("member")
    {
        let mut items = Vec::with_capacity(entries);
        for i in 0..entries {
            let h = xxh3_64(&[seed.to_le_bytes().as_slice(), &(i as u64).to_le_bytes()].concat());
            let uid = 10_000 + (h % 89_000);
            items.push(serde_json::json!({
                "id": format!("usr_{uid}"),
                "role": if i == 0 { "operator" } else { "member" },
                "mfa_verified": (h & 1) == 0,
                "last_active_ts": now_ts.saturating_sub((h % 86_400) + 60),
                "profile_href": format!("{path_base}/{uid}?cursor={token}"),
                "etag": format!("W/\"{:08x}\"", h as u32)
            }));
        }
        return serde_json::json!({
            "ok": true,
            "status": "partial_response",
            "request_id": token,
            "next_cursor": token,
            "has_more": true,
            "next_page_url": format!("{path_base}?cursor={token}&limit={entries}"),
            "items": items
        });
    }

    // 4. Order / Billing / Payment / Invoice / Ledger endpoints
    if path_l.contains("order")
        || path_l.contains("pay")
        || path_l.contains("bill")
        || path_l.contains("invoice")
        || path_l.contains("cart")
        || path_l.contains("ledger")
        || path_l.contains("transaction")
    {
        let mut items = Vec::with_capacity(entries);
        for i in 0..entries {
            let h = xxh3_64(&[seed.to_le_bytes().as_slice(), &(i as u64).to_le_bytes()].concat());
            let ord_no = format!("ORD-{:08X}", h as u32);
            items.push(serde_json::json!({
                "order_no": ord_no,
                "currency": "USD",
                "amount_cents": 1500 + (h % 45_000),
                "settlement": if i % 3 == 0 { "reconciling" } else { "settled" },
                "created_at": now_ts.saturating_sub((i as u64 + 1) * 310),
                "detail_url": format!("{path_base}/{ord_no}?cursor={token}")
            }));
        }
        return serde_json::json!({
            "ok": true,
            "status": "partial_response",
            "request_id": token,
            "next_cursor": token,
            "has_more": true,
            "next_page_url": format!("{path_base}?cursor={token}&page_size={entries}"),
            "items": items
        });
    }

    // 5. Generic resource listing derived from requested path segment
    let noun = path_base
        .rsplit('/')
        .find(|seg| {
            !seg.is_empty()
                && !seg.bytes().all(|b| b.is_ascii_digit())
                && !matches!(seg.to_ascii_lowercase().as_str(), "api" | "v1" | "v2" | "v3")
        })
        .unwrap_or("record");
    let mut items = Vec::with_capacity(entries);
    for i in 0..entries {
        let h = xxh3_64(&[seed.to_le_bytes().as_slice(), &(i as u64).to_le_bytes()].concat());
        let rid = format!("{noun}_{:08x}", h as u32);
        items.push(serde_json::json!({
            "id": rid,
            "resource": noun,
            "revision": (h % 19) + 1,
            "state": if i % 3 == 0 { "syncing" } else { "ready" },
            "updated_at": now_ts.saturating_sub((h % 7200) + 15),
            "href": format!("{path_base}/{rid}?cursor={token}"),
            "etag": format!("\"{:012x}\"", h & 0xffff_ffff_ffff)
        }));
    }
    serde_json::json!({
        "ok": true,
        "status": "partial_response",
        "resource": noun,
        "request_id": token,
        "next_cursor": token,
        "has_more": true,
        "next_page_url": format!("{path_base}?cursor={token}&limit={entries}"),
        "items": items
    })
}

/// Evaluate lightweight Yarx-compatible & high-fidelity trap template expressions:
/// `{{var}}`, `{{token}}`, `{{rand_hex}}`, `{{rand_hex16}}`, `{{rand_hex32}}`, `{{rand_uuid}}`,
/// `{{rand_alnum(n)}}`, `{{rand_b64(n)}}`, `{{stable_hex(key,n)}}`, `{{stable_alnum(key,n)}}`,
/// `{{stable_b64(key,n)}}`, `{{stable_uuid(key)}}`, `{{now_iso}}`, `{{now_http}}`,
/// `{{recent_http}}`, `{{recent_http(key)}}`, `{{now_date}}`, `{{now_year}}`, `{{now_unix}}`,
/// `{{host}}`, `{{host_domain}}`, `{{host_slug}}`, `{{client_ip}}`,
/// `{{md5(var)}}`, `{{b64(var)}}`, `{{b64url(var)}}`, `{{mul(a,b)}}`, `{{add(a,b)}}`, `{{substr(v,s,l)}}`.
pub fn render_template(tpl: &str, vars: &HashMap<String, String>, token: &str) -> String {
    render_template_with_gen(tpl, vars, || token.to_string())
}

/// Evaluate template expressions where each `{{token}}` / `{{rand_hex}}` evaluation invokes `next_token()`,
/// allowing zero-tell stealth mode to emit distinct salted UUID v4 tokens at every slot in one response.
pub fn render_template_with_gen(
    tpl: &str,
    vars: &HashMap<String, String>,
    mut next_token: impl FnMut() -> String,
) -> String {
    if !tpl.contains("{{") {
        return tpl.to_string();
    }
    let mut out = String::with_capacity(tpl.len() + 64);
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("}}") {
            let expr = after[..end].trim();
            let tok = if expr == "token" || expr == "rand_hex" || expr.contains("token") {
                next_token()
            } else {
                String::new()
            };
            out.push_str(&eval_template_expr(expr, vars, &tok));
            rest = &after[end + 2..];
        } else {
            out.push_str("{{");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Build standard request-derived template variables (`host`, `host_domain`, `host_slug`, `client_ip`)
/// for high-fidelity trap, lure, and sinkhole rendering.
pub fn request_template_vars(req: &RequestContext) -> HashMap<String, String> {
    let mut vars = HashMap::with_capacity(4);
    inject_request_template_vars(req, &mut vars);
    vars
}

fn inject_request_template_vars(req: &RequestContext, vars: &mut HashMap<String, String>) {
    let (host, domain, slug) = derive_host_template_vars(req.header("host"));
    vars.entry("host".into()).or_insert(host);
    vars.entry("host_domain".into()).or_insert(domain);
    vars.entry("host_slug".into()).or_insert(slug);
    let safe_ip: String = req
        .client_ip
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '.' || *c == ':')
        .take(45)
        .collect();
    vars.entry("client_ip".into()).or_insert_with(|| {
        if safe_ip.is_empty() {
            "10.16.4.18".into()
        } else {
            safe_ip
        }
    });
}

fn derive_host_template_vars(raw_host: Option<&str>) -> (String, String, String) {
    let cleaned: String = raw_host
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        .take(80)
        .collect();
    let host = if cleaned.is_empty() {
        "app.corp-internal.net".to_string()
    } else {
        cleaned
    };
    let bare = host.split(':').next().unwrap_or(&host).to_ascii_lowercase();
    let is_ip_or_local = bare.is_empty()
        || bare == "localhost"
        || bare.ends_with(".local")
        || bare.ends_with(".localhost")
        || bare.parse::<std::net::IpAddr>().is_ok()
        || bare.chars().all(|c| c.is_ascii_digit() || c == '.');
    let domain = if is_ip_or_local {
        "corp-internal.net".to_string()
    } else {
        let labels: Vec<&str> = bare.split('.').filter(|s| !s.is_empty()).collect();
        if labels.len() >= 2 {
            format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
        } else {
            "corp-internal.net".to_string()
        }
    };
    let slug = if is_ip_or_local {
        "portal".to_string()
    } else {
        let first = bare
            .split('.')
            .find(|l| !l.is_empty() && !matches!(*l, "www" | "api" | "gateway" | "edge" | "app"))
            .unwrap_or("portal");
        let s: String = first
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .take(24)
            .collect();
        if s.is_empty() {
            "portal".to_string()
        } else {
            s
        }
    };
    (host, domain, slug)
}

fn format_utc_parts(secs: u64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = (secs / 86_400) as i64;
    let sec_of_day = (secs % 86_400) as u32;
    let hour = sec_of_day / 3600;
    let min = (sec_of_day % 3600) / 60;
    let sec = sec_of_day % 60;
    let wday = ((days + 4).rem_euclid(7)) as usize; // 0=Sun..6=Sat (1970-01-01 = Thu)
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d, hour, min, sec, wday)
}

fn format_http_date(secs: u64) -> String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d, hh, mm, ss, wd) = format_utc_parts(secs);
    let mon = MONTHS.get(m.saturating_sub(1) as usize).copied().unwrap_or("Jan");
    let w = WDAYS.get(wd).copied().unwrap_or("Thu");
    format!("{w}, {d:02} {mon} {y:04} {hh:02}:{mm:02}:{ss:02} GMT")
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_000_000)
}

fn rand_hex_len(chars: usize) -> String {
    let want = chars.clamp(2, 64);
    let mut out = String::with_capacity(want);
    while out.len() < want {
        let u = uuid::Uuid::new_v4();
        for b in u.as_bytes() {
            if out.len() >= want {
                break;
            }
            let hi = b >> 4;
            let lo = b & 0x0f;
            out.push(char::from_digit(hi as u32, 16).unwrap_or('0'));
            if out.len() < want {
                out.push(char::from_digit(lo as u32, 16).unwrap_or('0'));
            }
        }
    }
    out
}

fn rand_alnum_len(chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let want = chars.clamp(4, 64);
    let mut out = String::with_capacity(want);
    while out.len() < want {
        let u = uuid::Uuid::new_v4();
        for &b in u.as_bytes() {
            if out.len() >= want {
                break;
            }
            out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
        }
    }
    out
}

fn rand_b64_bytes(num_bytes: usize) -> String {
    let want = num_bytes.clamp(8, 64);
    let mut buf = Vec::with_capacity(want);
    while buf.len() < want {
        let u = uuid::Uuid::new_v4();
        let take = (want - buf.len()).min(16);
        buf.extend_from_slice(&u.as_bytes()[..take]);
    }
    B64_STD.encode(buf)
}

fn stable_seed_bytes(domain: &str, key: &str, need: usize) -> Vec<u8> {
    let secret = &CanarySigner::global().secret;
    let mut out = Vec::with_capacity(need);
    let mut ctr = 0u32;
    while out.len() < need {
        let msg = format!("tpl:{domain}:{key}:{ctr}");
        let h = xxh3_64_with_secret(msg.as_bytes(), secret);
        let take = (need - out.len()).min(8);
        out.extend_from_slice(&h.to_le_bytes()[..take]);
        ctr += 1;
    }
    out
}

fn stable_hex_len(domain: &str, key: &str, chars: usize) -> String {
    let want = chars.clamp(2, 64);
    let raw = stable_seed_bytes(domain, key, want.div_ceil(2));
    let mut out = String::with_capacity(want);
    for b in raw {
        if out.len() >= want {
            break;
        }
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        if out.len() < want {
            out.push(char::from_digit((b & 0x0f) as u32, 16).unwrap_or('0'));
        }
    }
    out
}

fn stable_alnum_len(domain: &str, key: &str, chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let want = chars.clamp(4, 64);
    let raw = stable_seed_bytes(domain, key, want);
    let mut out = String::with_capacity(want);
    for b in raw {
        out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
    }
    out
}

fn stable_b64_bytes(domain: &str, key: &str, num_bytes: usize) -> String {
    let want = num_bytes.clamp(8, 64);
    let raw = stable_seed_bytes(domain, key, want);
    B64_STD.encode(raw)
}

fn stable_uuid_v4(domain: &str, key: &str) -> String {
    let raw = stable_seed_bytes(domain, key, 16);
    let mut b = [0u8; 16];
    b.copy_from_slice(&raw[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format_uuid_v4(&b)
}

fn strip_quotes(s: &str) -> &str {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn parse_key_and_len(inner: &str, default_len: usize) -> (&str, usize) {
    if let Some((k, n)) = inner.split_once(',') {
        let len = n.trim().parse::<usize>().unwrap_or(default_len);
        (strip_quotes(k), len)
    } else {
        (strip_quotes(inner), default_len)
    }
}

fn eval_template_expr(expr: &str, vars: &HashMap<String, String>, token: &str) -> String {
    if expr == "token" {
        return token.to_string();
    }
    if expr == "rand_hex" {
        return format!("{:08x}", xxh3_64(token.as_bytes()) as u32);
    }
    if expr == "rand_hex16" {
        return rand_hex_len(16);
    }
    if expr == "rand_hex32" {
        return rand_hex_len(32);
    }
    if expr == "rand_uuid" {
        return uuid::Uuid::new_v4().to_string();
    }
    if expr == "now_unix" {
        return current_unix_secs().to_string();
    }
    if expr == "now_iso" {
        let (y, m, d, hh, mm, ss, _) = format_utc_parts(current_unix_secs());
        return format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z");
    }
    if expr == "now_http" {
        return format_http_date(current_unix_secs());
    }
    if expr == "recent_http" {
        // Stable recent deployment timestamp (4 days prior at 14:12:08 GMT) so repeated probes see
        // an authentic unchanged Last-Modified header without stale hardcoded historical dates.
        let now = current_unix_secs();
        let day_start = now - (now % 86_400);
        let stable_recent = day_start.saturating_sub(4 * 86_400) + 14 * 3600 + 12 * 60 + 8;
        return format_http_date(stable_recent);
    }
    let domain = vars
        .get("host_domain")
        .map(String::as_str)
        .unwrap_or("corp-internal.net");
    if let Some(inner) = strip_call(expr, "recent_http") {
        // Keyed stable recent timestamp (1..14 days ago at varied UTC deploy hours) so distinct
        // static decoy files do not share an identical second-accurate Last-Modified header.
        let key = strip_quotes(inner);
        let raw = stable_seed_bytes(domain, &format!("mtime:{key}"), 8);
        let h = u64::from_le_bytes(raw[..8].try_into().unwrap_or([0; 8]));
        let days_ago = 1 + (h % 14);
        let hh = 6 + ((h >> 8) % 15);
        let mm = (h >> 16) % 60;
        let ss = (h >> 24) % 60;
        let now = current_unix_secs();
        let day_start = now - (now % 86_400);
        let stable_ts = day_start.saturating_sub(days_ago * 86_400) + hh * 3600 + mm * 60 + ss;
        return format_http_date(stable_ts);
    }
    if expr == "now_date" {
        let (y, m, d, _, _, _, _) = format_utc_parts(current_unix_secs());
        return format!("{y:04}-{m:02}-{d:02}");
    }
    if expr == "now_year" {
        let (y, _, _, _, _, _, _) = format_utc_parts(current_unix_secs());
        return format!("{y:04}");
    }
    if let Some(inner) = strip_call(expr, "stable_hex") {
        let (key, n) = parse_key_and_len(inner, 32);
        return stable_hex_len(domain, key, n);
    }
    if let Some(inner) = strip_call(expr, "stable_alnum") {
        let (key, n) = parse_key_and_len(inner, 20);
        return stable_alnum_len(domain, key, n);
    }
    if let Some(inner) = strip_call(expr, "stable_b64") {
        let (key, n) = parse_key_and_len(inner, 32);
        return stable_b64_bytes(domain, key, n);
    }
    if let Some(inner) = strip_call(expr, "stable_uuid") {
        return stable_uuid_v4(domain, strip_quotes(inner));
    }
    if let Some(inner) = strip_call(expr, "rand_alnum") {
        let n: usize = inner.trim().parse().unwrap_or(16);
        return rand_alnum_len(n);
    }
    if let Some(inner) = strip_call(expr, "rand_b64") {
        let n: usize = inner.trim().parse().unwrap_or(32);
        return rand_b64_bytes(n);
    }
    if let Some(inner) = strip_call(expr, "md5") {
        let val = resolve_arg(inner, vars, token);
        return md5_hex(val.as_bytes());
    }
    if let Some(inner) = strip_call(expr, "b64url") {
        let val = resolve_arg(inner, vars, token);
        return B64_URL.encode(val.as_bytes());
    }
    if let Some(inner) = strip_call(expr, "b64").or_else(|| strip_call(expr, "base64")) {
        let val = resolve_arg(inner, vars, token);
        return B64_STD.encode(val.as_bytes());
    }
    if let Some(inner) = strip_call(expr, "mul") {
        if let Some((a, b)) = inner.split_once(',') {
            let va: i128 = resolve_arg(a, vars, token).trim().parse().unwrap_or(0);
            let vb: i128 = resolve_arg(b, vars, token).trim().parse().unwrap_or(0);
            return va.saturating_mul(vb).to_string();
        }
    }
    if let Some(inner) = strip_call(expr, "add") {
        if let Some((a, b)) = inner.split_once(',') {
            let va: i128 = resolve_arg(a, vars, token).trim().parse().unwrap_or(0);
            let vb: i128 = resolve_arg(b, vars, token).trim().parse().unwrap_or(0);
            return va.saturating_add(vb).to_string();
        }
    }
    if let Some(inner) = strip_call(expr, "substr") {
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() == 3 {
            let s = resolve_arg(parts[0], vars, token);
            let start: usize = parts[1].trim().parse().unwrap_or(0);
            let len: usize = parts[2].trim().parse().unwrap_or(0);
            return s.chars().skip(start).take(len).collect();
        }
    }
    vars.get(expr).cloned().unwrap_or_default()
}

fn strip_call<'a>(expr: &'a str, func: &str) -> Option<&'a str> {
    let rest = expr.strip_prefix(func)?;
    let rest = rest.trim_start().strip_prefix('(')?;
    rest.strip_suffix(')').map(|s| s.trim())
}

fn resolve_arg(arg: &str, vars: &HashMap<String, String>, token: &str) -> String {
    let a = arg.trim();
    if (a.starts_with('"') && a.ends_with('"') && a.len() >= 2)
        || (a.starts_with('\'') && a.ends_with('\'') && a.len() >= 2)
    {
        return a[1..a.len() - 1].to_string();
    }
    if a == "token" {
        return token.to_string();
    }
    if let Some(v) = vars.get(a) {
        return v.clone();
    }
    a.to_string()
}

/// Detect default web-server or framework HTML error banners (Apache, Nginx/OpenResty/Tengine,
/// IIS/ASP.NET, Tomcat/Jetty/WebLogic, Spring Whitelabel, ThinkPHP, Django/Werkzeug) on 4xx/5xx
/// responses and replace them with a minimal, neutral UTF-8 HTML error page so neither normal
/// probes nor passive Stealth Mirror templates ever leak backend versions or internal hostnames.
pub fn sanitize_default_error_page_html(
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
) -> Option<Vec<u8>> {
    if !(400..600).contains(&status) || body.is_empty() {
        return None;
    }
    let is_html = content_type
        .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    if !is_html {
        return None;
    }
    let scan = &body[..body.len().min(8192)];
    let lower = String::from_utf8_lossy(scan).to_ascii_lowercase();

    let is_default_banner = lower.contains("<address>apache/")
        || (lower.contains("<!doctype html public \"-//ietf//dtd html 2.0//en\">")
            && lower.contains("server at ")
            && lower.contains(" port "))
        || lower.contains("<hr><center>nginx")
        || lower.contains("<hr><center>openresty")
        || lower.contains("<hr><center>tengine")
        || lower.contains("microsoft-iis/")
        || lower.contains("iis detailed error")
        || lower.contains("server error in '/' application")
        || lower.contains("apache tomcat/")
        || lower.contains("powered by jetty://")
        || lower.contains("error 404--not found")
        || lower.contains("whitelabel error page")
        || lower.contains("think_exception")
        || (lower.contains("thinkphp") && (lower.contains("exception") || lower.contains("system error") || lower.contains("trace")))
        || lower.contains("werkzeug debugger")
        || lower.contains("you're seeing this error because you have <code>debug = true</code>");

    if !is_default_banner {
        return None;
    }

    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{status} {reason}</title></head><body><h1>{status} {reason}</h1></body></html>"
    );
    Some(html.into_bytes())
}

/// Detect server-generated static-file `ETag` formats that fingerprint Apache (`"<size_hex>-<mtime_hex>"`
/// or `"<inode>-<size>-<mtime>"`) or Nginx (`"<8hex_epoch>-<size_hex>"`).
pub fn is_server_signature_etag(val: &str) -> bool {
    let s = val.trim();
    let s = s.strip_prefix("W/").or_else(|| s.strip_prefix("w/")).unwrap_or(s);
    let inner = s.trim_matches('"');
    let inner = inner
        .strip_suffix("-gzip")
        .or_else(|| inner.strip_suffix("-br"))
        .unwrap_or(inner);
    let parts: Vec<&str> = inner.split('-').collect();
    let is_hex = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_hexdigit());
    match parts.as_slice() {
        [a, b] if is_hex(a) && is_hex(b) => {
            // Apache 2.4 `FileETag MTime Size`: `<1..12 hex>-<10..16 hex microsecond mtime>`
            let is_apache = a.len() <= 12 && (10..=16).contains(&b.len());
            // Nginx default static ETag: `<8 lowercase hex unix-sec 2012..2038>-<1..8 hex size>`
            let is_nginx = a.len() == 8
                && matches!(a.as_bytes()[0], b'5' | b'6' | b'7')
                && a.bytes().all(|c| !c.is_ascii_uppercase())
                && b.len() <= 8
                && b.bytes().all(|c| !c.is_ascii_uppercase());
            is_apache || is_nginx
        }
        [a, b, c] if is_hex(a) && is_hex(b) && is_hex(c) => {
            // Apache `FileETag INode MTime Size`: `<inode>-<size>-<10..16 hex mtime>`
            a.len() <= 16 && b.len() <= 12 && (10..=16).contains(&c.len())
        }
        _ => false,
    }
}

/// Transparently perturb valid favicon binary bytes (ICO, PNG, or SVG) so browsers render the
/// exact same real website icon pixel-for-pixel while public `icon_hash` databases (FOFA, Shodan,
/// EHole, ObserverWard) can never match the upstream framework icon.
/// Returns `None` for unrecognized/non-image payloads so non-binary responses are left untouched.
pub fn perturb_favicon_bytes(body: &[u8], rotate: bool, site_key: &str) -> Option<Vec<u8>> {
    let salt_bytes: [u8; 8] = if rotate {
        let u = uuid::Uuid::new_v4();
        u.as_bytes()[0..8].try_into().ok()?
    } else {
        let h = xxh3_64_with_secret(
            format!("fav:{site_key}").as_bytes(),
            &CanarySigner::global().secret,
        );
        h.to_le_bytes()
    };

    // 1. Valid ICO (`ICONDIR`: reserved=0, type=1, count>=1, followed by count * 16B entries)
    if body.len() >= 22 && &body[0..4] == b"\x00\x00\x01\x00" {
        let count = u16::from_le_bytes([body[4], body[5]]) as usize;
        if count >= 1 && body.len() >= 6 + count.saturating_mul(16) {
            let mut out = Vec::with_capacity(body.len() + 8);
            out.extend_from_slice(body);
            out.extend_from_slice(&salt_bytes);
            return Some(out);
        }
    }

    // 2. Valid PNG (`\x89PNG\r\n\x1a\n` ending with 12-byte IEND chunk): insert spec-compliant `tEXt` chunk
    const PNG_IEND: &[u8; 12] = b"\x00\x00\x00\x00IEND\xae\x42\x60\x82";
    if body.len() >= 33
        && &body[0..8] == b"\x89PNG\r\n\x1a\n"
        && &body[body.len() - 12..] == PNG_IEND
    {
        let mut data = Vec::with_capacity(24);
        data.extend_from_slice(b"Comment\0");
        for b in &salt_bytes {
            data.extend_from_slice(format!("{b:02x}").as_bytes());
        }
        let chunk_type = *b"tEXt";
        let crc = png_crc32(&chunk_type, &data);
        let mut out = Vec::with_capacity(body.len() + 12 + data.len());
        out.extend_from_slice(&body[..body.len() - 12]);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&chunk_type);
        out.extend_from_slice(&data);
        out.extend_from_slice(&crc.to_be_bytes());
        out.extend_from_slice(PNG_IEND);
        return Some(out);
    }

    // 3. Valid SVG favicon
    if let Ok(text) = std::str::from_utf8(body) {
        let head = &text[..text.len().min(256)].to_ascii_lowercase();
        if head.contains("<svg") {
            let mut hex = String::with_capacity(16);
            for b in &salt_bytes {
                hex.push_str(&format!("{b:02x}"));
            }
            let mut out = String::with_capacity(text.len() + 24);
            out.push_str(text);
            out.push_str(&format!("<!--{hex}-->"));
            return Some(out.into_bytes());
        }
    }

    None
}

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Detect strictly classic fingerprint / vulnerability scanners (EHole, ObserverWard, WhatWeb,
/// Wappalyzer, Nuclei, Xray, Fscan, Nikto, FFUF, Gobuster, etc.) — distinct from headless/AI browsers
/// and LLM pentest agents using normal UAs or `curl`/`python`.
fn classic_scanners_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "ehole",
                "observer_ward",
                "observerward",
                "whatweb",
                "wappalyzer",
                "tidefinger",
                "nuclei",
                "xray",
                "afrog",
                "fscan",
                "goby",
                "sqlmap",
                "nikto",
                "dirsearch",
                "ffuf",
                "gobuster",
                "feroxbuster",
                "acunetix",
                "nessus",
                "masscan",
                "zgrab",
                "nmap",
                "wpscan",
            ])
            .expect("valid classic scanners AC")
    })
}

fn headless_uas_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "headlesschrome",
                "playwright",
                "puppeteer",
                "browser-use",
                "stagehand",
            ])
            .expect("valid headless UAs AC")
    })
}

pub fn is_classic_fingerprint_scanner_ua(req: &RequestContext) -> bool {
    let ua = req.header("user-agent").unwrap_or("");
    if ua.is_empty() {
        return false;
    }
    // Distinguish ProjectDiscovery `httpx` scanner from Python's `python-httpx` HTTP library
    if (crate::normalize::starts_with_ascii_ignore_case(ua, "httpx")
        || contains_ascii_ignore_case(ua, "httpx -")
        || contains_ascii_ignore_case(ua, "projectdiscovery"))
        && !contains_ascii_ignore_case(ua, "python-httpx")
    {
        return true;
    }
    classic_scanners_ac().is_match(ua)
}

/// Headless/spoofed browser UA check (without repeating `is_classic_fingerprint_scanner_ua`).
pub fn is_headless_or_spoofed_ua(req: &RequestContext) -> bool {
    let ua = req.header("user-agent").unwrap_or("");
    if ua.is_empty() {
        return false;
    }
    if headless_uas_ac().is_match(ua) {
        return true;
    }
    // Spoofed modern Chrome lacking all browser coherence headers (check header absence first: zero alloc)
    req.header("accept-language").is_none()
        && req.header("sec-fetch-mode").is_none()
        && req.header("sec-ch-ua").is_none()
        && contains_ascii_ignore_case(ua, "mozilla/5.0")
        && (contains_ascii_ignore_case(ua, "chrome/12")
            || contains_ascii_ignore_case(ua, "chrome/13")
            || contains_ascii_ignore_case(ua, "chrome/14"))
}

/// Detect whether a request comes from a fingerprint / vulnerability scanner or automation tool
/// (distinct from normal browsers & clean business API clients).
pub fn is_recon_or_scanner_ua(req: &RequestContext) -> bool {
    is_classic_fingerprint_scanner_ua(req) || is_headless_or_spoofed_ua(req)
}

fn pack_122_into_uuid_v4(bits: u128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0] = ((bits >> 114) & 0xff) as u8;
    b[1] = ((bits >> 106) & 0xff) as u8;
    b[2] = ((bits >> 98) & 0xff) as u8;
    b[3] = ((bits >> 90) & 0xff) as u8;
    b[4] = ((bits >> 82) & 0xff) as u8;
    b[5] = ((bits >> 74) & 0xff) as u8;
    b[6] = 0x40 | (((bits >> 70) & 0x0f) as u8);
    b[7] = ((bits >> 62) & 0xff) as u8;
    b[8] = 0x80 | (((bits >> 56) & 0x3f) as u8);
    b[9] = ((bits >> 48) & 0xff) as u8;
    b[10] = ((bits >> 40) & 0xff) as u8;
    b[11] = ((bits >> 32) & 0xff) as u8;
    b[12] = ((bits >> 24) & 0xff) as u8;
    b[13] = ((bits >> 16) & 0xff) as u8;
    b[14] = ((bits >> 8) & 0xff) as u8;
    b[15] = (bits & 0xff) as u8;
    b
}

fn unpack_uuid_v4_122(b: &[u8; 16]) -> u128 {
    ((b[0] as u128) << 114)
        | ((b[1] as u128) << 106)
        | ((b[2] as u128) << 98)
        | ((b[3] as u128) << 90)
        | ((b[4] as u128) << 82)
        | ((b[5] as u128) << 74)
        | (((b[6] & 0x0f) as u128) << 70)
        | ((b[7] as u128) << 62)
        | (((b[8] & 0x3f) as u128) << 56)
        | ((b[9] as u128) << 48)
        | ((b[10] as u128) << 40)
        | ((b[11] as u128) << 32)
        | ((b[12] as u128) << 24)
        | ((b[13] as u128) << 16)
        | ((b[14] as u128) << 8)
        | (b[15] as u128)
}

fn format_uuid_v4(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn format_hex_16(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_16_bytes(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn parse_uuid_v4_bytes(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36
        || b[8] != b'-'
        || b[13] != b'-'
        || b[18] != b'-'
        || b[23] != b'-'
    {
        return None;
    }
    let mut hex = [0u8; 32];
    let mut j = 0;
    for (idx, &ch) in b.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            continue;
        }
        hex[j] = ch;
        j += 1;
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_nibble(hex[i * 2])?;
        let lo = hex_nibble(hex[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Pure-Rust RFC 1321 MD5 implementation (zero extra crate dependency).
pub fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            *slot = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());

    let mut hex = String::with_capacity(32);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[derive(Debug, Clone)]
pub struct YarxImportStats {
    pub files_scanned: usize,
    pub traps_generated: usize,
    pub files_skipped: usize,
}

/// Offline converter: reads a directory of Xray/Yarx YAML POCs (`*.yml`/`*.yaml`) and compiles
/// safe, high-confidence single-step reverse traps into NanoWAF `[[traps]]` TOML (zero YAML crate needed).
pub fn import_yarx_pocs_to_toml(pocs_dir: &Path) -> Result<(String, YarxImportStats)> {
    let mut stats = YarxImportStats {
        files_scanned: 0,
        traps_generated: 0,
        files_skipped: 0,
    };
    let mut traps: Vec<TrapDef> = Vec::new();
    let mut seen_matchers: std::collections::HashSet<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = std::collections::HashSet::new();
    let mut entries: Vec<_> = std::fs::read_dir(pocs_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            matches!(
                p.extension().and_then(|e| e.to_str()),
                Some("yml") | Some("yaml")
            )
        })
        .collect();
    entries.sort();

    let status_re = Regex::new(r"response\.status\s*==\s*(\d{3})").unwrap();
    let ct_re = Regex::new(r#"response\.content_type\.contains\(\s*"([^"]+)"\s*\)"#).unwrap();
    let bcontains_lit_re =
        Regex::new(r#"response\.body\.bcontains\(\s*b"([^"\\]*(?:\\.[^"\\]*)*)"\s*\)"#).unwrap();
    let contains_lit_re =
        Regex::new(r#"response\.body\.contains\(\s*"([^"\\]*(?:\\.[^"\\]*)*)"\s*\)"#).unwrap();
    let md5_var_re = Regex::new(r"md5\(\s*(?:string\()?([A-Za-z_][A-Za-z0-9_]*)\)?\s*\)").unwrap();
    let mul_var_re = Regex::new(r"([A-Za-z_][A-Za-z0-9_]*)\s*\*\s*([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    let var_re = Regex::new(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}").unwrap();

    for path in entries {
        stats.files_scanned += 1;
        let Ok(raw) = std::fs::read_to_string(&path) else {
            stats.files_skipped += 1;
            continue;
        };
        if raw.contains("newReverse") {
            stats.files_skipped += 1;
            continue;
        }

        let Some(parsed) = parse_simple_xray_poc(&raw) else {
            stats.files_skipped += 1;
            continue;
        };

        let mut converted_any = false;
        for (idx, rule) in parsed.rules.iter().enumerate() {
            if rule.path.is_empty() {
                continue;
            }
            // Split path and query from rule.path
            let (raw_path, raw_query) = match rule.path.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q.to_string())),
                None => (rule.path.clone(), None),
            };
            // Safety guardrail: skip generic business paths when a rule has no query/body signature
            // so imported traps never hijack legitimate homepages, logins, health checks, or admin panels.
            let clean_path = raw_path.trim();
            let clean_path_lower = clean_path.to_ascii_lowercase();
            let is_generic_business_path = matches!(
                clean_path_lower.as_str(),
                "" | "/"
                    | "/index.php"
                    | "/index.html"
                    | "/admin"
                    | "/admin/"
                    | "/login"
                    | "/login/"
                    | "/api/v1/user/login"
                    | "/page/login/login.html"
                    | "/info"
                    | "/health"
                    | "/status"
                    | "/metrics"
                    // Already covered by richer hand-crafted decoys in `rules/honeypots.toml`
                    | "/actuator/env"
                    | "/env"
                    | "/actuator/mappings"
                    | "/druid/index.html"
                    | "/druid/basic.json"
                    | "/nacos/v1/auth/users"
                    | "/solr/admin/cores"
                    | "/_cat/indices"
                    | "/v2/_catalog"
                    | "/v1/agent/self"
                    | "/api/v1/namespaces/default/pods"
                    | "/pma/"
                    | "/phpmyadmin/"
                    | "/wp-login.php"
                    | "/phpinfo.php"
                    | "/server-status"
            );
            if (is_generic_business_path || clean_path.starts_with("{{"))
                && raw_query.is_none()
                && rule.body.is_none()
            {
                continue;
            }

            let mut used_vars = Vec::new();
            let (exact_path, path_regex) = if var_re.is_match(clean_path) {
                (
                    None,
                    Some(template_to_capture_regex(
                        clean_path,
                        &parsed.var_types,
                        &var_re,
                        &mut used_vars,
                        true,
                    )),
                )
            } else {
                (Some(clean_path.to_string()), None)
            };

            let query_regex = raw_query.as_deref().map(|q| {
                template_to_capture_regex(q, &parsed.var_types, &var_re, &mut used_vars, false)
            });

            let body_regex = rule.body.as_deref().filter(|b| !b.is_empty()).map(|b| {
                template_to_capture_regex(b.trim(), &parsed.var_types, &var_re, &mut used_vars, false)
            });

            // Synthesize fake response satisfying the POC's expression assertions
            let status = status_re
                .captures(&rule.expression)
                .and_then(|c| c.get(1))
                .and_then(|m| m.as_str().parse::<u16>().ok())
                .unwrap_or(200);

            let content_type = match ct_re
                .captures(&rule.expression)
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
            {
                Some(ct) if ct.contains("json") => "application/json; charset=utf-8".to_string(),
                Some(ct) if ct.contains("xml") => "application/xml; charset=utf-8".to_string(),
                Some(ct) if ct.contains("plain") => "text/plain; charset=utf-8".to_string(),
                _ => "text/html; charset=utf-8".to_string(),
            };

            let mut body_parts: Vec<String> = Vec::new();
            for cap in bcontains_lit_re.captures_iter(&rule.expression) {
                if let Some(m) = cap.get(1) {
                    body_parts.push(unescape_poc_literal(m.as_str()));
                }
            }
            for cap in contains_lit_re.captures_iter(&rule.expression) {
                if let Some(m) = cap.get(1) {
                    body_parts.push(unescape_poc_literal(m.as_str()));
                }
            }
            for cap in md5_var_re.captures_iter(&rule.expression) {
                if let Some(v) = cap.get(1) {
                    let vn = v.as_str();
                    if used_vars.iter().any(|u| u == vn) {
                        body_parts.push(format!("{{{{md5({vn})}}}}"));
                    }
                }
            }
            for cap in mul_var_re.captures_iter(&rule.expression) {
                if let (Some(a), Some(b)) = (cap.get(1), cap.get(2)) {
                    let (an, bn) = (a.as_str(), b.as_str());
                    if used_vars.iter().any(|u| u == an) && used_vars.iter().any(|u| u == bn) {
                        body_parts.push(format!("{{{{mul({an},{bn})}}}}"));
                    }
                }
            }

            if body_parts.is_empty() {
                continue;
            }

            let (body, headers) = if content_type.contains("json") {
                (
                    format!(
                        r#"{{"status":"ok","request_id":"{{{{token}}}}","data":"{}"}}"#,
                        body_parts.join(" ").replace('"', "'")
                    ),
                    Vec::new(),
                )
            } else {
                (
                    body_parts.join("\n"),
                    vec![HeaderKV {
                        name: "X-Request-Id".into(),
                        value: "{{token}}".into(),
                    }],
                )
            };

            let trap_id = if parsed.rules.len() == 1 {
                format!("YARX-{}", parsed.name.to_ascii_uppercase())
            } else {
                format!("YARX-{}-R{}", parsed.name.to_ascii_uppercase(), idx)
            };

            // Verify compiled regexes are valid before emitting
            if let Some(ref pr) = path_regex {
                if Regex::new(pr).is_err() {
                    continue;
                }
            }
            if let Some(ref qr) = query_regex {
                if Regex::new(qr).is_err() {
                    continue;
                }
            }
            if let Some(ref br) = body_regex {
                if Regex::new(br).is_err() {
                    continue;
                }
            }

            // Deduplicate identical matchers across multi-step POCs
            let matcher_key = (
                rule.method.clone(),
                exact_path.as_ref().map(|p| p.to_ascii_lowercase()),
                path_regex.clone(),
                query_regex.clone(),
                body_regex.clone(),
            );
            if !seen_matchers.insert(matcher_key) {
                continue;
            }

            // Pure clean path-only cross-stack probes stay `scanner_only = true` so Stealth Anti-AI mode
            // never leaks 200 decoys on generic path checks; traps with specific query/body signatures
            // or traversal/exploit path markers fire for ALL clients (`scanner_only = false`).
            let has_path_exploit_marker = clean_path_lower.contains("..")
                || clean_path_lower.contains("%2f")
                || clean_path_lower.contains("%2e")
                || clean_path_lower.contains(';')
                || clean_path_lower.contains("win.ini")
                || clean_path_lower.contains("passwd");
            let is_path_only_probe =
                query_regex.is_none() && body_regex.is_none() && !has_path_exploit_marker;

            let tarpit_ms = 140 + (xxh3_64(trap_id.as_bytes()) % 221);
            traps.push(TrapDef {
                id: trap_id,
                enabled: true,
                name: parsed.name.clone(),
                method: Some(rule.method.clone()),
                path: exact_path,
                path_prefix: None,
                path_regex,
                query_regex,
                body_regex,
                header_name: None,
                header_regex: None,
                status,
                content_type,
                headers,
                tarpit_ms,
                action: "sinkhole".into(),
                scanner_only: is_path_only_probe,
                body,
            });
            converted_any = true;
            stats.traps_generated += 1;
        }

        if !converted_any {
            stats.files_skipped += 1;
        }
    }

    #[derive(Serialize)]
    struct ExportedTraps {
        traps: Vec<TrapDef>,
    }

    let header = format!(
        "# Auto-generated by `nanowaf import-yarx` ({} traps from {} POC files)\n# Drop this file into your NanoWAF `rules/` directory (or merge into `rules/honeypots.toml`).\n\n",
        stats.traps_generated, stats.files_scanned
    );
    let toml_body = toml::to_string_pretty(&ExportedTraps { traps })?;
    Ok((format!("{header}{toml_body}"), stats))
}

struct SimpleXrayPoc {
    name: String,
    var_types: HashMap<String, &'static str>,
    rules: Vec<SimpleXrayRule>,
}

struct SimpleXrayRule {
    method: String,
    path: String,
    body: Option<String>,
    expression: String,
}

fn parse_simple_xray_poc(raw: &str) -> Option<SimpleXrayPoc> {
    let mut name = String::new();
    let mut var_types = HashMap::new();
    let mut rules = Vec::new();

    #[derive(PartialEq)]
    enum Section {
        Top,
        Set,
        Rules,
    }
    let mut section = Section::Top;
    let mut cur_rule: Option<SimpleXrayRule> = None;
    let mut in_body_block = false;
    let mut body_indent = 0usize;
    let mut body_buf = String::new();

    let flush_body = |rule: &mut Option<SimpleXrayRule>, buf: &mut String, in_blk: &mut bool| {
        if *in_blk {
            if let Some(r) = rule.as_mut() {
                r.body = Some(buf.trim_end().to_string());
            }
            buf.clear();
            *in_blk = false;
        }
    };

    for line in raw.lines() {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();

        if in_body_block {
            if trimmed.is_empty() || indent > body_indent {
                if !body_buf.is_empty() {
                    body_buf.push('\n');
                }
                body_buf.push_str(trimmed);
                continue;
            } else {
                flush_body(&mut cur_rule, &mut body_buf, &mut in_body_block);
            }
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if indent == 0 {
            if let Some(r) = cur_rule.take() {
                if !r.path.is_empty() && !r.expression.is_empty() {
                    rules.push(r);
                }
            }
            if let Some(v) = trimmed.strip_prefix("name:") {
                name = v.trim().trim_matches('"').trim_matches('\'').to_string();
                section = Section::Top;
            } else if trimmed == "set:" {
                section = Section::Set;
            } else if trimmed == "rules:" {
                section = Section::Rules;
            } else {
                section = Section::Top;
            }
            continue;
        }

        match section {
            Section::Set => {
                if let Some((k, v)) = trimmed.split_once(':') {
                    let vn = k.trim().to_string();
                    let vv = v.trim();
                    if vv.contains("randomInt") {
                        var_types.insert(vn, "int");
                    } else {
                        var_types.insert(vn, "str");
                    }
                }
            }
            Section::Rules => {
                let is_sub_key = matches!(
                    trimmed,
                    "request:" | "headers:" | "output:" | "search:" | "detail:"
                );
                if indent <= 4 && trimmed.ends_with(':') && !is_sub_key {
                    if let Some(r) = cur_rule.take() {
                        if !r.path.is_empty() && !r.expression.is_empty() {
                            rules.push(r);
                        }
                    }
                    cur_rule = Some(SimpleXrayRule {
                        method: "GET".into(),
                        path: String::new(),
                        body: None,
                        expression: String::new(),
                    });
                } else if let Some(ref mut r) = cur_rule {
                    if let Some(v) = trimmed.strip_prefix("method:") {
                        r.method = v.trim().trim_matches('"').to_ascii_uppercase();
                    } else if let Some(v) = trimmed.strip_prefix("path:") {
                        r.path = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    } else if let Some(v) = trimmed.strip_prefix("body:") {
                        let bv = v.trim();
                        if bv == "|" || bv == "|-" || bv == ">" || bv == ">-" {
                            in_body_block = true;
                            body_indent = indent;
                            body_buf.clear();
                        } else if !bv.is_empty() {
                            r.body = Some(bv.trim_matches('"').trim_matches('\'').to_string());
                        }
                    } else if let Some(v) = trimmed.strip_prefix("expression:") {
                        r.expression = v.trim().to_string();
                    }
                }
            }
            Section::Top => {}
        }
    }

    flush_body(&mut cur_rule, &mut body_buf, &mut in_body_block);
    if let Some(r) = cur_rule.take() {
        if !r.path.is_empty() && !r.expression.is_empty() {
            rules.push(r);
        }
    }

    if name.is_empty() || rules.is_empty() {
        None
    } else {
        Some(SimpleXrayPoc {
            name,
            var_types,
            rules,
        })
    }
}

fn template_to_capture_regex(
    input: &str,
    var_types: &HashMap<String, &'static str>,
    var_re: &Regex,
    used_vars: &mut Vec<String>,
    anchor: bool,
) -> String {
    let mut out = String::new();
    if anchor {
        out.push('^');
    }
    let mut last = 0;
    for m in var_re.captures_iter(input) {
        let full = m.get(0).unwrap();
        out.push_str(&regex::escape(&input[last..full.start()]));
        let vn = m.get(1).unwrap().as_str();
        let pat = match var_types.get(vn).copied() {
            Some("int") => r"\d{1,12}",
            _ => r"[A-Za-z0-9._-]{2,64}",
        };
        if used_vars.iter().any(|u| u == vn) {
            out.push_str(pat);
        } else {
            used_vars.push(vn.to_string());
            out.push_str(&format!("(?P<{vn}>{pat})"));
        }
        last = full.end();
    }
    out.push_str(&regex::escape(&input[last..]));
    if anchor {
        out.push('$');
    }
    // Tolerate CRLF vs LF line endings in multi-line HTTP request bodies
    out.replace("\\\n", r"\r?\n").replace('\n', r"\r?\n")
}

/// Loose percent-decoder for Yarx query/body/path regex fallback matching (zero extra dependencies).
fn percent_decode_loose(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_poc_literal(s: &str) -> String {
    s.replace("\\\"", "\"")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
        .replace("\\\\", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_md5_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn test_stateless_canary_sign_verify_and_tamper_rejection() {
        let signer = CanarySigner::with_seed("unit-test-secret");
        let tok = signer.issue(0x1122_3344_5566_7788);
        assert!(tok.starts_with(CANARY_PREFIX));
        assert_eq!(signer.verify(&tok), Some(0x1122_3344_5566_7788));

        // Tamper 1 char -> rejected
        let mut chars: Vec<char> = tok.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let tampered: String = chars.into_iter().collect();
        assert_eq!(signer.verify(&tampered), None);
    }

    #[test]
    fn test_yarx_dynamic_template_evaluation() {
        let mut vars = HashMap::new();
        vars.insert("r1".into(), "40123".into());
        vars.insert("r2".into(), "512".into());
        vars.insert("s".into(), "abc".into());
        let out = render_template(
            "prod={{mul(r1,r2)}} md5={{md5(s)}} b64={{b64(s)}} tok={{token}}",
            &vars,
            "nw_testtoken",
        );
        assert_eq!(
            out,
            "prod=20542976 md5=900150983cd24fb0d6963f7d28e17f72 b64=YWJj tok=nw_testtoken"
        );
    }

    #[test]
    fn test_custom_canary_prefix_and_context_aware_sinkhole() {
        let signer = CanarySigner::with_seed("custom-prefix-test");
        let tok = signer.issue_with_prefix(0xdead_beef_cafe_1234, "req_");
        assert!(tok.starts_with("req_"));
        assert_eq!(
            signer.verify_with_ts_and_prefix(&tok, "req_").map(|(h, _)| h),
            Some(0xdead_beef_cafe_1234)
        );
        // Default `nw_` tokens still verify when custom prefix is configured
        let nw_tok = signer.issue(0x1234_5678);
        assert_eq!(
            signer.verify_with_ts_and_prefix(&nw_tok, "req_").map(|(h, _)| h),
            Some(0x1234_5678)
        );

        let pack = CompiledDeceptionPack::compile(HoneypotPackFile::default(), None).unwrap();
        let make = |method: &str, path: &str| RequestContext {
            request_id: "r1".into(),
            client_ip: "10.0.0.9".into(),
            method: method.into(),
            raw_uri: path.into(),
            path: path.into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            header_map: HashMap::new(),
            body: Vec::new(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        };

        // Orders route returns realistic order ledger items without `decoy_` tells
        let ord = pack.build_sinkhole_response(&make("GET", "/api/v2/orders"), &tok, false);
        let ord_s = String::from_utf8_lossy(&ord.body);
        assert!(ord_s.contains("ORD-") && ord_s.contains("amount_cents"));
        assert!(!ord_s.contains("decoy_") && !ord_s.contains("sk_internal_"));

        // GraphQL route returns GraphQL data/extensions envelope
        let gql = pack.build_sinkhole_response(&make("POST", "/graphql"), &tok, false);
        let gql_s = String::from_utf8_lossy(&gql.body);
        assert!(gql_s.contains("\"data\"") && gql_s.contains("\"pageInfo\""));

        // POST mutation returns realistic async job polling structure
        let post_r = pack.build_sinkhole_response(&make("POST", "/api/transfers"), &tok, false);
        let post_s = String::from_utf8_lossy(&post_r.body);
        assert!(post_s.contains("accepted_async") && post_s.contains("poll_url"));
    }

    #[test]
    fn test_import_real_yarx_pocs_if_present() {
        let pocs_dir = Path::new("references/yarx/pocs");
        if pocs_dir.is_dir() {
            let (toml_out, stats) = import_yarx_pocs_to_toml(pocs_dir).expect("import yarx pocs");
            assert!(stats.files_scanned > 100);
            assert!(
                stats.traps_generated >= 50,
                "Expected >= 50 traps converted from yarx/pocs, got {}",
                stats.traps_generated
            );
            let parsed: HoneypotPackFile =
                toml::from_str(&toml_out).expect("generated traps TOML must parse cleanly");
            assert_eq!(parsed.traps.len(), stats.traps_generated);
        }
    }

    #[test]
    fn test_zero_tell_stealth_uuid_and_etag_canary() {
        let signer = CanarySigner::with_seed("stealth-feistel-secret");
        let entity: u64 = 0xaabb_1122_3344_5566;
        let expected_48 = entity & CANARY_ENTITY_MASK_48;

        let u1 = signer.issue_stealth_uuid(entity);
        let u2 = signer.issue_stealth_uuid(entity);
        let hex_etag = signer.issue_stealth_hex(entity);

        // Must look like authentic RFC 4122 UUID v4 with zero `nw_` prefix and distinct salted outputs!
        assert_eq!(u1.len(), 36);
        assert_eq!(u2.len(), 36);
        assert_ne!(u1, u2, "Per-emit salt must produce distinct UUIDs for the same entity");
        assert!(!u1.contains("nw_"));
        assert_eq!(u1.as_bytes()[14], b'4');
        assert!(matches!(u1.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));

        assert_eq!(signer.verify_stealth_uuid(&u1).map(|(h, _)| h), Some(expected_48));
        assert_eq!(signer.verify_stealth_uuid(&u2).map(|(h, _)| h), Some(expected_48));
        assert_eq!(hex_etag.len(), 32);
        assert_eq!(signer.verify_stealth_hex(&hex_etag).map(|(h, _)| h), Some(expected_48));

        // Arbitrary random UUID v4 must NOT verify (1 in 17 billion FP rate)
        for _ in 0..64 {
            let rand_u = uuid::Uuid::new_v4().to_string();
            assert_eq!(signer.verify_stealth_uuid(&rand_u), None);
        }

        // Single-bit tamper must be rejected
        let mut tampered = u1.clone().into_bytes();
        tampered[0] = if tampered[0] == b'a' { b'b' } else { b'a' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert_eq!(signer.verify_stealth_uuid(&tampered_str), None);

        // Passive If-None-Match ETag extraction across requests
        let mut hm = HashMap::new();
        hm.insert("if-none-match".into(), format!("\"{hex_etag}\""));
        let req = RequestContext {
            request_id: "r-etag".into(),
            client_ip: "203.0.113.77".into(),
            method: "GET".into(),
            raw_uri: "/api/orders".into(),
            path: "/api/orders".into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: vec![("if-none-match".into(), format!("\"{hex_etag}\""))],
            header_map: hm,
            body: Vec::new(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        };
        let extracted = signer.extract_from_request_with_stealth(&req, CANARY_PREFIX, true);
        assert_eq!(extracted.map(|(h, _, _)| h), Some(expected_48));
    }

    #[test]
    fn test_fingerprint_sanitization_helpers() {
        // 1. Apache / Nginx / Spring / ThinkPHP default HTML error pages are sanitized
        let apache_404 = br#"<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">
<html><head><title>404 Not Found</title></head><body>
<h1>Not Found</h1>
<hr><address>Apache/2.4.38 (Debian) Server at host.docker.internal Port 3000</address>
</body></html>"#;
        let clean = sanitize_default_error_page_html(
            404,
            Some("text/html; charset=iso-8859-1"),
            apache_404,
        )
        .expect("Apache default 404 must be sanitized");
        let clean_s = String::from_utf8(clean).unwrap();
        assert!(clean_s.contains("404 Not Found"));
        assert!(!clean_s.contains("Apache") && !clean_s.contains("host.docker.internal"));

        let nginx_404 = b"<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0</center></body></html>";
        assert!(sanitize_default_error_page_html(404, Some("text/html"), nginx_404).is_some());

        // JSON API 404 and custom app HTML 404 must remain untouched
        assert!(sanitize_default_error_page_html(
            404,
            Some("application/json"),
            br#"{"code":404,"msg":"Apache not found"}"#
        )
        .is_none());
        assert!(sanitize_default_error_page_html(
            404,
            Some("text/html; charset=utf-8"),
            b"<!doctype html><html><body><h1>Page not found in MyApp</h1></body></html>"
        )
        .is_none());
        assert!(sanitize_default_error_page_html(200, Some("text/html"), apache_404).is_none());

        // 2. Server-signature static ETag detection (Apache + Nginx)
        assert!(is_server_signature_etag("\"47e-56be9b0b8b400\""));
        assert!(is_server_signature_etag("\"18-56be9b0b8b400-gzip\""));
        assert!(is_server_signature_etag("W/\"1a2b-47e-56be9b0b8b400\""));
        assert!(is_server_signature_etag("\"65a1b2c3-1a4\""));
        assert!(!is_server_signature_etag("\"v1-static\""));
        assert!(!is_server_signature_etag("\"mod-v1\""));
        assert!(!is_server_signature_etag("\"dd4cc69ad1854cc29693a7ef155cd0dd\""));

        // 3. Transparent favicon perturbation for ICO, PNG, SVG (leaves non-image mock bytes untouched)
        let real_ico = build_synthetic_ico(0);
        let p_ico1 = perturb_favicon_bytes(&real_ico, true, "site-a").expect("ICO perturbed");
        let p_ico2 = perturb_favicon_bytes(&real_ico, true, "site-a").expect("ICO perturbed #2");
        assert_eq!(&p_ico1[..real_ico.len()], real_ico.as_slice());
        assert_eq!(p_ico1.len(), real_ico.len() + 8);
        assert_ne!(p_ico1, p_ico2, "Rotating ICO perturbation must vary per request");

        let p_det1 = perturb_favicon_bytes(&real_ico, false, "site-a").unwrap();
        let p_det2 = perturb_favicon_bytes(&real_ico, false, "site-a").unwrap();
        assert_eq!(p_det1, p_det2, "Non-rotating ICO perturbation must be deterministic per site");
        assert_ne!(p_det1, real_ico);

        // Minimal valid 1x1 PNG (header + IHDR + IDAT + IEND)
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&[0, 0, 0, 13, b'I', b'H', b'D', b'R', 0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0, 0, 0, 0]);
        png.extend_from_slice(b"\x00\x00\x00\x00IEND\xae\x42\x60\x82");
        let p_png = perturb_favicon_bytes(&png, true, "site-a").expect("PNG perturbed");
        assert!(p_png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(p_png.ends_with(b"\x00\x00\x00\x00IEND\xae\x42\x60\x82"));
        assert!(p_png.windows(4).any(|w| w == b"tEXt"));

        assert!(perturb_favicon_bytes(b"REAL_ICO_BYTES", true, "site-a").is_none());
    }

    #[test]
    fn test_yarx_raw_path_and_url_encoded_query_body_matching() {
        let mut pack = HoneypotPackFile::default();
        pack.traps = vec![
            TrapDef {
                id: "YARX-RAW-TRAVERSAL".into(),
                enabled: true,
                name: "raw-traversal".into(),
                method: Some("GET".into()),
                path: Some("/vpn/../vpns/cfg/smb.conf".into()),
                path_prefix: None,
                path_regex: None,
                query_regex: None,
                body_regex: None,
                header_name: None,
                header_regex: None,
                status: 200,
                content_type: "text/plain".into(),
                tarpit_ms: 0,
                action: "sinkhole".into(),
                scanner_only: false,
                body: "[global]".into(),
                headers: Vec::new(),
            },
            TrapDef {
                id: "YARX-ENCODED-FORM".into(),
                enabled: true,
                name: "encoded-form".into(),
                method: Some("POST".into()),
                path: Some("/index.php".into()),
                path_prefix: None,
                path_regex: None,
                query_regex: Some(r"(?i)s=captcha".into()),
                body_regex: Some(r"server\[REQUEST_METHOD\]=(?P<echo>[A-Za-z0-9._-]{4,64})".into()),
                header_name: None,
                header_regex: None,
                status: 200,
                content_type: "text/html".into(),
                tarpit_ms: 0,
                action: "sinkhole".into(),
                scanner_only: false,
                body: "{{echo}}1".into(),
                headers: Vec::new(),
            },
            TrapDef {
                id: "YARX-ENCODED-FORM-SPECIFIC".into(),
                enabled: true,
                name: "encoded-form-specific".into(),
                method: Some("POST".into()),
                path: Some("/index.php".into()),
                path_prefix: None,
                path_regex: None,
                query_regex: Some(r"(?i)s=captcha".into()),
                body_regex: Some(
                    r"_method=__construct&filter\[\]=printf&server\[REQUEST_METHOD\]=ExactSpecProbe"
                        .into(),
                ),
                header_name: None,
                header_regex: None,
                status: 200,
                content_type: "text/html".into(),
                tarpit_ms: 0,
                action: "sinkhole".into(),
                scanner_only: false,
                body: "EXACT_SPEC_OK".into(),
                headers: Vec::new(),
            },
        ];
        let compiled = CompiledDeceptionPack::compile(pack, None).unwrap();

        // 1. Traversal path matches raw_uri even after canonical_path collapses `..`
        let req_trav = RequestContext {
            request_id: "r1".into(),
            client_ip: "10.0.0.1".into(),
            method: "GET".into(),
            raw_uri: "/vpn/../vpns/cfg/smb.conf".into(),
            path: "/vpn/../vpns/cfg/smb.conf".into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            header_map: HashMap::new(),
            body: Vec::new(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        };
        let hit1 = compiled
            .match_trap(&req_trav, "/vpns/cfg/smb.conf", "tok")
            .expect("Must match raw traversal path even when canonical_path collapsed `..`");
        assert_eq!(hit1.trap_id, "YARX-RAW-TRAVERSAL");

        // 2. Percent-encoded form body matches body_regex written with literal brackets
        let req_enc = RequestContext {
            request_id: "r2".into(),
            client_ip: "10.0.0.1".into(),
            method: "POST".into(),
            raw_uri: "/index.php?s=captcha".into(),
            path: "/index.php".into(),
            query: "s=captcha".into(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            header_map: HashMap::new(),
            body: b"server%5BREQUEST_METHOD%5D=NanoEcho42".to_vec(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        };
        let hit2 = compiled
            .match_trap(&req_enc, "/index.php", "tok")
            .expect("Must match URL-encoded form body");
        assert_eq!(hit2.trap_id, "YARX-ENCODED-FORM");
        assert_eq!(String::from_utf8_lossy(&hit2.body), "NanoEcho421");

        // 3. Specificity tie-breaker: longer exact Yarx rule beats shorter generic rule
        let req_spec = RequestContext {
            body: b"_method=__construct&filter%5B%5D=printf&server%5BREQUEST_METHOD%5D=ExactSpecProbe"
                .to_vec(),
            ..req_enc
        };
        let hit3 = compiled
            .match_trap(&req_spec, "/index.php", "tok")
            .expect("Must match specific Yarx rule");
        assert_eq!(hit3.trap_id, "YARX-ENCODED-FORM-SPECIFIC");
        assert_eq!(String::from_utf8_lossy(&hit3.body), "EXACT_SPEC_OK");
    }

    #[test]
    fn test_realistic_dynamic_template_helpers_and_host_adaptation() {
        let mut header_map = HashMap::new();
        header_map.insert("host".into(), "shop.acme-cloud.io:8443".into());
        let req = RequestContext {
            request_id: "r-dyn".into(),
            client_ip: "203.0.113.42".into(),
            method: "GET".into(),
            raw_uri: "/.env".into(),
            path: "/.env".into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: vec![("host".into(), "shop.acme-cloud.io:8443".into())],
            header_map,
            body: Vec::new(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        };
        let pack = HoneypotPackFile {
            traps: vec![TrapDef {
                id: "TRAP-DYN-ENV".into(),
                enabled: true,
                name: "Dynamic Env".into(),
                method: Some("GET".into()),
                path: Some("/.env".into()),
                path_prefix: None,
                path_regex: None,
                query_regex: None,
                body_regex: None,
                header_name: None,
                header_regex: None,
                status: 200,
                content_type: "text/plain; charset=utf-8".into(),
                tarpit_ms: 45,
                action: "sinkhole".into(),
                scanner_only: false,
                body: concat!(
                    "APP_NAME={{host_slug}}-api\n",
                    "APP_URL=https://{{host}}\n",
                    "MAIL_HOST=smtp.{{host_domain}}\n",
                    "REMOTE={{client_ip}}\n",
                    "NOW_ISO={{now_iso}}\n",
                    "NOW_HTTP={{now_http}}\n",
                    "NOW_DATE={{now_date}}\n",
                    "NOW_YEAR={{now_year}}\n",
                    "UUID={{rand_uuid}}\n",
                    "HEX16={{rand_hex16}}\n",
                    "ALNUM22={{rand_alnum(22)}}\n",
                    "B64KEY={{rand_b64(32)}}\n",
                    "TOK1={{token}}\n",
                    "TOK2={{b64url(token)}}\n",
                )
                .into(),
                headers: vec![
                    HeaderKV {
                        name: "Last-Modified".into(),
                        value: "{{recent_http}}".into(),
                    },
                    HeaderKV {
                        name: "ETag".into(),
                        value: "\"{{rand_hex32}}\"".into(),
                    },
                ],
            }],
            ..Default::default()
        };
        let compiled = CompiledDeceptionPack::compile(pack, None).unwrap();
        let mut tok_calls = 0usize;
        let hit = compiled
            .match_trap_with_options(
                &req,
                "/.env",
                || {
                    tok_calls += 1;
                    format!("tok-{tok_calls}")
                },
                false,
                false,
            )
            .expect("must match /.env");

        let body = String::from_utf8_lossy(&hit.body);
        assert!(body.contains("APP_NAME=shop-api\n"), "body={body}");
        assert!(body.contains("APP_URL=https://shop.acme-cloud.io:8443\n"), "body={body}");
        assert!(body.contains("MAIL_HOST=smtp.acme-cloud.io\n"), "body={body}");
        assert!(body.contains("REMOTE=203.0.113.42\n"), "body={body}");
        assert!(body.contains("NOW_ISO=20") && body.contains("Z\n"), "body={body}");
        assert!(body.contains(" GMT\n"), "body={body}");
        assert!(body.contains("TOK1=tok-1\n"), "body={body}");
        assert!(body.contains("TOK2="), "body={body}");
        assert_eq!(tok_calls, 2, "next_token must only be invoked for token expressions");

        let lm = hit
            .headers
            .iter()
            .find(|(k, _)| k == "Last-Modified")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(lm.ends_with(" 14:12:08 GMT"), "Last-Modified={lm}");
        let etag = hit
            .headers
            .iter()
            .find(|(k, _)| k == "ETag")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert_eq!(etag.len(), 34, "quoted 32-char hex ETag expected, got {etag}");

        // IP/localhost hostnames fall back cleanly to corp-internal.net & portal slug
        let (_, dom_ip, slug_ip) = derive_host_template_vars(Some("127.0.0.1:8080"));
        assert_eq!(dom_ip, "corp-internal.net");
        assert_eq!(slug_ip, "portal");
    }

    #[test]
    fn test_stable_template_helpers_cross_trap_consistency_and_head_matching() {
        let make_req = |method: &str, host: &str, path: &str| {
            let mut header_map = HashMap::new();
            header_map.insert("host".into(), host.into());
            RequestContext {
                request_id: "r-stable".into(),
                client_ip: "198.51.100.42".into(),
                method: method.into(),
                raw_uri: path.into(),
                path: path.into(),
                query: String::new(),
                version: "HTTP/1.1".into(),
                headers: vec![("host".into(), host.into())],
                header_map,
                body: Vec::new(),
                route_name: "default".into(),
                upstream: "http://127.0.0.1:3000".into(),
                ja4: None,
            }
        };

        let pack = HoneypotPackFile {
            traps: vec![
                TrapDef {
                    id: "TRAP-ENV".into(),
                    enabled: true,
                    name: "Env".into(),
                    method: Some("GET".into()),
                    path: Some("/.env".into()),
                    path_prefix: None,
                    path_regex: None,
                    query_regex: None,
                    body_regex: None,
                    header_name: None,
                    header_regex: None,
                    status: 200,
                    content_type: "text/plain; charset=utf-8".into(),
                    tarpit_ms: 45,
                    action: "sinkhole".into(),
                    scanner_only: false,
                    body: "DB_PASSWORD={{stable_alnum(db_pass, 24)}}\nAPP_KEY=base64:{{stable_b64(app_key, 32)}}\nNODE={{stable_uuid(node_id)}}\n".into(),
                    headers: vec![
                        HeaderKV {
                            name: "Last-Modified".into(),
                            value: "{{recent_http(dotenv)}}".into(),
                        },
                        HeaderKV {
                            name: "ETag".into(),
                            value: "\"{{stable_hex(etag_dotenv, 32)}}\"".into(),
                        },
                    ],
                },
                TrapDef {
                    id: "TRAP-COMPOSE".into(),
                    enabled: true,
                    name: "Compose".into(),
                    method: Some("GET".into()),
                    path: Some("/docker-compose.yml".into()),
                    path_prefix: None,
                    path_regex: None,
                    query_regex: None,
                    body_regex: None,
                    header_name: None,
                    header_regex: None,
                    status: 200,
                    content_type: "text/yaml; charset=utf-8".into(),
                    tarpit_ms: 45,
                    action: "sinkhole".into(),
                    scanner_only: false,
                    body: "POSTGRES_PASSWORD={{stable_alnum(db_pass, 24)}}\n".into(),
                    headers: vec![HeaderKV {
                        name: "Last-Modified".into(),
                        value: "{{recent_http(docker_compose)}}".into(),
                    }],
                },
            ],
            ..Default::default()
        };

        let compiled = CompiledDeceptionPack::compile(pack, None).unwrap();

        let env_1 = compiled
            .match_trap(&make_req("GET", "shop.acme-cloud.io", "/.env"), "/.env", "tok1")
            .expect("GET /.env matches");
        let env_2 = compiled
            .match_trap(&make_req("GET", "shop.acme-cloud.io", "/.env"), "/.env", "tok2")
            .expect("repeat GET /.env matches");
        let env_head = compiled
            .match_trap(&make_req("HEAD", "shop.acme-cloud.io", "/.env"), "/.env", "tok3")
            .expect("HEAD /.env must match GET trap");
        let compose = compiled
            .match_trap(
                &make_req("GET", "shop.acme-cloud.io", "/docker-compose.yml"),
                "/docker-compose.yml",
                "tok4",
            )
            .expect("GET /docker-compose.yml matches");
        let env_other_host = compiled
            .match_trap(&make_req("GET", "api.other-tenant.org", "/.env"), "/.env", "tok5")
            .expect("GET /.env on other domain matches");

        // Repeat requests and HEAD render identical body & ETag/Last-Modified
        assert_eq!(env_1.body, env_2.body);
        assert_eq!(env_1.body, env_head.body);
        assert_eq!(env_1.headers, env_2.headers);
        assert_eq!(env_1.headers, env_head.headers);

        // Shared `db_pass` key produces identical password across `.env` and `docker-compose.yml`
        let env_s = String::from_utf8_lossy(&env_1.body);
        let db_line = env_s.lines().find(|l| l.starts_with("DB_PASSWORD=")).unwrap();
        let db_pass = db_line.strip_prefix("DB_PASSWORD=").unwrap();
        assert_eq!(db_pass.len(), 24);
        assert_eq!(
            String::from_utf8_lossy(&compose.body),
            format!("POSTGRES_PASSWORD={db_pass}\n")
        );

        // Different keys produce valid distinct HTTP Last-Modified timestamps
        let lm_env = &env_1.headers.iter().find(|(k, _)| k == "Last-Modified").unwrap().1;
        let lm_comp = &compose.headers.iter().find(|(k, _)| k == "Last-Modified").unwrap().1;
        assert!(lm_env.ends_with(" GMT") && lm_comp.ends_with(" GMT"));
        assert_ne!(lm_env, lm_comp);

        // UUID v4 format check on stable_uuid
        let node_line = env_s.lines().find(|l| l.starts_with("NODE=")).unwrap();
        let node_uuid = node_line.strip_prefix("NODE=").unwrap();
        assert_eq!(node_uuid.len(), 36);
        assert_eq!(node_uuid.as_bytes()[14], b'4');

        // Different tenant domain produces completely distinct secrets & ETag
        assert_ne!(env_1.body, env_other_host.body);
        assert_ne!(env_1.headers, env_other_host.headers);
    }
}
