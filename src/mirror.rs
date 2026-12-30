//! Passive Upstream Response Mirror & Schema-Isomorphic Stealth Synthesizer.
//!
//! Learns real upstream response characteristics passively from normal proxied traffic
//! (zero extra upstream requests, zero real PII stored, bounded memory) so that Stealth
//! Anti-AI responses (Silent Business-Null & Isomorphic Sinkhole) are visually, structurally,
//! and temporally indistinguishable from the real backend:
//! - Structural upstream headers (and native Request-Id header name)
//! - Exact real upstream 404 / 400 / 401 templates (defeats random-path honeypot probes!)
//! - Per-route PII-scrubbed empty 200 JSON envelopes & item field-type skeletons
//! - Known real route allowlist (unknown paths in sinkhole return mirrored real 404!)
//! - Upstream latency baseline (P50/P90) for skewed natural jitter (defeats constant-tarpit tells & SLEEP() probes)

use crate::deception::DeceptionResponse;
use crate::types::RequestContext;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, VecDeque};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use xxhash_rust::xxh3::xxh3_64;

const MAX_SITES: usize = 256;
const MAX_KNOWN_ROUTES_PER_SITE: usize = 512;
const MAX_TEMPLATE_BODY_BYTES: usize = 16 * 1024;
const MAX_LATENCY_SAMPLES: usize = 64;
const PLACEHOLDER_REQ_PATH: &str = "{{__REQ_PATH__}}";
const PLACEHOLDER_STEALTH_TOKEN: &str = "{{__STEALTH_TOKEN__}}";

#[derive(Debug, Clone)]
pub struct MirroredTemplate {
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body_template: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonFieldKind {
    IdString,
    UuidString,
    TimestampInt,
    IsoDateString,
    StatusString,
    LabelString,
    IntNumber,
    FloatNumber,
    Bool,
    Null,
}

#[derive(Debug, Clone)]
pub struct RouteMirrorEntry {
    pub route_template: String,
    pub content_type: String,
    /// PII-scrubbed 200 JSON empty-result template (arrays emptied, counts zeroed, entity objects nulled).
    pub empty_200_json: Option<Value>,
    /// Path inside `empty_200_json` where the primary array lives (e.g. `["data", "items"]` or `[]` for root array).
    pub array_key_path: Option<Vec<String>>,
    /// Path inside `empty_200_json` where total/count lives (e.g. `["data", "total"]`).
    pub total_key_path: Option<Vec<String>>,
    /// Learned item object schema `(field_name, kind)` with zero real PII values.
    pub item_schema: Vec<(String, JsonFieldKind)>,
    pub is_json: bool,
    pub hits: u64,
    pub last_seen: Instant,
}

#[derive(Debug, Clone)]
struct SiteUpstreamProfile {
    common_headers: Vec<(String, String)>,
    request_id_header: Option<String>,
    template_404: Option<MirroredTemplate>,
    template_400: Option<MirroredTemplate>,
    template_401: Option<MirroredTemplate>,
    site_empty_200_json: Option<Value>,
    site_array_key_path: Option<Vec<String>>,
    site_total_key_path: Option<Vec<String>>,
    site_camel_case: bool,
    known_routes: HashMap<String, RouteMirrorEntry>,
    latency_samples_ms: VecDeque<u64>,
    clean_samples: u64,
    last_updated: Instant,
}

impl SiteUpstreamProfile {
    fn new() -> Self {
        Self {
            common_headers: Vec::new(),
            request_id_header: None,
            template_404: None,
            template_400: None,
            template_401: None,
            site_empty_200_json: None,
            site_array_key_path: None,
            site_total_key_path: None,
            site_camel_case: false,
            known_routes: HashMap::new(),
            latency_samples_ms: VecDeque::with_capacity(MAX_LATENCY_SAMPLES),
            clean_samples: 0,
            last_updated: Instant::now(),
        }
    }

    fn median_latency_ms(&self) -> u64 {
        if self.latency_samples_ms.is_empty() {
            return 22;
        }
        let mut sorted: Vec<u64> = self.latency_samples_ms.iter().copied().collect();
        sorted.sort_unstable();
        sorted[sorted.len() / 2].clamp(4, 400)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteMirrorStatus {
    pub site: String,
    pub clean_samples: u64,
    pub routes_learned: usize,
    pub has_404_template: bool,
    pub has_400_template: bool,
    pub has_401_template: bool,
    pub has_json_envelope: bool,
    pub median_latency_ms: u64,
    pub request_id_header: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamMirrorSummary {
    pub sites_learned: usize,
    pub routes_learned: usize,
    pub templates_404: usize,
    pub templates_400: usize,
    pub envelopes_learned: usize,
    pub sites: Vec<SiteMirrorStatus>,
}

pub struct UpstreamMirror {
    sites: DashMap<String, SiteUpstreamProfile>,
}

impl Default for UpstreamMirror {
    fn default() -> Self {
        Self::new()
    }
}

impl UpstreamMirror {
    pub fn new() -> Self {
        Self {
            sites: DashMap::new(),
        }
    }

    pub fn clear(&self) {
        self.sites.clear();
    }

    /// Passively observe a real upstream response on normal traffic (zero extra network calls, zero PII retained).
    #[allow(clippy::too_many_arguments)]
    pub fn observe_response(
        &self,
        site_key: &str,
        req_path: &str,
        route_template: &str,
        status_code: u16,
        headers: &[(String, String)],
        content_type: Option<&str>,
        body_opt: Option<&[u8]>,
        latency_ms: u64,
        is_clean_request: bool,
    ) {
        if site_key.is_empty() {
            return;
        }
        if self.sites.len() >= MAX_SITES && !self.sites.contains_key(site_key) {
            return;
        }

        let ct = content_type
            .unwrap_or("application/octet-stream")
            .trim()
            .to_string();
        let ct_lower = ct.to_ascii_lowercase();
        let is_json = ct_lower.contains("application/json") || ct_lower.contains("+json");
        let is_text_like = is_json
            || ct_lower.contains("text/html")
            || ct_lower.contains("text/plain")
            || ct_lower.contains("application/xml")
            || ct_lower.contains("text/xml");

        let structural_headers = extract_structural_headers(headers);
        let observed_req_id_hdr = detect_request_id_header(headers);

        let mut entry = self
            .sites
            .entry(site_key.to_string())
            .or_insert_with(SiteUpstreamProfile::new);
        let prof = entry.value_mut();
        prof.last_updated = Instant::now();

        if is_clean_request && status_code < 500 {
            prof.clean_samples = prof.clean_samples.saturating_add(1);
            if prof.latency_samples_ms.len() >= MAX_LATENCY_SAMPLES {
                prof.latency_samples_ms.pop_front();
            }
            prof.latency_samples_ms.push_back(latency_ms.min(5_000));
        }

        if prof.common_headers.is_empty() || (is_clean_request && (200..300).contains(&status_code))
        {
            if !structural_headers.is_empty() {
                prof.common_headers = structural_headers.clone();
            }
        }
        if prof.request_id_header.is_none() {
            if let Some(rh) = observed_req_id_hdr {
                prof.request_id_header = Some(rh);
            }
        }

        // Capture real upstream 404 / 400 / 401 templates (only from non-empty small text/JSON responses)
        if is_text_like {
            if let Some(raw_bytes) = body_opt {
                if raw_bytes.len() <= MAX_TEMPLATE_BODY_BYTES {
                    if let Ok(text) = std::str::from_utf8(raw_bytes) {
                        if status_code == 404 && prof.template_404.is_none() {
                            prof.template_404 = Some(MirroredTemplate {
                                status: 404,
                                content_type: ct.clone(),
                                headers: structural_headers.clone(),
                                body_template: templatize_error_body(text, req_path, is_json),
                            });
                        } else if matches!(status_code, 400 | 422) && prof.template_400.is_none() {
                            prof.template_400 = Some(MirroredTemplate {
                                status: status_code,
                                content_type: ct.clone(),
                                headers: structural_headers.clone(),
                                body_template: templatize_error_body(text, req_path, is_json),
                            });
                        } else if matches!(status_code, 401 | 403) && prof.template_401.is_none() {
                            prof.template_401 = Some(MirroredTemplate {
                                status: status_code,
                                content_type: ct.clone(),
                                headers: structural_headers.clone(),
                                body_template: templatize_error_body(text, req_path, is_json),
                            });
                        }
                    }
                }
            }
        }

        // Record real existing routes (never learn 404 or 5xx paths as known real routes!)
        if matches!(status_code, 200..=399 | 401 | 403 | 405) && !route_template.is_empty() {
            let norm_route = normalize_mirror_route(route_template);
            if prof.known_routes.len() < MAX_KNOWN_ROUTES_PER_SITE
                || prof.known_routes.contains_key(&norm_route)
            {
                let mut learned_empty: Option<Value> = None;
                let mut learned_array_path: Option<Vec<String>> = None;
                let mut learned_total_path: Option<Vec<String>> = None;
                let mut learned_schema: Vec<(String, JsonFieldKind)> = Vec::new();
                let mut detected_camel = false;

                if is_clean_request && (200..300).contains(&status_code) && is_json {
                    if let Some(raw_bytes) = body_opt {
                        if !raw_bytes.is_empty() && raw_bytes.len() <= MAX_TEMPLATE_BODY_BYTES {
                            if let Ok(parsed) = serde_json::from_slice::<Value>(raw_bytes) {
                                let analysis = analyze_json_response(&parsed);
                                learned_empty = Some(analysis.empty_template);
                                learned_array_path = analysis.array_key_path;
                                learned_total_path = analysis.total_key_path;
                                learned_schema = analysis.item_schema;
                                detected_camel = analysis.uses_camel_case;
                            }
                        }
                    }
                }

                if prof.site_empty_200_json.is_none() {
                    if let Some(ref emp) = learned_empty {
                        prof.site_empty_200_json = Some(emp.clone());
                        prof.site_array_key_path = learned_array_path.clone();
                        prof.site_total_key_path = learned_total_path.clone();
                        prof.site_camel_case = detected_camel;
                    }
                }

                let r_entry = prof
                    .known_routes
                    .entry(norm_route.clone())
                    .or_insert_with(|| RouteMirrorEntry {
                        route_template: norm_route,
                        content_type: ct.clone(),
                        empty_200_json: None,
                        array_key_path: None,
                        total_key_path: None,
                        item_schema: Vec::new(),
                        is_json,
                        hits: 0,
                        last_seen: Instant::now(),
                    });
                r_entry.hits = r_entry.hits.saturating_add(1);
                r_entry.last_seen = Instant::now();
                if is_json {
                    r_entry.is_json = true;
                    r_entry.content_type = ct;
                }
                if r_entry.empty_200_json.is_none() {
                    if let Some(emp) = learned_empty {
                        r_entry.empty_200_json = Some(emp);
                        r_entry.array_key_path = learned_array_path;
                        r_entry.total_key_path = learned_total_path;
                    }
                }
                if r_entry.item_schema.is_empty() && !learned_schema.is_empty() {
                    r_entry.item_schema = learned_schema;
                }
            }
        }
    }

    /// Check whether a normalized route template has been observed as a real route on this site.
    pub fn is_known_route(&self, site_key: &str, route_template: &str) -> bool {
        let norm = normalize_mirror_route(route_template);
        self.sites
            .get(site_key)
            .map(|p| p.known_routes.contains_key(&norm))
            .unwrap_or(false)
    }

    pub fn has_learned_routes(&self, site_key: &str) -> bool {
        self.sites
            .get(site_key)
            .map(|p| !p.known_routes.is_empty())
            .unwrap_or(false)
    }

    /// Compute a natural, skewed upstream-like response latency (ms) with per-request jitter
    /// so AI agents see neither a robotic fixed 600ms wall nor SLEEP(5) timing correlation.
    pub fn compute_natural_jitter_ms(&self, site_key: &str, seed_key: &str) -> u64 {
        let base = self
            .sites
            .get(site_key)
            .map(|p| p.median_latency_ms())
            .unwrap_or(22);
        let now_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        let h = xxh3_64(format!("{seed_key}:{now_nanos}").as_bytes());
        // Skewed pseudo-lognormal distribution: 85% small jitter (12..110ms), 15% natural backend tail (110..290ms)
        let extra = if (h & 0x0f) >= 14 {
            110 + ((h >> 8) % 180)
        } else {
            12 + ((h >> 8) % 98)
        };
        (base + extra).clamp(15, 450)
    }

    /// Build a mirrored real upstream 404 response (used for unknown random probe paths inside Stealth Sinkhole).
    pub fn build_mirrored_404(
        &self,
        site_key: &str,
        req: &RequestContext,
        mut next_token: impl FnMut() -> String,
        etag_hex: Option<&str>,
    ) -> DeceptionResponse {
        let jitter = self.compute_natural_jitter_ms(site_key, &req.request_id);
        let wants_json = client_prefers_json(req);

        if let Some(prof) = self.sites.get(site_key) {
            if let Some(ref tpl) = prof.template_404 {
                let rendered = render_mirrored_body(&tpl.body_template, &req.path, &mut next_token);
                let mut hdrs = tpl.headers.clone();
                attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
                return DeceptionResponse {
                    trap_id: "STEALTH-MIRROR-404".into(),
                    trap_action: "sinkhole".into(),
                    status: 404,
                    content_type: tpl.content_type.clone(),
                    headers: hdrs,
                    body: rendered.into_bytes(),
                    tarpit_ms: jitter,
                    matched_summary: format!("stealth_mirror_404({})", req.path),
                };
            }
            let mut hdrs = prof.common_headers.clone();
            attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
            let (ct, body) = neutral_404_body(wants_json, prof.site_camel_case, &req.path);
            return DeceptionResponse {
                trap_id: "STEALTH-MIRROR-404".into(),
                trap_action: "sinkhole".into(),
                status: 404,
                content_type: ct.into(),
                headers: hdrs,
                body,
                tarpit_ms: jitter,
                matched_summary: format!("stealth_neutral_404({})", req.path),
            };
        }

        let mut hdrs = Vec::new();
        attach_stealth_headers(&mut hdrs, None, &mut next_token, etag_hex);
        let (ct, body) = neutral_404_body(wants_json, false, &req.path);
        DeceptionResponse {
            trap_id: "STEALTH-MIRROR-404".into(),
            trap_action: "sinkhole".into(),
            status: 404,
            content_type: ct.into(),
            headers: hdrs,
            body,
            tarpit_ms: jitter,
            matched_summary: format!("stealth_neutral_404({})", req.path),
        }
    }

    /// Build a Silent Business-Null response for L1/L2 attacks in stealth mode:
    /// returns an upstream-isomorphic empty 200 / 400 validation / 401 / 404 instead of 403/429
    /// so AI pentest agents observe zero WAF oracle and conclude the endpoint is not vulnerable.
    pub fn build_business_null_response(
        &self,
        site_key: &str,
        req: &RequestContext,
        route_template: &str,
        mut next_token: impl FnMut() -> String,
        etag_hex: Option<&str>,
    ) -> DeceptionResponse {
        let jitter = self.compute_natural_jitter_ms(site_key, &req.request_id);
        let method_u = req.method.to_ascii_uppercase();
        let is_write = matches!(method_u.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        let path_l = req.path.to_ascii_lowercase();
        let is_auth_path = path_l.contains("login")
            || path_l.contains("signin")
            || path_l.contains("auth")
            || path_l.contains("token");
        let norm_route = normalize_mirror_route(route_template);
        let wants_json = client_prefers_json(req) || path_l.starts_with("/api");

        if let Some(prof) = self.sites.get(site_key) {
            // 1. Write / Mutation attacks -> realistic 401 (auth) or 400/422 validation failure
            if is_write {
                if is_auth_path {
                    if let Some(ref tpl) = prof.template_401 {
                        let rendered = render_mirrored_body(&tpl.body_template, &req.path, &mut next_token);
                        let mut hdrs = tpl.headers.clone();
                        attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
                        return DeceptionResponse {
                            trap_id: "STEALTH-BUSINESS-NULL".into(),
                            trap_action: "log_only".into(),
                            status: tpl.status,
                            content_type: tpl.content_type.clone(),
                            headers: hdrs,
                            body: rendered.into_bytes(),
                            tarpit_ms: jitter,
                            matched_summary: format!("stealth_auth_null({})", req.path),
                        };
                    }
                }
                if let Some(ref tpl) = prof.template_400 {
                    let rendered = render_mirrored_body(&tpl.body_template, &req.path, &mut next_token);
                    let mut hdrs = tpl.headers.clone();
                    attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
                    return DeceptionResponse {
                        trap_id: "STEALTH-BUSINESS-NULL".into(),
                        trap_action: "log_only".into(),
                        status: tpl.status,
                        content_type: tpl.content_type.clone(),
                        headers: hdrs,
                        body: rendered.into_bytes(),
                        tarpit_ms: jitter,
                        matched_summary: format!("stealth_validation_null({})", req.path),
                    };
                }
                let mut hdrs = prof.common_headers.clone();
                attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
                let (st, ct, body) = neutral_validation_error(is_auth_path, wants_json, prof.site_camel_case);
                return DeceptionResponse {
                    trap_id: "STEALTH-BUSINESS-NULL".into(),
                    trap_action: "log_only".into(),
                    status: st,
                    content_type: ct.into(),
                    headers: hdrs,
                    body,
                    tarpit_ms: jitter,
                    matched_summary: format!("stealth_write_null({})", req.path),
                };
            }

            // 2. Read / Query attacks -> exact mirrored empty 200 JSON (zero boolean/error oracle!)
            if let Some(r_entry) = prof.known_routes.get(&norm_route) {
                if let Some(ref emp) = r_entry.empty_200_json {
                    let val = stamp_stealth_tokens_in_json(emp, &mut next_token);
                    let mut hdrs = prof.common_headers.clone();
                    attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
                    return DeceptionResponse {
                        trap_id: "STEALTH-BUSINESS-NULL".into(),
                        trap_action: "log_only".into(),
                        status: 200,
                        content_type: r_entry.content_type.clone(),
                        headers: hdrs,
                        body: val.to_string().into_bytes(),
                        tarpit_ms: jitter,
                        matched_summary: format!("stealth_route_empty_200({})", req.path),
                    };
                }
            }

            // Fallback for API GET requests: site-wide learned empty JSON envelope
            if wants_json {
                if let Some(ref emp) = prof.site_empty_200_json {
                    let val = stamp_stealth_tokens_in_json(emp, &mut next_token);
                    let mut hdrs = prof.common_headers.clone();
                    attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);
                    return DeceptionResponse {
                        trap_id: "STEALTH-BUSINESS-NULL".into(),
                        trap_action: "log_only".into(),
                        status: 200,
                        content_type: "application/json; charset=utf-8".into(),
                        headers: hdrs,
                        body: val.to_string().into_bytes(),
                        tarpit_ms: jitter,
                        matched_summary: format!("stealth_site_empty_200({})", req.path),
                    };
                }
            }

            // Fallback for non-JSON / unknown routes: mirrored real upstream 404
            drop(prof);
            return self.build_mirrored_404(site_key, req, next_token, etag_hex);
        }

        // Cold-start fallback (no traffic observed yet): clean, neutral upstream-like response with ZERO WAF hints
        let mut hdrs = Vec::new();
        attach_stealth_headers(&mut hdrs, None, &mut next_token, etag_hex);
        if is_write {
            let (st, ct, body) = neutral_validation_error(is_auth_path, wants_json, false);
            DeceptionResponse {
                trap_id: "STEALTH-BUSINESS-NULL".into(),
                trap_action: "log_only".into(),
                status: st,
                content_type: ct.into(),
                headers: hdrs,
                body,
                tarpit_ms: jitter,
                matched_summary: format!("stealth_cold_write_null({})", req.path),
            }
        } else if wants_json {
            DeceptionResponse {
                trap_id: "STEALTH-BUSINESS-NULL".into(),
                trap_action: "log_only".into(),
                status: 200,
                content_type: "application/json; charset=utf-8".into(),
                headers: hdrs,
                body: br#"{"data":[],"total":0}"#.to_vec(),
                tarpit_ms: jitter,
                matched_summary: format!("stealth_cold_empty_200({})", req.path),
            }
        } else {
            let (ct, body) = neutral_404_body(false, false, &req.path);
            DeceptionResponse {
                trap_id: "STEALTH-BUSINESS-NULL".into(),
                trap_action: "log_only".into(),
                status: 404,
                content_type: ct.into(),
                headers: hdrs,
                body,
                tarpit_ms: jitter,
                matched_summary: format!("stealth_cold_404({})", req.path),
            }
        }
    }

    /// Build a Stealth Isomorphic Sinkhole response:
    /// - Unknown random paths return mirrored real upstream 404 (defeats random-path honeypot detection!)
    /// - Known routes return schema-isomorphic stateful JSON matching real upstream envelopes & field names
    /// - Invalid JSON on write requests returns mirrored upstream 400
    /// - Returns `(DeceptionResponse, Option<Value>)` where the second element is a sanitized record to store in micro-state.
    #[allow(clippy::too_many_arguments)]
    pub fn build_isomorphic_sinkhole_response(
        &self,
        site_key: &str,
        req: &RequestContext,
        route_template: &str,
        mut next_token: impl FnMut() -> String,
        etag_hex: Option<&str>,
        micro_state_items: &[Value],
        allow_unknown_path: bool,
        max_entries: usize,
    ) -> (DeceptionResponse, Option<Value>) {
        let norm_route = normalize_mirror_route(route_template);
        let is_known = self.is_known_route(site_key, &norm_route);
        let has_any_known = self.has_learned_routes(site_key);

        // Anti-Canary-Probe Gate: unknown paths in stealth sinkhole MUST return real mirrored 404!
        if !allow_unknown_path && !is_known {
            if has_any_known || looks_like_random_probe_path(&req.path) {
                return (
                    self.build_mirrored_404(site_key, req, next_token, etag_hex),
                    None,
                );
            }
        }

        let jitter = self.compute_natural_jitter_ms(site_key, &req.request_id);
        let method_u = req.method.to_ascii_uppercase();
        let is_write = matches!(method_u.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        let wants_json = client_prefers_json(req) || req.path.to_ascii_lowercase().starts_with("/api");

        // Handle stateful write requests inside Stealth Sinkhole
        if is_write {
            let ct_req = req.header("content-type").unwrap_or("").to_ascii_lowercase();
            let body_slice = &req.body[..req.body.len().min(4096)];
            if ct_req.contains("application/json") && !body_slice.is_empty() {
                match serde_json::from_slice::<Value>(body_slice) {
                    Ok(mut submitted) => {
                        let created_id = format!(
                            "{:08x}",
                            xxh3_64(format!("{}:{}:{}", req.path, req.request_id, micro_state_items.len()).as_bytes())
                                as u32
                        );
                        let record = sanitize_submitted_json(&mut submitted, &created_id);
                        let resp = self.wrap_single_item_response(
                            site_key,
                            req,
                            &norm_route,
                            if method_u == "POST" { 201 } else { 200 },
                            record.clone(),
                            &mut next_token,
                            etag_hex,
                            jitter,
                        );
                        return (resp, Some(record));
                    }
                    Err(_) => {
                        // Malformed JSON -> realistic 400 validation error (keeps realism high!)
                        let resp = self.build_business_null_response(
                            site_key,
                            req,
                            route_template,
                            next_token,
                            etag_hex,
                        );
                        return (resp, None);
                    }
                }
            }
            // Non-JSON write or empty body -> realistic business-null / accepted response
            let resp = self.build_business_null_response(
                site_key,
                req,
                route_template,
                next_token,
                etag_hex,
            );
            return (resp, None);
        }

        // Read / GET on known route: synthesize schema-isomorphic JSON using real upstream envelope + micro-state items
        let count = max_entries.clamp(2, 12);
        if let Some(prof) = self.sites.get(site_key) {
            let mut hdrs = prof.common_headers.clone();
            attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), &mut next_token, etag_hex);

            if let Some(r_entry) = prof.known_routes.get(&norm_route) {
                if r_entry.is_json {
                    if let Some(ref emp) = r_entry.empty_200_json {
                        let mut body_val = stamp_stealth_tokens_in_json(emp, &mut next_token);
                        if let Some(ref arr_path) = r_entry.array_key_path {
                            let items = synthesize_items_from_schema(
                                &r_entry.item_schema,
                                micro_state_items,
                                &req.path,
                                count,
                                &mut next_token,
                                prof.site_camel_case,
                            );
                            let total_len = items.len() as u64;
                            set_json_at_path(&mut body_val, arr_path, Value::Array(items));
                            if let Some(ref tot_path) = r_entry.total_key_path {
                                set_json_at_path(&mut body_val, tot_path, Value::from(total_len));
                            }
                        } else if !micro_state_items.is_empty() {
                            // Single-object endpoint: echo latest micro-state item under data/result if present
                            if let Some(obj) = body_val.as_object_mut() {
                                for k in ["data", "result", "item", "record"] {
                                    if obj.contains_key(k) {
                                        obj.insert(k.into(), micro_state_items[micro_state_items.len() - 1].clone());
                                        break;
                                    }
                                }
                            }
                        }
                        return (
                            DeceptionResponse {
                                trap_id: "STEALTH-SINKHOLE-JSON".into(),
                                trap_action: "sinkhole".into(),
                                status: 200,
                                content_type: r_entry.content_type.clone(),
                                headers: hdrs,
                                body: body_val.to_string().into_bytes(),
                                tarpit_ms: jitter,
                                matched_summary: format!("stealth_sinkhole_isomorphic({})", req.path),
                            },
                            None,
                        );
                    }
                }
            }

            // Known route without route-specific JSON body learned yet, but site has an envelope
            if wants_json {
                if let Some(ref emp) = prof.site_empty_200_json {
                    let mut body_val = stamp_stealth_tokens_in_json(emp, &mut next_token);
                    if let Some(ref arr_path) = prof.site_array_key_path {
                        let items = synthesize_items_from_schema(
                            &[],
                            micro_state_items,
                            &req.path,
                            count.min(4),
                            &mut next_token,
                            prof.site_camel_case,
                        );
                        let total_len = items.len() as u64;
                        set_json_at_path(&mut body_val, arr_path, Value::Array(items));
                        if let Some(ref tot_path) = prof.site_total_key_path {
                            set_json_at_path(&mut body_val, tot_path, Value::from(total_len));
                        }
                    }
                    return (
                        DeceptionResponse {
                            trap_id: "STEALTH-SINKHOLE-JSON".into(),
                            trap_action: "sinkhole".into(),
                            status: 200,
                            content_type: "application/json; charset=utf-8".into(),
                            headers: hdrs,
                            body: body_val.to_string().into_bytes(),
                            tarpit_ms: jitter,
                            matched_summary: format!("stealth_sinkhole_envelope({})", req.path),
                        },
                        None,
                    );
                }
            }
        }

        // Neutral fallback (zero `partial_response` giveaway!)
        let mut hdrs = Vec::new();
        attach_stealth_headers(&mut hdrs, None, &mut next_token, etag_hex);
        if wants_json {
            let items = synthesize_items_from_schema(
                &[],
                micro_state_items,
                &req.path,
                count.min(4),
                &mut next_token,
                false,
            );
            let payload = serde_json::json!({
                "data": items,
                "total": items.len(),
            });
            (
                DeceptionResponse {
                    trap_id: "STEALTH-SINKHOLE-JSON".into(),
                    trap_action: "sinkhole".into(),
                    status: 200,
                    content_type: "application/json; charset=utf-8".into(),
                    headers: hdrs,
                    body: payload.to_string().into_bytes(),
                    tarpit_ms: jitter,
                    matched_summary: format!("stealth_sinkhole_neutral({})", req.path),
                },
                None,
            )
        } else {
            (
                self.build_mirrored_404(site_key, req, next_token, etag_hex),
                None,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn wrap_single_item_response(
        &self,
        site_key: &str,
        req: &RequestContext,
        norm_route: &str,
        status: u16,
        record: Value,
        next_token: &mut impl FnMut() -> String,
        etag_hex: Option<&str>,
        jitter: u64,
    ) -> DeceptionResponse {
        if let Some(prof) = self.sites.get(site_key) {
            let mut hdrs = prof.common_headers.clone();
            attach_stealth_headers(&mut hdrs, prof.request_id_header.as_deref(), next_token, etag_hex);
            let base_env = prof
                .known_routes
                .get(norm_route)
                .and_then(|r| r.empty_200_json.as_ref())
                .or(prof.site_empty_200_json.as_ref());
            if let Some(env) = base_env {
                let mut val = stamp_stealth_tokens_in_json(env, next_token);
                if let Some(obj) = val.as_object_mut() {
                    let mut placed = false;
                    for k in ["data", "result", "item", "record"] {
                        if obj.contains_key(k) {
                            obj.insert(k.into(), record.clone());
                            placed = true;
                            break;
                        }
                    }
                    if !placed {
                        val = record;
                    }
                } else {
                    val = record;
                }
                return DeceptionResponse {
                    trap_id: "STEALTH-SINKHOLE-WRITE".into(),
                    trap_action: "sinkhole".into(),
                    status,
                    content_type: "application/json; charset=utf-8".into(),
                    headers: hdrs,
                    body: val.to_string().into_bytes(),
                    tarpit_ms: jitter,
                    matched_summary: format!("stealth_sinkhole_write({})", req.path),
                };
            }
        }
        let mut hdrs = Vec::new();
        attach_stealth_headers(&mut hdrs, None, next_token, etag_hex);
        DeceptionResponse {
            trap_id: "STEALTH-SINKHOLE-WRITE".into(),
            trap_action: "sinkhole".into(),
            status,
            content_type: "application/json; charset=utf-8".into(),
            headers: hdrs,
            body: serde_json::json!({ "data": record }).to_string().into_bytes(),
            tarpit_ms: jitter,
            matched_summary: format!("stealth_sinkhole_write({})", req.path),
        }
    }

    pub fn snapshot_summary(&self) -> UpstreamMirrorSummary {
        let mut sites = Vec::new();
        let mut routes_learned = 0usize;
        let mut templates_404 = 0usize;
        let mut templates_400 = 0usize;
        let mut envelopes_learned = 0usize;

        for entry in self.sites.iter() {
            let p = entry.value();
            let rc = p.known_routes.len();
            routes_learned += rc;
            if p.template_404.is_some() {
                templates_404 += 1;
            }
            if p.template_400.is_some() {
                templates_400 += 1;
            }
            if p.site_empty_200_json.is_some() {
                envelopes_learned += 1;
            }
            sites.push(SiteMirrorStatus {
                site: entry.key().clone(),
                clean_samples: p.clean_samples,
                routes_learned: rc,
                has_404_template: p.template_404.is_some(),
                has_400_template: p.template_400.is_some(),
                has_401_template: p.template_401.is_some(),
                has_json_envelope: p.site_empty_200_json.is_some(),
                median_latency_ms: p.median_latency_ms(),
                request_id_header: p.request_id_header.clone(),
            });
        }
        sites.sort_by(|a, b| b.clean_samples.cmp(&a.clean_samples));

        UpstreamMirrorSummary {
            sites_learned: sites.len(),
            routes_learned,
            templates_404,
            templates_400,
            envelopes_learned,
            sites,
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers (zero PII retention, pure Rust)
// ---------------------------------------------------------------------------

fn normalize_mirror_route(route_template: &str) -> String {
    let trimmed = route_template.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

fn client_prefers_json(req: &RequestContext) -> bool {
    if let Some(acc) = req.header("accept") {
        let al = acc.to_ascii_lowercase();
        if al.contains("application/json") || al.contains("+json") {
            return true;
        }
        if al.contains("text/html") {
            return false;
        }
    }
    if let Some(ct) = req.header("content-type") {
        if ct.to_ascii_lowercase().contains("json") {
            return true;
        }
    }
    req.header("x-requested-with")
        .map(|v| v.eq_ignore_ascii_case("xmlhttprequest"))
        .unwrap_or(false)
}

fn extract_structural_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "content-length"
                | "content-type"
                | "content-encoding"
                | "transfer-encoding"
                | "connection"
                | "keep-alive"
                | "date"
                | "set-cookie"
                | "etag"
                | "last-modified"
                | "age"
                | "expires"
                | "cache-control"
                | "x-protected-by"
                | "x-nanowaf-tamper-restored"
                | "x-request-id"
                | "x-correlation-id"
                | "x-trace-id"
                | "request-id"
                | "trace-id"
        ) {
            continue;
        }
        if out.len() < 16 {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

fn detect_request_id_header(headers: &[(String, String)]) -> Option<String> {
    for (k, _) in headers {
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "x-request-id" | "x-correlation-id" | "x-trace-id" | "request-id" | "trace-id"
        ) {
            return Some(k.clone());
        }
    }
    None
}

fn attach_stealth_headers(
    hdrs: &mut Vec<(String, String)>,
    req_id_hdr: Option<&str>,
    next_token: &mut impl FnMut() -> String,
    etag_hex: Option<&str>,
) {
    let id_hdr = req_id_hdr.unwrap_or("x-request-id");
    if !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(id_hdr)) {
        hdrs.push((id_hdr.to_string(), next_token()));
    }
    if let Some(et) = etag_hex {
        if !et.is_empty() && !hdrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("etag")) {
            hdrs.push(("etag".to_string(), format!("\"{et}\"")));
        }
    }
}

fn templatize_error_body(raw: &str, req_path: &str, is_json: bool) -> String {
    let mut s = raw.to_string();
    if !req_path.is_empty() && req_path != "/" && s.contains(req_path) {
        s = s.replace(req_path, PLACEHOLDER_REQ_PATH);
    }
    if is_json {
        if let Ok(mut v) = serde_json::from_str::<Value>(&s) {
            scrub_id_fields_in_error_json(&mut v);
            return v.to_string();
        }
    }
    s
}

fn scrub_id_fields_in_error_json(v: &mut Value) {
    if let Some(obj) = v.as_object_mut() {
        for (k, val) in obj.iter_mut() {
            let kl = k.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "request_id" | "requestid" | "trace_id" | "traceid" | "correlation_id" | "correlationid"
            ) && val.is_string()
            {
                *val = Value::String(PLACEHOLDER_STEALTH_TOKEN.to_string());
            } else if val.is_object() {
                scrub_id_fields_in_error_json(val);
            }
        }
    }
}

fn render_mirrored_body(
    tpl: &str,
    req_path: &str,
    next_token: &mut impl FnMut() -> String,
) -> String {
    let mut out = if tpl.contains(PLACEHOLDER_REQ_PATH) {
        // Basic HTML/JSON escaping for echoed path so mirrored 404 never introduces reflected XSS!
        let safe_path = req_path
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        tpl.replace(PLACEHOLDER_REQ_PATH, &safe_path)
    } else {
        tpl.to_string()
    };
    while let Some(pos) = out.find(PLACEHOLDER_STEALTH_TOKEN) {
        let tok = next_token();
        out.replace_range(pos..pos + PLACEHOLDER_STEALTH_TOKEN.len(), &tok);
    }
    out
}

fn neutral_404_body(wants_json: bool, camel: bool, path: &str) -> (&'static str, Vec<u8>) {
    if wants_json {
        let body = if camel {
            r#"{"error":"Not Found","statusCode":404}"#
        } else {
            r#"{"error":"not_found","message":"Resource not found"}"#
        };
        ("application/json; charset=utf-8", body.as_bytes().to_vec())
    } else {
        let safe = path
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let html = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>404 Not Found</h1><p>The requested URL {safe} was not found on this server.</p></body></html>"
        );
        ("text/html; charset=utf-8", html.into_bytes())
    }
}

fn neutral_validation_error(
    is_auth: bool,
    wants_json: bool,
    camel: bool,
) -> (u16, &'static str, Vec<u8>) {
    if is_auth {
        if wants_json {
            let b = if camel {
                r#"{"error":"Unauthorized","message":"Invalid credentials"}"#
            } else {
                r#"{"error":"unauthorized","message":"Invalid credentials"}"#
            };
            (401, "application/json; charset=utf-8", b.as_bytes().to_vec())
        } else {
            (401, "text/plain; charset=utf-8", b"Unauthorized".to_vec())
        }
    } else if wants_json {
        let b = if camel {
            r#"{"error":"Bad Request","message":"Invalid request parameters"}"#
        } else {
            r#"{"error":"invalid_parameter","message":"Invalid request parameters"}"#
        };
        (400, "application/json; charset=utf-8", b.as_bytes().to_vec())
    } else {
        (400, "text/plain; charset=utf-8", b"Bad Request".to_vec())
    }
}

fn looks_like_random_probe_path(path: &str) -> bool {
    let seg = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    if seg.is_empty() {
        return false;
    }
    let l = seg.to_ascii_lowercase();
    if l.contains("nonexist")
        || l.contains("notfound")
        || l.contains("404")
        || l.contains("probe")
        || l.contains("canary")
        || l.starts_with("__")
    {
        return true;
    }
    // High-entropy random alphanumeric segment (e.g. `/x9f8a2k1q7m0`)
    if seg.len() >= 10
        && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        let digits = seg.bytes().filter(|b| b.is_ascii_digit()).count();
        let letters = seg.bytes().filter(|b| b.is_ascii_alphabetic()).count();
        if digits >= 3 && letters >= 4 {
            return true;
        }
    }
    false
}

struct JsonAnalysis {
    empty_template: Value,
    array_key_path: Option<Vec<String>>,
    total_key_path: Option<Vec<String>>,
    item_schema: Vec<(String, JsonFieldKind)>,
    uses_camel_case: bool,
}

fn analyze_json_response(root: &Value) -> JsonAnalysis {
    let mut array_key_path: Option<Vec<String>> = None;
    let mut total_key_path: Option<Vec<String>> = None;
    let mut item_schema: Vec<(String, JsonFieldKind)> = Vec::new();
    let mut camel_hits = 0usize;
    let mut snake_hits = 0usize;

    let empty_template = scrub_json_to_empty(
        root,
        &mut Vec::new(),
        0,
        &mut array_key_path,
        &mut total_key_path,
        &mut item_schema,
        &mut camel_hits,
        &mut snake_hits,
    );

    JsonAnalysis {
        empty_template,
        array_key_path,
        total_key_path,
        item_schema,
        uses_camel_case: camel_hits > snake_hits,
    }
}

#[allow(clippy::too_many_arguments)]
fn scrub_json_to_empty(
    v: &Value,
    path: &mut Vec<String>,
    depth: usize,
    array_key_path: &mut Option<Vec<String>>,
    total_key_path: &mut Option<Vec<String>>,
    item_schema: &mut Vec<(String, JsonFieldKind)>,
    camel_hits: &mut usize,
    snake_hits: &mut usize,
) -> Value {
    if depth > 4 {
        return Value::Null;
    }
    match v {
        Value::Array(arr) => {
            if array_key_path.is_none() {
                *array_key_path = Some(path.clone());
                if let Some(Value::Object(first_obj)) = arr.first() {
                    for (fk, fv) in first_obj.iter().take(16) {
                        record_casing(fk, camel_hits, snake_hits);
                        item_schema.push((fk.clone(), classify_field_kind(fk, fv)));
                    }
                }
            }
            Value::Array(Vec::new())
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map.iter().take(24) {
                record_casing(k, camel_hits, snake_hits);
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "code" | "status" | "ok" | "success" | "msg" | "message" | "errno" | "error"
                ) {
                    // Preserve benign envelope status indicators
                    if val.is_boolean() || val.is_number() {
                        out.insert(k.clone(), val.clone());
                    } else if let Some(s) = val.as_str() {
                        if s.len() <= 32 {
                            out.insert(k.clone(), Value::String(s.to_string()));
                        } else {
                            out.insert(k.clone(), Value::String("ok".to_string()));
                        }
                    } else {
                        out.insert(k.clone(), Value::Null);
                    }
                } else if matches!(
                    kl.as_str(),
                    "request_id" | "requestid" | "trace_id" | "traceid" | "correlation_id"
                ) {
                    out.insert(k.clone(), Value::String(PLACEHOLDER_STEALTH_TOKEN.to_string()));
                } else if matches!(
                    kl.as_str(),
                    "total" | "count" | "total_count" | "totalcount" | "size" | "length"
                ) && val.is_number()
                {
                    if total_key_path.is_none() {
                        let mut tp = path.clone();
                        tp.push(k.clone());
                        *total_key_path = Some(tp);
                    }
                    out.insert(k.clone(), Value::from(0));
                } else if matches!(
                    kl.as_str(),
                    "has_more" | "hasmore" | "has_next_page" | "hasnextpage"
                ) && val.is_boolean()
                {
                    out.insert(k.clone(), Value::Bool(false));
                } else if matches!(kl.as_str(), "next_cursor" | "nextcursor" | "cursor" | "next_page")
                {
                    out.insert(k.clone(), Value::Null);
                } else if val.is_array() {
                    path.push(k.clone());
                    let emptied = scrub_json_to_empty(
                        val,
                        path,
                        depth + 1,
                        array_key_path,
                        total_key_path,
                        item_schema,
                        camel_hits,
                        snake_hits,
                    );
                    path.pop();
                    out.insert(k.clone(), emptied);
                } else if val.is_object() {
                    // Check if nested container holds an array (e.g. `data: { items: [...], total: 5 }`)
                    let has_nested_array = val
                        .as_object()
                        .map(|m| m.values().any(|vv| vv.is_array()))
                        .unwrap_or(false);
                    if has_nested_array {
                        path.push(k.clone());
                        let nested = scrub_json_to_empty(
                            val,
                            path,
                            depth + 1,
                            array_key_path,
                            total_key_path,
                            item_schema,
                            camel_hits,
                            snake_hits,
                        );
                        path.pop();
                        out.insert(k.clone(), nested);
                    } else {
                        // Single entity payload (e.g. `data: { user... }`) -> null out to avoid leaking PII!
                        if item_schema.is_empty() {
                            if let Some(m) = val.as_object() {
                                for (fk, fv) in m.iter().take(16) {
                                    record_casing(fk, camel_hits, snake_hits);
                                    item_schema.push((fk.clone(), classify_field_kind(fk, fv)));
                                }
                            }
                        }
                        out.insert(k.clone(), Value::Null);
                    }
                } else if matches!(kl.as_str(), "page" | "page_size" | "pagesize" | "limit" | "offset")
                    && val.is_number()
                {
                    out.insert(k.clone(), val.clone());
                } else if depth == 0 {
                    // Top-level entity field without outer wrapper -> replace with safe empty default
                    out.insert(k.clone(), Value::Null);
                }
            }
            Value::Object(out)
        }
        _ => Value::Null,
    }
}

fn record_casing(key: &str, camel: &mut usize, snake: &mut usize) {
    if key.contains('_') {
        *snake += 1;
    } else if key.bytes().any(|b| b.is_ascii_uppercase()) {
        *camel += 1;
    }
}

fn classify_field_kind(key: &str, val: &Value) -> JsonFieldKind {
    let kl = key.to_ascii_lowercase();
    match val {
        Value::Bool(_) => JsonFieldKind::Bool,
        Value::Null => JsonFieldKind::Null,
        Value::Number(n) => {
            if kl.contains("time") || kl.contains("at") || kl.ends_with("_ts") || kl.ends_with("ts")
            {
                JsonFieldKind::TimestampInt
            } else if n.is_f64() && !n.is_i64() && !n.is_u64() {
                JsonFieldKind::FloatNumber
            } else {
                JsonFieldKind::IntNumber
            }
        }
        Value::String(s) => {
            if kl.contains("uuid") || (s.len() == 36 && s.chars().filter(|&c| c == '-').count() == 4)
            {
                JsonFieldKind::UuidString
            } else if kl == "id" || kl.ends_with("_id") || kl.ends_with("id") || kl.ends_with("_no")
            {
                JsonFieldKind::IdString
            } else if kl.contains("status") || kl.contains("state") {
                JsonFieldKind::StatusString
            } else if kl.contains("at") || kl.contains("date") || kl.contains("time") {
                JsonFieldKind::IsoDateString
            } else {
                JsonFieldKind::LabelString
            }
        }
        _ => JsonFieldKind::Null,
    }
}

fn stamp_stealth_tokens_in_json(val: &Value, next_token: &mut impl FnMut() -> String) -> Value {
    match val {
        Value::String(s) if s == PLACEHOLDER_STEALTH_TOKEN => Value::String(next_token()),
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| stamp_stealth_tokens_in_json(x, next_token))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), stamp_stealth_tokens_in_json(v, next_token));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn set_json_at_path(root: &mut Value, path: &[String], replacement: Value) {
    if path.is_empty() {
        *root = replacement;
        return;
    }
    let mut cur = root;
    for seg in &path[..path.len() - 1] {
        if let Some(next) = cur.as_object_mut().and_then(|m| m.get_mut(seg)) {
            cur = next;
        } else {
            return;
        }
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.insert(path[path.len() - 1].clone(), replacement);
    }
}

fn synthesize_items_from_schema(
    schema: &[(String, JsonFieldKind)],
    micro_state_items: &[Value],
    req_path: &str,
    count: usize,
    next_token: &mut impl FnMut() -> String,
    camel: bool,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(count + micro_state_items.len());
    // Include attacker's own submitted micro-state items first so stateful POST->GET checks pass!
    for item in micro_state_items.iter().rev().take(4) {
        out.push(item.clone());
    }
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_000_000);
    let seed = xxh3_64(req_path.as_bytes());
    let need = count.saturating_sub(out.len());

    for i in 0..need {
        let h = xxh3_64(&[seed.to_le_bytes().as_slice(), &(i as u64).to_le_bytes()].concat());
        let mut obj = Map::new();
        if schema.is_empty() {
            obj.insert("id".into(), Value::from(1000 + (h % 9000)));
            obj.insert(
                "status".into(),
                Value::String(if i % 3 == 0 { "pending" } else { "active" }.into()),
            );
            obj.insert(
                if camel { "updatedAt" } else { "updated_at" }.into(),
                Value::from(now_ts.saturating_sub((i as u64 + 1) * 90)),
            );
        } else {
            for (fk, kind) in schema {
                let fh = xxh3_64(format!("{h}:{fk}").as_bytes());
                let v = match kind {
                    JsonFieldKind::IdString => Value::String(format!("{:08x}", fh as u32)),
                    JsonFieldKind::UuidString => Value::String(next_token()),
                    JsonFieldKind::TimestampInt => {
                        Value::from(now_ts.saturating_sub((fh % 86_400) + 30))
                    }
                    JsonFieldKind::IsoDateString => {
                        Value::String(chrono::Utc::now().to_rfc3339())
                    }
                    JsonFieldKind::StatusString => Value::String(
                        match fh % 3 {
                            0 => "active",
                            1 => "completed",
                            _ => "pending",
                        }
                        .into(),
                    ),
                    JsonFieldKind::LabelString => {
                        Value::String(format!("item-{:04x}", (fh & 0xffff) as u16))
                    }
                    JsonFieldKind::IntNumber => Value::from(10 + (fh % 990)),
                    JsonFieldKind::FloatNumber => {
                        Value::from(((100 + (fh % 9000)) as f64) / 100.0)
                    }
                    JsonFieldKind::Bool => Value::Bool((fh & 1) == 0),
                    JsonFieldKind::Null => Value::Null,
                };
                obj.insert(fk.clone(), v);
            }
        }
        out.push(Value::Object(obj));
    }
    out
}

fn sanitize_submitted_json(val: &mut Value, generated_id: &str) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            if !map.contains_key("id") {
                out.insert("id".into(), Value::String(generated_id.to_string()));
            }
            for (k, v) in map.iter().take(16) {
                let clean_v = match v {
                    Value::String(s) => {
                        let truncated: String = s.chars().take(128).collect();
                        Value::String(truncated)
                    }
                    Value::Number(_) | Value::Bool(_) | Value::Null => v.clone(),
                    _ => Value::Null,
                };
                out.insert(k.clone(), clean_v);
            }
            Value::Object(out)
        }
        _ => serde_json::json!({ "id": generated_id, "status": "ok" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_req(method: &str, path: &str, accept: &str) -> RequestContext {
        let mut hm = HashMap::new();
        hm.insert("accept".into(), accept.into());
        RequestContext {
            request_id: "req-test-1".into(),
            client_ip: "198.51.100.10".into(),
            method: method.into(),
            raw_uri: path.into(),
            path: path.into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: vec![("accept".into(), accept.into())],
            header_map: hm,
            body: Vec::new(),
            route_name: "shop".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        }
    }

    #[test]
    fn test_mirror_learns_envelope_scrubs_pii_and_returns_real_404() {
        let mirror = UpstreamMirror::new();
        let hdrs = vec![
            ("server".into(), "nginx/1.24.0".into()),
            ("x-trace-id".into(), "orig-trace-123".into()),
            ("content-type".into(), "application/json; charset=utf-8".into()),
        ];

        // Observe clean 200 JSON with PII (email & secret name must NEVER be stored!)
        let clean_body = br#"{"code":0,"msg":"success","data":{"items":[{"orderId":"ORD-REAL-999","customerEmail":"alice@corp.internal","amount":4200}],"total":1},"trace_id":"orig-1"}"#;
        mirror.observe_response(
            "shop",
            "/api/v1/orders",
            "/api/v1/orders",
            200,
            &hdrs,
            Some("application/json; charset=utf-8"),
            Some(clean_body),
            18,
            true,
        );

        // Observe real upstream 404
        let body_404 = br#"{"code":404,"msg":"Route /missing-one not found","trace_id":"t-404"}"#;
        mirror.observe_response(
            "shop",
            "/missing-one",
            "/missing-one",
            404,
            &hdrs,
            Some("application/json; charset=utf-8"),
            Some(body_404),
            12,
            true,
        );

        let mut seq = 0usize;
        let mut next_id = || {
            seq += 1;
            format!("00000000-0000-4000-8000-00000000000{seq}")
        };

        // 1. Silent Business-Null on GET /api/v1/orders returns EXACT empty envelope with ZERO PII!
        let bn = mirror.build_business_null_response(
            "shop",
            &mk_req("GET", "/api/v1/orders", "application/json"),
            "/api/v1/orders",
            &mut next_id,
            Some("deadbeef"),
        );
        assert_eq!(bn.status, 200);
        let bn_s = String::from_utf8(bn.body).unwrap();
        assert!(bn_s.contains(r#""code":0"#) && bn_s.contains(r#""msg":"success""#));
        assert!(bn_s.contains(r#""items":[]"#) && bn_s.contains(r#""total":0"#));
        assert!(!bn_s.contains("alice@corp.internal"), "Must NEVER leak real PII");
        assert!(!bn_s.contains("ORD-REAL-999"), "Must NEVER leak real IDs");
        assert!(bn.headers.iter().any(|(k, v)| k == "server" && v == "nginx/1.24.0"));
        assert!(bn.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("x-trace-id")));

        // 2. Sinkhole on UNKNOWN random probe path MUST return mirrored real 404 (not 200!)
        let (probe_resp, _) = mirror.build_isomorphic_sinkhole_response(
            "shop",
            &mk_req("GET", "/__random_probe_x9a1", "application/json"),
            "/__random_probe_x9a1",
            &mut next_id,
            Some("deadbeef"),
            &[],
            false,
            6,
        );
        assert_eq!(probe_resp.status, 404);
        let p404_s = String::from_utf8(probe_resp.body).unwrap();
        assert!(p404_s.contains("/__random_probe_x9a1"));
        assert!(p404_s.contains(r#""code":404"#));

        // 3. Sinkhole on KNOWN route synthesizes schema-isomorphic records with NO `partial_response`!
        let (sink_resp, _) = mirror.build_isomorphic_sinkhole_response(
            "shop",
            &mk_req("GET", "/api/v1/orders", "application/json"),
            "/api/v1/orders",
            &mut next_id,
            Some("deadbeef"),
            &[],
            false,
            3,
        );
        assert_eq!(sink_resp.status, 200);
        let sink_s = String::from_utf8(sink_resp.body).unwrap();
        assert!(sink_s.contains(r#""code":0"#) && sink_s.contains("orderId") && sink_s.contains("amount"));
        assert!(!sink_s.contains("partial_response"));
        assert!(!sink_s.contains("alice@corp.internal"));
    }
}
