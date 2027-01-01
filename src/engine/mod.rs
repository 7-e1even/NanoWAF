pub mod js_ast;
pub mod path_ssti_ssrf;
pub mod rce;
pub mod response;
pub mod sql_ast;
pub mod sqli;
pub mod xss;

use crate::config::{L1WebConfig, RoutePolicy};
use crate::normalize::{ExtractedField, ExtractionResult};
use crate::rules::CompiledDictionaries;
use crate::types::{FieldKind, Finding, Layer, Severity};

/// Run all enabled L1 semantic Web engines over the Canonicalization DAG with context-aware risk fusion.
pub fn inspect_web_request(
    extraction: &ExtractionResult,
    cfg: &L1WebConfig,
    policy: &RoutePolicy,
    dicts: &CompiledDictionaries,
) -> Vec<Finding> {
    if !cfg.enabled {
        return Vec::new();
    }

    let mut findings = Vec::new();

    for field in &extraction.fields {
        inspect_single_field(field, cfg, policy, dicts, &mut findings);
    }

    // Parser-differential anomaly signals:
    // Emitted as moderate corroboration modifiers (never standalone FPs!) unless paired with an attack.
    if !extraction.differentials.duplicate_json_keys.is_empty() {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "parser_differential".into(),
            rule_id: "L0-DIFF-DUP-JSON".into(),
            severity: Severity::Medium,
            score: 25,
            location: "json.keys".into(),
            matched_sample: format!(
                "duplicate_keys={:?}",
                extraction.differentials.duplicate_json_keys
            ),
            explanation:
                "Duplicate JSON object keys detected (strict vs lenient JSON parser-differential vector)"
                    .into(),
            token_trace: Some("parser_diff=json_dup_keys".into()),
        });
    }

    // If an attack was detected specifically inside an HPP-merged parameter view, attach HPP evasion signal
    let hpp_attack_found = findings
        .iter()
        .any(|f| f.location.starts_with("query.hpp_") || f.location.starts_with("form.hpp."));
    if hpp_attack_found {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "parser_differential".into(),
            rule_id: "L0-DIFF-HPP".into(),
            severity: Severity::High,
            score: 20,
            location: "query.hpp".into(),
            matched_sample: format!(
                "dup_params={:?}",
                extraction.differentials.duplicate_query_keys
            ),
            explanation: "Attack payload reconstructed across split HTTP Parameter Pollution (HPP) parameters".into(),
            token_trace: Some("parser_diff=hpp_split_attack".into()),
        });
    }

    let mut graphql_inspected = false;
    if let Some(json) = &extraction.json_body {
        if let Some(q) = json.get("query").and_then(|v| v.as_str()) {
            if q.contains('{') {
                findings.extend(path_ssti_ssrf::inspect_graphql(q, cfg));
                graphql_inspected = true;
            }
        } else if let Some(arr) = json.as_array() {
            if arr.len() > 10 && arr.iter().any(|v| v.get("query").is_some()) {
                findings.push(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "graphql_abuse".into(),
                    rule_id: "L1-GQL-BATCH".into(),
                    severity: Severity::High,
                    score: 75,
                    location: "graphql.batch".into(),
                    matched_sample: format!("batch_size={}", arr.len()),
                    explanation: format!("Excessive GraphQL batch size ({})", arr.len()),
                    token_trace: None,
                });
                graphql_inspected = true;
            }
        }
    }
    // Also inspect GraphQL over GET `?query=...` and raw `application/graphql` POST bodies
    if !graphql_inspected {
        for field in &extraction.fields {
            let is_gql_surface = (field.kind == FieldKind::QueryVal
                && field.location.eq_ignore_ascii_case("query.query"))
                || (field.kind == FieldKind::RawBody && {
                    let t = field.value.normalized.trim_start();
                    t.starts_with('{')
                        || t.starts_with("query")
                        || t.starts_with("mutation")
                        || t.starts_with("subscription")
                });
            if is_gql_surface && field.value.normalized.contains('{') {
                findings.extend(path_ssti_ssrf::inspect_graphql(&field.value.normalized, cfg));
                break;
            }
        }
    }

    // Apply per-route disabled rules policy
    if !policy.disabled_rules.is_empty() {
        findings.retain(|f| {
            !policy
                .disabled_rules
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&f.rule_id))
        });
    }

    findings
}

const BM_LT: u16 = 1 << 0;
const BM_COLON: u16 = 1 << 1;
const BM_SLASH: u16 = 1 << 2;
const BM_DOT: u16 = 1 << 3;
const BM_PAREN: u16 = 1 << 4;
const BM_BRACKET: u16 = 1 << 5;
const BM_BRACE: u16 = 1 << 6;
const BM_EQ: u16 = 1 << 7;
const BM_QUOTE: u16 = 1 << 8;
const BM_SIGIL: u16 = 1 << 9; // $ # @ % ! *
const BM_SHELL: u16 = 1 << 10; // ; | & \n \r - >
const BM_WS: u16 = 1 << 11; // space \t
const BM_BSLASH: u16 = 1 << 12; // \

#[inline]
fn byte_class_mask(s: &str) -> u16 {
    let mut m = 0u16;
    for &b in s.as_bytes() {
        m |= match b {
            b'<' => BM_LT,
            b':' => BM_COLON,
            b'/' => BM_SLASH,
            b'\\' => BM_SLASH | BM_BSLASH,
            b'.' => BM_DOT,
            b'(' => BM_PAREN,
            b'[' => BM_BRACKET,
            b'{' => BM_BRACE,
            b'=' => BM_EQ,
            b'\'' | b'"' | b'`' => BM_QUOTE,
            b'$' | b'#' | b'@' | b'%' | b'!' | b'*' => BM_SIGIL,
            b';' | b'|' | b'&' | b'\n' | b'\r' | b'-' | b'>' => BM_SHELL,
            b' ' | b'\t' => BM_WS,
            _ => 0,
        };
    }
    m
}

/// Inspect a single normalized text payload across all enabled L1 semantic engines.
pub fn inspect_text_payload(
    location: &str,
    normalized: &str,
    cfg: &L1WebConfig,
    layer_override: Option<Layer>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    inspect_text_payload_into(location, normalized, cfg, layer_override, &mut findings);
    findings
}

/// Allocation-free variant appending directly into caller's `out` buffer, gated by a
/// mathematically sound single-pass byte-class bitmask.
pub fn inspect_text_payload_into(
    location: &str,
    normalized: &str,
    cfg: &L1WebConfig,
    layer_override: Option<Layer>,
    out: &mut Vec<Finding>,
) {
    let mask = byte_class_mask(normalized);

    if cfg.sqli
        && (mask & (BM_QUOTE | BM_EQ | BM_PAREN | BM_SLASH | BM_SIGIL | BM_SHELL | BM_WS)) != 0
    {
        if let Some(mut f) = sqli::inspect_sqli(location, normalized)
            .or_else(|| sql_ast::inspect_sqli_ast(location, normalized))
        {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
    if cfg.xss && (mask & (BM_LT | BM_COLON | BM_EQ | BM_BRACKET | BM_PAREN | BM_QUOTE)) != 0 {
        if let Some(mut f) = xss::inspect_xss(location, normalized)
            .or_else(|| js_ast::inspect_js_ast_xss(location, normalized))
        {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
    if cfg.rce
        && (mask & (BM_SIGIL | BM_SLASH | BM_SHELL | BM_QUOTE | BM_BRACE | BM_PAREN | BM_WS)) != 0
    {
        if let Some(mut f) = rce::inspect_rce(location, normalized) {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
    if cfg.path_traversal && (mask & (BM_SLASH | BM_DOT | BM_COLON | BM_SHELL)) != 0 {
        if let Some(mut f) = path_ssti_ssrf::inspect_path_traversal(location, normalized) {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
    if cfg.ssti
        && (mask & (BM_BRACE | BM_LT | BM_SIGIL | BM_PAREN | BM_DOT | BM_BRACKET | BM_BSLASH)) != 0
    {
        if let Some(mut f) = path_ssti_ssrf::inspect_ssti(location, normalized) {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
    if cfg.ssrf && (mask & (BM_COLON | BM_SLASH)) != 0 {
        if let Some(mut f) = path_ssti_ssrf::inspect_ssrf(location, normalized) {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
    if location.contains("[$") || normalized.len() >= 8 {
        if let Some(mut f) = path_ssti_ssrf::inspect_xxe_and_deser(location, normalized) {
            if let Some(l) = layer_override {
                f.layer = l;
            }
            out.push(f);
        }
    }
}

fn inspect_single_field(
    field: &ExtractedField,
    cfg: &L1WebConfig,
    policy: &RoutePolicy,
    dicts: &CompiledDictionaries,
    out: &mut Vec<Finding>,
) {
    let val = &field.value;

    // 0. Raw URL-encoded Java binary serialization (`%ac%ed%00%05`)
    if val.had_java_ser_magic {
        out.push(Finding {
            layer: Layer::L1WebSemantic,
            category: "deserialization".into(),
            rule_id: "L1-DESER-JAVA".into(),
            severity: Severity::Critical,
            score: 90,
            location: field.location.clone(),
            matched_sample: crate::normalize::truncate(&val.raw, 100),
            explanation: "URL-encoded Java ObjectInputStream serialization magic (`%ac%ed%00%05`) detected".into(),
            token_trace: Some("magic=java_ser_urlencoded".into()),
        });
    }

    // 1. Unicode Tag Smuggling (U+E0000..U+E007F) — always critical!
    if !val.hidden_unicode_tags.is_empty() {
        out.push(Finding {
            layer: Layer::L0Protocol,
            category: "unicode_smuggling".into(),
            rule_id: "L0-UNICODE-TAGS".into(),
            severity: Severity::Critical,
            score: 80,
            location: field.location.clone(),
            matched_sample: crate::normalize::truncate(&val.hidden_unicode_tags, 80),
            explanation:
                "Invisible Unicode Tag characters (U+E0000..U+E007F) smuggling hidden content detected"
                    .into(),
            token_trace: Some(format!(
                "decoded_tags={}",
                crate::normalize::truncate(&val.hidden_unicode_tags, 80)
            )),
        });
    }

    // If this field was cleanly parsed into structured child JSON leaves in the DAG,
    // inspect its leaves rather than raw JSON structural quotes (`[{"k":"v"}]`).
    if field.parsed_into_children {
        return;
    }

    // 2. Context-aware engine config (e.g. route-explicit HTML/code fields, search-engine Referer)
    let mut eff_cfg = cfg.clone();

    let field_leaf = field
        .location
        .rsplit('.')
        .next()
        .unwrap_or(&field.location);
    if !policy.allow_html_fields.is_empty()
        && policy
            .allow_html_fields
            .iter()
            .any(|f| f == field_leaf || f == &field.location)
    {
        eff_cfg.xss = false;
    }
    if !policy.allow_code_fields.is_empty()
        && policy
            .allow_code_fields
            .iter()
            .any(|f| f == field_leaf || f == &field.location)
    {
        eff_cfg.xss = false;
        eff_cfg.sqli = false;
        eff_cfg.path_traversal = false;
    }

    // Public search-engine Referer URLs (externalized in `rules/dictionaries.toml`)
    if field.kind == FieldKind::HeaderReferer {
        let l = val.normalized.to_ascii_lowercase();
        let is_search_engine_ref = (l.starts_with("http://") || l.starts_with("https://"))
            && dicts
                .raw
                .benign_search_hosts
                .iter()
                .any(|h| l.contains(&h.to_ascii_lowercase()));
        if is_search_engine_ref {
            eff_cfg.sqli = false;
        }
    }

    let before_len = out.len();
    inspect_text_payload_into(&field.location, &val.normalized, &eff_cfg, None, out);

    // Hot-reloadable externalized semantic dictionaries (sensitive files & extra EL gadgets)
    if eff_cfg.path_traversal && matches!(field.kind, FieldKind::UriPath | FieldKind::QueryVal | FieldKind::QueryKey | FieldKind::FormField | FieldKind::MultipartFilename) {
        if let Some(ref ac) = dicts.sensitive_ac {
            if let Some(m) = ac.find(&val.normalized) {
                let pat = &dicts.raw.extra_sensitive_files[m.pattern().as_usize()];
                out.push(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "path_traversal".into(),
                    rule_id: "L1-DICT-SENSITIVE-FILE".into(),
                    severity: Severity::High,
                    score: 85,
                    location: field.location.clone(),
                    matched_sample: crate::normalize::truncate(&val.normalized, 120),
                    explanation: format!("External dictionary sensitive file target `{pat}` detected"),
                    token_trace: Some(format!("dict_file={pat}")),
                });
            }
        }
    }
    if eff_cfg.ssti && (val.normalized.contains("{{") || val.normalized.contains("${") || val.normalized.contains("#{") || val.normalized.contains("%{")) {
        if let Some(ref ac) = dicts.el_gadget_ac {
            if let Some(m) = ac.find(&val.normalized) {
                let pat = &dicts.raw.extra_el_gadgets[m.pattern().as_usize()];
                out.push(Finding {
                    layer: Layer::L1WebSemantic,
                    category: "ssti".into(),
                    rule_id: "L1-DICT-EL-GADGET".into(),
                    severity: Severity::Critical,
                    score: 90,
                    location: field.location.clone(),
                    matched_sample: crate::normalize::truncate(&val.normalized, 120),
                    explanation: format!("External dictionary expression gadget `{pat}` detected"),
                    token_trace: Some(format!("dict_el={pat}")),
                });
            }
        }
    }

    // Boost confidence when an attack was hidden inside recursive DAG layers (Base64 / nested JSON / Unicode tags)
    let found_attack_on_field = out.len() > before_len;
    if field.decode_depth >= 1 && found_attack_on_field {
        let chain_str = field.decode_chain.join("->");
        for f in &mut out[before_len..] {
            f.score = (f.score + 10).min(100);
            let prev = f.token_trace.take().unwrap_or_default();
            f.token_trace = Some(if prev.is_empty() {
                format!("dag={chain_str}")
            } else {
                format!("{prev} dag={chain_str}")
            });
        }
    }

    // 3. Context-aware Null-Byte Injection scoring (Zero FP on trailing `%00` in Referer URLs!)
    let is_null_check_surface = matches!(
        field.kind,
        FieldKind::UriPath
            | FieldKind::QueryKey
            | FieldKind::QueryVal
            | FieldKind::HeaderStandard
            | FieldKind::HeaderCustom
            | FieldKind::HeaderReferer
            | FieldKind::FormField
            | FieldKind::MultipartFilename
    );
    if val.had_null_byte && is_null_check_surface {
        let lower_norm = val.normalized.to_ascii_lowercase();
        let high_risk_null = matches!(field.kind, FieldKind::UriPath | FieldKind::MultipartFilename)
            || found_attack_on_field
            || lower_norm.contains("../")
            || lower_norm.contains(".php")
            || lower_norm.contains(".jsp")
            || lower_norm.contains(".asp")
            || lower_norm.contains("/etc/");
        out.push(Finding {
            layer: Layer::L0Protocol,
            category: "evasion".into(),
            rule_id: "L0-NULL-BYTE".into(),
            severity: if high_risk_null {
                Severity::High
            } else {
                Severity::Low
            },
            score: if high_risk_null { 80 } else { 25 },
            location: field.location.clone(),
            matched_sample: crate::normalize::truncate(&val.raw, 80),
            explanation: if high_risk_null {
                "Null byte injection detected inside path/filename or paired with attack payload"
                    .into()
            } else {
                "Encoded null byte observed in non-path text parameter (low-severity evasion signal)"
                    .into()
            },
            token_trace: None,
        });
    }

    // 4. True multi-layer evasion encoding bonus (ONLY when genuine re-encoding concealed an actual attack!)
    if val.evasion_rounds >= 1 && found_attack_on_field {
        out.push(Finding {
            layer: Layer::L0Protocol,
            category: "evasion".into(),
            rule_id: "L0-MULTI-ENCODE".into(),
            severity: Severity::Medium,
            score: 20,
            location: field.location.clone(),
            matched_sample: crate::normalize::truncate(&val.raw, 80),
            explanation: format!(
                "Attack payload concealed behind {} layer(s) of nested evasion encoding",
                val.evasion_rounds
            ),
            token_trace: None,
        });
    }
}
