use crate::config::ServerConfig;
use crate::types::{FieldKind, Finding, Layer, RequestContext, Severity};
use base64::Engine;
use flate2::read::{DeflateDecoder, GzDecoder};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;

const MAX_DAG_DEPTH: u8 = 4;
const MAX_DAG_FIELDS: usize = 320;
const MAX_DAG_DECODE_BYTES: usize = 512 * 1024;
const MAX_B64_TOKEN_LEN: usize = 131_072;
const MAX_DECOMPRESS_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct NormalizedValue {
    pub raw: String,
    pub normalized: String,
    pub decoding_rounds: usize,
    /// True multi-layer evasion rounds (nested re-encoding such as `%2527` or `%26lt%3B`,
    /// excluding benign single-pass form-url + literal HTML entities in prose).
    pub evasion_rounds: usize,
    pub hidden_unicode_tags: String,
    pub decoded_base64_segments: Vec<String>,
    pub zero_width_count: usize,
    pub had_null_byte: bool,
    pub had_homoglyph: bool,
    pub had_java_ser_magic: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractedField {
    pub location: String,
    pub kind: FieldKind,
    pub value: NormalizedValue,
    pub decode_depth: u8,
    pub decode_chain: Vec<&'static str>,
    /// True when this container string was cleanly parsed into structured child fields
    /// (e.g. valid JSON object/array), so L1 inspects its leaves rather than raw JSON quotes.
    pub parsed_into_children: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ParserDifferentials {
    pub duplicate_query_keys: Vec<String>,
    pub duplicate_json_keys: Vec<String>,
    pub path_desync: bool,
    pub body_decompressed: bool,
}

#[derive(Debug, Clone)]
pub struct ExtractionResult {
    pub canonical_path: String,
    pub route_template: String,
    pub extracted_ids: Vec<String>,
    pub fields: Vec<ExtractedField>,
    pub json_body: Option<Value>,
    pub differentials: ParserDifferentials,
}

/// Fast CIDR / exact IP matching (shared by L0 allowlist/denylist and trusted_proxies).
pub fn ip_matches_any_cidr(ip_str: &str, cidrs: &[String]) -> bool {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    for entry in cidrs {
        let e = entry.trim();
        if let Some((net_str, prefix_str)) = e.split_once('/') {
            let Ok(net) = net_str.parse::<IpAddr>() else {
                continue;
            };
            let Ok(prefix) = prefix_str.parse::<u32>() else {
                continue;
            };
            match (ip, net) {
                (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0u32
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    if (u32::from(a) & mask) == (u32::from(b) & mask) {
                        return true;
                    }
                }
                (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0u128
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    if (u128::from(a) & mask) == (u128::from(b) & mask) {
                        return true;
                    }
                }
                _ => {}
            }
        } else if let Ok(exact) = e.parse::<IpAddr>() {
            if ip == exact {
                return true;
            }
        }
    }
    false
}

/// Resolve client IP safely: only honor X-Forwarded-For when direct TCP peer is in `trusted_proxies`.
/// Walks right-to-left skipping trusted hops to prevent client-side IP spoofing.
pub fn resolve_client_ip(
    peer_ip: &str,
    xff_header: Option<&str>,
    trusted_proxies: &[String],
) -> String {
    if trusted_proxies.is_empty() || !ip_matches_any_cidr(peer_ip, trusted_proxies) {
        return peer_ip.to_string();
    }
    let Some(xff) = xff_header else {
        return peer_ip.to_string();
    };
    let hops: Vec<&str> = xff
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.parse::<IpAddr>().is_ok())
        .collect();
    if hops.is_empty() {
        return peer_ip.to_string();
    }
    // Walk right-to-left and pick the rightmost untrusted IP
    for hop in hops.iter().rev() {
        if !ip_matches_any_cidr(hop, trusted_proxies) {
            return (*hop).to_string();
        }
    }
    hops[0].to_string()
}

/// Safely decompress gzip/deflate request body with decompression-bomb protection.
/// Returns `Ok(Some(decompressed))`, `Ok(None)` if uncompressed/unsupported, or `Err(bomb_reason)`.
pub fn try_decompress_body(
    req: &RequestContext,
    max_output_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    let Some(ce) = req.header("content-encoding") else {
        return Ok(None);
    };
    if req.body.is_empty() {
        return Ok(None);
    }
    let enc = ce.trim().to_ascii_lowercase();
    let cap = max_output_bytes.min(MAX_DECOMPRESS_BYTES);

    let mut out = Vec::new();
    let read_res = if enc == "gzip" || enc == "x-gzip" {
        let dec = GzDecoder::new(req.body.as_slice());
        dec.take((cap + 1) as u64).read_to_end(&mut out)
    } else if enc == "deflate" {
        let dec = DeflateDecoder::new(req.body.as_slice());
        dec.take((cap + 1) as u64).read_to_end(&mut out)
    } else {
        return Ok(None);
    };

    match read_res {
        Ok(_) => {
            if out.len() > cap {
                Err(format!(
                    "Decompressed `{enc}` body exceeds safety limit ({cap} bytes) — potential decompression bomb"
                ))
            } else {
                Ok(Some(out))
            }
        }
        Err(_) => Ok(None),
    }
}

/// L0 protocol smuggling, decompression bomb, and structural sanity checks.
pub fn check_protocol_anomalies(req: &RequestContext, cfg: &ServerConfig) -> Vec<Finding> {
    let mut findings = Vec::new();

    if req.headers.len() > cfg.max_headers {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "protocol_anomaly".into(),
            rule_id: "L0-HDR-COUNT".into(),
            severity: Severity::High,
            score: 80,
            location: "headers".into(),
            matched_sample: format!("count={}", req.headers.len()),
            explanation: format!(
                "Request header count ({}) exceeds max_headers ({})",
                req.headers.len(),
                cfg.max_headers
            ),
            token_trace: None,
        });
    }

    let mut content_lengths: Vec<&str> = Vec::new();
    let mut transfer_encodings: Vec<&str> = Vec::new();

    for (k, v) in &req.headers {
        let kl = k.to_ascii_lowercase();
        if k.len() + v.len() > cfg.max_header_bytes {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_anomaly".into(),
                rule_id: "L0-HDR-SIZE".into(),
                severity: Severity::High,
                score: 75,
                location: format!("header.{kl}"),
                matched_sample: truncate(v, 80),
                explanation: format!("Header '{kl}' exceeds max_header_bytes"),
                token_trace: None,
            });
        }

        if k.contains('\r')
            || k.contains('\n')
            || k.contains('\0')
            || v.contains('\r')
            || v.contains('\n')
            || v.contains('\0')
        {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "http_smuggling".into(),
                rule_id: "L0-CRLF-INJ".into(),
                severity: Severity::Critical,
                score: 95,
                location: format!("header.{kl}"),
                matched_sample: truncate(v, 80),
                explanation:
                    "CRLF or null byte detected inside HTTP header (response splitting / smuggling)"
                        .into(),
                token_trace: None,
            });
        }

        if kl == "content-length" {
            content_lengths.push(v.trim());
        } else if kl == "transfer-encoding" {
            transfer_encodings.push(v.trim());
        }
    }

    // CL.TE / TE.CL HTTP request smuggling
    if !content_lengths.is_empty() && !transfer_encodings.is_empty() {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "http_smuggling".into(),
            rule_id: "L0-SMUGGLE-CLTE".into(),
            severity: Severity::Critical,
            score: 100,
            location: "headers".into(),
            matched_sample: format!("CL={:?} TE={:?}", content_lengths, transfer_encodings),
            explanation:
                "Both Content-Length and Transfer-Encoding headers present (CL.TE / TE.CL smuggling)"
                    .into(),
            token_trace: None,
        });
    }

    // Duplicate conflicting Content-Length
    if content_lengths.len() > 1 {
        let first = content_lengths[0];
        let conflicting = content_lengths.iter().any(|cl| *cl != first);
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "http_smuggling".into(),
            rule_id: "L0-SMUGGLE-DUP-CL".into(),
            severity: Severity::Critical,
            score: if conflicting { 100 } else { 85 },
            location: "headers.content-length".into(),
            matched_sample: format!("{:?}", content_lengths),
            explanation: "Multiple Content-Length headers detected (CL.CL request smuggling)".into(),
            token_trace: None,
        });
    }

    // Obfuscated Transfer-Encoding (TE.TE smuggling)
    if transfer_encodings.len() > 1
        || transfer_encodings.iter().any(|te| {
            let l = te.to_ascii_lowercase();
            l != "chunked" && l != "gzip" && l != "deflate" && l != "br" && l != "zstd"
        })
    {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "http_smuggling".into(),
            rule_id: "L0-SMUGGLE-TE-OBF".into(),
            severity: Severity::Critical,
            score: 95,
            location: "headers.transfer-encoding".into(),
            matched_sample: format!("{:?}", transfer_encodings),
            explanation: "Non-standard or duplicate Transfer-Encoding header (TE.TE smuggling)"
                .into(),
            token_trace: None,
        });
    }

    if req.body.len() > cfg.max_body_bytes {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "protocol_anomaly".into(),
            rule_id: "L0-BODY-SIZE".into(),
            severity: Severity::High,
            score: 85,
            location: "body".into(),
            matched_sample: format!("bytes={}", req.body.len()),
            explanation: format!(
                "Request body ({} bytes) exceeds max_body_bytes ({})",
                req.body.len(),
                cfg.max_body_bytes
            ),
            token_trace: None,
        });
    }

    // Decompression bomb guard on Content-Encoding: gzip/deflate
    if let Err(reason) = try_decompress_body(req, cfg.max_body_bytes) {
        findings.push(Finding {
            layer: Layer::L0Protocol,
            category: "protocol_anomaly".into(),
            rule_id: "L0-DECOMPRESS-BOMB".into(),
            severity: Severity::Critical,
            score: 95,
            location: "body".into(),
            matched_sample: truncate(&reason, 100),
            explanation: reason,
            token_trace: Some("content_encoding_bomb".into()),
        });
    }

    // Fast streaming JSON nesting depth guard (O(N), zero allocation)
    let is_json = req
        .header("content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("json"))
        .unwrap_or(false)
        || req
            .body
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .map(|b| *b == b'{' || *b == b'[')
            .unwrap_or(false);

    if is_json && !req.body.is_empty() {
        if let Some(depth) = exceeds_json_depth(&req.body, cfg.max_json_depth) {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "json_dos".into(),
                rule_id: "L0-JSON-DEPTH".into(),
                severity: Severity::High,
                score: 85,
                location: "body".into(),
                matched_sample: format!("depth>{}", depth),
                explanation: format!(
                    "JSON nesting depth exceeds limit ({}) — potential parser DoS",
                    cfg.max_json_depth
                ),
                token_trace: None,
            });
        }
    }

    findings
}

fn exceeds_json_depth(bytes: &[u8], max_depth: usize) -> Option<usize> {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return Some(max_depth);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    None
}

/// Streaming duplicate-key detector + fallback leaf extractor for JSON parser-differential bypasses.
/// Catches `{"id":"' OR 1=1--","id":"1"}` where serde_json::Map silently overwrites the first value!
fn scan_json_duplicate_keys(json_str: &str) -> (Vec<String>, Vec<(String, String)>) {
    let bytes = json_str.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<HashSet<String>> = Vec::new();
    let mut dup_keys = Vec::new();
    let mut extra_pairs = Vec::new();
    let mut expect_key_stack: Vec<bool> = Vec::new();

    while i < len && extra_pairs.len() < 32 {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                stack.push(HashSet::new());
                expect_key_stack.push(true);
                i += 1;
            }
            b'}' => {
                stack.pop();
                expect_key_stack.pop();
                i += 1;
            }
            b',' => {
                if let Some(last) = expect_key_stack.last_mut() {
                    *last = true;
                }
                i += 1;
            }
            b':' => {
                if let Some(last) = expect_key_stack.last_mut() {
                    *last = false;
                }
                i += 1;
            }
            b'"' => {
                let Some((s, next_i)) = read_json_string(json_str, i) else {
                    break;
                };
                i = next_i;
                let expecting_key = expect_key_stack.last().copied().unwrap_or(false);
                if expecting_key {
                    // Confirm followed by ':'
                    let mut k = i;
                    while k < len && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < len && bytes[k] == b':' {
                        if let Some(scope) = stack.last_mut() {
                            if !scope.insert(s.clone()) {
                                if !dup_keys.contains(&s) {
                                    dup_keys.push(s.clone());
                                }
                            }
                            // If this key is ALREADY known duplicated later, or if we want all
                            // shadowed string values when duplicates exist, we'll collect in a second pass only if dup_keys is non-empty!
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    // Only pay the cost of collecting all key->value string pairs when duplicate keys actually exist!
    if !dup_keys.is_empty() {
        let dup_set: HashSet<&str> = dup_keys.iter().map(|s| s.as_str()).collect();
        let mut j = 0usize;
        while j < len && extra_pairs.len() < 64 {
            if bytes[j] == b'"' {
                let Some((key, after_key)) = read_json_string(json_str, j) else {
                    break;
                };
                j = after_key;
                let mut k = j;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < len && bytes[k] == b':' && dup_set.contains(key.as_str()) {
                    k += 1;
                    while k < len && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < len && bytes[k] == b'"' {
                        if let Some((val, after_val)) = read_json_string(json_str, k) {
                            extra_pairs.push((key, val));
                            j = after_val;
                        }
                    }
                }
            } else {
                j += 1;
            }
        }
    }

    (dup_keys, extra_pairs)
}

fn read_json_string(src: &str, start_quote: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start_quote + 1;
    let mut out = String::new();
    while i < len {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' if i + 1 < len => {
                let esc = bytes[i + 1];
                match esc {
                    b'"' | b'\\' | b'/' => {
                        out.push(esc as char);
                        i += 2;
                    }
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'u' if i + 5 < len => {
                        if let Ok(cp) = u32::from_str_radix(&src[i + 2..i + 6], 16) {
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i += 6;
                                continue;
                            }
                        }
                        out.push('\\');
                        i += 1;
                    }
                    _ => {
                        out.push(esc as char);
                        i += 2;
                    }
                }
            }
            _ => {
                let ch = src[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

/// Fast-path multi-round canonicalizer:
/// - URL decode (%XX & IIS %uXXXX)
/// - HTML5 entity decode (named + decimal/hex with & without semicolon + leading zeros)
/// - JSON/JS/ES6 \uXXXX, \u{...}, \xXX decode
/// - Unicode Tag Smuggling extraction (U+E0000..U+E007F)
/// - Zero-width / Bidi stripping + NFKC homoglyph folding
/// - Safe Base64 extraction (up to 128KB, standard/URL-safe/double-encoded)
pub fn normalize_value(input: &str, decode_plus_as_space: bool) -> NormalizedValue {
    let raw_lower_check = input.contains("%ac%ed%00%05")
        || input.contains("%AC%ED%00%05")
        || (input.contains('%') && input.to_ascii_lowercase().contains("%ac%ed%00%05"));

    let needs_work = input.bytes().any(|b| {
        b == b'%'
            || b == b'&'
            || b == b'\\'
            || b == b'+'
            || b == 0
            || b == 0x0b
            || b == 0x0c
            || !b.is_ascii()
    });

    let (normalized, rounds, evasion_rounds, hidden_tags, zero_width_count, had_null_byte, had_homoglyph) =
        if !needs_work {
            (input.to_string(), 0, 0, String::new(), 0, false, false)
        } else {
            let mut current = input.to_string();
            let mut rounds = 0usize;
            let mut evasion_rounds = 0usize;

            // Pre-check raw UTF-7 BOM/shift before decode_plus_as_space turns '+' into spaces!
            if current.contains("+/v8")
                || current.contains("+ADw")
                || current.contains("+AD4")
                || current.contains("+ACc")
                || current.contains("+ACI")
            {
                let dec = utf7_decode_strict(&current);
                if dec != current {
                    current = dec;
                    rounds += 1;
                    evasion_rounds += 1;
                }
            }

            for round_idx in 0..5 {
                let mut next = current.clone();
                let had_url_before = next.contains('%') || (decode_plus_as_space && next.contains('+'));
                let had_html_before = next.contains('&');
                let had_js_before = next.contains("\\u") || next.contains("\\x");

                let mut url_changed = false;
                if had_url_before {
                    // Only decode '+' as space on round 0 (form/query layer), not inside already-decoded payloads!
                    let dec = url_decode_lossy(&next, decode_plus_as_space && round_idx == 0);
                    if dec != next {
                        url_changed = true;
                        next = dec;
                    }
                }
                let mut html_changed = false;
                if next.contains('&') {
                    let dec = html_entity_decode(&next);
                    if dec != next {
                        html_changed = true;
                        next = dec;
                    }
                }
                let mut js_changed = false;
                if next.contains("\\u") || next.contains("\\x") {
                    let dec = js_unicode_decode(&next);
                    if dec != next {
                        js_changed = true;
                        next = dec;
                    }
                }
                let mut utf7_changed = false;
                if next.contains("+A") || next.contains("+/v") {
                    let dec = utf7_decode_strict(&next);
                    if dec != next {
                        utf7_changed = true;
                        next = dec;
                    }
                }

                if next == current {
                    break;
                }
                rounds += 1;

                let nested_unlock = url_changed
                    && ((html_changed && !had_html_before)
                        || (js_changed && !had_js_before)
                        || utf7_changed);
                if round_idx >= 1 && (url_changed || js_changed || html_changed || utf7_changed) {
                    let benign_form_html = round_idx == 1
                        && !url_changed
                        && !js_changed
                        && !utf7_changed
                        && html_changed
                        && had_html_before;
                    if !benign_form_html {
                        evasion_rounds += 1;
                    }
                } else if nested_unlock || utf7_changed {
                    evasion_rounds += 1;
                }

                current = next;
            }

            let mut hidden_tags = String::new();
            let mut zero_width_count = 0usize;
            let mut had_null_byte = false;
            let mut cleaned = String::with_capacity(current.len());

            for ch in current.chars() {
                let cp = ch as u32;
                if cp == 0 {
                    had_null_byte = true;
                    continue;
                }
                if cp == 0x0B || cp == 0x0C || cp == 0xA0 {
                    cleaned.push(' ');
                    continue;
                }
                if (0xE0000..=0xE007F).contains(&cp) {
                    let ascii = cp - 0xE0000;
                    if (0x20..=0x7E).contains(&ascii) {
                        hidden_tags.push(ascii as u8 as char);
                    }
                    continue;
                }
                if is_zero_width_or_bidi(cp) {
                    zero_width_count += 1;
                    continue;
                }
                cleaned.push(ch);
            }

            let mut had_homoglyph = false;
            let normalized = if cleaned.is_ascii() {
                cleaned
            } else {
                let mut out = String::with_capacity(cleaned.len());
                for ch in cleaned.nfkc() {
                    let folded = fold_confusable_homoglyph(ch);
                    if folded != ch {
                        had_homoglyph = true;
                    }
                    out.push(folded);
                }
                out
            };

            (
                normalized,
                rounds,
                evasion_rounds,
                hidden_tags,
                zero_width_count,
                had_null_byte,
                had_homoglyph,
            )
        };

    let decoded_base64_segments = extract_printable_base64(&normalized);

    NormalizedValue {
        raw: input.to_string(),
        normalized,
        decoding_rounds: rounds,
        evasion_rounds,
        hidden_unicode_tags: hidden_tags,
        decoded_base64_segments,
        zero_width_count,
        had_null_byte,
        had_homoglyph,
        had_java_ser_magic: raw_lower_check,
    }
}

/// Safely detect and decode Base64-encoded strings (both standalone parameter values up to 128KB
/// and embedded tokens) that decode cleanly to printable UTF-8 text.
/// Defeats 8KB+ Base64 padding bypasses and double-Base64 wrapping.
pub fn extract_printable_base64(input: &str) -> Vec<String> {
    let mut results = Vec::new();
    if input.len() < 12 || input.len() > MAX_B64_TOKEN_LEN + 256 {
        return results;
    }

    // Skip benign binary image/font data URIs (still inspect data:text/html and data:image/svg+xml!)
    let lower_head: String = input.chars().take(48).collect::<String>().to_ascii_lowercase();
    if lower_head.starts_with("data:image/png")
        || lower_head.starts_with("data:image/jpeg")
        || lower_head.starts_with("data:image/gif")
        || lower_head.starts_with("data:image/webp")
        || lower_head.starts_with("data:font/")
        || lower_head.starts_with("data:audio/")
        || lower_head.starts_with("data:video/")
    {
        return results;
    }

    // Split on common structural delimiters (including `[` `]` for `param[BASE64]` and leading `/` for `/BASE64`)
    for raw_tok in input
        .split(|c: char| {
            c.is_ascii_whitespace()
                || matches!(c, '"' | '\'' | ',' | ';' | ':' | '(' | ')' | '[' | ']')
        })
        .take(32)
    {
        // Also handle `key=BASE64` where `=` is a key-value separator (not trailing base64 padding!)
        let candidate_raw = if let Some((lhs, rhs)) = raw_tok.split_once('=') {
            if !lhs.is_empty() && rhs.len() >= 12 && !rhs.starts_with('=') {
                rhs
            } else {
                raw_tok
            }
        } else {
            raw_tok
        };
        let t = candidate_raw.trim().trim_start_matches('/');
        if t.len() < 12 || t.len() > MAX_B64_TOKEN_LEN {
            continue;
        }
        if !t
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        {
            continue;
        }
        let has_upper = t.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = t.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit_or_pad = t
            .bytes()
            .any(|b| b.is_ascii_digit() || matches!(b, b'=' | b'+' | b'/'));
        if !(has_upper && has_lower && has_digit_or_pad) {
            continue;
        }

        if let Some(first_plain) = decode_b64_to_printable_utf8(t) {
            // Check for double-Base64 wrapping (base64(base64(payload)))
            let trimmed_first = first_plain.trim();
            if trimmed_first.len() >= 12
                && trimmed_first.len() <= MAX_B64_TOKEN_LEN
                && !trimmed_first.contains(' ')
                && trimmed_first.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                })
            {
                if let Some(second_plain) = decode_b64_to_printable_utf8(trimmed_first) {
                    results.push(second_plain);
                }
            }
            results.push(first_plain);
            if results.len() >= 8 {
                break;
            }
        }
    }

    results
}

fn decode_b64_to_printable_utf8(t: &str) -> Option<String> {
    let decoded_bytes = base64::engine::general_purpose::STANDARD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
        .ok()?;

    if decoded_bytes.len() < 6 {
        return None;
    }
    let s = std::str::from_utf8(&decoded_bytes).ok()?;
    let total_chars = s.chars().count().max(1);
    let printable_chars = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    let ratio = printable_chars as f32 / total_chars as f32;
    let has_text_or_syntax = s.chars().any(|c| c.is_ascii_alphabetic())
        || s.contains("{{")
        || s.contains("${")
        || s.contains("#{")
        || s.contains("%{")
        || s.contains("<%")
        || s.contains("<?")
        || s.contains("1=1");
    if ratio >= 0.90 && has_text_or_syntax {
        Some(s.to_string())
    } else {
        None
    }
}

fn is_zero_width_or_bidi(cp: u32) -> bool {
    matches!(
        cp,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2069
            | 0xFEFF
            | 0x00AD
            | 0x034F
            | 0x061C
    )
}

/// Fold common Cyrillic/Greek lookalike homoglyphs and fullwidth punctuation to ASCII.
fn fold_confusable_homoglyph(ch: char) -> char {
    match ch {
        'а' => 'a',
        'с' => 'c',
        'е' => 'e',
        'ё' => 'e',
        'і' => 'i',
        'ј' => 'j',
        'о' => 'o',
        'р' => 'p',
        'ѕ' => 's',
        'у' => 'y',
        'х' => 'x',
        'ӏ' => 'l',
        'А' => 'A',
        'В' => 'B',
        'С' => 'C',
        'Е' => 'E',
        'Н' => 'H',
        'І' => 'I',
        'К' => 'K',
        'М' => 'M',
        'О' => 'O',
        'Р' => 'P',
        'Ѕ' => 'S',
        'Т' => 'T',
        'Х' => 'X',
        'α' => 'a',
        'ε' => 'e',
        'ι' => 'i',
        'ο' => 'o',
        'ρ' => 'p',
        'υ' => 'u',
        'ν' => 'v',
        '\u{FF07}' | '\u{2018}' | '\u{2019}' => '\'',
        '\u{FF02}' | '\u{201C}' | '\u{201D}' => '"',
        '\u{FF1C}' => '<',
        '\u{FF1E}' => '>',
        _ => ch,
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn url_decode_lossy(input: &str, decode_plus: bool) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'+' if decode_plus => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 5 < bytes.len() && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U') {
                    if let (Some(h1), Some(h2), Some(h3), Some(h4)) = (
                        hex_val(bytes[i + 2]),
                        hex_val(bytes[i + 3]),
                        hex_val(bytes[i + 4]),
                        hex_val(bytes[i + 5]),
                    ) {
                        let cp = ((h1 as u32) << 12)
                            | ((h2 as u32) << 8)
                            | ((h3 as u32) << 4)
                            | (h4 as u32);
                        if let Some(ch) = char::from_u32(cp) {
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            i += 6;
                            continue;
                        }
                    }
                }
                if i + 2 < bytes.len() {
                    if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                        out.push((hi << 4) | lo);
                        i += 3;
                        continue;
                    }
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// HTML5-aligned entity decoder supporting:
/// - Named entities (`&lt;`, `&colon;`, `&sol;`, `&lpar;`, etc.)
/// - Decimal & hex numeric entities with optional leading zeros (`&#0000097;`, `&#x0061;`)
/// - Semicolon-less numeric entities accepted by browsers (`&#x61`, `&#97`)
fn html_entity_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'&' {
            // Numeric entities: `&#...` (with or without trailing `;`)
            if i + 2 < len && bytes[i + 1] == b'#' {
                let is_hex = bytes[i + 2] == b'x' || bytes[i + 2] == b'X';
                let digits_start = if is_hex { i + 3 } else { i + 2 };
                let mut j = digits_start;
                while j < len
                    && (j - digits_start) < 10
                    && if is_hex {
                        bytes[j].is_ascii_hexdigit()
                    } else {
                        bytes[j].is_ascii_digit()
                    }
                {
                    j += 1;
                }
                if j > digits_start {
                    let has_semi = j < len && bytes[j] == b';';
                    let num_str = &input[digits_start..j];
                    let cp = if is_hex {
                        u32::from_str_radix(num_str, 16).ok()
                    } else {
                        num_str.parse::<u32>().ok()
                    };
                    // Require valid printable/control Unicode codepoint; for semicolon-less restrict to ASCII
                    let mut resolved: Option<(char, usize)> = None;
                    if let Some(code) = cp {
                        let allowed = if has_semi {
                            code > 0 && code <= 0x10FFFF
                        } else {
                            (0x09..=0x7E).contains(&code)
                        };
                        if allowed {
                            if let Some(ch) = char::from_u32(code) {
                                resolved = Some((ch, if has_semi { j + 1 } else { j }));
                            }
                        }
                    }
                    // Handle semicolon-less 2-hex-digit HTML symbol immediately followed by hex-letter text (e.g. `&#x3ealert`)
                    if resolved.is_none() && !has_semi && is_hex && (j - digits_start) >= 2 {
                        if let Ok(code2) = u32::from_str_radix(&input[digits_start..digits_start + 2], 16) {
                            if matches!(
                                code2,
                                0x22 | 0x27 | 0x28 | 0x29 | 0x2F | 0x3A | 0x3B | 0x3C | 0x3D | 0x3E
                            ) {
                                if let Some(ch) = char::from_u32(code2) {
                                    resolved = Some((ch, digits_start + 2));
                                }
                            }
                        }
                    }
                    if let Some((ch, next_i)) = resolved {
                        out.push(ch);
                        i = next_i;
                        continue;
                    }
                }
            }

            // Named entities with trailing `;`
            let rest = &input[i..];
            if let Some(semi) = rest.find(';').filter(|&p| p >= 2 && p <= 12) {
                let entity = &rest[1..semi];
                let decoded = match entity.to_ascii_lowercase().as_str() {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "colon" => Some(':'),
                    "tab" => Some('\t'),
                    "newline" => Some('\n'),
                    "sol" => Some('/'),
                    "bsol" => Some('\\'),
                    "lpar" => Some('('),
                    "rpar" => Some(')'),
                    "semi" => Some(';'),
                    "equals" => Some('='),
                    "num" => Some('#'),
                    "excl" => Some('!'),
                    "dollar" => Some('$'),
                    "percnt" => Some('%'),
                    "lbrace" => Some('{'),
                    "rbrace" => Some('}'),
                    "lsqb" => Some('['),
                    "rsqb" => Some(']'),
                    "grave" => Some('`'),
                    _ => None,
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                    i += semi + 1;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn js_unicode_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            // ES6 \u{XXXX} brace syntax (e.g. \u{0061} -> 'a')
            if bytes[i + 1] == b'u' && i + 2 < bytes.len() && bytes[i + 2] == b'{' {
                if let Some(rel_end) = input[i + 3..].find('}').filter(|&p| (1..=6).contains(&p)) {
                    let hex_str = &input[i + 3..i + 3 + rel_end];
                    if let Ok(cp) = u32::from_str_radix(hex_str, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i += 3 + rel_end + 1;
                            continue;
                        }
                    }
                }
            }
            if bytes[i + 1] == b'u' && i + 5 < bytes.len() {
                if let (Some(h1), Some(h2), Some(h3), Some(h4)) = (
                    hex_val(bytes[i + 2]),
                    hex_val(bytes[i + 3]),
                    hex_val(bytes[i + 4]),
                    hex_val(bytes[i + 5]),
                ) {
                    let cp = ((h1 as u32) << 12)
                        | ((h2 as u32) << 8)
                        | ((h3 as u32) << 4)
                        | (h4 as u32);
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
            } else if bytes[i + 1] == b'x' && i + 3 < bytes.len() {
                if let (Some(h1), Some(h2)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                    out.push(((h1 << 4) | h2) as char);
                    i += 4;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Strict RFC 2152 UTF-7 decoder: only decodes `+...` shifted UTF-16BE sequences
/// that start with known UTF-7 ASCII-range shifts (`+A...` or UTF-7 BOM `+/v8`/`+/v9`/`+/v+`/`+/v/`)
/// and decode cleanly to printable ASCII characters (zero FP on normal `+text-`).
fn utf7_decode_strict(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'+' && i + 3 < len {
            // Strip UTF-7 BOM (+/v8, +/v9, +/v+, +/v/)
            if bytes[i + 1] == b'/'
                && bytes[i + 2] == b'v'
                && matches!(bytes[i + 3], b'8' | b'9' | b'+' | b'/')
            {
                i += 4;
                if i < len && bytes[i] == b'-' {
                    i += 1;
                }
                continue;
            }
            // UTF-16BE ASCII characters have high byte 0x00, so modified-Base64 begins with 'A'
            if bytes[i + 1] == b'A' {
                let mut j = i + 1;
                while j < len
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'/'))
                    && (j - (i + 1)) <= 128
                {
                    j += 1;
                }
                let b64_slice = &input[i + 1..j];
                if b64_slice.len() >= 3 {
                    if let Ok(raw) = base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64_slice)
                    {
                        if raw.len() >= 2 && raw.len() % 2 == 0 {
                            let mut decoded = String::new();
                            let mut valid = true;
                            for chunk in raw.chunks_exact(2) {
                                let u16_val = u16::from_be_bytes([chunk[0], chunk[1]]);
                                if (0x20..=0x7E).contains(&u16_val)
                                    || matches!(u16_val, 0x09 | 0x0A | 0x0D)
                                {
                                    decoded.push(u16_val as u8 as char);
                                } else {
                                    valid = false;
                                    break;
                                }
                            }
                            let has_special_sym = decoded
                                .bytes()
                                .any(|b| !b.is_ascii_alphanumeric() && b != b' ');
                            if valid && !decoded.is_empty() && has_special_sym {
                                out.push_str(&decoded);
                                i = j;
                                if i < len && bytes[i] == b'-' {
                                    i += 1;
                                }
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Canonicalize HTTP path (collapse //, /./, ;params, backslashes).
pub fn canonicalize_path(path: &str) -> String {
    let decoded = normalize_value(path, false).normalized;
    let replaced = decoded.replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();

    for raw_seg in replaced.split('/') {
        let seg = raw_seg.split(';').next().unwrap_or("");
        match seg {
            "" | "." => continue,
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }

    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// Normalize path into route template for L2 IDOR & Parameter Profiler tracking.
pub fn normalize_route_template(canonical_path: &str) -> (String, Vec<String>) {
    let mut template_segs = Vec::new();
    let mut ids = Vec::new();

    for seg in canonical_path.split('/').filter(|s| !s.is_empty()) {
        if is_numeric_id(seg) {
            ids.push(seg.to_string());
            template_segs.push("{num}");
        } else if is_uuid_like(seg) {
            ids.push(seg.to_string());
            template_segs.push("{uuid}");
        } else if is_hex_object_id(seg) {
            ids.push(seg.to_string());
            template_segs.push("{hex}");
        } else {
            template_segs.push(seg);
        }
    }

    let template = if template_segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", template_segs.join("/"))
    };
    (template, ids)
}

fn is_numeric_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_uuid_like(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes()[8] == b'-'
        && s.as_bytes()[13] == b'-'
        && s.as_bytes()[18] == b'-'
        && s.as_bytes()[23] == b'-'
        && s.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

fn is_hex_object_id(s: &str) -> bool {
    (s.len() == 24 || s.len() == 32)
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b.is_ascii_digit())
}

/// Headers that are strictly invariant transport/browser metadata — skip unless they carry active attack markers.
fn is_invariant_transport_header(kl: &str) -> bool {
    matches!(
        kl,
        "content-length"
            | "connection"
            | "keep-alive"
            | "accept-encoding"
            | "accept-language"
            | "accept"
            | "cache-control"
            | "pragma"
            | "upgrade-insecure-requests"
            | "dnt"
            | "te"
            | "upgrade"
            | "if-modified-since"
            | "if-none-match"
            | "if-match"
            | "if-range"
            | "range"
            | "etag"
            | "date"
            | "expect"
            | "priority"
            | "x-client-data"
            | "x-csrftoken"
            | "x-csrf-token"
            | "x-xsrf-token"
            | "x-canvas-fingerprint"
            | "x-requested-with"
            | "sec-fetch-site"
            | "sec-fetch-mode"
            | "sec-fetch-dest"
            | "sec-fetch-user"
            | "sec-ch-ua"
            | "sec-ch-ua-mobile"
            | "sec-ch-ua-platform"
            | "sec-ch-ua-arch"
            | "sec-ch-ua-bitness"
            | "sec-ch-ua-full-version"
            | "sec-ch-ua-full-version-list"
            | "sec-ch-ua-model"
            | "sec-ch-ua-platform-version"
            | "sec-purpose"
            | "purpose"
            | "origin"
            | "host"
            | "content-encoding"
    )
}

fn contains_active_header_trigger(v: &str) -> bool {
    v.contains("${")
        || v.contains("%{")
        || v.contains("{{")
        || v.contains("<!")
        || v.contains("<script")
        || v.contains("../")
        || v.contains("..\\")
        || v.contains("..;")
        || v.contains('\'')
        || v.contains('`')
        || v.contains("$(")
}

/// Extract structured fields across ALL HTTP surfaces and run the Recursive Decode-Parse-Unwrap DAG.
pub fn extract_fields(req: &RequestContext) -> ExtractionResult {
    let canonical_path = canonicalize_path(&req.path);
    let (route_template, extracted_ids) = normalize_route_template(&canonical_path);
    let mut fields = Vec::with_capacity(20);
    let mut differentials = ParserDifferentials::default();

    // 1. URI Path + Proxy-Origin path desync differential check
    if !req.path.is_empty() && req.path != "/" {
        let path_norm = normalize_value(&req.path, false);
        let lower_raw = req.path.to_ascii_lowercase();
        if lower_raw.contains("..;")
            || lower_raw.contains("%2e%2e")
            || lower_raw.contains("%252e")
            || lower_raw.contains('\\')
            || path_norm.normalized.contains("../")
        {
            differentials.path_desync = true;
        }
        fields.push(ExtractedField {
            location: "uri.path".into(),
            kind: FieldKind::UriPath,
            value: path_norm,
            decode_depth: 0,
            decode_chain: vec!["path"],
            parsed_into_children: false,
        });
    }

    // 2. Query string: ALL keys (including bare queries with no `=`), full pair when key is abnormal, ALL values, + HPP merged view!
    if !req.query.is_empty() {
        let mut hpp_groups: HashMap<String, Vec<String>> = HashMap::new();
        for pair in req.query.split('&').filter(|p| !p.is_empty()).take(200) {
            let (k, v, has_eq) = match pair.split_once('=') {
                Some((k, v)) => (k, v, true),
                None => (pair, "", false),
            };
            let norm_k = normalize_value(k, true);
            let key_is_plain_ident = has_eq
                && norm_k.normalized.len() <= 40
                && norm_k.normalized.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']')
                });
            if !norm_k.normalized.is_empty() && !key_is_plain_ident {
                // Emit the full `pair` (e.g. `?%3CSVG%20ONLOAD=%26%2397...` isn't sliced in half at `=`!)
                let full_pair_norm = if has_eq {
                    normalize_value(pair, true)
                } else {
                    norm_k.clone()
                };
                fields.push(ExtractedField {
                    location: format!("query.key({})", truncate(&norm_k.normalized, 32)),
                    kind: FieldKind::QueryKey,
                    value: full_pair_norm,
                    decode_depth: 0,
                    decode_chain: vec!["query_key"],
                    parsed_into_children: false,
                });
            }
            if !v.is_empty() {
                let norm_v = normalize_value(v, true);
                let loc = format!("query.{}", truncate(&norm_k.normalized, 48));
                let kl = norm_k.normalized.to_ascii_lowercase();
                hpp_groups
                    .entry(kl)
                    .or_default()
                    .push(norm_v.normalized.clone());
                fields.push(ExtractedField {
                    location: loc,
                    kind: FieldKind::QueryVal,
                    value: norm_v,
                    decode_depth: 0,
                    decode_chain: vec!["query"],
                    parsed_into_children: false,
                });
            }
        }

        // HPP (HTTP Parameter Pollution) merged views for duplicate keys
        for (key, vals) in hpp_groups {
            if vals.len() >= 2 {
                differentials.duplicate_query_keys.push(key.clone());
                let comma_joined = vals.join(",");
                let space_joined = vals.join(" ");
                if comma_joined.len() <= 4096 {
                    fields.push(ExtractedField {
                        location: format!("query.hpp_comma.{key}"),
                        kind: FieldKind::QueryHppMerged,
                        value: normalize_value(&comma_joined, false),
                        decode_depth: 1,
                        decode_chain: vec!["query", "hpp_comma"],
                        parsed_into_children: false,
                    });
                    if space_joined != comma_joined {
                        fields.push(ExtractedField {
                            location: format!("query.hpp_space.{key}"),
                            kind: FieldKind::QueryHppMerged,
                            value: normalize_value(&space_joined, false),
                            decode_depth: 1,
                            decode_chain: vec!["query", "hpp_space"],
                            parsed_into_children: false,
                        });
                    }
                }
            }
        }
    }

    // 3. Full HTTP Header Extraction (no 6-header blind spot!)
    for (raw_k, raw_v) in &req.headers {
        if raw_v.is_empty() {
            continue;
        }
        let kl = raw_k.to_ascii_lowercase();
        if kl == "cookie" {
            for pair in raw_v.split(';').take(48) {
                if let Some((ck, cv)) = pair.trim().split_once('=') {
                    let cv_t = cv.trim();
                    if !cv_t.is_empty() {
                        fields.push(ExtractedField {
                            location: format!("cookie.{}", truncate(ck.trim(), 32)),
                            kind: FieldKind::Cookie,
                            value: normalize_value(cv_t, false),
                            decode_depth: 0,
                            decode_chain: vec!["cookie"],
                            parsed_into_children: false,
                        });
                    }
                }
            }
            continue;
        }

        if kl == "referer" {
            fields.push(ExtractedField {
                location: "header.referer".into(),
                kind: FieldKind::HeaderReferer,
                value: normalize_value(raw_v, false),
                decode_depth: 0,
                decode_chain: vec!["header"],
                parsed_into_children: false,
            });
            continue;
        }

        if kl == "authorization" {
            if let Some(b64_cred) = raw_v.strip_prefix("Basic ").or_else(|| raw_v.strip_prefix("basic ")) {
                if let Some(decoded) = decode_b64_to_printable_utf8(b64_cred.trim()) {
                    if contains_active_header_trigger(&decoded) {
                        fields.push(ExtractedField {
                            location: "header.authorization[basic]".into(),
                            kind: FieldKind::HeaderStandard,
                            value: normalize_value(&decoded, false),
                            decode_depth: 1,
                            decode_chain: vec!["header", "basic_auth"],
                            parsed_into_children: false,
                        });
                    }
                }
            } else if contains_active_header_trigger(raw_v) {
                fields.push(ExtractedField {
                    location: "header.authorization".into(),
                    kind: FieldKind::HeaderStandard,
                    value: normalize_value(raw_v, false),
                    decode_depth: 0,
                    decode_chain: vec!["header"],
                    parsed_into_children: false,
                });
            }
            continue;
        }

        if kl == "content-type" {
            if contains_active_header_trigger(raw_v) {
                fields.push(ExtractedField {
                    location: "header.content-type".into(),
                    kind: FieldKind::HeaderStandard,
                    value: normalize_value(raw_v, false),
                    decode_depth: 0,
                    decode_chain: vec!["header"],
                    parsed_into_children: false,
                });
            }
            continue;
        }

        if is_invariant_transport_header(&kl) {
            if contains_active_header_trigger(raw_v) {
                fields.push(ExtractedField {
                    location: format!("header.{kl}"),
                    kind: FieldKind::HeaderStandard,
                    value: normalize_value(raw_v, false),
                    decode_depth: 0,
                    decode_chain: vec!["header"],
                    parsed_into_children: false,
                });
            }
            continue;
        }

        let kind = if matches!(
            kl.as_str(),
            "user-agent"
                | "x-forwarded-for"
                | "x-forwarded-host"
                | "x-original-url"
                | "x-rewrite-url"
                | "forwarded"
                | "content-disposition"
        ) {
            FieldKind::HeaderStandard
        } else {
            FieldKind::HeaderCustom
        };
        fields.push(ExtractedField {
            location: format!("header.{kl}"),
            kind,
            value: normalize_value(raw_v, false),
            decode_depth: 0,
            decode_chain: vec!["header"],
            parsed_into_children: false,
        });
    }

    // 4. Body Extraction (with optional Content-Encoding gzip/deflate decompression!)
    let mut json_body: Option<Value> = None;
    let effective_body_owned: Option<Vec<u8>> = match try_decompress_body(req, MAX_DECOMPRESS_BYTES)
    {
        Ok(Some(dec)) => {
            differentials.body_decompressed = true;
            Some(dec)
        }
        _ => None,
    };
    let effective_body: &[u8] = effective_body_owned
        .as_deref()
        .unwrap_or(req.body.as_slice());

    // Detect raw binary Java serialization magic (0xAC 0xED 0x00 0x05) even in binary bodies!
    if effective_body.len() >= 4
        && effective_body.windows(4).take(64).any(|w| w == [0xAC, 0xED, 0x00, 0x05])
    {
        fields.push(ExtractedField {
            location: "body.binary".into(),
            kind: FieldKind::RawBody,
            value: normalize_value("aced0005", false),
            decode_depth: 0,
            decode_chain: vec!["body_magic"],
            parsed_into_children: false,
        });
    }

    if !effective_body.is_empty() {
        let ct = req
            .header("content-type")
            .unwrap_or("")
            .to_ascii_lowercase();
        let body_str: Cow<'_, str> = String::from_utf8_lossy(effective_body);
        let body_trimmed = body_str.trim_start();

        let looks_like_form_kv = !ct.contains("json")
            && !ct.contains("xml")
            && !ct.contains("multipart")
            && body_trimmed.contains('=')
            && body_trimmed.contains('&')
            && body_trimmed.lines().filter(|l| !l.trim().is_empty()).take(4).all(|line| {
                line.split('&').take(3).all(|p| {
                    p.split_once('=')
                        .map(|(k, _)| {
                            !k.is_empty()
                                && k.len() <= 48
                                && k.bytes().all(|b| {
                                    b.is_ascii_alphanumeric()
                                        || matches!(b, b'_' | b'-' | b'.' | b'[' | b']')
                                })
                        })
                        .unwrap_or(false)
                })
            });

        if ct.contains("application/json")
            || ct.contains("+json")
            || body_trimmed.starts_with('{')
            || body_trimmed.starts_with('[')
        {
            if let Ok(parsed) = serde_json::from_str::<Value>(&body_str) {
                let (dups, extra_pairs) = scan_json_duplicate_keys(&body_str);
                if !dups.is_empty() {
                    differentials.duplicate_json_keys = dups;
                    for (idx, (dk, dv)) in extra_pairs.into_iter().enumerate() {
                        if !dv.is_empty() {
                            fields.push(ExtractedField {
                                location: format!("json.dup.{dk}[{idx}]"),
                                kind: FieldKind::JsonField,
                                value: normalize_value(&dv, false),
                                decode_depth: 1,
                                decode_chain: vec!["json", "dup_key"],
                                parsed_into_children: false,
                            });
                        }
                    }
                }
                extract_json_leaves(&parsed, "json", &mut fields, 0, 0, FieldKind::JsonField, &["json"]);
                json_body = Some(parsed);
            } else {
                fields.push(ExtractedField {
                    location: "body.raw".into(),
                    kind: FieldKind::RawBody,
                    value: normalize_value(&body_str, false),
                    decode_depth: 0,
                    decode_chain: vec!["body"],
                    parsed_into_children: false,
                });
            }
        } else if ct.contains("application/x-www-form-urlencoded") || looks_like_form_kv {
            let mut form_hpp: HashMap<String, Vec<String>> = HashMap::new();
            for pair in body_str
                .split(|c| c == '&' || c == '\n' || c == '\r')
                .filter(|p| !p.is_empty())
                .take(200)
            {
                if let Some((k, v)) = pair.split_once('=') {
                    let nk = normalize_value(k, true);
                    let fkey_is_plain = nk.normalized.len() <= 40
                        && nk.normalized.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'_' | b'-' | b'.' | b'[' | b']')
                        });
                    if !nk.normalized.is_empty()
                        && (!fkey_is_plain
                            || nk.normalized.contains("#post_render")
                            || nk.normalized.contains("#pre_render")
                            || nk.normalized.contains("#lazy_builder")
                            || nk.normalized.contains("#access_callback")
                            || nk.normalized.contains("class.module"))
                    {
                        let key_val_payload = if nk.normalized.contains("#post_render")
                            || nk.normalized.contains("#pre_render")
                            || nk.normalized.contains("#lazy_builder")
                            || nk.normalized.contains("#access_callback")
                        {
                            normalize_value(&format!("{}={}", nk.normalized, v), true)
                        } else {
                            nk.clone()
                        };
                        fields.push(ExtractedField {
                            location: format!("form.key({})", truncate(&nk.normalized, 48)),
                            kind: FieldKind::FormField,
                            value: key_val_payload,
                            decode_depth: 0,
                            decode_chain: vec!["form_key"],
                            parsed_into_children: false,
                        });
                    }
                    if !v.is_empty() {
                        let nv = normalize_value(v, true);
                        form_hpp
                            .entry(nk.normalized.to_ascii_lowercase())
                            .or_default()
                            .push(nv.normalized.clone());
                        fields.push(ExtractedField {
                            location: format!("form.{}", truncate(&nk.normalized, 48)),
                            kind: FieldKind::FormField,
                            value: nv,
                            decode_depth: 0,
                            decode_chain: vec!["form"],
                            parsed_into_children: false,
                        });
                    }
                } else {
                    fields.push(ExtractedField {
                        location: "form.raw_key".into(),
                        kind: FieldKind::FormField,
                        value: normalize_value(pair, true),
                        decode_depth: 0,
                        decode_chain: vec!["form"],
                        parsed_into_children: false,
                    });
                }
            }
            for (k, vals) in form_hpp {
                if vals.len() >= 2 {
                    let joined = vals.join(",");
                    if joined.len() <= 4096 {
                        fields.push(ExtractedField {
                            location: format!("form.hpp.{k}"),
                            kind: FieldKind::QueryHppMerged,
                            value: normalize_value(&joined, false),
                            decode_depth: 1,
                            decode_chain: vec!["form", "hpp"],
                            parsed_into_children: false,
                        });
                    }
                }
            }
        } else if ct.contains("multipart/form-data")
            || (body_trimmed.starts_with("--") && body_str.chars().take(512).collect::<String>().to_ascii_lowercase().contains("content-disposition:"))
        {
            extract_multipart_fields(&body_str, &ct, &mut fields);
        } else if ct.contains("xml") || body_trimmed.starts_with("<?xml") || body_trimmed.starts_with("<!DOCTYPE") || body_trimmed.starts_with("<!doctype") {
            fields.push(ExtractedField {
                location: "body.xml".into(),
                kind: FieldKind::XmlBody,
                value: normalize_value(&body_str, false),
                decode_depth: 0,
                decode_chain: vec!["xml"],
                parsed_into_children: false,
            });
        } else {
            let is_binary_ct = ct.contains("octet-stream")
                || ct.contains("protobuf")
                || ct.contains("image/")
                || ct.contains("video/")
                || ct.contains("audio/")
                || ct.contains("gzip")
                || ct.contains("font/");
            let non_printable_bytes = effective_body
                .iter()
                .take(512)
                .filter(|&&b| b < 0x09 || (b > 0x0D && b < 0x20))
                .count();
            let sample_len = effective_body.len().min(512).max(1);
            let looks_binary = is_binary_ct || (non_printable_bytes * 100 / sample_len) > 15;
            if !looks_binary {
                fields.push(ExtractedField {
                    location: "body.raw".into(),
                    kind: FieldKind::RawBody,
                    value: normalize_value(&body_str, false),
                    decode_depth: 0,
                    decode_chain: vec!["body"],
                    parsed_into_children: false,
                });
            }
        }
    }

    // 5. Recursive Decode-Parse-Unwrap DAG (BFS over extracted fields)
    run_canonicalization_dag(&mut fields);

    ExtractionResult {
        canonical_path,
        route_template,
        extracted_ids,
        fields,
        json_body,
        differentials,
    }
}

fn run_canonicalization_dag(fields: &mut Vec<ExtractedField>) {
    let mut queue: VecDeque<usize> = (0..fields.len()).collect();
    let mut total_decoded_bytes: usize = 0;

    while let Some(idx) = queue.pop_front() {
        if fields.len() >= MAX_DAG_FIELDS || total_decoded_bytes >= MAX_DAG_DECODE_BYTES {
            break;
        }
        let depth = fields[idx].decode_depth;
        if depth >= MAX_DAG_DEPTH {
            continue;
        }

        let loc = fields[idx].location.clone();
        let chain = fields[idx].decode_chain.clone();
        let raw_text = fields[idx].value.raw.clone();
        let norm_text = fields[idx].value.normalized.clone();
        let b64_segs = fields[idx].value.decoded_base64_segments.clone();
        let hidden_tags = fields[idx].value.hidden_unicode_tags.clone();
        let had_null = fields[idx].value.had_null_byte;

        // A. Embedded JSON inside any string field (try raw BEFORE \u0022 unescaping, then normalized!)
        // Note: also handle URL-decoded query JSON with leading `?` (e.g. `?{"projectid":...}`)
        if !fields[idx].parsed_into_children {
            let try_parse = |s: &str| -> Option<Value> {
                let t = s.trim().strip_prefix('?').unwrap_or(s.trim()).trim();
                if t.len() >= 2
                    && ((t.starts_with('{') && t.ends_with('}'))
                        || (t.starts_with('[') && t.ends_with(']')))
                {
                    serde_json::from_str::<Value>(t).ok()
                } else {
                    None
                }
            };
            let json_candidate = try_parse(&raw_text).or_else(|| try_parse(&norm_text));
            if let Some(parsed) = json_candidate {
                let before = fields.len();
                let mut next_chain = chain.clone();
                next_chain.push("json");
                extract_json_leaves(
                    &parsed,
                    &format!("{loc}[json]"),
                    fields,
                    0,
                    depth + 1,
                    FieldKind::DecodedNested,
                    &next_chain,
                );
                if fields.len() > before {
                    // Mark container as parsed so L1 inspects its clean leaves instead of raw JSON quotes!
                    fields[idx].parsed_into_children = true;
                    for new_i in before..fields.len() {
                        total_decoded_bytes += fields[new_i].value.normalized.len();
                        queue.push_back(new_i);
                    }
                }
            }
        }

        // B. Null-byte-as-space variant (catches `AND\x001=1` -> `AND 1=1` in addition to null-stripped `s\0cript`!)
        if had_null && !fields[idx].parsed_into_children && !chain.ends_with(&["null_ws"]) && fields.len() < MAX_DAG_FIELDS {
            let raw_url_dec = url_decode_lossy(&raw_text, false);
            let spaced = raw_url_dec.replace('\0', " ");
            if spaced != norm_text {
                let mut next_chain = chain.clone();
                next_chain.push("null_ws");
                let norm_sp = normalize_value(&spaced, false);
                total_decoded_bytes += norm_sp.normalized.len();
                fields.push(ExtractedField {
                    location: format!("{loc}[null_ws]"),
                    kind: FieldKind::DecodedNested,
                    value: norm_sp,
                    decode_depth: depth + 1,
                    decode_chain: next_chain,
                    parsed_into_children: false,
                });
                queue.push_back(fields.len() - 1);
            }
        }

        // C. Hidden Unicode Tag smuggling payload -> enqueue into DAG
        if !hidden_tags.is_empty() && fields.len() < MAX_DAG_FIELDS {
            let mut next_chain = chain.clone();
            next_chain.push("unicode_tags");
            let norm_hidden = normalize_value(&hidden_tags, false);
            total_decoded_bytes += norm_hidden.normalized.len();
            fields.push(ExtractedField {
                location: format!("{loc}[unicode_tags]"),
                kind: FieldKind::DecodedNested,
                value: norm_hidden,
                decode_depth: depth + 1,
                decode_chain: next_chain,
                parsed_into_children: false,
            });
            queue.push_back(fields.len() - 1);
        }

        // D. Decoded Base64 segments -> normalize escapes (\uXXXX / \xXX / URL / HTML5) & re-enqueue!
        for (b_idx, b64_plain) in b64_segs.into_iter().enumerate() {
            if fields.len() >= MAX_DAG_FIELDS || total_decoded_bytes >= MAX_DAG_DECODE_BYTES {
                break;
            }
            if b64_plain.len() > MAX_B64_TOKEN_LEN {
                continue;
            }
            let inner_norm = normalize_value(&b64_plain, false);
            total_decoded_bytes += inner_norm.normalized.len();
            let mut next_chain = chain.clone();
            next_chain.push("base64");
            let b64_loc = format!("{loc}[base64#{b_idx}]");
            fields.push(ExtractedField {
                location: b64_loc,
                kind: FieldKind::DecodedNested,
                value: inner_norm,
                decode_depth: depth + 1,
                decode_chain: next_chain,
                parsed_into_children: false,
            });
            queue.push_back(fields.len() - 1);
        }
    }
}

fn extract_json_leaves(
    val: &Value,
    prefix: &str,
    out: &mut Vec<ExtractedField>,
    json_depth: usize,
    dag_depth: u8,
    kind: FieldKind,
    chain: &[&'static str],
) {
    if json_depth > 24 || out.len() >= MAX_DAG_FIELDS {
        return;
    }
    match val {
        Value::String(s) if !s.is_empty() => {
            out.push(ExtractedField {
                location: prefix.to_string(),
                kind,
                value: normalize_value(s, false),
                decode_depth: dag_depth,
                decode_chain: chain.to_vec(),
                parsed_into_children: false,
            });
        }
        Value::Object(map) => {
            for (k, v) in map {
                if out.len() >= MAX_DAG_FIELDS {
                    break;
                }
                if k == "@type" {
                    if let Value::String(cls) = v {
                        out.push(ExtractedField {
                            location: format!("{prefix}.@type"),
                            kind,
                            value: normalize_value(&format!("@type:{cls}"), false),
                            decode_depth: dag_depth,
                            decode_chain: chain.to_vec(),
                            parsed_into_children: false,
                        });
                        continue;
                    }
                }
                if matches!(
                    k.as_str(),
                    "$ne" | "$gt" | "$gte" | "$lt" | "$lte" | "$regex" | "$where" | "$nin" | "$exists"
                ) {
                    out.push(ExtractedField {
                        location: format!("{prefix}.{k}"),
                        kind,
                        value: normalize_value(&format!("__NOSQL_OP__:{k}:{}", v), false),
                        decode_depth: dag_depth,
                        decode_chain: chain.to_vec(),
                        parsed_into_children: false,
                    });
                }
                // Inspect abnormal JSON keys containing active injection syntax
                if k.len() > 2 && (k.contains('\'') || k.contains('<') || k.contains("${") || k.contains("%{") || k.contains("../")) {
                    out.push(ExtractedField {
                        location: format!("{prefix}.key({})", truncate(k, 24)),
                        kind,
                        value: normalize_value(k, false),
                        decode_depth: dag_depth,
                        decode_chain: chain.to_vec(),
                        parsed_into_children: false,
                    });
                }
                let next_prefix = format!("{prefix}.{k}");
                extract_json_leaves(v, &next_prefix, out, json_depth + 1, dag_depth, kind, chain);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate().take(128) {
                if out.len() >= MAX_DAG_FIELDS {
                    break;
                }
                let next_prefix = format!("{prefix}[{idx}]");
                extract_json_leaves(item, &next_prefix, out, json_depth + 1, dag_depth, kind, chain);
            }
        }
        _ => {}
    }
}

fn extract_multipart_fields(body: &str, content_type: &str, out: &mut Vec<ExtractedField>) {
    let header_boundary = content_type
        .split(';')
        .find_map(|p| {
            let trimmed = p.trim();
            trimmed
                .strip_prefix("boundary=")
                .map(|b| b.trim_matches('"').to_string())
        })
        .unwrap_or_default();

    // Fallback: infer boundary from leading `--<boundary>` line when Content-Type omitted/mangled!
    let boundary = if !header_boundary.is_empty() {
        header_boundary
    } else {
        body.trim_start()
            .lines()
            .next()
            .and_then(|l| l.trim().strip_prefix("--"))
            .unwrap_or("")
            .to_string()
    };

    if boundary.is_empty() {
        return;
    }

    let delimiter = format!("--{boundary}");
    for part in body.split(&delimiter).skip(1).take(64) {
        if part.starts_with("--") || out.len() >= MAX_DAG_FIELDS {
            break;
        }
        let split = part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n"));
        let Some((headers, content)) = split else {
            continue;
        };
        let mut field_name = "part".to_string();
        let mut is_binary = false;
        for line in headers.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.contains("content-type:")
                && (lower.contains("image/")
                    || lower.contains("application/octet-stream")
                    || lower.contains("video/")
                    || lower.contains("audio/"))
            {
                is_binary = true;
            }
            if let Some(pos) = line.find("name=\"") {
                if let Some(end) = line[pos + 6..].find('"') {
                    field_name = line[pos + 6..pos + 6 + end].to_string();
                }
            }
            if let Some(pos) = line.find("filename=\"") {
                if let Some(end) = line[pos + 10..].find('"') {
                    let filename = &line[pos + 10..pos + 10 + end];
                    out.push(ExtractedField {
                        location: format!("multipart.filename.{field_name}"),
                        kind: FieldKind::MultipartFilename,
                        value: normalize_value(filename, false),
                        decode_depth: 0,
                        decode_chain: vec!["multipart"],
                        parsed_into_children: false,
                    });
                }
            }
            // RFC 2231 / RFC 5987 `filename*=UTF-8''...` bypass defense!
            if let Some(pos) = lower.find("filename*=") {
                let raw_ext = line[pos + 10..]
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"');
                let decoded_fn = raw_ext
                    .rsplit_once("''")
                    .map(|(_, r)| r)
                    .unwrap_or(raw_ext);
                if !decoded_fn.is_empty() {
                    out.push(ExtractedField {
                        location: format!("multipart.filename_ext.{field_name}"),
                        kind: FieldKind::MultipartFilename,
                        value: normalize_value(decoded_fn, false),
                        decode_depth: 0,
                        decode_chain: vec!["multipart", "rfc2231"],
                        parsed_into_children: false,
                    });
                }
            }
        }
        let trimmed = content.trim_end_matches(&['\r', '\n'][..]);
        if !is_binary {
            if !trimmed.is_empty() && trimmed.len() <= 131_072 {
                out.push(ExtractedField {
                    location: format!("multipart.{field_name}"),
                    kind: FieldKind::MultipartText,
                    value: normalize_value(trimmed, false),
                    decode_depth: 0,
                    decode_chain: vec!["multipart"],
                    parsed_into_children: false,
                });
            }
        } else if !trimmed.is_empty() {
            // Full-stream polyglot scan up to 64KB (defeats >1KB binary header padding bypass!)
            let scan_limit = trimmed.len().min(65_536);
            let mut slice_end = scan_limit;
            while slice_end > 0 && !trimmed.is_char_boundary(slice_end) {
                slice_end -= 1;
            }
            let scan_slice = &trimmed[..slice_end];
            let lower_scan = scan_slice.to_ascii_lowercase();
            for marker in [
                "<?php",
                "<?=",
                "<script",
                "<svg",
                "<%eval",
                "<%=",
                "runtime.getruntime",
                "eval($_",
            ] {
                if let Some(pos) = lower_scan.find(marker) {
                    let mut end = (pos + 1024).min(scan_slice.len());
                    while end > pos && !scan_slice.is_char_boundary(end) {
                        end -= 1;
                    }
                    let mut start = pos;
                    while start > 0 && !scan_slice.is_char_boundary(start) {
                        start -= 1;
                    }
                    out.push(ExtractedField {
                        location: format!("multipart.polyglot.{field_name}"),
                        kind: FieldKind::MultipartPolyglot,
                        value: normalize_value(&scan_slice[start..end], false),
                        decode_depth: 0,
                        decode_chain: vec!["multipart", "polyglot"],
                        parsed_into_children: false,
                    });
                    break;
                }
            }
        }
    }
}

pub fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_double_url_base64_and_unicode_tag_decode() {
        let double_enc = "%2527%2520OR%25201%253D1--";
        let norm = normalize_value(double_enc, true);
        assert_eq!(norm.normalized, "' OR 1=1--");
        assert!(norm.decoding_rounds >= 2);
        assert!(norm.evasion_rounds >= 1);

        // Semicolon-less HTML5 numeric entity bypass
        let html_no_semi = "&#x3cscript&#x3ealert(1)&#x3c/script&#x3e";
        let norm_h = normalize_value(html_no_semi, false);
        assert_eq!(norm_h.normalized, "<script>alert(1)</script>");

        // UTF-7 XSS bypass (+/v8+ADw-script+AD4-...)
        let utf7 = "+/v8+ADw-script+AD4-alert(1)+ADw-/script+AD4-";
        let norm_u7 = normalize_value(utf7, false);
        assert_eq!(norm_u7.normalized, "<script>alert(1)</script>");

        // Base64-wrapped SQLi: `' OR 1=1--` -> `JyBPUiAxPTEtLQ==`
        let b64_norm = normalize_value("JyBPUiAxPTEtLQ==", false);
        assert!(b64_norm
            .decoded_base64_segments
            .iter()
            .any(|s| s == "' OR 1=1--"));

        // Unicode tag smuggling
        let hidden: String = "IGNORE"
            .bytes()
            .map(|b| char::from_u32(0xE0000 + b as u32).unwrap())
            .collect();
        let input = format!("Hello world{hidden}!");
        let norm2 = normalize_value(&input, false);
        assert_eq!(norm2.normalized, "Hello world!");
        assert_eq!(norm2.hidden_unicode_tags, "IGNORE");
    }

    #[test]
    fn test_trusted_proxy_ip_resolution() {
        let trusted = vec!["127.0.0.1/32".into(), "10.0.0.0/8".into()];
        // Untrusted client cannot spoof XFF
        assert_eq!(
            resolve_client_ip("203.0.113.5", Some("127.0.0.1"), &trusted),
            "203.0.113.5"
        );
        // Trusted proxy forwards real client IP (walks right-to-left skipping trusted hops)
        assert_eq!(
            resolve_client_ip("127.0.0.1", Some("1.2.3.4, 198.51.100.9, 10.0.0.5"), &trusted),
            "198.51.100.9"
        );
    }

    #[test]
    fn test_json_duplicate_key_detection() {
        let body = r#"{"id": "' OR 1=1--", "id": "1"}"#;
        let (dups, pairs) = scan_json_duplicate_keys(body);
        assert_eq!(dups, vec!["id".to_string()]);
        assert_eq!(pairs.len(), 2);
        assert!(pairs.iter().any(|(_, v)| v == "' OR 1=1--"));
    }
}
