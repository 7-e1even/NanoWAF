use crate::config::ServerConfig;
use crate::types::{FieldKind, Finding, Layer, RequestContext, Severity};
use base64::Engine;
use brotli_decompressor::Decompressor as BrotliDecoder;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use ruzstd::decoding::StreamingDecoder as ZstdDecoder;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Cursor, Read};
use std::net::IpAddr;
use unicode_normalization::UnicodeNormalization;

const MAX_DAG_DEPTH: u8 = 4;
const MAX_DAG_NEW_FIELDS: usize = 1024;
const MAX_DAG_DECODE_BYTES: usize = 1024 * 1024;
const MAX_B64_TOKEN_LEN: usize = 131_072;
const MAX_DECOMPRESS_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONTENT_ENCODING_LAYERS: usize = 4;
const MAX_JSON_DUP_PAIRS: usize = 256;
const MAX_MULTIPART_FIELD_BYTES: usize = 2 * 1024 * 1024;
const MAX_HPP_JOIN_BYTES: usize = 65_536;
const MAX_BINARY_EXTRACTED_RUNS: usize = 512;
const MAX_BINARY_EXTRACTED_BYTES: usize = 256 * 1024;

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
    /// Fail-closed L0 protocol/parser-limit and decoded CRLF findings discovered during extraction.
    pub protocol_findings: Vec<Finding>,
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

/// Explicit fail-closed outcome of HTTP `Content-Encoding` decoding.
#[derive(Debug)]
pub enum DecompressOutcome {
    /// No active encoding (or only `identity`, or empty body).
    None,
    /// Every layer in the `Content-Encoding` token list decoded cleanly within safety bounds.
    Decoded(Vec<u8>),
    /// Decompression bomb (expanded output exceeded `max_output_bytes` or too many layers).
    Bomb(String),
    /// Unsupported content-coding token (cannot safely inspect — fail-closed 415).
    Unsupported(String),
    /// Malformed/truncated/corrupted compressed stream (cannot safely inspect — fail-closed 400).
    Invalid(String),
}

fn read_bounded<R: Read>(mut reader: R, cap: usize, enc: &str) -> Result<Vec<u8>, DecompressOutcome> {
    let mut out = Vec::new();
    match (&mut reader).take((cap + 1) as u64).read_to_end(&mut out) {
        Ok(_) => {
            if out.len() > cap {
                Err(DecompressOutcome::Bomb(format!(
                    "Decompressed `{enc}` body exceeds safety limit ({cap} bytes) — potential decompression bomb"
                )))
            } else {
                Ok(out)
            }
        }
        Err(e) => {
            if out.len() > cap {
                Err(DecompressOutcome::Bomb(format!(
                    "Decompressed `{enc}` body exceeds safety limit ({cap} bytes) — potential decompression bomb"
                )))
            } else {
                Err(DecompressOutcome::Invalid(format!(
                    "Malformed `{enc}` Content-Encoding stream ({e}) — fail-closed rejection"
                )))
            }
        }
    }
}

fn decode_zstd_frames(src: &[u8], cap: usize) -> Result<Vec<u8>, DecompressOutcome> {
    let mut cursor = Cursor::new(src);
    let mut out = Vec::new();
    let mut frames = 0usize;
    while (cursor.position() as usize) < src.len() {
        frames += 1;
        if frames > 64 {
            return Err(DecompressOutcome::Bomb(
                "Excessive concatenated zstd frames — potential decompression bomb".into(),
            ));
        }
        let remaining = (cap + 1).saturating_sub(out.len()) as u64;
        let dec = ZstdDecoder::new(&mut cursor).map_err(|e| {
            DecompressOutcome::Invalid(format!(
                "Malformed `zstd` Content-Encoding frame ({e}) — fail-closed rejection"
            ))
        })?;
        match dec.take(remaining).read_to_end(&mut out) {
            Ok(_) => {
                if out.len() > cap {
                    return Err(DecompressOutcome::Bomb(format!(
                        "Decompressed `zstd` body exceeds safety limit ({cap} bytes) — potential decompression bomb"
                    )));
                }
            }
            Err(e) => {
                if out.len() > cap {
                    return Err(DecompressOutcome::Bomb(format!(
                        "Decompressed `zstd` body exceeds safety limit ({cap} bytes) — potential decompression bomb"
                    )));
                }
                return Err(DecompressOutcome::Invalid(format!(
                    "Malformed `zstd` Content-Encoding stream ({e}) — fail-closed rejection"
                )));
            }
        }
    }
    Ok(out)
}

/// Safely decompress HTTP `Content-Encoding` request bodies (`gzip`, `x-gzip`, `deflate`, `br`, `zstd`,
/// `identity`, including RFC 9110 comma-separated multi-layer token lists in reverse decode order).
/// Strictly fail-closed: never returns partially decoded bytes if any layer is unsupported or invalid.
pub fn decompress_body(req: &RequestContext, max_output_bytes: usize) -> DecompressOutcome {
    if req.body.is_empty() {
        return DecompressOutcome::None;
    }

    let mut tokens: Vec<String> = Vec::new();
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-encoding") {
            for part in v.split(',') {
                let tok = part.trim().to_ascii_lowercase();
                if !tok.is_empty() {
                    tokens.push(tok);
                }
            }
        }
    }
    if tokens.is_empty() {
        return DecompressOutcome::None;
    }

    let active_layers = tokens.iter().filter(|t| t.as_str() != "identity").count();
    if tokens.len() > 8 || active_layers > MAX_CONTENT_ENCODING_LAYERS {
        return DecompressOutcome::Bomb(format!(
            "Excessive Content-Encoding layers ({tokens:?}) — potential decompression bomb"
        ));
    }
    if active_layers == 0 {
        return DecompressOutcome::None;
    }

    let cap = max_output_bytes.min(MAX_DECOMPRESS_BYTES);
    let mut current: Option<Vec<u8>> = None;

    // RFC 9110 §8.4: decode every layer strictly in reverse order; never allow partial decoding.
    for enc in tokens.iter().rev() {
        if enc == "identity" {
            continue;
        }
        let src: &[u8] = current.as_deref().unwrap_or(req.body.as_slice());
        let step_res = match enc.as_str() {
            "gzip" | "x-gzip" => read_bounded(MultiGzDecoder::new(src), cap, enc),
            "deflate" => match read_bounded(ZlibDecoder::new(src), cap, enc) {
                Ok(v) => Ok(v),
                Err(DecompressOutcome::Bomb(b)) => Err(DecompressOutcome::Bomb(b)),
                Err(_) => read_bounded(DeflateDecoder::new(src), cap, enc),
            },
            "br" => read_bounded(BrotliDecoder::new(src, 4096), cap, enc),
            "zstd" => decode_zstd_frames(src, cap),
            other => {
                return DecompressOutcome::Unsupported(format!(
                    "Unsupported Content-Encoding `{other}` cannot be inspected — fail-closed rejection"
                ));
            }
        };
        match step_res {
            Ok(decoded) => current = Some(decoded),
            Err(outcome) => return outcome,
        }
    }

    match current {
        Some(buf) => DecompressOutcome::Decoded(buf),
        None => DecompressOutcome::None,
    }
}

/// Legacy Result-shaped wrapper around `decompress_body` for external callers.
pub fn try_decompress_body(
    req: &RequestContext,
    max_output_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    match decompress_body(req, max_output_bytes) {
        DecompressOutcome::None => Ok(None),
        DecompressOutcome::Decoded(buf) => Ok(Some(buf)),
        DecompressOutcome::Bomb(msg)
        | DecompressOutcome::Unsupported(msg)
        | DecompressOutcome::Invalid(msg) => Err(msg),
    }
}

/// L0 protocol smuggling, decompression bomb, and structural sanity checks.
pub fn check_protocol_anomalies(req: &RequestContext, cfg: &ServerConfig) -> Vec<Finding> {
    let decompressed = decompress_body(req, cfg.max_body_bytes);
    check_protocol_anomalies_with_decompressed(req, cfg, &decompressed)
}

/// Single-pass L0 protocol check + field extraction (decompresses `Content-Encoding` at most ONCE).
pub fn inspect_protocol_and_extract(
    req: &RequestContext,
    cfg: &ServerConfig,
    check_protocol: bool,
) -> (Vec<Finding>, ExtractionResult) {
    let decompressed = decompress_body(req, cfg.max_body_bytes);
    let mut findings = if check_protocol {
        check_protocol_anomalies_with_decompressed(req, cfg, &decompressed)
    } else {
        Vec::new()
    };
    let extraction = extract_fields_inner(req, cfg, decompressed);
    if check_protocol {
        for f in &extraction.protocol_findings {
            if !findings.iter().any(|existing| existing.rule_id == f.rule_id) {
                findings.push(f.clone());
            }
        }
    }
    (findings, extraction)
}

fn check_protocol_anomalies_with_decompressed(
    req: &RequestContext,
    cfg: &ServerConfig,
    decompressed: &DecompressOutcome,
) -> Vec<Finding> {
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
    let mut content_types: Vec<&str> = Vec::new();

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
        } else if kl == "content-type" {
            content_types.push(v.trim());
        }
    }

    // Duplicate conflicting Content-Type headers (multipart boundary / parser differential smuggling)
    if content_types.len() > 1 {
        let first = content_types[0];
        if content_types.iter().any(|ct| !ct.eq_ignore_ascii_case(first)) {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "http_smuggling".into(),
                rule_id: "L0-SMUGGLE-DUP-CT".into(),
                severity: Severity::High,
                score: 90,
                location: "headers.content-type".into(),
                matched_sample: format!("{:?}", content_types),
                explanation:
                    "Conflicting duplicate Content-Type headers detected (parser-differential smuggling)"
                        .into(),
                token_trace: Some("parser_diff=dup_content_type".into()),
            });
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

    // Decompression bomb & fail-closed Content-Encoding guard (`gzip`/`deflate`/`br`/`zstd`/multi-layer)
    let decompressed_body: Option<&[u8]> = match decompressed {
        DecompressOutcome::None => None,
        DecompressOutcome::Decoded(buf) => Some(buf.as_slice()),
        DecompressOutcome::Bomb(reason) => {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_anomaly".into(),
                rule_id: "L0-DECOMPRESS-BOMB".into(),
                severity: Severity::Critical,
                score: 95,
                location: "body".into(),
                matched_sample: truncate(reason, 100),
                explanation: reason.clone(),
                token_trace: Some("content_encoding_bomb".into()),
            });
            None
        }
        DecompressOutcome::Unsupported(reason) => {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_limit".into(),
                rule_id: "L0-CONTENT-ENCODING-UNSUPPORTED".into(),
                severity: Severity::High,
                score: 85,
                location: "headers.content-encoding".into(),
                matched_sample: truncate(reason, 100),
                explanation: reason.clone(),
                token_trace: Some("fail_closed=unsupported_encoding".into()),
            });
            None
        }
        DecompressOutcome::Invalid(reason) => {
            findings.push(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_limit".into(),
                rule_id: "L0-CONTENT-ENCODING-INVALID".into(),
                severity: Severity::High,
                score: 85,
                location: "body".into(),
                matched_sample: truncate(reason, 100),
                explanation: reason.clone(),
                token_trace: Some("fail_closed=invalid_encoding".into()),
            });
            None
        }
    };

    // Fast streaming JSON nesting depth guard (O(N), zero allocation) on BOTH raw and decompressed body
    let body_for_json_depth: &[u8] = decompressed_body.unwrap_or(req.body.as_slice());
    let is_json = req
        .header("content-type")
        .map(|ct| ct.to_ascii_lowercase().contains("json"))
        .unwrap_or(false)
        || body_for_json_depth
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .map(|b| *b == b'{' || *b == b'[')
            .unwrap_or(false);

    if is_json && !body_for_json_depth.is_empty() {
        if let Some(depth) = exceeds_json_depth(body_for_json_depth, cfg.max_json_depth) {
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

    while i < len {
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
        while j < len && extra_pairs.len() <= MAX_JSON_DUP_PAIRS {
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
        if t.len() < 10 || t.len() > MAX_B64_TOKEN_LEN {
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
        if !(has_upper && has_lower) {
            continue;
        }

        if let Some(first_plain) = decode_b64_to_printable_utf8(t) {
            // For pure-alpha unpadded Base64 (e.g. Base64Flat without digits/padding), require real
            // protocol/injection syntax characters in decoded output so camelCase identifiers never FP.
            if !has_digit_or_pad
                && !first_plain.bytes().any(|b| {
                    matches!(
                        b,
                        b'<' | b'>' | b'(' | b')' | b'\'' | b'"' | b';' | b'$' | b'{' | b'}' | b'\r' | b'\n' | b'|' | b'&' | b'='
                    )
                })
            {
                continue;
            }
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

    // Decode RFC 3629 overlong 2-byte UTF-8 ASCII bypasses (`%C0%AE` -> `.`, `%C0%AF` -> `/`, `%C1%9C` -> `\`)
    let out = decode_overlong_utf8_ascii(&out);
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_overlong_utf8_ascii(bytes: &[u8]) -> Cow<'_, [u8]> {
    if !bytes.iter().any(|&b| b == 0xC0 || b == 0xC1) {
        return Cow::Borrowed(bytes);
    }
    let mut fixed = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == 0xC0 || bytes[i] == 0xC1)
            && i + 1 < bytes.len()
            && (0x80..=0xBF).contains(&bytes[i + 1])
        {
            let ascii = ((bytes[i] & 0x1F) << 6) | (bytes[i + 1] & 0x3F);
            fixed.push(ascii);
            i += 2;
        } else {
            fixed.push(bytes[i]);
            i += 1;
        }
    }
    Cow::Owned(fixed)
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

/// Positive RFC grammar allowlist for strictly benign transport/browser metadata headers.
/// Instead of maintaining a leaky attack-keyword denylist inside the normalizer, any header value
/// that deviates even slightly from its exact benign RFC syntax is forwarded to the full L1 engines.
/// Application-visible / commonly reflected headers (Origin, Host, X-CSRF-Token, X-XSRF-Token,
/// X-Requested-With, User-Agent, Referer, Authorization, custom headers) always return `false`.
fn is_strictly_benign_transport_header(kl: &str, v: &str) -> bool {
    let trimmed = v.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return false;
    }
    if trimmed.contains("..")
        || trimmed.bytes().any(|b| {
            b < 0x20
                || b >= 0x7F
                || matches!(
                    b,
                    b'<' | b'>' | b'\'' | b'`' | b'$' | b'{' | b'}' | b'%' | b'\\' | b'|' | b'&' | b'(' | b')' | b'[' | b']'
                )
        })
    {
        return false;
    }

    let is_token = |s: &str| -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'*'))
    };
    let is_q_param = |p: &str| -> bool {
        if let Some(q) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
            !q.is_empty() && q.len() <= 5 && q.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        } else if let Some(lv) = p.strip_prefix("level=").or_else(|| p.strip_prefix("v=")) {
            !lv.is_empty() && lv.len() <= 8 && lv.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
        } else {
            false
        }
    };

    match kl {
        "content-length" => trimmed.bytes().all(|b| b.is_ascii_digit()),
        "upgrade-insecure-requests" | "dnt" => matches!(trimmed, "0" | "1"),
        "connection"
        | "accept-encoding"
        | "content-encoding"
        | "sec-fetch-site"
        | "sec-fetch-mode"
        | "sec-fetch-dest"
        | "sec-purpose"
        | "purpose"
        | "te"
        | "upgrade"
        | "pragma" => trimmed.split(',').all(|item| is_token(item.trim())),
        "sec-fetch-user" | "sec-ch-ua-mobile" => matches!(trimmed, "?0" | "?1"),
        "cache-control" | "keep-alive" | "priority" => trimmed.split(',').all(|item| {
            let t = item.trim();
            if let Some((k, val)) = t.split_once('=') {
                is_token(k.trim())
                    && !val.trim().is_empty()
                    && val.trim().bytes().all(|b| b.is_ascii_digit())
            } else {
                is_token(t)
            }
        }),
        "accept" | "accept-language" => trimmed.split(',').all(|item| {
            let mut segs = item.trim().split(';');
            let Some(head) = segs.next() else {
                return false;
            };
            is_token(head.trim()) && segs.all(|p| is_q_param(p.trim()))
        }),
        "sec-ch-ua" | "sec-ch-ua-full-version-list" => trimmed.split(',').all(|item| {
            let mut segs = item.trim().split(';');
            let Some(brand_raw) = segs.next().map(str::trim) else {
                return false;
            };
            let Some(brand) = brand_raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
                return false;
            };
            let brand_ok = !brand.is_empty()
                && brand
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b'.'));
            brand_ok
                && segs.all(|p| {
                    p.trim()
                        .strip_prefix("v=\"")
                        .and_then(|s| s.strip_suffix('"'))
                        .map(|ver| {
                            !ver.is_empty()
                                && ver.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.')
                        })
                        .unwrap_or(false)
                })
        }),
        "sec-ch-ua-platform"
        | "sec-ch-ua-arch"
        | "sec-ch-ua-bitness"
        | "sec-ch-ua-full-version"
        | "sec-ch-ua-model"
        | "sec-ch-ua-platform-version" => {
            let inner = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            !inner.is_empty()
                && inner.len() <= 64
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'_'))
        }
        "etag" | "if-none-match" | "if-match" => {
            trimmed == "*"
                || trimmed.split(',').all(|item| {
                    let t = item.trim().strip_prefix("W/").unwrap_or(item.trim());
                    t.strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .map(|opaque| {
                            !opaque.is_empty()
                                && opaque.bytes().all(|b| {
                                    b.is_ascii_alphanumeric()
                                        || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
                                })
                        })
                        .unwrap_or(false)
                })
        }
        "range" => trimmed
            .strip_prefix("bytes=")
            .map(|r| {
                !r.is_empty()
                    && r.bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b',' | b' '))
            })
            .unwrap_or(false),
        "date" | "if-modified-since" | "if-range" => {
            trimmed.len() <= 40
                && (trimmed.ends_with("GMT") || trimmed.ends_with("UTC"))
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b',' | b':' | b'-'))
        }
        "content-type" => {
            let mut segs = trimmed.split(';');
            let Some(mime) = segs.next().map(str::trim) else {
                return false;
            };
            let mime_ok = mime
                .split_once('/')
                .map(|(a, b)| is_token(a) && is_token(b) && !a.contains('/') && !b.contains('/'))
                .unwrap_or(false);
            mime_ok
                && segs.all(|p| {
                    let pt = p.trim();
                    if let Some((pk, pv)) = pt.split_once('=') {
                        let pkl = pk.trim().to_ascii_lowercase();
                        let pv_unq = pv
                            .trim()
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .unwrap_or(pv.trim());
                        matches!(pkl.as_str(), "charset" | "boundary" | "version" | "q")
                            && !pv_unq.is_empty()
                            && pv_unq.bytes().all(|b| {
                                b.is_ascii_alphanumeric()
                                    || matches!(b, b'-' | b'_' | b'.' | b'+' | b'=' | b':')
                            })
                    } else {
                        false
                    }
                })
        }
        _ => false,
    }
}

fn looks_like_base64_ident(s: &str) -> bool {
    s.len() >= 12
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
        && s.bytes().any(|b| b.is_ascii_digit())
}

/// Unified key-safety check across Query, Form, Cookie, JSON, and Multipart field names.
/// Only strictly plain alphanumeric/`_`/`-`/`.` identifiers (no `..`, non-Base64) skip key inspection.
fn is_benign_field_key(key: &str, allow_brackets: bool) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && !key.contains("..")
        && !looks_like_base64_ident(key)
        && key.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'-' | b'.')
                || (allow_brackets && matches!(b, b'[' | b']'))
        })
}

/// Unified fail-closed extraction budget shared across Query, Cookie, Form, JSON, Multipart & DAG.
struct ExtractionBudget<'a> {
    cfg: &'a ServerConfig,
    findings: Vec<Finding>,
    dag_added_fields: usize,
    dag_decoded_bytes: usize,
}

impl<'a> ExtractionBudget<'a> {
    fn new(cfg: &'a ServerConfig) -> Self {
        Self {
            cfg,
            findings: Vec::new(),
            dag_added_fields: 0,
            dag_decoded_bytes: 0,
        }
    }

    fn push_unique(&mut self, finding: Finding) {
        if !self.findings.iter().any(|f| f.rule_id == finding.rule_id) {
            self.findings.push(finding);
        }
    }

    fn check_limit(
        &mut self,
        count: usize,
        max: usize,
        rule_id: &str,
        location: &str,
        label: &str,
    ) -> bool {
        if count <= max {
            return false;
        }
        self.push_unique(Finding {
            layer: Layer::L0Protocol,
            category: "protocol_limit".into(),
            rule_id: rule_id.into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: format!("{label}>{max}"),
            explanation: format!(
                "{label} exceeds inspection limit ({max}) — fail-closed rejection"
            ),
            token_trace: Some("fail_closed=limit_exceeded".into()),
        });
        true
    }

    fn record_json_depth(&mut self, location: &str) {
        let max_depth = self.cfg.max_json_depth.max(1);
        self.push_unique(Finding {
            layer: Layer::L0Protocol,
            category: "json_dos".into(),
            rule_id: "L0-JSON-DEPTH".into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: format!("depth>{max_depth}"),
            explanation: format!(
                "JSON nesting depth exceeds limit ({max_depth}) — fail-closed rejection"
            ),
            token_trace: Some("fail_closed=json_depth".into()),
        });
    }

    fn record_crlf(&mut self, location: &str, sample: &str, explanation: &str) {
        self.push_unique(Finding {
            layer: Layer::L0Protocol,
            category: "http_smuggling".into(),
            rule_id: "L0-CRLF-INJ".into(),
            severity: Severity::Critical,
            score: 95,
            location: location.into(),
            matched_sample: truncate(sample, 100),
            explanation: explanation.into(),
            token_trace: Some("crlf_injection".into()),
        });
    }

    fn dag_exhausted(&mut self, location: &str) -> bool {
        if self.dag_added_fields < MAX_DAG_NEW_FIELDS
            && self.dag_decoded_bytes < MAX_DAG_DECODE_BYTES
        {
            return false;
        }
        self.push_unique(Finding {
            layer: Layer::L0Protocol,
            category: "protocol_limit".into(),
            rule_id: "L0-LIMIT-DAG".into(),
            severity: Severity::High,
            score: 85,
            location: location.into(),
            matched_sample: format!(
                "dag_fields={} bytes={}",
                self.dag_added_fields, self.dag_decoded_bytes
            ),
            explanation:
                "Recursive canonicalization DAG budget exceeded while nested payloads remain — fail-closed rejection"
                    .into(),
            token_trace: Some("fail_closed=limit_exceeded".into()),
        });
        true
    }
}

/// Detect HTTP response splitting / header injection sequences following `\r` or `\n` inside body/text fields,
/// using RFC 9110 response-header grammar + generic `X-<Token>:` headers (zero FP on normal multiline prose).
fn has_crlf_header_injection(s: &str) -> bool {
    has_crlf_header_injection_inner(s, false)
}

/// Same as `has_crlf_header_injection`, but for JSON/telemetry body fields allows benign serialized
/// `xhr.getAllResponseHeaders()` dumps (where line 1 is itself an HTTP header and no splitting header like
/// `Set-Cookie`/`Location`/`HTTP/1.x` appears).
fn has_crlf_header_injection_in_structured_body(s: &str) -> bool {
    has_crlf_header_injection_inner(s, true)
}

fn looks_like_serialized_header_line(line: &str) -> bool {
    let Some((raw_name, raw_val)) = line.split_once(':') else {
        return false;
    };
    let name = raw_name.trim_end_matches([' ', '\t']);
    let val = raw_val.trim();
    !name.is_empty()
        && name.len() <= 48
        && !val.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn has_unicode_crlf(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{560D}' | '\u{560A}' | '\u{010D}' | '\u{010A}'))
}

fn has_crlf_header_injection_inner(s: &str, allow_telemetry_header_dump: bool) -> bool {
    let has_uni_crlf = has_unicode_crlf(s);
    if !s.contains('\r') && !s.contains('\n') && !has_uni_crlf {
        return false;
    }
    let normalized_crlf: Cow<'_, str> = if has_uni_crlf {
        Cow::Owned(
            s.chars()
                .map(|c| match c {
                    '\u{560D}' | '\u{010D}' => '\r',
                    '\u{560A}' | '\u{010A}' => '\n',
                    other => other,
                })
                .collect(),
        )
    } else {
        Cow::Borrowed(s)
    };
    let lower = normalized_crlf.to_ascii_lowercase();
    if let Some(pos) = lower.find("\r\n\r\n") {
        let after = lower[pos + 4..].trim_start();
        if after.starts_with("<script")
            || after.starts_with("<svg")
            || after.starts_with("<img")
            || after.starts_with("<iframe")
            || after.starts_with("<html")
            || after.starts_with("<body")
            || after.starts_with("<!doctype")
            || after.starts_with("http/1.")
            || after.starts_with("http/2")
        {
            return true;
        }
    }

    const HIGH_RISK_SPLIT_HEADERS: &[&str] = &[
        "set-cookie",
        "location",
        "transfer-encoding",
        "content-disposition",
        "content-security-policy",
        "refresh",
        "www-authenticate",
        "proxy-authenticate",
    ];

    const RFC_RESPONSE_HEADERS: &[&str] = &[
        "set-cookie",
        "location",
        "content-type",
        "content-length",
        "transfer-encoding",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-expose-headers",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "content-disposition",
        "content-security-policy",
        "strict-transport-security",
        "cache-control",
        "refresh",
        "www-authenticate",
        "proxy-authenticate",
        "pragma",
        "expires",
        "vary",
        "link",
        "server",
        "host",
        "bcc",
        "cc",
        "rcpt to",
        "mail from",
    ];

    // Standalone SMTP/IMAP protocol command smuggling via CRLF (`\r\nQUIT\r\n`, `\r\nV100 CAPABILITY`)
    if lower.contains("\r\nquit\r\n") || lower.contains("\nquit\n") {
        return true;
    }

    // If a JSON/body string itself starts with `Header-Name: value\r\n` (e.g. `xhr.getAllResponseHeaders()`
    // recorded by RUM/APM SDKs), only flag if a high-risk response-splitting header or HTTP status line appears.
    let first_line = lower
        .split(['\r', '\n'])
        .next()
        .unwrap_or("")
        .trim_start_matches([' ', '\t']);
    let is_header_dump = allow_telemetry_header_dump && looks_like_serialized_header_line(first_line);

    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' || bytes[i] == b'\n' {
            while i < bytes.len() && (bytes[i] == b'\r' || bytes[i] == b'\n') {
                i += 1;
            }
            let line = lower[i..]
                .split(['\r', '\n'])
                .next()
                .unwrap_or("")
                .trim_start_matches([' ', '\t']);
            if line.starts_with("http/1.") || line.starts_with("http/2") {
                return true;
            }
            // IMAP tagged command injection (`<tag> CAPABILITY`, `<tag> FETCH <num>`, `<tag> LOGIN `)
            if !is_header_dump {
                let mut toks = line.split_ascii_whitespace();
                if let (Some(tag), Some(cmd)) = (toks.next(), toks.next()) {
                    if tag.len() <= 8
                        && tag.bytes().all(|b| b.is_ascii_alphanumeric())
                        && tag.bytes().any(|b| b.is_ascii_digit())
                        && matches!(cmd, "capability" | "fetch" | "login" | "select" | "examine" | "noop")
                    {
                        return true;
                    }
                }
            }
            if let Some((raw_name, raw_val)) = line.split_once(':') {
                let name = raw_name.trim_end_matches([' ', '\t']);
                let val = raw_val.trim();
                if is_header_dump {
                    if !val.is_empty() && HIGH_RISK_SPLIT_HEADERS.contains(&name) {
                        return true;
                    }
                    continue;
                }
                if !val.is_empty() && RFC_RESPONSE_HEADERS.contains(&name) {
                    return true;
                }
                // Generic `X-<Header-Token>: <value>` HTTP header injection (excluding prose terms like `x-axis:`)
                if !val.is_empty()
                    && name.starts_with("x-")
                    && name.len() >= 4
                    && name.len() <= 40
                    && !matches!(
                        name,
                        "x-axis" | "x-ray" | "x-rays" | "x-coord" | "x-coordinate" | "x-value" | "x-pos" | "x-scale"
                    )
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Extract structured fields across ALL HTTP surfaces and run the Recursive Decode-Parse-Unwrap DAG
/// using default protocol limits.
pub fn extract_fields(req: &RequestContext) -> ExtractionResult {
    extract_fields_with_limits(req, &ServerConfig::default())
}

/// Extract structured fields across ALL HTTP surfaces with unified protocol limits (fail-closed on overflow).
pub fn extract_fields_with_limits(req: &RequestContext, cfg: &ServerConfig) -> ExtractionResult {
    let decompressed = decompress_body(req, cfg.max_body_bytes);
    extract_fields_inner(req, cfg, decompressed)
}

fn extract_fields_inner(
    req: &RequestContext,
    cfg: &ServerConfig,
    decompressed: DecompressOutcome,
) -> ExtractionResult {
    let canonical_path = canonicalize_path(&req.path);
    let (route_template, extracted_ids) = normalize_route_template(&canonical_path);
    let mut fields = Vec::with_capacity(20);
    let mut differentials = ParserDifferentials::default();
    let mut budget = ExtractionBudget::new(cfg);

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

    // 2. Query string: ALL keys & values up to `cfg.max_query_params` (fail-closed on overflow) + HPP merged views
    if !req.query.is_empty() {
        let mut hpp_groups: HashMap<String, Vec<String>> = HashMap::new();
        let mut query_param_count = 0usize;
        for pair in req.query.split('&').filter(|p| !p.is_empty()) {
            query_param_count += 1;
            if budget.check_limit(
                query_param_count,
                cfg.max_query_params,
                "L0-LIMIT-QUERY",
                "query",
                "query_params",
            ) {
                break;
            }
            let (k, v, has_eq) = match pair.split_once('=') {
                Some((k, v)) => (k, v, true),
                None => (pair, "", false),
            };
            let norm_k = normalize_value(k, true);
            let key_benign = has_eq && is_benign_field_key(&norm_k.normalized, true);
            if !norm_k.normalized.is_empty() && !key_benign {
                // Emit BOTH full `pair` (prevents `=` splitting `<img src=x onerror=...>`) and standalone key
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
                if has_eq {
                    fields.push(ExtractedField {
                        location: format!("query.key_only({})", truncate(&norm_k.normalized, 32)),
                        kind: FieldKind::QueryKey,
                        value: norm_k.clone(),
                        decode_depth: 0,
                        decode_chain: vec!["query_key"],
                        parsed_into_children: false,
                    });
                }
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

        for (key, vals) in hpp_groups {
            if vals.len() >= 2 {
                differentials.duplicate_query_keys.push(key.clone());
                let comma_joined = vals.join(",");
                let space_joined = vals.join(" ");
                if comma_joined.len() <= MAX_HPP_JOIN_BYTES {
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

    // 3. Full HTTP Header & Cookie Extraction (positive RFC fast-skip only; all other headers inspected)
    let mut cookie_count = 0usize;
    for (raw_k, raw_v) in &req.headers {
        if raw_v.is_empty() {
            continue;
        }
        let kl = raw_k.to_ascii_lowercase();
        if kl == "cookie" {
            for raw_pair in raw_v.split(';') {
                let trimmed_pair = raw_pair.trim();
                if trimmed_pair.is_empty() {
                    continue;
                }
                cookie_count += 1;
                if budget.check_limit(
                    cookie_count,
                    cfg.max_cookies,
                    "L0-LIMIT-COOKIES",
                    "headers.cookie",
                    "cookies",
                ) {
                    break;
                }
                let (ck, cv, has_eq) = match trimmed_pair.split_once('=') {
                    Some((k, v)) => (k.trim(), v.trim(), true),
                    None => (trimmed_pair, "", false),
                };
                if !ck.is_empty() {
                    let norm_ck = normalize_value(ck, false);
                    if !has_eq || !is_benign_field_key(&norm_ck.normalized, false) {
                        fields.push(ExtractedField {
                            location: format!("cookie.name({})", truncate(&norm_ck.normalized, 32)),
                            kind: FieldKind::Cookie,
                            value: norm_ck.clone(),
                            decode_depth: 0,
                            decode_chain: vec!["cookie_name"],
                            parsed_into_children: false,
                        });
                        if has_eq {
                            fields.push(ExtractedField {
                                location: format!("cookie.pair({})", truncate(&norm_ck.normalized, 32)),
                                kind: FieldKind::Cookie,
                                value: normalize_value(trimmed_pair, false),
                                decode_depth: 0,
                                decode_chain: vec!["cookie_pair"],
                                parsed_into_children: false,
                            });
                        }
                    }
                }
                if !cv.is_empty() {
                    fields.push(ExtractedField {
                        location: format!("cookie.{}", truncate(ck, 32)),
                        kind: FieldKind::Cookie,
                        value: normalize_value(cv, false),
                        decode_depth: 0,
                        decode_chain: vec!["cookie"],
                        parsed_into_children: false,
                    });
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
            if let Some(b64_cred) = raw_v
                .strip_prefix("Basic ")
                .or_else(|| raw_v.strip_prefix("basic "))
            {
                if let Some(decoded) = decode_b64_to_printable_utf8(b64_cred.trim()) {
                    fields.push(ExtractedField {
                        location: "header.authorization[basic]".into(),
                        kind: FieldKind::HeaderStandard,
                        value: normalize_value(&decoded, false),
                        decode_depth: 1,
                        decode_chain: vec!["header", "basic_auth"],
                        parsed_into_children: false,
                    });
                } else {
                    fields.push(ExtractedField {
                        location: "header.authorization".into(),
                        kind: FieldKind::HeaderStandard,
                        value: normalize_value(raw_v, false),
                        decode_depth: 0,
                        decode_chain: vec!["header"],
                        parsed_into_children: false,
                    });
                }
            } else {
                let is_compact_bearer = raw_v
                    .strip_prefix("Bearer ")
                    .or_else(|| raw_v.strip_prefix("bearer "))
                    .map(|tok| {
                        let t = tok.trim();
                        !t.is_empty()
                            && t.len() <= 4096
                            && !t.contains("..")
                            && t.bytes().all(|b| {
                                b.is_ascii_alphanumeric()
                                    || matches!(b, b'.' | b'-' | b'_' | b'~' | b'+' | b'/' | b'=')
                            })
                    })
                    .unwrap_or(false);
                if !is_compact_bearer {
                    fields.push(ExtractedField {
                        location: "header.authorization".into(),
                        kind: FieldKind::HeaderStandard,
                        value: normalize_value(raw_v, false),
                        decode_depth: 0,
                        decode_chain: vec!["header"],
                        parsed_into_children: false,
                    });
                }
            }
            continue;
        }

        if is_strictly_benign_transport_header(&kl, raw_v) {
            continue;
        }

        let kind = if matches!(
            kl.as_str(),
            "user-agent"
                | "origin"
                | "host"
                | "content-type"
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

    // 4. Body Extraction (reuses the single-pass decompressed body; never runs L1 on failed/partial decoding)
    let mut json_body: Option<Value> = None;
    let effective_body_slice: Option<&[u8]> = match &decompressed {
        DecompressOutcome::None => Some(req.body.as_slice()),
        DecompressOutcome::Decoded(buf) => {
            differentials.body_decompressed = true;
            Some(buf.as_slice())
        }
        DecompressOutcome::Bomb(reason) => {
            budget.push_unique(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_anomaly".into(),
                rule_id: "L0-DECOMPRESS-BOMB".into(),
                severity: Severity::Critical,
                score: 95,
                location: "body".into(),
                matched_sample: truncate(reason, 100),
                explanation: reason.clone(),
                token_trace: Some("content_encoding_bomb".into()),
            });
            None
        }
        DecompressOutcome::Unsupported(reason) => {
            budget.push_unique(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_limit".into(),
                rule_id: "L0-CONTENT-ENCODING-UNSUPPORTED".into(),
                severity: Severity::High,
                score: 85,
                location: "headers.content-encoding".into(),
                matched_sample: truncate(reason, 100),
                explanation: reason.clone(),
                token_trace: Some("fail_closed=unsupported_encoding".into()),
            });
            None
        }
        DecompressOutcome::Invalid(reason) => {
            budget.push_unique(Finding {
                layer: Layer::L0Protocol,
                category: "protocol_limit".into(),
                rule_id: "L0-CONTENT-ENCODING-INVALID".into(),
                severity: Severity::High,
                score: 85,
                location: "body".into(),
                matched_sample: truncate(reason, 100),
                explanation: reason.clone(),
                token_trace: Some("fail_closed=invalid_encoding".into()),
            });
            None
        }
    };

    if let Some(effective_body) = effective_body_slice {
        // Detect raw binary Java serialization magic (0xAC 0xED 0x00 0x05) even in binary bodies!
        if effective_body.len() >= 4
            && effective_body
                .windows(4)
                .take(64)
                .any(|w| w == [0xAC, 0xED, 0x00, 0x05])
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
        let raw_ct = req.header("content-type").unwrap_or("");
        let ct = raw_ct.to_ascii_lowercase();
        let body_str: Cow<'_, str> = String::from_utf8_lossy(effective_body);
        let body_trimmed = body_str.trim_start();

        let looks_like_form_kv = !ct.contains("json")
            && !ct.contains("xml")
            && !ct.contains("multipart")
            && body_trimmed.contains('=')
            && body_trimmed.contains('&')
            && body_trimmed
                .lines()
                .filter(|l| !l.trim().is_empty())
                .take(4)
                .all(|line| {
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
                    budget.check_limit(
                        extra_pairs.len(),
                        MAX_JSON_DUP_PAIRS,
                        "L0-LIMIT-JSON-DUP",
                        "json.keys",
                        "duplicate_json_pairs",
                    );
                    differentials.duplicate_json_keys = dups;
                    for (idx, (dk, dv)) in extra_pairs.into_iter().take(MAX_JSON_DUP_PAIRS).enumerate()
                    {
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
                let mut jstate = JsonWalkState::new(cfg.max_json_nodes, cfg.max_json_fields);
                extract_json_leaves(
                    &parsed,
                    "json",
                    &mut fields,
                    0,
                    0,
                    FieldKind::JsonField,
                    &["json"],
                    &mut jstate,
                    &mut budget,
                );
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
            if has_crlf_header_injection(&body_str) {
                budget.record_crlf(
                    "body.form",
                    &body_str,
                    "CRLF header injection detected inside form body",
                );
            }
            let mut form_hpp: HashMap<String, Vec<String>> = HashMap::new();
            let mut form_field_count = 0usize;
            for pair in body_str
                .split(|c| c == '&' || c == '\n' || c == '\r')
                .filter(|p| !p.is_empty())
            {
                form_field_count += 1;
                if budget.check_limit(
                    form_field_count,
                    cfg.max_form_fields,
                    "L0-LIMIT-FORM",
                    "body.form",
                    "form_fields",
                ) {
                    break;
                }
                if let Some((k, v)) = pair.split_once('=') {
                    let nk = normalize_value(k, true);
                    let fkey_benign = is_benign_field_key(&nk.normalized, true);
                    let has_framework_key = nk.normalized.contains("#post_render")
                        || nk.normalized.contains("#pre_render")
                        || nk.normalized.contains("#lazy_builder")
                        || nk.normalized.contains("#access_callback")
                        || nk.normalized.contains("class.module");
                    if !nk.normalized.is_empty() && (!fkey_benign || has_framework_key) {
                        let key_val_payload = if has_framework_key {
                            normalize_value(&format!("{}={}", nk.normalized, v), true)
                        } else {
                            normalize_value(pair, true)
                        };
                        fields.push(ExtractedField {
                            location: format!("form.key({})", truncate(&nk.normalized, 48)),
                            kind: FieldKind::FormField,
                            value: key_val_payload,
                            decode_depth: 0,
                            decode_chain: vec!["form_key"],
                            parsed_into_children: false,
                        });
                        if !fkey_benign {
                            fields.push(ExtractedField {
                                location: format!("form.key_only({})", truncate(&nk.normalized, 48)),
                                kind: FieldKind::FormField,
                                value: nk.clone(),
                                decode_depth: 0,
                                decode_chain: vec!["form_key"],
                                parsed_into_children: false,
                            });
                        }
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
                    if joined.len() <= MAX_HPP_JOIN_BYTES {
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
            || (body_trimmed.starts_with("--")
                && body_str
                    .chars()
                    .take(512)
                    .collect::<String>()
                    .to_ascii_lowercase()
                    .contains("content-disposition:"))
        {
            extract_multipart_fields(&body_str, raw_ct, &mut fields, &mut budget);
        } else if ct.contains("xml")
            || body_trimmed.starts_with("<?xml")
            || body_trimmed.starts_with("<!DOCTYPE")
            || body_trimmed.starts_with("<!doctype")
        {
            fields.push(ExtractedField {
                location: "body.xml".into(),
                kind: FieldKind::XmlBody,
                value: normalize_value(&body_str, false),
                decode_depth: 0,
                decode_chain: vec!["xml"],
                parsed_into_children: false,
            });
        } else if !looks_actually_binary_bytes(effective_body) {
            // Never skip inspection based on client-declared Content-Type; inspect actual payload bytes!
            fields.push(ExtractedField {
                location: "body.raw".into(),
                kind: FieldKind::RawBody,
                value: normalize_value(&body_str, false),
                decode_depth: 0,
                decode_chain: vec!["body"],
                parsed_into_children: false,
            });
        } else {
            extract_binary_printable_runs(effective_body, "body.binary", &mut fields, &mut budget);
        }
        }
    }

    // 5. Recursive Decode-Parse-Unwrap DAG (BFS over extracted fields)
    run_canonicalization_dag(&mut fields, &mut budget);

    // 6. L0 Decoded CRLF Injection Check across path, query, cookies, headers, filenames & body fields
    check_extracted_crlf(&fields, &mut budget);

    ExtractionResult {
        canonical_path,
        route_template,
        extracted_ids,
        fields,
        json_body,
        differentials,
        protocol_findings: budget.findings,
    }
}

fn check_extracted_crlf(fields: &[ExtractedField], budget: &mut ExtractionBudget<'_>) {
    for field in fields {
        let norm = &field.value.normalized;
        if !norm.contains('\r') && !norm.contains('\n') && !has_unicode_crlf(norm) {
            continue;
        }
        let hit = match field.kind {
            FieldKind::UriPath | FieldKind::MultipartFilename => true,
            FieldKind::QueryKey
            | FieldKind::QueryVal
            | FieldKind::QueryHppMerged
            | FieldKind::Cookie
            | FieldKind::HeaderStandard
            | FieldKind::HeaderCustom
            | FieldKind::HeaderReferer => has_crlf_header_injection(norm),
            FieldKind::FormField | FieldKind::XmlBody | FieldKind::MultipartText | FieldKind::MultipartPolyglot => {
                has_crlf_header_injection(norm)
            }
            FieldKind::JsonField | FieldKind::RawBody | FieldKind::DecodedNested => {
                has_crlf_header_injection_in_structured_body(norm)
            }
        };
        if hit {
            budget.record_crlf(
                &field.location,
                norm,
                "Decoded CRLF header injection / response splitting sequence detected",
            );
            return;
        }
    }
}

fn looks_actually_binary_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let check_slice = |s: &[u8]| -> (usize, usize) {
        let mut bad = 0usize;
        for &b in s {
            if b < 0x09 || (b > 0x0D && b < 0x20) || b == 0x7F {
                bad += 1;
            }
        }
        if std::str::from_utf8(s).is_err() {
            let lossy = String::from_utf8_lossy(s);
            bad += lossy.chars().filter(|&c| c == '\u{FFFD}').count();
        }
        (bad, s.len())
    };
    let (head_bad, head_len) = check_slice(&bytes[..bytes.len().min(1024)]);
    let (tail_bad, tail_len) = if bytes.len() > 1024 {
        check_slice(&bytes[bytes.len() - 1024..])
    } else {
        (0, 0)
    };
    let total_bad = head_bad + tail_bad;
    let total_len = (head_len + tail_len).max(1);
    (total_bad * 100 / total_len) > 15
}

fn looks_actually_binary_str(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut bad = 0usize;
    let mut sampled = 0usize;
    for ch in s.chars().take(1024) {
        sampled += 1;
        let cp = ch as u32;
        if ch == '\u{FFFD}' || cp < 0x09 || (cp > 0x0D && cp < 0x20) || cp == 0x7F {
            bad += 1;
        }
    }
    if s.len() > 2048 {
        let mut tail_start = s.len().saturating_sub(1024);
        while tail_start < s.len() && !s.is_char_boundary(tail_start) {
            tail_start += 1;
        }
        for ch in s[tail_start..].chars() {
            sampled += 1;
            let cp = ch as u32;
            if ch == '\u{FFFD}' || cp < 0x09 || (cp > 0x0D && cp < 0x20) || cp == 0x7F {
                bad += 1;
            }
        }
    }
    (bad * 100 / sampled.max(1)) > 15
}

/// Content-driven printable string extractor for genuinely binary payloads (top-level or multipart).
/// Scans the ENTIRE binary stream (no blind middle gap, no hardcoded mini-WAF signature list) to lift
/// embedded ASCII/text spans directly into the real L1 semantic engines; fails closed if flooded.
fn extract_binary_printable_runs(
    bytes: &[u8],
    location_prefix: &str,
    out: &mut Vec<ExtractedField>,
    budget: &mut ExtractionBudget<'_>,
) {
    let is_printable =
        |b: u8| (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n' | 0x0B | 0x0C);
    let len = bytes.len();
    let mut i = 0usize;
    let mut emitted_runs = 0usize;
    let mut emitted_bytes = 0usize;

    while i < len {
        if !is_printable(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < len && is_printable(bytes[i]) {
            i += 1;
        }
        let end = i;
        let Ok(raw_run) = std::str::from_utf8(&bytes[start..end]) else {
            continue;
        };
        let run = raw_run.trim();
        if run.len() < 5 {
            continue;
        }

        let at_boundary = start == 0 || end == len;
        let padded_before = start >= 4
            && bytes[start - 4..start]
                .iter()
                .all(|&b| b == bytes[start - 1]);
        let padded_after = end + 4 <= len
            && bytes[end..end + 4].iter().all(|&b| b == bytes[end]);
        let has_structural_syntax = run.contains("<?")
            || run.contains("<%")
            || run.contains("<#")
            || run.contains("{{")
            || run.contains("${")
            || run.contains("$(")
            || run.contains("$'")
            || run.contains("<script")
            || run.contains("<svg")
            || run.contains("<img")
            || run.contains("<iframe")
            || run.to_ascii_lowercase().contains("{php}");
        let has_metachar = run.bytes().any(|b| {
            matches!(
                b,
                b'\'' | b'"' | b'<' | b'>' | b';' | b'|' | b'&' | b'$' | b'`' | b'(' | b')' | b'{' | b'}' | b'/' | b'=' | b'?'
            )
        });
        if !has_metachar {
            continue;
        }

        let min_len = if at_boundary || has_structural_syntax || padded_before || padded_after {
            5
        } else {
            8
        };
        if run.len() < min_len {
            continue;
        }

        emitted_runs += 1;
        if budget.check_limit(
            emitted_runs,
            MAX_BINARY_EXTRACTED_RUNS,
            "L0-LIMIT-BINARY",
            location_prefix,
            "binary_printable_runs",
        ) {
            break;
        }

        let take_len = run.len().min(4096);
        emitted_bytes += take_len;
        if budget.check_limit(
            emitted_bytes,
            MAX_BINARY_EXTRACTED_BYTES,
            "L0-LIMIT-BINARY",
            location_prefix,
            "binary_printable_bytes",
        ) {
            break;
        }

        out.push(ExtractedField {
            location: format!("{location_prefix}.strings[{emitted_runs}]"),
            kind: FieldKind::MultipartPolyglot,
            value: normalize_value(&run[..take_len], false),
            decode_depth: 0,
            decode_chain: vec!["binary", "strings"],
            parsed_into_children: false,
        });
    }
}

fn run_canonicalization_dag(fields: &mut Vec<ExtractedField>, budget: &mut ExtractionBudget<'_>) {
    let mut queue: VecDeque<usize> = (0..fields.len()).collect();

    'dag: while let Some(idx) = queue.pop_front() {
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
                if budget.dag_exhausted(&loc) {
                    break 'dag;
                }
                let before = fields.len();
                let mut next_chain = chain.clone();
                next_chain.push("json");
                let remaining_dag = MAX_DAG_NEW_FIELDS - budget.dag_added_fields;
                let mut jstate = JsonWalkState::new(
                    budget.cfg.max_json_nodes,
                    remaining_dag.min(budget.cfg.max_json_fields),
                );
                extract_json_leaves(
                    &parsed,
                    &format!("{loc}[json]"),
                    fields,
                    0,
                    depth + 1,
                    FieldKind::DecodedNested,
                    &next_chain,
                    &mut jstate,
                    budget,
                );
                if fields.len() > before {
                    fields[idx].parsed_into_children = true;
                    budget.dag_added_fields += fields.len() - before;
                    for new_i in before..fields.len() {
                        budget.dag_decoded_bytes += fields[new_i].value.normalized.len();
                        queue.push_back(new_i);
                    }
                }
            }
        }

        // B. Null-byte-as-space variant (catches `AND\x001=1` -> `AND 1=1`)
        if had_null && !fields[idx].parsed_into_children && !chain.ends_with(&["null_ws"]) {
            if budget.dag_exhausted(&loc) {
                break 'dag;
            }
            let raw_url_dec = url_decode_lossy(&raw_text, false);
            let spaced = raw_url_dec.replace('\0', " ");
            if spaced != norm_text {
                let mut next_chain = chain.clone();
                next_chain.push("null_ws");
                let norm_sp = normalize_value(&spaced, false);
                budget.dag_decoded_bytes += norm_sp.normalized.len();
                budget.dag_added_fields += 1;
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
        if !hidden_tags.is_empty() {
            if budget.dag_exhausted(&loc) {
                break 'dag;
            }
            let mut next_chain = chain.clone();
            next_chain.push("unicode_tags");
            let norm_hidden = normalize_value(&hidden_tags, false);
            budget.dag_decoded_bytes += norm_hidden.normalized.len();
            budget.dag_added_fields += 1;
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

        // D. Decoded Base64 segments -> normalize escapes & re-enqueue!
        for (b_idx, b64_plain) in b64_segs.into_iter().enumerate() {
            if budget.dag_exhausted(&loc) {
                break 'dag;
            }
            if b64_plain.len() > MAX_B64_TOKEN_LEN {
                continue;
            }
            let inner_norm = normalize_value(&b64_plain, false);
            budget.dag_decoded_bytes += inner_norm.normalized.len();
            budget.dag_added_fields += 1;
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

struct JsonWalkState {
    max_nodes: usize,
    max_fields: usize,
    nodes_visited: usize,
    fields_extracted: usize,
    aborted: bool,
}

impl JsonWalkState {
    fn new(max_nodes: usize, max_fields: usize) -> Self {
        Self {
            max_nodes,
            max_fields,
            nodes_visited: 0,
            fields_extracted: 0,
            aborted: false,
        }
    }

    fn consume_field(&mut self, location: &str, budget: &mut ExtractionBudget<'_>) -> bool {
        self.fields_extracted += 1;
        if budget.check_limit(
            self.fields_extracted,
            self.max_fields,
            "L0-LIMIT-JSON",
            location,
            "json_fields",
        ) {
            self.aborted = true;
            return false;
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_json_leaves(
    val: &Value,
    prefix: &str,
    out: &mut Vec<ExtractedField>,
    json_depth: usize,
    dag_depth: u8,
    kind: FieldKind,
    chain: &[&'static str],
    state: &mut JsonWalkState,
    budget: &mut ExtractionBudget<'_>,
) {
    if state.aborted {
        return;
    }
    if json_depth > budget.cfg.max_json_depth.max(1) {
        budget.record_json_depth(prefix);
        state.aborted = true;
        return;
    }
    state.nodes_visited += 1;
    if budget.check_limit(
        state.nodes_visited,
        state.max_nodes,
        "L0-LIMIT-JSON",
        prefix,
        "json_nodes",
    ) {
        state.aborted = true;
        return;
    }
    match val {
        Value::String(s) if !s.is_empty() => {
            if !state.consume_field(prefix, budget) {
                return;
            }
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
                if state.aborted {
                    break;
                }
                if k == "@type" {
                    if let Value::String(cls) = v {
                        if !state.consume_field(prefix, budget) {
                            break;
                        }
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
                    if !state.consume_field(prefix, budget) {
                        break;
                    }
                    out.push(ExtractedField {
                        location: format!("{prefix}.{k}"),
                        kind,
                        value: normalize_value(&format!("__NOSQL_OP__:{k}:{}", v), false),
                        decode_depth: dag_depth,
                        decode_chain: chain.to_vec(),
                        parsed_into_children: false,
                    });
                }
                if !is_benign_field_key(k, false) {
                    if !state.consume_field(prefix, budget) {
                        break;
                    }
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
                extract_json_leaves(
                    v,
                    &next_prefix,
                    out,
                    json_depth + 1,
                    dag_depth,
                    kind,
                    chain,
                    state,
                    budget,
                );
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                if state.aborted {
                    break;
                }
                let next_prefix = format!("{prefix}[{idx}]");
                extract_json_leaves(
                    item,
                    &next_prefix,
                    out,
                    json_depth + 1,
                    dag_depth,
                    kind,
                    chain,
                    state,
                    budget,
                );
            }
        }
        _ => {}
    }
}

/// Parse quote-aware `;`-separated parameters from a `Content-Disposition` header line
/// without letting `filename="..."` collide with `name="..."`.
fn parse_content_disposition_params(line: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let Some((_, rest)) = line.split_once(':') else {
        return params;
    };
    let bytes = rest.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        while i < len && (bytes[i] == b';' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        let k_start = i;
        while i < len && bytes[i] != b'=' && bytes[i] != b';' {
            i += 1;
        }
        if i >= len || bytes[i] == b';' {
            continue;
        }
        let key = rest[k_start..i].trim().to_ascii_lowercase();
        i += 1;
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < len && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let quote = bytes[i];
            i += 1;
            let mut v = String::new();
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    v.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    let ch = rest[i..].chars().next().unwrap();
                    v.push(ch);
                    i += ch.len_utf8();
                }
            }
            while i < len && bytes[i] != b';' {
                i += 1;
            }
            v
        } else {
            let v_start = i;
            while i < len && bytes[i] != b';' {
                i += 1;
            }
            rest[v_start..i].trim().to_string()
        };
        if !key.is_empty() {
            params.push((key, val));
        }
    }
    params
}

fn extract_multipart_fields(
    body: &str,
    raw_content_type: &str,
    out: &mut Vec<ExtractedField>,
    budget: &mut ExtractionBudget<'_>,
) {
    let header_boundary = raw_content_type
        .split(';')
        .find_map(|p| {
            let trimmed = p.trim();
            if trimmed.len() > 9 && trimmed[..9].eq_ignore_ascii_case("boundary=") {
                Some(trimmed[9..].trim().trim_matches('"').to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();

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
    let mut part_count = 0usize;
    for part in body.split(&delimiter).skip(1) {
        if part.starts_with("--") {
            break;
        }
        part_count += 1;
        if budget.check_limit(
            part_count,
            budget.cfg.max_multipart_parts,
            "L0-LIMIT-MULTIPART",
            "body.multipart",
            "multipart_parts",
        ) {
            break;
        }
        let split = part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n"));
        let Some((headers, content)) = split else {
            continue;
        };
        let mut field_name = "part".to_string();
        for line in headers.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.trim_start().starts_with("content-disposition:") {
                for (pk, pv) in parse_content_disposition_params(line) {
                    match pk.as_str() {
                        "name" => {
                            if !pv.is_empty() {
                                field_name = pv.clone();
                                if !is_benign_field_key(&pv, false) {
                                    out.push(ExtractedField {
                                        location: format!(
                                            "multipart.name({})",
                                            truncate(&pv, 32)
                                        ),
                                        kind: FieldKind::MultipartText,
                                        value: normalize_value(&pv, false),
                                        decode_depth: 0,
                                        decode_chain: vec!["multipart", "name"],
                                        parsed_into_children: false,
                                    });
                                }
                            }
                        }
                        "name*" => {
                            let decoded_name =
                                pv.rsplit_once("''").map(|(_, r)| r).unwrap_or(&pv);
                            if !decoded_name.is_empty() {
                                field_name = decoded_name.to_string();
                                out.push(ExtractedField {
                                    location: format!(
                                        "multipart.name_ext({})",
                                        truncate(decoded_name, 32)
                                    ),
                                    kind: FieldKind::MultipartText,
                                    value: normalize_value(decoded_name, false),
                                    decode_depth: 0,
                                    decode_chain: vec!["multipart", "rfc2231"],
                                    parsed_into_children: false,
                                });
                            }
                        }
                        "filename" => {
                            if !pv.is_empty() {
                                out.push(ExtractedField {
                                    location: format!("multipart.filename.{field_name}"),
                                    kind: FieldKind::MultipartFilename,
                                    value: normalize_value(&pv, false),
                                    decode_depth: 0,
                                    decode_chain: vec!["multipart"],
                                    parsed_into_children: false,
                                });
                            }
                        }
                        "filename*" => {
                            let decoded_fn =
                                pv.rsplit_once("''").map(|(_, r)| r).unwrap_or(&pv);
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
                        _ => {}
                    }
                }
            }
        }
        let trimmed = content.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            continue;
        }
        if !looks_actually_binary_str(trimmed) {
            if trimmed.len() <= MAX_MULTIPART_FIELD_BYTES {
                out.push(ExtractedField {
                    location: format!("multipart.{field_name}"),
                    kind: FieldKind::MultipartText,
                    value: normalize_value(trimmed, false),
                    decode_depth: 0,
                    decode_chain: vec!["multipart"],
                    parsed_into_children: false,
                });
            } else {
                budget.check_limit(
                    trimmed.len(),
                    MAX_MULTIPART_FIELD_BYTES,
                    "L0-LIMIT-MULTIPART-FIELD",
                    &format!("multipart.{field_name}"),
                    "multipart_field_bytes",
                );
                let mut head_end = 65_536.min(trimmed.len());
                while head_end > 0 && !trimmed.is_char_boundary(head_end) {
                    head_end -= 1;
                }
                let mut tail_start = trimmed.len().saturating_sub(65_536);
                while tail_start < trimmed.len() && !trimmed.is_char_boundary(tail_start) {
                    tail_start += 1;
                }
                out.push(ExtractedField {
                    location: format!("multipart.{field_name}[head]"),
                    kind: FieldKind::MultipartText,
                    value: normalize_value(&trimmed[..head_end], false),
                    decode_depth: 0,
                    decode_chain: vec!["multipart"],
                    parsed_into_children: false,
                });
                out.push(ExtractedField {
                    location: format!("multipart.{field_name}[tail]"),
                    kind: FieldKind::MultipartText,
                    value: normalize_value(&trimmed[tail_start..], false),
                    decode_depth: 0,
                    decode_chain: vec!["multipart"],
                    parsed_into_children: false,
                });
            }
        } else {
            extract_binary_printable_runs(
                trimmed.as_bytes(),
                &format!("multipart.{field_name}"),
                out,
                budget,
            );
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
