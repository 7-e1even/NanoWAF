use crate::config::{AppConfig, ServerConfig};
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
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;
use xxhash_rust::xxh3::Xxh3;

const MAX_DAG_DEPTH: u8 = 4;
const MAX_DAG_NEW_FIELDS: usize = 16_384;
const MAX_DAG_DECODE_BYTES: usize = 4 * 1024 * 1024;
const MAX_B64_TOKEN_LEN: usize = 131_072;
const MAX_DECOMPRESS_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONTENT_ENCODING_LAYERS: usize = 4;
const MAX_JSON_DUP_PAIRS: usize = 256;
const MAX_MULTIPART_FIELD_BYTES: usize = 2 * 1024 * 1024;
const MAX_HPP_JOIN_BYTES: usize = 65_536;
const MAX_BINARY_EXTRACTED_RUNS: usize = 2048;
const MAX_BINARY_EXTRACTED_BYTES: usize = 512 * 1024;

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

const IP_TRIE_NONE: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
struct IpTrieNode {
    children: [u32; 2],
    is_match: bool,
}

impl IpTrieNode {
    const EMPTY: Self = Self {
        children: [IP_TRIE_NONE, IP_TRIE_NONE],
        is_match: false,
    };
}

/// Arena-backed IPv4/IPv6 Binary Radix Trie for O(32)/O(128) CIDR & exact-IP lookup.
/// Eliminates per-request string parsing and linear scans when matching large IP feeds.
#[derive(Debug, Clone, Default)]
pub struct IpCidrSet {
    v4: Vec<IpTrieNode>,
    v6: Vec<IpTrieNode>,
    match_all_v4: bool,
    match_all_v6: bool,
    count: usize,
}

impl IpCidrSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_cidrs<S: AsRef<str>>(cidrs: &[S]) -> Self {
        let mut set = Self::new();
        for entry in cidrs {
            set.insert_str(entry.as_ref());
        }
        set
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn insert_str(&mut self, entry: &str) -> bool {
        let e = entry.trim();
        if e.is_empty() || e.starts_with('#') {
            return false;
        }
        if let Some((net_str, prefix_str)) = e.split_once('/') {
            let clean_net = net_str.trim().trim_matches(|c| c == '[' || c == ']');
            let Ok(net) = clean_net.parse::<IpAddr>() else {
                return false;
            };
            let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
                return false;
            };
            match net {
                IpAddr::V4(v4) if prefix <= 32 => {
                    self.insert_v4(u32::from(v4), prefix);
                    true
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    self.insert_v6(u128::from(v6), prefix);
                    true
                }
                _ => false,
            }
        } else {
            let clean = e.trim_matches(|c| c == '[' || c == ']');
            let Ok(exact) = clean.parse::<IpAddr>() else {
                return false;
            };
            match exact {
                IpAddr::V4(v4) => {
                    self.insert_v4(u32::from(v4), 32);
                    true
                }
                IpAddr::V6(v6) => {
                    self.insert_v6(u128::from(v6), 128);
                    true
                }
            }
        }
    }

    pub fn insert_v4(&mut self, addr: u32, prefix: u32) {
        let prefix = prefix.min(32);
        if prefix == 0 {
            self.match_all_v4 = true;
            self.count += 1;
            return;
        }
        if self.match_all_v4 {
            self.count += 1;
            return;
        }
        if self.v4.is_empty() {
            self.v4.push(IpTrieNode::EMPTY);
        }
        let mut cur = 0usize;
        for bit_idx in 0..prefix {
            if self.v4[cur].is_match {
                self.count += 1;
                return;
            }
            let bit = ((addr >> (31 - bit_idx)) & 1) as usize;
            let next = self.v4[cur].children[bit];
            if next == IP_TRIE_NONE {
                let new_idx = self.v4.len() as u32;
                self.v4.push(IpTrieNode::EMPTY);
                self.v4[cur].children[bit] = new_idx;
                cur = new_idx as usize;
            } else {
                cur = next as usize;
            }
        }
        self.v4[cur].is_match = true;
        self.count += 1;
    }

    pub fn insert_v6(&mut self, addr: u128, prefix: u32) {
        let prefix = prefix.min(128);
        if prefix == 0 {
            self.match_all_v6 = true;
            self.count += 1;
            return;
        }
        if self.match_all_v6 {
            self.count += 1;
            return;
        }
        if self.v6.is_empty() {
            self.v6.push(IpTrieNode::EMPTY);
        }
        let mut cur = 0usize;
        for bit_idx in 0..prefix {
            if self.v6[cur].is_match {
                self.count += 1;
                return;
            }
            let bit = ((addr >> (127 - bit_idx)) & 1) as usize;
            let next = self.v6[cur].children[bit];
            if next == IP_TRIE_NONE {
                let new_idx = self.v6.len() as u32;
                self.v6.push(IpTrieNode::EMPTY);
                self.v6[cur].children[bit] = new_idx;
                cur = new_idx as usize;
            } else {
                cur = next as usize;
            }
        }
        self.v6[cur].is_match = true;
        self.count += 1;
    }

    #[inline]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        if self.count == 0 {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => self.contains_v4(u32::from(v4)),
            IpAddr::V6(v6) => self.contains_v6(u128::from(v6)),
        }
    }

    #[inline]
    pub fn contains_str(&self, ip_str: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let clean = ip_str.trim().trim_matches(|c| c == '[' || c == ']');
        let Ok(ip) = clean.parse::<IpAddr>() else {
            return false;
        };
        self.contains_ip(ip)
    }

    #[inline]
    fn contains_v4(&self, addr: u32) -> bool {
        if self.match_all_v4 {
            return true;
        }
        if self.v4.is_empty() {
            return false;
        }
        let mut cur = 0usize;
        for bit_idx in 0..32 {
            if self.v4[cur].is_match {
                return true;
            }
            let bit = ((addr >> (31 - bit_idx)) & 1) as usize;
            let next = self.v4[cur].children[bit];
            if next == IP_TRIE_NONE {
                return false;
            }
            cur = next as usize;
        }
        self.v4[cur].is_match
    }

    #[inline]
    fn contains_v6(&self, addr: u128) -> bool {
        if self.match_all_v6 {
            return true;
        }
        if self.v6.is_empty() {
            return false;
        }
        let mut cur = 0usize;
        for bit_idx in 0..128 {
            if self.v6[cur].is_match {
                return true;
            }
            let bit = ((addr >> (127 - bit_idx)) & 1) as usize;
            let next = self.v6[cur].children[bit];
            if next == IP_TRIE_NONE {
                return false;
            }
            cur = next as usize;
        }
        self.v6[cur].is_match
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IpIndexSignature {
    trusted_hash: u64,
    allow_server_hash: u64,
    deny_server_hash: u64,
    ip_lists_hash: u64,
    ip_groups_meta_hash: u64,
}

fn hash_str_slice_fast(items: &[String]) -> u64 {
    if items.is_empty() {
        return 0;
    }
    let mut h = Xxh3::new();
    h.update(&(items.len() as u64).to_le_bytes());
    if items.len() <= 64 {
        for s in items {
            h.update(s.as_bytes());
            h.update(&[0xff]);
        }
    } else {
        for s in &items[..8] {
            h.update(s.as_bytes());
            h.update(&[0xff]);
        }
        let mid = items.len() / 2;
        for s in &items[mid.saturating_sub(4)..(mid + 4).min(items.len())] {
            h.update(s.as_bytes());
            h.update(&[0xff]);
        }
        for s in &items[items.len() - 8..] {
            h.update(s.as_bytes());
            h.update(&[0xff]);
        }
    }
    h.digest()
}

impl IpIndexSignature {
    fn of(cfg: &AppConfig) -> Self {
        let trusted_hash = hash_str_slice_fast(&cfg.server.trusted_proxies);
        let allow_server_hash = hash_str_slice_fast(&cfg.server.ip_allowlist);
        let deny_server_hash = hash_str_slice_fast(&cfg.server.ip_denylist);

        let ip_lists_hash = if cfg.ip_lists.is_empty() {
            0
        } else {
            let mut lh = Xxh3::new();
            lh.update(&(cfg.ip_lists.len() as u64).to_le_bytes());
            if cfg.ip_lists.len() <= 64 {
                for e in &cfg.ip_lists {
                    lh.update(&[u8::from(e.enabled)]);
                    lh.update(e.list_type.as_bytes());
                    lh.update(&[0]);
                    lh.update(e.cidr.as_bytes());
                    lh.update(&[0xff]);
                }
            } else {
                let mut enabled_allow = 0u64;
                let mut enabled_deny = 0u64;
                for e in &cfg.ip_lists {
                    if e.enabled {
                        if e.list_type == "allow" {
                            enabled_allow += 1;
                        } else if e.list_type == "deny" {
                            enabled_deny += 1;
                        }
                    }
                }
                lh.update(&enabled_allow.to_le_bytes());
                lh.update(&enabled_deny.to_le_bytes());
                for e in cfg.ip_lists.iter().take(4).chain(cfg.ip_lists.iter().rev().take(4)) {
                    lh.update(&[u8::from(e.enabled)]);
                    lh.update(e.cidr.as_bytes());
                    lh.update(&[0xff]);
                }
            }
            lh.digest()
        };

        let ip_groups_meta_hash = if cfg.ip_groups.is_empty() {
            0
        } else {
            let mut gh = Xxh3::new();
            gh.update(&(cfg.ip_groups.len() as u64).to_le_bytes());
            for g in &cfg.ip_groups {
                gh.update(&[u8::from(g.enabled)]);
                gh.update(g.id.as_bytes());
                gh.update(&[0]);
                gh.update(g.name.as_bytes());
                gh.update(&[0]);
                gh.update(g.list_type.as_bytes());
                gh.update(&[0]);
                gh.update(g.updated_at.as_bytes());
                gh.update(&(g.cidrs.len() as u64).to_le_bytes());
                if let Some(first) = g.cidrs.first() {
                    gh.update(first.as_bytes());
                }
                if let Some(last) = g.cidrs.last() {
                    gh.update(last.as_bytes());
                }
                gh.update(&[0xff]);
            }
            gh.digest()
        };

        Self {
            trusted_hash,
            allow_server_hash,
            deny_server_hash,
            ip_lists_hash,
            ip_groups_meta_hash,
        }
    }
}

/// Precompiled IPv4/IPv6 Radix Trie snapshot for all IP/CIDR tables in `AppConfig`.
/// Enables O(32)/O(128) hot-path matching without per-request CIDR string parsing or O(N²) dedup.
#[derive(Debug, Clone)]
pub struct CompiledIpIndex {
    sig: IpIndexSignature,
    pub trusted_proxies: IpCidrSet,
    pub allowlist: IpCidrSet,
    pub denylist: IpCidrSet,
    groups_by_id: HashMap<String, Arc<IpCidrSet>>,
    groups_by_name_lower: HashMap<String, Arc<IpCidrSet>>,
}

impl CompiledIpIndex {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let sig = IpIndexSignature::of(cfg);
        let trusted_proxies = IpCidrSet::from_cidrs(&cfg.server.trusted_proxies);

        let mut allowlist = IpCidrSet::from_cidrs(&cfg.server.ip_allowlist);
        let mut denylist = IpCidrSet::from_cidrs(&cfg.server.ip_denylist);

        for e in &cfg.ip_lists {
            if !e.enabled {
                continue;
            }
            if e.list_type == "allow" {
                allowlist.insert_str(&e.cidr);
            } else if e.list_type == "deny" {
                denylist.insert_str(&e.cidr);
            }
        }

        let mut groups_by_id = HashMap::with_capacity(cfg.ip_groups.len());
        let mut groups_by_name_lower = HashMap::with_capacity(cfg.ip_groups.len());
        for g in &cfg.ip_groups {
            if !g.enabled {
                continue;
            }
            let set = Arc::new(IpCidrSet::from_cidrs(&g.cidrs));
            if g.list_type == "allow" {
                for cidr in &g.cidrs {
                    allowlist.insert_str(cidr);
                }
            } else if g.list_type == "deny" {
                for cidr in &g.cidrs {
                    denylist.insert_str(cidr);
                }
            }
            groups_by_id.insert(g.id.clone(), Arc::clone(&set));
            if !g.name.is_empty() {
                groups_by_name_lower.insert(g.name.to_ascii_lowercase(), set);
            }
        }

        Self {
            sig,
            trusted_proxies,
            allowlist,
            denylist,
            groups_by_id,
            groups_by_name_lower,
        }
    }

    #[inline]
    pub fn matches_config(&self, cfg: &AppConfig) -> bool {
        self.sig == IpIndexSignature::of(cfg)
    }

    pub fn lookup_group(&self, group_id_or_name: &str) -> Option<&Arc<IpCidrSet>> {
        let key = group_id_or_name.trim();
        if key.is_empty() {
            return None;
        }
        self.groups_by_id
            .get(key)
            .or_else(|| self.groups_by_name_lower.get(&key.to_ascii_lowercase()))
    }

    pub fn matches_group(&self, ip_str: &str, group_id_or_name: &str) -> bool {
        self.lookup_group(group_id_or_name)
            .is_some_and(|set| set.contains_str(ip_str))
    }

    pub fn matches_any_group(&self, ip_str: &str, group_ids: &[String]) -> bool {
        if group_ids.is_empty() {
            return false;
        }
        let clean = ip_str.trim().trim_matches(|c| c == '[' || c == ']');
        let Ok(ip) = clean.parse::<IpAddr>() else {
            return false;
        };
        group_ids
            .iter()
            .any(|gid| self.lookup_group(gid).is_some_and(|set| set.contains_ip(ip)))
    }
}

/// Zero-allocation ASCII case-insensitive substring search (`needle_lower` must be lowercase ASCII).
#[inline]
pub fn contains_ascii_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    let nb = needle_lower.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    if nb.len() > hb.len() {
        return false;
    }
    let first = nb[0];
    let limit = hb.len() - nb.len();
    let mut i = 0;
    while i <= limit {
        if hb[i].to_ascii_lowercase() == first {
            let mut j = 1;
            while j < nb.len() && hb[i + j].to_ascii_lowercase() == nb[j] {
                j += 1;
            }
            if j == nb.len() {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Zero-allocation ASCII case-insensitive prefix check (`prefix_lower` must be lowercase ASCII).
#[inline]
pub fn starts_with_ascii_ignore_case(haystack: &str, prefix_lower: &str) -> bool {
    let pb = prefix_lower.as_bytes();
    let hb = haystack.as_bytes();
    if pb.len() > hb.len() {
        return false;
    }
    hb[..pb.len()].eq_ignore_ascii_case(pb)
}

/// Fast CIDR / exact IP matching (shared by L0 allowlist/denylist and trusted_proxies).
pub fn ip_matches_any_cidr(ip_str: &str, cidrs: &[String]) -> bool {
    let Ok(ip) = ip_str
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<IpAddr>()
    else {
        return false;
    };
    for entry in cidrs {
        let e = entry.trim();
        if let Some((net_str, prefix_str)) = e.split_once('/') {
            let Ok(net) = net_str
                .trim()
                .trim_matches(|c| c == '[' || c == ']')
                .parse::<IpAddr>()
            else {
                continue;
            };
            let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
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
        } else if let Ok(exact) = e.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            if ip == exact {
                return true;
            }
        }
    }
    false
}

/// Resolve client IP using a precompiled `IpCidrSet` Radix Trie (zero per-request CIDR parsing).
pub fn resolve_client_ip_with_set(
    peer_ip: &str,
    xff_header: Option<&str>,
    trusted_proxies: &IpCidrSet,
) -> String {
    if trusted_proxies.is_empty() || !trusted_proxies.contains_str(peer_ip) {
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
    for hop in hops.iter().rev() {
        if !trusted_proxies.contains_str(hop) {
            return (*hop).to_string();
        }
    }
    hops[0].to_string()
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
        if k.len() + v.len() > cfg.max_header_bytes {
            let kl = k.to_ascii_lowercase();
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
            let kl = k.to_ascii_lowercase();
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

        if k.eq_ignore_ascii_case("content-length") {
            content_lengths.push(v.trim());
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            transfer_encodings.push(v.trim());
        } else if k.eq_ignore_ascii_case("content-type") {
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
/// Fast-path: zero-alloc borrowed string slices and value skipping when no duplicate keys exist.
fn scan_json_duplicate_keys(json_str: &str) -> (Vec<String>, Vec<(String, String)>) {
    enum KeyScope<'a> {
        Small(Vec<Cow<'a, str>>),
        Large(HashSet<Cow<'a, str>>),
    }
    impl<'a> KeyScope<'a> {
        #[inline]
        fn insert(&mut self, key: Cow<'a, str>) -> bool {
            match self {
                KeyScope::Small(v) => {
                    if v.iter().any(|existing| existing == &key) {
                        return false;
                    }
                    if v.len() >= 16 {
                        let mut set: HashSet<Cow<'a, str>> = v.drain(..).collect();
                        let res = set.insert(key);
                        *self = KeyScope::Large(set);
                        res
                    } else {
                        v.push(key);
                        true
                    }
                }
                KeyScope::Large(s) => s.insert(key),
            }
        }
    }

    let bytes = json_str.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut stack: Vec<KeyScope<'_>> = Vec::with_capacity(4);
    let mut dup_keys = Vec::new();
    let mut extra_pairs = Vec::new();
    let mut expect_key_stack: Vec<bool> = Vec::with_capacity(4);

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                stack.push(KeyScope::Small(Vec::new()));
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
                let expecting_key = expect_key_stack.last().copied().unwrap_or(false);
                if !expecting_key {
                    // Fast-skip JSON string value with zero allocations
                    let Some(next_i) = skip_json_string(bytes, i) else {
                        break;
                    };
                    i = next_i;
                    continue;
                }
                let Some((s, next_i)) = read_json_string_cow(json_str, i) else {
                    break;
                };
                i = next_i;
                let mut k = i;
                while k < len && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < len && bytes[k] == b':' {
                    if let Some(scope) = stack.last_mut() {
                        if !scope.insert(s.clone()) && !dup_keys.iter().any(|d| d == s.as_ref()) {
                            dup_keys.push(s.into_owned());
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

#[inline]
fn skip_json_string(bytes: &[u8], start_quote: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = start_quote + 1;
    while i < len {
        match bytes[i] {
            b'"' => return Some(i + 1),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    None
}

fn read_json_string_cow(src: &str, start_quote: usize) -> Option<(Cow<'_, str>, usize)> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start_quote + 1;
    while i < len {
        match bytes[i] {
            b'"' => return Some((Cow::Borrowed(&src[start_quote + 1..i]), i + 1)),
            b'\\' => {
                let (owned, next_i) = read_json_string(src, start_quote)?;
                return Some((Cow::Owned(owned), next_i));
            }
            _ => i += 1,
        }
    }
    None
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
    let raw_lower_check =
        input.contains('%') && contains_ascii_ignore_case(input, "%ac%ed%00%05");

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
/// Defeats 8KB+ Base64 padding bypasses, unpadded Base64Flat, URL path segments, and double-Base64 wrapping.
pub fn extract_printable_base64(input: &str) -> Vec<String> {
    let mut results = Vec::new();
    if input.len() < 8 || input.len() > MAX_B64_TOKEN_LEN + 256 {
        return results;
    }

    // Skip benign binary image/font data URIs without allocating on non-data: strings
    if starts_with_ascii_ignore_case(input, "data:") {
        if starts_with_ascii_ignore_case(input, "data:image/png")
            || starts_with_ascii_ignore_case(input, "data:image/jpeg")
            || starts_with_ascii_ignore_case(input, "data:image/gif")
            || starts_with_ascii_ignore_case(input, "data:image/webp")
            || starts_with_ascii_ignore_case(input, "data:font/")
            || starts_with_ascii_ignore_case(input, "data:audio/")
            || starts_with_ascii_ignore_case(input, "data:video/")
        {
            return results;
        }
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
            if !lhs.is_empty() && rhs.len() >= 8 && !rhs.starts_with('=') {
                rhs
            } else {
                raw_tok
            }
        } else {
            raw_tok
        };
        let t_full = candidate_raw.trim().trim_start_matches('/');
        // Try full token first; if that fails and it looks like a URL path (`/prefix/BASE64`), also try the trailing path segment
        let mut candidates: [&str; 2] = [t_full, ""];
        let mut cand_count = 1usize;
        if let Some((_, last_seg)) = t_full.rsplit_once('/') {
            if last_seg.len() >= 8 {
                candidates[1] = last_seg;
                cand_count = 2;
            }
        }

        for &t in &candidates[..cand_count] {
            if t.len() < 8 || t.len() > MAX_B64_TOKEN_LEN {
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
                // For pure-alpha or short (<12 chars) unpadded Base64 (e.g. Base64Flat), require real
                // protocol/injection syntax characters in decoded output so English/camelCase words never FP.
                if (!has_digit_or_pad || t.len() < 12)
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
                break;
            }
        }
        if results.len() >= 8 {
            break;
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
            // Numeric entities: `&#...` (with or without trailing `;`, arbitrary leading zeros per WHATWG HTML5 §13.2.5.72)
            if i + 2 < len && bytes[i + 1] == b'#' {
                let is_hex = bytes[i + 2] == b'x' || bytes[i + 2] == b'X';
                let digits_start = if is_hex { i + 3 } else { i + 2 };
                let mut nz_start = digits_start;
                while nz_start < len && bytes[nz_start] == b'0' && (nz_start - digits_start) < 64 {
                    nz_start += 1;
                }
                let mut j = nz_start;
                while j < len
                    && (j - nz_start) < 8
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
                    let num_str = if j > nz_start { &input[nz_start..j] } else { "0" };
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
                    // Handle semicolon-less 2-hex-digit HTML symbol/whitespace immediately followed by hex-letter text (e.g. `&#x3ealert`, `&#x09ascript`)
                    if resolved.is_none() && !has_semi && is_hex && (j - nz_start) >= 2 {
                        if let Ok(code2) = u32::from_str_radix(&input[nz_start..nz_start + 2], 16) {
                            if matches!(
                                code2,
                                0x09 | 0x0A | 0x0D | 0x22 | 0x27 | 0x28 | 0x29 | 0x2F | 0x3A | 0x3B | 0x3C | 0x3D | 0x3E
                            ) {
                                if let Some(ch) = char::from_u32(code2) {
                                    resolved = Some((ch, nz_start + 2));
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

/// Fast zero-allocation detector for unescaped `&` HTML entities (`&#`, `&lt;`, `&gt;`, `&amp;`, `&equals;`, ...)
/// or VBScript/ASP string-concatenation (`"&"`, `%22&%22`) inside query/form strings that `split('&')` would break.
#[inline]
fn has_unsplit_amp_payload(s: &str) -> bool {
    if !s.contains('&') {
        return false;
    }
    s.contains("&#")
        || contains_ascii_ignore_case(s, "&%23")
        || contains_ascii_ignore_case(s, "&lt;")
        || contains_ascii_ignore_case(s, "&lt%3b")
        || contains_ascii_ignore_case(s, "&gt;")
        || contains_ascii_ignore_case(s, "&gt%3b")
        || contains_ascii_ignore_case(s, "&amp;")
        || contains_ascii_ignore_case(s, "&amp%3b")
        || contains_ascii_ignore_case(s, "&quot;")
        || contains_ascii_ignore_case(s, "&quot%3b")
        || contains_ascii_ignore_case(s, "&equals;")
        || contains_ascii_ignore_case(s, "&equals%3b")
        || contains_ascii_ignore_case(s, "&colon;")
        || contains_ascii_ignore_case(s, "&colon%3b")
        || contains_ascii_ignore_case(s, "&sol;")
        || contains_ascii_ignore_case(s, "&sol%3b")
        || contains_ascii_ignore_case(s, "&lpar;")
        || contains_ascii_ignore_case(s, "&lpar%3b")
        || contains_ascii_ignore_case(s, "&rpar;")
        || contains_ascii_ignore_case(s, "&rpar%3b")
        || s.contains("\"&\"")
        || contains_ascii_ignore_case(s, "%22&%22")
        || contains_ascii_ignore_case(s, "%22&")
        || contains_ascii_ignore_case(s, "&%22")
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
        if req.path.contains("..;")
            || req.path.contains('\\')
            || contains_ascii_ignore_case(&req.path, "%2e%2e")
            || contains_ascii_ignore_case(&req.path, "%252e")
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
        let may_have_hpp = req.query.contains('&');
        let mut hpp_refs: Vec<(String, usize)> = Vec::new();
        let mut has_dup_query_key = false;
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
            let has_framework_key = contains_ascii_ignore_case(&norm_k.normalized, "class.module")
                || contains_ascii_ignore_case(&norm_k.normalized, "class.classloader")
                || contains_ascii_ignore_case(&norm_k.normalized, "#post_render")
                || contains_ascii_ignore_case(&norm_k.normalized, "#pre_render")
                || contains_ascii_ignore_case(&norm_k.normalized, "#lazy_builder")
                || contains_ascii_ignore_case(&norm_k.normalized, "#access_callback");
            let key_benign =
                has_eq && !has_framework_key && is_benign_field_key(&norm_k.normalized, true);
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
                let field_idx = fields.len();
                fields.push(ExtractedField {
                    location: loc,
                    kind: FieldKind::QueryVal,
                    value: norm_v,
                    decode_depth: 0,
                    decode_chain: vec!["query"],
                    parsed_into_children: false,
                });
                if may_have_hpp {
                    let key_owned = if norm_k.normalized.bytes().any(|b| b.is_ascii_uppercase()) {
                        norm_k.normalized.to_ascii_lowercase()
                    } else {
                        norm_k.normalized
                    };
                    if !has_dup_query_key && hpp_refs.iter().any(|(prev, _)| prev == &key_owned) {
                        has_dup_query_key = true;
                    }
                    hpp_refs.push((key_owned, field_idx));
                }
            }
        }

        if has_dup_query_key {
            let mut hpp_groups: HashMap<String, Vec<String>> = HashMap::new();
            for (key, fidx) in hpp_refs {
                hpp_groups
                    .entry(key)
                    .or_default()
                    .push(fields[fidx].value.normalized.clone());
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

        // Preserve unescaped `&` HTML entities (`&lt;`, `&#x41`, `&equals;`) or VBScript `"&"` concat
        // that `query.split('&')` would otherwise shatter across separate parameter fragments.
        if may_have_hpp && req.query.len() <= MAX_HPP_JOIN_BYTES && has_unsplit_amp_payload(&req.query) {
            let raw_val = req.query.split_once('=').map(|(_, v)| v).unwrap_or(&req.query);
            fields.push(ExtractedField {
                location: "query.raw_unsplit".into(),
                kind: FieldKind::QueryVal,
                value: normalize_value(raw_val, true),
                decode_depth: 0,
                decode_chain: vec!["query", "raw_unsplit"],
                parsed_into_children: false,
            });
        }
    }

    // 3. Full HTTP Header & Cookie Extraction (positive RFC fast-skip only; all other headers inspected)
    let mut cookie_count = 0usize;
    for (raw_k, raw_v) in &req.headers {
        if raw_v.is_empty() {
            continue;
        }
        let kl: Cow<'_, str> = if raw_k.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(raw_k.to_ascii_lowercase())
        } else {
            Cow::Borrowed(raw_k.as_str())
        };
        if kl.as_ref() == "cookie" {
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
            if let Some((ref_base, rq)) = raw_v.split_once('?') {
                let ref_trimmed = ref_base.trim_end_matches('/');
                let is_search_ref = ref_trimmed.ends_with("/search")
                    || ref_trimmed.ends_with("/s")
                    || ref_trimmed.ends_with("/query")
                    || contains_ascii_ignore_case(ref_base, "duckduckgo.com");
                let has_xss_or_tpl = contains_ascii_ignore_case(rq, "%3c")
                    || rq.contains('<')
                    || rq.contains("{{")
                    || rq.contains("${");
                if !rq.is_empty()
                    && rq.contains('+')
                    && (!is_search_ref || has_xss_or_tpl)
                    && (has_xss_or_tpl
                        || rq
                            .bytes()
                            .any(|b| matches!(b, b'%' | b'\'' | b'"' | b'(' | b'$' | b'{')))
                {
                    fields.push(ExtractedField {
                        location: "header.referer.query".into(),
                        kind: FieldKind::HeaderReferer,
                        value: normalize_value(rq, true),
                        decode_depth: 0,
                        decode_chain: vec!["header", "referer_query"],
                        parsed_into_children: false,
                    });
                }
            }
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
            kl.as_ref(),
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
            if body_str.len() <= MAX_HPP_JOIN_BYTES && has_unsplit_amp_payload(&body_str) {
                let raw_val = body_str.split_once('=').map(|(_, v)| v).unwrap_or(&body_str);
                fields.push(ExtractedField {
                    location: "form.raw_unsplit".into(),
                    kind: FieldKind::FormField,
                    value: normalize_value(raw_val, true),
                    decode_depth: 0,
                    decode_chain: vec!["form", "raw_unsplit"],
                    parsed_into_children: false,
                });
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
    // PDF documents have ASCII headers & xref trailers around compressed FlateDecode streams in the middle.
    let head_check = &bytes[..bytes.len().min(64)];
    if bytes.len() > 256 && head_check.windows(5).any(|w| w == b"%PDF-") {
        return true;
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

pub(crate) fn looks_actually_binary_str(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let is_bin_cp = |ch: char| -> bool {
        let cp = ch as u32;
        ch == '\u{FFFD}'
            || cp < 0x09
            || (cp > 0x0D && cp < 0x20)
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
    };
    let mut bad = 0usize;
    let mut sampled = 0usize;
    for ch in s.chars().take(1024) {
        sampled += 1;
        if is_bin_cp(ch) {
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
            if is_bin_cp(ch) {
                bad += 1;
            }
        }
    }
    (bad * 100 / sampled.max(1)) > 12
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
            16
        };
        if run.len() < min_len {
            continue;
        }
        // For coincidental interior runs inside large binary media (JPEG/PNG/PDF),
        // require at least one 4-char alphanumeric word so random compressed entropy bytes don't flood the budget.
        if !(at_boundary || has_structural_syntax || padded_before || padded_after) {
            let mut max_alnum = 0usize;
            let mut cur_alnum = 0usize;
            for &b in run.as_bytes() {
                if b.is_ascii_alphanumeric() {
                    cur_alnum += 1;
                    if cur_alnum > max_alnum {
                        max_alnum = cur_alnum;
                        if max_alnum >= 4 {
                            break;
                        }
                    }
                } else {
                    cur_alnum = 0;
                }
            }
            if max_alnum < 4 {
                continue;
            }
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

    let looks_like_json_container = |s: &str| -> bool {
        let t = s.trim();
        let t = t.strip_prefix('?').unwrap_or(t).trim();
        t.len() >= 2
            && ((t.starts_with('{') && t.ends_with('}'))
                || (t.starts_with('[') && t.ends_with(']')))
    };

    'dag: while let Some(idx) = queue.pop_front() {
        let depth = fields[idx].decode_depth;
        if depth >= MAX_DAG_DEPTH {
            continue;
        }

        // Zero-allocation fast-skip for the 99.9% of fields that produce no DAG children!
        let (maybe_json, has_null, has_hidden, has_b64) = {
            let f = &fields[idx];
            let mj = !f.parsed_into_children
                && (looks_like_json_container(&f.value.raw)
                    || looks_like_json_container(&f.value.normalized));
            let hn = f.value.had_null_byte
                && !f.parsed_into_children
                && !f.decode_chain.ends_with(&["null_ws"]);
            let hh = !f.value.hidden_unicode_tags.is_empty();
            let hb = !f.value.decoded_base64_segments.is_empty();
            (mj, hn, hh, hb)
        };
        if !maybe_json && !has_null && !has_hidden && !has_b64 {
            continue;
        }

        let loc = fields[idx].location.clone();
        let chain = fields[idx].decode_chain.clone();
        let raw_text = if maybe_json || has_null {
            fields[idx].value.raw.clone()
        } else {
            String::new()
        };
        let norm_text = if maybe_json || has_null {
            fields[idx].value.normalized.clone()
        } else {
            String::new()
        };
        let b64_segs = if has_b64 {
            fields[idx].value.decoded_base64_segments.clone()
        } else {
            Vec::new()
        };
        let hidden_tags = if has_hidden {
            fields[idx].value.hidden_unicode_tags.clone()
        } else {
            String::new()
        };
        let had_null = has_null;

        // A. Embedded JSON inside any string field (try raw BEFORE \u0022 unescaping, then normalized!)
        if maybe_json {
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
                let remaining_dag = MAX_DAG_NEW_FIELDS.saturating_sub(budget.dag_added_fields);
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

    #[test]
    fn test_ip_cidr_radix_trie_v4_v6_parity_and_compiled_index() {
        let mut cidrs = vec![
            "10.0.0.0/8".to_string(),
            "192.168.10.0/24".to_string(),
            "203.0.113.42".to_string(),
            "198.51.100.128/25".to_string(),
            "2001:db8:abcd::/48".to_string(),
            "::1/128".to_string(),
            "fe80::/10".to_string(),
            "not-a-cidr".to_string(),
            "# comment".to_string(),
        ];
        // Add 2,000 synthetic threat-feed CIDRs to test scale & parity
        for i in 0..2000u32 {
            cidrs.push(format!("172.{}.{}.0/24", 16 + (i / 256) % 16, i % 256));
        }

        let trie = IpCidrSet::from_cidrs(&cidrs);
        let probes = [
            "10.255.0.1",
            "11.0.0.1",
            "192.168.10.1",
            "192.168.11.1",
            "203.0.113.42",
            "203.0.113.43",
            "198.51.100.127",
            "198.51.100.128",
            "198.51.100.255",
            "172.16.0.99",
            "172.23.207.42",
            "172.31.255.1",
            "::1",
            "[::1]",
            "2001:db8:abcd:1234::1",
            "2001:db8:abce::1",
            "fe80::1",
            "fec0::1",
            "invalid",
        ];
        for p in probes {
            assert_eq!(
                trie.contains_str(p),
                ip_matches_any_cidr(p, &cidrs),
                "Radix Trie mismatch for probe `{p}`"
            );
        }

        // `/0` matches all of its family and not the other family
        let all_v4 = IpCidrSet::from_cidrs(&["0.0.0.0/0"]);
        assert!(all_v4.contains_str("1.2.3.4"));
        assert!(!all_v4.contains_str("2001:db8::1"));

        let all_v6 = IpCidrSet::from_cidrs(&["::/0"]);
        assert!(all_v6.contains_str("2001:db8::1"));
        assert!(!all_v6.contains_str("1.2.3.4"));

        // CompiledIpIndex tracks direct config edits & resolves trusted proxies via trie
        let mut cfg = AppConfig::default();
        cfg.server.trusted_proxies = vec!["127.0.0.1/32".into(), "10.0.0.0/8".into()];
        cfg.server.ip_denylist = vec!["203.0.113.0/24".into()];
        cfg.ip_groups.push(crate::config::IpFeedGroup {
            id: "grp-bad".into(),
            name: "ThreatFeed".into(),
            list_type: "deny".into(),
            source_url: None,
            enabled: true,
            updated_at: "2026-01-01T00:00:00Z".into(),
            comment: String::new(),
            cidrs: vec!["198.51.100.0/24".into()],
        });
        let idx = CompiledIpIndex::from_config(&cfg);
        assert!(idx.matches_config(&cfg));
        assert!(idx.denylist.contains_str("203.0.113.9"));
        assert!(idx.denylist.contains_str("198.51.100.77"));
        assert!(idx.matches_group("198.51.100.77", "grp-bad"));
        assert!(idx.matches_group("198.51.100.77", "threatfeed"));
        assert_eq!(
            resolve_client_ip_with_set("127.0.0.1", Some("1.2.3.4, 10.0.0.2"), &idx.trusted_proxies),
            "1.2.3.4"
        );

        // Mutating trusted_proxies directly invalidates signature immediately
        cfg.server.trusted_proxies.clear();
        assert!(!idx.matches_config(&cfg));
    }

    #[test]
    fn test_base64flat_whatwg_entities_and_unsplit_amp_preservation() {
        // Short unpadded Base64Flat (`\r\nQUIT\r\n` -> 11 chars without `=`)
        let short_b64 = extract_printable_base64("DQpRVUlUDQo");
        assert!(
            short_b64.iter().any(|s| s.contains("QUIT")),
            "Short unpadded Base64Flat must decode"
        );
        // Short normal camelCase word must NOT decode as Base64
        assert!(extract_printable_base64("helloWorld").is_empty());

        // Base64 embedded in trailing URL path segment
        let path_b64 = extract_printable_base64("/api/v1/PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg");
        assert!(
            path_b64.iter().any(|s| s.contains("<script>")),
            "Trailing URL path Base64Flat must decode"
        );

        // WHATWG HTML5 numeric entities with >10 leading zeros
        let norm_zeros = normalize_value("&#0000000000106;&#x000000000061;", false);
        assert_eq!(norm_zeros.normalized, "ja");

        // Unescaped `&` HTML entity preserved across query splitting
        let req = RequestContext {
            request_id: "t1".into(),
            client_ip: "127.0.0.1".into(),
            method: "GET".into(),
            raw_uri: "/search?q=&lt;svg%2Fonload&equals;alert(1)&gt;".into(),
            path: "/search".into(),
            query: "q=&lt;svg%2Fonload&equals;alert(1)&gt;".into(),
            version: "HTTP/1.1".into(),
            headers: vec![],
            header_map: HashMap::new(),
            body: vec![],
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        };
        let ext = extract_fields(&req);
        assert!(
            ext.fields
                .iter()
                .any(|f| f.location == "query.raw_unsplit" && f.value.normalized.contains("<svg/onload=alert(1)>")),
            "Unescaped & HTML entity in query must be preserved cleanly"
        );
    }
}
