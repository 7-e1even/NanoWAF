//! SafeLine-parity edge protection gates implemented natively in pure Rust:
//! 1. Interactive CAPTCHA / Proof-of-Work Challenge (`/_nanowaf/challenge`)
//! 2. Site Identity Authentication Gateway (`/_nanowaf/auth/login`)
//! 3. HTML / JS Dynamic Protection (runtime randomized obfuscation & anti-scraper shield)
//! 4. Fine-Grained CC Rate Limiter (site & path sliding-window with Challenge/Block/Tarpit/Ban)
//! 5. Modern HTML Block & Rate-Limit Pages for browser clients

use crate::config::{
    bytes_to_hex, constant_time_eq, path_matches_prefix, verify_password, CcAction, CcRule,
    CustomErrorPagesConfig, IpFeedGroup, RouteConfig, SiteAuthConfig, SiteCaptchaConfig,
    SiteDynamicConfig,
};
use crate::normalize::{ip_matches_any_cidr, CompiledIpIndex};
use crate::proxy::vip::render_custom_html_template;
use base64::Engine;
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CAPTCHA_COOKIE_NAME: &str = "nanowaf_cap";
pub const SITE_AUTH_COOKIE_NAME: &str = "nanowaf_site_auth";
pub const CHALLENGE_VERIFY_PATH: &str = "/_nanowaf/challenge/verify";
pub const SITE_AUTH_LOGIN_PATH: &str = "/_nanowaf/auth/login";
pub const SITE_AUTH_LOGOUT_PATH: &str = "/_nanowaf/auth/logout";

pub fn derive_edge_signing_secret(env_secret: Option<&str>) -> [u8; 32] {
    let mut h = Sha256::new();
    if let Some(secret) = env_secret.map(str::trim).filter(|s| !s.is_empty()) {
        h.update(b"nanowaf-edge-gates:");
        h.update(secret.as_bytes());
    } else {
        let mut rng_bytes = [0u8; 32];
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rng_bytes).is_ok()
        {
            h.update(b"nanowaf-edge-gates-rand:");
            h.update(rng_bytes);
        } else {
            h.update(uuid::Uuid::new_v4().as_bytes());
            h.update(uuid::Uuid::new_v4().as_bytes());
        }
    }
    h.finalize().into()
}

fn signing_secret() -> &'static [u8; 32] {
    static SECRET: OnceLock<[u8; 32]> = OnceLock::new();
    SECRET.get_or_init(|| {
        let env_secret = std::env::var("NANOWAF_SIGNING_SECRET").ok();
        derive_edge_signing_secret(env_secret.as_deref())
    })
}

pub fn hmac_sha256_hex(msg: &str) -> String {
    let secret = signing_secret();
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= secret[i];
        opad[i] ^= secret[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    bytes_to_hex(&outer.finalize())
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn extract_cookie<'a>(cookie_header: Option<&'a str>, name: &str) -> Option<&'a str> {
    let hdr = cookie_header?;
    for part in hdr.split(';') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 1. Interactive CAPTCHA / SHA-256 Proof-of-Work Challenge
// ---------------------------------------------------------------------------

pub fn captcha_applies_to_path(cfg: &SiteCaptchaConfig, path: &str) -> bool {
    if !cfg.enabled {
        return false;
    }
    if cfg.paths.is_empty() {
        return true;
    }
    cfg.paths.iter().any(|p| path_matches_prefix(path, p))
}

fn consumed_tickets() -> &'static DashMap<String, Instant> {
    static CONSUMED: OnceLock<DashMap<String, Instant>> = OnceLock::new();
    CONSUMED.get_or_init(DashMap::new)
}

pub fn normalize_challenge_mode(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "slide" => "slide",
        "strict" => "strict",
        _ => "pow",
    }
}

pub fn issue_captcha_cookie(site_id: &str, client_ip: &str, ua: &str, ttl_secs: u64) -> String {
    issue_captcha_cookie_with_mode(site_id, "pow", client_ip, ua, ttl_secs)
}

pub fn issue_captcha_cookie_with_mode(
    site_id: &str,
    mode: &str,
    client_ip: &str,
    ua: &str,
    ttl_secs: u64,
) -> String {
    let exp = now_unix_secs() + ttl_secs.max(60);
    let ua_hash = &hmac_sha256_hex(ua)[..12];
    let norm = normalize_challenge_mode(mode);
    let payload = format!("{site_id}|{client_ip}|{ua_hash}|{exp}|{norm}");
    let mac = &hmac_sha256_hex(&format!("cap:{payload}"))[..32];
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    format!("{encoded}.{mac}")
}

pub fn has_valid_captcha_cookie(
    cookie_header: Option<&str>,
    site_id: &str,
    client_ip: &str,
    ua: &str,
) -> bool {
    has_valid_captcha_cookie_for_mode(cookie_header, site_id, "pow", client_ip, ua)
}

pub fn has_valid_captcha_cookie_for_mode(
    cookie_header: Option<&str>,
    site_id: &str,
    required_mode: &str,
    client_ip: &str,
    ua: &str,
) -> bool {
    let Some(raw) = extract_cookie(cookie_header, CAPTCHA_COOKIE_NAME) else {
        return false;
    };
    let Some((b64, mac)) = raw.split_once('.') else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64) else {
        return false;
    };
    let Ok(payload) = String::from_utf8(bytes) else {
        return false;
    };
    let expected_mac = &hmac_sha256_hex(&format!("cap:{payload}"))[..32];
    if !constant_time_eq(mac.as_bytes(), expected_mac.as_bytes()) {
        return false;
    }
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 4 && parts.len() != 5 {
        return false;
    }
    let Ok(exp) = parts[3].parse::<u64>() else {
        return false;
    };
    if now_unix_secs() > exp {
        return false;
    }
    let ua_hash = &hmac_sha256_hex(ua)[..12];
    if parts[0] != site_id || parts[1] != client_ip || parts[2] != ua_hash {
        return false;
    }
    let tok_mode = parts.get(4).copied().unwrap_or("pow");
    let rank = |m: &str| match normalize_challenge_mode(m) {
        "strict" => 3u8,
        "slide" => 2u8,
        _ => 1u8,
    };
    rank(tok_mode) >= rank(required_mode)
}

pub fn issue_challenge_ticket(site_id: &str, client_ip: &str, difficulty: u8) -> (String, String) {
    issue_challenge_ticket_with_mode(site_id, "pow", client_ip, difficulty)
}

pub fn issue_challenge_ticket_with_mode(
    site_id: &str,
    mode: &str,
    client_ip: &str,
    difficulty: u8,
) -> (String, String) {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let ts = now_unix_secs();
    let norm = normalize_challenge_mode(mode);
    let diff = if norm == "strict" {
        difficulty.clamp(12, 20)
    } else {
        difficulty.clamp(6, 20)
    };
    let data = format!("{nonce}|{site_id}|{client_ip}|{diff}|{ts}|{norm}");
    let sig = &hmac_sha256_hex(&format!("chal:{data}"))[..32];
    let ticket = format!(
        "{}.{sig}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data.as_bytes())
    );
    (nonce, ticket)
}

pub fn verify_challenge_solution(
    ticket: &str,
    solution: &str,
    site_id: &str,
    client_ip: &str,
) -> Result<(), &'static str> {
    verify_challenge_solution_with_mode(ticket, solution, site_id, client_ip).map(|_| ())
}

pub fn check_challenge_solution_with_mode(
    ticket: &str,
    solution: &str,
    site_id: &str,
    client_ip: &str,
) -> Result<(&'static str, String), &'static str> {
    let (b64, sig) = ticket.split_once('.').ok_or("malformed_ticket")?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| "bad_ticket_encoding")?;
    let data = String::from_utf8(bytes).map_err(|_| "bad_ticket_utf8")?;
    let expected = &hmac_sha256_hex(&format!("chal:{data}"))[..32];
    if !constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
        return Err("invalid_ticket_signature");
    }
    let parts: Vec<&str> = data.split('|').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return Err("invalid_ticket_fields");
    }
    let (nonce, t_site, t_ip) = (parts[0], parts[1], parts[2]);
    let diff: u8 = parts[3].parse().map_err(|_| "bad_difficulty")?;
    let ts: u64 = parts[4].parse().map_err(|_| "bad_timestamp")?;
    let mode = normalize_challenge_mode(parts.get(5).copied().unwrap_or("pow"));

    if now_unix_secs().saturating_sub(ts) > 300 {
        return Err("challenge_expired");
    }
    if t_site != site_id || t_ip != client_ip {
        return Err("client_mismatch");
    }

    let mut h = Sha256::new();
    h.update(nonce.as_bytes());
    h.update(b":");
    h.update(solution.as_bytes());
    let digest = h.finalize();
    if !has_leading_zero_bits(&digest, diff) {
        return Err("invalid_pow_solution");
    }

    if consumed_tickets().contains_key(nonce) {
        return Err("ticket_replayed");
    }

    Ok((mode, nonce.to_string()))
}

/// Atomically mark a verified challenge nonce as redeemed (single-use anti-replay).
pub fn consume_challenge_nonce(nonce: &str) -> bool {
    let store = consumed_tickets();
    let now = Instant::now();
    if store.len() > 20_000 {
        store.retain(|_, seen| now.duration_since(*seen) < Duration::from_secs(360));
        if store.len() > 20_000 {
            let excess = store.len() - 16_000;
            let to_drop: Vec<String> = store
                .iter()
                .take(excess)
                .map(|e| e.key().clone())
                .collect();
            for k in to_drop {
                store.remove(&k);
            }
        }
    }
    store.insert(nonce.to_string(), now).is_none()
}

pub fn verify_challenge_solution_with_mode(
    ticket: &str,
    solution: &str,
    site_id: &str,
    client_ip: &str,
) -> Result<&'static str, &'static str> {
    let (mode, nonce) = check_challenge_solution_with_mode(ticket, solution, site_id, client_ip)?;
    if !consume_challenge_nonce(&nonce) {
        return Err("ticket_replayed");
    }
    Ok(mode)
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ChallengeTelemetry {
    pub webdriver: bool,
    pub automation_flags: u32,
    pub headless_viewport: bool,
    pub screen_zero: bool,
    pub chrome_incoherent: bool,
    pub languages_empty: bool,
    pub trusted_click: Option<bool>,
    pub pointer_events: u32,
    pub click_coords_nonzero: bool,
    pub dwell_ms: u64,
    pub solve_ms: u64,
    pub plugins_count: u32,
    pub slide_duration_ms: u64,
    pub slide_track_len: u32,
    pub slide_distance: i32,
    pub slide_points: Vec<[i64; 3]>,
}

/// Evaluate slider drag trajectory for `"slide"` / `"strict"` anti-bot challenge modes.
pub fn evaluate_slide_telemetry(tel: &ChallengeTelemetry) -> Result<(), &'static str> {
    if tel.trusted_click == Some(false) {
        return Err("untrusted_synthetic_slide");
    }
    if tel.slide_duration_ms < 100 || tel.slide_duration_ms > 30_000 {
        return Err("abnormal_slide_duration");
    }
    if tel.slide_track_len >= 60 {
        let min_dist = ((tel.slide_track_len as f64) * 0.72) as i32;
        if tel.slide_distance < min_dist {
            return Err("incomplete_slide_distance");
        }
    }
    if tel.slide_points.len() < 4 {
        return Err("insufficient_trajectory_samples");
    }
    let first_x = tel.slide_points.first().map(|p| p[0]).unwrap_or(0);
    let last_x = tel.slide_points.last().map(|p| p[0]).unwrap_or(0);
    if last_x - first_x < 40 {
        return Err("trajectory_range_too_small");
    }
    let mut dxs = Vec::with_capacity(tel.slide_points.len());
    let mut dts = Vec::with_capacity(tel.slide_points.len());
    for w in tel.slide_points.windows(2) {
        dxs.push(w[1][0] - w[0][0]);
        dts.push((w[1][2] - w[0][2]).max(1));
    }
    if dxs.len() >= 5
        && dxs.windows(2).all(|w| w[0] == w[1])
        && dts.windows(2).all(|w| w[0] == w[1])
    {
        return Err("robotic_constant_velocity");
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct TelemetryVerdict {
    pub suspicious: bool,
    pub risk_score: u32,
    pub reasons: Vec<&'static str>,
}

/// Evaluate browser anti-automation telemetry submitted with a PoW challenge.
/// Catches headless browsers, Playwright/Puppeteer/Selenium/CDP runtimes, and synthetic `.click()` solvers
/// while remaining accessible for legitimate human keyboard/mouse/touch users.
pub fn evaluate_challenge_telemetry(
    tel: &ChallengeTelemetry,
    user_agent: &str,
) -> TelemetryVerdict {
    let mut score = 0u32;
    let mut reasons = Vec::new();

    if tel.webdriver {
        score = score.saturating_add(65);
        reasons.push("navigator_webdriver");
    }
    if tel.automation_flags > 0 {
        score = score.saturating_add(65);
        reasons.push("automation_runtime_markers");
    }
    if tel.headless_viewport || tel.screen_zero {
        score = score.saturating_add(55);
        reasons.push("headless_zero_viewport");
    }
    if tel.trusted_click == Some(false) {
        score = score.saturating_add(60);
        reasons.push("untrusted_synthetic_click");
    }
    let ua_l = user_agent.to_ascii_lowercase();
    if tel.chrome_incoherent
        && ua_l.contains("chrome/")
        && !ua_l.contains("crios/")
        && !ua_l.contains("edg/")
        && !ua_l.contains("opr/")
    {
        score = score.saturating_add(35);
        reasons.push("chrome_runtime_incoherent");
    }
    if tel.languages_empty {
        score = score.saturating_add(25);
        reasons.push("empty_navigator_languages");
    }
    if tel.dwell_ms < 40 && tel.pointer_events == 0 && !tel.click_coords_nonzero {
        score = score.saturating_add(35);
        reasons.push("instant_nonhuman_click");
    }

    TelemetryVerdict {
        suspicious: score >= 50,
        risk_score: score.min(100),
        reasons,
    }
}

pub fn has_leading_zero_bits(hash: &[u8], bits: u8) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;
    if full_bytes > hash.len() {
        return false;
    }
    for &b in &hash[..full_bytes] {
        if b != 0 {
            return false;
        }
    }
    if rem_bits > 0 && full_bytes < hash.len() {
        let mask = 0xffu8 << (8 - rem_bits);
        if (hash[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

const BRAND_LOGO_SVG: &str = include_str!("../../assets/logo.svg");

/// Strictly validate and normalize a post-challenge / post-login redirect target to a safe
/// same-origin origin-form URI (`/...`, never `//...`, no backslashes, no control chars,
/// no fragments, no malformed `%XX` escapes, and no percent-encoded CR/LF/NUL/backslash).
/// Falls back to `"/"` on any ambiguous or dangerous input (inspired by `ngx_waf` redirect hardening).
pub fn normalize_safe_redirect_uri(raw: &str) -> String {
    if raw.is_empty() || raw.len() > 4096 {
        return "/".to_string();
    }
    let bytes = raw.as_bytes();
    if bytes[0] != b'/' || bytes.get(1) == Some(&b'/') {
        return "/".to_string();
    }
    if bytes
        .iter()
        .any(|&b| b < 0x20 || b == 0x7f || b == b'\\' || b == b'#')
    {
        return "/".to_string();
    }
    // Validate every `%XX` escape strictly and reject encoded NUL/CR/LF or backslash.
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return "/".to_string();
            }
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap_or(0) as u8;
            let decoded = (hi << 4) | lo;
            if decoded == 0x00 || decoded == 0x0a || decoded == 0x0d || decoded == b'\\' {
                return "/".to_string();
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    // Reject encoded scheme-relative trickery like `/%2fevil.com` in the leading path segment
    let path_part = raw.split('?').next().unwrap_or(raw);
    if path_part.len() >= 4 && path_part[1..4].eq_ignore_ascii_case("%2f") {
        return "/".to_string();
    }
    let Ok(uri) = raw.parse::<http::Uri>() else {
        return "/".to_string();
    };
    if uri.scheme().is_some()
        || uri.authority().is_some()
        || !uri.path().starts_with('/')
        || uri.path().starts_with("//")
    {
        return "/".to_string();
    }
    raw.to_string()
}

/// Serialize a string as a safe inline `<script>` JavaScript double-quoted string literal.
/// Immune to JS string breakout (`"`, `\`, `\r`, `\n`, U+2028/U+2029) and `</script>` breakout.
pub fn js_string_literal(s: &str) -> String {
    let json = serde_json::to_string(s).unwrap_or_else(|_| "\"/\"".to_string());
    let mut out = String::with_capacity(json.len() + 8);
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\'' => out.push_str("\\u0027"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn build_captcha_page_with_mode(
    site_id: &str,
    site_name: &str,
    mode: &str,
    client_ip: &str,
    difficulty: u8,
    redirect_uri: &str,
) -> String {
    let norm = normalize_challenge_mode(mode);
    if norm == "pow" {
        return build_captcha_page(site_id, site_name, client_ip, difficulty, redirect_uri);
    }
    let diff = if norm == "strict" {
        difficulty.clamp(12, 20)
    } else {
        difficulty.clamp(6, 20)
    };
    let (nonce, ticket) = issue_challenge_ticket_with_mode(site_id, norm, client_ip, diff);
    let safe_site = html_escape(site_name);
    let js_redirect = js_string_literal(&normalize_safe_redirect_uri(redirect_uri));
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Human Verification · {safe_site}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fafafa;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
  .card{{width:100%;max-width:420px;background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:32px;text-align:center}}
  .shield{{width:64px;height:64px;margin:0 auto 16px;display:flex;align-items:center;justify-content:center}}
  .shield svg{{width:64px;height:64px}}
  h1{{font-size:20px;font-weight:600;margin:0 0 8px}}
  p{{font-size:13px;color:#71717a;margin:0 0 24px;line-height:1.5}}
  .track{{position:relative;height:44px;border-radius:8px;background:#f4f4f5;border:1px solid #d4d4d8;overflow:hidden;user-select:none;touch-action:none}}
  .fill{{position:absolute;left:0;top:0;bottom:0;width:0;background:#18181b;transition:width .05s}}
  .label{{position:relative;z-index:1;line-height:42px;font-size:13px;font-weight:500;color:#27272a;pointer-events:none}}
  .thumb{{position:absolute;left:2px;top:2px;width:40px;height:38px;border-radius:6px;background:#09090b;color:#fff;display:flex;align-items:center;justify-content:center;cursor:grab;z-index:2;font-weight:700}}
  .meta{{margin-top:20px;font-size:11px;color:#a1a1aa}}
</style>
</head>
<body>
<div class="card">
  <div class="shield">{BRAND_LOGO_SVG}</div>
  <h1>Human Verification</h1>
  <p>Protecting <b>{safe_site}</b>. Drag the slider to the right to verify your browser.</p>
  <div class="track" id="track"><div class="fill" id="fill"></div><div class="label" id="status">Slide right to verify</div><div class="thumb" id="thumb">&rarr;</div></div>
  <div class="meta">Protected by NanoWAF • Anti-Bot ({norm})</div>
</div>
<script>
const NONCE = "{nonce}";
const TICKET = "{ticket}";
const DIFF = {diff};
const REDIRECT = {js_redirect};
const LOADED_AT = performance.now();
function sha256(ascii) {{
  function rr(v, a) {{ return (v >>> a) | (v << (32 - a)); }}
  const maxW = Math.pow(2, 32); let i, j, res = []; const w = [], bitLen = ascii.length * 8;
  const h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const k = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  ascii += '\x80'; while (ascii.length % 64 - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {{ j = ascii.charCodeAt(i); w[i >> 2] |= j << ((3 - i) % 4) * 8; }}
  w[w.length] = (bitLen / maxW) | 0; w[w.length] = bitLen;
  for (j = 0; j < w.length;) {{
    const blk = w.slice(j, j += 16), old = h.slice(0);
    for (i = 0; i < 64; i++) {{
      const w15 = blk[i - 15], w2 = blk[i - 2], a = h[0], e = h[4];
      const t1 = h[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & h[5]) ^ ((~e) & h[6])) + k[i] + (blk[i] = (i < 16) ? blk[i] : (blk[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + blk[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
      const t2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & h[1]) ^ (a & h[2]) ^ (h[1] & h[2]));
      h.unshift((t1 + t2) | 0); h[4] = (h[4] + t1) | 0; h.pop();
    }}
    for (i = 0; i < 8; i++) h[i] = (h[i] + old[i]) | 0;
  }}
  for (i = 0; i < 8; i++) for (j = 3; j >= 0; j--) res.push((h[i] >> (j * 8)) & 255);
  return res;
}}
function checkBits(b, bits) {{
  const f = Math.floor(bits / 8), r = bits % 8;
  for (let i = 0; i < f; i++) if (b[i] !== 0) return false;
  return r === 0 || ((b[f] & ((0xff << (8 - r)) & 0xff)) === 0);
}}
(function() {{
  const thumb = document.getElementById('thumb'), track = document.getElementById('track'), fill = document.getElementById('fill'), status = document.getElementById('status');
  let down = false, sx = 0, st = 0, trusted = false, pts = [];
  const maxX = () => Math.max(80, track.clientWidth - 44);
  thumb.addEventListener('pointerdown', (e) => {{
    down = true; sx = e.clientX; st = Date.now(); trusted = Boolean(e.isTrusted);
    pts = [[0, Math.round(e.clientY), 0]]; thumb.setPointerCapture(e.pointerId);
  }});
  thumb.addEventListener('pointermove', (e) => {{
    if (!down) return;
    const dx = Math.max(0, Math.min(maxX(), Math.round(e.clientX - sx)));
    thumb.style.left = (dx + 2) + 'px'; fill.style.width = (dx + 22) + 'px';
    if (pts.length < 120) pts.push([dx, Math.round(e.clientY), Date.now() - st]);
  }});
  const finish = async (e) => {{
    if (!down) return; down = false;
    const dx = Math.max(0, Math.min(maxX(), Math.round(e.clientX - sx)));
    const span = maxX();
    if (dx < span * 0.8) {{ thumb.style.left = '2px'; fill.style.width = '0px'; return; }}
    status.textContent = 'Verifying...';
    const t0 = performance.now(); let sol = 0;
    while (!checkBits(sha256(NONCE + ':' + sol), DIFF)) {{ sol++; if (sol % 2000 === 0) await new Promise(r => setTimeout(r, 0)); }}
    const solveMs = Math.round(performance.now() - t0);
    const telemetry = {{
      webdriver: Boolean(navigator.webdriver), automation_flags: 0,
      headless_viewport: window.outerWidth === 0 && window.outerHeight === 0,
      screen_zero: !window.screen || window.screen.width === 0,
      chrome_incoherent: false, languages_empty: !navigator.languages || navigator.languages.length === 0,
      trusted_click: trusted && Boolean(e.isTrusted), pointer_events: pts.length, click_coords_nonzero: true,
      dwell_ms: Math.max(0, Math.round(performance.now() - LOADED_AT - solveMs)), solve_ms: solveMs,
      plugins_count: navigator.plugins ? navigator.plugins.length : 0,
      slide_duration_ms: Date.now() - st, slide_track_len: span, slide_distance: dx, slide_points: pts
    }};
    const resp = await fetch('{CHALLENGE_VERIFY_PATH}', {{
      method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ ticket: TICKET, solution: String(sol), redirect: REDIRECT, telemetry }})
    }});
    if (resp.ok) {{ status.style.color = '#fff'; status.textContent = 'Verified'; window.location.href = REDIRECT || '/'; }}
    else {{ thumb.style.left = '2px'; fill.style.width = '0px'; status.textContent = 'Verification failed, slide again'; }}
  }};
  thumb.addEventListener('pointerup', finish); thumb.addEventListener('pointercancel', finish);
}})();
</script>
</body>
</html>"#
    )
}

pub fn build_captcha_page(
    site_id: &str,
    site_name: &str,
    client_ip: &str,
    difficulty: u8,
    redirect_uri: &str,
) -> String {
    let diff = difficulty.clamp(6, 20);
    let (nonce, ticket) = issue_challenge_ticket(site_id, client_ip, diff);
    let safe_site = html_escape(site_name);
    let js_redirect = js_string_literal(&normalize_safe_redirect_uri(redirect_uri));
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Human Verification · {safe_site}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fafafa;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
  .card{{width:100%;max-width:420px;background:#fff;border:1px solid #e4e4e7;border-radius:12px;padding:32px;text-align:center}}
  .shield{{width:64px;height:64px;margin:0 auto 16px;display:flex;align-items:center;justify-content:center}}
  .shield svg{{width:64px;height:64px}}
  h1{{font-size:20px;font-weight:600;margin:0 0 8px}}
  p{{font-size:13px;color:#71717a;margin:0 0 24px;line-height:1.5}}
  .track{{position:relative;height:44px;border-radius:8px;background:#f4f4f5;border:1px solid #d4d4d8;overflow:hidden;user-select:none}}
  .fill{{position:absolute;left:0;top:0;bottom:0;width:0;background:#18181b;transition:width .1s}}
  .label{{position:relative;z-index:1;line-height:42px;font-size:13px;font-weight:500;color:#27272a}}
  .btn{{margin-top:16px;width:100%;height:40px;border:none;border-radius:8px;background:#09090b;color:#fff;font-size:14px;font-weight:500;cursor:pointer}}
  .btn:hover{{background:#27272a}}
  .btn:disabled{{opacity:.6;cursor:not-allowed}}
  .meta{{margin-top:20px;font-size:11px;color:#a1a1aa}}
</style>
</head>
<body>
<div class="card">
  <div class="shield">{BRAND_LOGO_SVG}</div>
  <h1>Human Verification</h1>
  <p>Protecting <b>{safe_site}</b> from automated scrapers and bots. Click the button below to verify your browser.</p>
  <div class="track"><div class="fill" id="fill"></div><div class="label" id="status">Click below to verify you are human</div></div>
  <button class="btn" id="verifyBtn" type="button">Verify I am human</button>
  <div class="meta">Protected by NanoWAF • Challenge v2</div>
</div>
<script>
const NONCE = "{nonce}";
const TICKET = "{ticket}";
const DIFF = {diff};
const REDIRECT = {js_redirect};
const LOADED_AT = performance.now();
let pointerEvents = 0;
let lastClickMeta = {{ trusted: false, nonzero: false }};

['pointermove', 'mousemove', 'touchstart', 'keydown'].forEach((ev) => {{
  window.addEventListener(ev, () => {{ if (pointerEvents < 200) pointerEvents++; }}, {{ passive: true }});
}});

function collectTelemetry(solveMs) {{
  let autoFlags = 0;
  const markers = [
    '__playwright__binding__',
    '__pwInitScripts',
    '__puppeteer_evaluation_script__',
    'domAutomation',
    'domAutomationController',
    '_phantom',
    'callPhantom',
    '__nightmare',
    '__selenium_unwrapped',
    '__webdriver_evaluate',
    '__driver_evaluate'
  ];
  for (const m of markers) {{
    try {{ if (m in window || m in document) autoFlags++; }} catch (_) {{}}
  }}
  try {{
    for (const k of Object.keys(window)) {{
      if (k.startsWith('cdc_') || k.startsWith('$cdc_')) {{ autoFlags++; break; }}
    }}
    for (const k of Object.keys(document)) {{
      if (k.startsWith('cdc_') || k.startsWith('$cdc_')) {{ autoFlags++; break; }}
    }}
  }} catch (_) {{}}

  const ua = navigator.userAgent || '';
  const claimsChrome = /Chrome\/\d+/.test(ua) && !/CriOS|Edg|OPR/.test(ua);
  return {{
    webdriver: Boolean(navigator.webdriver),
    automation_flags: autoFlags,
    headless_viewport: (window.outerWidth === 0 && window.outerHeight === 0),
    screen_zero: (!window.screen || window.screen.width === 0 || window.screen.height === 0),
    chrome_incoherent: claimsChrome && typeof window.chrome === 'undefined',
    languages_empty: !navigator.languages || navigator.languages.length === 0,
    trusted_click: lastClickMeta.trusted,
    pointer_events: pointerEvents,
    click_coords_nonzero: lastClickMeta.nonzero,
    dwell_ms: Math.max(0, Math.round(performance.now() - LOADED_AT - solveMs)),
    solve_ms: Math.max(0, Math.round(solveMs)),
    plugins_count: navigator.plugins ? navigator.plugins.length : 0
  }};
}}

function sha256Fallback(ascii) {{
  function rightRotate(v, a) {{ return (v >>> a) | (v << (32 - a)); }}
  const maxWord = Math.pow(2, 32);
  let i, j, result = [];
  const words = [], asciiBitLength = ascii.length * 8;
  const hash = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const k = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  ascii += '\x80';
  while (ascii.length % 64 - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {{
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << ((3 - i) % 4) * 8;
  }}
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;
  for (j = 0; j < words.length;) {{
    const w = words.slice(j, j += 16);
    const oldHash = hash.slice(0);
    for (i = 0; i < 64; i++) {{
      const w15 = w[i - 15], w2 = w[i - 2];
      const a = hash[0], e = hash[4];
      const temp1 = hash[7] + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) + ((e & hash[5]) ^ ((~e) & hash[6])) + k[i] + (w[i] = (i < 16) ? w[i] : (w[i - 16] + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
      const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash.unshift((temp1 + temp2) | 0);
      hash[4] = (hash[4] + temp1) | 0;
      hash.pop();
    }}
    for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }}
  for (i = 0; i < 8; i++) for (j = 3; j >= 0; j--) result.push((hash[i] >> (j * 8)) & 255);
  return result;
}}

function checkBits(bytes, bits) {{
  const full = Math.floor(bits / 8), rem = bits % 8;
  for (let i = 0; i < full; i++) if (bytes[i] !== 0) return false;
  if (rem > 0) {{
    const mask = (0xff << (8 - rem)) & 0xff;
    if ((bytes[full] & mask) !== 0) return false;
  }}
  return true;
}}

async function startVerify(ev) {{
  const btn = document.getElementById('verifyBtn');
  const status = document.getElementById('status');
  const fill = document.getElementById('fill');
  lastClickMeta = {{
    trusted: Boolean(ev && ev.isTrusted === true),
    nonzero: Boolean(ev && ((ev.clientX || 0) !== 0 || (ev.clientY || 0) !== 0))
  }};
  btn.disabled = true;
  status.textContent = 'Running browser verification challenge...';
  fill.style.width = '45%';

  const solveStart = performance.now();
  let sol = 0;
  while (true) {{
    const bytes = sha256Fallback(NONCE + ':' + sol);
    if (checkBits(bytes, DIFF)) break;
    sol++;
    if (sol % 2000 === 0) await new Promise(r => setTimeout(r, 0));
  }}
  const solveMs = performance.now() - solveStart;

  fill.style.width = '85%';
  status.textContent = 'Challenge solved, issuing access token...';
  const telemetry = collectTelemetry(solveMs);
  const resp = await fetch('{CHALLENGE_VERIFY_PATH}', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{ ticket: TICKET, solution: String(sol), redirect: REDIRECT, telemetry }})
  }});
  if (resp.ok) {{
    fill.style.width = '100%';
    status.style.color = '#fff';
    status.textContent = 'Verified, redirecting...';
    window.location.href = REDIRECT || '/';
  }} else {{
    btn.disabled = false;
    fill.style.width = '0%';
    status.textContent = 'Verification failed, please try again';
  }}
}}
document.getElementById('verifyBtn').addEventListener('click', startVerify);
</script>
</body>
</html>"#
    )
}

// ---------------------------------------------------------------------------
// 2. Site Identity Authentication Gateway
// ---------------------------------------------------------------------------

pub fn site_auth_applies_to_path(cfg: &SiteAuthConfig, path: &str) -> bool {
    // Fail-closed: if site authentication is enabled, require auth even if the user list is empty.
    if !cfg.enabled {
        return false;
    }
    !cfg.exclude_paths
        .iter()
        .any(|ex| path_matches_prefix(path, ex))
}

pub fn issue_site_auth_cookie(site_id: &str, username: &str, ttl_secs: u64) -> String {
    let exp = now_unix_secs() + ttl_secs.max(300);
    let payload = format!("{site_id}|{username}|{exp}");
    let mac = &hmac_sha256_hex(&format!("sauth:{payload}"))[..32];
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    format!("{encoded}.{mac}")
}

pub fn has_valid_site_auth_cookie(
    cookie_header: Option<&str>,
    site_id: &str,
    auth: &SiteAuthConfig,
) -> bool {
    let Some(raw) = extract_cookie(cookie_header, SITE_AUTH_COOKIE_NAME) else {
        return false;
    };
    let Some((b64, mac)) = raw.split_once('.') else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64) else {
        return false;
    };
    let Ok(payload) = String::from_utf8(bytes) else {
        return false;
    };
    let expected = &hmac_sha256_hex(&format!("sauth:{payload}"))[..32];
    if !constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
        return false;
    }
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(exp) = parts[2].parse::<u64>() else {
        return false;
    };
    if now_unix_secs() > exp || parts[0] != site_id {
        return false;
    }
    auth.users.iter().any(|u| u.username == parts[1])
}

pub fn verify_site_auth_credentials(
    auth: &SiteAuthConfig,
    username: &str,
    password: &str,
) -> bool {
    auth.users
        .iter()
        .find(|u| u.username == username)
        .map(|u| verify_password(password, &u.password_hash))
        .unwrap_or(false)
}

pub fn build_site_auth_page(site_name: &str, title: &str, redirect_uri: &str) -> String {
    let safe_site = html_escape(site_name);
    let safe_title = html_escape(if title.trim().is_empty() {
        "Access Authentication"
    } else {
        title
    });
    let js_redirect = js_string_literal(&normalize_safe_redirect_uri(redirect_uri));
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{safe_title} · {safe_site}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f8fafc;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
  .card{{width:100%;max-width:400px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:32px;box-shadow:0 10px 35px rgba(15,23,42,.08)}}
  .badge{{display:inline-block;padding:4px 10px;border-radius:999px;background:#ccfbf1;color:#0f766e;font-size:11px;font-weight:600;margin-bottom:12px}}
  h1{{font-size:20px;margin:0 0 6px}}
  p{{font-size:13px;color:#64748b;margin:0 0 22px}}
  label{{display:block;font-size:12px;font-weight:600;color:#334155;margin-bottom:6px}}
  input{{width:100%;height:40px;padding:0 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;margin-bottom:14px;outline:none}}
  input:focus{{border-color:#0d9488;box-shadow:0 0 0 3px rgba(13,148,136,.15)}}
  button{{width:100%;height:42px;border:none;border-radius:8px;background:#0d9488;color:#fff;font-size:14px;font-weight:600;cursor:pointer}}
  button:hover{{background:#0f766e}}
  .err{{color:#dc2626;font-size:12px;margin-bottom:12px;min-height:16px}}
  .meta{{margin-top:18px;text-align:center;font-size:11px;color:#94a3b8}}
</style>
</head>
<body>
<div class="card">
  <span class="badge">NanoWAF Access Auth</span>
  <h1>{safe_title}</h1>
  <p><b>{safe_site}</b> requires authentication. Enter your credentials to continue.</p>
  <form onsubmit="submitAuth(event)">
    <label>Username</label>
    <input id="u" autocomplete="username" required />
    <label>Password</label>
    <input id="p" type="password" autocomplete="current-password" required />
    <div class="err" id="err"></div>
    <button type="submit">Sign In</button>
  </form>
  <div class="meta">Protected by NanoWAF • Access Gateway</div>
</div>
<script>
const REDIRECT = {js_redirect};
async function submitAuth(e) {{
  e.preventDefault();
  const err = document.getElementById('err');
  err.textContent = '';
  const r = await fetch('{SITE_AUTH_LOGIN_PATH}', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json' }},
    body: JSON.stringify({{
      username: document.getElementById('u').value,
      password: document.getElementById('p').value,
      redirect: REDIRECT
    }})
  }});
  if (r.ok) {{
    window.location.href = REDIRECT || '/';
  }} else {{
    const j = await r.json().catch(() => ({{}}));
    err.textContent = j.error || 'Invalid username or password';
  }}
}}
</script>
</body>
</html>"#
    )
}

// ---------------------------------------------------------------------------
// 3. HTML / JS Dynamic Protection (delegated to pure-Rust Oxc AST engine in `proxy::dynamic`)
// ---------------------------------------------------------------------------

pub fn apply_dynamic_protection(
    cfg: &SiteDynamicConfig,
    path: &str,
    content_type: Option<&str>,
    orig_body: &[u8],
) -> Option<Vec<u8>> {
    crate::proxy::dynamic::apply_dynamic_protection(cfg, path, content_type, orig_body)
}

// ---------------------------------------------------------------------------
// 4. Fine-Grained CC Rate Limiter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CcDecision {
    pub action: CcAction,
    pub rule_name: String,
    pub count: u32,
    pub limit: u32,
    pub window_secs: u64,
    pub ban_secs: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CcBanInfo {
    pub key: String,
    pub client_ip: String,
    pub rule_name: String,
    pub action: CcAction,
    pub remaining_secs: u64,
}

pub const DEFAULT_CC_MAX_WINDOWS: usize = 100_000;
pub const DEFAULT_CC_MAX_BANS: usize = 100_000;
const MAX_CC_WINDOW_RETENTION_SECS: u64 = 1800;

pub struct CcLimiter {
    windows: DashMap<String, VecDeque<Instant>>,
    bans: DashMap<String, (Instant, CcAction, String)>,
    max_windows: usize,
    max_bans: usize,
    ops_counter: AtomicU64,
}

impl Default for CcLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl CcLimiter {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_CC_MAX_WINDOWS, DEFAULT_CC_MAX_BANS)
    }

    pub fn with_capacity(max_windows: usize, max_bans: usize) -> Self {
        Self {
            windows: DashMap::new(),
            bans: DashMap::new(),
            max_windows: max_windows.max(64),
            max_bans: max_bans.max(64),
            ops_counter: AtomicU64::new(0),
        }
    }

    pub fn tracked_windows_count(&self) -> usize {
        self.windows.len()
    }

    pub fn tracked_bans_count(&self) -> usize {
        self.bans.len()
    }

    /// Sweep expired sliding windows and expired bans (called periodically by background scheduler
    /// and lazily when maps approach capacity bounds).
    pub fn prune_expired(&self) {
        let now = Instant::now();
        let max_retention = Duration::from_secs(MAX_CC_WINDOW_RETENTION_SECS);
        self.windows.retain(|_, q| {
            q.back()
                .is_some_and(|&last_ts| now.duration_since(last_ts) <= max_retention)
        });
        self.bans.retain(|_, (until, _, _)| now < *until);
    }

    fn ensure_window_capacity(&self, key: &str, now: Instant) {
        if self.windows.len() < self.max_windows || self.windows.contains_key(key) {
            return;
        }
        let max_retention = Duration::from_secs(MAX_CC_WINDOW_RETENTION_SECS);
        self.windows.retain(|_, q| {
            q.back()
                .is_some_and(|&last_ts| now.duration_since(last_ts) <= max_retention)
        });
        if self.windows.len() >= self.max_windows {
            // Under live random-IP / random-cookie flood, evict oldest ~20% entries so memory stays strictly bounded.
            let target = (self.max_windows * 4) / 5;
            let to_evict = self.windows.len().saturating_sub(target).max(1);
            let mut candidates: Vec<(Instant, String)> = self
                .windows
                .iter()
                .take(to_evict.saturating_mul(3).min(self.windows.len()))
                .map(|e| (e.value().back().copied().unwrap_or(now), e.key().clone()))
                .collect();
            candidates.sort_unstable_by_key(|(ts, _)| *ts);
            for (_, k) in candidates.into_iter().take(to_evict) {
                self.windows.remove(&k);
            }
        }
    }

    fn ensure_ban_capacity(&self, key: &str, now: Instant) {
        if self.bans.len() < self.max_bans || self.bans.contains_key(key) {
            return;
        }
        self.bans.retain(|_, (until, _, _)| now < *until);
        if self.bans.len() >= self.max_bans {
            let target = (self.max_bans * 4) / 5;
            let to_evict = self.bans.len().saturating_sub(target).max(1);
            let mut candidates: Vec<(Instant, String)> = self
                .bans
                .iter()
                .take(to_evict.saturating_mul(3).min(self.bans.len()))
                .map(|e| (e.value().0, e.key().clone()))
                .collect();
            candidates.sort_unstable_by_key(|(until, _)| *until);
            for (_, k) in candidates.into_iter().take(to_evict) {
                self.bans.remove(&k);
            }
        }
    }

    fn insert_ban(&self, key: String, until: Instant, action: CcAction, rule_name: String, now: Instant) {
        self.ensure_ban_capacity(&key, now);
        self.bans.insert(key, (until, action, rule_name));
    }

    pub fn list_active_bans(&self) -> Vec<CcBanInfo> {
        let now = Instant::now();
        let mut out = Vec::new();
        for entry in self.bans.iter() {
            let (until, action, rule_name) = entry.value();
            if *until > now {
                let key = entry.key().clone();
                let client_ip = extract_ip_from_cc_key(&key);
                out.push(CcBanInfo {
                    key,
                    client_ip,
                    rule_name: rule_name.clone(),
                    action: *action,
                    remaining_secs: until.duration_since(now).as_secs(),
                });
            }
        }
        out
    }

    pub fn active_ban_count(&self) -> usize {
        let now = Instant::now();
        self.bans.iter().filter(|e| e.value().0 > now).count()
    }

    pub fn unban_key(&self, key: &str) -> bool {
        let removed_ban = self.bans.remove(key).is_some();
        self.windows.remove(key);
        removed_ban
    }

    pub fn unban_ip(&self, client_ip: &str) -> usize {
        let suffix = format!(":{client_ip}");
        let keys: Vec<String> = self
            .bans
            .iter()
            .filter(|e| e.key().ends_with(&suffix))
            .map(|e| e.key().clone())
            .collect();
        let mut removed = 0usize;
        for k in keys {
            if self.bans.remove(&k).is_some() {
                removed += 1;
            }
            self.windows.remove(&k);
        }
        let win_keys: Vec<String> = self
            .windows
            .iter()
            .filter(|e| e.key().ends_with(&suffix))
            .map(|e| e.key().clone())
            .collect();
        for k in win_keys {
            self.windows.remove(&k);
        }
        removed
    }

    pub fn clear_all_bans(&self) -> usize {
        let now = Instant::now();
        let active_bans = self
            .bans
            .iter()
            .filter(|entry| now < entry.value().0)
            .count();
        self.bans.clear();
        self.windows.clear();
        active_bans
    }

    pub fn evaluate(
        &self,
        route: &RouteConfig,
        path: &str,
        client_ip: &str,
        extra_rules: &[CcRule],
    ) -> Option<CcDecision> {
        let empty_headers = HashMap::new();
        self.evaluate_rich(
            route,
            path,
            client_ip,
            "",
            None,
            &empty_headers,
            "",
            extra_rules,
            &[],
        )
    }

    /// Rich SafeLine-parity CC evaluator:
    /// - Supports Session-based counting (`ip`, `session_cookie`, `session_header`, `session_query`)
    /// - Supports `window_secs` up to 1800s (30 minutes)
    /// - Supports `block_scope` (`site` vs `matched_url`)
    /// - Supports `user_agent_contains`, `ip_group_id` matching, and `exempt_ip_groups` bypass
    /// - Enforces active bans triggered by `error_rate` rules
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_rich(
        &self,
        route: &RouteConfig,
        path: &str,
        client_ip: &str,
        ua: &str,
        cookie_header: Option<&str>,
        header_map: &HashMap<String, String>,
        query: &str,
        extra_rules: &[CcRule],
        ip_groups: &[IpFeedGroup],
    ) -> Option<CcDecision> {
        self.evaluate_rich_with_index(
            route,
            path,
            client_ip,
            ua,
            cookie_header,
            header_map,
            query,
            extra_rules,
            ip_groups,
            None,
        )
    }

    /// Hot-path variant using precompiled `CompiledIpIndex` Radix Tries for O(32)/O(128) IP group lookups.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_rich_with_index(
        &self,
        route: &RouteConfig,
        path: &str,
        client_ip: &str,
        ua: &str,
        cookie_header: Option<&str>,
        header_map: &HashMap<String, String>,
        query: &str,
        extra_rules: &[CcRule],
        ip_groups: &[IpFeedGroup],
        ip_index: Option<&CompiledIpIndex>,
    ) -> Option<CcDecision> {
        let now = Instant::now();
        // Low-overhead amortized periodic sweep every 8192 evaluations
        if self.ops_counter.fetch_add(1, Ordering::Relaxed) & 0x1fff == 0x1fff {
            if self.windows.len() > self.max_windows / 2 || self.bans.len() > self.max_bans / 2 {
                self.prune_expired();
            }
        }

        // Check active per-site CC rule first
        if route.cc.enabled && route.cc.max_requests > 0 {
            let key = format!("site:{}:{}", route.id, client_ip);
            if let Some(hit) = self.check_bucket(
                &key,
                None,
                now,
                route.cc.window_secs.clamp(1, 1800),
                route.cc.max_requests,
                route.cc.action,
                route.cc.ban_secs,
                format!("site-cc({})", route.name),
            ) {
                return Some(hit);
            }
        }

        // Check global / route-scoped custom CC rules
        for rule in extra_rules {
            if !rule.enabled || rule.max_requests == 0 {
                continue;
            }
            if !cc_rule_matches_site(rule, route) {
                continue;
            }
            let exempt = match ip_index {
                Some(idx) => idx.matches_any_group(client_ip, &rule.exempt_ip_groups),
                None => cc_ip_is_exempt(client_ip, &rule.exempt_ip_groups, ip_groups),
            };
            if exempt {
                continue;
            }
            let group_hit = match (ip_index, rule.ip_group_id.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
                (_, None) => true,
                (Some(idx), Some(gid)) => idx.matches_group(client_ip, gid),
                (None, Some(gid)) => cc_ip_matches_group(client_ip, Some(gid), ip_groups),
            };
            if !group_hit {
                continue;
            }
            if !rule.user_agent_contains.trim().is_empty()
                && !ua
                    .to_ascii_lowercase()
                    .contains(&rule.user_agent_contains.trim().to_ascii_lowercase())
            {
                continue;
            }

            let entity = resolve_cc_entity(rule, client_ip, cookie_header, header_map, query);
            let rule_key = format!("rule:{}:{}:{}", rule.id, route.id, entity);
            let site_ban_key = if rule.block_scope.eq_ignore_ascii_case("matched_url") {
                None
            } else {
                Some(format!("ccsite:{}:{}:{}", rule.id, route.id, entity))
            };
            let path_matches = path_matches_prefix(path, &rule.path_prefix);

            // Check site-wide active ban even if current path differs from `rule.path_prefix`
            if let Some(ref sbk) = site_ban_key {
                if let Some(hit) = self.check_active_ban(sbk, now, rule.window_secs.clamp(1, 1800), rule.max_requests) {
                    return Some(hit);
                }
            }

            if !path_matches {
                continue;
            }

            // For `error_rate` rules, do NOT increment counter during request phase — only enforce existing bans!
            if rule.rule_type.eq_ignore_ascii_case("error_rate") {
                if let Some(hit) = self.check_active_ban(&rule_key, now, rule.window_secs.clamp(1, 1800), rule.max_requests) {
                    return Some(hit);
                }
                continue;
            }

            if let Some(hit) = self.check_bucket(
                &rule_key,
                site_ban_key.as_deref(),
                now,
                rule.window_secs.clamp(1, 1800),
                rule.max_requests,
                rule.action,
                rule.ban_secs,
                rule.name.clone(),
            ) {
                return Some(hit);
            }
        }
        None
    }

    /// Post-upstream recorder for SafeLine-style high-frequency error status code limiting (`rule_type == "error_rate"`).
    /// Returns the triggered `CcDecision` when an error-rate threshold is exceeded and a ban/action is activated.
    #[allow(clippy::too_many_arguments)]
    pub fn record_upstream_status_for_error_cc(
        &self,
        route: &RouteConfig,
        path: &str,
        status_code: u16,
        client_ip: &str,
        ua: &str,
        cookie_header: Option<&str>,
        header_map: &HashMap<String, String>,
        query: &str,
        extra_rules: &[CcRule],
        ip_groups: &[IpFeedGroup],
    ) -> Option<CcDecision> {
        self.record_upstream_status_for_error_cc_with_index(
            route,
            path,
            status_code,
            client_ip,
            ua,
            cookie_header,
            header_map,
            query,
            extra_rules,
            ip_groups,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_upstream_status_for_error_cc_with_index(
        &self,
        route: &RouteConfig,
        path: &str,
        status_code: u16,
        client_ip: &str,
        ua: &str,
        cookie_header: Option<&str>,
        header_map: &HashMap<String, String>,
        query: &str,
        extra_rules: &[CcRule],
        ip_groups: &[IpFeedGroup],
        ip_index: Option<&CompiledIpIndex>,
    ) -> Option<CcDecision> {
        let now = Instant::now();
        for rule in extra_rules {
            if !rule.enabled
                || rule.max_requests == 0
                || !rule.rule_type.eq_ignore_ascii_case("error_rate")
            {
                continue;
            }
            let status_hit = if rule.error_status_codes.is_empty() {
                (400..600).contains(&status_code)
            } else {
                rule.error_status_codes.contains(&status_code)
            };
            if !status_hit {
                continue;
            }
            if !cc_rule_matches_site(rule, route) || !path_matches_prefix(path, &rule.path_prefix) {
                continue;
            }
            let exempt = match ip_index {
                Some(idx) => idx.matches_any_group(client_ip, &rule.exempt_ip_groups),
                None => cc_ip_is_exempt(client_ip, &rule.exempt_ip_groups, ip_groups),
            };
            if exempt {
                continue;
            }
            let group_hit = match (ip_index, rule.ip_group_id.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
                (_, None) => true,
                (Some(idx), Some(gid)) => idx.matches_group(client_ip, gid),
                (None, Some(gid)) => cc_ip_matches_group(client_ip, Some(gid), ip_groups),
            };
            if !group_hit {
                continue;
            }
            if !rule.user_agent_contains.trim().is_empty()
                && !ua
                    .to_ascii_lowercase()
                    .contains(&rule.user_agent_contains.trim().to_ascii_lowercase())
            {
                continue;
            }

            let entity = resolve_cc_entity(rule, client_ip, cookie_header, header_map, query);
            let rule_key = format!("rule:{}:{}:{}", rule.id, route.id, entity);
            let site_ban_key = if rule.block_scope.eq_ignore_ascii_case("matched_url") {
                None
            } else {
                Some(format!("ccsite:{}:{}:{}", rule.id, route.id, entity))
            };
            let ban_secs = rule.ban_secs.max(60);
            if let Some(hit) = self.check_bucket(
                &rule_key,
                site_ban_key.as_deref(),
                now,
                rule.window_secs.clamp(1, 1800),
                rule.max_requests,
                rule.action,
                ban_secs,
                rule.name.clone(),
            ) {
                // Ensure error-rate rules also persist Challenge bans for `ban_secs` so subsequent requests are challenged
                if rule.action == CcAction::Challenge {
                    let ban_until = now + Duration::from_secs(ban_secs);
                    self.insert_ban(rule_key, ban_until, rule.action, rule.name.clone(), now);
                    if let Some(sbk) = site_ban_key {
                        self.insert_ban(sbk, ban_until, rule.action, rule.name.clone(), now);
                    }
                }
                return Some(hit);
            }
        }
        None
    }

    fn check_active_ban(
        &self,
        key: &str,
        now: Instant,
        window_secs: u64,
        max_requests: u32,
    ) -> Option<CcDecision> {
        if let Some(ban) = self.bans.get(key) {
            if now < ban.0 {
                return Some(CcDecision {
                    action: ban.1,
                    rule_name: ban.2.clone(),
                    count: max_requests + 1,
                    limit: max_requests,
                    window_secs,
                    ban_secs: ban.0.duration_since(now).as_secs().max(1),
                });
            }
        }
        self.bans.remove(key);
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn check_bucket(
        &self,
        key: &str,
        site_ban_key: Option<&str>,
        now: Instant,
        window_secs: u64,
        max_requests: u32,
        action: CcAction,
        ban_secs: u64,
        rule_name: String,
    ) -> Option<CcDecision> {
        if let Some(hit) = self.check_active_ban(key, now, window_secs, max_requests) {
            return Some(hit);
        }

        self.ensure_window_capacity(key, now);
        let window = Duration::from_secs(window_secs);
        let cutoff = now.checked_sub(window).unwrap_or(now);
        let mut entry = self.windows.entry(key.to_string()).or_default();
        while let Some(&ts) = entry.front() {
            if ts < cutoff {
                entry.pop_front();
            } else {
                break;
            }
        }
        entry.push_back(now);
        let count = entry.len() as u32;
        if count > max_requests {
            drop(entry);
            if ban_secs > 0 && action != CcAction::Challenge {
                let until = now + Duration::from_secs(ban_secs);
                self.insert_ban(key.to_string(), until, action, rule_name.clone(), now);
                if let Some(sbk) = site_ban_key {
                    self.insert_ban(sbk.to_string(), until, action, rule_name.clone(), now);
                }
            }
            return Some(CcDecision {
                action,
                rule_name,
                count,
                limit: max_requests,
                window_secs,
                ban_secs,
            });
        }
        None
    }
}

fn cc_rule_matches_site(rule: &CcRule, route: &RouteConfig) -> bool {
    if let Some(ref sid) = rule.site_id {
        if !sid.is_empty() && sid != &route.id && sid != &route.name {
            return false;
        }
    }
    true
}

fn cc_ip_is_exempt(client_ip: &str, exempt_ids: &[String], ip_groups: &[IpFeedGroup]) -> bool {
    if exempt_ids.is_empty() {
        return false;
    }
    for gid in exempt_ids {
        if let Some(grp) = ip_groups
            .iter()
            .find(|g| g.enabled && (g.id == *gid || g.name.eq_ignore_ascii_case(gid)))
        {
            if ip_matches_any_cidr(client_ip, &grp.cidrs) {
                return true;
            }
        }
    }
    false
}

fn cc_ip_matches_group(
    client_ip: &str,
    group_id: Option<&str>,
    ip_groups: &[IpFeedGroup],
) -> bool {
    let Some(gid) = group_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(grp) = ip_groups
        .iter()
        .find(|g| g.enabled && (g.id == gid || g.name.eq_ignore_ascii_case(gid)))
    else {
        return false;
    };
    ip_matches_any_cidr(client_ip, &grp.cidrs)
}

fn resolve_cc_entity(
    rule: &CcRule,
    client_ip: &str,
    cookie_header: Option<&str>,
    header_map: &HashMap<String, String>,
    query: &str,
) -> String {
    let sk = rule.session_key.trim();
    match rule.count_by.to_ascii_lowercase().as_str() {
        "session_cookie" if !sk.is_empty() => {
            if let Some(val) = extract_cookie(cookie_header, sk) {
                if !val.is_empty() {
                    return format!("ck:{val}");
                }
            }
            client_ip.to_string()
        }
        "session_header" if !sk.is_empty() => {
            if let Some(val) = header_map.get(&sk.to_ascii_lowercase()) {
                if !val.trim().is_empty() {
                    return format!("hdr:{}", val.trim());
                }
            }
            client_ip.to_string()
        }
        "session_query" if !sk.is_empty() => {
            for kv in query.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    if k == sk && !v.is_empty() {
                        return format!("q:{v}");
                    }
                }
            }
            client_ip.to_string()
        }
        _ => client_ip.to_string(),
    }
}

// ---------------------------------------------------------------------------
// 5. Modern SafeLine-Style HTML Block / Rate-Limit Page
// ---------------------------------------------------------------------------

pub fn build_html_block_page_with_custom(
    title: &str,
    message: &str,
    request_id: &str,
    site_name: &str,
    client_ip: &str,
    reason: &str,
    is_rate_limit: bool,
    pages: &CustomErrorPagesConfig,
) -> String {
    let custom = if is_rate_limit {
        pages.rate_limit_429_html.trim()
    } else {
        pages.block_403_html.trim()
    };
    if !custom.is_empty() {
        return render_custom_html_template(
            custom,
            site_name,
            request_id,
            reason,
            client_ip,
            &pages.accent_color,
        );
    }
    build_html_block_page(title, message, request_id, is_rate_limit)
}

pub fn build_html_block_page(
    title: &str,
    message: &str,
    request_id: &str,
    is_rate_limit: bool,
) -> String {
    let safe_title = html_escape(title);
    let safe_msg = html_escape(message);
    let safe_id = html_escape(request_id);
    let ts = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let _accent = if is_rate_limit { "#f59e0b" } else { "#ea580c" };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{safe_title}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#ffffff;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
  .wrap{{text-align:center;padding:32px 24px;max-width:520px}}
  .shield{{width:84px;height:84px;margin:0 auto 24px;display:flex;align-items:center;justify-content:center}}
  .shield svg{{width:84px;height:84px}}
  h1{{font-size:24px;font-weight:600;margin:0 0 10px;letter-spacing:-.02em}}
  p{{font-size:14px;color:#71717a;margin:0 0 22px;line-height:1.6}}
  .meta{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:#a1a1aa;line-height:1.8}}
</style>
</head>
<body>
<div class="wrap">
  <div class="shield">{BRAND_LOGO_SVG}</div>
  <h1>{safe_title}</h1>
  <p>{safe_msg}</p>
  <div class="meta">ID: {safe_id}<br/>{ts}</div>
</div>
</body>
</html>"#
    )
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn extract_ip_from_cc_key(key: &str) -> String {
    // Key formats:
    // - "site:<site_id>:<ip>"
    // - "rule:<rule_id>:<site_id>:<entity>"
    // - "ccsite:<rule_id>:<site_id>:<entity>"
    // Note: IPv6 addresses contain ':', so split bounded prefix parts only!
    if key.starts_with("rule:") || key.starts_with("ccsite:") {
        let mut parts = key.splitn(4, ':');
        let _ = parts.next();
        let _ = parts.next();
        let _ = parts.next();
        parts.next().unwrap_or(key).to_string()
    } else {
        let mut parts = key.splitn(3, ':');
        let _kind = parts.next();
        let _id = parts.next();
        parts.next().unwrap_or(key).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_cookie_and_error_rate_and_scope_cc() {
        let limiter = CcLimiter::new();
        let route = RouteConfig {
            id: "site-cc".into(),
            name: "cc-app".into(),
            ..RouteConfig::default()
        };
        let hdrs = HashMap::new();
        let exempt_grp = IpFeedGroup {
            id: "grp-office".into(),
            name: "Office".into(),
            list_type: "allow".into(),
            source_url: None,
            enabled: true,
            updated_at: String::new(),
            comment: String::new(),
            cidrs: vec!["10.0.0.0/8".into()],
        };

        // 1. Session cookie rate limit (two users behind same NAT IP stay isolated)
        let session_rule = CcRule {
            id: "r-sess".into(),
            name: "Session Login Limit".into(),
            path_prefix: "/login".into(),
            count_by: "session_cookie".into(),
            session_key: "sid".into(),
            block_scope: "matched_url".into(),
            exempt_ip_groups: vec!["grp-office".into()],
            window_secs: 60,
            max_requests: 2,
            action: CcAction::Block,
            ban_secs: 120,
            ..CcRule::default()
        };
        let rules = vec![session_rule];
        let groups = vec![exempt_grp];

        assert!(limiter.evaluate_rich(&route, "/login", "1.2.3.4", "Mozilla", Some("sid=userA"), &hdrs, "", &rules, &groups).is_none());
        assert!(limiter.evaluate_rich(&route, "/login", "1.2.3.4", "Mozilla", Some("sid=userA"), &hdrs, "", &rules, &groups).is_none());
        // 3rd request from userA triggers block on /login
        assert!(limiter.evaluate_rich(&route, "/login", "1.2.3.4", "Mozilla", Some("sid=userA"), &hdrs, "", &rules, &groups).is_some());
        // Because block_scope == "matched_url", userA can still access /about!
        assert!(limiter.evaluate_rich(&route, "/about", "1.2.3.4", "Mozilla", Some("sid=userA"), &hdrs, "", &rules, &groups).is_none());
        // UserB behind same NAT IP is unaffected!
        assert!(limiter.evaluate_rich(&route, "/login", "1.2.3.4", "Mozilla", Some("sid=userB"), &hdrs, "", &rules, &groups).is_none());
        // Exempt IP group bypasses limit completely
        for _ in 0..5 {
            assert!(limiter.evaluate_rich(&route, "/login", "10.1.2.3", "Mozilla", Some("sid=admin"), &hdrs, "", &rules, &groups).is_none());
        }

        // 2. High-frequency 404 Error-Rate rule with site-wide block scope
        let err_rule = CcRule {
            id: "r-404".into(),
            name: "404 Scanner Ban".into(),
            path_prefix: "/".into(),
            rule_type: "error_rate".into(),
            error_status_codes: vec![404],
            block_scope: "site".into(),
            window_secs: 60,
            max_requests: 2,
            action: CcAction::Block,
            ban_secs: 120,
            ..CcRule::default()
        };
        let err_rules = vec![err_rule];
        // Normal requests before errors pass
        assert!(limiter.evaluate_rich(&route, "/api", "9.9.9.9", "curl", None, &hdrs, "", &err_rules, &groups).is_none());
        // 200 status doesn't count toward 404 limit
        assert!(limiter.record_upstream_status_for_error_cc(&route, "/ok", 200, "9.9.9.9", "curl", None, &hdrs, "", &err_rules, &groups).is_none());
        assert!(limiter.record_upstream_status_for_error_cc(&route, "/p1", 404, "9.9.9.9", "curl", None, &hdrs, "", &err_rules, &groups).is_none());
        assert!(limiter.record_upstream_status_for_error_cc(&route, "/p2", 404, "9.9.9.9", "curl", None, &hdrs, "", &err_rules, &groups).is_none());
        // 3rd 404 trips ban!
        assert!(limiter.record_upstream_status_for_error_cc(&route, "/p3", 404, "9.9.9.9", "curl", None, &hdrs, "", &err_rules, &groups).is_some());
        // Subsequent request anywhere on site is now blocked!
        assert!(limiter.evaluate_rich(&route, "/index.html", "9.9.9.9", "curl", None, &hdrs, "", &err_rules, &groups).is_some());
    }

    #[test]
    fn test_challenge_telemetry_catches_browser_automation_and_allows_human() {
        let chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";

        // Normal human click with mouse movement and dwell time -> allowed
        let human = ChallengeTelemetry {
            webdriver: false,
            automation_flags: 0,
            headless_viewport: false,
            screen_zero: false,
            chrome_incoherent: false,
            languages_empty: false,
            trusted_click: Some(true),
            pointer_events: 14,
            click_coords_nonzero: true,
            dwell_ms: 850,
            solve_ms: 25,
            plugins_count: 5,
            ..Default::default()
        };
        let hv = evaluate_challenge_telemetry(&human, chrome_ua);
        assert!(!hv.suspicious, "Human telemetry must pass, got {:?}", hv);

        // Accessible keyboard user (Enter key -> coords 0,0, pointer_events 1, isTrusted true) -> allowed
        let keyboard_human = ChallengeTelemetry {
            trusted_click: Some(true),
            pointer_events: 1,
            click_coords_nonzero: false,
            dwell_ms: 500,
            ..Default::default()
        };
        assert!(!evaluate_challenge_telemetry(&keyboard_human, chrome_ua).suspicious);

        // Headless Playwright / Browser-Use with webdriver=true -> rejected
        let playwright = ChallengeTelemetry {
            webdriver: true,
            trusted_click: Some(true),
            pointer_events: 3,
            dwell_ms: 400,
            ..Default::default()
        };
        let pv = evaluate_challenge_telemetry(&playwright, chrome_ua);
        assert!(pv.suspicious && pv.reasons.contains(&"navigator_webdriver"));

        // Synthetic JS `.click()` / direct `startVerify()` -> trusted_click == false -> rejected
        let synthetic = ChallengeTelemetry {
            trusted_click: Some(false),
            pointer_events: 0,
            dwell_ms: 15,
            ..Default::default()
        };
        let sv = evaluate_challenge_telemetry(&synthetic, chrome_ua);
        assert!(sv.suspicious && sv.reasons.contains(&"untrusted_synthetic_click"));

        // CDP / Stealth runtime marker -> rejected
        let cdp = ChallengeTelemetry {
            automation_flags: 1,
            trusted_click: Some(true),
            ..Default::default()
        };
        let cv = evaluate_challenge_telemetry(&cdp, chrome_ua);
        assert!(cv.suspicious && cv.reasons.contains(&"automation_runtime_markers"));
    }

    #[test]
    fn test_ticket_anti_replay_mode_binding_and_slide_trajectory() {
        let (nonce, ticket) = issue_challenge_ticket_with_mode("site-sl", "slide", "1.2.3.4", 8);
        let mut sol = 0u64;
        loop {
            let mut h = Sha256::new();
            h.update(nonce.as_bytes());
            h.update(b":");
            h.update(sol.to_string().as_bytes());
            if has_leading_zero_bits(&h.finalize(), 8) {
                break;
            }
            sol += 1;
        }
        let s = sol.to_string();
        // First redemption succeeds and returns "slide"
        assert_eq!(verify_challenge_solution_with_mode(&ticket, &s, "site-sl", "1.2.3.4"), Ok("slide"));
        // Replaying the exact same ticket is rejected!
        assert_eq!(
            verify_challenge_solution_with_mode(&ticket, &s, "site-sl", "1.2.3.4"),
            Err("ticket_replayed")
        );

        // Mode binding: a "pow" cookie cannot pass a "slide" site
        let pow_ck = format!(
            "{}={}",
            CAPTCHA_COOKIE_NAME,
            issue_captcha_cookie_with_mode("site-sl", "pow", "1.2.3.4", "UA", 300)
        );
        assert!(has_valid_captcha_cookie_for_mode(Some(&pow_ck), "site-sl", "pow", "1.2.3.4", "UA"));
        assert!(!has_valid_captcha_cookie_for_mode(Some(&pow_ck), "site-sl", "slide", "1.2.3.4", "UA"));

        // Slide trajectory checks
        let good_slide = ChallengeTelemetry {
            trusted_click: Some(true),
            slide_duration_ms: 480,
            slide_track_len: 260,
            slide_distance: 245,
            slide_points: vec![[0, 10, 0], [45, 11, 90], [130, 10, 210], [210, 12, 370], [245, 12, 480]],
            ..Default::default()
        };
        assert!(evaluate_slide_telemetry(&good_slide).is_ok());

        let linear_bot = ChallengeTelemetry {
            trusted_click: Some(true),
            slide_duration_ms: 300,
            slide_track_len: 260,
            slide_distance: 250,
            slide_points: vec![[0, 0, 0], [50, 0, 50], [100, 0, 100], [150, 0, 150], [200, 0, 200], [250, 0, 250]],
            ..Default::default()
        };
        assert_eq!(evaluate_slide_telemetry(&linear_bot), Err("robotic_constant_velocity"));
    }

    #[test]
    fn test_edge_secret_no_empty_fallback_and_site_auth_fail_closed_and_canonical_paths() {
        use sha2::{Digest, Sha256};

        // 1. Empty / whitespace NANOWAF_SIGNING_SECRET must NEVER degrade to SHA256("")
        let sha256_empty: [u8; 32] = Sha256::digest(b"").into();
        let s1 = derive_edge_signing_secret(Some(""));
        let s2 = derive_edge_signing_secret(Some("   "));
        let s3 = derive_edge_signing_secret(None);
        assert_ne!(s1, sha256_empty);
        assert_ne!(s2, sha256_empty);
        assert_ne!(s1, s2, "Empty env secrets must derive fresh random keys");
        assert_ne!(s2, s3);

        // Non-empty secret is deterministic and domain-separated from raw SHA256(secret)
        let explicit = derive_edge_signing_secret(Some("my-strong-secret"));
        let explicit_again = derive_edge_signing_secret(Some("my-strong-secret"));
        let raw_hash: [u8; 32] = Sha256::digest(b"my-strong-secret").into();
        assert_eq!(explicit, explicit_again);
        assert_ne!(explicit, raw_hash);

        // 2. Site Auth fails CLOSED when enabled with empty users list
        let empty_auth = SiteAuthConfig {
            enabled: true,
            users: Vec::new(),
            exclude_paths: vec!["/public".into()],
            ..Default::default()
        };
        assert!(site_auth_applies_to_path(&empty_auth, "/admin"));
        assert!(!site_auth_applies_to_path(&empty_auth, "/public"));
        assert!(!site_auth_applies_to_path(&empty_auth, "/public/logo.png"));

        // 3. Segment boundary & canonical path prevent exclude_paths bypass
        assert!(site_auth_applies_to_path(&empty_auth, "/public_secret"));
        assert!(site_auth_applies_to_path(&empty_auth, "/public/../admin"));
        assert!(site_auth_applies_to_path(&empty_auth, "//admin"));
        assert!(site_auth_applies_to_path(&empty_auth, "/./admin"));
        assert!(site_auth_applies_to_path(&empty_auth, "/%61dmin"));

        // 4. Trailing FQDN dot normalized by strip_host_port
        assert_eq!(crate::config::strip_host_port("admin.example.com."), "admin.example.com");
        assert_eq!(crate::config::strip_host_port("Admin.Example.COM.:8080"), "admin.example.com");

        // 5. verify_password rejects empty password or empty stored hash
        assert!(!crate::config::verify_password("", ""));
        assert!(!crate::config::verify_password("anything", ""));
        assert!(!crate::config::verify_password("", "sha256$salt$deadbeef"));
    }

    #[test]
    fn test_redirect_normalization_and_js_context_escaping() {
        // Safe origin-form targets preserved
        assert_eq!(normalize_safe_redirect_uri("/"), "/");
        assert_eq!(
            normalize_safe_redirect_uri("/dashboard?tab=1&next=%2Fhome"),
            "/dashboard?tab=1&next=%2Fhome"
        );

        // Open redirects, backslashes, malformed escapes, CRLF, fragments, and schemes neutralized to "/"
        for dangerous in [
            "",
            "//evil.example/phish",
            "/\\evil.example/phish",
            "/%2fevil.example",
            "/%2Fevil.example",
            "/%5cevil.example",
            "https://evil.example/admin",
            "javascript:alert(1)",
            "/foo%0D%0AX-Bad:1",
            "/foo%0aSet-Cookie:a=b",
            "/foo%00bar",
            "/foo%ZZ",
            "/foo%2",
            "/foo\r\nbar",
            "/foo#frag",
            " /leading-space",
        ] {
            assert_eq!(
                normalize_safe_redirect_uri(dangerous),
                "/",
                "Dangerous redirect `{dangerous}` must be rejected"
            );
        }

        // JS string literal escaping prevents </script> and quote/backslash breakout
        let payload = r#""</script><script>alert(1)</script>\'"#;
        let lit = js_string_literal(payload);
        assert!(lit.starts_with('"') && lit.ends_with('"'));
        assert!(!lit.contains("</script>"));
        assert!(!lit.contains('<') && !lit.contains('>'));
        assert!(!lit.contains('\''));

        // Rendered edge pages neutralize open-redirect and script breakout payloads
        let cap_html = build_captcha_page("s1", "demo", "1.2.3.4", 8, "//evil.example");
        assert!(!cap_html.contains("//evil.example"));
        assert!(cap_html.contains("const REDIRECT = \"/\";"));

        let slide_html =
            build_captcha_page_with_mode("s1", "demo", "slide", "1.2.3.4", 8, "/\\evil.example");
        assert!(!slide_html.contains("evil.example"));
        assert!(slide_html.contains("const REDIRECT = \"/\";"));

        let auth_html = build_site_auth_page("demo", "Login", "/ok?a=\";alert(1)//</script>");
        assert!(!auth_html.contains("</script><"));
        assert!(!auth_html.contains("alert(1)//</script>"));

        let wr_html = crate::proxy::vip::build_waiting_room_page(
            "demo",
            "req-1",
            "1.2.3.4",
            1,
            10,
            5,
            5,
            3,
            "//evil.example/steal",
            &CustomErrorPagesConfig::default(),
        );
        assert!(!wr_html.contains("evil.example"));
        assert!(wr_html.contains("const REDIRECT = \"/\";"));
    }

    #[test]
    fn test_cc_limiter_bounded_capacity_under_random_ip_flood() {
        let limiter = CcLimiter::with_capacity(128, 128);
        let mut route = RouteConfig {
            id: "site-flood".into(),
            name: "flood-app".into(),
            ..RouteConfig::default()
        };
        route.cc.enabled = true;
        route.cc.window_secs = 60;
        route.cc.max_requests = 1;
        route.cc.action = CcAction::Block;
        route.cc.ban_secs = 300;

        // Flood 1,000 unique IPs with 2 requests each (creating both window and ban pressure)
        for i in 0..1000u32 {
            let ip = format!("198.51.{}.{}", (i / 250) + 1, (i % 250) + 1);
            let _ = limiter.evaluate(&route, "/", &ip, &[]);
            let _ = limiter.evaluate(&route, "/", &ip, &[]);
        }

        // Memory stays strictly bounded at or below configured caps
        assert!(
            limiter.tracked_windows_count() <= 128,
            "windows exceeded cap: {}",
            limiter.tracked_windows_count()
        );
        assert!(
            limiter.tracked_bans_count() <= 128,
            "bans exceeded cap: {}",
            limiter.tracked_bans_count()
        );

        // Fresh client still gets accurately rate-limited after eviction
        let fresh_ip = "203.0.113.200";
        assert!(limiter.evaluate(&route, "/", fresh_ip, &[]).is_none());
        let blocked = limiter.evaluate(&route, "/", fresh_ip, &[]);
        assert!(blocked.is_some());
        assert_eq!(blocked.unwrap().action, CcAction::Block);
    }

    #[test]
    fn test_challenge_verify_lockout_bounds() {
        let core = crate::pipeline::NanoWafCore::new(crate::config::AppConfig::default());
        let ip = "198.51.100.88";
        assert!(core.check_edge_challenge_lockout(ip).is_none());
        for _ in 0..14 {
            assert!(core.record_edge_challenge_failure(ip).is_none());
        }
        let locked = core.record_edge_challenge_failure(ip);
        assert!(locked.is_some());
        assert!(core.check_edge_challenge_lockout(ip).is_some());
        core.record_edge_challenge_success(ip);
        assert!(core.check_edge_challenge_lockout(ip).is_none());
    }
}
