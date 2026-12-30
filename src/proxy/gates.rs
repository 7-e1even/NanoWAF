//! SafeLine-parity edge protection gates implemented natively in pure Rust:
//! 1. Interactive CAPTCHA / Proof-of-Work Challenge (`/_nanowaf/challenge`)
//! 2. Site Identity Authentication Gateway (`/_nanowaf/auth/login`)
//! 3. HTML / JS Dynamic Protection (runtime randomized obfuscation & anti-scraper shield)
//! 4. Fine-Grained CC Rate Limiter (site & path sliding-window with Challenge/Block/Tarpit/Ban)
//! 5. Modern HTML Block & Rate-Limit Pages for browser clients

use crate::config::{
    bytes_to_hex, constant_time_eq, verify_password, CcAction, CcRule, CustomErrorPagesConfig,
    RouteConfig, SiteAuthConfig, SiteCaptchaConfig, SiteDynamicConfig,
};
use crate::proxy::vip::render_custom_html_template;
use base64::Engine;
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const CAPTCHA_COOKIE_NAME: &str = "nanowaf_cap";
pub const SITE_AUTH_COOKIE_NAME: &str = "nanowaf_site_auth";
pub const CHALLENGE_VERIFY_PATH: &str = "/_nanowaf/challenge/verify";
pub const SITE_AUTH_LOGIN_PATH: &str = "/_nanowaf/auth/login";
pub const SITE_AUTH_LOGOUT_PATH: &str = "/_nanowaf/auth/logout";

fn signing_secret() -> &'static [u8; 32] {
    static SECRET: OnceLock<[u8; 32]> = OnceLock::new();
    SECRET.get_or_init(|| {
        let mut h = Sha256::new();
        if let Ok(env_secret) = std::env::var("NANOWAF_SIGNING_SECRET") {
            h.update(env_secret.as_bytes());
        } else {
            h.update(uuid::Uuid::new_v4().as_bytes());
            h.update(uuid::Uuid::new_v4().as_bytes());
        }
        h.finalize().into()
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
    cfg.paths.iter().any(|p| !p.is_empty() && path.starts_with(p))
}

pub fn issue_captcha_cookie(site_id: &str, client_ip: &str, ua: &str, ttl_secs: u64) -> String {
    let exp = now_unix_secs() + ttl_secs.max(60);
    let ua_hash = &hmac_sha256_hex(ua)[..12];
    let payload = format!("{site_id}|{client_ip}|{ua_hash}|{exp}");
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
    if parts.len() != 4 {
        return false;
    }
    let Ok(exp) = parts[3].parse::<u64>() else {
        return false;
    };
    if now_unix_secs() > exp {
        return false;
    }
    let ua_hash = &hmac_sha256_hex(ua)[..12];
    parts[0] == site_id && parts[1] == client_ip && parts[2] == ua_hash
}

pub fn issue_challenge_ticket(site_id: &str, client_ip: &str, difficulty: u8) -> (String, String) {
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let ts = now_unix_secs();
    let diff = difficulty.clamp(6, 20);
    let data = format!("{nonce}|{site_id}|{client_ip}|{diff}|{ts}");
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
    if parts.len() != 5 {
        return Err("invalid_ticket_fields");
    }
    let (nonce, t_site, t_ip) = (parts[0], parts[1], parts[2]);
    let diff: u8 = parts[3].parse().map_err(|_| "bad_difficulty")?;
    let ts: u64 = parts[4].parse().map_err(|_| "bad_timestamp")?;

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
    Ok(())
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
    let safe_redirect = html_escape(redirect_uri);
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
const REDIRECT = "{safe_redirect}";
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
    if !cfg.enabled || cfg.users.is_empty() {
        return false;
    }
    !cfg.exclude_paths
        .iter()
        .any(|ex| !ex.is_empty() && path.starts_with(ex))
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
    let safe_redirect = html_escape(redirect_uri);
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
      redirect: '{safe_redirect}'
    }})
  }});
  if (r.ok) {{
    window.location.href = '{safe_redirect}' || '/';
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

#[derive(Default)]
pub struct CcLimiter {
    windows: DashMap<String, VecDeque<Instant>>,
    bans: DashMap<String, (Instant, CcAction, String)>,
}

impl CcLimiter {
    pub fn new() -> Self {
        Self::default()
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
        let now = Instant::now();

        // Check active per-site CC rule first
        if route.cc.enabled && route.cc.max_requests > 0 {
            let key = format!("site:{}:{}", route.id, client_ip);
            if let Some(hit) = self.check_bucket(
                &key,
                now,
                route.cc.window_secs.max(1),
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
            if let Some(ref sid) = rule.site_id {
                if !sid.is_empty() && sid != &route.id && sid != &route.name {
                    continue;
                }
            }
            if !path.starts_with(&rule.path_prefix) {
                continue;
            }
            let key = format!("rule:{}:{}", rule.id, client_ip);
            if let Some(hit) = self.check_bucket(
                &key,
                now,
                rule.window_secs.max(1),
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

    #[allow(clippy::too_many_arguments)]
    fn check_bucket(
        &self,
        key: &str,
        now: Instant,
        window_secs: u64,
        max_requests: u32,
        action: CcAction,
        ban_secs: u64,
        rule_name: String,
    ) -> Option<CcDecision> {
        if let Some(ban) = self.bans.get(key) {
            if now < ban.0 {
                return Some(CcDecision {
                    action: ban.1,
                    rule_name: ban.2.clone(),
                    count: max_requests + 1,
                    limit: max_requests,
                    window_secs,
                    ban_secs: ban.0.duration_since(now).as_secs(),
                });
            }
        }
        self.bans.remove(key);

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
            if ban_secs > 0 && action != CcAction::Challenge {
                self.bans.insert(
                    key.to_string(),
                    (now + Duration::from_secs(ban_secs), action, rule_name.clone()),
                );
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
    // Key formats: "site:<site_id>:<ip>" or "rule:<rule_id>:<ip>"
    // Note: IPv6 addresses contain ':', so split first two colons only!
    let mut parts = key.splitn(3, ':');
    let _kind = parts.next();
    let _id = parts.next();
    parts.next().unwrap_or(key).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_challenge_telemetry_catches_browser_automation_and_allows_human() {
        let chrome_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";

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
        };
        let hv = evaluate_challenge_telemetry(&human, chrome_ua);
        assert!(!hv.suspicious, "Human telemetry must pass, got {:?}", hv);

        let keyboard_human = ChallengeTelemetry {
            trusted_click: Some(true),
            pointer_events: 1,
            click_coords_nonzero: false,
            dwell_ms: 500,
            ..Default::default()
        };
        assert!(!evaluate_challenge_telemetry(&keyboard_human, chrome_ua).suspicious);

        let playwright = ChallengeTelemetry {
            webdriver: true,
            trusted_click: Some(true),
            pointer_events: 3,
            dwell_ms: 400,
            ..Default::default()
        };
        let pv = evaluate_challenge_telemetry(&playwright, chrome_ua);
        assert!(pv.suspicious && pv.reasons.contains(&"navigator_webdriver"));

        let synthetic = ChallengeTelemetry {
            trusted_click: Some(false),
            pointer_events: 0,
            dwell_ms: 15,
            ..Default::default()
        };
        let sv = evaluate_challenge_telemetry(&synthetic, chrome_ua);
        assert!(sv.suspicious && sv.reasons.contains(&"untrusted_synthetic_click"));

        let cdp = ChallengeTelemetry {
            automation_flags: 1,
            trusted_click: Some(true),
            ..Default::default()
        };
        let cv = evaluate_challenge_telemetry(&cdp, chrome_ua);
        assert!(cv.suspicious && cv.reasons.contains(&"automation_runtime_markers"));
    }
}
