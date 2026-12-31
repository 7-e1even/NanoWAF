//! Multi-User RBAC, Pure-Rust RFC 6238 TOTP 2FA, and Pure-Rust SVG Login Image CAPTCHA.

use dashmap::DashMap;
use ring::hmac;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const VALID_ROLES: &[&str] = &["super_admin", "admin", "operator", "auditor", "read_only"];

pub fn normalize_role(role: &str) -> String {
    let l = role.trim().to_ascii_lowercase();
    if VALID_ROLES.contains(&l.as_str()) {
        l
    } else {
        "read_only".to_string()
    }
}

pub fn role_rank(role: &str) -> u8 {
    match role.trim().to_ascii_lowercase().as_str() {
        "super_admin" => 5,
        "admin" => 4,
        "operator" => 3,
        "auditor" => 2,
        _ => 1,
    }
}

fn is_secret_bearing_config_path(path: &str) -> bool {
    path.starts_with("/api/console/tokens")
        || path.starts_with("/api/console/security")
        || path.starts_with("/api/cluster")
        || path.starts_with("/api/sso")
        || path.starts_with("/api/alerts")
        || path.starts_with("/api/ai")
}

/// Evaluate whether `role` is allowed to invoke `method` on `path`.
pub fn role_allows(role: &str, method: &str, path: &str) -> bool {
    let m = method.to_ascii_uppercase();
    let is_read = m == "GET" || m == "HEAD" || m == "OPTIONS";

    // Always allow authenticated users to sign out, check own profile, change own password, or run read-only simulations
    if path == "/api/auth/me"
        || path == "/api/auth/logout"
        || path == "/api/auth/password"
        || path == "/api/simulate"
        || path == "/api/geo/lookup"
    {
        return true;
    }

    match role {
        "super_admin" => true,
        "admin" => {
            // Cluster master pairing token rotation is strictly super_admin-only;
            // additional super_admin account & security guards are enforced inside handlers.
            if path == "/api/cluster/pairing-token" {
                return false;
            }
            true
        }
        "operator" => {
            if is_read {
                return !path.starts_with("/api/console/users")
                    && !path.starts_with("/api/logs/audit")
                    && !is_secret_bearing_config_path(path);
            }
            // Operators can manage sites, certs, rules, ip-lists, cc-rules, bans, reports, replay, waiting-room
            path.starts_with("/api/sites")
                || path.starts_with("/api/site-groups")
                || path.starts_with("/api/stream-routes")
                || path.starts_with("/api/certs")
                || path.starts_with("/api/dns-providers")
                || path.starts_with("/api/rules")
                || path.starts_with("/api/plugins")
                || path.starts_with("/api/rule-subscriptions")
                || path.starts_with("/api/ip-lists")
                || path.starts_with("/api/ip-groups")
                || path.starts_with("/api/ja4-rules")
                || path.starts_with("/api/cc-rules")
                || path.starts_with("/api/policy/")
                || path.starts_with("/api/bans")
                || path.starts_with("/api/quarantine")
                || path.starts_with("/api/events/")
                || path.starts_with("/api/reports")
                || path.starts_with("/api/waiting-room")
                || path.starts_with("/api/schemas")
                || path == "/api/mode"
        }
        "auditor" => {
            if is_read {
                return !is_secret_bearing_config_path(path);
            }
            // Auditors can generate reports and run AI log analysis, nothing else
            path == "/api/reports/generate" || path.ends_with("/ai-analyze")
        }
        _ => {
            // read_only: GET only, excluding user/token/audit and secret-bearing config endpoints
            is_read
                && !path.starts_with("/api/console/users")
                && !path.starts_with("/api/logs/audit")
                && !is_secret_bearing_config_path(path)
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 6238 TOTP (HMAC-SHA1, 30s step, 6 digits, Base32 secret)
// ---------------------------------------------------------------------------

const BASE32_ALPHA: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn generate_totp_secret_base32() -> String {
    let u = uuid::Uuid::new_v4();
    let bytes = u.as_bytes(); // 16 bytes = 128-bit secret
    base32_encode(bytes)
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1f) as usize;
            out.push(BASE32_ALPHA[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1f) as usize;
        out.push(BASE32_ALPHA[idx] as char);
    }
    out
}

pub fn base32_decode(raw: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in raw.bytes() {
        if ch == b'=' || ch == b' ' || ch == b'-' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            b'A'..=b'Z' => (ch.to_ascii_uppercase() - b'A') as u32,
            b'2'..=b'7' => (ch - b'2' + 26) as u32,
            _ => return None,
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

pub fn totp_code_for_time(secret_b32: &str, unix_secs: u64) -> Option<String> {
    let key_bytes = base32_decode(secret_b32)?;
    if key_bytes.is_empty() {
        return None;
    }
    let counter = unix_secs / 30;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key_bytes);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let hash = tag.as_ref();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let bin = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    Some(format!("{:06}", bin % 1_000_000))
}

/// Verify a 6-digit RFC 6238 TOTP code with ±1 time-step (30s) clock drift tolerance.
pub fn verify_totp_code(secret_b32: &str, code: &str) -> bool {
    let clean = code.trim();
    if clean.len() != 6 || !clean.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for delta in [-30i64, 0, 30] {
        let t = (now as i64 + delta).max(0) as u64;
        if let Some(expected) = totp_code_for_time(secret_b32, t) {
            if crate::config::constant_time_eq(expected.as_bytes(), clean.as_bytes()) {
                return true;
            }
        }
    }
    false
}

pub fn build_otpauth_uri(issuer: &str, username: &str, secret_b32: &str) -> String {
    let iss = issuer.trim().replace(' ', "%20");
    let user = username.trim().replace(' ', "%20");
    format!("otpauth://totp/{iss}:{user}?secret={secret_b32}&issuer={iss}&digits=6&period=30")
}

// ---------------------------------------------------------------------------
// Pure-Rust SVG Image CAPTCHA for Console Login
// ---------------------------------------------------------------------------

const CAPTCHA_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub struct LoginCaptchaStore {
    challenges: DashMap<String, (String, Instant)>,
}

impl Default for LoginCaptchaStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginCaptchaStore {
    pub fn new() -> Self {
        Self {
            challenges: DashMap::new(),
        }
    }

    /// Generate a new `(captcha_id, svg_markup)` pair valid for 5 minutes (single-use).
    pub fn generate(&self) -> (String, String) {
        let now = Instant::now();
        if self.challenges.len() > 4096 {
            self.challenges
                .retain(|_, (_, exp)| *exp > now);
        }
        let u = uuid::Uuid::new_v4();
        let rb = u.as_bytes();
        let mut answer = String::with_capacity(4);
        for i in 0..4 {
            let idx = (rb[i] as usize) % CAPTCHA_CHARS.len();
            answer.push(CAPTCHA_CHARS[idx] as char);
        }
        let id = format!("cap-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        self.challenges
            .insert(id.clone(), (answer.clone(), now + Duration::from_secs(300)));

        let mut glyphs = String::new();
        let palette = ["#ea580c", "#0f766e", "#1d4ed8", "#7c3aed"];
        for (i, ch) in answer.chars().enumerate() {
            let x = 22 + i * 28 + ((rb[4 + i] % 6) as usize);
            let y = 28 + ((rb[8 + i] % 8) as usize);
            let rot = (rb[12 + i] as i32 % 28) - 14;
            let color = palette[(rb[i] as usize) % palette.len()];
            glyphs.push_str(&format!(
                r#"<text x="{x}" y="{y}" fill="{color}" font-size="24" font-weight="700" font-family="ui-monospace,monospace" transform="rotate({rot} {x} {y})">{ch}</text>"#
            ));
        }
        let y1 = 10 + (rb[0] % 24);
        let y2 = 12 + (rb[1] % 24);
        let y3 = 8 + (rb[2] % 28);
        let y4 = 10 + (rb[3] % 26);
        let svg = format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="144" height="42" viewBox="0 0 144 42"><rect width="144" height="42" rx="6" fill="#f4f4f5"/><path d="M4 {y1} Q 72 {y2} 140 {y3}" stroke="#a1a1aa" stroke-width="1.3" fill="none" opacity="0.65"/><path d="M8 {y4} Q 72 {y1} 136 {y2}" stroke="#d4d4d8" stroke-width="1.2" fill="none"/>{glyphs}</svg>"##
        );
        (id, svg)
    }

    pub fn verify(&self, id: &str, answer: &str) -> bool {
        let Some((_, (expected, expires))) = self.challenges.remove(id.trim()) else {
            return false;
        };
        if Instant::now() > expires {
            return false;
        }
        expected.eq_ignore_ascii_case(answer.trim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rbac_totp_and_login_captcha() {
        assert!(role_allows("super_admin", "DELETE", "/api/console/users/1"));
        assert!(role_allows("operator", "POST", "/api/rules"));
        assert!(!role_allows("operator", "POST", "/api/console/users"));
        assert!(role_allows("auditor", "GET", "/api/logs/audit"));
        assert!(role_allows("auditor", "POST", "/api/reports/generate"));
        assert!(!role_allows("auditor", "DELETE", "/api/sites/default"));
        assert!(role_allows("read_only", "GET", "/api/sites"));
        assert!(!role_allows("read_only", "POST", "/api/rules"));

        // RFC 6238 test vector: key "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        assert_eq!(totp_code_for_time(rfc_secret, 59).as_deref(), Some("287082"));
        let secret = generate_totp_secret_base32();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let code = totp_code_for_time(&secret, now).unwrap();
        assert!(verify_totp_code(&secret, &code));
        assert!(!verify_totp_code(&secret, "000000") || code == "000000");

        let cap = LoginCaptchaStore::new();
        let (id, svg) = cap.generate();
        assert!(svg.contains("<svg") && svg.contains("</svg>"));
        let ans = cap.challenges.get(&id).unwrap().0.clone();
        assert!(cap.verify(&id, &ans.to_ascii_lowercase()));
        // Single-use: second attempt rejected
        assert!(!cap.verify(&id, &ans));
    }
}
