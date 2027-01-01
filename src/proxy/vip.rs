//! SafeLine Pro / Commercial VIP-parity edge engines implemented natively in pure Rust:
//! 1. Waiting Room (unlimited concurrency slot manager + FIFO queue + auto-polling page)
//! 2. Web Anti-Tamper Integrity Guard (SHA-256 baseline check + automatic snapshot restore)
//! 3. Unified SSO Session Center (`nanowaf_sso` shared across all SSO-enabled applications)
//! 4. Custom White-Label HTML Error / Maintenance Page Renderer
//! 5. Security Protection Report Exporters (Standalone Printable HTML & Markdown)

use crate::config::{
    bytes_to_hex, constant_time_eq, path_matches_prefix, CustomErrorPagesConfig, GlobalSsoConfig,
    RouteConfig, SiteHeaderRule, SiteTamperConfig, SiteWaitingRoomConfig,
};
use crate::proxy::gates::{
    extract_cookie, hmac_sha256_hex, html_escape, js_string_literal, normalize_safe_redirect_uri,
    now_unix_secs,
};
use crate::telemetry::SavedReport;
use base64::Engine;
use dashmap::DashMap;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

pub const WAITING_ROOM_COOKIE_NAME: &str = "nanowaf_wr";
pub const WAITING_ROOM_STATUS_PATH: &str = "/_nanowaf/waiting-room/status";
pub const SSO_COOKIE_NAME: &str = "nanowaf_sso";

const BRAND_LOGO_SVG: &str = include_str!("../../assets/logo.svg");

// ---------------------------------------------------------------------------
// 1. Waiting Room (Unlimited Concurrency Queue Manager)
// ---------------------------------------------------------------------------

struct SiteQueueState {
    active: HashMap<String, Instant>,
    queue: VecDeque<(String, Instant)>,
}

impl SiteQueueState {
    fn new() -> Self {
        Self {
            active: HashMap::new(),
            queue: VecDeque::new(),
        }
    }

    fn prune_and_promote(&mut self, max_concurrent: usize, session_timeout_secs: u64, now: Instant) {
        let active_ttl = Duration::from_secs(session_timeout_secs.max(15));
        self.active
            .retain(|_, last_seen| now.duration_since(*last_seen) < active_ttl);
        // Drop waiters that stopped polling for > 45s
        let waiter_ttl = Duration::from_secs(45);
        self.queue
            .retain(|(_, last_poll)| now.duration_since(*last_poll) < waiter_ttl);
        while self.active.len() < max_concurrent {
            let Some((tok, _)) = self.queue.pop_front() else {
                break;
            };
            self.active.insert(tok, now);
        }
    }
}

#[derive(Debug, Clone)]
pub enum WaitingRoomDecision {
    Admitted {
        set_cookie_token: Option<String>,
    },
    Queued {
        set_cookie_token: String,
        position: usize,
        queue_len: usize,
        active_count: usize,
        max_concurrent: usize,
        eta_secs: u64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct WaitingRoomSiteStatus {
    pub site_id: String,
    pub site_name: String,
    pub enabled: bool,
    pub max_concurrent: usize,
    pub session_timeout_secs: u64,
    pub active_count: usize,
    pub queued_count: usize,
}

pub struct WaitingRoomManager {
    sites: DashMap<String, SiteQueueState>,
}

impl Default for WaitingRoomManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitingRoomManager {
    pub fn new() -> Self {
        Self {
            sites: DashMap::new(),
        }
    }

    pub fn applies_to_path(cfg: &SiteWaitingRoomConfig, path: &str) -> bool {
        if !cfg.enabled {
            return false;
        }
        if cfg.paths.is_empty() {
            return true;
        }
        cfg.paths
            .iter()
            .any(|p| path_matches_prefix(path, p))
    }

    pub fn evaluate(
        &self,
        site_id: &str,
        cfg: &SiteWaitingRoomConfig,
        cookie_hdr: Option<&str>,
    ) -> WaitingRoomDecision {
        let now = Instant::now();
        let max_c = cfg.max_concurrent.max(1);
        let timeout = cfg.session_timeout_secs.max(15);

        let existing_token = extract_cookie(cookie_hdr, WAITING_ROOM_COOKIE_NAME)
            .and_then(|raw| verify_wr_cookie(raw, site_id));

        let mut st = self
            .sites
            .entry(site_id.to_string())
            .or_insert_with(SiteQueueState::new);
        st.prune_and_promote(max_c, timeout, now);

        if let Some(ref tid) = existing_token {
            if let Some(ts) = st.active.get_mut(tid) {
                *ts = now;
                return WaitingRoomDecision::Admitted {
                    set_cookie_token: None,
                };
            }
            // Refresh position if already queued
            if let Some(pos) = st.queue.iter().position(|(t, _)| t == tid) {
                if let Some(entry) = st.queue.get_mut(pos) {
                    entry.1 = now;
                }
                if pos == 0 && st.active.len() < max_c {
                    st.queue.pop_front();
                    st.active.insert(tid.clone(), now);
                    return WaitingRoomDecision::Admitted {
                        set_cookie_token: None,
                    };
                }
                let qlen = st.queue.len();
                let eta = ((pos + 1) as u64).saturating_mul(3).max(3);
                return WaitingRoomDecision::Queued {
                    set_cookie_token: sign_wr_cookie(site_id, tid),
                    position: pos + 1,
                    queue_len: qlen,
                    active_count: st.active.len(),
                    max_concurrent: max_c,
                    eta_secs: eta,
                };
            }
        }

        // New visitor (or expired token): mint fresh token ID
        let tid = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
        let signed = sign_wr_cookie(site_id, &tid);
        if st.active.len() < max_c && st.queue.is_empty() {
            st.active.insert(tid, now);
            WaitingRoomDecision::Admitted {
                set_cookie_token: Some(signed),
            }
        } else {
            st.queue.push_back((tid, now));
            let pos = st.queue.len();
            let eta = (pos as u64).saturating_mul(3).max(3);
            WaitingRoomDecision::Queued {
                set_cookie_token: signed,
                position: pos,
                queue_len: pos,
                active_count: st.active.len(),
                max_concurrent: max_c,
                eta_secs: eta,
            }
        }
    }

    pub fn clear_site(&self, site_id: &str) {
        self.sites.remove(site_id);
    }

    pub fn clear_all(&self) {
        self.sites.clear();
    }

    pub fn status_snapshot(&self, routes: &[RouteConfig]) -> Vec<WaitingRoomSiteStatus> {
        let now = Instant::now();
        routes
            .iter()
            .map(|r| {
                let (active_count, queued_count) = if let Some(mut st) = self.sites.get_mut(&r.id) {
                    st.prune_and_promote(
                        r.waiting_room.max_concurrent.max(1),
                        r.waiting_room.session_timeout_secs.max(15),
                        now,
                    );
                    (st.active.len(), st.queue.len())
                } else {
                    (0, 0)
                };
                WaitingRoomSiteStatus {
                    site_id: r.id.clone(),
                    site_name: r.name.clone(),
                    enabled: r.waiting_room.enabled,
                    max_concurrent: r.waiting_room.max_concurrent,
                    session_timeout_secs: r.waiting_room.session_timeout_secs,
                    active_count,
                    queued_count,
                }
            })
            .collect()
    }
}

fn sign_wr_cookie(site_id: &str, token_id: &str) -> String {
    let payload = format!("{site_id}|{token_id}");
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let mac = &hmac_sha256_hex(&format!("wr:{payload}"))[..24];
    format!("{enc}.{mac}")
}

fn verify_wr_cookie(raw: &str, site_id: &str) -> Option<String> {
    let (enc, mac) = raw.split_once('.')?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(enc)
        .ok()?;
    let payload = String::from_utf8(bytes).ok()?;
    let expected = &hmac_sha256_hex(&format!("wr:{payload}"))[..24];
    if !constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
        return None;
    }
    let (s, tid) = payload.split_once('|')?;
    if s == site_id && !tid.is_empty() {
        Some(tid.to_string())
    } else {
        None
    }
}

pub fn build_waiting_room_page(
    site_name: &str,
    request_id: &str,
    client_ip: &str,
    position: usize,
    queue_len: usize,
    active_count: usize,
    max_concurrent: usize,
    eta_secs: u64,
    redirect_uri: &str,
    pages: &CustomErrorPagesConfig,
) -> String {
    if !pages.waiting_room_465_html.trim().is_empty() {
        return render_custom_html_template(
            &pages.waiting_room_465_html,
            site_name,
            request_id,
            &format!("Queue position #{position}/{queue_len} (active {active_count}/{max_concurrent})"),
            client_ip,
            &pages.accent_color,
        );
    }
    let safe_site = html_escape(site_name);
    let js_redirect = js_string_literal(&normalize_safe_redirect_uri(redirect_uri));
    let accent = safe_css_color(&pages.accent_color);
    let pct = if queue_len == 0 {
        95
    } else {
        (100usize.saturating_sub((position * 80) / queue_len.max(1))).clamp(15, 95)
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Waiting Room · {safe_site}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}}
  .card{{width:100%;max-width:460px;background:#fff;border:1px solid #e4e4e7;border-radius:14px;padding:32px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
  .logo{{width:56px;height:56px;margin:0 auto 14px}}
  .logo svg{{width:56px;height:56px}}
  h1{{font-size:20px;font-weight:600;margin:0 0 8px}}
  p{{font-size:13px;color:#71717a;margin:0 0 22px;line-height:1.6}}
  .stats{{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:18px}}
  .stat{{background:#fafafa;border:1px solid #e4e4e7;border-radius:10px;padding:12px}}
  .stat-label{{font-size:11px;color:#71717a}}
  .stat-val{{font-size:20px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums}}
  .bar-wrap{{height:8px;background:#f4f4f5;border-radius:999px;overflow:hidden;margin-bottom:12px}}
  .bar{{height:100%;background:{accent};width:{pct}%;transition:width .4s ease}}
  .hint{{font-size:12px;color:#52525b}}
  .meta{{margin-top:20px;font-size:11px;color:#a1a1aa}}
</style>
</head>
<body>
<div class="card">
  <div class="logo">{BRAND_LOGO_SVG}</div>
  <h1>You are in the waiting room</h1>
  <p><b>{safe_site}</b> is experiencing high traffic. Your place in line is reserved and you will be redirected automatically when it is your turn.</p>
  <div class="stats">
    <div class="stat"><div class="stat-label">Queue Position</div><div class="stat-val" id="pos">#{position}</div></div>
    <div class="stat"><div class="stat-label">Estimated Wait</div><div class="stat-val" id="eta">~{eta_secs}s</div></div>
  </div>
  <div class="bar-wrap"><div class="bar" id="bar"></div></div>
  <div class="hint" id="hint">Active {active_count} / {max_concurrent} · {queue_len} waiting · Auto-refreshes every 3s</div>
  <div class="meta">Protected by NanoWAF Waiting Room</div>
</div>
<script>
const REDIRECT = {js_redirect};
async function poll() {{
  try {{
    const res = await fetch('{WAITING_ROOM_STATUS_PATH}?target=' + encodeURIComponent(REDIRECT), {{ credentials: 'same-origin' }});
    const d = await res.json();
    if (d.admitted) {{
      document.getElementById('hint').textContent = 'It is your turn, redirecting...';
      document.getElementById('bar').style.width = '100%';
      setTimeout(() => location.replace(REDIRECT || '/'), 250);
      return;
    }}
    if (d.position) document.getElementById('pos').textContent = '#' + d.position;
    if (d.eta_secs !== undefined) document.getElementById('eta').textContent = '~' + d.eta_secs + 's';
    document.getElementById('hint').textContent = 'Active ' + d.active_count + ' / ' + d.max_concurrent + ' · ' + d.queue_len + ' waiting · Auto-refreshing';
  }} catch (e) {{}}
  setTimeout(poll, 3000);
}}
setTimeout(poll, 2500);
</script>
</body>
</html>"#
    )
}

// ---------------------------------------------------------------------------
// 2. Web Anti-Tamper Integrity Guard
// ---------------------------------------------------------------------------

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    bytes_to_hex(&h.finalize())
}

#[derive(Debug, Clone)]
pub enum TamperCheckResult {
    Clean,
    Tampered {
        path: String,
        expected_sha256: String,
        actual_sha256: String,
        auto_restore: bool,
        alert_only: bool,
        restore_body: String,
        restore_content_type: String,
    },
}

pub fn check_response_tamper(
    cfg: &SiteTamperConfig,
    path: &str,
    status: u16,
    body: &[u8],
) -> TamperCheckResult {
    if !cfg.enabled || status != 200 || cfg.baselines.is_empty() {
        return TamperCheckResult::Clean;
    }
    let norm = normalize_tamper_path(path);
    let Some(baseline) = cfg
        .baselines
        .iter()
        .find(|b| normalize_tamper_path(&b.path) == norm)
    else {
        return TamperCheckResult::Clean;
    };
    let actual = sha256_hex(body);
    if constant_time_eq(actual.as_bytes(), baseline.sha256.as_bytes()) {
        return TamperCheckResult::Clean;
    }
    TamperCheckResult::Tampered {
        path: baseline.path.clone(),
        expected_sha256: baseline.sha256.clone(),
        actual_sha256: actual,
        auto_restore: cfg.auto_restore && !baseline.snapshot_body.is_empty(),
        alert_only: cfg.alert_only,
        restore_body: baseline.snapshot_body.clone(),
        restore_content_type: baseline.content_type.clone(),
    }
}

pub fn normalize_tamper_path(path: &str) -> String {
    let p = path.split('?').next().unwrap_or(path).trim();
    if p.is_empty() || p == "/" {
        "/".to_string()
    } else {
        p.trim_end_matches('/').to_string()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TamperDiffLine {
    /// "same" | "removed" | "added"
    pub kind: String,
    pub line_no: usize,
    pub text: String,
}

/// Compact line-level diff between verified baseline snapshot and live/tampered content.
pub fn compute_line_diff(expected: &str, actual: &str, max_lines: usize) -> Vec<TamperDiffLine> {
    let exp_lines: Vec<&str> = expected.lines().collect();
    let act_lines: Vec<&str> = actual.lines().collect();
    let mut out = Vec::new();
    let max_len = exp_lines.len().max(act_lines.len()).min(max_lines);
    for i in 0..max_len {
        let e = exp_lines.get(i).copied();
        let a = act_lines.get(i).copied();
        match (e, a) {
            (Some(el), Some(al)) if el == al => out.push(TamperDiffLine {
                kind: "same".into(),
                line_no: i + 1,
                text: el.chars().take(240).collect(),
            }),
            (Some(el), Some(al)) => {
                out.push(TamperDiffLine {
                    kind: "removed".into(),
                    line_no: i + 1,
                    text: el.chars().take(240).collect(),
                });
                out.push(TamperDiffLine {
                    kind: "added".into(),
                    line_no: i + 1,
                    text: al.chars().take(240).collect(),
                });
            }
            (Some(el), None) => out.push(TamperDiffLine {
                kind: "removed".into(),
                line_no: i + 1,
                text: el.chars().take(240).collect(),
            }),
            (None, Some(al)) => out.push(TamperDiffLine {
                kind: "added".into(),
                line_no: i + 1,
                text: al.chars().take(240).collect(),
            }),
            (None, None) => break,
        }
    }
    out
}

/// Inject a non-intrusive repeating SVG text watermark overlay into an HTML document.
pub fn inject_html_watermark(html: &[u8], raw_text: &str, site_name: &str, client_ip: &str) -> Option<Vec<u8>> {
    let rendered = raw_text
        .trim()
        .replace("{{site}}", site_name)
        .replace("{{client_ip}}", client_ip);
    if rendered.is_empty() {
        return None;
    }
    let body_str = std::str::from_utf8(html).ok()?;
    let safe_txt = html_escape(&rendered);
    let svg = format!(
        r#"<svg xmlns='http://www.w3.org/2000/svg' width='260' height='160'><text x='15' y='90' fill='rgba(128,128,128,0.14)' font-size='14' font-family='sans-serif' transform='rotate(-24 130 80)'>{safe_txt}</text></svg>"#
    );
    let svg_b64 = base64::engine::general_purpose::STANDARD.encode(svg.as_bytes());
    let overlay = format!(
        r#"<div aria-hidden="true" style="position:fixed;inset:0;pointer-events:none;z-index:2147483647;background-image:url('data:image/svg+xml;base64,{svg_b64}');background-repeat:repeat"></div>"#
    );
    let lower = body_str.to_ascii_lowercase();
    let out = if let Some(pos) = lower.rfind("</body>") {
        let mut s = String::with_capacity(body_str.len() + overlay.len());
        s.push_str(&body_str[..pos]);
        s.push_str(&overlay);
        s.push_str(&body_str[pos..]);
        s
    } else {
        format!("{body_str}{overlay}")
    };
    Some(out.into_bytes())
}

// ---------------------------------------------------------------------------
// 3. Unified SSO Session Center
// ---------------------------------------------------------------------------

pub fn issue_sso_cookie(username: &str, ttl_secs: u64) -> String {
    let exp = now_unix_secs() + ttl_secs.max(60);
    let payload = format!("sso|{username}|{exp}");
    let mac = &hmac_sha256_hex(&format!("sso_auth:{payload}"))[..32];
    let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
    format!("{enc}.{mac}")
}

pub fn verify_sso_cookie(cookie_hdr: Option<&str>) -> Option<String> {
    let raw = extract_cookie(cookie_hdr, SSO_COOKIE_NAME)?;
    let (enc, mac) = raw.split_once('.')?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(enc)
        .ok()?;
    let payload = String::from_utf8(bytes).ok()?;
    let expected = &hmac_sha256_hex(&format!("sso_auth:{payload}"))[..32];
    if !constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
        return None;
    }
    let parts: Vec<&str> = payload.split('|').collect();
    if parts.len() != 3 || parts[0] != "sso" {
        return None;
    }
    let exp = parts[2].parse::<u64>().ok()?;
    if now_unix_secs() > exp {
        return None;
    }
    Some(parts[1].to_string())
}

/// Verify the SSO cookie AND confirm the user is still permitted by current `GlobalSsoConfig`
/// (not deleted from local SSO users, and not rejected/pending in external approvals).
pub fn verify_sso_cookie_for_config(
    cookie_hdr: Option<&str>,
    sso: &GlobalSsoConfig,
) -> Option<String> {
    let username = verify_sso_cookie(cookie_hdr)?;
    if sso
        .users
        .iter()
        .any(|u| u.username == username && !u.password_hash.is_empty())
    {
        return Some(username);
    }
    // Check external user approvals: explicitly rejected/pending users are immediately revoked
    let ext_records: Vec<&crate::config::SsoUserApproval> = sso
        .external_users
        .iter()
        .filter(|u| u.username.eq_ignore_ascii_case(&username))
        .collect();
    if !ext_records.is_empty() {
        if ext_records.iter().any(|u| u.status == "approved")
            && !ext_records.iter().any(|u| u.status == "rejected")
        {
            return Some(username);
        }
        return None;
    }
    // Backward compatibility: if an enabled auto-approve provider exists and user is not in local/external lists
    if sso.providers.iter().any(|p| p.enabled && p.auto_approve) {
        return Some(username);
    }
    None
}

// ---------------------------------------------------------------------------
// 4. Custom White-Label HTML Pages, Maintenance Mode & Header Rewrite Helpers
// ---------------------------------------------------------------------------

pub fn safe_css_color(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with('#')
        && (t.len() == 4 || t.len() == 7)
        && t[1..].chars().all(|c| c.is_ascii_hexdigit())
    {
        t.to_string()
    } else {
        "#ea580c".to_string()
    }
}

pub fn render_custom_html_template(
    template: &str,
    site_name: &str,
    request_id: &str,
    reason: &str,
    client_ip: &str,
    accent_color: &str,
) -> String {
    template
        .replace("{{site_name}}", &html_escape(site_name))
        .replace("{{request_id}}", &html_escape(request_id))
        .replace("{{reason}}", &html_escape(reason))
        .replace("{{client_ip}}", &html_escape(client_ip))
        .replace("{{accent_color}}", &safe_css_color(accent_color))
}

pub fn build_maintenance_page(
    site_name: &str,
    request_id: &str,
    client_ip: &str,
    pages: &CustomErrorPagesConfig,
) -> String {
    if !pages.maintenance_503_html.trim().is_empty() {
        return render_custom_html_template(
            &pages.maintenance_503_html,
            site_name,
            request_id,
            "MAINTENANCE_MODE",
            client_ip,
            &pages.accent_color,
        );
    }
    let safe_site = html_escape(site_name);
    let safe_id = html_escape(request_id);
    let accent = safe_css_color(&pages.accent_color);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Under Maintenance · {safe_site}</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}}
  .card{{width:100%;max-width:460px;background:#fff;border:1px solid #e4e4e7;border-radius:14px;padding:34px;text-align:center}}
  .logo{{width:56px;height:56px;margin:0 auto 14px}}
  .logo svg{{width:56px;height:56px}}
  .badge{{display:inline-block;padding:4px 10px;border-radius:999px;background:#fff7ed;color:{accent};border:1px solid #fed7aa;font-size:12px;font-weight:600;margin-bottom:14px}}
  h1{{font-size:20px;font-weight:600;margin:0 0 8px}}
  p{{font-size:13px;color:#71717a;margin:0 0 18px;line-height:1.6}}
  .meta{{font-size:11px;color:#a1a1aa;font-family:ui-monospace,monospace}}
</style>
</head>
<body>
<div class="card">
  <div class="logo">{BRAND_LOGO_SVG}</div>
  <div class="badge">503 Maintenance</div>
  <h1>{safe_site} is under maintenance</h1>
  <p>The administrator has temporarily placed this site in maintenance mode. Service will resume shortly.</p>
  <div class="meta">Event ID: {safe_id}</div>
</div>
</body>
</html>"#
    )
}

pub fn apply_header_rules_to_map(
    headers: &mut http::HeaderMap,
    rules: &[SiteHeaderRule],
    phase: &str,
) {
    for r in rules {
        if !r.enabled || !r.phase.eq_ignore_ascii_case(phase) {
            continue;
        }
        let name_str = r.name.trim();
        if name_str.is_empty() {
            continue;
        }
        let Ok(hname) = http::header::HeaderName::from_bytes(name_str.as_bytes()) else {
            continue;
        };
        match r.action.to_ascii_lowercase().as_str() {
            "remove" => {
                headers.remove(&hname);
            }
            "add" => {
                if let Ok(hval) = http::header::HeaderValue::from_str(r.value.trim()) {
                    headers.append(hname, hval);
                }
            }
            _ => {
                if let Ok(hval) = http::header::HeaderValue::from_str(r.value.trim()) {
                    headers.insert(hname, hval);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Security Protection Report Exporters (HTML / Markdown)
// ---------------------------------------------------------------------------

pub fn render_report_markdown(r: &SavedReport) -> String {
    let mut md = String::new();
    md.push_str(&format!("# {} — NanoWAF Security Report\n\n", r.name));
    md.push_str(&format!("- **Report ID**: `{}`\n", r.id));
    md.push_str(&format!("- **Generated**: {}\n", r.created_at));
    md.push_str(&format!(
        "- **Scope**: {}\n",
        r.site_filter.as_deref().unwrap_or("All protected sites")
    ));
    md.push_str(&format!("- **Window**: Last {} minutes\n\n", r.window_mins));

    md.push_str("## 1. Summary\n\n");
    md.push_str("| Metric | Value |\n|---|---:|\n");
    md.push_str(&format!("| Total Requests | {} |\n", r.total_requests));
    md.push_str(&format!("| Blocked Requests | {} |\n", r.blocked_total));
    md.push_str(&format!("| Deceived / Tarpitted | {} |\n", r.deceived_total));
    md.push_str(&format!("| Unique Visitor IPs | {} |\n", r.visitor_ips));
    md.push_str(&format!("| Attack Source IPs | {} |\n", r.attack_ips));
    md.push_str(&format!("| 4xx Error Rate | {:.2}% |\n", r.error_4xx_rate));
    md.push_str(&format!("| 5xx Error Rate | {:.2}% |\n\n", r.error_5xx_rate));

    md.push_str("## 2. Protection Breakdown\n\n");
    md.push_str("| Dimension | Hits |\n|---|---:|\n");
    md.push_str(&format!("| Attack Protection (Semantic / Virtual Patches) | {} |\n", r.attack_count));
    md.push_str(&format!("| Access Control / JA4 Fingerprint | {} |\n", r.acl_count));
    md.push_str(&format!("| Rate Limiting (CC) | {} |\n", r.cc_count));
    md.push_str(&format!("| Waiting Room Queue | {} |\n", r.waiting_room_count));
    md.push_str(&format!("| Bot Challenge (CAPTCHA) | {} |\n", r.captcha_count));
    md.push_str(&format!("| Access Auth Blocks | {} |\n", r.auth_count));
    md.push_str(&format!("| Anti-Tamper Alerts / Restores | {} |\n\n", r.tamper_count));

    let write_rank = |out: &mut String, title: &str, items: &[crate::telemetry::RankedItem]| {
        out.push_str(&format!("## {title}\n\n"));
        if items.is_empty() {
            out.push_str("_No records_\n\n");
            return;
        }
        out.push_str("| Rank | Target | Hits |\n|---:|---|---:|\n");
        for (i, item) in items.iter().enumerate() {
            out.push_str(&format!("| {} | `{}` | {} |\n", i + 1, item.name, item.count));
        }
        out.push('\n');
    };

    write_rank(&mut md, "3. Top Attack Categories", &r.top_attack_categories);
    write_rank(&mut md, "4. Top Attack Source IPs", &r.top_attack_ips);
    write_rank(&mut md, "5. Top Targeted Paths", &r.top_attack_pages);
    write_rank(&mut md, "6. Top Targeted Domains / Sites", &r.top_attack_domains);
    md
}

pub fn render_report_html(r: &SavedReport) -> String {
    let title = html_escape(&r.name);
    let site_scope = html_escape(r.site_filter.as_deref().unwrap_or("All protected sites"));
    let render_rows = |items: &[crate::telemetry::RankedItem]| -> String {
        if items.is_empty() {
            return r#"<tr><td colspan="3" style="text-align:center;color:#71717a;padding:18px">No data</td></tr>"#.to_string();
        }
        items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                format!(
                    "<tr><td>#{}</td><td><code>{}</code></td><td style=\"text-align:right;font-weight:600\">{}</td></tr>",
                    i + 1,
                    html_escape(&item.name),
                    item.count
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{title} · NanoWAF Security Report</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;background:#f6f7f9;color:#09090b;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:32px}}
  .wrap{{max-width:960px;margin:0 auto;background:#fff;border:1px solid #e4e4e7;border-radius:14px;padding:36px}}
  .head{{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #e4e4e7;padding-bottom:20px;margin-bottom:24px}}
  .brand{{display:flex;align-items:center;gap:12px}}
  .brand svg{{width:36px;height:36px}}
  h1{{font-size:22px;margin:0}}
  .sub{{font-size:12px;color:#71717a;margin-top:4px}}
  .kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:24px}}
  .kpi{{background:#fafafa;border:1px solid #e4e4e7;border-radius:10px;padding:14px}}
  .kpi-l{{font-size:12px;color:#71717a}}
  .kpi-v{{font-size:24px;font-weight:700;margin-top:6px}}
  h2{{font-size:15px;margin:24px 0 10px;border-left:3px solid #ea580c;padding-left:10px}}
  .dims{{display:grid;grid-template-columns:repeat(7,1fr);gap:8px;margin-bottom:20px}}
  .dim{{border:1px solid #e4e4e7;border-radius:8px;padding:10px;text-align:center}}
  .dim-l{{font-size:11px;color:#71717a}}
  .dim-v{{font-size:18px;font-weight:700;margin-top:4px}}
  .grid2{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
  table{{width:100%;border-collapse:collapse;font-size:13px}}
  th,td{{padding:8px 10px;border-bottom:1px solid #f4f4f5;text-align:left}}
  th{{color:#71717a;font-weight:500;font-size:12px;background:#fafafa}}
  code{{font-family:ui-monospace,monospace;font-size:12px;background:#f4f4f5;padding:1px 5px;border-radius:4px}}
  @media print {{ body{{background:#fff;padding:0}} .wrap{{border:none;padding:16px}} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div class="brand">
      {BRAND_LOGO_SVG}
      <div>
        <h1>{title}</h1>
        <div class="sub">NanoWAF Security Report · Scope: {site_scope} · Generated: {} · Window: last {} min</div>
      </div>
    </div>
    <div class="sub">ID: {}</div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-l">Total Requests</div><div class="kpi-v">{}</div></div>
    <div class="kpi"><div class="kpi-l">Blocked</div><div class="kpi-v" style="color:#dc2626">{}</div></div>
    <div class="kpi"><div class="kpi-l">Deceived</div><div class="kpi-v" style="color:#d97706">{}</div></div>
    <div class="kpi"><div class="kpi-l">Visitors / Attack IPs</div><div class="kpi-v">{} / {}</div></div>
  </div>

  <h2>Protection Breakdown</h2>
  <div class="dims">
    <div class="dim"><div class="dim-l">Attacks</div><div class="dim-v">{}</div></div>
    <div class="dim"><div class="dim-l">ACL</div><div class="dim-v">{}</div></div>
    <div class="dim"><div class="dim-l">Rate Limit</div><div class="dim-v">{}</div></div>
    <div class="dim"><div class="dim-l">Queue</div><div class="dim-v">{}</div></div>
    <div class="dim"><div class="dim-l">CAPTCHA</div><div class="dim-v">{}</div></div>
    <div class="dim"><div class="dim-l">Auth</div><div class="dim-v">{}</div></div>
    <div class="dim"><div class="dim-l">Tamper</div><div class="dim-v">{}</div></div>
  </div>

  <div class="grid2">
    <div>
      <h2>Top Attack Categories</h2>
      <table><thead><tr><th>#</th><th>Category</th><th style="text-align:right">Hits</th></tr></thead><tbody>{}</tbody></table>
    </div>
    <div>
      <h2>Top Attack Source IPs</h2>
      <table><thead><tr><th>#</th><th>Source IP</th><th style="text-align:right">Hits</th></tr></thead><tbody>{}</tbody></table>
    </div>
  </div>

  <div class="grid2" style="margin-top:16px">
    <div>
      <h2>Top Targeted Paths</h2>
      <table><thead><tr><th>#</th><th>Path</th><th style="text-align:right">Hits</th></tr></thead><tbody>{}</tbody></table>
    </div>
    <div>
      <h2>Top Targeted Sites</h2>
      <table><thead><tr><th>#</th><th>Domain / Site</th><th style="text-align:right">Hits</th></tr></thead><tbody>{}</tbody></table>
    </div>
  </div>
</div>
</body>
</html>"#,
        html_escape(&r.created_at),
        r.window_mins,
        html_escape(&r.id),
        r.total_requests,
        r.blocked_total,
        r.deceived_total,
        r.visitor_ips,
        r.attack_ips,
        r.attack_count,
        r.acl_count,
        r.cc_count,
        r.waiting_room_count,
        r.captcha_count,
        r.auth_count,
        r.tamper_count,
        render_rows(&r.top_attack_categories),
        render_rows(&r.top_attack_ips),
        render_rows(&r.top_attack_pages),
        render_rows(&r.top_attack_domains),
    )
}
