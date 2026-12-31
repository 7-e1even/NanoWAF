//! Admin Console authentication: HMAC-SHA256 signed HttpOnly session cookies,
//! per-IP login brute-force throttling, and Axum auth enforcement middleware.

use crate::admin::rbac::{role_allows, LoginCaptchaStore};
use crate::config::{bytes_to_hex, constant_time_eq};
use crate::normalize::ip_matches_any_cidr;
use crate::pipeline::NanoWafCore;
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::Engine;
use dashmap::DashMap;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ADMIN_COOKIE_NAME: &str = "nanowaf_admin";
pub const OIDC_STATE_COOKIE_NAME: &str = "nanowaf_oidc_state";
pub const ADMIN_SESSION_TTL_SECS: u64 = 86_400;
pub const LOGIN_MAX_FAILS: usize = 5;
pub const LOGIN_FAIL_WINDOW_SECS: u64 = 300;
pub const LOGIN_LOCKOUT_SECS: u64 = 60;
const MAX_TRACKED_LOGIN_IPS: usize = 10_000;

#[derive(Clone)]
pub struct AdminState {
    pub core: Arc<NanoWafCore>,
    pub auth: Arc<AdminAuthManager>,
    pub captcha: Arc<LoginCaptchaStore>,
}

impl AdminState {
    pub fn new(core: Arc<NanoWafCore>) -> Self {
        Self {
            core,
            auth: Arc::new(AdminAuthManager::new()),
            captcha: Arc::new(LoginCaptchaStore::new()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SessionIdentity {
    pub username: String,
    pub role: String,
    pub nonce: String,
    pub pw_tag: String,
    pub exp: u64,
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub username: String,
    pub role: String,
    pub is_api_token: bool,
    pub auth_disabled: bool,
}

pub fn compute_password_tag(password_hash: &str) -> String {
    if password_hash.is_empty() {
        return "none".to_string();
    }
    let mut h = Sha256::new();
    h.update(b"nanowaf-pw-tag:");
    h.update(password_hash.as_bytes());
    bytes_to_hex(&h.finalize())[..12].to_string()
}

struct LoginAttemptState {
    fails: VecDeque<Instant>,
    locked_until: Option<Instant>,
}

impl LoginAttemptState {
    fn new() -> Self {
        Self {
            fails: VecDeque::with_capacity(LOGIN_MAX_FAILS + 1),
            locked_until: None,
        }
    }
}

pub struct AdminAuthManager {
    secret: [u8; 32],
    attempts: DashMap<String, LoginAttemptState>,
    revoked_nonces: DashMap<String, u64>,
    oidc_states: DashMap<String, Instant>,
}

impl Default for AdminAuthManager {
    fn default() -> Self {
        Self::new()
    }
}

impl AdminAuthManager {
    pub fn new() -> Self {
        let mut h = Sha256::new();
        let env_secret = std::env::var("NANOWAF_SIGNING_SECRET").ok();
        if let Some(secret) = env_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            h.update(b"nanowaf-admin-session:");
            h.update(secret.as_bytes());
        } else {
            let mut rng_bytes = [0u8; 32];
            if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut rng_bytes)
                .is_ok()
            {
                h.update(b"nanowaf-admin-session-rand:");
                h.update(rng_bytes);
            } else {
                h.update(uuid::Uuid::new_v4().as_bytes());
                h.update(uuid::Uuid::new_v4().as_bytes());
            }
        }
        Self {
            secret: h.finalize().into(),
            attempts: DashMap::new(),
            revoked_nonces: DashMap::new(),
            oidc_states: DashMap::new(),
        }
    }

    pub fn issue_session_token(&self, username: &str) -> String {
        self.issue_session_token_with_role_and_pw(username, "super_admin", ADMIN_SESSION_TTL_SECS, "")
    }

    pub fn issue_session_token_with_ttl(&self, username: &str, ttl_secs: u64) -> String {
        self.issue_session_token_with_role_and_pw(username, "super_admin", ttl_secs, "")
    }

    pub fn issue_session_token_with_role(
        &self,
        username: &str,
        role: &str,
        ttl_secs: u64,
    ) -> String {
        self.issue_session_token_with_role_and_pw(username, role, ttl_secs, "")
    }

    pub fn issue_session_token_with_role_and_pw(
        &self,
        username: &str,
        role: &str,
        ttl_secs: u64,
        pw_tag: &str,
    ) -> String {
        let now = now_unix_secs();
        let exp = now + ttl_secs.max(300);
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let nonce_short = &nonce[..16];
        let payload = if pw_tag.is_empty() {
            format!("{username}|{role}|{now}|{exp}|{nonce_short}")
        } else {
            format!("{username}|{role}|{now}|{exp}|{nonce_short}|{pw_tag}")
        };
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
        let mac = self.hmac_sha256_hex(&format!("admin_session:{payload}"));
        format!("{encoded}.{mac}")
    }

    pub fn verify_session_identity(&self, token: &str) -> Option<SessionIdentity> {
        let (encoded, mac) = token.split_once('.')?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .ok()?;
        let payload = String::from_utf8(bytes).ok()?;
        let expected_mac = self.hmac_sha256_hex(&format!("admin_session:{payload}"));
        if !constant_time_eq(mac.as_bytes(), expected_mac.as_bytes()) {
            return None;
        }
        let parts: Vec<&str> = payload.split('|').collect();
        match parts.len() {
            // Legacy 4-part format: username|iat|exp|nonce
            4 => {
                let exp = parts[2].parse::<u64>().ok()?;
                if now_unix_secs() > exp || parts[0].is_empty() {
                    return None;
                }
                if self.is_nonce_revoked(parts[3]) {
                    return None;
                }
                Some(SessionIdentity {
                    username: parts[0].to_string(),
                    role: "super_admin".to_string(),
                    nonce: parts[3].to_string(),
                    pw_tag: String::new(),
                    exp,
                })
            }
            // RBAC 5-part format: username|role|iat|exp|nonce
            5 => {
                let exp = parts[3].parse::<u64>().ok()?;
                if now_unix_secs() > exp || parts[0].is_empty() {
                    return None;
                }
                if self.is_nonce_revoked(parts[4]) {
                    return None;
                }
                Some(SessionIdentity {
                    username: parts[0].to_string(),
                    role: parts[1].to_string(),
                    nonce: parts[4].to_string(),
                    pw_tag: String::new(),
                    exp,
                })
            }
            // Hardened 6-part format: username|role|iat|exp|nonce|pw_tag
            6 => {
                let exp = parts[3].parse::<u64>().ok()?;
                if now_unix_secs() > exp || parts[0].is_empty() {
                    return None;
                }
                if self.is_nonce_revoked(parts[4]) {
                    return None;
                }
                Some(SessionIdentity {
                    username: parts[0].to_string(),
                    role: parts[1].to_string(),
                    nonce: parts[4].to_string(),
                    pw_tag: parts[5].to_string(),
                    exp,
                })
            }
            _ => None,
        }
    }

    pub fn revoke_nonce(&self, nonce: &str, exp: u64) {
        if nonce.is_empty() {
            return;
        }
        let now = now_unix_secs();
        if self.revoked_nonces.len() > 4096 {
            self.revoked_nonces.retain(|_, &mut e| e >= now);
        }
        self.revoked_nonces.insert(nonce.to_string(), exp);
    }

    pub fn is_nonce_revoked(&self, nonce: &str) -> bool {
        if nonce.is_empty() {
            return false;
        }
        if let Some(exp) = self.revoked_nonces.get(nonce) {
            return now_unix_secs() <= *exp;
        }
        false
    }

    pub fn revoke_session_from_headers(&self, headers: &HeaderMap) {
        if let Some(id) = self.resolve_session_identity(headers) {
            self.revoke_nonce(&id.nonce, id.exp);
        }
    }

    pub fn issue_oidc_state(&self) -> String {
        let now = Instant::now();
        if self.oidc_states.len() > 4096 {
            self.oidc_states.retain(|_, exp| *exp > now);
        }
        let st = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            &uuid::Uuid::new_v4().simple().to_string()[..16]
        );
        self.oidc_states
            .insert(st.clone(), now + Duration::from_secs(300));
        st
    }

    pub fn consume_oidc_state(&self, state: &str) -> bool {
        let Some((_, exp)) = self.oidc_states.remove(state.trim()) else {
            return false;
        };
        Instant::now() <= exp
    }

    /// Resolve a session cookie AND verify live user status/role/password version against storage.
    pub fn resolve_live_session(
        &self,
        headers: &HeaderMap,
        core: &NanoWafCore,
    ) -> Option<SessionIdentity> {
        let mut id = self.resolve_session_identity(headers)?;
        if self.is_nonce_revoked(&id.nonce) {
            return None;
        }
        if let Some(db_user) = core.storage.get_user_by_username(&id.username) {
            if !db_user.enabled {
                return None;
            }
            if !id.pw_tag.is_empty() && id.pw_tag != "ext" {
                let expected = compute_password_tag(&db_user.password_hash);
                if !constant_time_eq(id.pw_tag.as_bytes(), expected.as_bytes()) {
                    return None;
                }
            }
            // Always reflect the user's current live role from storage (immediate downgrade/upgrade)
            id.role = db_user.role;
            return Some(id);
        }
        // Ephemeral external SSO session (user not persisted in local SQLite users table)
        if id.pw_tag == "ext" {
            let sec = core.get_config().console_security;
            if sec.oidc_enabled || sec.cas_enabled {
                return Some(id);
            }
        }
        // Local user was deleted -> immediately invalidate session
        None
    }

    pub fn verify_session_token(&self, token: &str) -> bool {
        self.verify_session_identity(token).is_some()
    }

    pub fn resolve_session_identity(&self, headers: &HeaderMap) -> Option<SessionIdentity> {
        for value in headers.get_all(COOKIE) {
            let Ok(cookie_str) = value.to_str() else {
                continue;
            };
            for pair in cookie_str.split(';') {
                let p = pair.trim();
                if let Some((k, v)) = p.split_once('=') {
                    if k.trim() == ADMIN_COOKIE_NAME {
                        if let Some(id) = self.verify_session_identity(v.trim()) {
                            return Some(id);
                        }
                    }
                }
            }
        }
        None
    }

    pub fn extract_named_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
        for value in headers.get_all(COOKIE) {
            let Ok(cookie_str) = value.to_str() else {
                continue;
            };
            for pair in cookie_str.split(';') {
                let p = pair.trim();
                if let Some((k, v)) = p.split_once('=') {
                    if k.trim() == name {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }

    pub fn has_valid_session(&self, headers: &HeaderMap) -> bool {
        self.resolve_session_identity(headers).is_some()
    }

    pub fn build_set_cookie_header(&self, username: &str) -> HeaderValue {
        self.build_set_cookie_header_with_role_and_pw(username, "super_admin", ADMIN_SESSION_TTL_SECS, "")
    }

    pub fn build_set_cookie_header_with_ttl(&self, username: &str, ttl_secs: u64) -> HeaderValue {
        self.build_set_cookie_header_with_role_and_pw(username, "super_admin", ttl_secs, "")
    }

    pub fn build_set_cookie_header_with_role(
        &self,
        username: &str,
        role: &str,
        ttl_secs: u64,
    ) -> HeaderValue {
        self.build_set_cookie_header_with_role_and_pw(username, role, ttl_secs, "")
    }

    pub fn build_set_cookie_header_with_role_and_pw(
        &self,
        username: &str,
        role: &str,
        ttl_secs: u64,
        pw_tag: &str,
    ) -> HeaderValue {
        let ttl = ttl_secs.max(300);
        let token = self.issue_session_token_with_role_and_pw(username, role, ttl, pw_tag);
        let raw = format!(
            "{ADMIN_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}"
        );
        HeaderValue::from_str(&raw).expect("session cookie header value is valid ASCII")
    }

    pub fn build_clear_cookie_header() -> HeaderValue {
        HeaderValue::from_static(
            "nanowaf_admin=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )
    }

    pub fn build_oidc_state_cookie(state: &str) -> HeaderValue {
        let raw = format!(
            "{OIDC_STATE_COOKIE_NAME}={state}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300"
        );
        HeaderValue::from_str(&raw).expect("oidc state cookie is valid ASCII")
    }

    pub fn build_clear_oidc_state_cookie() -> HeaderValue {
        HeaderValue::from_static(
            "nanowaf_oidc_state=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        )
    }

    /// Returns `Some(retry_after_secs)` if this IP is currently locked out.
    pub fn check_login_lockout(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        if let Some(mut entry) = self.attempts.get_mut(ip) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    let rem = until.duration_since(now).as_secs().max(1);
                    return Some(rem);
                }
                entry.locked_until = None;
            }
        }
        None
    }

    /// Record a failed login attempt for `ip`. Returns `Some(lockout_secs)` if lockout just activated.
    pub fn record_login_failure(&self, ip: &str) -> Option<u64> {
        self.record_login_failure_with_policy(ip, LOGIN_MAX_FAILS, LOGIN_LOCKOUT_SECS)
    }

    pub fn record_login_failure_with_policy(
        &self,
        ip: &str,
        max_fails: usize,
        lockout_secs: u64,
    ) -> Option<u64> {
        let now = Instant::now();
        if self.attempts.len() >= MAX_TRACKED_LOGIN_IPS && !self.attempts.contains_key(ip) {
            self.prune_stale(now);
        }
        let window = Duration::from_secs(LOGIN_FAIL_WINDOW_SECS);
        let cutoff = now.checked_sub(window).unwrap_or(now);

        let mut entry = self
            .attempts
            .entry(ip.to_string())
            .or_insert_with(LoginAttemptState::new);
        while let Some(&ts) = entry.fails.front() {
            if ts < cutoff {
                entry.fails.pop_front();
            } else {
                break;
            }
        }
        entry.fails.push_back(now);
        let threshold = max_fails.max(1);
        let lock_dur = lockout_secs.max(10);
        if entry.fails.len() >= threshold {
            entry.locked_until = Some(now + Duration::from_secs(lock_dur));
            entry.fails.clear();
            return Some(lock_dur);
        }
        None
    }

    pub fn record_login_success(&self, ip: &str) {
        self.attempts.remove(ip);
    }

    fn prune_stale(&self, now: Instant) {
        let window = Duration::from_secs(LOGIN_FAIL_WINDOW_SECS);
        let cutoff = now.checked_sub(window).unwrap_or(now);
        self.attempts.retain(|_, st| {
            let locked = st.locked_until.map(|u| now < u).unwrap_or(false);
            let has_recent = st.fails.back().map(|&ts| ts >= cutoff).unwrap_or(false);
            locked || has_recent
        });
    }

    fn hmac_sha256_hex(&self, msg: &str) -> String {
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..32 {
            ipad[i] ^= self.secret[i];
            opad[i] ^= self.secret[i];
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
}

pub fn is_auth_disabled(core: &NanoWafCore) -> bool {
    if core.get_config().server.admin_no_auth {
        return true;
    }
    matches!(
        std::env::var("NANOWAF_NO_AUTH")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1") | Some("true")
    )
}

fn is_public_path(path: &str, metrics_require_auth: bool) -> bool {
    if path == "/api/auth/me"
        || path == "/api/auth/login"
        || path == "/api/auth/logout"
        || path == "/api/auth/captcha"
        || path == "/api/auth/sso/providers"
        || path == "/api/auth/oidc/start"
        || path == "/api/auth/oidc/callback"
        || path == "/api/auth/cas/start"
        || path == "/api/auth/cas/callback"
        || path == "/api/open/health"
    {
        return true;
    }
    // Cluster slave-to-master endpoints authenticate using `X-NanoWAF-Cluster-Token` in their handlers
    if path == "/api/cluster/snapshot" || path == "/api/cluster/heartbeat" {
        return true;
    }
    if path == "/metrics" {
        return !metrics_require_auth;
    }
    // Any API path (including malformed leading double-slash or traversal attempts) requires auth
    let trimmed = path.trim_start_matches('/');
    if trimmed == "api" || trimmed.starts_with("api/") || path.contains("..") {
        return false;
    }
    // Static SPA assets and `/` are public (still gated by `console_security.allow_ips` when configured)
    true
}

fn extract_api_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    headers
        .get("x-nanowaf-token")
        .or_else(|| headers.get("x-api-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_peer_ip_from_req(req: &Request) -> String {
    if let Some(ci) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return ci.0.ip().to_string();
    }
    if let Some(ip) = req
        .headers()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    if let Some(ip) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    "127.0.0.1".to_string()
}

pub async fn require_auth_middleware(
    State(state): State<AdminState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path_owned = req.uri().path().to_string();
    let method_str = req.method().to_string();
    let peer_ip = extract_peer_ip_from_req(&req);
    let console_sec = state.core.get_config().console_security;

    // Enforce console allow_ips across ALL paths (including `/metrics`, `/`, and `/api/*`)
    if !console_sec.allow_ips.is_empty() && !ip_matches_any_cidr(&peer_ip, &console_sec.allow_ips) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("Client IP {peer_ip} is not in console allow_ips")
            })),
        )
            .into_response();
    }

    let is_mutating_api = path_owned.starts_with("/api/")
        && matches!(method_str.as_str(), "POST" | "PUT" | "DELETE" | "PATCH");
    let public_path = is_public_path(&path_owned, console_sec.metrics_require_auth);
    let auth_disabled = is_auth_disabled(&state.core);

    let resolved_session = state
        .auth
        .resolve_live_session(req.headers(), &state.core);
    let api_tok_info = extract_api_token(req.headers())
        .and_then(|tok| state.core.verify_api_token_with_role(tok));

    if public_path || auth_disabled || resolved_session.is_some() || api_tok_info.is_some() {
        let auth_ctx = if let Some(ref s) = resolved_session {
            // Enforce live RBAC permission matrix on authenticated console users
            if path_owned.starts_with("/api/")
                && !public_path
                && !role_allows(&s.role, &method_str, &path_owned)
            {
                state.core.record_audit_log(
                    &s.username,
                    &s.role,
                    &peer_ip,
                    &method_str,
                    &path_owned,
                    format!("RBAC denied {method_str} {path_owned}"),
                    "forbidden(403)",
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": format!("Role `{}` does not have permission for {} {}", s.role, method_str, path_owned)
                    })),
                )
                    .into_response();
            }
            AuthContext {
                username: s.username.clone(),
                role: s.role.clone(),
                is_api_token: false,
                auth_disabled: false,
            }
        } else if let Some((ref tok_name, ref tok_role)) = api_tok_info {
            // Enforce RBAC permission matrix on API tokens according to their assigned role
            if path_owned.starts_with("/api/")
                && !public_path
                && !role_allows(tok_role, &method_str, &path_owned)
            {
                state.core.record_audit_log(
                    &format!("api-token:{tok_name}"),
                    tok_role,
                    &peer_ip,
                    &method_str,
                    &path_owned,
                    format!("RBAC denied API token {method_str} {path_owned}"),
                    "forbidden(403)",
                );
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": format!("API token role `{}` does not have permission for {} {}", tok_role, method_str, path_owned)
                    })),
                )
                    .into_response();
            }
            AuthContext {
                username: format!("api-token:{tok_name}"),
                role: tok_role.clone(),
                is_api_token: true,
                auth_disabled: false,
            }
        } else if auth_disabled {
            AuthContext {
                username: "admin".to_string(),
                role: "super_admin".to_string(),
                is_api_token: false,
                auth_disabled: true,
            }
        } else {
            AuthContext {
                username: "anonymous".to_string(),
                role: "read_only".to_string(),
                is_api_token: false,
                auth_disabled: false,
            }
        };

        let actor = auth_ctx.username.clone();
        let actor_role = auth_ctx.role.clone();
        req.extensions_mut().insert(auth_ctx);

        let resp = next.run(req).await;
        if is_mutating_api
            && path_owned != "/api/simulate"
            && path_owned != "/api/open/detect"
            && path_owned != "/api/cluster/heartbeat"
        {
            let status_s = if resp.status().is_success() {
                format!("ok({})", resp.status().as_u16())
            } else {
                format!("err({})", resp.status().as_u16())
            };
            state.core.record_audit_log(
                &actor,
                &actor_role,
                &peer_ip,
                &method_str,
                &path_owned,
                format!("{method_str} {path_owned}"),
                &status_s,
            );
        }
        return resp;
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "ok": false,
            "error": "unauthorized"
        })),
    )
        .into_response()
}

pub fn attach_cookie_header(resp: &mut Response, cookie: HeaderValue) {
    resp.headers_mut().append(SET_COOKIE, cookie);
}

/// Extracts the client peer IP from Axum `ConnectInfo<SocketAddr>` (unspoofable in production),
/// falling back to `X-Real-IP` / `X-Forwarded-For` / `127.0.0.1` when invoked without `ConnectInfo`
/// (e.g. in-process router unit tests).
pub struct ClientPeerIp(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientPeerIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(ci) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
            return Ok(Self(ci.0.ip().to_string()));
        }
        if let Some(ip) = parts
            .headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Self(ip.to_string()));
        }
        if let Some(ip) = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Self(ip.to_string()));
        }
        Ok(Self("127.0.0.1".to_string()))
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
