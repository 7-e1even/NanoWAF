pub mod auth;
pub mod rbac;

use crate::admin::auth::{
    attach_cookie_header, compute_password_tag, is_auth_disabled, require_auth_middleware,
    AdminAuthManager, AdminState, AuthContext, ClientPeerIp, OIDC_STATE_COOKIE_NAME,
};
use crate::admin::rbac::{
    build_otpauth_uri, generate_totp_secret_base32, normalize_role, role_rank, verify_totp_code,
};
use crate::config::{
    constant_time_eq, hash_password, parse_listen_host_port, verify_password, AiConfig,
    AlertChannel, AlertConfig, CcRule, ClusterConfig, ConsoleSecurityConfig,
    CustomErrorPagesConfig, CustomRule, DnsProviderConfig, GlobalSsoConfig, GuardMode,
    IpFeedGroup, IpListEntry, Ja4BlacklistEntry, L1WebConfig, L2AgentConfig, NanoScoreConfig,
    PluginRegistryConfig, PolicyModulesConfig, ReportSchedule, ResponseGuardConfig, RouteConfig,
    RuleCondition, RuleSubscription, SchemaConfig, SiteGroup, SiteType, StealthAntiAiConfig,
    StorageConfig, StreamRouteConfig, TamperBaseline,
};
use crate::deception::{FingerprintConfig, LureDef, SinkholeConfig, TrapDef};
use crate::mirror::UpstreamMirrorSummary;
use crate::pipeline::{ListenerStatus, NanoWafCore};
use crate::proxy::upstream::UpstreamHealthStatus;
use crate::proxy::vip::{
    normalize_tamper_path, render_report_html, render_report_markdown, sha256_hex,
};
use crate::rules::{AgentUaSigDef, DeclarativeRule};
use crate::storage::{AccessLogFilter, AuditLogFilter, ChallengeLogFilter, EventQueryFilter};
use crate::telemetry::SiteTrafficCounter;
use crate::types::RequestContext;
use anyhow::Result;
use axum::extract::{Extension, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use rust_embed::RustEmbed;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tracing::info;

#[derive(RustEmbed)]
#[folder = "web/dist"]
struct WebAssets;

pub async fn run_admin_server(core: Arc<NanoWafCore>) -> Result<()> {
    let listen_addr = core.get_config().server.admin_listen;
    let app = build_admin_router(core);

    let listener = TcpListener::bind(&listen_addr).await?;
    info!("NanoWAF Admin Console listening on http://{listen_addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

pub fn build_admin_router(core: Arc<NanoWafCore>) -> Router {
    let state = AdminState::new(core);

    Router::new()
        // Public auth endpoints
        .route("/api/auth/me", get(auth_me_handler))
        .route("/api/auth/login", post(auth_login_handler))
        .route("/api/auth/logout", post(auth_logout_handler))
        .route("/api/auth/captcha", get(auth_captcha_handler))
        .route("/api/auth/sso/providers", get(auth_sso_providers_handler))
        .route("/api/auth/oidc/start", get(auth_oidc_start_handler))
        .route("/api/auth/oidc/callback", get(auth_oidc_callback_handler))
        .route("/api/auth/cas/start", get(auth_cas_start_handler))
        .route("/api/auth/cas/callback", get(auth_cas_callback_handler))
        // Protected auth endpoint
        .route("/api/auth/password", post(auth_password_handler))
        // Dashboard & Mode
        .route("/api/dashboard/analytics", get(dashboard_analytics_handler))
        .route("/api/dashboard/posture", get(dashboard_posture_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/mode", post(set_mode_handler))
        // Security Reports & Scheduled Reports (SafeLine Commercial-parity, free in NanoWAF)
        .route("/api/reports", get(list_reports_handler))
        .route("/api/reports/generate", post(generate_report_handler))
        .route(
            "/api/reports/schedules",
            get(list_report_schedules_handler).post(upsert_report_schedule_handler),
        )
        .route(
            "/api/reports/schedules/{id}",
            put(update_report_schedule_handler).delete(delete_report_schedule_handler),
        )
        .route("/api/reports/{id}/export", get(export_report_handler))
        .route("/api/reports/{id}", delete(delete_report_handler))
        // Full Persistent Logs & Exports (SQLite WAL)
        .route("/api/events/export", get(export_events_handler))
        .route("/api/logs/access", get(list_access_logs_handler))
        .route("/api/logs/challenges", get(list_challenge_logs_handler))
        .route("/api/logs/audit", get(list_audit_logs_handler))
        .route(
            "/api/system/storage",
            get(get_storage_handler).put(update_storage_handler),
        )
        .route("/api/system/storage/cleanup", post(cleanup_storage_handler))
        // One-Click Self-Upgrade (GitHub Releases + SHA-256 + atomic in-place restart)
        .route("/api/system/version/check", get(version_check_handler))
        .route("/api/system/version/upgrade", post(version_upgrade_handler))
        .route(
            "/api/system/version/upgrade/status",
            get(version_upgrade_status_handler),
        )
        // Waiting Room (Unlimited Concurrency)
        .route("/api/waiting-room/status", get(waiting_room_status_handler))
        .route("/api/waiting-room/clear", post(waiting_room_clear_handler))
        // Sites (Multi-Domain + Multi-Port + SafeLine quick gates + Anti-Tamper + Nginx companion config)
        .route("/api/listeners", get(list_listeners_handler))
        .route("/api/sites", get(list_sites_handler).post(create_site_handler))
        .route("/api/sites/health", get(sites_health_handler))
        .route("/api/sites/test-upstream", post(test_upstream_handler))
        .route(
            "/api/sites/{id}",
            put(update_site_handler).delete(delete_site_handler),
        )
        .route(
            "/api/sites/{id}/health/probe",
            post(probe_site_health_handler),
        )
        .route(
            "/api/sites/{id}/tamper/capture",
            post(capture_tamper_baseline_handler),
        )
        .route(
            "/api/sites/{id}/tamper/baselines",
            delete(delete_tamper_baseline_handler),
        )
        .route("/api/sites/{id}/tamper/diff", get(tamper_diff_handler))
        .route("/api/sites/{id}/nginx", get(site_nginx_handler))
        // Site Groups
        .route(
            "/api/site-groups",
            get(list_site_groups_handler).post(upsert_site_group_handler),
        )
        .route(
            "/api/site-groups/{id}",
            put(update_site_group_handler).delete(delete_site_group_handler),
        )
        // L4 TCP Stream Proxy Routes
        .route(
            "/api/stream-routes",
            get(list_stream_routes_handler).post(upsert_stream_route_handler),
        )
        .route(
            "/api/stream-routes/{id}",
            put(update_stream_route_handler).delete(delete_stream_route_handler),
        )
        // SSL Certificates & ACME / DNS-01 Providers
        .route("/api/certs", get(list_certs_handler))
        .route("/api/certs/upload", post(upload_cert_handler))
        .route("/api/certs/self-signed", post(self_signed_cert_handler))
        .route("/api/certs/acme", post(issue_acme_cert_handler))
        .route("/api/certs/{id}/renew", post(renew_acme_cert_handler))
        .route("/api/certs/{id}", delete(delete_cert_handler))
        .route(
            "/api/dns-providers",
            get(list_dns_providers_handler).post(upsert_dns_provider_handler),
        )
        .route(
            "/api/dns-providers/{id}",
            put(update_dns_provider_handler).delete(delete_dns_provider_handler),
        )
        // Events, One-Click Whitelist & Quarantine
        .route("/api/events", get(events_handler))
        .route("/api/events/groups", get(event_groups_handler))
        .route("/api/events/{id}", get(event_detail_handler))
        .route("/api/events/{id}/replay", post(event_replay_handler))
        .route("/api/events/{id}/ai-analyze", post(event_ai_analyze_handler))
        .route("/api/events/{id}/whitelist", post(event_whitelist_handler))
        .route("/api/quarantine", get(list_quarantine_handler))
        .route("/api/quarantine/clear", post(clear_quarantine_handler))
        .route("/api/quarantine/{client_id}", delete(unquarantine_handler))
        // Unified Active IP Bans & Auto-Ban Policy (L2 Sinkhole + AI Quarantine + CC Rate-Limit)
        .route("/api/bans", get(list_bans_handler))
        .route("/api/bans/policy", put(update_ban_policy_handler))
        .route("/api/bans/clear", post(clear_quarantine_handler))
        .route("/api/bans/unban-and-allow", post(unban_and_allow_handler))
        .route("/api/bans/{id}", delete(unban_entry_handler))
        // Stealth Anti-AI Pentest Policy & Passive Upstream Mirror Status
        .route(
            "/api/stealth/policy",
            get(get_stealth_policy_handler).put(update_stealth_policy_handler),
        )
        .route("/api/stealth/mirror/reset", post(reset_stealth_mirror_handler))
        // Protections: Policy Modules, Custom Rules, IP Lists, CC Rules
        .route(
            "/api/policy/modules",
            get(get_policy_modules_handler).put(update_policy_modules_handler),
        )
        .route("/api/rules", get(list_rules_handler).post(add_rule_handler))
        .route("/api/rules/reorder", put(reorder_rules_handler))
        .route("/api/rules/export", get(export_rules_handler))
        .route("/api/rules/import", post(import_rules_handler))
        .route("/api/geo/status", get(geo_status_handler))
        .route("/api/geo/lookup", post(geo_lookup_handler))
        .route("/api/geo/upload", post(geo_upload_handler))
        .route(
            "/api/rule-subscriptions",
            get(list_rule_subscriptions_handler).post(upsert_rule_subscription_handler),
        )
        .route(
            "/api/rule-subscriptions/{id}",
            put(update_rule_subscription_handler).delete(delete_rule_subscription_handler),
        )
        .route(
            "/api/rule-subscriptions/{id}/sync",
            post(sync_rule_subscription_handler),
        )
        .route("/api/rules/bundle", get(rule_bundle_handler))
        .route("/api/rules/bundle/web", post(upsert_bundle_web_rule_handler))
        .route(
            "/api/rules/bundle/web/{id}",
            put(update_bundle_web_rule_handler).delete(delete_bundle_web_rule_handler),
        )
        .route(
            "/api/rules/bundle/web/{id}/toggle",
            put(toggle_bundle_web_rule_handler),
        )
        .route(
            "/api/rules/bundle/agent-sigs",
            post(upsert_bundle_agent_sig_handler).delete(delete_bundle_agent_sig_handler),
        )
        .route(
            "/api/rules/bundle/lures",
            post(upsert_bundle_lure_handler),
        )
        .route(
            "/api/rules/bundle/lures/{id}",
            put(update_bundle_lure_handler).delete(delete_bundle_lure_handler),
        )
        .route(
            "/api/rules/bundle/lures/{id}/toggle",
            put(toggle_bundle_lure_handler),
        )
        .route(
            "/api/rules/bundle/traps",
            post(upsert_bundle_trap_handler),
        )
        .route(
            "/api/rules/bundle/traps/{id}",
            put(update_bundle_trap_handler).delete(delete_bundle_trap_handler),
        )
        .route(
            "/api/rules/bundle/traps/{id}/toggle",
            put(toggle_bundle_trap_handler),
        )
        .route(
            "/api/rules/bundle/fingerprint",
            put(update_bundle_fingerprint_handler),
        )
        .route(
            "/api/rules/bundle/sinkhole",
            put(update_bundle_sinkhole_handler),
        )
        .route("/api/plugins", get(list_plugins_handler))
        .route("/api/plugins/registries", post(upsert_plugin_registry_handler))
        .route(
            "/api/plugins/registries/{id}",
            delete(delete_plugin_registry_handler),
        )
        .route(
            "/api/plugins/registries/{id}/sync",
            post(sync_plugin_registry_handler),
        )
        .route("/api/plugins/install", post(install_plugin_handler))
        .route(
            "/api/plugins/install-recommended",
            post(install_recommended_plugins_handler),
        )
        .route("/api/plugins/import", post(import_plugin_yaml_handler))
        .route(
            "/api/plugins/{id}",
            get(get_plugin_detail_handler).delete(uninstall_plugin_handler),
        )
        .route("/api/rules/reload", post(reload_rules_handler))
        .route(
            "/api/rules/{id}",
            put(update_rule_handler).delete(delete_rule_handler),
        )
        .route("/api/rules/{id}/toggle", put(toggle_rule_handler))
        .route(
            "/api/ip-lists",
            get(list_ip_lists_handler).post(upsert_ip_list_handler),
        )
        .route("/api/ip-lists/{id}", delete(delete_ip_list_handler))
        .route(
            "/api/cc-rules",
            get(list_cc_rules_handler).post(upsert_cc_rule_handler),
        )
        .route(
            "/api/cc-rules/{id}",
            put(update_cc_rule_handler).delete(delete_cc_rule_handler),
        )
        // OpenAPI Schema Positive Security
        .route("/api/schemas/summary", get(schema_summary_handler))
        .route("/api/schemas/openapi", post(upload_openapi_handler))
        .route("/api/schemas/reload", post(reload_schemas_handler))
        .route("/api/schemas/export", get(export_openapi_handler))
        // NanoScore White-Box GBDT Model
        .route("/api/model/summary", get(model_summary_handler))
        .route("/api/model/reload", post(reload_model_handler))
        // Playground Simulator
        .route("/api/simulate", post(simulate_handler))
        // System Settings & VIP Enterprise Controls (Free in NanoWAF)
        .route(
            "/api/system/settings",
            get(get_system_settings_handler).put(update_system_settings_handler),
        )
        .route("/api/sso", get(get_sso_handler).put(update_sso_handler))
        .route(
            "/api/alerts",
            get(get_alerts_handler).put(update_alerts_handler),
        )
        .route("/api/alerts/test", post(test_alert_handler))
        .route(
            "/api/error-pages",
            get(get_error_pages_handler).put(update_error_pages_handler),
        )
        .route(
            "/api/ja4-rules",
            get(list_ja4_rules_handler).post(upsert_ja4_rule_handler),
        )
        .route(
            "/api/ja4-rules/{id}/toggle",
            put(toggle_ja4_rule_handler),
        )
        .route("/api/ja4-rules/{id}", delete(delete_ja4_rule_handler))
        .route(
            "/api/ip-groups",
            get(list_ip_groups_handler).post(upsert_ip_group_handler),
        )
        .route("/api/ip-groups/{id}/sync", post(sync_ip_group_handler))
        .route("/api/ip-groups/{id}", delete(delete_ip_group_handler))
        .route(
            "/api/console/tokens",
            get(list_api_tokens_handler).post(create_api_token_handler),
        )
        .route(
            "/api/console/tokens/{id}",
            delete(delete_api_token_handler),
        )
        .route(
            "/api/console/security",
            get(get_console_security_handler).put(update_console_security_handler),
        )
        // Multi-User RBAC & TOTP 2FA Management
        .route(
            "/api/console/users",
            get(list_console_users_handler).post(create_console_user_handler),
        )
        .route(
            "/api/console/users/{id}",
            put(update_console_user_handler).delete(delete_console_user_handler),
        )
        .route(
            "/api/console/users/{id}/totp/setup",
            post(setup_user_totp_handler),
        )
        .route(
            "/api/console/users/{id}/totp/verify",
            post(verify_user_totp_handler),
        )
        // Master-Slave Cluster Auto Sync
        .route(
            "/api/cluster",
            get(get_cluster_handler).put(update_cluster_handler),
        )
        .route(
            "/api/cluster/pairing-token",
            post(regenerate_cluster_token_handler),
        )
        .route("/api/cluster/snapshot", get(cluster_snapshot_handler))
        .route("/api/cluster/heartbeat", post(cluster_heartbeat_handler))
        .route("/api/cluster/sync-now", post(cluster_sync_now_handler))
        .route(
            "/api/cluster/slaves/{id}",
            delete(delete_cluster_slave_handler),
        )
        // AI Analyzer, Built-in MCP Server & Open Bypass Detection API
        .route("/api/ai", get(get_ai_config_handler).put(update_ai_config_handler))
        .route("/api/mcp", post(mcp_http_handler))
        .route("/api/open/detect", post(open_detect_handler))
        .route("/api/open/health", get(open_health_handler))
        // Prometheus metrics (public)
        .route("/metrics", get(prometheus_metrics_handler))
        // Embedded SPA assets (public) & API 404 fallback
        .route("/", get(index_handler))
        .route("/{*path}", get(static_asset_handler))
        .fallback(fallback_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth_middleware,
        ))
        .with_state(state)
}

// ---------------------------------------------------------------------------
// Embedded SPA & Fallback Handlers
// ---------------------------------------------------------------------------

async fn index_handler() -> Response {
    serve_index_html()
}

async fn static_asset_handler(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean == "api" || clean.starts_with("api/") {
        return api_not_found_response();
    }
    if clean.is_empty() {
        return serve_index_html();
    }
    if let Some(asset) = WebAssets::get(clean) {
        let mime = mime_guess::from_path(clean).first_or_octet_stream();
        let cache = if clean.starts_with("assets/") {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
        let mut resp = (StatusCode::OK, asset.data.into_owned()).into_response();
        if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
            resp.headers_mut().insert(CONTENT_TYPE, ct);
        }
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static(cache));
        return resp;
    }
    serve_index_html()
}

async fn fallback_handler(uri: Uri) -> Response {
    let clean = uri.path().trim_start_matches('/');
    if clean == "api" || clean.starts_with("api/") {
        return api_not_found_response();
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "ok": false, "error": "not_found" })),
    )
        .into_response()
}

fn serve_index_html() -> Response {
    match WebAssets::get("index.html") {
        Some(asset) => {
            let mut resp = (StatusCode::OK, asset.data.into_owned()).into_response();
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            resp
        }
        None => (
            StatusCode::NOT_FOUND,
            [(CONTENT_TYPE, "text/plain; charset=utf-8")],
            "NanoWAF Console assets not built (web/dist/index.html missing)",
        )
            .into_response(),
    }
}

fn api_not_found_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "ok": false, "error": "API endpoint not found" })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// 1. Admin Authentication Endpoints
// ---------------------------------------------------------------------------

async fn auth_me_handler(State(state): State<AdminState>, headers: HeaderMap) -> impl IntoResponse {
    let auth_disabled = is_auth_disabled(&state.core);
    let session = state.auth.resolve_live_session(&headers, &state.core);
    let authenticated = auth_disabled || session.is_some();
    let sec = state.core.get_config().console_security;
    let username = session
        .as_ref()
        .map(|s| s.username.clone())
        .unwrap_or_else(|| "admin".to_string());
    let role = session
        .as_ref()
        .map(|s| s.role.clone())
        .unwrap_or_else(|| "super_admin".to_string());
    Json(json!({
        "authenticated": authenticated,
        "auth_disabled": auth_disabled,
        "username": username,
        "role": role,
        "brand_name": sec.brand_name,
        "login_subtitle": sec.login_subtitle,
        "accent_color": sec.accent_color,
        "logo_light_data_url": sec.logo_light_data_url,
        "logo_dark_data_url": sec.logo_dark_data_url,
        "favicon_data_url": sec.favicon_data_url,
        "login_captcha_enabled": sec.login_captcha_enabled,
        "oidc_enabled": sec.oidc_enabled,
        "cas_enabled": sec.cas_enabled,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn auth_captcha_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let (id, svg) = state.captcha.generate();
    Json(json!({ "ok": true, "captcha_id": id, "svg": svg }))
}

async fn auth_sso_providers_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let sec = state.core.get_config().console_security;
    Json(json!({
        "oidc_enabled": sec.oidc_enabled,
        "cas_enabled": sec.cas_enabled,
    }))
}

async fn auth_oidc_start_handler(State(state): State<AdminState>) -> Response {
    let sec = state.core.get_config().console_security;
    if !sec.oidc_enabled || sec.oidc_auth_url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Console OIDC login is not enabled" })),
        )
            .into_response();
    }
    let st = state.auth.issue_oidc_state();
    let url = crate::proxy::sso_ext::build_authorize_url(
        "oidc",
        &sec.oidc_auth_url,
        &sec.oidc_client_id,
        &sec.oidc_redirect_uri,
        "openid profile email",
        &st,
    );
    let mut resp = axum::response::Redirect::temporary(&url).into_response();
    attach_cookie_header(&mut resp, AdminAuthManager::build_oidc_state_cookie(&st));
    resp
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
}

fn finalize_console_external_login(
    state: &AdminState,
    ident_username: &str,
    default_role: &str,
    ttl_secs: u64,
    clear_oidc_state: bool,
) -> Response {
    let (role, pw_tag) = if let Some(u) = state.core.storage.get_user_by_username(ident_username) {
        if !u.enabled {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Account is disabled" })),
            )
                .into_response();
        }
        if u.totp_enabled {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "require_totp": true,
                    "error": "Account has local TOTP 2FA enabled; complete password + 2FA login instead of SSO bypass"
                })),
            )
                .into_response();
        }
        state.core.storage.update_user_last_login(&u.id);
        (u.role, compute_password_tag(&u.password_hash))
    } else {
        (normalize_role(default_role), "ext".to_string())
    };
    let cookie = state.auth.build_set_cookie_header_with_role_and_pw(
        ident_username,
        &role,
        ttl_secs,
        &pw_tag,
    );
    let mut resp = axum::response::Redirect::temporary("/").into_response();
    attach_cookie_header(&mut resp, cookie);
    if clear_oidc_state {
        attach_cookie_header(&mut resp, AdminAuthManager::build_clear_oidc_state_cookie());
    }
    resp
}

async fn auth_oidc_callback_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
    Query(q): Query<OidcCallbackQuery>,
) -> Response {
    let sec = state.core.get_config().console_security;
    if !sec.oidc_enabled {
        return (StatusCode::BAD_REQUEST, "OIDC not enabled").into_response();
    }
    let cookie_state =
        AdminAuthManager::extract_named_cookie(&headers, OIDC_STATE_COOKIE_NAME).unwrap_or_default();
    if q.state.trim().is_empty()
        || cookie_state.is_empty()
        || !constant_time_eq(q.state.trim().as_bytes(), cookie_state.as_bytes())
        || !state.auth.consume_oidc_state(&q.state)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid or expired OIDC state parameter" })),
        )
            .into_response();
    }
    match crate::proxy::sso_ext::exchange_oauth2_code(
        "oidc",
        &sec.oidc_token_url,
        &sec.oidc_userinfo_url,
        &sec.oidc_client_id,
        &sec.oidc_client_secret,
        &sec.oidc_redirect_uri,
        &q.code,
    )
    .await
    {
        Ok(ident) => {
            let ttl_secs = sec.session_ttl_hours.max(1) * 3600;
            finalize_console_external_login(
                &state,
                &ident.username,
                &sec.oidc_default_role,
                ttl_secs,
                true,
            )
        }
        Err(e) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn auth_cas_start_handler(State(state): State<AdminState>) -> Response {
    let sec = state.core.get_config().console_security;
    if !sec.cas_enabled || sec.cas_server_url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Console CAS login is not enabled" })),
        )
            .into_response();
    }
    let url = crate::proxy::sso_ext::build_authorize_url(
        "cas",
        &sec.cas_server_url,
        "",
        &sec.cas_service_url,
        "",
        "",
    );
    axum::response::Redirect::temporary(&url).into_response()
}

#[derive(Deserialize)]
struct CasCallbackQuery {
    #[serde(default)]
    ticket: String,
}

async fn auth_cas_callback_handler(
    State(state): State<AdminState>,
    Query(q): Query<CasCallbackQuery>,
) -> Response {
    let sec = state.core.get_config().console_security;
    if !sec.cas_enabled {
        return (StatusCode::BAD_REQUEST, "CAS not enabled").into_response();
    }
    match crate::proxy::sso_ext::validate_cas_ticket(
        &sec.cas_server_url,
        &sec.cas_service_url,
        &q.ticket,
    )
    .await
    {
        Ok(ident) => {
            let ttl_secs = sec.session_ttl_hours.max(1) * 3600;
            finalize_console_external_login(
                &state,
                &ident.username,
                &sec.cas_default_role,
                ttl_secs,
                false,
            )
        }
        Err(e) => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct LoginRequest {
    #[serde(default = "default_admin_user")]
    username: String,
    password: String,
    #[serde(default)]
    totp_code: Option<String>,
    #[serde(default)]
    captcha_id: Option<String>,
    #[serde(default)]
    captcha_code: Option<String>,
}

fn default_admin_user() -> String {
    "admin".to_string()
}

async fn auth_login_handler(
    State(state): State<AdminState>,
    ClientPeerIp(peer_ip): ClientPeerIp,
    Json(body): Json<LoginRequest>,
) -> Response {
    if let Some(retry_after) = state.auth.check_login_lockout(&peer_ip) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "ok": false,
                "error": format!("Too many failed login attempts. Try again in {retry_after}s."),
                "retry_after_secs": retry_after,
            })),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(RETRY_AFTER, hv);
        }
        return resp;
    }

    let sec_cfg = state.core.get_config().console_security;
    if sec_cfg.login_captcha_enabled {
        let ok = match (body.captcha_id.as_deref(), body.captcha_code.as_deref()) {
            (Some(cid), Some(code)) => state.captcha.verify(cid, code),
            _ => false,
        };
        if !ok {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Invalid or expired verification code",
                    "require_captcha": true,
                })),
            )
                .into_response();
        }
    }

    let uname = if body.username.trim().is_empty() {
        "admin".to_string()
    } else {
        body.username.trim().to_string()
    };

    // Check SQLite RBAC users table first; fall back to root admin password check for "admin"
    let matched_user = if let Some(user) = state.core.storage.get_user_by_username(&uname) {
        if !user.enabled {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Account is disabled" })),
            )
                .into_response();
        }
        let pw_ok = verify_password(&body.password, &user.password_hash)
            || (uname.eq_ignore_ascii_case("admin")
                && state.core.verify_admin_password(&body.password));
        if pw_ok {
            Some(user)
        } else {
            None
        }
    } else if uname.eq_ignore_ascii_case("admin") && state.core.verify_admin_password(&body.password)
    {
        Some(crate::storage::ConsoleUserRecord {
            id: "user-admin".into(),
            username: "admin".into(),
            password_hash: String::new(),
            role: "super_admin".into(),
            enabled: true,
            totp_secret: None,
            totp_enabled: false,
            must_change_password: false,
            created_at: String::new(),
            last_login_at: None,
        })
    } else {
        None
    };

    if let Some(user) = matched_user {
        if user.totp_enabled {
            let secret = user.totp_secret.as_deref().unwrap_or("");
            let code = body.totp_code.as_deref().unwrap_or("");
            if code.trim().is_empty() {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "ok": false,
                        "require_totp": true,
                        "error": "Two-factor authentication code required",
                    })),
                )
                    .into_response();
            }
            if !verify_totp_code(secret, code) {
                let _locked = state.auth.record_login_failure_with_policy(
                    &peer_ip,
                    sec_cfg.max_login_failures.max(1),
                    sec_cfg.lockout_secs.max(10),
                );
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "ok": false,
                        "require_totp": true,
                        "error": "Invalid 2FA verification code",
                    })),
                )
                    .into_response();
            }
        }
        state.auth.record_login_success(&peer_ip);
        state.core.storage.update_user_last_login(&user.id);
        let pw_tag = if !user.password_hash.is_empty() {
            compute_password_tag(&user.password_hash)
        } else {
            compute_password_tag(&state.core.current_admin_password_hash())
        };
        let mut resp = (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "username": user.username,
                "role": user.role,
            })),
        )
            .into_response();
        let ttl_secs = sec_cfg.session_ttl_hours.max(1) * 3600;
        let cookie = state.auth.build_set_cookie_header_with_role_and_pw(
            &user.username,
            &user.role,
            ttl_secs,
            &pw_tag,
        );
        attach_cookie_header(&mut resp, cookie);
        return resp;
    }

    let _locked = state.auth.record_login_failure_with_policy(
        &peer_ip,
        sec_cfg.max_login_failures.max(1),
        sec_cfg.lockout_secs.max(10),
    );
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "ok": false,
            "error": "Invalid username or password",
        })),
    )
        .into_response()
}

async fn auth_logout_handler(State(state): State<AdminState>, headers: HeaderMap) -> Response {
    state.auth.revoke_session_from_headers(&headers);
    let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
    attach_cookie_header(&mut resp, AdminAuthManager::build_clear_cookie_header());
    resp
}

#[derive(Deserialize)]
struct ChangePasswordRequest {
    #[serde(default)]
    current_password: String,
    new_password: String,
}

async fn auth_password_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Json(body): Json<ChangePasswordRequest>,
) -> Response {
    if auth.is_api_token {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "API tokens cannot change user passwords" })),
        )
            .into_response();
    }
    if body.new_password.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "New password must be at least 6 characters",
            })),
        )
            .into_response();
    }

    let auth_disabled = is_auth_disabled(&state.core);
    let sec_cfg = state.core.get_config().console_security;
    let ttl_secs = sec_cfg.session_ttl_hours.max(1) * 3600;

    if auth_disabled || auth.username.eq_ignore_ascii_case("admin") {
        if !auth_disabled && !state.core.verify_admin_password(&body.current_password) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "Current password is incorrect",
                })),
            )
                .into_response();
        }
        return match state.core.set_admin_password(&body.new_password) {
            Ok(()) => {
                let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
                if !auth_disabled {
                    let pw_tag = compute_password_tag(&state.core.current_admin_password_hash());
                    let cookie = state.auth.build_set_cookie_header_with_role_and_pw(
                        "admin",
                        "super_admin",
                        ttl_secs,
                        &pw_tag,
                    );
                    attach_cookie_header(&mut resp, cookie);
                }
                resp
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response(),
        };
    }

    let Some(mut user) = state.core.storage.get_user_by_username(&auth.username) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "User account not found" })),
        )
            .into_response();
    };
    if !verify_password(&body.current_password, &user.password_hash) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Current password is incorrect",
            })),
        )
            .into_response();
    }
    user.password_hash = hash_password(&body.new_password);
    user.must_change_password = false;
    match state.core.storage.upsert_user(&user) {
        Ok(()) => {
            let mut resp = (StatusCode::OK, Json(json!({ "ok": true }))).into_response();
            let pw_tag = compute_password_tag(&user.password_hash);
            let cookie = state.auth.build_set_cookie_header_with_role_and_pw(
                &user.username,
                &user.role,
                ttl_secs,
                &pw_tag,
            );
            attach_cookie_header(&mut resp, cookie);
            resp
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// 2. Dashboard Analytics, Stats & Mode
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AnalyticsQuery {
    #[serde(default = "default_window_mins")]
    window_mins: usize,
}

fn default_window_mins() -> usize {
    60
}

#[derive(Serialize)]
struct DashboardAnalyticsResponse {
    mode: GuardMode,
    sites_count: usize,
    enabled_sites_count: usize,
    certs_count: usize,
    quarantined_clients: usize,
    learned_param_profiles: usize,
    custom_rules_count: usize,
    telemetry: crate::telemetry::TelemetrySnapshot,
    analytics: crate::telemetry::DashboardAnalytics,
    rule_bundle: crate::rules::RuleBundleSummary,
    schema_summary: crate::schema::SchemaRegistrySummary,
    model_summary: crate::ml::ModelSummary,
}

async fn dashboard_analytics_handler(
    State(state): State<AdminState>,
    Query(q): Query<AnalyticsQuery>,
) -> Json<DashboardAnalyticsResponse> {
    let cfg = state.core.get_config();
    let enabled_sites_count = cfg.routes.iter().filter(|r| r.enabled).count();
    Json(DashboardAnalyticsResponse {
        mode: cfg.server.mode,
        sites_count: cfg.routes.len(),
        enabled_sites_count,
        certs_count: cfg.certs.len(),
        quarantined_clients: state.core.total_active_bans(),
        learned_param_profiles: state.core.agent.learned_profile_count(),
        custom_rules_count: cfg.custom_rules.len(),
        telemetry: state.core.telemetry.snapshot(),
        analytics: state.core.telemetry.dashboard_analytics(q.window_mins),
        rule_bundle: state.core.rules.summary(),
        schema_summary: state.core.schemas.summary(),
        model_summary: state.core.model.summary(),
    })
}

#[derive(Serialize)]
struct StatsResponse {
    mode: GuardMode,
    quarantined_clients: usize,
    learned_param_profiles: usize,
    custom_rules_count: usize,
    rule_bundle: crate::rules::RuleBundleSummary,
    telemetry: crate::telemetry::TelemetrySnapshot,
}

async fn stats_handler(State(state): State<AdminState>) -> Json<StatsResponse> {
    let cfg = state.core.get_config();
    Json(StatsResponse {
        mode: cfg.server.mode,
        quarantined_clients: state.core.total_active_bans(),
        learned_param_profiles: state.core.agent.learned_profile_count(),
        custom_rules_count: cfg.custom_rules.len(),
        rule_bundle: state.core.rules.summary(),
        telemetry: state.core.telemetry.snapshot(),
    })
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: GuardMode,
}

async fn set_mode_handler(
    State(state): State<AdminState>,
    Json(body): Json<ModeRequest>,
) -> impl IntoResponse {
    state.core.set_mode(body.mode);
    Json(json!({ "ok": true, "mode": body.mode }))
}

// ---------------------------------------------------------------------------
// 3. Sites (Multi-Domain + SafeLine Quick Gates + Nginx Companion Config)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SitesListResponse {
    sites: Vec<RouteConfig>,
    site_stats: HashMap<String, SiteTrafficCounter>,
    listeners: Vec<ListenerStatus>,
    site_groups: Vec<SiteGroup>,
    upstream_health: Vec<UpstreamHealthStatus>,
}

async fn list_listeners_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({
        "proxy_listen": state.core.get_config().server.proxy_listen,
        "admin_listen": state.core.get_config().server.admin_listen,
        "listeners": state.core.get_listener_statuses(),
    }))
}

fn normalize_and_validate_listen_ports(core: &NanoWafCore, site: &mut RouteConfig) -> Result<(), String> {
    let admin_port = parse_listen_host_port(&core.get_config().server.admin_listen).1;
    let mut cleaned: Vec<u16> = Vec::new();
    for &p in &site.listen_ports {
        if p == 0 {
            continue;
        }
        if p == admin_port {
            return Err(format!(
                "Port {p} is reserved by the Admin Console (`admin_listen`); choose a different proxy port"
            ));
        }
        if !cleaned.contains(&p) {
            cleaned.push(p);
        }
    }
    cleaned.sort_unstable();
    site.listen_ports = cleaned;
    Ok(())
}

fn redact_site(mut site: RouteConfig) -> RouteConfig {
    for user in &mut site.auth.users {
        user.password_hash.clear();
    }
    site
}

fn parse_site_payload(mut raw: Value) -> Result<RouteConfig, String> {
    if let Some(obj) = raw.as_object_mut() {
        if let Some(auth_obj) = obj.get_mut("auth").and_then(Value::as_object_mut) {
            if let Some(users) = auth_obj.get_mut("users").and_then(Value::as_array_mut) {
                for u in users.iter_mut() {
                    if let Some(uo) = u.as_object_mut() {
                        let pw_empty = uo
                            .get("password_hash")
                            .and_then(Value::as_str)
                            .map(|s| s.is_empty())
                            .unwrap_or(true);
                        if pw_empty {
                            if let Some(plain) = uo
                                .get("password")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                            {
                                uo.insert("password_hash".to_string(), Value::String(plain));
                            } else if !uo.contains_key("password_hash") {
                                uo.insert("password_hash".to_string(), Value::String(String::new()));
                            }
                        }
                    }
                }
            }
        }
    }
    serde_json::from_value::<RouteConfig>(raw).map_err(|e| format!("Invalid site payload: {e}"))
}

/// Restores existing `sha256$...` password hashes for unchanged site-auth users whose
/// `password_hash` was sent back as an empty redacted placeholder, BEFORE `core.upsert_site`
/// hashes plaintext passwords.
fn prepare_site_auth_users(core: &NanoWafCore, site: &mut RouteConfig) -> Result<(), String> {
    site.auth
        .users
        .retain(|u| !u.username.trim().is_empty());
    let cfg = core.get_config();
    let existing_users = cfg
        .routes
        .iter()
        .find(|r| r.id == site.id)
        .map(|r| r.auth.users.as_slice())
        .unwrap_or(&[]);

    for u in &mut site.auth.users {
        u.username = u.username.trim().to_string();
        if u.password_hash.trim().is_empty() {
            if let Some(prev) = existing_users.iter().find(|p| p.username == u.username) {
                u.password_hash = prev.password_hash.clone();
            } else {
                return Err(format!(
                    "Password is required for new site auth user `{}`",
                    u.username
                ));
            }
        }
    }
    Ok(())
}

async fn list_sites_handler(State(state): State<AdminState>) -> Json<SitesListResponse> {
    let cfg = state.core.get_config();
    let upstream_health = state.core.upstreams.snapshot_for_routes(&cfg.routes);
    let sites = cfg.routes.into_iter().map(redact_site).collect();
    let site_stats = state.core.telemetry.site_stats();
    let listeners = state.core.get_listener_statuses();
    Json(SitesListResponse {
        sites,
        site_stats,
        listeners,
        site_groups: cfg.site_groups,
        upstream_health,
    })
}

async fn sites_health_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let items = state.core.upstreams.snapshot_for_routes(&cfg.routes);
    Json(json!({ "items": items }))
}

async fn probe_site_health_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let Some(route) = cfg
        .routes
        .iter()
        .find(|r| r.id == id || r.name == id)
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Site not found" })),
        );
    };
    state.core.upstreams.probe_route_now(&route).await;
    let items = state
        .core
        .upstreams
        .snapshot_for_routes(std::slice::from_ref(&route));
    (StatusCode::OK, Json(json!({ "ok": true, "items": items })))
}

async fn list_site_groups_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({ "groups": state.core.get_config().site_groups }))
}

async fn upsert_site_group_handler(
    State(state): State<AdminState>,
    Json(group): Json<SiteGroup>,
) -> impl IntoResponse {
    if group.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Group name is required" })),
        );
    }
    let saved = state.core.upsert_site_group(group);
    (StatusCode::OK, Json(json!({ "ok": true, "group": saved })))
}

async fn update_site_group_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut group): Json<SiteGroup>,
) -> impl IntoResponse {
    group.id = id;
    if group.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Group name is required" })),
        );
    }
    let saved = state.core.upsert_site_group(group);
    (StatusCode::OK, Json(json!({ "ok": true, "group": saved })))
}

async fn delete_site_group_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_site_group(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn list_stream_routes_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({
        "routes": state.core.get_config().stream_routes,
        "statuses": state.core.get_stream_listener_statuses(),
    }))
}

async fn upsert_stream_route_handler(
    State(state): State<AdminState>,
    Json(route): Json<StreamRouteConfig>,
) -> impl IntoResponse {
    if route.listen_port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "A valid listen_port (1-65535) is required" })),
        );
    }
    let admin_port = parse_listen_host_port(&state.core.get_config().server.admin_listen).1;
    if route.listen_port == admin_port {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": format!("Port {} is reserved by Admin Console", route.listen_port) })),
        );
    }
    if route.upstreams.iter().all(|u| u.trim().is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "At least one upstream host:port is required" })),
        );
    }
    let saved = state.core.upsert_stream_route(route);
    tokio::time::sleep(Duration::from_millis(60)).await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "route": saved,
            "statuses": state.core.get_stream_listener_statuses(),
        })),
    )
}

async fn update_stream_route_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut route): Json<StreamRouteConfig>,
) -> impl IntoResponse {
    route.id = id;
    if route.listen_port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "A valid listen_port (1-65535) is required" })),
        );
    }
    if route.upstreams.iter().all(|u| u.trim().is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "At least one upstream host:port is required" })),
        );
    }
    let saved = state.core.upsert_stream_route(route);
    tokio::time::sleep(Duration::from_millis(60)).await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "route": saved,
            "statuses": state.core.get_stream_listener_statuses(),
        })),
    )
}

async fn delete_stream_route_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_stream_route(&id);
    tokio::time::sleep(Duration::from_millis(60)).await;
    Json(json!({
        "ok": deleted,
        "deleted": deleted,
        "id": id,
        "statuses": state.core.get_stream_listener_statuses(),
    }))
}

fn resolve_normalized_path(raw: &str) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let p = PathBuf::from(raw);
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
    };
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return canon;
    }
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn validate_static_root(
    core: &NanoWafCore,
    raw_root: &str,
    caller_role: &str,
) -> Result<(), (StatusCode, String)> {
    let trimmed = raw_root.trim();
    if trimmed.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "A static_root directory path is required for static sites".into(),
        ));
    }
    if trimmed.contains('\0')
        || std::path::Path::new(trimmed)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "static_root cannot contain null bytes or `..` traversal segments".into(),
        ));
    }

    let resolved = resolve_normalized_path(trimmed);
    let resolved_s = resolved.to_string_lossy();

    // Unconditionally forbid OS root and sensitive system directories
    if resolved.parent().is_none() || resolved_s == "/" {
        return Err((
            StatusCode::FORBIDDEN,
            "static_root cannot point to filesystem root".into(),
        ));
    }
    for forbidden_prefix in [
        "/etc",
        "/private/etc",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/root",
        "/var/run",
        "/private/var/run",
        "/System",
        "/usr",
        "/bin",
        "/sbin",
    ] {
        let fp = resolve_normalized_path(forbidden_prefix);
        if resolved == fp || resolved.starts_with(&fp) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("static_root cannot point to sensitive system directory `{forbidden_prefix}`"),
            ));
        }
    }

    // Never allow serving NanoWAF's own certs, rules, config, or SQLite DB directories (nor any ancestor containing them)
    let cfg = core.get_config();
    let mut protected_dirs = vec![resolve_normalized_path(&cfg.server.certs_dir)];
    if let Some(ref rd) = cfg.server.rules_dir {
        if !rd.trim().is_empty() {
            protected_dirs.push(resolve_normalized_path(rd));
        }
    }
    if !cfg.storage.db_path.trim().is_empty() {
        let db_p = resolve_normalized_path(&cfg.storage.db_path);
        if let Some(parent) = db_p.parent() {
            protected_dirs.push(parent.to_path_buf());
        }
    }
    if let Some(cfg_p) = core.config_path.read().as_ref() {
        let cp = resolve_normalized_path(&cfg_p.display().to_string());
        if let Some(parent) = cp.parent() {
            protected_dirs.push(parent.to_path_buf());
        }
    }
    for pdir in &protected_dirs {
        if resolved == *pdir || resolved.starts_with(pdir) || pdir.starts_with(&resolved) {
            return Err((
                StatusCode::FORBIDDEN,
                "static_root cannot overlap NanoWAF configuration, certificate, rule, or database directories".into(),
            ));
        }
    }

    // Enforce configured `static_base_dir` for all roles, or `./www` jail for non-super_admin roles
    if let Some(ref base_raw) = cfg.server.static_base_dir {
        if !base_raw.trim().is_empty() {
            let base = resolve_normalized_path(base_raw.trim());
            if !resolved.starts_with(&base) {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "static_root must reside inside configured server.static_base_dir (`{}`)",
                        base.display()
                    ),
                ));
            }
        }
    } else if caller_role != "super_admin" {
        let default_base = resolve_normalized_path("www");
        if !resolved.starts_with(&default_base) {
            return Err((
                StatusCode::FORBIDDEN,
                format!(
                    "Role `{caller_role}` may only configure static_root inside `{}` (or ask super_admin to set server.static_base_dir)",
                    default_base.display()
                ),
            ));
        }
    }

    Ok(())
}

fn validate_site_delivery(
    core: &NanoWafCore,
    site: &RouteConfig,
    caller_role: &str,
) -> Result<(), (StatusCode, String)> {
    match site.site_type {
        SiteType::ReverseProxy => {
            if site.upstream.trim().is_empty()
                && site.upstreams.iter().all(|u| u.trim().is_empty())
                && site.upstream_targets.iter().all(|t| t.url.trim().is_empty())
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "At least one upstream URL is required for reverse proxy sites".into(),
                ));
            }
        }
        SiteType::Static => {
            validate_static_root(core, &site.static_root, caller_role)?;
        }
        SiteType::Redirect => {
            if site.redirect_url.trim().is_empty() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "A redirect_url is required for redirect sites".into(),
                ));
            }
        }
    }
    Ok(())
}

async fn create_site_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let mut site = match parse_site_payload(raw) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    if let Err((st, err)) = validate_site_delivery(&state.core, &site, &auth.role) {
        return (st, Json(json!({ "ok": false, "error": err })));
    }
    if site.name.trim().is_empty() {
        site.name = site
            .hosts
            .first()
            .cloned()
            .filter(|h| !h.trim().is_empty() && h.trim() != "*")
            .unwrap_or_else(|| {
                if site.id.trim().is_empty() {
                    "site".to_string()
                } else {
                    site.id.clone()
                }
            });
    }
    if let Err(err) = normalize_and_validate_listen_ports(&state.core, &mut site) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        );
    }
    if let Err(err) = prepare_site_auth_users(&state.core, &mut site) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        );
    }

    match state.core.create_site(site) {
        Ok(saved) => {
            state.core.notify_tls_config_changed();
            tokio::time::sleep(Duration::from_millis(60)).await;
            (
                StatusCode::CREATED,
                Json(json!({
                    "ok": true,
                    "site": redact_site(saved),
                    "listeners": state.core.get_listener_statuses(),
                })),
            )
        }
        Err(err) => (
            StatusCode::CONFLICT,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

async fn update_site_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let mut site = match parse_site_payload(raw) {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    site.id = id;
    if let Err((st, err)) = validate_site_delivery(&state.core, &site, &auth.role) {
        return (st, Json(json!({ "ok": false, "error": err })));
    }
    if let Err(err) = normalize_and_validate_listen_ports(&state.core, &mut site) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        );
    }
    if let Err(err) = prepare_site_auth_users(&state.core, &mut site) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        );
    }

    let saved = redact_site(state.core.upsert_site(site));
    state.core.notify_tls_config_changed();
    tokio::time::sleep(Duration::from_millis(60)).await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "site": saved,
            "listeners": state.core.get_listener_statuses(),
        })),
    )
}

async fn delete_site_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    if cfg.routes.len() <= 1 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "deleted": false,
                "id": id,
                "error": "Cannot delete the last remaining site",
            })),
        );
    }

    let deleted = state.core.delete_site(&id);
    (
        StatusCode::OK,
        Json(json!({ "ok": deleted, "deleted": deleted, "id": id })),
    )
}

async fn site_nginx_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let Some(site) = cfg
        .routes
        .iter()
        .find(|r| r.id == id || r.name == id)
        .cloned()
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Site not found" })),
        );
    };

    let proxy_target = normalize_nginx_proxy_target(&cfg.server.proxy_listen);
    let server_names: Vec<String> = site
        .hosts
        .iter()
        .map(|h| sanitize_nginx_token(h))
        .filter(|h| !h.is_empty() && h != "*")
        .collect();
    let server_name_line = if server_names.is_empty() {
        "_".to_string()
    } else {
        server_names.join(" ")
    };

    let location_prefix = sanitize_nginx_token(if site.path_prefix.trim().is_empty() {
        "/"
    } else {
        &site.path_prefix
    });

    let cert_block = if let Some(ref cid) = site.cert_id {
        if let Some(cert) = cfg.certs.iter().find(|c| &c.id == cid) {
            format!(
                "    listen 443 ssl http2;\n    ssl_certificate {};\n    ssl_certificate_key {};\n",
                sanitize_nginx_token(&cert.cert_path),
                sanitize_nginx_token(&cert.key_path)
            )
        } else {
            "    # listen 443 ssl http2;\n".to_string()
        }
    } else {
        "    # listen 443 ssl http2;\n".to_string()
    };

    let proxy_scheme = if state.core.cert_resolver.has_any_cert() {
        "https"
    } else {
        "http"
    };

    let snippet = format!(
        concat!(
            "# NanoWAF Nginx Companion Config — Site: {site_name} ({site_id})\n",
            "# Forward dynamic traffic through NanoWAF ({proxy_listen}) while preserving client IP & Host.\n",
            "server {{\n",
            "    listen 80;\n",
            "{cert_block}",
            "    server_name {server_name};\n\n",
            "    location {location_prefix} {{\n",
            "        proxy_pass {proxy_scheme}://{proxy_target};\n",
            "        proxy_http_version 1.1;\n",
            "        proxy_set_header Host $host;\n",
            "        proxy_set_header X-Real-IP $remote_addr;\n",
            "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n",
            "        proxy_set_header X-Forwarded-Proto $scheme;\n",
            "        proxy_set_header Upgrade $http_upgrade;\n",
            "        proxy_set_header Connection \"upgrade\";\n",
            "        proxy_read_timeout 60s;\n",
            "    }}\n",
            "}}\n"
        ),
        site_name = sanitize_nginx_token(&site.name),
        site_id = sanitize_nginx_token(&site.id),
        proxy_listen = sanitize_nginx_token(&cfg.server.proxy_listen),
        cert_block = cert_block,
        server_name = server_name_line,
        location_prefix = location_prefix,
        proxy_scheme = proxy_scheme,
        proxy_target = proxy_target,
    );

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "site_id": site.id,
            "snippet": snippet,
        })),
    )
}

fn normalize_nginx_proxy_target(listen: &str) -> String {
    let trimmed = listen.trim();
    if let Some(rest) = trimmed.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("[::]:") {
        format!("127.0.0.1:{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(":::") {
        format!("127.0.0.1:{rest}")
    } else {
        sanitize_nginx_token(trimmed)
    }
}

fn sanitize_nginx_token(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | ';' | '{' | '}'))
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Deserialize)]
struct TestUpstreamRequest {
    upstream: String,
}

#[derive(Serialize)]
struct TestUpstreamResponse {
    ok: bool,
    reachable: bool,
    status_code: Option<u16>,
    latency_ms: u64,
    error: Option<String>,
}

struct ParsedProbeTarget {
    is_https: bool,
    connect_host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_probe_upstream(raw: &str) -> std::result::Result<ParsedProbeTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Upstream URL is required".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Upstream URL contains invalid whitespace or control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err("Upstream URL must start with http:// or https://".to_string());
    }

    let uri: Uri = trimmed
        .parse()
        .map_err(|_| "Invalid upstream URL syntax".to_string())?;
    let scheme = uri
        .scheme_str()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_https = match scheme.as_str() {
        "http" => false,
        "https" => true,
        _ => return Err("Upstream URL must start with http:// or https://".to_string()),
    };

    let raw_host = uri
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "Upstream URL must include a valid host".to_string())?;
    let connect_host = raw_host.trim_matches(['[', ']']).to_string();
    if connect_host.is_empty() {
        return Err("Upstream URL must include a valid host".to_string());
    }

    let default_port = if is_https { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let host_header = if port == default_port {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();

    Ok(ParsedProbeTarget {
        is_https,
        connect_host,
        port,
        host_header,
        path_and_query,
    })
}

#[allow(deprecated)]
fn build_probe_tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

fn parse_http_status_line(buf: &[u8]) -> std::result::Result<u16, String> {
    let text = String::from_utf8_lossy(buf);
    let first_line = text
        .lines()
        .next()
        .map(str::trim)
        .unwrap_or("");
    if !first_line.starts_with("HTTP/") {
        return Err("Upstream did not return a valid HTTP status line".to_string());
    }
    let code_str = first_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| "Malformed HTTP status line from upstream".to_string())?;
    let code: u16 = code_str
        .parse()
        .map_err(|_| format!("Invalid HTTP status code `{code_str}` from upstream"))?;
    if !(100..=599).contains(&code) {
        return Err(format!("Unexpected HTTP status code {code} from upstream"));
    }
    Ok(code)
}

async fn probe_http_stream<S>(
    stream: &mut S,
    host_header: &str,
    path_and_query: &str,
) -> std::result::Result<u16, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format!(
        "HEAD {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: NanoWAF-Upstream-Probe/1.0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Failed writing HTTP probe: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Failed flushing HTTP probe: {e}"))?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while buf.len() < 2048 {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("Failed reading upstream response: {e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(2).any(|w| w == b"\r\n") || buf.contains(&b'\n') {
            break;
        }
    }
    if buf.is_empty() {
        return Err("Upstream closed connection without sending an HTTP response".to_string());
    }
    parse_http_status_line(&buf)
}

async fn test_upstream_handler(
    Json(body): Json<TestUpstreamRequest>,
) -> Json<TestUpstreamResponse> {
    let target = match parse_probe_upstream(&body.upstream) {
        Ok(t) => t,
        Err(err) => {
            return Json(TestUpstreamResponse {
                ok: false,
                reachable: false,
                status_code: None,
                latency_ms: 0,
                error: Some(err),
            });
        }
    };

    let started = Instant::now();
    let probe_fut = async {
        let mut tcp = TcpStream::connect((target.connect_host.as_str(), target.port))
            .await
            .map_err(|e| format!("TCP connect failed: {e}"))?;

        if target.is_https {
            let server_name = ServerName::try_from(target.connect_host.clone())
                .map_err(|_| format!("Invalid TLS server name `{}`", target.connect_host))?;
            let connector = build_probe_tls_connector();
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            probe_http_stream(&mut tls, &target.host_header, &target.path_and_query).await
        } else {
            probe_http_stream(&mut tcp, &target.host_header, &target.path_and_query).await
        }
    };

    let outcome = match tokio::time::timeout(Duration::from_secs(4), probe_fut).await {
        Ok(res) => res,
        Err(_) => Err("Upstream probe timed out after 4s".to_string()),
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    match outcome {
        Ok(code) => Json(TestUpstreamResponse {
            ok: true,
            reachable: true,
            status_code: Some(code),
            latency_ms,
            error: None,
        }),
        Err(err) => Json(TestUpstreamResponse {
            ok: false,
            reachable: false,
            status_code: None,
            latency_ms,
            error: Some(err),
        }),
    }
}

// ---------------------------------------------------------------------------
// 4. SSL Certificates
// ---------------------------------------------------------------------------

async fn list_certs_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let related_sites: HashMap<String, Vec<String>> = cfg
        .certs
        .iter()
        .map(|c| {
            let names = cfg
                .routes
                .iter()
                .filter(|r| r.cert_id.as_deref() == Some(c.id.as_str()))
                .map(|r| r.name.clone())
                .collect();
            (c.id.clone(), names)
        })
        .collect();
    Json(json!({
        "certs": cfg.certs,
        "related_sites": related_sites,
        "tls_active": state.core.cert_resolver.has_any_cert(),
    }))
}

#[derive(Deserialize)]
struct UploadCertRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    domains: Vec<String>,
    cert_pem: String,
    key_pem: String,
}

async fn upload_cert_handler(
    State(state): State<AdminState>,
    Json(body): Json<UploadCertRequest>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    match crate::proxy::sni::save_uploaded_cert(
        &cfg.server.certs_dir,
        &body.name,
        body.domains,
        &body.cert_pem,
        &body.key_pem,
    ) {
        Ok(cert) => {
            state.core.add_cert(cert.clone());
            (
                StatusCode::CREATED,
                Json(json!({ "ok": true, "cert": cert })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct SelfSignedCertRequest {
    #[serde(default)]
    name: String,
    domains: Vec<String>,
    #[serde(default = "default_ecdsa_alg")]
    key_algorithm: String,
}

fn default_ecdsa_alg() -> String {
    "ECDSA".to_string()
}

async fn self_signed_cert_handler(
    State(state): State<AdminState>,
    Json(body): Json<SelfSignedCertRequest>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    match crate::proxy::sni::generate_self_signed_cert_with_alg(
        &cfg.server.certs_dir,
        &body.name,
        &body.domains,
        &body.key_algorithm,
    ) {
        Ok(cert) => {
            state.core.add_cert(cert.clone());
            (
                StatusCode::CREATED,
                Json(json!({ "ok": true, "cert": cert })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn issue_acme_cert_handler(
    State(state): State<AdminState>,
    Json(req): Json<crate::proxy::acme::AcmeOrderRequest>,
) -> impl IntoResponse {
    match crate::proxy::acme::issue_or_renew_acme_cert(&state.core, &req, None).await {
        Ok(cert) => (
            StatusCode::CREATED,
            Json(json!({ "ok": true, "cert": cert })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn renew_acme_cert_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let Some(cert) = cfg.certs.into_iter().find(|c| c.id == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Certificate not found" })),
        );
    };
    if cert.source != "acme" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Only ACME certificates can be automatically renewed" })),
        );
    }
    let req = crate::proxy::acme::AcmeOrderRequest {
        name: cert.name.clone(),
        domains: cert.domains.clone(),
        email: cert.acme_email.clone().unwrap_or_default(),
        challenge_type: cert
            .challenge_type
            .clone()
            .unwrap_or_else(|| "http-01".to_string()),
        dns_provider_id: cert.dns_provider_id.clone(),
        key_algorithm: if cert.key_algorithm.contains("RSA") {
            "RSA".to_string()
        } else {
            "ECDSA".to_string()
        },
        directory_url: cert.acme_directory.clone(),
        auto_renew: cert.auto_renew,
    };
    match crate::proxy::acme::issue_or_renew_acme_cert(&state.core, &req, Some(&cert)).await {
        Ok(renewed) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "cert": renewed })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

fn redact_dns_provider(mut p: DnsProviderConfig) -> DnsProviderConfig {
    if !p.api_token.is_empty() {
        p.api_token = "••••••••".to_string();
    }
    if !p.access_key_secret.is_empty() {
        p.access_key_secret = "••••••••".to_string();
    }
    p
}

async fn list_dns_providers_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let providers: Vec<DnsProviderConfig> = state
        .core
        .get_config()
        .dns_providers
        .into_iter()
        .map(redact_dns_provider)
        .collect();
    Json(json!({ "providers": providers }))
}

async fn upsert_dns_provider_handler(
    State(state): State<AdminState>,
    Json(mut prov): Json<DnsProviderConfig>,
) -> impl IntoResponse {
    if prov.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "DNS provider name is required" })),
        );
    }
    if prov.api_token == "••••••••" {
        prov.api_token.clear();
    }
    if prov.access_key_secret == "••••••••" {
        prov.access_key_secret.clear();
    }
    let saved = redact_dns_provider(state.core.upsert_dns_provider(prov));
    (StatusCode::OK, Json(json!({ "ok": true, "provider": saved })))
}

async fn update_dns_provider_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut prov): Json<DnsProviderConfig>,
) -> impl IntoResponse {
    prov.id = id;
    if prov.api_token == "••••••••" {
        prov.api_token.clear();
    }
    if prov.access_key_secret == "••••••••" {
        prov.access_key_secret.clear();
    }
    let saved = redact_dns_provider(state.core.upsert_dns_provider(prov));
    (StatusCode::OK, Json(json!({ "ok": true, "provider": saved })))
}

async fn delete_dns_provider_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_dns_provider(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn delete_cert_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_cert(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

// ---------------------------------------------------------------------------
// 5. Events, One-Click Whitelist & Quarantine
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    asn: Option<u32>,
    #[serde(default)]
    from_ts: Option<i64>,
    #[serde(default)]
    to_ts: Option<i64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    format: Option<String>,
}

#[derive(Deserialize)]
struct EventGroupsQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

fn default_page() -> usize {
    1
}

fn default_page_size() -> usize {
    20
}

async fn events_handler(
    State(state): State<AdminState>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    // Use SQLite WAL index for extended filters (rule_id, country, asn, time window) or deep pages
    let needs_db = q.rule_id.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
        || q.country.as_deref().map(|s| !s.is_empty()).unwrap_or(false)
        || q.asn.is_some()
        || q.from_ts.is_some()
        || q.to_ts.is_some();
    if needs_db {
        state.core.storage.flush();
        let filter = EventQueryFilter {
            page: q.page,
            page_size: q.page_size,
            ip: q.ip,
            path: q.path,
            site: q.site,
            action: q.action,
            category: q.category,
            rule_id: q.rule_id,
            scope: q.scope,
            country: q.country,
            asn: q.asn,
            from_ts: q.from_ts,
            to_ts: q.to_ts,
        };
        return Json(state.core.storage.query_security_events(&filter));
    }
    Json(state.core.telemetry.query_events(
        q.page,
        q.page_size,
        q.ip.as_deref(),
        q.path.as_deref(),
        q.site.as_deref(),
        q.action.as_deref(),
        q.category.as_deref(),
        q.scope.as_deref(),
    ))
}

async fn export_events_handler(
    State(state): State<AdminState>,
    Query(q): Query<EventsQuery>,
) -> Response {
    state.core.storage.flush();
    let fmt = q
        .format
        .as_deref()
        .unwrap_or("csv")
        .to_ascii_lowercase();
    let filter = EventQueryFilter {
        page: 1,
        page_size: 200,
        ip: q.ip,
        path: q.path,
        site: q.site,
        action: q.action,
        category: q.category,
        rule_id: q.rule_id,
        scope: q.scope,
        country: q.country,
        asn: q.asn,
        from_ts: q.from_ts,
        to_ts: q.to_ts,
    };
    if fmt == "jsonl" || fmt == "json" {
        let body = state.core.storage.export_security_events_jsonl(&filter, 20_000);
        return (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "application/x-ndjson; charset=utf-8"),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    "attachment; filename=\"nanowaf-events.jsonl\"",
                ),
            ],
            body,
        )
            .into_response();
    }
    let body = state.core.storage.export_security_events_csv(&filter, 20_000);
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"nanowaf-events.csv\"",
            ),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct AccessLogsQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    status_min: Option<u16>,
    #[serde(default)]
    status_max: Option<u16>,
    #[serde(default)]
    is_waf_response: Option<bool>,
    #[serde(default)]
    from_ts: Option<i64>,
    #[serde(default)]
    to_ts: Option<i64>,
}

async fn list_access_logs_handler(
    State(state): State<AdminState>,
    Query(q): Query<AccessLogsQuery>,
) -> impl IntoResponse {
    state.core.storage.flush();
    Json(state.core.storage.query_access_logs(&AccessLogFilter {
        page: q.page,
        page_size: q.page_size,
        site: q.site,
        ip: q.ip,
        path: q.path,
        status_min: q.status_min,
        status_max: q.status_max,
        is_waf_response: q.is_waf_response,
        from_ts: q.from_ts,
        to_ts: q.to_ts,
    }))
}

#[derive(Deserialize)]
struct ChallengeLogsQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    site: Option<String>,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    from_ts: Option<i64>,
    #[serde(default)]
    to_ts: Option<i64>,
}

async fn list_challenge_logs_handler(
    State(state): State<AdminState>,
    Query(q): Query<ChallengeLogsQuery>,
) -> impl IntoResponse {
    state.core.storage.flush();
    Json(state.core.storage.query_challenge_logs(&ChallengeLogFilter {
        page: q.page,
        page_size: q.page_size,
        kind: q.kind,
        ip: q.ip,
        site: q.site,
        outcome: q.outcome,
        from_ts: q.from_ts,
        to_ts: q.to_ts,
    }))
}

#[derive(Deserialize)]
struct AuditLogsQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_page_size")]
    page_size: usize,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    from_ts: Option<i64>,
    #[serde(default)]
    to_ts: Option<i64>,
}

async fn list_audit_logs_handler(
    State(state): State<AdminState>,
    Query(q): Query<AuditLogsQuery>,
) -> impl IntoResponse {
    state.core.storage.flush();
    Json(state.core.storage.query_audit_logs(&AuditLogFilter {
        page: q.page,
        page_size: q.page_size,
        actor: q.actor,
        resource: q.resource,
        from_ts: q.from_ts,
        to_ts: q.to_ts,
    }))
}

async fn list_report_schedules_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({ "schedules": state.core.get_config().report_schedules }))
}

async fn upsert_report_schedule_handler(
    State(state): State<AdminState>,
    Json(sched): Json<ReportSchedule>,
) -> impl IntoResponse {
    let saved = state.core.upsert_report_schedule(sched);
    Json(json!({ "ok": true, "schedule": saved }))
}

async fn update_report_schedule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut sched): Json<ReportSchedule>,
) -> impl IntoResponse {
    sched.id = id;
    let saved = state.core.upsert_report_schedule(sched);
    Json(json!({ "ok": true, "schedule": saved }))
}

async fn delete_report_schedule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_report_schedule(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn get_storage_handler(State(state): State<AdminState>) -> impl IntoResponse {
    state.core.storage.flush();
    let cfg = state.core.get_config().storage;
    let stats = state.core.storage.stats();
    Json(json!({ "config": cfg, "stats": stats }))
}

async fn update_storage_handler(
    State(state): State<AdminState>,
    Json(sc): Json<StorageConfig>,
) -> impl IntoResponse {
    state.core.update_storage_config(sc);
    Json(json!({
        "ok": true,
        "config": state.core.get_config().storage,
        "stats": state.core.storage.stats(),
    }))
}

async fn cleanup_storage_handler(State(state): State<AdminState>) -> impl IntoResponse {
    state.core.storage.flush();
    let sc = state.core.get_config().storage;
    let (ev_deleted, acc_deleted) = state
        .core
        .storage
        .cleanup_expired(sc.retention_days, sc.access_log_retention_days);
    Json(json!({
        "ok": true,
        "deleted_events": ev_deleted,
        "deleted_access_logs": acc_deleted,
        "stats": state.core.storage.stats(),
    }))
}

async fn event_groups_handler(
    State(state): State<AdminState>,
    Query(q): Query<EventGroupsQuery>,
) -> impl IntoResponse {
    Json(state.core.telemetry.query_event_groups(
        q.page,
        q.page_size,
        q.ip.as_deref(),
        q.site.as_deref(),
        q.scope.as_deref(),
    ))
}

async fn event_detail_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> Response {
    let found = state
        .core
        .telemetry
        .get_event(&id)
        .or_else(|| state.core.storage.get_security_event(&id));
    match found {
        Some(ev) => (StatusCode::OK, Json(ev)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Event not found" })),
        )
            .into_response(),
    }
}

async fn event_replay_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let found = state
        .core
        .telemetry
        .get_event(&id)
        .or_else(|| state.core.storage.get_security_event(&id));
    let Some(ev) = found else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Event not found" })),
        );
    };
    let mut header_map = HashMap::new();
    let mut headers = ev.req_headers.clone();
    for (k, v) in &headers {
        header_map.insert(k.to_ascii_lowercase(), v.clone());
    }
    if !ev.host.is_empty() && !header_map.contains_key("host") {
        header_map.insert("host".into(), ev.host.clone());
        headers.push(("host".into(), ev.host.clone()));
    }
    if !ev.user_agent.is_empty() && !header_map.contains_key("user-agent") {
        header_map.insert("user-agent".into(), ev.user_agent.clone());
        headers.push(("user-agent".into(), ev.user_agent.clone()));
    }
    let raw_uri = if ev.query.is_empty() {
        ev.path.clone()
    } else {
        format!("{}?{}", ev.path, ev.query)
    };
    let ctx = RequestContext {
        request_id: format!("replay-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        client_ip: ev.client_ip.clone(),
        method: ev.method.clone(),
        raw_uri,
        path: ev.path.clone(),
        query: ev.query.clone(),
        version: "HTTP/1.1".into(),
        headers,
        header_map,
        body: ev.req_body_preview.as_bytes().to_vec(),
        route_name: ev.route_name.clone(),
        upstream: String::new(),
        ja4: ev.ja4.clone(),
    };
    let decision = state.core.inspect_request(&ctx);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "original_request_id": ev.request_id,
            "original_action": ev.action,
            "original_score": ev.total_score,
            "replay": decision,
        })),
    )
}

#[derive(Deserialize)]
struct WhitelistRequest {
    scope: String,
}

async fn event_whitelist_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<WhitelistRequest>,
) -> impl IntoResponse {
    let Some(event) = state.core.telemetry.get_event(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Event not found" })),
        );
    };

    match body.scope.as_str() {
        "ip" => {
            let cidr = ip_to_host_cidr(&event.client_ip);
            let entry = IpListEntry {
                id: String::new(),
                cidr: cidr.clone(),
                list_type: "allow".to_string(),
                comment: format!("One-click whitelist from event {}", event.request_id),
                enabled: true,
                created_at: String::new(),
            };
            let saved = state.core.upsert_ip_entry(entry);
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "message": format!("Added {} to IP allowlist", saved.cidr),
                })),
            )
        }
        "path" => {
            let rule = build_exact_path_allow_rule(&event.path, &event.request_id);
            state.core.add_custom_rule(rule);
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "message": format!("Added allow rule for path `{}`", event.path),
                })),
            )
        }
        "path_and_rule" => {
            let mut rule_ids: Vec<String> = Vec::new();
            for f in &event.findings {
                if !f.rule_id.trim().is_empty() && !rule_ids.contains(&f.rule_id) {
                    rule_ids.push(f.rule_id.clone());
                }
            }

            if rule_ids.is_empty() {
                let rule = build_exact_path_allow_rule(&event.path, &event.request_id);
                state.core.add_custom_rule(rule);
                return (
                    StatusCode::OK,
                    Json(json!({
                        "ok": true,
                        "message": format!(
                            "No specific rule IDs on event; added allow rule for path `{}`",
                            event.path
                        ),
                    })),
                );
            }

            let mut target_site_name = String::new();
            state.core.update_config(|cfg| {
                let host_opt = if event.host.trim().is_empty() {
                    None
                } else {
                    Some(event.host.as_str())
                };
                let matched_id = cfg
                    .routes
                    .iter()
                    .find(|r| r.name == event.route_name || r.id == event.route_name)
                    .map(|r| r.id.clone())
                    .unwrap_or_else(|| cfg.match_route_with_host(host_opt, &event.path).id.clone());

                if let Some(route) = cfg.routes.iter_mut().find(|r| r.id == matched_id) {
                    target_site_name = route.name.clone();
                    for rid in &rule_ids {
                        if !route
                            .policy
                            .disabled_rules
                            .iter()
                            .any(|existing| existing.eq_ignore_ascii_case(rid))
                        {
                            route.policy.disabled_rules.push(rid.clone());
                        }
                    }
                }
            });

            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "message": format!(
                        "Disabled rule(s) [{}] on site `{}`",
                        rule_ids.join(", "),
                        target_site_name
                    ),
                })),
            )
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "ok": false,
                "error": "Invalid scope; expected 'path_and_rule', 'path', or 'ip'",
            })),
        ),
    }
}

fn ip_to_host_cidr(ip: &str) -> String {
    let trimmed = ip.trim();
    if trimmed.contains('/') {
        return trimmed.to_string();
    }
    match trimmed.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => format!("{trimmed}/32"),
        Ok(IpAddr::V6(_)) => format!("{trimmed}/128"),
        Err(_) => trimmed.to_string(),
    }
}

fn build_exact_path_allow_rule(path: &str, request_id: &str) -> CustomRule {
    CustomRule {
        id: format!("wl-path-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        name: format!("Whitelist {path}"),
        enabled: true,
        priority: 1,
        author: "admin".to_string(),
        phase: "request".to_string(),
        target: "path".to_string(),
        header_name: None,
        match_type: "exact".to_string(),
        pattern: path.to_string(),
        conditions: vec![RuleCondition {
            key: "path".to_string(),
            op: "eq".to_string(),
            value: path.to_string(),
            header_name: None,
        }],
        match_mode: "all".to_string(),
        action: "allow".to_string(),
        score: 0,
        comment: format!("One-click path whitelist from event {request_id}"),
    }
}

async fn list_quarantine_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.agent.list_quarantined())
}

async fn clear_quarantine_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let cleared_quarantines = state.core.agent.clear_all_quarantines();
    let cleared_cc_bans = state.core.cc_limiter.clear_all_bans();
    Json(json!({
        "ok": true,
        "cleared_quarantines": cleared_quarantines,
        "cleared_cc_bans": cleared_cc_bans,
    }))
}

async fn unquarantine_handler(
    State(state): State<AdminState>,
    Path(client_id): Path<String>,
) -> impl IntoResponse {
    let removed = state.core.agent.unquarantine(&client_id);
    Json(json!({
        "ok": removed,
        "unquarantined": removed,
        "client_id": client_id,
    }))
}

#[derive(Serialize)]
struct UnifiedBanEntry {
    id: String,
    /// "sinkhole" | "ai_quarantine" | "cc_rate_limit"
    source: String,
    client_id: String,
    client_ip: String,
    reason: String,
    remaining_secs: u64,
    agent_risk_score: u32,
    mutation_events: u32,
}

#[derive(Serialize)]
struct AutoBanPolicySnapshot {
    auto_ban_enabled: bool,
    ban_scope: String,
    sinkhole_enabled: bool,
    sinkhole_duration_secs: u64,
    quarantine_secs: u64,
    exempt_loopback_auto_ban: bool,
    l2_enabled: bool,
    anti_ai_scanner_mode: crate::config::ModuleMode,
}

#[derive(Serialize)]
struct UnifiedBansResponse {
    policy: AutoBanPolicySnapshot,
    total: usize,
    bans: Vec<UnifiedBanEntry>,
}

async fn list_bans_handler(State(state): State<AdminState>) -> Json<UnifiedBansResponse> {
    let cfg = state.core.get_config();
    let mut bans: Vec<UnifiedBanEntry> = state
        .core
        .agent
        .list_quarantined()
        .into_iter()
        .map(|q| UnifiedBanEntry {
            id: format!("agent:{}", q.client_id),
            source: q.ban_kind,
            client_id: q.client_id,
            client_ip: q.client_ip,
            reason: q.reason,
            remaining_secs: q.remaining_secs,
            agent_risk_score: q.agent_risk_score,
            mutation_events: q.mutation_events,
        })
        .collect();

    for cc in state.core.cc_limiter.list_active_bans() {
        bans.push(UnifiedBanEntry {
            id: format!("cc:{}", cc.key),
            source: "cc_rate_limit".to_string(),
            client_id: cc.key,
            client_ip: cc.client_ip,
            reason: format!("CC rule `{}` ({:?})", cc.rule_name, cc.action),
            remaining_secs: cc.remaining_secs,
            agent_risk_score: 0,
            mutation_events: 0,
        });
    }

    bans.sort_by(|a, b| b.remaining_secs.cmp(&a.remaining_secs));
    let total = bans.len();

    Json(UnifiedBansResponse {
        policy: AutoBanPolicySnapshot {
            auto_ban_enabled: cfg.l2_agent.auto_ban_enabled,
            ban_scope: cfg.l2_agent.normalized_ban_scope().to_string(),
            sinkhole_enabled: cfg.l2_agent.sinkhole_enabled,
            sinkhole_duration_secs: cfg.l2_agent.sinkhole_duration_secs,
            quarantine_secs: cfg.l2_agent.quarantine_secs,
            exempt_loopback_auto_ban: cfg.l2_agent.exempt_loopback_auto_ban,
            l2_enabled: cfg.l2_agent.enabled,
            anti_ai_scanner_mode: cfg.policy_modules.anti_ai_scanner,
        },
        total,
        bans,
    })
}

#[derive(Deserialize)]
struct UpdateBanPolicyRequest {
    auto_ban_enabled: Option<bool>,
    ban_scope: Option<String>,
    sinkhole_enabled: Option<bool>,
    sinkhole_duration_secs: Option<u64>,
    quarantine_secs: Option<u64>,
    exempt_loopback_auto_ban: Option<bool>,
}

async fn update_ban_policy_handler(
    State(state): State<AdminState>,
    Json(body): Json<UpdateBanPolicyRequest>,
) -> impl IntoResponse {
    state.core.update_config(|cfg| {
        if let Some(v) = body.auto_ban_enabled {
            cfg.l2_agent.auto_ban_enabled = v;
        }
        if let Some(ref scope) = body.ban_scope {
            cfg.l2_agent.ban_scope = if scope.trim().eq_ignore_ascii_case("session_only") {
                "session_only".to_string()
            } else {
                "ip_and_session".to_string()
            };
        }
        if let Some(v) = body.sinkhole_enabled {
            cfg.l2_agent.sinkhole_enabled = v;
        }
        if let Some(v) = body.sinkhole_duration_secs {
            cfg.l2_agent.sinkhole_duration_secs = v.clamp(30, 86_400);
        }
        if let Some(v) = body.quarantine_secs {
            cfg.l2_agent.quarantine_secs = v.clamp(30, 86_400);
        }
        if let Some(v) = body.exempt_loopback_auto_ban {
            cfg.l2_agent.exempt_loopback_auto_ban = v;
        }
    });
    let cfg = state.core.get_config();
    Json(json!({
        "ok": true,
        "policy": AutoBanPolicySnapshot {
            auto_ban_enabled: cfg.l2_agent.auto_ban_enabled,
            ban_scope: cfg.l2_agent.normalized_ban_scope().to_string(),
            sinkhole_enabled: cfg.l2_agent.sinkhole_enabled,
            sinkhole_duration_secs: cfg.l2_agent.sinkhole_duration_secs,
            quarantine_secs: cfg.l2_agent.quarantine_secs,
            exempt_loopback_auto_ban: cfg.l2_agent.exempt_loopback_auto_ban,
            l2_enabled: cfg.l2_agent.enabled,
            anti_ai_scanner_mode: cfg.policy_modules.anti_ai_scanner,
        },
    }))
}

#[derive(Serialize)]
struct StealthPolicyResponse {
    stealth: StealthAntiAiConfig,
    mirror: UpstreamMirrorSummary,
}

async fn get_stealth_policy_handler(State(state): State<AdminState>) -> Json<StealthPolicyResponse> {
    let cfg = state.core.get_config();
    Json(StealthPolicyResponse {
        stealth: cfg.stealth,
        mirror: state.core.mirror.snapshot_summary(),
    })
}

#[derive(Deserialize, Default)]
struct UpdateStealthPolicyRequest {
    enabled: Option<bool>,
    silent_business_null: Option<bool>,
    mirror_sinkhole: Option<bool>,
    stealth_canary: Option<bool>,
    chaos_scanners_only: Option<bool>,
    detect_differential_probes: Option<bool>,
    edge_path_prefix: Option<String>,
    cookie_prefix: Option<String>,
}

async fn update_stealth_policy_handler(
    State(state): State<AdminState>,
    Json(body): Json<UpdateStealthPolicyRequest>,
) -> impl IntoResponse {
    state.core.update_config(|cfg| {
        if let Some(v) = body.enabled {
            cfg.stealth.enabled = v;
        }
        if let Some(v) = body.silent_business_null {
            cfg.stealth.silent_business_null = v;
        }
        if let Some(v) = body.mirror_sinkhole {
            cfg.stealth.mirror_sinkhole = v;
        }
        if let Some(v) = body.stealth_canary {
            cfg.stealth.stealth_canary = v;
        }
        if let Some(v) = body.chaos_scanners_only {
            cfg.stealth.chaos_scanners_only = v;
        }
        if let Some(v) = body.detect_differential_probes {
            cfg.stealth.detect_differential_probes = v;
        }
        if let Some(ref p) = body.edge_path_prefix {
            let trimmed = p.trim().trim_end_matches('/');
            if trimmed.starts_with('/') && !trimmed.contains("..") && trimmed.len() <= 32 {
                cfg.stealth.edge_path_prefix = trimmed.to_string();
            }
        }
        if let Some(ref c) = body.cookie_prefix {
            let trimmed = c.trim();
            if !trimmed.is_empty()
                && trimmed.len() <= 16
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                cfg.stealth.cookie_prefix = trimmed.to_string();
            }
        }
    });
    let cfg = state.core.get_config();
    Json(json!({
        "ok": true,
        "stealth": cfg.stealth,
        "mirror": state.core.mirror.snapshot_summary(),
    }))
}

async fn reset_stealth_mirror_handler(State(state): State<AdminState>) -> impl IntoResponse {
    state.core.mirror.clear();
    Json(json!({
        "ok": true,
        "mirror": state.core.mirror.snapshot_summary(),
    }))
}

async fn unban_entry_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let removed = if let Some(cid) = id.strip_prefix("agent:") {
        state.core.agent.unquarantine(cid)
    } else if let Some(key) = id.strip_prefix("cc:") {
        state.core.cc_limiter.unban_key(key)
    } else {
        let a = state.core.agent.unquarantine(&id);
        let b = state.core.cc_limiter.unban_key(&id);
        let c = state.core.agent.unquarantine_ip(&id) > 0;
        let d = state.core.cc_limiter.unban_ip(&id) > 0;
        a || b || c || d
    };
    Json(json!({
        "ok": true,
        "unbanned": removed,
        "id": id,
    }))
}

#[derive(Deserialize)]
struct UnbanAndAllowRequest {
    client_ip: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    comment: Option<String>,
}

async fn unban_and_allow_handler(
    State(state): State<AdminState>,
    Json(body): Json<UnbanAndAllowRequest>,
) -> impl IntoResponse {
    let ip = body.client_ip.trim().to_string();
    if ip.is_empty() || ip == "unknown" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Valid client_ip is required" })),
        );
    }
    if let Some(ref cid) = body.client_id {
        let clean_cid = cid
            .strip_prefix("agent:")
            .or_else(|| cid.strip_prefix("cc:"))
            .unwrap_or(cid);
        state.core.agent.unquarantine(clean_cid);
        state.core.cc_limiter.unban_key(clean_cid);
    }
    let released_agent = state.core.agent.unquarantine_ip(&ip);
    let released_cc = state.core.cc_limiter.unban_ip(&ip);

    let cidr = if ip.contains('/') {
        ip.clone()
    } else if ip.contains(':') {
        format!("{ip}/128")
    } else {
        format!("{ip}/32")
    };
    let entry = state.core.upsert_ip_entry(IpListEntry {
        id: format!("allow-{}", cidr.replace(['/', ':', '.'], "-")),
        cidr: cidr.clone(),
        list_type: "allow".to_string(),
        comment: body
            .comment
            .unwrap_or_else(|| "Unbanned and allowlisted from Active Bans".to_string()),
        enabled: true,
        created_at: chrono::Utc::now().to_rfc3339(),
    });
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "cidr": cidr,
            "entry": entry,
            "released_agent": released_agent,
            "released_cc": released_cc,
        })),
    )
}

// ---------------------------------------------------------------------------
// 6. Protections: Policy Modules, Custom Rules, IP Lists, CC Rules
// ---------------------------------------------------------------------------

async fn get_policy_modules_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.get_config().policy_modules)
}

async fn update_policy_modules_handler(
    State(state): State<AdminState>,
    Json(modules): Json<PolicyModulesConfig>,
) -> impl IntoResponse {
    state.core.set_policy_modules(modules.clone());
    Json(json!({ "ok": true, "modules": modules }))
}

#[derive(Serialize)]
struct CustomRuleWithHits {
    #[serde(flatten)]
    rule: CustomRule,
    hits_today: u64,
    hits_total: u64,
}

async fn list_rules_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let mut rules = state.core.get_config().custom_rules;
    rules.sort_by_key(|r| r.priority);
    let counts = state.core.storage.get_rule_hit_counts();
    let enriched: Vec<CustomRuleWithHits> = rules
        .into_iter()
        .map(|rule| {
            let key = format!("CUSTOM-{}", rule.id);
            let (hits_today, hits_total) = counts
                .get(&key)
                .or_else(|| counts.get(&rule.id))
                .copied()
                .unwrap_or((0, 0));
            CustomRuleWithHits {
                rule,
                hits_today,
                hits_total,
            }
        })
        .collect();
    Json(enriched)
}

#[derive(Deserialize)]
struct ReorderRulesRequest {
    ids: Vec<String>,
}

async fn reorder_rules_handler(
    State(state): State<AdminState>,
    Json(body): Json<ReorderRulesRequest>,
) -> impl IntoResponse {
    state.core.reorder_custom_rules(&body.ids);
    Json(json!({ "ok": true, "rules": state.core.get_config().custom_rules }))
}

async fn export_rules_handler(State(state): State<AdminState>) -> Response {
    let rules = state.core.get_config().custom_rules;
    let body = serde_json::to_string_pretty(&rules).unwrap_or_else(|_| "[]".to_string());
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"nanowaf-custom-rules.json\"",
            ),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct ImportRulesRequest {
    rules: Vec<CustomRule>,
    #[serde(default)]
    replace: bool,
}

async fn import_rules_handler(
    State(state): State<AdminState>,
    Json(body): Json<ImportRulesRequest>,
) -> impl IntoResponse {
    let count = state.core.import_custom_rules(body.rules, body.replace);
    Json(json!({
        "ok": true,
        "imported": count,
        "total": state.core.get_config().custom_rules.len(),
    }))
}

async fn geo_status_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let status = state.core.geo.status();
    let cfg_geo = state.core.get_config().geo;
    Json(json!({
        "status": status,
        "config": cfg_geo,
    }))
}

#[derive(Deserialize)]
struct GeoLookupRequest {
    ip: String,
}

async fn geo_lookup_handler(
    State(state): State<AdminState>,
    Json(body): Json<GeoLookupRequest>,
) -> impl IntoResponse {
    let info = state.core.geo.lookup(&body.ip);
    Json(json!({ "ok": true, "ip": body.ip, "geo": info }))
}

#[derive(Deserialize)]
struct GeoUploadRequest {
    /// "city" | "asn"
    #[serde(default)]
    kind: String,
    #[serde(default)]
    data_base64: Option<String>,
    #[serde(default)]
    city_db_path: Option<String>,
    #[serde(default)]
    asn_db_path: Option<String>,
}

async fn geo_upload_handler(
    State(state): State<AdminState>,
    Json(body): Json<GeoUploadRequest>,
) -> impl IntoResponse {
    use base64::Engine;
    if let Some(ref b64) = body.data_base64 {
        let raw = match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
            Ok(b) => b,
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("invalid base64 MMDB payload: {e}") })),
                );
            }
        };
        let dir = std::path::PathBuf::from("data/geo");
        let _ = std::fs::create_dir_all(&dir);
        let is_asn = body.kind.eq_ignore_ascii_case("asn");
        let dest = dir.join(if is_asn {
            "GeoLite2-ASN.mmdb"
        } else {
            "GeoLite2-City.mmdb"
        });
        let load_res = if is_asn {
            state.core.geo.load_asn_bytes(&dest.display().to_string(), raw.clone())
        } else {
            state.core.geo.load_city_bytes(&dest.display().to_string(), raw.clone())
        };
        if let Err(e) = load_res {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            );
        }
        if let Err(e) = std::fs::write(&dest, &raw) {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": format!("failed writing MMDB file: {e}") })),
            );
        }
        let path_str = dest.display().to_string();
        state.core.update_config(|cfg| {
            if is_asn {
                cfg.geo.asn_db_path = Some(path_str.clone());
            } else {
                cfg.geo.city_db_path = Some(path_str.clone());
            }
        });
        return (
            StatusCode::OK,
            Json(json!({ "ok": true, "status": state.core.geo.status() })),
        );
    }

    if let Some(ref cp) = body.city_db_path {
        if !cp.trim().is_empty() {
            if let Err(e) = state.core.geo.load_city_db(cp.trim()) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                );
            }
            let p = cp.trim().to_string();
            state.core.update_config(|cfg| cfg.geo.city_db_path = Some(p));
        }
    }
    if let Some(ref ap) = body.asn_db_path {
        if !ap.trim().is_empty() {
            if let Err(e) = state.core.geo.load_asn_db(ap.trim()) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                );
            }
            let p = ap.trim().to_string();
            state.core.update_config(|cfg| cfg.geo.asn_db_path = Some(p));
        }
    }
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "status": state.core.geo.status() })),
    )
}

async fn list_rule_subscriptions_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({ "subscriptions": state.core.get_config().rule_subscriptions }))
}

async fn upsert_rule_subscription_handler(
    State(state): State<AdminState>,
    Json(sub): Json<RuleSubscription>,
) -> impl IntoResponse {
    if sub.name.trim().is_empty() || sub.url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "name and url are required" })),
        );
    }
    let saved = state.core.upsert_rule_subscription(sub);
    (StatusCode::OK, Json(json!({ "ok": true, "subscription": saved })))
}

async fn update_rule_subscription_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut sub): Json<RuleSubscription>,
) -> impl IntoResponse {
    sub.id = id;
    let saved = state.core.upsert_rule_subscription(sub);
    (StatusCode::OK, Json(json!({ "ok": true, "subscription": saved })))
}

async fn delete_rule_subscription_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_rule_subscription(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn sync_rule_subscription_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.core.sync_rule_subscription(&id).await {
        Ok(sub) => (StatusCode::OK, Json(json!({ "ok": true, "subscription": sub }))),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

fn parse_custom_rule_payload(mut raw: Value, forced_id: Option<String>) -> Result<CustomRule, String> {
    if let Some(obj) = raw.as_object_mut() {
        if let Some(id) = forced_id {
            obj.insert("id".to_string(), Value::String(id));
        } else if !obj.contains_key("id") {
            obj.insert("id".to_string(), Value::String(String::new()));
        }
        if !obj.contains_key("enabled") {
            obj.insert("enabled".to_string(), Value::Bool(true));
        }
        if !obj.contains_key("action") {
            obj.insert("action".to_string(), Value::String("block".to_string()));
        }
        if !obj.contains_key("name") {
            let fallback_name = obj
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("Custom Rule")
                .to_string();
            obj.insert("name".to_string(), Value::String(fallback_name));
        }
    }
    serde_json::from_value::<CustomRule>(raw).map_err(|e| format!("Invalid custom rule: {e}"))
}

async fn add_rule_handler(
    State(state): State<AdminState>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let mut rule = match parse_custom_rule_payload(raw, None) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    if rule.id.trim().is_empty() {
        rule.id = format!("rule-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    }
    let id = rule.id.clone();
    state.core.add_custom_rule(rule.clone());
    (
        StatusCode::CREATED,
        Json(json!({ "ok": true, "id": id, "rule": rule })),
    )
}

async fn update_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let rule = match parse_custom_rule_payload(raw, Some(id.clone())) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    state.core.add_custom_rule(rule.clone());
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "id": id, "rule": rule })),
    )
}

#[derive(Deserialize)]
struct ToggleRuleRequest {
    enabled: bool,
}

async fn toggle_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<ToggleRuleRequest>,
) -> impl IntoResponse {
    if state.core.toggle_custom_rule(&id, body.enabled) {
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": id, "enabled": body.enabled })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Custom rule not found" })),
        )
    }
}

async fn delete_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_custom_rule(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn list_ip_lists_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.get_config().ip_lists)
}

async fn upsert_ip_list_handler(
    State(state): State<AdminState>,
    Json(mut raw): Json<Value>,
) -> impl IntoResponse {
    if let Some(obj) = raw.as_object_mut() {
        if !obj.contains_key("id") {
            obj.insert("id".to_string(), Value::String(String::new()));
        }
    }
    let mut entry = match serde_json::from_value::<IpListEntry>(raw) {
        Ok(e) => e,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": format!("Invalid IP list entry: {e}") })),
            );
        }
    };
    entry.cidr = entry.cidr.trim().to_string();
    entry.list_type = entry.list_type.trim().to_ascii_lowercase();
    if entry.cidr.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "cidr is required" })),
        );
    }
    if entry.list_type != "allow" && entry.list_type != "deny" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "list_type must be 'allow' or 'deny'" })),
        );
    }

    let saved = state.core.upsert_ip_entry(entry);
    (
        StatusCode::CREATED,
        Json(json!({ "ok": true, "entry": saved })),
    )
}

async fn delete_ip_list_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_ip_entry(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn list_cc_rules_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.get_config().cc_rules)
}

fn parse_cc_rule_payload(mut raw: Value, forced_id: Option<String>) -> Result<CcRule, String> {
    if let Some(obj) = raw.as_object_mut() {
        if let Some(id) = forced_id {
            obj.insert("id".to_string(), Value::String(id));
        } else if !obj.contains_key("id") {
            obj.insert("id".to_string(), Value::String(String::new()));
        }
        if !obj.contains_key("name") {
            obj.insert("name".to_string(), Value::String("CC Rate Rule".to_string()));
        }
    }
    serde_json::from_value::<CcRule>(raw).map_err(|e| format!("Invalid CC rule: {e}"))
}

async fn upsert_cc_rule_handler(
    State(state): State<AdminState>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let rule = match parse_cc_rule_payload(raw, None) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    let saved = state.core.upsert_cc_rule(rule);
    (
        StatusCode::CREATED,
        Json(json!({ "ok": true, "rule": saved })),
    )
}

async fn update_cc_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(raw): Json<Value>,
) -> impl IntoResponse {
    let rule = match parse_cc_rule_payload(raw, Some(id)) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": err })),
            );
        }
    };
    let saved = state.core.upsert_cc_rule(rule);
    (StatusCode::OK, Json(json!({ "ok": true, "rule": saved })))
}

async fn delete_cc_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_cc_rule(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

// ---------------------------------------------------------------------------
// 7. Existing NanoWAF Engine APIs (Rules Bundle, OpenAPI, NanoScore, Simulate)
// ---------------------------------------------------------------------------

async fn rule_bundle_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({
        "summary": state.core.rules.summary(),
        "writable_dir": state.core.rules.rules_dir().map(|p| p.display().to_string()),
        "plugin_sources": state.core.rules.rule_plugin_sources(),
        "web_rules": state.core.rules.list_web_rules(),
        "agent_ua_signatures": state.core.rules.list_agent_sigs(),
        "ai_crawler_signatures": state.core.rules.list_ai_crawlers(),
        "honeypot_lures": state.core.rules.list_lures(),
        "honeypot_traps": state.core.rules.list_traps(),
        "fingerprint": state.core.rules.get_fingerprint(),
        "sinkhole": state.core.rules.get_sinkhole(),
    }))
}

#[derive(Deserialize)]
struct BundleTogglePayload {
    enabled: bool,
}

#[derive(Deserialize)]
struct AgentSigUpsertPayload {
    #[serde(default)]
    original_pattern: Option<String>,
    pattern: String,
    score: u32,
    label: String,
}

#[derive(Deserialize)]
struct PatternQuery {
    pattern: String,
}

async fn upsert_bundle_web_rule_handler(
    State(state): State<AdminState>,
    Json(rule): Json<DeclarativeRule>,
) -> impl IntoResponse {
    match state.core.rules.upsert_web_rule(rule) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "rule": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_bundle_web_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut rule): Json<DeclarativeRule>,
) -> impl IntoResponse {
    rule.id = id;
    match state.core.rules.upsert_web_rule(rule) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "rule": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn toggle_bundle_web_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<BundleTogglePayload>,
) -> impl IntoResponse {
    match state.core.rules.toggle_web_rule(&id, body.enabled) {
        Ok(Some(summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": id, "enabled": body.enabled, "summary": summary })),
        ),
        Ok(None) => match state.core.plugins.set_rule_enabled(&id, body.enabled) {
            Ok(Some(_)) => match state.core.sync_plugins_to_rules() {
                Ok(summary) => (
                    StatusCode::OK,
                    Json(json!({ "ok": true, "id": id, "enabled": body.enabled, "summary": summary })),
                ),
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                ),
            },
            Ok(None) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": format!("Rule '{id}' not found") })),
            ),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_bundle_web_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.core.rules.delete_web_rule(&id) {
        Ok((deleted, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": deleted, "deleted": deleted, "id": id, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn upsert_bundle_agent_sig_handler(
    State(state): State<AdminState>,
    Json(body): Json<AgentSigUpsertPayload>,
) -> impl IntoResponse {
    let sig = AgentUaSigDef {
        pattern: body.pattern,
        score: body.score,
        label: body.label,
    };
    match state
        .core
        .rules
        .upsert_agent_sig(body.original_pattern.as_deref(), sig)
    {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "signature": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_bundle_agent_sig_handler(
    State(state): State<AdminState>,
    Query(q): Query<PatternQuery>,
) -> impl IntoResponse {
    match state.core.rules.delete_agent_sig(&q.pattern) {
        Ok((deleted, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": deleted, "deleted": deleted, "pattern": q.pattern, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn upsert_bundle_lure_handler(
    State(state): State<AdminState>,
    Json(lure): Json<LureDef>,
) -> impl IntoResponse {
    match state.core.rules.upsert_lure(lure) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "lure": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_bundle_lure_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut lure): Json<LureDef>,
) -> impl IntoResponse {
    lure.id = id;
    match state.core.rules.upsert_lure(lure) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "lure": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn toggle_bundle_lure_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<BundleTogglePayload>,
) -> impl IntoResponse {
    match state.core.rules.toggle_lure(&id, body.enabled) {
        Ok(Some(summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": id, "enabled": body.enabled, "summary": summary })),
        ),
        Ok(None) => match state.core.plugins.set_lure_enabled(&id, body.enabled) {
            Ok(Some(_)) => match state.core.sync_plugins_to_rules() {
                Ok(summary) => (
                    StatusCode::OK,
                    Json(json!({ "ok": true, "id": id, "enabled": body.enabled, "summary": summary })),
                ),
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                ),
            },
            Ok(None) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": format!("Lure '{id}' not found") })),
            ),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_bundle_lure_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.core.rules.delete_lure(&id) {
        Ok((deleted, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": deleted, "deleted": deleted, "id": id, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn upsert_bundle_trap_handler(
    State(state): State<AdminState>,
    Json(trap): Json<TrapDef>,
) -> impl IntoResponse {
    match state.core.rules.upsert_trap(trap) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "trap": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_bundle_trap_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(mut trap): Json<TrapDef>,
) -> impl IntoResponse {
    trap.id = id;
    match state.core.rules.upsert_trap(trap) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "trap": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn toggle_bundle_trap_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<BundleTogglePayload>,
) -> impl IntoResponse {
    match state.core.rules.toggle_trap(&id, body.enabled) {
        Ok(Some(summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": id, "enabled": body.enabled, "summary": summary })),
        ),
        Ok(None) => match state.core.plugins.set_trap_enabled(&id, body.enabled) {
            Ok(Some(_)) => match state.core.sync_plugins_to_rules() {
                Ok(summary) => (
                    StatusCode::OK,
                    Json(json!({ "ok": true, "id": id, "enabled": body.enabled, "summary": summary })),
                ),
                Err(e) => (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": e.to_string() })),
                ),
            },
            Ok(None) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "ok": false, "error": format!("Trap '{id}' not found") })),
            ),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": e.to_string() })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_bundle_trap_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.core.rules.delete_trap(&id) {
        Ok((deleted, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": deleted, "deleted": deleted, "id": id, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

// ---------------------------------------------------------------------------
// 7b. Vulnerability Patch & Deception Plugin Repository APIs
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct InstallPluginPayload {
    id: String,
}

#[derive(Deserialize)]
struct ImportPluginYamlPayload {
    yaml: String,
    #[serde(default)]
    source: Option<String>,
}

pub(crate) async fn fetch_plugin_url_with_fallback(raw_url: &str, max_bytes: usize) -> Result<String> {
    let candidates = crate::plugins::github_raw_fallback_urls(raw_url);
    let mut last_err: Option<String> = None;
    for url in &candidates {
        match fetch_url_text(url, max_bytes).await {
            Ok((status, _, body)) if (200..300).contains(&status) => return Ok(body),
            Ok((status, _, _)) => {
                last_err = Some(format!("HTTP {status} ({url})"));
            }
            Err(e) => {
                last_err = Some(format!("{e}"));
            }
        }
    }
    anyhow::bail!(
        "{}",
        last_err.unwrap_or_else(|| "下载远程插件失败".to_string())
    )
}

async fn list_plugins_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let plugins = state.core.plugins.list_catalog();
    let registries = state.core.config.read().plugin_registries.clone();
    let writable_dir = state
        .core
        .plugins
        .plugins_dir()
        .map(|p| p.display().to_string());
    Json(json!({
        "plugins": plugins,
        "registries": registries,
        "writable_dir": writable_dir,
        "repository_url": crate::plugins::OFFICIAL_GITHUB_REPO_URL,
        "plugins_repo_url": crate::plugins::OFFICIAL_GITHUB_PLUGINS_URL,
        "submit_pr_url": crate::plugins::OFFICIAL_GITHUB_PR_URL,
        "official_index_url": crate::plugins::OFFICIAL_GITHUB_INDEX_URL,
    }))
}

async fn get_plugin_detail_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some((pack, yaml, installed)) = state.core.plugins.get_plugin_detail(&id) {
        return (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "pack": pack,
                "yaml": yaml,
                "installed": installed,
            })),
        );
    }
    if let Some((url, reg_name)) = state.core.plugins.resolve_remote_download_url(&id) {
        match fetch_plugin_url_with_fallback(&url, 2 * 1024 * 1024).await {
            Ok(body) => match serde_yaml_ng::from_str::<crate::plugins::PluginPack>(&body) {
                Ok(pack) => {
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "pack": pack,
                            "yaml": body,
                            "installed": false,
                            "source_registry": reg_name,
                        })),
                    );
                }
                Err(e) => {
                    return (
                        StatusCode::BAD_GATEWAY,
                        Json(json!({ "ok": false, "error": format!("远程插件 YAML 解析失败: {e}") })),
                    );
                }
            },
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": format!("拉取远程插件失败: {e}") })),
                );
            }
        }
    }
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "ok": false, "error": format!("插件「{id}」不存在") })),
    )
}

async fn install_plugin_handler(
    State(state): State<AdminState>,
    Json(body): Json<InstallPluginPayload>,
) -> impl IntoResponse {
    match state.core.install_plugin_by_id(&body.id).await {
        Ok((pack, summary)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "plugin": pack,
                "summary": summary,
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn install_recommended_plugins_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let (installed, errors) = state.core.install_recommended_plugins().await;
    let summary = state.core.rules.summary();
    if installed.is_empty() && !errors.is_empty() {
        return (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "installed": installed,
                "errors": errors,
                "error": errors.join("；"),
                "summary": summary,
            })),
        );
    }
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "installed": installed,
            "errors": errors,
            "summary": summary,
        })),
    )
}

async fn import_plugin_yaml_handler(
    State(state): State<AdminState>,
    Json(body): Json<ImportPluginYamlPayload>,
) -> impl IntoResponse {
    if body.yaml.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "YAML 内容不能为空" })),
        );
    }
    let source = body
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("自定义导入");
    match state.core.plugins.install_from_yaml(&body.yaml, source) {
        Ok(pack) => match state.core.sync_plugins_to_rules() {
            Ok(summary) => (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "plugin": pack,
                    "summary": summary,
                })),
            ),
            Err(e) => {
                let _ = state.core.plugins.uninstall(&pack.id);
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("规则编译失败已回滚: {e}") })),
                )
            }
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn uninstall_plugin_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.core.plugins.uninstall(&id) {
        Ok(existed) => match state.core.sync_plugins_to_rules() {
            Ok(summary) => (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "removed": existed,
                    "id": id,
                    "summary": summary,
                })),
            ),
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "ok": false, "error": e.to_string() })),
            ),
        },
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn upsert_plugin_registry_handler(
    State(state): State<AdminState>,
    Json(reg): Json<PluginRegistryConfig>,
) -> impl IntoResponse {
    if reg.index_url.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "仓库索引地址 index_url 不能为空" })),
        );
    }
    let saved = state.core.upsert_plugin_registry(reg);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "registry": saved })),
    )
}

async fn delete_plugin_registry_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_plugin_registry(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn sync_plugin_registry_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.core.sync_plugin_registry(&id).await {
        Ok((registry, count)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "registry": registry,
                "plugin_count": count,
            })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_bundle_fingerprint_handler(
    State(state): State<AdminState>,
    Json(fp): Json<FingerprintConfig>,
) -> impl IntoResponse {
    match state.core.rules.update_fingerprint(fp) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "fingerprint": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_bundle_sinkhole_handler(
    State(state): State<AdminState>,
    Json(sh): Json<SinkholeConfig>,
) -> impl IntoResponse {
    match state.core.rules.update_sinkhole(sh) {
        Ok((saved, summary)) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "sinkhole": saved, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn reload_rules_handler(State(state): State<AdminState>) -> impl IntoResponse {
    match state.core.rules.reload() {
        Ok(summary) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn schema_summary_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.schemas.summary())
}

async fn upload_openapi_handler(
    State(state): State<AdminState>,
    body: String,
) -> impl IntoResponse {
    match state.core.schemas.load_openapi_json(&body) {
        Ok(summary) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn reload_schemas_handler(State(state): State<AdminState>) -> impl IntoResponse {
    match state.core.schemas.reload() {
        Ok(summary) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn export_openapi_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let cfg = state.core.get_config();
    Json(state.core.schemas.learner.export_openapi_json(
        cfg.l2_agent.profiler_min_samples,
        cfg.l2_agent.profiler_quorum_clients,
    ))
}

async fn model_summary_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.model.summary())
}

async fn reload_model_handler(State(state): State<AdminState>) -> impl IntoResponse {
    match state.core.model.reload() {
        Ok(summary) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct SimulateRequest {
    #[serde(default = "default_sim_method")]
    method: String,
    #[serde(default = "default_sim_path")]
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default = "default_sim_ip")]
    client_ip: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: String,
}

fn default_sim_method() -> String {
    "POST".into()
}
fn default_sim_path() -> String {
    "/api/search".into()
}
fn default_sim_ip() -> String {
    "198.51.100.77".into()
}

async fn simulate_handler(
    State(state): State<AdminState>,
    Json(sim): Json<SimulateRequest>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let mut header_map = HashMap::new();
    let mut headers_vec = Vec::new();
    for (k, v) in sim.headers {
        header_map.insert(k.to_ascii_lowercase(), v.clone());
        headers_vec.push((k, v));
    }
    if !header_map.contains_key("user-agent") {
        header_map.insert("user-agent".into(), "NanoWAF-Playground/1.0".into());
        headers_vec.push(("user-agent".into(), "NanoWAF-Playground/1.0".into()));
    }

    let matched = cfg
        .match_route_with_host(header_map.get("host").map(|s| s.as_str()), &sim.path)
        .clone();
    let raw_uri = if sim.query.is_empty() {
        sim.path.clone()
    } else {
        format!("{}?{}", sim.path, sim.query)
    };

    let ctx = RequestContext {
        request_id: uuid::Uuid::new_v4().to_string(),
        client_ip: sim.client_ip,
        method: sim.method,
        raw_uri,
        path: sim.path,
        query: sim.query,
        version: "HTTP/1.1".into(),
        headers: headers_vec,
        header_map,
        body: sim.body.into_bytes(),
        route_name: matched.name,
        upstream: matched.upstream,
        ja4: None,
    };

    let decision = state.core.inspect_request(&ctx);
    Json(serde_json::to_value(decision).unwrap())
}

// ---------------------------------------------------------------------------
// 8. System Settings (NEVER exposes or mutates admin_password_hash)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct PublicServerSettings {
    proxy_listen: String,
    admin_listen: String,
    mode: GuardMode,
    src_ip_mode: String,
    src_ip_header: String,
    trusted_proxies: Vec<String>,
    strict_path_forwarding: bool,
    opaque_block_responses: bool,
    custom_block_title: String,
    custom_block_message: String,
    max_body_bytes: usize,
    max_headers: usize,
    max_header_bytes: usize,
    max_json_depth: usize,
    audit_log_path: Option<String>,
    rules_dir: Option<String>,
    certs_dir: String,
    static_base_dir: Option<String>,
    ssl_protocols: Vec<String>,
    ssl_cipher_profile: String,
    proxy_protocol_enabled: bool,
    admin_no_auth: bool,
}

#[derive(Serialize)]
struct SystemSettingsResponse {
    server: PublicServerSettings,
    listeners: Vec<ListenerStatus>,
    schema: SchemaConfig,
    nanoscore: NanoScoreConfig,
    response_guard: ResponseGuardConfig,
    l1_web: L1WebConfig,
    l2_agent: L2AgentConfig,
    stealth: StealthAntiAiConfig,
}

async fn get_system_settings_handler(
    State(state): State<AdminState>,
) -> Json<SystemSettingsResponse> {
    let cfg = state.core.get_config();
    Json(SystemSettingsResponse {
        server: PublicServerSettings {
            proxy_listen: cfg.server.proxy_listen,
            admin_listen: cfg.server.admin_listen,
            mode: cfg.server.mode,
            src_ip_mode: cfg.server.src_ip_mode,
            src_ip_header: cfg.server.src_ip_header,
            trusted_proxies: cfg.server.trusted_proxies,
            strict_path_forwarding: cfg.server.strict_path_forwarding,
            opaque_block_responses: cfg.server.opaque_block_responses,
            custom_block_title: cfg.server.custom_block_title,
            custom_block_message: cfg.server.custom_block_message,
            max_body_bytes: cfg.server.max_body_bytes,
            max_headers: cfg.server.max_headers,
            max_header_bytes: cfg.server.max_header_bytes,
            max_json_depth: cfg.server.max_json_depth,
            audit_log_path: cfg.server.audit_log_path,
            rules_dir: cfg.server.rules_dir,
            certs_dir: cfg.server.certs_dir,
            static_base_dir: cfg.server.static_base_dir,
            ssl_protocols: cfg.server.ssl_protocols,
            ssl_cipher_profile: cfg.server.ssl_cipher_profile,
            proxy_protocol_enabled: cfg.server.proxy_protocol_enabled,
            admin_no_auth: cfg.server.admin_no_auth,
        },
        listeners: state.core.get_listener_statuses(),
        schema: cfg.schema,
        nanoscore: cfg.nanoscore,
        response_guard: cfg.response_guard,
        l1_web: cfg.l1_web,
        l2_agent: cfg.l2_agent,
        stealth: cfg.stealth,
    })
}

fn deserialize_optional_nullable_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let cleaned = opt.and_then(|s| {
        let t = s.trim().to_string();
        if t.is_empty() {
            None
        } else {
            Some(t)
        }
    });
    Ok(Some(cleaned))
}

#[derive(Deserialize, Default)]
struct ServerSettingsPatch {
    proxy_listen: Option<String>,
    admin_listen: Option<String>,
    mode: Option<GuardMode>,
    src_ip_mode: Option<String>,
    src_ip_header: Option<String>,
    trusted_proxies: Option<Vec<String>>,
    strict_path_forwarding: Option<bool>,
    opaque_block_responses: Option<bool>,
    custom_block_title: Option<String>,
    custom_block_message: Option<String>,
    max_body_bytes: Option<usize>,
    max_headers: Option<usize>,
    max_header_bytes: Option<usize>,
    max_json_depth: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_string")]
    audit_log_path: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_string")]
    rules_dir: Option<Option<String>>,
    certs_dir: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_string")]
    static_base_dir: Option<Option<String>>,
    ssl_protocols: Option<Vec<String>>,
    ssl_cipher_profile: Option<String>,
    proxy_protocol_enabled: Option<bool>,
    admin_no_auth: Option<bool>,
}

#[derive(Deserialize, Default)]
struct SystemSettingsPatch {
    server: Option<ServerSettingsPatch>,
    schema: Option<Value>,
    nanoscore: Option<Value>,
    response_guard: Option<Value>,
    l1_web: Option<Value>,
    l2_agent: Option<Value>,
    stealth: Option<Value>,
}

fn merge_struct_patch<T: Serialize + serde::de::DeserializeOwned>(
    current: &T,
    patch: &Value,
) -> Result<T, String> {
    let mut base = serde_json::to_value(current).map_err(|e| e.to_string())?;
    let Some(patch_obj) = patch.as_object() else {
        return Err("expected JSON object for settings section".to_string());
    };
    if let Some(base_obj) = base.as_object_mut() {
        for (k, v) in patch_obj {
            base_obj.insert(k.clone(), v.clone());
        }
    }
    serde_json::from_value(base).map_err(|e| e.to_string())
}

async fn update_system_settings_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Json(patch): Json<SystemSettingsPatch>,
) -> impl IntoResponse {
    let current = state.core.get_config();

    if let Some(ref srv) = patch.server {
        // Never permit disabling Admin Console authentication over HTTP API
        if srv.admin_no_auth == Some(true) && !current.server.admin_no_auth {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "Disabling Admin Console authentication via HTTP API is prohibited; use CLI --no-auth or local config file",
                })),
            );
        }
        if srv.static_base_dir.is_some() && auth.role != "super_admin" {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "ok": false,
                    "error": "Only super_admin may modify server.static_base_dir",
                })),
            );
        }
        if let Some(ref m) = srv.src_ip_mode {
            if !matches!(m.as_str(), "trusted_proxy" | "socket_ip" | "header") {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": "src_ip_mode must be 'trusted_proxy', 'socket_ip', or 'header'",
                    })),
                );
            }
        }
    }

    let next_schema = match patch.schema {
        Some(ref v) => match merge_struct_patch(&current.schema, v) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("Invalid schema settings: {e}") })),
                );
            }
        },
        None => None,
    };

    let next_nanoscore = match patch.nanoscore {
        Some(ref v) => match merge_struct_patch(&current.nanoscore, v) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(
                        json!({ "ok": false, "error": format!("Invalid nanoscore settings: {e}") }),
                    ),
                );
            }
        },
        None => None,
    };

    let next_response_guard = match patch.response_guard {
        Some(ref v) => match merge_struct_patch(&current.response_guard, v) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": format!("Invalid response_guard settings: {e}"),
                    })),
                );
            }
        },
        None => None,
    };

    let next_l1_web = match patch.l1_web {
        Some(ref v) => match merge_struct_patch(&current.l1_web, v) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": format!("Invalid l1_web settings: {e}") })),
                );
            }
        },
        None => None,
    };

    let next_l2_agent = match patch.l2_agent {
        Some(ref v) => match merge_struct_patch(&current.l2_agent, v) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(
                        json!({ "ok": false, "error": format!("Invalid l2_agent settings: {e}") }),
                    ),
                );
            }
        },
        None => None,
    };

    let next_stealth = match patch.stealth {
        Some(ref v) => match merge_struct_patch(&current.stealth, v) {
            Ok(s) => Some(s),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(
                        json!({ "ok": false, "error": format!("Invalid stealth settings: {e}") }),
                    ),
                );
            }
        },
        None => None,
    };

    state.core.update_config(|cfg| {
        if let Some(srv) = patch.server {
            if let Some(v) = srv.proxy_listen {
                if !v.trim().is_empty() {
                    cfg.server.proxy_listen = v.trim().to_string();
                }
            }
            if let Some(v) = srv.admin_listen {
                if !v.trim().is_empty() {
                    cfg.server.admin_listen = v.trim().to_string();
                }
            }
            if let Some(v) = srv.mode {
                cfg.server.mode = v;
            }
            if let Some(v) = srv.src_ip_mode {
                cfg.server.src_ip_mode = v;
            }
            if let Some(v) = srv.src_ip_header {
                if !v.trim().is_empty() {
                    cfg.server.src_ip_header = v.trim().to_string();
                }
            }
            if let Some(v) = srv.trusted_proxies {
                cfg.server.trusted_proxies = v
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            if let Some(v) = srv.strict_path_forwarding {
                cfg.server.strict_path_forwarding = v;
            }
            if let Some(v) = srv.opaque_block_responses {
                cfg.server.opaque_block_responses = v;
            }
            if let Some(v) = srv.custom_block_title {
                cfg.server.custom_block_title = v;
            }
            if let Some(v) = srv.custom_block_message {
                cfg.server.custom_block_message = v;
            }
            if let Some(v) = srv.max_body_bytes {
                cfg.server.max_body_bytes = v;
            }
            if let Some(v) = srv.max_headers {
                cfg.server.max_headers = v;
            }
            if let Some(v) = srv.max_header_bytes {
                cfg.server.max_header_bytes = v;
            }
            if let Some(v) = srv.max_json_depth {
                cfg.server.max_json_depth = v;
            }
            if let Some(v) = srv.audit_log_path {
                cfg.server.audit_log_path = v;
            }
            if let Some(v) = srv.rules_dir {
                cfg.server.rules_dir = v;
            }
            if let Some(v) = srv.certs_dir {
                if !v.trim().is_empty() {
                    cfg.server.certs_dir = v.trim().to_string();
                }
            }
            if let Some(v) = srv.static_base_dir {
                cfg.server.static_base_dir = v;
            }
            if let Some(v) = srv.ssl_protocols {
                let cleaned: Vec<String> = v
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !cleaned.is_empty() {
                    cfg.server.ssl_protocols = cleaned;
                }
            }
            if let Some(v) = srv.ssl_cipher_profile {
                if matches!(v.as_str(), "modern" | "intermediate" | "compatible") {
                    cfg.server.ssl_cipher_profile = v;
                }
            }
            if let Some(v) = srv.proxy_protocol_enabled {
                cfg.server.proxy_protocol_enabled = v;
            }
            if let Some(false) = srv.admin_no_auth {
                cfg.server.admin_no_auth = false;
            }
        }
        if let Some(s) = next_schema {
            cfg.schema = s;
        }
        if let Some(n) = next_nanoscore {
            cfg.nanoscore = n;
        }
        if let Some(rg) = next_response_guard {
            cfg.response_guard = rg;
        }
        if let Some(l1) = next_l1_web {
            cfg.l1_web = l1;
        }
        if let Some(l2) = next_l2_agent {
            cfg.l2_agent = l2;
        }
        if let Some(st) = next_stealth {
            cfg.stealth = st;
        }
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "listeners": state.core.get_listener_statuses(),
        })),
    )
}

// ---------------------------------------------------------------------------
// 9. Prometheus Metrics
// ---------------------------------------------------------------------------

async fn prometheus_metrics_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let s = state.core.telemetry.snapshot();
    let q = state.core.agent.active_quarantine_count();
    let p = state.core.agent.learned_profile_count();
    let body = format!(
        concat!(
            "# HELP nanowaf_requests_total Total HTTP requests inspected by NanoWAF\n",
            "# TYPE nanowaf_requests_total counter\n",
            "nanowaf_requests_total {}\n",
            "nanowaf_requests_allowed_total {}\n",
            "nanowaf_requests_blocked_total {}\n",
            "nanowaf_requests_deceived_total {}\n",
            "nanowaf_hits_layer_total{{layer=\"l0_protocol\"}} {}\n",
            "nanowaf_hits_layer_total{{layer=\"l1_web\"}} {}\n",
            "nanowaf_hits_layer_total{{layer=\"l2_agent\"}} {}\n",
            "nanowaf_hits_layer_total{{layer=\"l3_response\"}} {}\n",
            "nanowaf_inspection_latency_us{{quantile=\"0.5\"}} {}\n",
            "nanowaf_inspection_latency_us{{quantile=\"0.95\"}} {}\n",
            "nanowaf_inspection_latency_us{{quantile=\"0.99\"}} {}\n",
            "nanowaf_quarantined_clients {}\n",
            "nanowaf_learned_param_profiles {}\n"
        ),
        s.total_requests,
        s.allowed_requests,
        s.blocked_requests,
        s.deceived_requests,
        s.l0_hits,
        s.l1_web_hits,
        s.l2_agent_hits,
        s.l3_response_hits,
        s.p50_latency_us,
        s.p95_latency_us,
        s.p99_latency_us,
        q,
        p
    );
    (
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
}

// ---------------------------------------------------------------------------
// 10. SafeLine Pro / Commercial VIP-Parity Endpoints (100% Free & Open Source)
// ---------------------------------------------------------------------------

async fn dashboard_posture_handler(
    State(state): State<AdminState>,
    Query(q): Query<AnalyticsQuery>,
) -> impl IntoResponse {
    let win = q.window_mins;
    let posture = state.core.telemetry.security_posture(win);
    let dash = state.core.telemetry.dashboard_analytics(win);
    let wr = state
        .core
        .waiting_room
        .status_snapshot(&state.core.get_config().routes);
    Json(json!({
        "posture": posture,
        "current_qps": dash.current_qps,
        "qps_series": dash.qps_series,
        "access_total": dash.access_total,
        "blocked_total": dash.blocked_total,
        "deceived_total": dash.deceived_total,
        "visitor_ips": dash.visitor_ips,
        "attack_ips": dash.attack_ips,
        "top_sites": dash.top_sites,
        "waiting_room": wr,
    }))
}

async fn list_reports_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({ "reports": state.core.list_reports() }))
}

#[derive(Deserialize)]
struct GenerateReportPayload {
    #[serde(default)]
    name: String,
    #[serde(default)]
    site_filter: Option<String>,
    #[serde(default)]
    window_mins: Option<usize>,
}

async fn generate_report_handler(
    State(state): State<AdminState>,
    Json(body): Json<GenerateReportPayload>,
) -> impl IntoResponse {
    let name = if body.name.trim().is_empty() {
        format!(
            "Security Report {}",
            chrono::Utc::now().format("%Y-%m-%d %H:%M")
        )
    } else {
        body.name.trim().to_string()
    };
    let win = body.window_mins.unwrap_or(1440).clamp(15, 1440);
    let report = state.core.generate_report(name, body.site_filter, win);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "report": report })),
    )
}

#[derive(Deserialize)]
struct ExportReportQuery {
    #[serde(default)]
    format: Option<String>,
}

async fn export_report_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<ExportReportQuery>,
) -> Response {
    let Some(report) = state.core.get_report(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Report not found" })),
        )
            .into_response();
    };
    let fmt = q
        .format
        .as_deref()
        .unwrap_or("html")
        .trim()
        .to_ascii_lowercase();
    match fmt.as_str() {
        "md" | "markdown" => (
            StatusCode::OK,
            [(CONTENT_TYPE, "text/markdown; charset=utf-8")],
            render_report_markdown(&report),
        )
            .into_response(),
        "json" => (StatusCode::OK, Json(report)).into_response(),
        _ => (
            StatusCode::OK,
            [(CONTENT_TYPE, "text/html; charset=utf-8")],
            render_report_html(&report),
        )
            .into_response(),
    }
}

async fn delete_report_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_report(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn waiting_room_status_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let routes = state.core.get_config().routes;
    let sites = state.core.waiting_room.status_snapshot(&routes);
    Json(json!({ "sites": sites }))
}

#[derive(Deserialize)]
struct ClearWaitingRoomPayload {
    #[serde(default)]
    site_id: Option<String>,
}

async fn waiting_room_clear_handler(
    State(state): State<AdminState>,
    body: Option<Json<ClearWaitingRoomPayload>>,
) -> impl IntoResponse {
    if let Some(Json(p)) = body {
        if let Some(sid) = p.site_id.filter(|s| !s.trim().is_empty()) {
            state.core.waiting_room.clear_site(&sid);
            return Json(json!({ "ok": true, "site_id": sid }));
        }
    }
    state.core.waiting_room.clear_all();
    Json(json!({ "ok": true }))
}

#[derive(Deserialize)]
struct CaptureTamperPayload {
    #[serde(default)]
    path: String,
}

async fn capture_tamper_baseline_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<CaptureTamperPayload>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let Some(route) = cfg.routes.iter().find(|r| r.id == id || r.name == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Site not found" })),
        );
    };
    let path = normalize_tamper_path(if body.path.trim().is_empty() {
        "/"
    } else {
        body.path.trim()
    });
    let base_upstream = route
        .upstreams
        .first()
        .cloned()
        .unwrap_or_else(|| route.upstream.clone());
    let target_url = format!("{}{}", base_upstream.trim_end_matches('/'), path);
    match fetch_url_text(&target_url, 512 * 1024).await {
        Ok((status, ct, content)) => {
            if !(200..300).contains(&status) {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({
                        "ok": false,
                        "error": format!("Upstream returned HTTP {status}; baselines can only be captured from 2xx responses")
                    })),
                );
            }
            let hash = sha256_hex(content.as_bytes());
            let baseline = TamperBaseline {
                path: path.clone(),
                sha256: hash,
                content_type: ct,
                snapshot_body: content,
                updated_at: chrono::Utc::now().to_rfc3339(),
            };
            state.core.upsert_tamper_baseline(&route.id, baseline.clone());
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "baseline": {
                        "path": baseline.path,
                        "sha256": baseline.sha256,
                        "content_type": baseline.content_type,
                        "size_bytes": baseline.snapshot_body.len(),
                        "updated_at": baseline.updated_at,
                    }
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": format!("Failed to fetch upstream page: {e}") })),
        ),
    }
}

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

async fn delete_tamper_baseline_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<PathQuery>,
) -> impl IntoResponse {
    let deleted = state.core.delete_tamper_baseline(&id, &q.path);
    Json(json!({ "ok": deleted, "deleted": deleted, "path": q.path }))
}

#[derive(Deserialize)]
struct TamperDiffQuery {
    #[serde(default)]
    path: String,
    #[serde(default)]
    live: bool,
}

async fn tamper_diff_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Query(q): Query<TamperDiffQuery>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let Some(route) = cfg.routes.into_iter().find(|r| r.id == id || r.name == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Site not found" })),
        );
    };
    let path = normalize_tamper_path(if q.path.trim().is_empty() { "/" } else { q.path.trim() });
    let Some(baseline) = route
        .tamper
        .baselines
        .iter()
        .find(|b| normalize_tamper_path(&b.path) == path)
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": format!("No tamper baseline found for `{path}`") })),
        );
    };

    let (actual_sha256, actual_body, observed_at) = if q.live {
        let base_upstream = route
            .upstreams
            .first()
            .cloned()
            .unwrap_or_else(|| route.upstream.clone());
        let url = format!("{}{}", base_upstream.trim_end_matches('/'), path);
        match fetch_url_text(&url, 512 * 1024).await {
            Ok((_, _, content)) => (
                sha256_hex(content.as_bytes()),
                content,
                chrono::Utc::now().to_rfc3339(),
            ),
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "ok": false, "error": format!("Failed to fetch live upstream page: {e}") })),
                );
            }
        }
    } else if let Some(entry) = state.core.tamper_last_observed.get(&(route.id.clone(), path.clone())) {
        entry.value().clone()
    } else {
        (
            baseline.sha256.clone(),
            baseline.snapshot_body.clone(),
            baseline.updated_at.clone(),
        )
    };

    let tampered = actual_sha256 != baseline.sha256;
    let diff = crate::proxy::vip::compute_line_diff(&baseline.snapshot_body, &actual_body, 300);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "site_id": route.id,
            "path": path,
            "tampered": tampered,
            "expected_sha256": baseline.sha256,
            "actual_sha256": actual_sha256,
            "observed_at": observed_at,
            "diff": diff,
        })),
    )
}

fn redact_sso(mut sso: GlobalSsoConfig) -> GlobalSsoConfig {
    for u in &mut sso.users {
        u.password_hash = String::new();
    }
    for p in &mut sso.providers {
        if !p.client_secret.is_empty() {
            p.client_secret = "••••••••".to_string();
        }
        if !p.ldap_bind_password.is_empty() {
            p.ldap_bind_password = "••••••••".to_string();
        }
    }
    for eu in &mut sso.external_users {
        eu.totp_secret = None;
    }
    sso
}

async fn get_sso_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(redact_sso(state.core.get_config().sso))
}

async fn update_sso_handler(
    State(state): State<AdminState>,
    Json(sso): Json<GlobalSsoConfig>,
) -> impl IntoResponse {
    match state.core.update_sso(sso) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "sso": redact_sso(state.core.get_config().sso) })),
        ),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": err })),
        ),
    }
}

fn redact_alerts(mut alerts: AlertConfig) -> AlertConfig {
    for ch in &mut alerts.channels {
        if ch.secret.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
            ch.secret = Some("••••••••".to_string());
        }
        if ch.kind.eq_ignore_ascii_case("telegram") && !ch.endpoint.is_empty() {
            ch.endpoint = "••••••••".to_string();
        }
    }
    alerts
}

async fn get_alerts_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(redact_alerts(state.core.get_config().alerts))
}

async fn update_alerts_handler(
    State(state): State<AdminState>,
    Json(alerts): Json<AlertConfig>,
) -> impl IntoResponse {
    state.core.update_alerts(alerts);
    Json(json!({ "ok": true, "alerts": redact_alerts(state.core.get_config().alerts) }))
}

async fn test_alert_handler(
    State(state): State<AdminState>,
    Json(channel): Json<AlertChannel>,
) -> impl IntoResponse {
    match state.core.alerts.send_test(&channel).await {
        Ok(detail) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "message": detail })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn get_error_pages_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.get_config().error_pages)
}

async fn update_error_pages_handler(
    State(state): State<AdminState>,
    Json(pages): Json<CustomErrorPagesConfig>,
) -> impl IntoResponse {
    state.core.update_error_pages(pages.clone());
    Json(json!({ "ok": true, "error_pages": pages }))
}

async fn list_ja4_rules_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({ "rules": state.core.get_config().ja4_blacklist }))
}

async fn upsert_ja4_rule_handler(
    State(state): State<AdminState>,
    Json(entry): Json<Ja4BlacklistEntry>,
) -> impl IntoResponse {
    if entry.ja4.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "JA4 fingerprint cannot be empty" })),
        );
    }
    let saved = state.core.upsert_ja4_entry(entry);
    (StatusCode::OK, Json(json!({ "ok": true, "rule": saved })))
}

async fn toggle_ja4_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    Json(body): Json<BundleTogglePayload>,
) -> impl IntoResponse {
    let ok = state.core.toggle_ja4_entry(&id, body.enabled);
    if ok {
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": id, "enabled": body.enabled })),
        )
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "JA4 entry not found" })),
        )
    }
}

async fn delete_ja4_rule_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_ja4_entry(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn list_ip_groups_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({ "groups": state.core.get_config().ip_groups }))
}

async fn upsert_ip_group_handler(
    State(state): State<AdminState>,
    Json(group): Json<IpFeedGroup>,
) -> impl IntoResponse {
    if group.name.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "IP group name cannot be empty" })),
        );
    }
    let saved = state.core.upsert_ip_group(group);
    (StatusCode::OK, Json(json!({ "ok": true, "group": saved })))
}

async fn sync_ip_group_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let cfg = state.core.get_config();
    let Some(mut group) = cfg.ip_groups.into_iter().find(|g| g.id == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "IP group not found" })),
        );
    };
    let Some(url) = group
        .source_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "This IP group has no remote feed URL configured" })),
        );
    };
    match fetch_url_text(&url, 1024 * 1024).await {
        Ok((status, _, body)) if (200..300).contains(&status) => {
            let parsed: Vec<String> = body
                .lines()
                .map(|l| l.split('#').next().unwrap_or("").trim())
                .filter(|l| {
                    !l.is_empty()
                        && (l.parse::<IpAddr>().is_ok()
                            || l.split_once('/')
                                .map(|(ip, p)| {
                                    ip.parse::<IpAddr>().is_ok() && p.parse::<u8>().is_ok()
                                })
                                .unwrap_or(false))
                })
                .take(10_000)
                .map(|s| s.to_string())
                .collect();
            let count = parsed.len();
            group.cidrs = parsed;
            let saved = state.core.upsert_ip_group(group);
            (
                StatusCode::OK,
                Json(json!({ "ok": true, "synced_count": count, "group": saved })),
            )
        }
        Ok((status, _, _)) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": format!("Feed URL returned HTTP {status}") })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": format!("Failed to fetch IP feed: {e}") })),
        ),
    }
}

async fn delete_ip_group_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_ip_group(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

async fn list_api_tokens_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let tokens: Vec<Value> = state
        .core
        .get_config()
        .api_tokens
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "prefix": t.prefix,
                "role": t.role,
                "enabled": t.enabled,
                "created_at": t.created_at,
                "last_used_at": t.last_used_at,
            })
        })
        .collect();
    Json(json!({ "tokens": tokens }))
}

#[derive(Deserialize)]
struct CreateTokenPayload {
    #[serde(default)]
    name: String,
    #[serde(default)]
    role: Option<String>,
}

async fn create_api_token_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Json(body): Json<CreateTokenPayload>,
) -> impl IntoResponse {
    let requested_role = body
        .role
        .as_deref()
        .map(normalize_role)
        .unwrap_or_else(|| "admin".to_string());
    if role_rank(&requested_role) > role_rank(&auth.role) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "ok": false,
                "error": format!("Cannot issue API token with role `{requested_role}` exceeding caller role `{}`", auth.role),
            })),
        );
    }
    let (plain, meta) = state
        .core
        .create_api_token_with_role(body.name, requested_role);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "token": plain,
            "item": {
                "id": meta.id,
                "name": meta.name,
                "prefix": meta.prefix,
                "role": meta.role,
                "enabled": meta.enabled,
                "created_at": meta.created_at,
                "last_used_at": meta.last_used_at,
            }
        })),
    )
}

async fn delete_api_token_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.delete_api_token(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

fn redact_console_security(mut sec: ConsoleSecurityConfig) -> ConsoleSecurityConfig {
    if !sec.oidc_client_secret.is_empty() {
        sec.oidc_client_secret = "••••••••".to_string();
    }
    sec
}

async fn get_console_security_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(redact_console_security(
        state.core.get_config().console_security,
    ))
}

async fn update_console_security_handler(
    State(state): State<AdminState>,
    Json(mut sec): Json<ConsoleSecurityConfig>,
) -> impl IntoResponse {
    if sec.brand_name.trim().is_empty() {
        sec.brand_name = "NanoWAF".to_string();
    } else {
        sec.brand_name = sec.brand_name.trim().to_string();
    }
    sec.max_login_failures = sec.max_login_failures.clamp(1, 50);
    sec.lockout_secs = sec.lockout_secs.clamp(10, 86_400);
    sec.session_ttl_hours = sec.session_ttl_hours.clamp(1, 720);
    sec.allow_ips = sec
        .allow_ips
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    state.core.update_console_security(sec);
    Json(json!({
        "ok": true,
        "console_security": redact_console_security(state.core.get_config().console_security)
    }))
}

// ---------------------------------------------------------------------------
// 11. Multi-User RBAC, TOTP 2FA, Cluster Auto Sync, AI, MCP & Bypass Open API
// ---------------------------------------------------------------------------

fn redact_user(u: crate::storage::ConsoleUserRecord) -> Value {
    json!({
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "enabled": u.enabled,
        "totp_enabled": u.totp_enabled,
        "must_change_password": u.must_change_password,
        "created_at": u.created_at,
        "last_login_at": u.last_login_at,
    })
}

async fn list_console_users_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let users: Vec<Value> = state
        .core
        .storage
        .list_users()
        .into_iter()
        .map(redact_user)
        .collect();
    Json(json!({ "users": users, "roles": crate::admin::rbac::VALID_ROLES }))
}

#[derive(Deserialize)]
struct CreateUserRequest {
    username: String,
    password: String,
    #[serde(default = "default_op_role")]
    role: String,
    #[serde(default = "default_true_b")]
    enabled: bool,
}

fn default_op_role() -> String {
    "operator".to_string()
}

fn default_true_b() -> bool {
    true
}

async fn create_console_user_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Json(body): Json<CreateUserRequest>,
) -> impl IntoResponse {
    let uname = body.username.trim().to_string();
    if uname.len() < 2 || body.password.len() < 6 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Username (>=2 chars) and password (>=6 chars) required" })),
        );
    }
    if uname.contains('|') {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Username cannot contain `|` character" })),
        );
    }
    let target_role = normalize_role(&body.role);
    if target_role == "super_admin" && auth.role != "super_admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Only super_admin may create a super_admin user" })),
        );
    }
    if state.core.storage.get_user_by_username(&uname).is_some() {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "ok": false, "error": format!("User `{uname}` already exists") })),
        );
    }
    let rec = crate::storage::ConsoleUserRecord {
        id: format!("user-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
        username: uname,
        password_hash: hash_password(&body.password),
        role: target_role,
        enabled: body.enabled,
        totp_secret: None,
        totp_enabled: false,
        must_change_password: false,
        created_at: chrono::Utc::now().to_rfc3339(),
        last_login_at: None,
    };
    match state.core.storage.upsert_user(&rec) {
        Ok(()) => (
            StatusCode::CREATED,
            Json(json!({ "ok": true, "user": redact_user(rec) })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct UpdateUserRequest {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp_enabled: Option<bool>,
}

async fn update_console_user_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(body): Json<UpdateUserRequest>,
) -> impl IntoResponse {
    let Some(mut user) = state.core.storage.get_user_by_id(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "User not found" })),
        );
    };
    if (user.role == "super_admin" || user.username == "admin") && auth.role != "super_admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Only super_admin may modify a super_admin account" })),
        );
    }
    if let Some(r) = body.role {
        let next_role = normalize_role(&r);
        if next_role == "super_admin" && auth.role != "super_admin" {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Only super_admin may grant the super_admin role" })),
            );
        }
        if user.username != "admin" {
            user.role = next_role;
        }
    }
    if let Some(en) = body.enabled {
        if user.username != "admin" {
            user.enabled = en;
        }
    }
    if let Some(pw) = body.password {
        if !pw.is_empty() {
            if pw.len() < 6 {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "ok": false, "error": "Password must be at least 6 characters" })),
                );
            }
            user.password_hash = hash_password(&pw);
            if user.username == "admin" {
                let _ = state.core.set_admin_password(&pw);
            }
        }
    }
    if let Some(te) = body.totp_enabled {
        if !te {
            user.totp_enabled = false;
            user.totp_secret = None;
        }
    }
    match state.core.storage.upsert_user(&user) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "user": redact_user(user) })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_console_user_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Some(u) = state.core.storage.get_user_by_id(&id) {
        if u.username == "admin" {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "ok": false, "error": "Built-in super_admin `admin` cannot be deleted" })),
            );
        }
        if u.role == "super_admin" && auth.role != "super_admin" {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Only super_admin may delete a super_admin user" })),
            );
        }
    }
    let deleted = state.core.storage.delete_user(&id).unwrap_or(false);
    (
        StatusCode::OK,
        Json(json!({ "ok": deleted, "deleted": deleted, "id": id })),
    )
}

async fn setup_user_totp_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(mut user) = state.core.storage.get_user_by_id(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "User not found" })),
        );
    };
    if (user.role == "super_admin" || user.username == "admin") && auth.role != "super_admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Only super_admin may configure TOTP for a super_admin account" })),
        );
    }
    let secret = generate_totp_secret_base32();
    let issuer = state.core.get_config().console_security.brand_name;
    let uri = build_otpauth_uri(&issuer, &user.username, &secret);
    user.totp_secret = Some(secret.clone());
    user.totp_enabled = false;
    let _ = state.core.storage.upsert_user(&user);
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "secret": secret,
            "otpauth_uri": uri,
        })),
    )
}

#[derive(Deserialize)]
struct VerifyTotpRequest {
    code: String,
}

async fn verify_user_totp_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(body): Json<VerifyTotpRequest>,
) -> impl IntoResponse {
    let Some(mut user) = state.core.storage.get_user_by_id(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "User not found" })),
        );
    };
    if (user.role == "super_admin" || user.username == "admin") && auth.role != "super_admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Only super_admin may verify TOTP for a super_admin account" })),
        );
    }
    let Some(ref secret) = user.totp_secret else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Run TOTP setup first" })),
        );
    };
    if !verify_totp_code(secret, &body.code) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Invalid 6-digit TOTP code" })),
        );
    }
    user.totp_enabled = true;
    let _ = state.core.storage.upsert_user(&user);
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "totp_enabled": true, "user": redact_user(user) })),
    )
}

// --- Cluster Auto Sync Endpoints ---

fn redact_cluster_config(mut cl: ClusterConfig) -> ClusterConfig {
    if !cl.pairing_token.is_empty() {
        cl.pairing_token = "••••••••".to_string();
    }
    cl
}

async fn get_cluster_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let cl = redact_cluster_config(state.core.get_config().cluster);
    let slaves = state.core.cluster.list_slaves();
    Json(json!({
        "config": cl,
        "slaves": slaves,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn update_cluster_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
    Json(mut cl): Json<ClusterConfig>,
) -> impl IntoResponse {
    if !matches!(cl.role.as_str(), "standalone" | "master" | "slave") {
        cl.role = "standalone".to_string();
    }
    cl.sync_interval_secs = cl.sync_interval_secs.clamp(5, 3600);

    let prev_cl = state.core.get_config().cluster;
    let token_mutated = !cl.pairing_token.trim().is_empty()
        && cl.pairing_token != "••••••••"
        && cl.pairing_token != prev_cl.pairing_token;
    if token_mutated && auth.role != "super_admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Only super_admin may modify the cluster pairing_token" })),
        );
    }
    if cl.pairing_token == "••••••••" || cl.pairing_token.trim().is_empty() {
        cl.pairing_token = prev_cl.pairing_token.clone();
    }
    if cl.role == "master" && cl.pairing_token.trim().is_empty() {
        if auth.role != "super_admin" {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "ok": false, "error": "Only super_admin may initialize a cluster master pairing_token" })),
            );
        }
        cl.pairing_token = format!(
            "nwcl_{}{}",
            uuid::Uuid::new_v4().simple(),
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
    }
    state.core.update_config(|cfg| {
        if cl.node_id.trim().is_empty() {
            cl.node_id = cfg.cluster.node_id.clone();
        }
        cfg.cluster = cl.clone();
    });
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "config": redact_cluster_config(state.core.get_config().cluster)
        })),
    )
}

async fn regenerate_cluster_token_handler(
    State(state): State<AdminState>,
    Extension(auth): Extension<AuthContext>,
) -> impl IntoResponse {
    if auth.role != "super_admin" {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "ok": false, "error": "Only super_admin may rotate the cluster pairing_token" })),
        );
    }
    let tok = format!(
        "nwcl_{}{}",
        uuid::Uuid::new_v4().simple(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    state.core.update_config(|cfg| {
        cfg.cluster.pairing_token = tok.clone();
    });
    (StatusCode::OK, Json(json!({ "ok": true, "pairing_token": tok })))
}

fn check_cluster_token(headers: &HeaderMap, expected: &str) -> bool {
    if expected.trim().is_empty() {
        return false;
    }
    let Some(got) = headers
        .get("x-nanowaf-cluster-token")
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    constant_time_eq(got.trim().as_bytes(), expected.trim().as_bytes())
}

async fn cluster_snapshot_handler(
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    let cl = state.core.get_config().cluster;
    if !cl.role.eq_ignore_ascii_case("master") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "error": "Node is not in master role" })),
        )
            .into_response();
    }
    if !check_cluster_token(&headers, &cl.pairing_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Invalid cluster pairing token" })),
        )
            .into_response();
    }
    match crate::cluster::build_signed_snapshot(&state.core, &cl.pairing_token) {
        Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SlaveHeartbeatRequest {
    node_id: String,
    #[serde(default)]
    node_name: String,
    #[serde(default)]
    version: String,
    #[serde(default = "default_true_b")]
    last_sync_ok: bool,
    #[serde(default)]
    last_sync_error: Option<String>,
    #[serde(default)]
    snapshot_hash: String,
}

async fn cluster_heartbeat_handler(
    State(state): State<AdminState>,
    ClientPeerIp(peer_ip): ClientPeerIp,
    headers: HeaderMap,
    Json(body): Json<SlaveHeartbeatRequest>,
) -> impl IntoResponse {
    let cl = state.core.get_config().cluster;
    if !cl.role.eq_ignore_ascii_case("master") || !check_cluster_token(&headers, &cl.pairing_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "ok": false, "error": "Unauthorized cluster heartbeat" })),
        );
    }
    state.core.cluster.record_heartbeat(crate::cluster::SlaveNodeStatus {
        node_id: body.node_id,
        node_name: body.node_name,
        version: body.version,
        remote_ip: peer_ip,
        last_seen_at: chrono::Utc::now().to_rfc3339(),
        last_sync_ok: body.last_sync_ok,
        last_sync_error: body.last_sync_error,
        snapshot_hash: body.snapshot_hash,
    });
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn cluster_sync_now_handler(State(state): State<AdminState>) -> impl IntoResponse {
    match crate::cluster::pull_once_from_master(&state.core).await {
        Ok(applied) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "applied": applied, "config": state.core.get_config().cluster })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn delete_cluster_slave_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let deleted = state.core.cluster.remove_slave(&id);
    Json(json!({ "ok": deleted, "deleted": deleted, "id": id }))
}

// --- AI Log Analyzer, Built-in MCP Endpoint & Open Bypass Detection API ---

async fn get_ai_config_handler(State(state): State<AdminState>) -> impl IntoResponse {
    let mut ai = state.core.get_config().ai;
    if !ai.api_key.is_empty() {
        ai.api_key = "••••••••".to_string();
    }
    Json(ai)
}

async fn update_ai_config_handler(
    State(state): State<AdminState>,
    Json(mut ai): Json<AiConfig>,
) -> impl IntoResponse {
    state.core.update_config(|cfg| {
        if ai.api_key == "••••••••" || ai.api_key.trim().is_empty() {
            ai.api_key = cfg.ai.api_key.clone();
        }
        cfg.ai = ai.clone();
    });
    if !ai.api_key.is_empty() {
        ai.api_key = "••••••••".to_string();
    }
    Json(json!({ "ok": true, "ai": ai }))
}

async fn event_ai_analyze_handler(
    State(state): State<AdminState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let found = state
        .core
        .telemetry
        .get_event(&id)
        .or_else(|| state.core.storage.get_security_event(&id));
    let Some(ev) = found else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "ok": false, "error": "Event not found" })),
        );
    };
    let ai_cfg = state.core.get_config().ai;
    let analysis = crate::mcp::analyze_security_event(&ai_cfg, &ev).await;
    (
        StatusCode::OK,
        Json(json!({ "ok": true, "request_id": ev.request_id, "analysis": analysis })),
    )
}

async fn mcp_http_handler(
    State(state): State<AdminState>,
    Json(req): Json<Value>,
) -> impl IntoResponse {
    if !state.core.get_config().ai.mcp_enabled {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "jsonrpc": "2.0", "id": req.get("id").cloned().unwrap_or(Value::Null), "error": { "code": -32000, "message": "MCP endpoint is disabled" } })),
        );
    }
    let resp = crate::mcp::handle_mcp_jsonrpc(&state.core, &req);
    (StatusCode::OK, Json(resp))
}

#[derive(Deserialize)]
struct OpenDetectRequest {
    #[serde(default = "default_open_method")]
    method: String,
    #[serde(default = "default_open_path")]
    path: String,
    #[serde(default)]
    query: String,
    #[serde(default)]
    host: String,
    #[serde(default = "default_open_ip")]
    client_ip: String,
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    ja4: Option<String>,
    #[serde(default)]
    site: Option<String>,
}

fn default_open_method() -> String {
    "GET".to_string()
}

fn default_open_path() -> String {
    "/".to_string()
}

fn default_open_ip() -> String {
    "127.0.0.1".to_string()
}

async fn open_detect_handler(
    State(state): State<AdminState>,
    Json(body): Json<OpenDetectRequest>,
) -> impl IntoResponse {
    let mut header_map = HashMap::new();
    let mut headers_vec = Vec::new();
    for (k, v) in body.headers {
        header_map.insert(k.to_ascii_lowercase(), v.clone());
        headers_vec.push((k, v));
    }
    if !body.host.trim().is_empty() && !header_map.contains_key("host") {
        header_map.insert("host".into(), body.host.clone());
        headers_vec.push(("host".into(), body.host.clone()));
    }
    let raw_uri = if body.query.is_empty() {
        body.path.clone()
    } else {
        format!("{}?{}", body.path, body.query)
    };
    let ctx = RequestContext {
        request_id: format!("ext-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
        client_ip: body.client_ip,
        method: body.method,
        raw_uri,
        path: body.path,
        query: body.query,
        version: "HTTP/1.1".into(),
        headers: headers_vec,
        header_map,
        body: body.body.into_bytes(),
        route_name: body.site.unwrap_or_else(|| "external-gateway".to_string()),
        upstream: String::new(),
        ja4: body.ja4,
    };
    let decision = state.core.inspect_request(&ctx);
    let allow = matches!(
        decision.action,
        crate::types::Action::Allow | crate::types::Action::Monitor
    );
    Json(json!({
        "allow": allow,
        "action": decision.action,
        "status_code": decision.status_code,
        "score": decision.total_score,
        "reason": decision.reason,
        "request_id": decision.request_id,
        "latency_us": decision.latency_us,
        "findings": decision.findings,
    }))
}

async fn open_health_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "engine": "NanoWAF",
        "version": env!("CARGO_PKG_VERSION"),
        "mode": state.core.get_config().server.mode,
    }))
}

#[derive(Debug, Deserialize)]
struct VersionCheckQuery {
    #[serde(default)]
    force: bool,
    tag: Option<String>,
}

async fn version_check_handler(
    State(state): State<AdminState>,
    Query(q): Query<VersionCheckQuery>,
) -> Response {
    let tag = q
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match state.core.updater.check_for_updates(q.force, tag).await {
        Ok(info) => (StatusCode::OK, Json(json!({ "ok": true, "info": info }))).into_response(),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({
                "ok": false,
                "error": e.to_string(),
                "current_version": env!("CARGO_PKG_VERSION"),
            })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize, Default)]
struct VersionUpgradeRequest {
    tag: Option<String>,
    #[serde(default)]
    force: bool,
}

async fn version_upgrade_handler(
    State(state): State<AdminState>,
    body: Option<Json<VersionUpgradeRequest>>,
) -> Response {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let tag = req
        .tag
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match state
        .core
        .updater
        .start_console_upgrade(state.core.clone(), tag, req.force)
    {
        Ok(progress) => (
            StatusCode::ACCEPTED,
            Json(json!({ "ok": true, "progress": progress })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({
                "ok": false,
                "error": e.to_string(),
                "progress": state.core.updater.progress(),
            })),
        )
            .into_response(),
    }
}

async fn version_upgrade_status_handler(State(state): State<AdminState>) -> impl IntoResponse {
    Json(state.core.updater.progress())
}

pub(crate) async fn fetch_url_text(raw_url: &str, max_bytes: usize) -> Result<(u16, String, String)> {
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::Request as HyperReq;
    use hyper_util::rt::TokioIo;

    let uri: Uri = raw_url
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid URL: {e}"))?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("URL missing host"))?
        .to_string();
    let port = uri
        .port_u16()
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let pq = uri
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/")
        .to_string();
    let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let req = HyperReq::builder()
        .method("GET")
        .uri(&pq)
        .header("Host", host_hdr)
        .header("User-Agent", "NanoWAF-Fetcher/1.0")
        .body(Full::new(Bytes::new()))?;

    let tcp = tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow::anyhow!("TCP connect timeout"))??;

    let resp = if scheme == "https" {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone())
            .map_err(|_| anyhow::anyhow!("Invalid TLS host"))?;
        let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow::anyhow!("TLS handshake timeout"))??;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .map_err(|_| anyhow::anyhow!("HTTPS request timeout"))??
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(10), sender.send_request(req))
            .await
            .map_err(|_| anyhow::anyhow!("HTTP request timeout"))??
    };

    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("text/html; charset=utf-8")
        .to_string();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let clipped = &bytes[..bytes.len().min(max_bytes)];
    let text = String::from_utf8_lossy(clipped).to_string();
    Ok((status, ct, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::Request as HyperRequest;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpStream;

    async fn spawn_test_admin(cfg: AppConfig) -> (SocketAddr, Arc<NanoWafCore>) {
        let core = NanoWafCore::new(cfg);
        let app = build_admin_router(core.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        (addr, core)
    }

    async fn send_http(
        addr: SocketAddr,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, HeaderMap, String) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = HyperRequest::builder()
            .method(method)
            .uri(uri)
            .header("host", addr.to_string());
        for (k, v) in headers {
            req_builder = req_builder.header(*k, *v);
        }
        let req = req_builder
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let resp_headers = resp.headers().clone();
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
        (status, resp_headers, body_str)
    }

    fn extract_admin_cookie(headers: &HeaderMap) -> Option<String> {
        for v in headers.get_all(axum::http::header::SET_COOKIE) {
            if let Ok(s) = v.to_str() {
                if let Some(first) = s.split(';').next() {
                    if first.starts_with("nanowaf_admin=") {
                        return Some(first.to_string());
                    }
                }
            }
        }
        None
    }

    #[tokio::test]
    async fn test_admin_auth_login_cookie_lockout_and_password_change() {
        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = false;
        cfg.server.admin_password_hash = Some(crate::config::hash_password("initial-pass-123"));
        let (addr, _core) = spawn_test_admin(cfg).await;

        // Public endpoints accessible without cookie
        let (st, _, body) = send_http(addr, "GET", "/", &[], "").await;
        assert_eq!(st, 200);
        assert!(body.contains("<!doctype html>") || body.contains("<html"));

        let (st, _, body) = send_http(addr, "GET", "/dashboard/overview", &[], "").await;
        assert_eq!(st, 200);
        assert!(body.contains("<html") || body.contains("<!doctype html>"));

        let (st, _, body) = send_http(addr, "GET", "/metrics", &[], "").await;
        assert_eq!(st, 200);
        assert!(body.contains("nanowaf_requests_total"));

        let (st, _, body) = send_http(addr, "GET", "/api/auth/me", &[], "").await;
        assert_eq!(st, 200);
        let me: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(me["authenticated"], false);
        assert_eq!(me["auth_disabled"], false);
        assert_eq!(me["username"], "admin");

        // Protected endpoints reject unauthenticated requests with 401
        let (st, _, body) = send_http(addr, "GET", "/api/stats", &[], "").await;
        assert_eq!(st, 401);
        let err: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err["error"], "unauthorized");

        let (st, _, _) = send_http(addr, "GET", "/api/does-not-exist", &[], "").await;
        assert_eq!(st, 401);

        // Login with valid password issues HttpOnly SameSite=Lax cookie
        let (st, hdrs, body) = send_http(
            addr,
            "POST",
            "/api/auth/login",
            &[("content-type", "application/json")],
            r#"{"password":"initial-pass-123"}"#,
        )
        .await;
        assert_eq!(st, 200);
        let login_json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(login_json["ok"], true);
        let set_cookie_raw = hdrs
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set_cookie_raw.contains("HttpOnly"));
        assert!(set_cookie_raw.contains("SameSite=Lax"));
        assert!(set_cookie_raw.contains("Max-Age=86400"));
        let cookie = extract_admin_cookie(&hdrs).unwrap();

        // Authenticated requests succeed, and unknown /api/* returns 404 JSON
        let (st, _, body) = send_http(addr, "GET", "/api/auth/me", &[("cookie", &cookie)], "").await;
        assert_eq!(st, 200);
        let me2: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(me2["authenticated"], true);

        let (st, _, _) = send_http(addr, "GET", "/api/stats", &[("cookie", &cookie)], "").await;
        assert_eq!(st, 200);

        let (st, _, body) =
            send_http(addr, "GET", "/api/nonexistent", &[("cookie", &cookie)], "").await;
        assert_eq!(st, 404);
        let nf: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(nf["ok"], false);

        // Change password validation & success
        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/auth/password",
            &[
                ("cookie", &cookie),
                ("content-type", "application/json"),
            ],
            r#"{"current_password":"wrong","new_password":"new-password-456"}"#,
        )
        .await;
        assert_eq!(st, 400);

        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/auth/password",
            &[
                ("cookie", &cookie),
                ("content-type", "application/json"),
            ],
            r#"{"current_password":"initial-pass-123","new_password":"short"}"#,
        )
        .await;
        assert_eq!(st, 400);

        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/auth/password",
            &[
                ("cookie", &cookie),
                ("content-type", "application/json"),
            ],
            r#"{"current_password":"initial-pass-123","new_password":"new-password-456"}"#,
        )
        .await;
        assert_eq!(st, 200);

        // Logout clears cookie
        let (st, hdrs, _) = send_http(addr, "POST", "/api/auth/logout", &[], "").await;
        assert_eq!(st, 200);
        let cleared = hdrs
            .get(axum::http::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cleared.contains("Max-Age=0"));

        // Brute-force guard: 5 failed attempts trigger 60s lockout returning 429
        for _ in 0..5 {
            let (st, _, _) = send_http(
                addr,
                "POST",
                "/api/auth/login",
                &[("content-type", "application/json")],
                r#"{"password":"bad-password"}"#,
            )
            .await;
            assert_eq!(st, 401);
        }
        // 6th attempt returns 429 even with the correct new password
        let (st, hdrs, _) = send_http(
            addr,
            "POST",
            "/api/auth/login",
            &[("content-type", "application/json")],
            r#"{"password":"new-password-456"}"#,
        )
        .await;
        assert_eq!(st, 429);
        assert!(hdrs.contains_key(RETRY_AFTER));
    }

    #[tokio::test]
    async fn test_admin_safeline_parity_apis_and_redaction() {
        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = true;
        let temp_certs = std::env::temp_dir().join(format!(
            "nanowaf_test_certs_{}",
            uuid::Uuid::new_v4().simple()
        ));
        cfg.server.certs_dir = temp_certs.to_string_lossy().into_owned();
        let (addr, core) = spawn_test_admin(cfg).await;

        // 1. Auth disabled check
        let (st, _, body) = send_http(addr, "GET", "/api/auth/me", &[], "").await;
        assert_eq!(st, 200);
        let me: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(me["auth_disabled"], true);
        assert_eq!(me["authenticated"], true);

        // 2. Dashboard analytics + Mode
        let (st, _, body) =
            send_http(addr, "GET", "/api/dashboard/analytics?window_mins=60", &[], "").await;
        assert_eq!(st, 200);
        let dash: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(dash["sites_count"], 1);
        assert!(dash["analytics"]["traffic_series"].is_array());
        assert!(dash["schema_summary"].is_object());
        assert!(dash["model_summary"].is_object());

        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/mode",
            &[("content-type", "application/json")],
            r#"{"mode":"block"}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["mode"], "block");

        // 3. Cannot delete last site -> 400
        let (st, _, _) = send_http(addr, "DELETE", "/api/sites/default", &[], "").await;
        assert_eq!(st, 400);

        // 4. Create site with SiteAuth user -> password hashed in config, redacted in API response
        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/sites",
            &[("content-type", "application/json")],
            r#"{
                "id": "shop",
                "name": "Shop Portal",
                "hosts": ["shop.example.com"],
                "path_prefix": "/",
                "upstream": "http://127.0.0.1:4000",
                "auth": {
                    "enabled": true,
                    "title": "Shop Login",
                    "users": [{"username": "alice", "password_hash": "secret-alice-pw"}]
                }
            }"#,
        )
        .await;
        assert_eq!(st, 201);
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["site"]["auth"]["users"][0]["password_hash"], "");

        // Verify stored hash starts with sha256$ and verifies original password
        let stored_hash = core
            .get_config()
            .routes
            .iter()
            .find(|r| r.id == "shop")
            .unwrap()
            .auth
            .users[0]
            .password_hash
            .clone();
        assert!(stored_hash.starts_with("sha256$"));
        assert!(crate::config::verify_password("secret-alice-pw", &stored_hash));

        // 5. PUT /api/sites/shop with redacted empty password_hash preserves existing password hash!
        let (st, _, body) = send_http(
            addr,
            "PUT",
            "/api/sites/shop",
            &[("content-type", "application/json")],
            r#"{
                "name": "Shop Portal Updated",
                "hosts": ["shop.example.com"],
                "path_prefix": "/",
                "upstream": "http://127.0.0.1:4000",
                "captcha": {"enabled": true, "difficulty": 12, "ttl_secs": 3600, "paths": []},
                "auth": {
                    "enabled": true,
                    "title": "Shop Login",
                    "users": [{"username": "alice", "password_hash": ""}]
                }
            }"#,
        )
        .await;
        assert_eq!(st, 200);
        let updated: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(updated["site"]["auth"]["users"][0]["password_hash"], "");
        let stored_hash_after = core
            .get_config()
            .routes
            .iter()
            .find(|r| r.id == "shop")
            .unwrap()
            .auth
            .users[0]
            .password_hash
            .clone();
        assert_eq!(stored_hash_after, stored_hash);

        // 6. Nginx companion config snippet
        let (st, _, body) = send_http(addr, "GET", "/api/sites/shop/nginx", &[], "").await;
        assert_eq!(st, 200);
        let ng: Value = serde_json::from_str(&body).unwrap();
        let snippet = ng["snippet"].as_str().unwrap();
        assert!(snippet.contains("server_name shop.example.com;"));
        assert!(snippet.contains("proxy_set_header X-Forwarded-For"));
        assert!(snippet.contains("proxy_set_header Host $host;"));

        // 7. Self-signed SSL cert + invalid PEM upload 400 + delete cert
        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/certs/self-signed",
            &[("content-type", "application/json")],
            r#"{"name":"Shop Self-Signed","domains":["shop.example.com"]}"#,
        )
        .await;
        assert_eq!(st, 201);
        let cert_id = serde_json::from_str::<Value>(&body).unwrap()["cert"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (st, _, body) = send_http(addr, "GET", "/api/certs", &[], "").await;
        assert_eq!(st, 200);
        let certs_json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(certs_json["tls_active"], true);
        assert_eq!(certs_json["certs"].as_array().unwrap().len(), 1);

        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/certs/upload",
            &[("content-type", "application/json")],
            r#"{"name":"Bad","domains":["bad.example.com"],"cert_pem":"not-a-cert","key_pem":"not-a-key"}"#,
        )
        .await;
        assert_eq!(st, 400);

        let (st, _, _) =
            send_http(addr, "DELETE", &format!("/api/certs/{cert_id}"), &[], "").await;
        assert_eq!(st, 200);

        // 8. Simulate SQLi -> Event detail -> One-click whitelists (ip, path, path_and_rule)
        let (st, _, sim_body) = send_http(
            addr,
            "POST",
            "/api/simulate",
            &[("content-type", "application/json")],
            r#"{"method":"GET","path":"/api/items","query":"id=1' UNION SELECT password FROM users--","client_ip":"203.0.113.42"}"#,
        )
        .await;
        assert_eq!(st, 200);
        let req_id = serde_json::from_str::<Value>(&sim_body).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        let (st, _, ev_list) =
            send_http(addr, "GET", "/api/events?page=1&page_size=20&ip=203.0.113.42", &[], "")
                .await;
        assert_eq!(st, 200);
        let paged: Value = serde_json::from_str(&ev_list).unwrap();
        assert!(paged["total"].as_u64().unwrap() >= 1);

        let (st, _, _) =
            send_http(addr, "GET", &format!("/api/events/{req_id}"), &[], "").await;
        assert_eq!(st, 200);

        for scope in ["ip", "path", "path_and_rule"] {
            let (st, _, wl_body) = send_http(
                addr,
                "POST",
                &format!("/api/events/{req_id}/whitelist"),
                &[("content-type", "application/json")],
                &format!(r#"{{"scope":"{scope}"}}"#),
            )
            .await;
            assert_eq!(st, 200, "whitelist scope={scope} failed: {wl_body}");
            assert_eq!(serde_json::from_str::<Value>(&wl_body).unwrap()["ok"], true);
        }

        // 9. Protections: policy modules, rules CRUD + toggle, IP lists, CC rules
        let (st, _, body) = send_http(
            addr,
            "PUT",
            "/api/policy/modules",
            &[("content-type", "application/json")],
            r#"{"sqli":"strict","xss":"default","rce":"strict","path_traversal":"default","ssti":"default","ssrf":"default","xxe":"default","deserialization":"default","graphql":"default","protocol":"default","response_dlp":"default","anti_ai_scanner":"strict"}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["modules"]["sqli"],
            "strict"
        );

        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/rules",
            &[("content-type", "application/json")],
            r#"{"name":"Block Admin Probe","action":"block","conditions":[{"key":"path","op":"prefix","value":"/secret"}]}"#,
        )
        .await;
        assert_eq!(st, 201);
        let rule_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (st, _, _) = send_http(
            addr,
            "PUT",
            &format!("/api/rules/{rule_id}/toggle"),
            &[("content-type", "application/json")],
            r#"{"enabled":false}"#,
        )
        .await;
        assert_eq!(st, 200);

        let (st, _, _) =
            send_http(addr, "DELETE", &format!("/api/rules/{rule_id}"), &[], "").await;
        assert_eq!(st, 200);

        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/cc-rules",
            &[("content-type", "application/json")],
            r#"{"name":"Login CC","path_prefix":"/login","window_secs":60,"max_requests":10,"action":"challenge","ban_secs":300}"#,
        )
        .await;
        assert_eq!(st, 201);
        let cc_id = serde_json::from_str::<Value>(&body).unwrap()["rule"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, _, _) =
            send_http(addr, "DELETE", &format!("/api/cc-rules/{cc_id}"), &[], "").await;
        assert_eq!(st, 200);

        // 10. System settings GET never exposes admin_password_hash; PUT partial patch works
        let (st, _, settings_body) =
            send_http(addr, "GET", "/api/system/settings", &[], "").await;
        assert_eq!(st, 200);
        assert!(!settings_body.contains("admin_password_hash"));

        let (st, _, _) = send_http(
            addr,
            "PUT",
            "/api/system/settings",
            &[("content-type", "application/json")],
            r#"{"server":{"custom_block_title":"Custom Block Title","src_ip_mode":"header","src_ip_header":"CF-Connecting-IP"},"nanoscore":{"block_threshold":80}}"#,
        )
        .await;
        assert_eq!(st, 200);
        let updated_cfg = core.get_config();
        assert_eq!(updated_cfg.server.custom_block_title, "Custom Block Title");
        assert_eq!(updated_cfg.server.src_ip_mode, "header");
        assert_eq!(updated_cfg.nanoscore.block_threshold, 80);
        assert!(updated_cfg.nanoscore.model_path.is_some());

        // Cleanup temp certs dir
        let _ = std::fs::remove_dir_all(&temp_certs);
    }

    #[tokio::test]
    async fn test_multi_route_toml_unique_ids_and_post_site_no_overwrite() {
        // (a) Multi-route TOML omitting `id` gets distinct unique IDs (even on duplicate names)
        let toml_src = r#"
            [server]
            admin_no_auth = true

            [[routes]]
            name = "demo-portal"
            hosts = ["demo.example.com"]
            upstream = "http://127.0.0.1:3001"

            [[routes]]
            name = "api-gateway"
            hosts = ["api.example.com"]
            path_prefix = "/api"
            upstream = "http://127.0.0.1:3002"

            [[routes]]
            name = "api-gateway"
            hosts = ["api2.example.com"]
            upstream = "http://127.0.0.1:3003"
        "#;
        let mut parsed: AppConfig = toml::from_str(toml_src).unwrap();
        parsed.ensure_defaults();
        assert_eq!(parsed.routes.len(), 3);
        assert_eq!(parsed.routes[0].id, "demo-portal");
        assert_eq!(parsed.routes[1].id, "api-gateway");
        assert_eq!(parsed.routes[2].id, "api-gateway-2");
        assert_eq!(parsed.routes[0].upstreams, vec!["http://127.0.0.1:3001"]);
        assert_eq!(parsed.routes[1].upstreams, vec!["http://127.0.0.1:3002"]);
        assert_eq!(parsed.routes[2].upstreams, vec!["http://127.0.0.1:3003"]);

        // (b) POST /api/sites without `id` creates a second site without overwriting `default`
        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = true;
        let (addr, core) = spawn_test_admin(cfg).await;
        assert_eq!(core.get_config().routes.len(), 1);
        assert_eq!(core.get_config().routes[0].id, "default");

        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/sites",
            &[("content-type", "application/json")],
            r#"{
                "name": "payments-api",
                "hosts": ["pay.example.com"],
                "path_prefix": "/v1",
                "upstream": "http://127.0.0.1:4100"
            }"#,
        )
        .await;
        assert_eq!(st, 201, "POST /api/sites failed: {body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        let new_id = created["site"]["id"].as_str().unwrap().to_string();
        assert!(!new_id.is_empty());
        assert_ne!(new_id, "default");
        assert_eq!(created["site"]["upstream"], "http://127.0.0.1:4100");

        let routes = core.get_config().routes;
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].id, "default");
        assert_eq!(routes[0].name, "default");
        assert_eq!(routes[1].id, new_id);
        assert_eq!(routes[1].name, "payments-api");
        assert_eq!(routes[1].upstreams, vec!["http://127.0.0.1:4100"]);

        // (c) POST /api/sites with an existing explicit `id` returns 409 Conflict instead of overwriting
        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/sites",
            &[("content-type", "application/json")],
            r#"{
                "id": "default",
                "name": "hijack-default",
                "upstream": "http://127.0.0.1:9999"
            }"#,
        )
        .await;
        assert_eq!(st, 409, "expected 409 Conflict: {body}");
        assert_eq!(core.get_config().routes[0].name, "default");
    }

    #[tokio::test]
    async fn test_upstream_probe_endpoint() {
        // 1. Auth enforcement: protected endpoint returns 401 when auth is enabled
        let mut auth_cfg = AppConfig::default();
        auth_cfg.server.admin_no_auth = false;
        auth_cfg.server.admin_password_hash = Some(crate::config::hash_password("probe-pass-123"));
        let (auth_addr, _core_auth) = spawn_test_admin(auth_cfg).await;

        let (st, _, _) = send_http(
            auth_addr,
            "POST",
            "/api/sites/test-upstream",
            &[("content-type", "application/json")],
            r#"{"upstream":"http://127.0.0.1:80"}"#,
        )
        .await;
        assert_eq!(st, 401);

        // 2. Spawn local mock HTTP upstream responding to HEAD
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = mock_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });

        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = true;
        let (addr, _core) = spawn_test_admin(cfg).await;

        // 3. Invalid upstream URLs return 200 JSON with reachable: false and error
        for bad in ["ftp://example.com", "not-a-url", "http://", ""] {
            let (st, _, body) = send_http(
                addr,
                "POST",
                "/api/sites/test-upstream",
                &[("content-type", "application/json")],
                &json!({ "upstream": bad }).to_string(),
            )
            .await;
            assert_eq!(st, 200);
            let res: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(res["ok"], false);
            assert_eq!(res["reachable"], false);
            assert!(res["status_code"].is_null());
            assert!(res["error"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
        }

        // 4. Reachable HTTP upstream returns ok: true, reachable: true, status_code: 200
        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/sites/test-upstream",
            &[("content-type", "application/json")],
            &json!({ "upstream": format!("http://{mock_addr}/health") }).to_string(),
        )
        .await;
        assert_eq!(st, 200);
        let res: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(res["ok"], true, "probe failed: {body}");
        assert_eq!(res["reachable"], true);
        assert_eq!(res["status_code"], 200);
        assert!(res["latency_ms"].is_u64());
        assert!(res["error"].is_null());

        // 5. Unreachable closed port returns ok: false, reachable: false, error: Some(...)
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let (st, _, body) = send_http(
            addr,
            "POST",
            "/api/sites/test-upstream",
            &[("content-type", "application/json")],
            &json!({ "upstream": format!("http://{closed_addr}") }).to_string(),
        )
        .await;
        assert_eq!(st, 200);
        let res: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(res["ok"], false);
        assert_eq!(res["reachable"], false);
        assert!(res["status_code"].is_null());
        assert!(res["error"].as_str().map(|s| !s.is_empty()).unwrap_or(false));
    }

    #[tokio::test]
    async fn test_module_monitor_scoped_event_groups_and_quarantine_clear() {
        use crate::config::{CcAction, ModuleMode, SiteCcConfig};
        use crate::types::{Action, Finding, Layer, SecurityEvent, Severity};

        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = true;
        cfg.server.mode = GuardMode::Block;
        let (addr, core) = spawn_test_admin(cfg).await;

        // 1. Verify 4-tier ModuleMode::Monitor logs SQLi findings with Action::Monitor (200) instead of blocking
        let (st, _, body) = send_http(
            addr,
            "PUT",
            "/api/policy/modules",
            &[("content-type", "application/json")],
            r#"{
                "sqli":"monitor","xss":"default","rce":"default","path_traversal":"default",
                "ssti":"default","ssrf":"default","xxe":"default","deserialization":"default",
                "graphql":"default","protocol":"default","response_dlp":"default","anti_ai_scanner":"default"
            }"#,
        )
        .await;
        assert_eq!(st, 200, "PUT /api/policy/modules failed: {body}");
        assert_eq!(core.get_config().policy_modules.sqli, ModuleMode::Monitor);
        assert!(core.get_config().l1_web.sqli);

        let (st, _, sim_body) = send_http(
            addr,
            "POST",
            "/api/simulate",
            &[("content-type", "application/json")],
            r#"{"method":"GET","path":"/api/products","query":"id=1' UNION SELECT password FROM users--","client_ip":"198.51.100.10"}"#,
        )
        .await;
        assert_eq!(st, 200);
        let sim_json: Value = serde_json::from_str(&sim_body).unwrap();
        assert_eq!(sim_json["action"], "monitor", "expected monitor action: {sim_body}");
        assert_eq!(sim_json["status_code"], 200);
        assert!(!sim_json["findings"].as_array().unwrap().is_empty());

        // XSS (still Default) must continue blocking!
        let (st, _, xss_body) = send_http(
            addr,
            "POST",
            "/api/simulate",
            &[("content-type", "application/json")],
            r#"{"method":"GET","path":"/api/comment","query":"q=<script>alert(1)</script>","client_ip":"198.51.100.11"}"#,
        )
        .await;
        assert_eq!(st, 200);
        let xss_json: Value = serde_json::from_str(&xss_body).unwrap();
        assert_eq!(xss_json["action"], "block", "expected block action for default xss: {xss_body}");
        assert_eq!(xss_json["status_code"], 403);

        // 2. Seed events with distinct timestamps & scopes (attack, acl, cc, captcha, auth)
        let mk_event = |req_id: &str,
                        ts: &str,
                        ip: &str,
                        site: &str,
                        path: &str,
                        action: Action,
                        score: u32,
                        rule_id: &str,
                        cat: &str| SecurityEvent {
            timestamp: ts.to_string(),
            request_id: req_id.to_string(),
            client_ip: ip.to_string(),
            client_id: ip.to_string(),
            method: "GET".to_string(),
            path: path.to_string(),
            route_name: site.to_string(),
            action,
            status_code: 403,
            total_score: score,
            agent_risk_score: 0,
            latency_us: 120,
            reason: format!("{rule_id}({cat})"),
            findings: vec![Finding {
                layer: Layer::L1WebSemantic,
                category: cat.to_string(),
                rule_id: rule_id.to_string(),
                severity: Severity::High,
                score,
                location: "query".to_string(),
                matched_sample: "sample".to_string(),
                explanation: "test".to_string(),
                token_trace: None,
            }],
            host: "app.example.com".to_string(),
            query: String::new(),
            user_agent: "curl/8.0".to_string(),
            referer: String::new(),
            req_headers: Vec::new(),
            req_body_preview: String::new(),
            ja4: None,
            nanoscore: None,
            nanoscore_top: Vec::new(),
            country: None,
            province: None,
            city: None,
            asn: None,
            asn_org: None,
        };

        // Two attacks from same IP + site separated by 125 seconds
        core.telemetry.record(mk_event(
            "atk-1",
            "2026-12-29T10:00:00Z",
            "203.0.113.55",
            "shop",
            "/search",
            Action::Block,
            75,
            "L1-SQLI-1",
            "sqli",
        ));
        core.telemetry.record(mk_event(
            "atk-2",
            "2026-12-29T10:02:05Z",
            "203.0.113.55",
            "shop",
            "/checkout",
            Action::Deceive,
            92,
            "L1-SQLI-2",
            "sqli",
        ));
        // Scoped gate/ACL events
        core.telemetry.record(mk_event(
            "acl-1",
            "2026-12-29T10:03:00Z",
            "203.0.113.60",
            "shop",
            "/admin",
            Action::Block,
            100,
            "L0-IP-DENY",
            "ip_denylist",
        ));
        core.telemetry.record(mk_event(
            "cc-1",
            "2026-12-29T10:03:10Z",
            "203.0.113.61",
            "shop",
            "/login",
            Action::Block,
            80,
            "GATE-CC-BLOCK",
            "rate_abuse",
        ));
        core.telemetry.record(mk_event(
            "cap-1",
            "2026-12-29T10:03:20Z",
            "203.0.113.62",
            "shop",
            "/register",
            Action::Challenge,
            80,
            "GATE-CAPTCHA",
            "bot_challenge",
        ));
        core.telemetry.record(mk_event(
            "auth-1",
            "2026-12-29T10:03:30Z",
            "203.0.113.63",
            "shop",
            "/private",
            Action::Block,
            80,
            "GATE-SITE-AUTH",
            "unauthorized_access",
        ));

        // 3. Verify GET /api/events/groups?scope=attack aggregates the 2 attacks from 203.0.113.55 + shop
        let (st, _, grp_body) = send_http(
            addr,
            "GET",
            "/api/events/groups?scope=attack&ip=203.0.113.55&site=shop",
            &[],
            "",
        )
        .await;
        assert_eq!(st, 200);
        let grp: Value = serde_json::from_str(&grp_body).unwrap();
        assert_eq!(grp["total"], 1, "expected 1 aggregated group: {grp_body}");
        let g0 = &grp["items"][0];
        assert_eq!(g0["client_ip"], "203.0.113.55");
        assert_eq!(g0["route_name"], "shop");
        assert_eq!(g0["count"], 2);
        assert_eq!(g0["blocked_count"], 1);
        assert_eq!(g0["deceived_count"], 1);
        assert_eq!(g0["max_score"], 92);
        assert_eq!(g0["top_category"], "sqli");
        assert_eq!(g0["duration_secs"], 125);
        assert_eq!(g0["latest_request_id"], "atk-2");
        assert_eq!(g0["latest_path"], "/checkout");
        assert_eq!(g0["latest_action"], "deceive");

        // 4. Verify scope filtering on GET /api/events for acl, cc, captcha, auth, attack
        for (scope, expected_id) in [
            ("acl", "acl-1"),
            ("cc", "cc-1"),
            ("captcha", "cap-1"),
            ("auth", "auth-1"),
        ] {
            let (st, _, body) = send_http(
                addr,
                "GET",
                &format!("/api/events?scope={scope}"),
                &[],
                "",
            )
            .await;
            assert_eq!(st, 200);
            let paged: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(paged["total"], 1, "scope={scope} returned unexpected count: {body}");
            assert_eq!(paged["items"][0]["request_id"], expected_id);
        }

        let (st, _, atk_body) =
            send_http(addr, "GET", "/api/events?scope=attack", &[], "").await;
        assert_eq!(st, 200);
        let atk_paged: Value = serde_json::from_str(&atk_body).unwrap();
        let atk_ids: Vec<&str> = atk_paged["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["request_id"].as_str())
            .collect();
        assert!(atk_ids.contains(&"atk-1") && atk_ids.contains(&"atk-2"));
        assert!(!atk_ids.contains(&"acl-1"));
        assert!(!atk_ids.contains(&"cc-1"));
        assert!(!atk_ids.contains(&"cap-1"));
        assert!(!atk_ids.contains(&"auth-1"));

        // 5. Verify POST /api/quarantine/clear clears both active agent quarantines and CC bans
        core.agent
            .enter_quarantine("attacker-q1", 300, "test_quarantine".to_string());
        core.agent
            .enter_sinkhole("attacker-s1", 300, "test_sinkhole".to_string());
        assert_eq!(core.agent.active_quarantine_count(), 2);

        let mut cc_route = RouteConfig::default();
        cc_route.id = "cc-site".to_string();
        cc_route.name = "cc-site".to_string();
        cc_route.cc = SiteCcConfig {
            enabled: true,
            window_secs: 60,
            max_requests: 1,
            action: CcAction::Block,
            ban_secs: 300,
        };
        assert!(core.cc_limiter.evaluate(&cc_route, "/", "203.0.113.99", &[]).is_none());
        assert!(core.cc_limiter.evaluate(&cc_route, "/", "203.0.113.99", &[]).is_some());

        let (st, _, clear_body) =
            send_http(addr, "POST", "/api/quarantine/clear", &[], "").await;
        assert_eq!(st, 200);
        let cleared: Value = serde_json::from_str(&clear_body).unwrap();
        assert_eq!(cleared["ok"], true);
        assert_eq!(cleared["cleared_quarantines"], 2);
        assert_eq!(cleared["cleared_cc_bans"], 1);
        assert_eq!(core.agent.active_quarantine_count(), 0);
        assert!(core.cc_limiter.evaluate(&cc_route, "/", "203.0.113.99", &[]).is_none());
    }

    #[tokio::test]
    async fn test_vip_features_api_and_engines() {
        use crate::config::{SiteTamperConfig, SiteWaitingRoomConfig};
        use crate::proxy::vip::{
            check_response_tamper, issue_sso_cookie, verify_sso_cookie, TamperCheckResult,
            WaitingRoomDecision,
        };

        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = false;
        cfg.server.admin_password_hash = Some(crate::config::hash_password("vip-pass-123"));
        let (addr, core) = spawn_test_admin(cfg).await;

        // 1. API Token creation & Bearer authentication (bypassing cookie login cleanly)
        let (plain_token, tok_meta) = core.create_api_token("CI Automation".into());
        assert!(plain_token.starts_with("nw_api_"));
        assert!(!tok_meta.id.is_empty());

        let auth_hdr = format!("Bearer {plain_token}");

        // Without token -> 401
        let (st, _, _) = send_http(addr, "GET", "/api/dashboard/posture", &[], "").await;
        assert_eq!(st, 401);

        // With Bearer API token -> 200
        let (st, _, posture_body) = send_http(
            addr,
            "GET",
            "/api/dashboard/posture?window_mins=60",
            &[("Authorization", &auth_hdr)],
            "",
        )
        .await;
        assert_eq!(st, 200);
        let posture_json: Value = serde_json::from_str(&posture_body).unwrap();
        assert!(posture_json["posture"]["attack_count"].is_u64());

        // 2. Reports generate + export HTML / Markdown + delete
        let (st, _, rpt_body) = send_http(
            addr,
            "POST",
            "/api/reports/generate",
            &[
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/json"),
            ],
            r#"{"name":"Q4 Security Assessment Report","window_mins":60}"#,
        )
        .await;
        assert_eq!(st, 200);
        let rpt_json: Value = serde_json::from_str(&rpt_body).unwrap();
        let rpt_id = rpt_json["report"]["id"].as_str().unwrap();

        let (st, _, html_rpt) = send_http(
            addr,
            "GET",
            &format!("/api/reports/{rpt_id}/export?format=html"),
            &[("Authorization", &auth_hdr)],
            "",
        )
        .await;
        assert_eq!(st, 200);
        assert!(html_rpt.contains("Q4 Security Assessment Report"));

        let (st, _, md_rpt) = send_http(
            addr,
            "GET",
            &format!("/api/reports/{rpt_id}/export?format=md"),
            &[("Authorization", &auth_hdr)],
            "",
        )
        .await;
        assert_eq!(st, 200);
        assert!(md_rpt.contains("# Q4 Security Assessment Report"));

        // 3. Waiting Room concurrency admission & queueing
        let wr_cfg = SiteWaitingRoomConfig {
            enabled: true,
            max_concurrent: 1,
            session_timeout_secs: 60,
            paths: Vec::new(),
        };
        let d1 = core.waiting_room.evaluate("default", &wr_cfg, None);
        assert!(matches!(d1, WaitingRoomDecision::Admitted { .. }));
        let d2 = core.waiting_room.evaluate("default", &wr_cfg, None);
        assert!(matches!(
            d2,
            WaitingRoomDecision::Queued {
                position: 1,
                max_concurrent: 1,
                ..
            }
        ));

        // 4. Web Anti-Tamper baseline verification & auto-restore
        let safe_html = "<html><body><h1>Safe Home</h1></body></html>";
        let tamper_cfg = SiteTamperConfig {
            enabled: true,
            auto_restore: true,
            alert_only: false,
            paths: vec!["/".into()],
            baselines: vec![TamperBaseline {
                path: "/".into(),
                sha256: sha256_hex(safe_html.as_bytes()),
                content_type: "text/html".into(),
                snapshot_body: safe_html.into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            check_response_tamper(&tamper_cfg, "/", 200, safe_html.as_bytes()),
            TamperCheckResult::Clean
        ));
        match check_response_tamper(&tamper_cfg, "/", 200, b"<html>HACKED</html>") {
            TamperCheckResult::Tampered {
                auto_restore,
                restore_body,
                ..
            } => {
                assert!(auto_restore);
                assert_eq!(restore_body, safe_html);
            }
            TamperCheckResult::Clean => panic!("tamper should be detected"),
        }

        // 5. Unified SSO cookie sign & verify
        let sso_tok = issue_sso_cookie("alice", 3600);
        let hdr = format!("nanowaf_sso={sso_tok}");
        assert_eq!(verify_sso_cookie(Some(&hdr)).as_deref(), Some("alice"));

        // 6. Malicious JA4 fingerprint blacklist enforcement
        let req = RequestContext {
            request_id: "ja4-test-1".into(),
            client_ip: "198.51.100.77".into(),
            method: "GET".into(),
            raw_uri: "/".into(),
            path: "/".into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: vec![("user-agent".into(), "Mozilla/5.0".into())],
            header_map: HashMap::from([("user-agent".into(), "Mozilla/5.0".into())]),
            body: Vec::new(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: Some("t13d190900_9dc949149365_97f8aa674fd9".into()),
        };
        let dec = core.inspect_request(&req);
        assert_eq!(dec.action, crate::types::Action::Block);
        assert!(dec.reason.contains("L0-JA4-BLACKLIST"));

        // 7. Full AppConfig TOML round-trip with every VIP config populated
        let tmp_toml = std::env::temp_dir().join(format!(
            "nanowaf_vip_cfg_{}.toml",
            uuid::Uuid::new_v4().simple()
        ));
        core.get_config().save_to_file(&tmp_toml).unwrap();
        let reloaded = AppConfig::load_from_file(&tmp_toml).unwrap();
        assert_eq!(reloaded.api_tokens.len(), 1);
        assert!(!reloaded.ja4_blacklist.is_empty());
        let _ = std::fs::remove_file(&tmp_toml);
    }

    #[tokio::test]
    async fn test_self_upgrade_api_and_rbac() {
        use crate::admin::rbac::role_allows;

        // 1. Verify RBAC matrix for upgrade endpoints
        assert!(role_allows("super_admin", "POST", "/api/system/version/upgrade"));
        assert!(role_allows("admin", "POST", "/api/system/version/upgrade"));
        assert!(!role_allows("operator", "POST", "/api/system/version/upgrade"));
        assert!(!role_allows("auditor", "POST", "/api/system/version/upgrade"));
        assert!(!role_allows("read_only", "POST", "/api/system/version/upgrade"));
        assert!(role_allows("read_only", "GET", "/api/system/version/check"));
        assert!(role_allows("read_only", "GET", "/api/system/version/upgrade/status"));

        // 2. Spin up local mock GitHub Releases API server
        let target = crate::updater::current_target_triple();
        let asset_name = if target.contains("windows") {
            format!("nanowaf-v9.9.9-{target}.zip")
        } else {
            format!("nanowaf-v9.9.9-{target}.tar.gz")
        };

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_base = format!("http://{mock_addr}");
        let release_payload = json!({
            "tag_name": "v9.9.9",
            "name": "NanoWAF v9.9.9",
            "body": "### Highlights\n- One-click self-upgrade verified",
            "html_url": format!("{mock_base}/releases/v9.9.9"),
            "published_at": "2026-12-30T12:00:00Z",
            "assets": [
                {
                    "name": asset_name,
                    "size": 1024,
                    "browser_download_url": format!("{mock_base}/download/{asset_name}")
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 128,
                    "browser_download_url": format!("{mock_base}/download/SHA256SUMS.txt")
                }
            ]
        });
        let mock_app = Router::new().route(
            "/repos/7-e1even/NanoWAF/releases/latest",
            get(move || {
                let p = release_payload.clone();
                async move { Json(p) }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_app).await;
        });

        struct EnvGuard;
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                unsafe { std::env::remove_var("NANOWAF_UPDATE_API_BASE") };
            }
        }
        unsafe { std::env::set_var("NANOWAF_UPDATE_API_BASE", &mock_base) };
        let _guard = EnvGuard;

        // 3. Boot Admin server with auth enabled & create a read_only console user
        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = false;
        cfg.server.admin_password_hash = Some(crate::config::hash_password("admin-pass-123"));
        let (addr, core) = spawn_test_admin(cfg).await;
        core.storage
            .upsert_user(&crate::storage::ConsoleUserRecord {
                id: "u-viewer".into(),
                username: "viewer".into(),
                password_hash: crate::config::hash_password("viewer-pass-123"),
                role: "read_only".into(),
                enabled: true,
                totp_secret: None,
                totp_enabled: false,
                must_change_password: false,
                created_at: "2026-12-30T00:00:00Z".into(),
                last_login_at: None,
            })
            .unwrap();

        // Login as read_only user
        let (st, headers, _) = send_http(
            addr,
            "POST",
            "/api/auth/login",
            &[("Content-Type", "application/json")],
            r#"{"username":"viewer","password":"viewer-pass-123"}"#,
        )
        .await;
        assert_eq!(st, 200);
        let viewer_cookie = headers
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap().to_string())
            .expect("session cookie");

        // read_only can check version & inspect upgrade status
        let (st, _, chk_body) = send_http(
            addr,
            "GET",
            "/api/system/version/check?force=true",
            &[("Cookie", &viewer_cookie)],
            "",
        )
        .await;
        assert_eq!(st, 200, "version check failed: {chk_body}");
        let chk: Value = serde_json::from_str(&chk_body).unwrap();
        assert_eq!(chk["ok"], true);
        assert_eq!(chk["info"]["has_update"], true);
        assert_eq!(chk["info"]["latest_tag"], "v9.9.9");
        assert_eq!(chk["info"]["asset_name"], asset_name);
        assert!(chk["info"]["checksums_url"].as_str().unwrap().ends_with("SHA256SUMS.txt"));

        let (st, _, status_body) = send_http(
            addr,
            "GET",
            "/api/system/version/upgrade/status",
            &[("Cookie", &viewer_cookie)],
            "",
        )
        .await;
        assert_eq!(st, 200);
        let status_json: Value = serde_json::from_str(&status_body).unwrap();
        assert_eq!(status_json["state"], "idle");

        // read_only MUST receive 403 when attempting to trigger upgrade
        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/system/version/upgrade",
            &[
                ("Cookie", &viewer_cookie),
                ("Content-Type", "application/json"),
            ],
            "{}",
        )
        .await;
        assert_eq!(st, 403);
    }

    #[tokio::test]
    async fn test_plugin_repository_install_block_yaml_import_remote_and_uninstall() {
        let dir = std::env::temp_dir().join(format!(
            "nanowaf_plugin_repo_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        crate::rules::export_default_rules(&dir).unwrap();

        // Mock HTTP Rule Hub serving 2 packs: 1 recommended (auto-installed) + 1 optional
        let rec_yaml = r#"id: spring-essential
name: Spring 必装防护规则包
version: "1.0.0"
recommended: true
author: NanoWAF
vendor: Spring
category: java_framework
rules:
  - id: PLG-SPRING-ACTUATOR-SENSITIVE
    name: Spring Boot Actuator 敏感端点拦截
    category: info_leak
    severity: high
    score: 85
    action: block
    enabled: true
    match_logic: all
    conditions:
      - target: path
        match_type: prefix
        pattern: /actuator/heapdump
"#
        .to_string();
        let opt_yaml = r#"id: optional-oa-pack
name: 可选 OA 规则包
version: "2.0.0"
recommended: false
author: RemoteSec
vendor: DemoOA
category: enterprise_oa
rules:
  - id: PLG-REMOTE-OA-1
    name: 远程 OA 诊断接口阻断
    category: virtual_patch
    severity: high
    score: 90
    action: block
    enabled: true
    match_logic: all
    conditions:
      - target: path
        match_type: prefix
        pattern: /remote-oa/debug-console
"#
        .to_string();
        let remote_index = json!({
            "registry_name": "测试 GitHub 规则仓库",
            "schema_version": 1,
            "updated_at": "2026-12-31",
            "plugins": [
                {
                    "id": "spring-essential",
                    "name": "Spring 必装防护规则包",
                    "version": "1.0.0",
                    "recommended": true,
                    "author": "NanoWAF",
                    "vendor": "Spring",
                    "category": "java_framework",
                    "description": "推荐必装规则包",
                    "file": "spring-essential.yaml",
                    "rules_count": 1
                },
                {
                    "id": "optional-oa-pack",
                    "name": "可选 OA 规则包",
                    "version": "2.0.0",
                    "recommended": false,
                    "author": "RemoteSec",
                    "vendor": "DemoOA",
                    "category": "enterprise_oa",
                    "description": "按需安装规则包",
                    "file": "optional-oa-pack.yaml",
                    "rules_count": 1
                }
            ]
        })
        .to_string();
        let mock_router = Router::new()
            .route(
                "/repo/index.json",
                get(move || {
                    let body = remote_index.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "application/json")], body) }
                }),
            )
            .route(
                "/repo/spring-essential.yaml",
                get(move || {
                    let body = rec_yaml.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "text/yaml")], body) }
                }),
            )
            .route(
                "/repo/optional-oa-pack.yaml",
                get(move || {
                    let body = opt_yaml.clone();
                    async move { (StatusCode::OK, [(CONTENT_TYPE, "text/yaml")], body) }
                }),
            );
        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(mock_listener, mock_router).await;
        });

        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = true;
        cfg.server.rules_dir = Some(dir.display().to_string());
        cfg.plugin_registries = vec![PluginRegistryConfig {
            id: "mock-hub".into(),
            name: "测试开源规则仓库".into(),
            index_url: format!("http://{mock_addr}/repo/index.json"),
            enabled: true,
            last_sync_at: None,
            last_error: None,
            plugin_count: 0,
        }];
        let (addr, core) = spawn_test_admin(cfg.clone()).await;

        let make_req = |ip: &str, method: &str, uri: &str| {
            let (path, query) = match uri.split_once('?') {
                Some((p, q)) => (p.to_string(), q.to_string()),
                None => (uri.to_string(), String::new()),
            };
            let mut header_map = HashMap::new();
            header_map.insert("host".into(), "demo.local".into());
            RequestContext {
                request_id: "test-req".into(),
                client_ip: ip.into(),
                method: method.into(),
                raw_uri: uri.into(),
                path,
                query,
                version: "HTTP/1.1".into(),
                headers: vec![("Host".into(), "demo.local".into())],
                header_map,
                body: vec![],
                route_name: "demo".into(),
                upstream: "http://127.0.0.1:3000".into(),
                ja4: None,
            }
        };

        // 1. Fresh binary has ZERO hardcoded built-in rule packs before sync/install
        let (st, _, body) = send_http(addr, "GET", "/api/plugins", &[], "").await;
        assert_eq!(st, 200);
        let cat: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(cat["plugins"].as_array().unwrap().len(), 0);

        // 2. One-click install recommended packs -> syncs registry and installs ONLY `recommended: true` pack
        let (st, _, rec_body) = send_http(
            addr,
            "POST",
            "/api/plugins/install-recommended",
            &[("Content-Type", "application/json")],
            "{}",
        )
        .await;
        assert_eq!(st, 200, "install-recommended failed: {rec_body}");
        let rec_json: Value = serde_json::from_str(&rec_body).unwrap();
        assert_eq!(rec_json["installed"], json!(["spring-essential"]));
        assert!(dir.join("plugins/spring-essential.yaml").exists());
        assert!(!dir.join("plugins/optional-oa-pack.yaml").exists());
        assert!(dir.join("plugins/.bootstrapped").exists());

        // Recommended pack immediately blocks /actuator/heapdump
        let probe = make_req("198.51.100.77", "GET", "/actuator/heapdump");
        let d_after = core.inspect_request(&probe);
        assert_eq!(d_after.action, crate::types::Action::Block);
        assert!(
            d_after
                .findings
                .iter()
                .any(|f| f.rule_id == "PLG-SPRING-ACTUATOR-SENSITIVE")
        );

        // 3. Toggle single rule inside installed pack off -> immediately stops blocking
        let (st, _, _) = send_http(
            addr,
            "PUT",
            "/api/rules/bundle/web/PLG-SPRING-ACTUATOR-SENSITIVE/toggle",
            &[("Content-Type", "application/json")],
            r#"{"enabled":false}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert!(
            !core
                .inspect_request(&probe)
                .findings
                .iter()
                .any(|f| f.rule_id == "PLG-SPRING-ACTUATOR-SENSITIVE")
        );

        // 4. Install optional pack on demand
        let (st, _, opt_inst) = send_http(
            addr,
            "POST",
            "/api/plugins/install",
            &[("Content-Type", "application/json")],
            r#"{"id":"optional-oa-pack"}"#,
        )
        .await;
        assert_eq!(st, 200, "optional install failed: {opt_inst}");
        let rem_probe = make_req("198.51.100.79", "GET", "/remote-oa/debug-console");
        assert_eq!(core.inspect_request(&rem_probe).action, crate::types::Action::Block);

        // 5. Custom YAML import rejects invalid regex cleanly, accepts valid YAML & persists across cold reload
        let bad_yaml = json!({
            "yaml": "id: bad-pack\nname: Bad\nrules:\n  - id: BAD-1\n    name: Bad\n    conditions:\n      - target: path\n        match_type: regex\n        pattern: '[unclosed'\n"
        })
        .to_string();
        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/plugins/import",
            &[("Content-Type", "application/json")],
            &bad_yaml,
        )
        .await;
        assert_eq!(st, 400);

        let custom_yaml = r#"id: custom-erp-hotfix
name: 企业自研 ERP 规则包
version: "1.0.0"
author: SecOps
vendor: InternalERP
category: custom_patch
description: 阻断自研 ERP 旧版导出接口未授权访问
rules:
  - id: PLG-ERP-UNAUTH-EXPORT
    name: ERP 旧版全量导出接口阻断
    category: virtual_patch
    severity: critical
    score: 96
    action: block
    enabled: true
    match_logic: all
    conditions:
      - target: path
        match_type: prefix
        pattern: /erp/legacy/dump-all
"#;
        let (st, _, imp_body) = send_http(
            addr,
            "POST",
            "/api/plugins/import",
            &[("Content-Type", "application/json")],
            &json!({ "yaml": custom_yaml }).to_string(),
        )
        .await;
        assert_eq!(st, 200, "import failed: {imp_body}");

        let erp_probe = make_req("198.51.100.78", "GET", "/erp/legacy/dump-all?fmt=csv");
        let reloaded_core = NanoWafCore::new(cfg);
        assert_eq!(reloaded_core.inspect_request(&erp_probe).action, crate::types::Action::Block);

        // 6. Uninstall removes both YAML file and live WAF rule
        let (st, _, _) =
            send_http(addr, "DELETE", "/api/plugins/spring-essential", &[], "").await;
        assert_eq!(st, 200);
        assert!(!dir.join("plugins/spring-essential.yaml").exists());
        assert!(
            !core
                .rules
                .list_web_rules()
                .iter()
                .any(|r| r.id == "PLG-SPRING-ACTUATOR-SENSITIVE")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_security_audit_admin_rbac_redaction_and_session_revocation() {
        let mut cfg = AppConfig::default();
        cfg.server.admin_no_auth = false;
        cfg.server.admin_password_hash = Some(crate::config::hash_password("super-pass-123"));
        cfg.cluster.role = "master".into();
        cfg.cluster.pairing_token = "nwcl_super_secret_cluster_token".into();
        cfg.console_security.oidc_enabled = true;
        cfg.console_security.oidc_auth_url = "https://idp.example.com/authorize".into();
        cfg.console_security.oidc_client_id = "nanowaf-console".into();
        cfg.console_security.oidc_client_secret = "super-secret-oidc-key".into();
        cfg.sso.providers.push(crate::config::ExternalAuthProvider {
            id: "prov-oidc".into(),
            name: "Corp OIDC".into(),
            kind: "oidc".into(),
            enabled: true,
            client_id: "cid".into(),
            client_secret: "super-secret-sso-provider".into(),
            ldap_bind_password: "super-secret-ldap-pw".into(),
            ..Default::default()
        });
        cfg.sso.external_users.push(crate::config::SsoUserApproval {
            id: "extu-1".into(),
            username: "ext_bob".into(),
            email: "bob@example.com".into(),
            provider_id: "prov-oidc".into(),
            status: "approved".into(),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            totp_enabled: true,
            created_at: "2026-01-01T00:00:00Z".into(),
        });
        cfg.alerts.channels.push(AlertChannel {
            id: "ch-1".into(),
            name: "DingTalk".into(),
            kind: "dingtalk".into(),
            enabled: true,
            endpoint: "https://oapi.dingtalk.com/robot/send".into(),
            secret: Some("SEC-super-secret-webhook".into()),
            site_ids: Vec::new(),
            categories: Vec::new(),
            smtp_username: String::new(),
            smtp_from: String::new(),
            smtp_to: Vec::new(),
            smtp_use_tls: false,
            telegram_chat_id: String::new(),
        });

        let (addr, core) = spawn_test_admin(cfg).await;

        // Login as super_admin
        let (st, hdrs, _) = send_http(
            addr,
            "POST",
            "/api/auth/login",
            &[("content-type", "application/json")],
            r#"{"username":"admin","password":"super-pass-123"}"#,
        )
        .await;
        assert_eq!(st, 200);
        let super_ck = extract_admin_cookie(&hdrs).unwrap();

        // Create admin, operator, auditor, read_only users
        for (uname, role) in [
            ("subadmin", "admin"),
            ("opsuser", "operator"),
            ("auduser", "auditor"),
            ("rouser", "read_only"),
        ] {
            let (st, _, body) = send_http(
                addr,
                "POST",
                "/api/console/users",
                &[("cookie", &super_ck), ("content-type", "application/json")],
                &json!({"username": uname, "password": "user-pass-123", "role": role}).to_string(),
            )
            .await;
            assert_eq!(st, 201, "create {uname}: {body}");
        }

        let login_as = |u: &'static str, p: &'static str| async move {
            let (st, hdrs, body) = send_http(
                addr,
                "POST",
                "/api/auth/login",
                &[("content-type", "application/json")],
                &json!({"username": u, "password": p}).to_string(),
            )
            .await;
            assert_eq!(st, 200, "login {u}: {body}");
            extract_admin_cookie(&hdrs).unwrap()
        };

        let admin_ck = login_as("subadmin", "user-pass-123").await;
        let ops_ck = login_as("opsuser", "user-pass-123").await;
        let aud_ck = login_as("auduser", "user-pass-123").await;
        let ro_ck = login_as("rouser", "user-pass-123").await;

        // 1. admin role CANNOT escalate to super_admin, tamper with built-in admin, or rotate cluster token
        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/console/users",
            &[("cookie", &admin_ck), ("content-type", "application/json")],
            r#"{"username":"evil_sa","password":"evil-pass-123","role":"super_admin"}"#,
        )
        .await;
        assert_eq!(st, 403, "admin must not create super_admin");

        let (st, _, _) = send_http(
            addr,
            "PUT",
            "/api/console/users/user-admin",
            &[("cookie", &admin_ck), ("content-type", "application/json")],
            r#"{"password":"hacked-password-123"}"#,
        )
        .await;
        assert_eq!(st, 403, "admin must not reset super_admin password");

        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/console/users/user-admin/totp/setup",
            &[("cookie", &admin_ck)],
            "",
        )
        .await;
        assert_eq!(st, 403, "admin must not overwrite super_admin TOTP");

        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/console/tokens",
            &[("cookie", &admin_ck), ("content-type", "application/json")],
            r#"{"name":"escalate","role":"super_admin"}"#,
        )
        .await;
        assert_eq!(st, 403, "admin must not mint super_admin API token");

        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/cluster/pairing-token",
            &[("cookie", &admin_ck)],
            "",
        )
        .await;
        assert_eq!(st, 403, "admin must not rotate cluster pairing_token");

        let (st, _, _) = send_http(
            addr,
            "PUT",
            "/api/cluster",
            &[("cookie", &admin_ck), ("content-type", "application/json")],
            r#"{"role":"master","pairing_token":"attacker-controlled-token"}"#,
        )
        .await;
        assert_eq!(st, 403, "admin must not overwrite cluster pairing_token");

        // 2. Disabling admin auth via HTTP PUT /api/system/settings is ALWAYS prohibited
        for ck in [&admin_ck, &super_ck] {
            let (st, _, _) = send_http(
                addr,
                "PUT",
                "/api/system/settings",
                &[("cookie", ck), ("content-type", "application/json")],
                r#"{"server":{"admin_no_auth":true}}"#,
            )
            .await;
            assert_eq!(st, 403, "admin_no_auth=true via HTTP must be denied");
        }
        assert!(!core.get_config().server.admin_no_auth);

        // 3. operator CANNOT create Static site pointing to `/` or `/etc`
        for bad_root in ["/", "/etc", "../certs"] {
            let (st, _, _) = send_http(
                addr,
                "POST",
                "/api/sites",
                &[("cookie", &ops_ck), ("content-type", "application/json")],
                &json!({
                    "name": "evil-static",
                    "site_type": "static",
                    "hosts": ["evil.local"],
                    "static_root": bad_root
                })
                .to_string(),
            )
            .await;
            assert!(
                st == 400 || st == 403,
                "operator static_root `{bad_root}` must be rejected, got {st}"
            );
        }

        // 4. Low-privileged roles CANNOT read secret-bearing config endpoints
        for ck in [&ops_ck, &aud_ck, &ro_ck] {
            for ep in [
                "/api/cluster",
                "/api/console/security",
                "/api/sso",
                "/api/alerts",
                "/api/ai",
            ] {
                let (st, _, _) = send_http(addr, "GET", ep, &[("cookie", ck)], "").await;
                assert_eq!(st, 403, "low-priv role must be denied GET {ep}");
            }
        }

        // 5. Even super_admin receives REDACTED secrets in GET responses
        let (st, _, body) = send_http(addr, "GET", "/api/cluster", &[("cookie", &super_ck)], "").await;
        assert_eq!(st, 200);
        assert!(!body.contains("nwcl_super_secret_cluster_token"));
        assert!(body.contains("••••••••"));

        let (st, _, body) = send_http(addr, "GET", "/api/console/security", &[("cookie", &super_ck)], "").await;
        assert_eq!(st, 200);
        assert!(!body.contains("super-secret-oidc-key"));

        let (st, _, body) = send_http(addr, "GET", "/api/sso", &[("cookie", &super_ck)], "").await;
        assert_eq!(st, 200);
        assert!(!body.contains("super-secret-sso-provider"));
        assert!(!body.contains("super-secret-ldap-pw"));
        assert!(!body.contains("JBSWY3DPEHPK3PXP"));

        let (st, _, body) = send_http(addr, "GET", "/api/alerts", &[("cookie", &super_ck)], "").await;
        assert_eq!(st, 200);
        assert!(!body.contains("SEC-super-secret-webhook"));

        // 6. PUT /api/sso rejects new SSO user with empty password
        let (st, _, _) = send_http(
            addr,
            "PUT",
            "/api/sso",
            &[("cookie", &super_ck), ("content-type", "application/json")],
            r#"{"enabled":true,"users":[{"username":"nopass","password_hash":""}]}"#,
        )
        .await;
        assert_eq!(st, 400);

        // 7. OIDC callback without matching state cookie + nonce is rejected (400)
        let (st, _, _) = send_http(
            addr,
            "GET",
            "/api/auth/oidc/callback?code=fake&state=forged",
            &[],
            "",
        )
        .await;
        assert_eq!(st, 400);

        // 8. POST /api/auth/password updates ONLY the current user (not built-in admin) and invalidates old session
        let (st, pw_hdrs, _) = send_http(
            addr,
            "POST",
            "/api/auth/password",
            &[("cookie", &ops_ck), ("content-type", "application/json")],
            r#"{"current_password":"user-pass-123","new_password":"ops-new-pass-456"}"#,
        )
        .await;
        assert_eq!(st, 200);
        assert!(core.verify_admin_password("super-pass-123"), "admin password must remain untouched");
        // Old ops_ck is immediately invalidated after password change!
        let (st, _, _) = send_http(addr, "GET", "/api/stats", &[("cookie", &ops_ck)], "").await;
        assert_eq!(st, 401, "old session cookie must be invalidated after password change");
        // New cookie returned on password change works!
        let new_ops_ck = extract_admin_cookie(&pw_hdrs).unwrap();
        let (st, _, _) = send_http(addr, "GET", "/api/stats", &[("cookie", &new_ops_ck)], "").await;
        assert_eq!(st, 200);

        // 9. Logout revokes session server-side immediately
        let (st, _, _) = send_http(addr, "POST", "/api/auth/logout", &[("cookie", &new_ops_ck)], "").await;
        assert_eq!(st, 200);
        let (st, _, _) = send_http(addr, "GET", "/api/stats", &[("cookie", &new_ops_ck)], "").await;
        assert_eq!(st, 401, "revoked session cookie must be rejected after logout");

        // 10. Live role downgrade takes effect immediately on existing cookie
        let subadmin_rec = core.storage.get_user_by_username("subadmin").unwrap();
        let (st, _, _) = send_http(
            addr,
            "PUT",
            &format!("/api/console/users/{}", subadmin_rec.id),
            &[("cookie", &super_ck), ("content-type", "application/json")],
            r#"{"role":"read_only"}"#,
        )
        .await;
        assert_eq!(st, 200);
        // Existing admin_ck now reflects downgraded read_only role -> write denied (403)!
        let (st, _, _) = send_http(
            addr,
            "POST",
            "/api/mode",
            &[("cookie", &admin_ck), ("content-type", "application/json")],
            r#"{"mode":"block"}"#,
        )
        .await;
        assert_eq!(st, 403, "downgraded user cookie must immediately lose write privileges");

        // 11. Deleting or disabling user immediately invalidates existing cookie
        let (st, _, _) = send_http(
            addr,
            "DELETE",
            &format!("/api/console/users/{}", subadmin_rec.id),
            &[("cookie", &super_ck)],
            "",
        )
        .await;
        assert_eq!(st, 200);
        let (st, _, _) = send_http(addr, "GET", "/api/stats", &[("cookie", &admin_ck)], "").await;
        assert_eq!(st, 401, "deleted user session must be rejected immediately");

        // 12. metrics_require_auth and allow_ips apply to `/metrics` and `/`
        core.update_config(|c| {
            c.console_security.metrics_require_auth = true;
        });
        let (st, _, _) = send_http(addr, "GET", "/metrics", &[], "").await;
        assert_eq!(st, 401, "/metrics must require auth when metrics_require_auth=true");
        let (st, _, _) = send_http(addr, "GET", "/metrics", &[("cookie", &super_ck)], "").await;
        assert_eq!(st, 200);

        core.update_config(|c| {
            c.console_security.allow_ips = vec!["198.51.100.1/32".into()];
        });
        let (st, _, _) = send_http(addr, "GET", "/metrics", &[("cookie", &super_ck)], "").await;
        assert_eq!(st, 403, "allow_ips must protect /metrics");
        let (st, _, _) = send_http(addr, "GET", "/", &[], "").await;
        assert_eq!(st, 403, "allow_ips must protect /");
    }
}
