use crate::config::{CustomRule, GuardMode};
use crate::pipeline::NanoWafCore;
use crate::types::RequestContext;
use anyhow::Result;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::info;

const DASHBOARD_HTML: &str = include_str!("ui.html");

pub async fn run_admin_server(core: Arc<NanoWafCore>) -> Result<()> {
    let listen_addr = core.get_config().server.admin_listen;
    let app = Router::new()
        .route("/", get(index_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/events", get(events_handler))
        .route("/api/quarantine", get(list_quarantine_handler))
        .route("/api/quarantine/{client_id}", delete(unquarantine_handler))
        .route("/api/mode", post(set_mode_handler))
        .route("/api/rules", get(list_rules_handler).post(add_rule_handler))
        .route("/api/rules/bundle", get(rule_bundle_handler))
        .route("/api/rules/reload", post(reload_rules_handler))
        .route("/api/rules/{rule_id}", delete(delete_rule_handler))
        .route("/api/schemas/summary", get(schema_summary_handler))
        .route("/api/schemas/openapi", post(upload_openapi_handler))
        .route("/api/schemas/reload", post(reload_schemas_handler))
        .route("/api/schemas/export", get(export_openapi_handler))
        .route("/api/model/summary", get(model_summary_handler))
        .route("/api/model/reload", post(reload_model_handler))
        .route("/api/simulate", post(simulate_handler))
        .route("/metrics", get(prometheus_metrics_handler))
        .with_state(core);

    let listener = TcpListener::bind(&listen_addr).await?;
    info!("NanoWAF Admin Console listening on http://{listen_addr}");
    axum::serve(listener, app).await?;
    Ok(())
}

async fn index_handler() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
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

async fn stats_handler(State(core): State<Arc<NanoWafCore>>) -> Json<StatsResponse> {
    let cfg = core.get_config();
    Json(StatsResponse {
        mode: cfg.server.mode,
        quarantined_clients: core.agent.active_quarantine_count(),
        learned_param_profiles: core.agent.learned_profile_count(),
        custom_rules_count: cfg.custom_rules.len(),
        rule_bundle: core.rules.summary(),
        telemetry: core.telemetry.snapshot(),
    })
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default = "default_events_limit")]
    limit: usize,
}
fn default_events_limit() -> usize {
    100
}

async fn events_handler(
    State(core): State<Arc<NanoWafCore>>,
    Query(q): Query<EventsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.clamp(1, 500);
    Json(core.telemetry.recent_events(limit))
}

async fn list_quarantine_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    Json(core.agent.list_quarantined())
}

async fn unquarantine_handler(
    State(core): State<Arc<NanoWafCore>>,
    Path(client_id): Path<String>,
) -> impl IntoResponse {
    let removed = core.agent.unquarantine(&client_id);
    Json(serde_json::json!({ "unquarantined": removed, "client_id": client_id }))
}

#[derive(Deserialize)]
struct ModeRequest {
    mode: GuardMode,
}

async fn set_mode_handler(
    State(core): State<Arc<NanoWafCore>>,
    Json(body): Json<ModeRequest>,
) -> impl IntoResponse {
    core.set_mode(body.mode);
    Json(serde_json::json!({ "ok": true, "mode": body.mode }))
}

async fn list_rules_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    Json(core.get_config().custom_rules)
}

async fn add_rule_handler(
    State(core): State<Arc<NanoWafCore>>,
    Json(rule): Json<CustomRule>,
) -> impl IntoResponse {
    let id = rule.id.clone();
    core.add_custom_rule(rule);
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "ok": true, "id": id })),
    )
}

async fn delete_rule_handler(
    State(core): State<Arc<NanoWafCore>>,
    Path(rule_id): Path<String>,
) -> impl IntoResponse {
    let deleted = core.delete_custom_rule(&rule_id);
    Json(serde_json::json!({ "deleted": deleted, "id": rule_id }))
}

async fn rule_bundle_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "summary": core.rules.summary(),
        "web_rules": core.rules.list_web_rules(),
        "honeypot_lures": core.rules.list_lures(),
        "honeypot_traps": core.rules.list_traps(),
    }))
}

async fn reload_rules_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    match core.rules.reload() {
        Ok(summary) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn schema_summary_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    Json(core.schemas.summary())
}

async fn upload_openapi_handler(
    State(core): State<Arc<NanoWafCore>>,
    body: String,
) -> impl IntoResponse {
    match core.schemas.load_openapi_json(&body) {
        Ok(summary) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn reload_schemas_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    match core.schemas.reload() {
        Ok(summary) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn export_openapi_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    let cfg = core.get_config();
    Json(core.schemas.learner.export_openapi_json(
        cfg.l2_agent.profiler_min_samples,
        cfg.l2_agent.profiler_quorum_clients,
    ))
}

async fn model_summary_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    Json(core.model.summary())
}

async fn reload_model_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    match core.model.reload() {
        Ok(summary) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "summary": summary })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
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
    State(core): State<Arc<NanoWafCore>>,
    Json(sim): Json<SimulateRequest>,
) -> impl IntoResponse {
    let cfg = core.get_config();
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

    let matched = cfg.match_route(&sim.path).clone();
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

    let decision = core.inspect_request(&ctx);
    Json(serde_json::to_value(decision).unwrap())
}

async fn prometheus_metrics_handler(State(core): State<Arc<NanoWafCore>>) -> impl IntoResponse {
    let s = core.telemetry.snapshot();
    let q = core.agent.active_quarantine_count();
    let p = core.agent.learned_profile_count();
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
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}
