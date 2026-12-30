//! Built-in Model Context Protocol (MCP) Server + OpenAI-Compatible AI Security Event Analyzer.
//!
//! - Implements JSON-RPC 2.0 MCP server (`initialize`, `tools/list`, `tools/call`, `ping`)
//!   served both over HTTP (`POST /api/mcp`) and stdio (`nanowaf mcp`).
//! - Exposes AI Security Event Analysis (`POST /api/events/{id}/ai-analyze`) calling any
//!   OpenAI-compatible `/chat/completions` endpoint, with an instant deterministic offline analyzer
//!   when no external LLM API key is configured.

use crate::config::{AiConfig, CustomRule, IpListEntry, RuleCondition};
use crate::pipeline::NanoWafCore;
use crate::storage::EventQueryFilter;
use crate::types::{RequestContext, SecurityEvent};
use anyhow::{anyhow, Result};
use http::Uri;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Handle a single JSON-RPC 2.0 MCP request directly against `NanoWafCore`.
pub fn handle_mcp_jsonrpc(core: &NanoWafCore, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "nanowaf-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": mcp_tool_definitions()
            }
        }),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match execute_mcp_tool(core, tool_name, &args) {
                Ok(data) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&data).unwrap_or_default()
                        }],
                        "isError": false
                    }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": e.to_string() }],
                        "isError": true
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": -32601,
                "message": format!("Method `{method}` not found")
            }
        }),
    }
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "nanowaf_get_posture",
            "description": "Retrieve NanoWAF real-time security posture, QPS, active bans, and site summaries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "window_mins": { "type": "integer", "description": "Time window in minutes (default 60)" }
                }
            }
        },
        {
            "name": "nanowaf_search_events",
            "description": "Search NanoWAF security attack and edge-gate logs by IP, path, site, category, or country.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": { "type": "string" },
                    "path": { "type": "string" },
                    "site": { "type": "string" },
                    "category": { "type": "string" },
                    "country": { "type": "string" },
                    "limit": { "type": "integer", "description": "Max rows (default 20)" }
                }
            }
        },
        {
            "name": "nanowaf_list_sites",
            "description": "List all configured protected applications and their live upstream health states.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "nanowaf_ban_ip",
            "description": "Add a source IP or CIDR to the NanoWAF denylist immediately.",
            "inputSchema": {
                "type": "object",
                "required": ["cidr"],
                "properties": {
                    "cidr": { "type": "string", "description": "IP or CIDR (e.g. 203.0.113.5/32)" },
                    "comment": { "type": "string" }
                }
            }
        },
        {
            "name": "nanowaf_add_custom_rule",
            "description": "Create a custom WAF access control rule.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "key", "op", "value", "action"],
                "properties": {
                    "name": { "type": "string" },
                    "key": { "type": "string", "description": "path | src_ip | host | user_agent | geo | asn | query | body" },
                    "op": { "type": "string", "description": "eq | contains | prefix | regex | cidr" },
                    "value": { "type": "string" },
                    "action": { "type": "string", "description": "block | allow | challenge | monitor" }
                }
            }
        },
        {
            "name": "nanowaf_inspect_payload",
            "description": "Simulate a request through the NanoWAF L0/L1/L2 engine and return the explainable decision.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "method": { "type": "string" },
                    "path": { "type": "string" },
                    "query": { "type": "string" },
                    "body": { "type": "string" },
                    "client_ip": { "type": "string" }
                }
            }
        }
    ])
}

fn execute_mcp_tool(core: &NanoWafCore, name: &str, args: &Value) -> Result<Value> {
    match name {
        "nanowaf_get_posture" => {
            let win = args.get("window_mins").and_then(Value::as_u64).unwrap_or(60) as usize;
            let posture = core.telemetry.security_posture(win);
            let dash = core.telemetry.dashboard_analytics(win);
            Ok(json!({
                "mode": core.get_config().server.mode,
                "active_bans": core.total_active_bans(),
                "current_qps": dash.current_qps,
                "access_total": dash.access_total,
                "blocked_total": dash.blocked_total,
                "deceived_total": dash.deceived_total,
                "posture": posture,
            }))
        }
        "nanowaf_search_events" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20).clamp(1, 100) as usize;
            let filter = EventQueryFilter {
                page: 1,
                page_size: limit,
                ip: args.get("ip").and_then(Value::as_str).map(str::to_string),
                path: args.get("path").and_then(Value::as_str).map(str::to_string),
                site: args.get("site").and_then(Value::as_str).map(str::to_string),
                category: args.get("category").and_then(Value::as_str).map(str::to_string),
                country: args.get("country").and_then(Value::as_str).map(str::to_string),
                ..Default::default()
            };
            core.storage.flush();
            let res = core.storage.query_security_events(&filter);
            Ok(serde_json::to_value(res)?)
        }
        "nanowaf_list_sites" => {
            let cfg = core.get_config();
            let health = core.upstreams.snapshot_for_routes(&cfg.routes);
            let sites: Vec<Value> = cfg
                .routes
                .iter()
                .map(|r| {
                    json!({
                        "id": r.id,
                        "name": r.name,
                        "enabled": r.enabled,
                        "site_type": r.site_type,
                        "hosts": r.hosts,
                        "listen_ports": r.listen_ports,
                        "upstreams": r.upstreams,
                    })
                })
                .collect();
            Ok(json!({ "sites": sites, "upstream_health": health }))
        }
        "nanowaf_ban_ip" => {
            let raw = args
                .get("cidr")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("cidr argument is required"))?;
            let cidr = if raw.contains('/') {
                raw.to_string()
            } else if raw.contains(':') {
                format!("{raw}/128")
            } else {
                format!("{raw}/32")
            };
            let entry = core.upsert_ip_entry(IpListEntry {
                id: String::new(),
                cidr,
                list_type: "deny".into(),
                comment: args
                    .get("comment")
                    .and_then(Value::as_str)
                    .unwrap_or("Banned via MCP tool")
                    .to_string(),
                enabled: true,
                created_at: String::new(),
            });
            Ok(json!({ "ok": true, "entry": entry }))
        }
        "nanowaf_add_custom_rule" => {
            let rname = args.get("name").and_then(Value::as_str).unwrap_or("MCP Rule");
            let key = args.get("key").and_then(Value::as_str).unwrap_or("path");
            let op = args.get("op").and_then(Value::as_str).unwrap_or("contains");
            let value = args
                .get("value")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("value argument is required"))?;
            let action = args.get("action").and_then(Value::as_str).unwrap_or("block");
            let rule = CustomRule {
                id: format!("mcp-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                name: rname.to_string(),
                enabled: true,
                author: "mcp".to_string(),
                conditions: vec![RuleCondition {
                    key: key.to_string(),
                    op: op.to_string(),
                    value: value.to_string(),
                    header_name: None,
                }],
                action: action.to_string(),
                comment: "Created via NanoWAF MCP server".into(),
                ..CustomRule::default()
            };
            core.add_custom_rule(rule.clone());
            Ok(json!({ "ok": true, "rule": rule }))
        }
        "nanowaf_inspect_payload" => {
            let method = args.get("method").and_then(Value::as_str).unwrap_or("GET");
            let path = args.get("path").and_then(Value::as_str).unwrap_or("/");
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let body = args.get("body").and_then(Value::as_str).unwrap_or("");
            let ip = args.get("client_ip").and_then(Value::as_str).unwrap_or("198.51.100.1");
            let ctx = RequestContext {
                request_id: format!("mcp-sim-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]),
                client_ip: ip.to_string(),
                method: method.to_string(),
                raw_uri: if query.is_empty() {
                    path.to_string()
                } else {
                    format!("{path}?{query}")
                },
                path: path.to_string(),
                query: query.to_string(),
                version: "HTTP/1.1".into(),
                headers: Vec::new(),
                header_map: HashMap::new(),
                body: body.as_bytes().to_vec(),
                route_name: "mcp-sim".into(),
                upstream: String::new(),
                ja4: None,
            };
            let decision = core.inspect_request(&ctx);
            Ok(serde_json::to_value(decision)?)
        }
        _ => Err(anyhow!("Unknown MCP tool `{name}`")),
    }
}

/// Run the stdio JSON-RPC 2.0 MCP server loop (`nanowaf mcp`).
pub async fn run_mcp_stdio_server(core: Arc<NanoWafCore>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_mcp_jsonrpc(&core, &req),
            Err(e) => json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            }),
        };
        let out = format!("{}\n", serde_json::to_string(&resp)?);
        stdout.write_all(out.as_bytes()).await?;
        stdout.flush().await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// AI Attack Log Analysis (OpenAI-Compatible LLM + Deterministic Fallback)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize)]
pub struct AiEventAnalysis {
    pub provider: String,
    pub risk_level: String,
    pub summary: String,
    pub attack_vector: String,
    pub false_positive_assessment: String,
    pub recommended_actions: Vec<String>,
}

pub async fn analyze_security_event(ai_cfg: &AiConfig, ev: &SecurityEvent) -> AiEventAnalysis {
    if ai_cfg.enabled && !ai_cfg.api_key.trim().is_empty() && !ai_cfg.api_base_url.trim().is_empty() {
        if let Ok(llm_res) = call_openai_compatible(ai_cfg, ev).await {
            return llm_res;
        }
    }
    deterministic_event_analysis(ev)
}

fn deterministic_event_analysis(ev: &SecurityEvent) -> AiEventAnalysis {
    let primary = ev.findings.first();
    let cat = primary.map(|f| f.category.as_str()).unwrap_or("security_event");
    let rule_id = primary.map(|f| f.rule_id.as_str()).unwrap_or("WAF-RULE");
    let risk_level = if ev.total_score >= 90 {
        "critical"
    } else if ev.total_score >= 70 {
        "high"
    } else if ev.total_score >= 45 {
        "medium"
    } else {
        "low"
    };

    let fp_note = if ev.findings.len() >= 2 || ev.total_score >= 85 {
        "Low likelihood of false positive: multiple deterministic semantic indicators or high-confidence signature matched."
    } else {
        "Moderate confidence: verify whether this endpoint accepts raw user markup, code snippets, or complex query strings."
    };

    let mut actions = vec![
        format!("Review upstream handler for `{}` and confirm strict input validation / parameterized queries.", ev.path),
        format!("Monitor repeat activity from source IP `{}`{}; consider temporary denylist if automated scanning persists.",
            ev.client_ip,
            ev.country.as_deref().map(|c| format!(" ({c})")).unwrap_or_default()
        ),
    ];
    if ev.total_score < 80 {
        actions.push(format!(
            "If this traffic is verified legitimate business usage, add a scoped whitelist for `{}` + `{rule_id}` and verify via One-Click Replay.",
            ev.path
        ));
    }

    AiEventAnalysis {
        provider: "nanowaf-heuristic-analyzer".to_string(),
        risk_level: risk_level.to_string(),
        summary: format!(
            "Request {} {} on site `{}` triggered `{}` (category: `{}`, score: {}/100, action: {:?}).",
            ev.method, ev.path, ev.route_name, rule_id, cat, ev.total_score, ev.action
        ),
        attack_vector: primary
            .map(|f| format!("{} — {} (location: {})", f.rule_id, f.explanation, f.location))
            .unwrap_or_else(|| ev.reason.clone()),
        false_positive_assessment: fp_note.to_string(),
        recommended_actions: actions,
    }
}

#[allow(deprecated)]
async fn call_openai_compatible(ai_cfg: &AiConfig, ev: &SecurityEvent) -> Result<AiEventAnalysis> {
    let url = format!("{}/chat/completions", ai_cfg.api_base_url.trim_end_matches('/'));
    let uri: Uri = url.parse()?;
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri.host().ok_or_else(|| anyhow!("missing AI host"))?.to_string();
    let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/v1/chat/completions");

    let prompt = format!(
        "Analyze this WAF security event and respond ONLY with a JSON object having keys \
         `risk_level` (critical|high|medium|low), `summary`, `attack_vector`, `false_positive_assessment`, \
         and `recommended_actions` (array of 3 concise strings):\n{}",
        serde_json::to_string(&json!({
            "method": ev.method,
            "path": ev.path,
            "query": ev.query,
            "client_ip": ev.client_ip,
            "country": ev.country,
            "action": ev.action,
            "score": ev.total_score,
            "reason": ev.reason,
            "findings": ev.findings,
        }))?
    );

    let req_body = serde_json::to_vec(&json!({
        "model": ai_cfg.model,
        "temperature": 0.1,
        "messages": [
            { "role": "system", "content": "You are a concise defensive WAF security analyst." },
            { "role": "user", "content": prompt }
        ]
    }))?;

    let req = Request::builder()
        .method("POST")
        .uri(path_q)
        .header("Host", if port == 443 || port == 80 { host.clone() } else { format!("{host}:{port}") })
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {}", ai_cfg.api_key.trim()))
        .body(Full::new(Bytes::from(req_body)))?;

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("AI endpoint connect timeout"))??;
    let resp = if scheme == "https" {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.clone()).map_err(|_| anyhow!("invalid AI TLS host"))?;
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
            .await
            .map_err(|_| anyhow!("AI TLS timeout"))??;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(20), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("AI response timeout"))??
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(20), sender.send_request(req))
            .await
            .map_err(|_| anyhow!("AI response timeout"))??
    };

    if !resp.status().is_success() {
        return Err(anyhow!("AI API returned HTTP {}", resp.status()));
    }
    let bytes = resp.into_body().collect().await?.to_bytes();
    let v: Value = serde_json::from_slice(&bytes)?;
    let content = v["choices"][0]["message"]["content"]
        .as_str()
        .ok_or_else(|| anyhow!("missing choices[0].message.content"))?;
    let trimmed = content
        .trim()
        .trim_start_matches("```json")
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim();
    let parsed: Value = serde_json::from_str(trimmed)?;
    Ok(AiEventAnalysis {
        provider: format!("llm:{}", ai_cfg.model),
        risk_level: parsed["risk_level"].as_str().unwrap_or("high").to_string(),
        summary: parsed["summary"].as_str().unwrap_or("").to_string(),
        attack_vector: parsed["attack_vector"].as_str().unwrap_or("").to_string(),
        false_positive_assessment: parsed["false_positive_assessment"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        recommended_actions: parsed["recommended_actions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    #[test]
    fn test_mcp_jsonrpc_tools_list_and_call() {
        let core = NanoWafCore::new(AppConfig::default());
        let init = handle_mcp_jsonrpc(&core, &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}));
        assert_eq!(init["result"]["serverInfo"]["name"], "nanowaf-mcp");

        let list = handle_mcp_jsonrpc(&core, &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
        assert!(list["result"]["tools"].as_array().unwrap().len() >= 6);

        let ban = handle_mcp_jsonrpc(
            &core,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "nanowaf_ban_ip",
                    "arguments": { "cidr": "203.0.113.88", "comment": "mcp test" }
                }
            }),
        );
        assert_eq!(ban["result"]["isError"], false);
        assert!(core.get_config().effective_denylist().contains(&"203.0.113.88/32".to_string()));
    }
}
