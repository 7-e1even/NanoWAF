use crate::deception::DeceptionResponse;
use crate::ml::NanoScoreResult;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Monitor,
    Challenge,
    Tarpit,
    Deceive,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    L0Protocol,
    L1WebSemantic,
    L2AntiAgent,
    L3ResponseGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    UriPath,
    QueryKey,
    QueryVal,
    QueryHppMerged,
    HeaderStandard,
    HeaderReferer,
    HeaderCustom,
    Cookie,
    FormField,
    JsonField,
    XmlBody,
    MultipartText,
    MultipartFilename,
    MultipartPolyglot,
    RawBody,
    DecodedNested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub layer: Layer,
    pub category: String,
    pub rule_id: String,
    pub severity: Severity,
    pub score: u32,
    pub location: String,
    pub matched_sample: String,
    pub explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_trace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionDecision {
    pub request_id: String,
    pub action: Action,
    pub total_score: u32,
    pub tarpit_ms: u64,
    pub status_code: u16,
    pub reason: String,
    pub latency_us: u64,
    pub findings: Vec<Finding>,
    pub client_id: String,
    pub agent_risk_score: u32,
    #[serde(default)]
    pub is_scanner_or_suspect: bool,
    /// True strictly for classic fingerprint/vuln scanners (Nuclei/EHole/WhatWeb/ObserverWard/Xray/fscan)
    #[serde(default)]
    pub is_classic_scanner: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary_token: Option<String>,
    /// Optional zero-tell 32-char lowercase hex ETag canary for passive `If-None-Match` cross-IP tracking
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stealth_etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deception_response: Option<DeceptionResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nanoscore: Option<NanoScoreResult>,
    /// Cookie names carrying revoked/stale canary tokens that the proxy should expire (`Max-Age=0`) on response
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clear_cookies: Vec<String>,
}

impl InspectionDecision {
    pub fn allow(request_id: String, client_id: String, latency_us: u64) -> Self {
        Self {
            request_id,
            action: Action::Allow,
            total_score: 0,
            tarpit_ms: 0,
            status_code: 200,
            reason: "clean".to_string(),
            latency_us,
            findings: Vec::new(),
            client_id,
            agent_risk_score: 0,
            is_scanner_or_suspect: false,
            is_classic_scanner: false,
            canary_token: None,
            stealth_etag: None,
            deception_response: None,
            nanoscore: None,
            clear_cookies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub client_ip: String,
    pub method: String,
    pub raw_uri: String,
    pub path: String,
    pub query: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub header_map: HashMap<String, String>,
    pub body: Vec<u8>,
    pub route_name: String,
    pub upstream: String,
    /// Optional TLS JA4 fingerprint captured non-destructively from ClientHello (or trusted edge proxy)
    pub ja4: Option<String>,
}

impl RequestContext {
    pub fn header(&self, name_lower: &str) -> Option<&str> {
        self.header_map.get(name_lower).map(|s| s.as_str())
    }

    pub fn body_str(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub timestamp: String,
    pub request_id: String,
    pub client_ip: String,
    pub client_id: String,
    pub method: String,
    pub path: String,
    pub route_name: String,
    pub action: Action,
    pub status_code: u16,
    pub total_score: u32,
    pub agent_risk_score: u32,
    pub latency_us: u64,
    pub reason: String,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub referer: String,
    #[serde(default)]
    pub req_headers: Vec<(String, String)>,
    #[serde(default)]
    pub req_body_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nanoscore: Option<u32>,
    #[serde(default)]
    pub nanoscore_top: Vec<(String, f32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub province: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
}
