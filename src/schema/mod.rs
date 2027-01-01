//! Positive Security Engine: OpenAPI 3.x Schema Enforcement & Quorum Type-Lattice Discovery.
//!
//! Negative security (blocking bad inputs) always faces theoretical 0-day gaps.
//! Positive security validates requests against exact API contracts (explicit OpenAPI 3.0/3.1 specs
//! or Quorum-learned Type-Lattice baselines exported as OpenAPI JSON), stopping unknown 0-days
//! with near-zero false positives.

use crate::config::{L2AgentConfig, SchemaConfig, SchemaEnforcementMode};
use crate::normalize::{truncate, ExtractionResult};
use crate::types::{FieldKind, Finding, Layer, RequestContext, Severity};
use anyhow::{anyhow, Result};
use dashmap::DashMap;
use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use xxhash_rust::xxh3::xxh3_64;

// ---------------------------------------------------------------------------
// 1. Compiled OpenAPI 3.x Positive Security Validator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum ParamTypeSpec {
    Integer {
        min: Option<i64>,
        max: Option<i64>,
    },
    Number {
        min: Option<f64>,
        max: Option<f64>,
    },
    Boolean,
    Uuid,
    Email,
    DateTime,
    Enum(Vec<String>),
    String {
        min_len: Option<usize>,
        max_len: Option<usize>,
        pattern: Option<Regex>,
    },
    Array,
    Object,
    Any,
}

#[derive(Debug, Clone)]
pub struct ParamSpec {
    pub name: String,
    pub required: bool,
    pub ty: ParamTypeSpec,
}

#[derive(Debug, Clone)]
pub enum PathSeg {
    Literal(String),
    Param { name: String, ty: ParamTypeSpec },
}

#[derive(Debug, Clone)]
pub struct OperationSpec {
    pub method: String,
    pub query_params: HashMap<String, ParamSpec>,
    pub header_params: HashMap<String, ParamSpec>,
    pub body_props: HashMap<String, ParamSpec>,
    pub body_required: Vec<String>,
    pub allow_additional_body_props: bool,
    pub has_body_schema: bool,
}

#[derive(Debug, Clone)]
pub struct EndpointSpec {
    pub raw_path: String,
    pub segments: Vec<PathSeg>,
    pub operations: HashMap<String, OperationSpec>,
}

#[derive(Debug, Default)]
pub struct CompiledSchemaRegistry {
    pub version: u64,
    pub source_dir: Option<PathBuf>,
    pub endpoints: Vec<EndpointSpec>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchemaRegistrySummary {
    pub version: u64,
    pub source_dir: Option<String>,
    pub endpoints_count: usize,
    pub operations_count: usize,
    pub discovered_endpoints_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct SchemaEvaluation {
    pub matched_spec: bool,
    pub violation_count: u32,
    pub max_violation_score: u32,
    pub hard_block: bool,
    pub findings: Vec<Finding>,
}

pub struct SchemaStore {
    schemas_dir: Option<PathBuf>,
    registry: RwLock<Arc<CompiledSchemaRegistry>>,
    pub learner: AutoSchemaLearner,
}

impl SchemaStore {
    pub fn load(schemas_dir: Option<PathBuf>) -> Arc<Self> {
        let reg = compile_schema_dir(schemas_dir.as_deref(), 1).unwrap_or_default();
        Arc::new(Self {
            schemas_dir,
            registry: RwLock::new(Arc::new(reg)),
            learner: AutoSchemaLearner::new(),
        })
    }

    pub fn snapshot(&self) -> Arc<CompiledSchemaRegistry> {
        Arc::clone(&self.registry.read())
    }

    pub fn summary(&self) -> SchemaRegistrySummary {
        let reg = self.snapshot();
        let ops: usize = reg.endpoints.iter().map(|e| e.operations.len()).sum();
        SchemaRegistrySummary {
            version: reg.version,
            source_dir: reg.source_dir.as_ref().map(|p| p.display().to_string()),
            endpoints_count: reg.endpoints.len(),
            operations_count: ops,
            discovered_endpoints_count: self.learner.discovered_endpoint_count(),
        }
    }

    pub fn reload(&self) -> Result<SchemaRegistrySummary> {
        let next_ver = self.snapshot().version + 1;
        let reg = compile_schema_dir(self.schemas_dir.as_deref(), next_ver)?;
        *self.registry.write() = Arc::new(reg);
        Ok(self.summary())
    }

    /// Load/merge an OpenAPI 3.x JSON spec dynamically at runtime (e.g. via Admin API).
    pub fn load_openapi_json(&self, raw_json: &str) -> Result<SchemaRegistrySummary> {
        let endpoints = parse_openapi_json(raw_json)?;
        let next_ver = self.snapshot().version + 1;
        let reg = CompiledSchemaRegistry {
            version: next_ver,
            source_dir: self.schemas_dir.clone(),
            endpoints,
        };
        *self.registry.write() = Arc::new(reg);
        Ok(self.summary())
    }

    /// Validate a request against explicit OpenAPI specs (when loaded) AND/OR Quorum type-lattice discovery.
    pub fn evaluate_request(
        &self,
        req: &RequestContext,
        extraction: &ExtractionResult,
        prior_clean: bool,
        schema_cfg: &SchemaConfig,
        l2_cfg: &L2AgentConfig,
    ) -> SchemaEvaluation {
        if !schema_cfg.enabled || schema_cfg.mode == SchemaEnforcementMode::Off {
            return SchemaEvaluation::default();
        }

        let reg = self.snapshot();
        let mut eval = SchemaEvaluation::default();

        // A. Explicit OpenAPI 3.x Positive Validation (highest precision, zero FP!)
        if !reg.endpoints.is_empty() {
            let path_segs: Vec<&str> = extraction
                .canonical_path
                .split('/')
                .filter(|s| !s.is_empty())
                .collect();

            if let Some((ep, captured_path_params)) = match_endpoint(&reg.endpoints, &path_segs) {
                eval.matched_spec = true;
                let method_upper = req.method.to_ascii_uppercase();
                if let Some(op) = ep.operations.get(&method_upper) {
                    // 1. Validate captured path params
                    for (pname, pval, pty) in captured_path_params {
                        if let Some(reason) = validate_str_against_type(pval, pty) {
                            push_schema_violation(
                                &mut eval,
                                "SCHEMA-PATH-TYPE",
                                format!("path.{pname}"),
                                pval,
                                format!("OpenAPI path parameter `{pname}` violation: {reason}"),
                                85,
                                schema_cfg.mode,
                            );
                        }
                    }

                    // 2. Validate query parameters
                    let mut seen_query = HashSet::new();
                    for pair in req.query.split('&').filter(|p| !p.is_empty()) {
                        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                        let norm_k = crate::normalize::url_decode_lossy(k, true);
                        let norm_v = crate::normalize::url_decode_lossy(v, true);
                        seen_query.insert(norm_k.clone());

                        if let Some(spec) = op.query_params.get(&norm_k) {
                            if let Some(reason) = validate_str_against_type(&norm_v, &spec.ty) {
                                push_schema_violation(
                                    &mut eval,
                                    "SCHEMA-QUERY-TYPE",
                                    format!("query.{norm_k}"),
                                    &norm_v,
                                    format!(
                                        "OpenAPI query parameter `{norm_k}` violation: {reason}"
                                    ),
                                    85,
                                    schema_cfg.mode,
                                );
                            }
                        } else if schema_cfg.strict_unknown_params {
                            push_schema_violation(
                                &mut eval,
                                "SCHEMA-QUERY-UNKNOWN",
                                format!("query.{norm_k}"),
                                &norm_v,
                                format!(
                                    "Undeclared query parameter `{norm_k}` rejected by strict OpenAPI contract"
                                ),
                                75,
                                schema_cfg.mode,
                            );
                        }
                    }
                    for (qname, qspec) in &op.query_params {
                        if qspec.required && !seen_query.contains(qname) {
                            push_schema_violation(
                                &mut eval,
                                "SCHEMA-QUERY-REQUIRED",
                                format!("query.{qname}"),
                                "",
                                format!("Missing required OpenAPI query parameter `{qname}`"),
                                65,
                                schema_cfg.mode,
                            );
                        }
                    }

                    // 3. Validate JSON request body properties
                    if op.has_body_schema {
                        if let Some(Value::Object(obj)) = &extraction.json_body {
                            for req_key in &op.body_required {
                                if !obj.contains_key(req_key) {
                                    push_schema_violation(
                                        &mut eval,
                                        "SCHEMA-BODY-REQUIRED",
                                        format!("json.{req_key}"),
                                        "",
                                        format!(
                                            "Missing required OpenAPI JSON field `{req_key}`"
                                        ),
                                        65,
                                        schema_cfg.mode,
                                    );
                                }
                            }
                            for (bk, bv) in obj {
                                if let Some(pspec) = op.body_props.get(bk) {
                                    if let Some(reason) = validate_json_value(bv, &pspec.ty) {
                                        push_schema_violation(
                                            &mut eval,
                                            "SCHEMA-BODY-TYPE",
                                            format!("json.{bk}"),
                                            &bv.to_string(),
                                            format!(
                                                "OpenAPI JSON property `{bk}` violation: {reason}"
                                            ),
                                            85,
                                            schema_cfg.mode,
                                        );
                                    }
                                } else if !op.allow_additional_body_props
                                    || schema_cfg.strict_unknown_params
                                {
                                    push_schema_violation(
                                        &mut eval,
                                        "SCHEMA-BODY-EXTRA-PROP",
                                        format!("json.{bk}"),
                                        &bv.to_string(),
                                        format!(
                                            "Undeclared JSON field `{bk}` forbidden by OpenAPI schema"
                                        ),
                                        75,
                                        schema_cfg.mode,
                                    );
                                }
                            }
                        }
                    }
                } else {
                    push_schema_violation(
                        &mut eval,
                        "SCHEMA-METHOD-NOT-ALLOWED",
                        "http.method".into(),
                        &method_upper,
                        format!(
                            "HTTP method `{method_upper}` is not declared for `{}` in OpenAPI schema",
                            ep.raw_path
                        ),
                        80,
                        schema_cfg.mode,
                    );
                }
            } else if schema_cfg.block_undocumented_paths {
                push_schema_violation(
                    &mut eval,
                    "SCHEMA-SHADOW-API",
                    "uri.path".into(),
                    &extraction.canonical_path,
                    format!(
                        "Undocumented Shadow API endpoint `{}` is not registered in OpenAPI schema",
                        extraction.canonical_path
                    ),
                    80,
                    schema_cfg.mode,
                );
            }
        }

        // B. Automatic Quorum Type-Lattice Schema Learner (works even without OpenAPI specs!)
        if schema_cfg.auto_discovery && prior_clean && eval.findings.is_empty() {
            if let Some(auto_findings) =
                self.learner
                    .observe_and_check(req, extraction, l2_cfg, schema_cfg.mode)
            {
                for f in auto_findings {
                    eval.violation_count += 1;
                    eval.max_violation_score = eval.max_violation_score.max(f.score);
                    eval.findings.push(f);
                }
            }
        }

        eval
    }
}

fn push_schema_violation(
    eval: &mut SchemaEvaluation,
    rule_id: &str,
    location: String,
    sample: &str,
    explanation: String,
    base_score: u32,
    mode: SchemaEnforcementMode,
) {
    let score = match mode {
        SchemaEnforcementMode::Enforce => base_score,
        SchemaEnforcementMode::Shadow => (base_score / 2).min(45),
        SchemaEnforcementMode::Off => 0,
    };
    if mode == SchemaEnforcementMode::Enforce && score >= 60 {
        eval.hard_block = true;
    }
    eval.violation_count += 1;
    eval.max_violation_score = eval.max_violation_score.max(score);
    eval.findings.push(Finding {
        layer: Layer::L1WebSemantic,
        category: "schema_violation".into(),
        rule_id: rule_id.into(),
        severity: if score >= 80 {
            Severity::High
        } else {
            Severity::Medium
        },
        score,
        location,
        matched_sample: truncate(sample, 100),
        explanation,
        token_trace: Some(format!("schema_mode={mode:?}")),
    });
}

fn match_endpoint<'a>(
    endpoints: &'a [EndpointSpec],
    path_segs: &[&'a str],
) -> Option<(&'a EndpointSpec, Vec<(&'a str, &'a str, &'a ParamTypeSpec)>)> {
    let mut best: Option<(&'a EndpointSpec, usize, Vec<(&'a str, &'a str, &'a ParamTypeSpec)>)> =
        None;
    for ep in endpoints {
        if ep.segments.len() != path_segs.len() {
            continue;
        }
        let mut literals = 0usize;
        let mut captured = Vec::new();
        let mut matched = true;
        for (spec_seg, actual) in ep.segments.iter().zip(path_segs.iter()) {
            match spec_seg {
                PathSeg::Literal(lit) => {
                    if lit == actual {
                        literals += 1;
                    } else {
                        matched = false;
                        break;
                    }
                }
                PathSeg::Param { name, ty } => {
                    captured.push((name.as_str(), *actual, ty));
                }
            }
        }
        if matched {
            if best
                .as_ref()
                .map(|(_, best_lit, _)| literals > *best_lit)
                .unwrap_or(true)
            {
                best = Some((ep, literals, captured));
            }
        }
    }
    best.map(|(ep, _, cap)| (ep, cap))
}

fn validate_str_against_type(val: &str, ty: &ParamTypeSpec) -> Option<String> {
    match ty {
        ParamTypeSpec::Integer { min, max } => {
            let Ok(n) = val.parse::<i64>() else {
                return Some(format!("expected integer, got `{}`", truncate(val, 32)));
            };
            if let Some(lo) = min {
                if n < *lo {
                    return Some(format!("integer {n} < minimum {lo}"));
                }
            }
            if let Some(hi) = max {
                if n > *hi {
                    return Some(format!("integer {n} > maximum {hi}"));
                }
            }
            None
        }
        ParamTypeSpec::Number { min, max } => {
            let Ok(n) = val.parse::<f64>() else {
                return Some(format!("expected number, got `{}`", truncate(val, 32)));
            };
            if !n.is_finite() {
                return Some("non-finite floating point number".into());
            }
            if let Some(lo) = min {
                if n < *lo {
                    return Some(format!("number {n} < minimum {lo}"));
                }
            }
            if let Some(hi) = max {
                if n > *hi {
                    return Some(format!("number {n} > maximum {hi}"));
                }
            }
            None
        }
        ParamTypeSpec::Boolean => {
            if matches!(val, "true" | "false" | "1" | "0") {
                None
            } else {
                Some(format!("expected boolean, got `{}`", truncate(val, 24)))
            }
        }
        ParamTypeSpec::Uuid => {
            if is_uuid(val) {
                None
            } else {
                Some(format!("expected UUID format, got `{}`", truncate(val, 40)))
            }
        }
        ParamTypeSpec::Email => {
            if is_email(val) {
                None
            } else {
                Some(format!("expected email format, got `{}`", truncate(val, 40)))
            }
        }
        ParamTypeSpec::DateTime => {
            if is_iso_date(val) {
                None
            } else {
                Some(format!(
                    "expected ISO date/datetime, got `{}`",
                    truncate(val, 40)
                ))
            }
        }
        ParamTypeSpec::Enum(allowed) => {
            if allowed.iter().any(|a| a == val) {
                None
            } else {
                Some(format!(
                    "value `{}` not in allowed enum {:?}",
                    truncate(val, 32),
                    allowed
                ))
            }
        }
        ParamTypeSpec::String {
            min_len,
            max_len,
            pattern,
        } => {
            let char_len = val.chars().count();
            if let Some(lo) = min_len {
                if char_len < *lo {
                    return Some(format!("string length {char_len} < minLength {lo}"));
                }
            }
            if let Some(hi) = max_len {
                if char_len > *hi {
                    return Some(format!("string length {char_len} > maxLength {hi}"));
                }
            }
            if let Some(re) = pattern {
                if !re.is_match(val) {
                    return Some(format!("value does not match OpenAPI pattern `{}`", re.as_str()));
                }
            }
            None
        }
        ParamTypeSpec::Array | ParamTypeSpec::Object | ParamTypeSpec::Any => None,
    }
}

fn validate_json_value(v: &Value, ty: &ParamTypeSpec) -> Option<String> {
    match (v, ty) {
        (Value::Number(n), ParamTypeSpec::Integer { min, max }) => {
            let Some(iv) = n.as_i64() else {
                return Some(format!("expected JSON integer, got `{n}`"));
            };
            if let Some(lo) = min {
                if iv < *lo {
                    return Some(format!("integer {iv} < minimum {lo}"));
                }
            }
            if let Some(hi) = max {
                if iv > *hi {
                    return Some(format!("integer {iv} > maximum {hi}"));
                }
            }
            None
        }
        (_, ParamTypeSpec::Integer { .. }) => {
            Some(format!("expected JSON integer, got `{}`", truncate(&v.to_string(), 32)))
        }
        (Value::Number(n), ParamTypeSpec::Number { min, max }) => {
            let Some(fv) = n.as_f64() else {
                return Some("invalid JSON number".into());
            };
            if let Some(lo) = min {
                if fv < *lo {
                    return Some(format!("number {fv} < minimum {lo}"));
                }
            }
            if let Some(hi) = max {
                if fv > *hi {
                    return Some(format!("number {fv} > maximum {hi}"));
                }
            }
            None
        }
        (_, ParamTypeSpec::Number { .. }) => Some("expected JSON number".into()),
        (Value::Bool(_), ParamTypeSpec::Boolean) => None,
        (_, ParamTypeSpec::Boolean) => Some("expected JSON boolean".into()),
        (Value::Array(_), ParamTypeSpec::Array) => None,
        (_, ParamTypeSpec::Array) => Some("expected JSON array".into()),
        (Value::Object(_), ParamTypeSpec::Object) => None,
        (_, ParamTypeSpec::Object) => Some("expected JSON object".into()),
        (Value::String(s), _) => validate_str_against_type(s, ty),
        (_, ParamTypeSpec::Any) => None,
        _ => Some(format!(
            "JSON value `{}` violates OpenAPI property type",
            truncate(&v.to_string(), 32)
        )),
    }
}

fn compile_schema_dir(dir: Option<&Path>, version: u64) -> Result<CompiledSchemaRegistry> {
    let mut endpoints = Vec::new();
    if let Some(d) = dir {
        if d.is_dir() {
            if let Ok(entries) = std::fs::read_dir(d) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("json") {
                        if let Ok(raw) = std::fs::read_to_string(&p) {
                            if let Ok(eps) = parse_openapi_json(&raw) {
                                endpoints.extend(eps);
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(CompiledSchemaRegistry {
        version,
        source_dir: dir.map(|p| p.to_path_buf()),
        endpoints,
    })
}

/// Parse an OpenAPI 3.0 / 3.1 JSON document into compiled `EndpointSpec`s.
pub fn parse_openapi_json(raw: &str) -> Result<Vec<EndpointSpec>> {
    let root: Value = serde_json::from_str(raw)?;
    let paths = root
        .get("paths")
        .and_then(|v| v.as_object())
        .ok_or_else(|| anyhow!("OpenAPI JSON missing top-level `paths` object"))?;

    let mut endpoints = Vec::new();

    for (raw_path, path_item) in paths {
        let Some(item_obj) = path_item.as_object() else {
            continue;
        };
        let mut path_param_types: HashMap<String, ParamTypeSpec> = HashMap::new();
        let mut operations: HashMap<String, OperationSpec> = HashMap::new();

        // Path-level shared parameters
        let shared_params = item_obj
            .get("parameters")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        for method_key in ["get", "post", "put", "patch", "delete", "head", "options"] {
            let Some(op_obj) = item_obj.get(method_key).and_then(|v| v.as_object()) else {
                continue;
            };
            let mut query_params = HashMap::new();
            let mut header_params = HashMap::new();

            let mut all_params = shared_params.clone();
            if let Some(op_params) = op_obj.get("parameters").and_then(|v| v.as_array()) {
                all_params.extend(op_params.iter().cloned());
            }

            for p in &all_params {
                let Some(name) = p.get("name").and_then(|v| v.as_str()) else {
                    continue;
                };
                let loc = p.get("in").and_then(|v| v.as_str()).unwrap_or("query");
                let required = p.get("required").and_then(|v| v.as_bool()).unwrap_or(false);
                let ty = parse_schema_type(p.get("schema"));
                match loc {
                    "path" => {
                        path_param_types.insert(name.to_string(), ty);
                    }
                    "query" => {
                        query_params.insert(
                            name.to_string(),
                            ParamSpec {
                                name: name.to_string(),
                                required,
                                ty,
                            },
                        );
                    }
                    "header" => {
                        header_params.insert(
                            name.to_ascii_lowercase(),
                            ParamSpec {
                                name: name.to_ascii_lowercase(),
                                required,
                                ty,
                            },
                        );
                    }
                    _ => {}
                }
            }

            let mut body_props = HashMap::new();
            let mut body_required = Vec::new();
            let mut allow_additional_body_props = true;
            let mut has_body_schema = false;

            if let Some(schema_obj) = op_obj
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
                .and_then(|j| j.get("schema"))
                .and_then(|s| s.as_object())
            {
                has_body_schema = true;
                if let Some(ap) = schema_obj.get("additionalProperties").and_then(|v| v.as_bool()) {
                    allow_additional_body_props = ap;
                }
                if let Some(req_arr) = schema_obj.get("required").and_then(|v| v.as_array()) {
                    for r in req_arr {
                        if let Some(s) = r.as_str() {
                            body_required.push(s.to_string());
                        }
                    }
                }
                if let Some(props) = schema_obj.get("properties").and_then(|v| v.as_object()) {
                    for (pk, pv) in props {
                        body_props.insert(
                            pk.clone(),
                            ParamSpec {
                                name: pk.clone(),
                                required: body_required.contains(pk),
                                ty: parse_schema_type(Some(pv)),
                            },
                        );
                    }
                }
            }

            operations.insert(
                method_key.to_ascii_uppercase(),
                OperationSpec {
                    method: method_key.to_ascii_uppercase(),
                    query_params,
                    header_params,
                    body_props,
                    body_required,
                    allow_additional_body_props,
                    has_body_schema,
                },
            );
        }

        let segments: Vec<PathSeg> = raw_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|seg| {
                if seg.starts_with('{') && seg.ends_with('}') && seg.len() > 2 {
                    let pname = seg[1..seg.len() - 1].to_string();
                    let ty = path_param_types
                        .get(&pname)
                        .cloned()
                        .unwrap_or(ParamTypeSpec::Any);
                    PathSeg::Param { name: pname, ty }
                } else {
                    PathSeg::Literal(seg.to_string())
                }
            })
            .collect();

        if !operations.is_empty() {
            endpoints.push(EndpointSpec {
                raw_path: raw_path.clone(),
                segments,
                operations,
            });
        }
    }

    Ok(endpoints)
}

fn parse_schema_type(schema_opt: Option<&Value>) -> ParamTypeSpec {
    let Some(s) = schema_opt.and_then(|v| v.as_object()) else {
        return ParamTypeSpec::Any;
    };
    if let Some(enum_arr) = s.get("enum").and_then(|v| v.as_array()) {
        let vals: Vec<String> = enum_arr
            .iter()
            .filter_map(|v| {
                v.as_str()
                    .map(|st| st.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
            })
            .collect();
        if !vals.is_empty() {
            return ParamTypeSpec::Enum(vals);
        }
    }
    let ty = s.get("type").and_then(|v| v.as_str()).unwrap_or("string");
    let fmt = s.get("format").and_then(|v| v.as_str()).unwrap_or("");
    match ty {
        "integer" => ParamTypeSpec::Integer {
            min: s.get("minimum").and_then(|v| v.as_i64()),
            max: s.get("maximum").and_then(|v| v.as_i64()),
        },
        "number" => ParamTypeSpec::Number {
            min: s.get("minimum").and_then(|v| v.as_f64()),
            max: s.get("maximum").and_then(|v| v.as_f64()),
        },
        "boolean" => ParamTypeSpec::Boolean,
        "array" => ParamTypeSpec::Array,
        "object" => ParamTypeSpec::Object,
        "string" => match fmt {
            "uuid" => ParamTypeSpec::Uuid,
            "email" => ParamTypeSpec::Email,
            "date" | "date-time" => ParamTypeSpec::DateTime,
            _ => ParamTypeSpec::String {
                min_len: s.get("minLength").and_then(|v| v.as_u64()).map(|n| n as usize),
                max_len: s.get("maxLength").and_then(|v| v.as_u64()).map(|n| n as usize),
                pattern: s
                    .get("pattern")
                    .and_then(|v| v.as_str())
                    .and_then(|p| Regex::new(p).ok()),
            },
        },
        _ => ParamTypeSpec::Any,
    }
}

// ---------------------------------------------------------------------------
// 2. Automatic Quorum Type-Lattice Schema Discovery & OpenAPI Exporter
// ---------------------------------------------------------------------------

/// Formal semantic type lattice (widens monotonically on benign evolution -> zero FP!).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatticeType {
    Bottom,
    Bool,
    DigitsInt,
    FloatNum,
    Uuid,
    HexId,
    IsoDate,
    Email,
    AlnumSlug,
    Url,
    PlainText,
    RichOrCode,
}

impl LatticeType {
    pub fn infer(s: &str) -> Self {
        if s.is_empty() {
            return LatticeType::Bottom;
        }
        if matches!(s, "true" | "false") {
            return LatticeType::Bool;
        }
        if s.len() <= 20
            && (s.bytes().all(|b| b.is_ascii_digit())
                || (s.starts_with('-') && s.len() > 1 && s[1..].bytes().all(|b| b.is_ascii_digit())))
        {
            return LatticeType::DigitsInt;
        }
        if s.len() <= 24 && s.parse::<f64>().map(|v| v.is_finite()).unwrap_or(false) {
            return LatticeType::FloatNum;
        }
        if is_uuid(s) {
            return LatticeType::Uuid;
        }
        if (s.len() == 24 || s.len() == 32 || s.len() == 40 || s.len() == 64)
            && s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return LatticeType::HexId;
        }
        if is_iso_date(s) {
            return LatticeType::IsoDate;
        }
        if is_email(s) {
            return LatticeType::Email;
        }
        if s.starts_with("http://") || s.starts_with("https://") {
            return LatticeType::Url;
        }
        if s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return LatticeType::AlnumSlug;
        }
        if has_injection_metachars(s) {
            LatticeType::RichOrCode
        } else {
            LatticeType::PlainText
        }
    }

    /// Least Upper Bound (join) on the type lattice.
    pub fn join(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        if self == LatticeType::Bottom {
            return other;
        }
        if other == LatticeType::Bottom {
            return self;
        }
        match (self, other) {
            (LatticeType::DigitsInt, LatticeType::FloatNum)
            | (LatticeType::FloatNum, LatticeType::DigitsInt) => LatticeType::FloatNum,
            (LatticeType::DigitsInt | LatticeType::Bool | LatticeType::HexId | LatticeType::Uuid, LatticeType::AlnumSlug)
            | (LatticeType::AlnumSlug, LatticeType::DigitsInt | LatticeType::Bool | LatticeType::HexId | LatticeType::Uuid) => {
                LatticeType::AlnumSlug
            }
            (LatticeType::RichOrCode, _) | (_, LatticeType::RichOrCode) => LatticeType::RichOrCode,
            _ => LatticeType::PlainText,
        }
    }

    pub fn is_strict_typed(self) -> bool {
        matches!(
            self,
            LatticeType::Bool
                | LatticeType::DigitsInt
                | LatticeType::FloatNum
                | LatticeType::Uuid
                | LatticeType::HexId
                | LatticeType::IsoDate
                | LatticeType::Email
                | LatticeType::AlnumSlug
        )
    }

    fn to_openapi_schema(self, max_len: usize, enum_vals: &HashSet<String>) -> Value {
        if self == LatticeType::AlnumSlug && !enum_vals.is_empty() && enum_vals.len() <= 8 {
            let mut sorted: Vec<&String> = enum_vals.iter().collect();
            sorted.sort();
            return json!({ "type": "string", "enum": sorted });
        }
        match self {
            LatticeType::Bool => json!({ "type": "boolean" }),
            LatticeType::DigitsInt => json!({ "type": "integer" }),
            LatticeType::FloatNum => json!({ "type": "number" }),
            LatticeType::Uuid => json!({ "type": "string", "format": "uuid" }),
            LatticeType::Email => json!({ "type": "string", "format": "email" }),
            LatticeType::IsoDate => json!({ "type": "string", "format": "date-time" }),
            LatticeType::HexId => json!({ "type": "string", "pattern": "^[0-9a-fA-F]+$", "maxLength": max_len.max(64) }),
            LatticeType::AlnumSlug => json!({ "type": "string", "pattern": "^[A-Za-z0-9_.-]+$", "maxLength": max_len.saturating_mul(2).max(64) }),
            LatticeType::Url => json!({ "type": "string", "format": "uri", "maxLength": max_len.saturating_mul(2).max(256) }),
            _ => json!({ "type": "string", "maxLength": max_len.saturating_mul(2).max(256) }),
        }
    }
}

#[derive(Debug, Clone)]
struct LearnedParam {
    samples: u64,
    max_len: usize,
    lattice_type: LatticeType,
    distinct_clients: HashSet<u64>,
    distinct_vals: HashSet<String>,
}

#[derive(Debug, Clone)]
struct LearnedEndpoint {
    methods: HashSet<String>,
    query_params: HashMap<String, LearnedParam>,
    json_params: HashMap<String, LearnedParam>,
}

pub struct AutoSchemaLearner {
    endpoints: DashMap<String, LearnedEndpoint>,
}

impl Default for AutoSchemaLearner {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoSchemaLearner {
    pub fn new() -> Self {
        Self {
            endpoints: DashMap::new(),
        }
    }

    pub fn discovered_endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    /// Observe clean traffic into the Quorum type lattice, and emit an anomaly ONLY when a
    /// Quorum-hardened strict type receives unexpected injection metacharacters (zero FP on benign widening!).
    pub fn observe_and_check(
        &self,
        req: &RequestContext,
        extraction: &ExtractionResult,
        l2_cfg: &L2AgentConfig,
        mode: SchemaEnforcementMode,
    ) -> Option<Vec<Finding>> {
        if self.endpoints.len() >= 2048 && !self.endpoints.contains_key(&extraction.route_template) {
            return None;
        }
        let client_hash = xxh3_64(req.client_ip.as_bytes());
        let mut ep = match self.endpoints.get_mut(&extraction.route_template) {
            Some(existing) => existing,
            None => self
                .endpoints
                .entry(extraction.route_template.clone())
                .or_insert_with(|| LearnedEndpoint {
                    methods: HashSet::new(),
                    query_params: HashMap::new(),
                    json_params: HashMap::new(),
                }),
        };
        if !ep.methods.contains(req.method.as_str()) {
            let mu = req.method.to_ascii_uppercase();
            if !ep.methods.contains(&mu) {
                ep.methods.insert(mu);
            }
        }

        let mut findings = Vec::new();
        for field in &extraction.fields {
            let (is_json, name) = match field.kind {
                FieldKind::QueryVal => (false, field.location.strip_prefix("query.").unwrap_or(&field.location)),
                FieldKind::JsonField => (true, field.location.strip_prefix("json.").unwrap_or(&field.location)),
                _ => continue,
            };
            if name.is_empty() || name.len() > 64 {
                continue;
            }
            let val = &field.value.normalized;
            let inferred = LatticeType::infer(val);
            let map = if is_json {
                &mut ep.json_params
            } else {
                &mut ep.query_params
            };

            if let Some(existing) = map.get_mut(name) {
                let quorum_met = existing.samples >= l2_cfg.profiler_min_samples
                    && existing.distinct_clients.len() >= l2_cfg.profiler_quorum_clients.max(1);
                if quorum_met
                    && existing.lattice_type.is_strict_typed()
                    && inferred == LatticeType::RichOrCode
                    && val.len() > existing.max_len.saturating_mul(2).saturating_add(12)
                {
                    let score = match mode {
                        SchemaEnforcementMode::Enforce => l2_cfg.profiler_anomaly_score,
                        SchemaEnforcementMode::Shadow => 35,
                        SchemaEnforcementMode::Off => 0,
                    };
                    findings.push(Finding {
                        layer: Layer::L2AntiAgent,
                        category: "schema_type_anomaly".into(),
                        rule_id: "SCHEMA-AUTO-LATTICE".into(),
                        severity: if score >= 60 { Severity::High } else { Severity::Medium },
                        score,
                        location: field.location.clone(),
                        matched_sample: truncate(val, 100),
                        explanation: format!(
                            "Auto-learned Quorum type-lattice violation on `{}`: expected {:?} (from {} samples / {} clients), received metacharacter payload",
                            field.location,
                            existing.lattice_type,
                            existing.samples,
                            existing.distinct_clients.len()
                        ),
                        token_trace: Some(format!(
                            "learned_type={:?} samples={} clients={}",
                            existing.lattice_type,
                            existing.samples,
                            existing.distinct_clients.len()
                        )),
                    });
                    continue;
                }
                // Single-lookup in-place benign observation
                existing.samples = existing.samples.saturating_add(1);
                existing.max_len = existing.max_len.max(val.len());
                existing.lattice_type = existing.lattice_type.join(inferred);
                if existing.distinct_clients.len() < 32 {
                    existing.distinct_clients.insert(client_hash);
                }
                if existing.distinct_vals.len() <= 10
                    && val.len() <= 32
                    && !existing.distinct_vals.contains(val.as_str())
                {
                    existing.distinct_vals.insert(val.clone());
                }
                continue;
            }

            // Benign observation -> monotonically join into type lattice!
            if map.len() < 64 {
                let mut distinct_clients = HashSet::with_capacity(8);
                distinct_clients.insert(client_hash);
                let mut distinct_vals = HashSet::with_capacity(8);
                if val.len() <= 32 {
                    distinct_vals.insert(val.clone());
                }
                map.insert(
                    name.to_string(),
                    LearnedParam {
                        samples: 1,
                        max_len: val.len(),
                        lattice_type: inferred,
                        distinct_clients,
                        distinct_vals,
                    },
                );
            }
        }

        if findings.is_empty() {
            None
        } else {
            Some(findings)
        }
    }

    /// Export all Quorum-verified endpoints & learned parameter types as a valid OpenAPI 3.0.3 JSON document!
    pub fn export_openapi_json(&self, min_samples: u64, min_clients: usize) -> Value {
        let mut paths_map = Map::new();

        let mut sorted_keys: Vec<String> = self.endpoints.iter().map(|e| e.key().clone()).collect();
        sorted_keys.sort();

        for route in sorted_keys {
            let Some(ep) = self.endpoints.get(&route) else {
                continue;
            };
            // Convert `{num}` -> `{id}`, `{uuid}` -> `{uuid}`, `{hex}` -> `{hex}`
            let mut param_counter = 0usize;
            let mut path_params = Vec::new();
            let mut oa_segs = Vec::new();
            for seg in route.split('/').filter(|s| !s.is_empty()) {
                match seg {
                    "{num}" => {
                        param_counter += 1;
                        let pname = format!("id{param_counter}");
                        oa_segs.push(format!("{{{pname}}}"));
                        path_params.push(json!({
                            "name": pname,
                            "in": "path",
                            "required": true,
                            "schema": { "type": "integer" }
                        }));
                    }
                    "{uuid}" => {
                        param_counter += 1;
                        let pname = format!("uuid{param_counter}");
                        oa_segs.push(format!("{{{pname}}}"));
                        path_params.push(json!({
                            "name": pname,
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string", "format": "uuid" }
                        }));
                    }
                    "{hex}" => {
                        param_counter += 1;
                        let pname = format!("hex{param_counter}");
                        oa_segs.push(format!("{{{pname}}}"));
                        path_params.push(json!({
                            "name": pname,
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string", "pattern": "^[0-9a-fA-F]+$" }
                        }));
                    }
                    lit => oa_segs.push(lit.to_string()),
                }
            }
            let oa_path = if oa_segs.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", oa_segs.join("/"))
            };

            let mut query_param_specs = path_params;
            let sorted_q: BTreeMap<_, _> = ep.query_params.iter().collect();
            for (qname, qp) in sorted_q {
                if qp.samples >= min_samples && qp.distinct_clients.len() >= min_clients {
                    query_param_specs.push(json!({
                        "name": qname,
                        "in": "query",
                        "required": false,
                        "schema": qp.lattice_type.to_openapi_schema(qp.max_len, &qp.distinct_vals)
                    }));
                }
            }

            let mut json_props = Map::new();
            let sorted_j: BTreeMap<_, _> = ep.json_params.iter().collect();
            for (jname, jp) in sorted_j {
                if jp.samples >= min_samples && jp.distinct_clients.len() >= min_clients {
                    json_props.insert(
                        jname.clone(),
                        jp.lattice_type.to_openapi_schema(jp.max_len, &jp.distinct_vals),
                    );
                }
            }

            let mut path_item = Map::new();
            let mut methods: Vec<String> = ep.methods.iter().cloned().collect();
            methods.sort();
            for m in methods {
                let mut op = Map::new();
                op.insert("summary".into(), json!(format!("Auto-discovered {m} {oa_path}")));
                if !query_param_specs.is_empty() {
                    op.insert("parameters".into(), Value::Array(query_param_specs.clone()));
                }
                if !json_props.is_empty() && matches!(m.as_str(), "POST" | "PUT" | "PATCH") {
                    op.insert(
                        "requestBody".into(),
                        json!({
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": Value::Object(json_props.clone())
                                    }
                                }
                            }
                        }),
                    );
                }
                op.insert("responses".into(), json!({ "200": { "description": "OK" } }));
                path_item.insert(m.to_ascii_lowercase(), Value::Object(op));
            }
            paths_map.insert(oa_path, Value::Object(path_item));
        }

        json!({
            "openapi": "3.0.3",
            "info": {
                "title": "NanoWAF Auto-Discovered API Schema",
                "version": "1.0.0"
            },
            "paths": Value::Object(paths_map)
        })
    }
}

fn has_injection_metachars(s: &str) -> bool {
    s.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'<' | b'>' | b';' | b'|' | b'$' | b'`' | b'{' | b'}' | b'(' | b')' | b'\\'
        )
    })
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.as_bytes()[8] == b'-'
        && s.as_bytes()[13] == b'-'
        && s.as_bytes()[18] == b'-'
        && s.as_bytes()[23] == b'-'
        && s.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

fn is_email(s: &str) -> bool {
    if s.len() < 5 || s.len() > 254 || s.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !has_injection_metachars(s)
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b.len() <= 32
        && b[0..4].iter().all(|c| c.is_ascii_digit())
        && b[4] == b'-'
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[7] == b'-'
        && b[8..10].iter().all(|c| c.is_ascii_digit())
        && !has_injection_metachars(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::extract_fields;

    fn mk_req(ip: &str, method: &str, path: &str, query: &str, body: &str) -> RequestContext {
        let mut hmap = HashMap::new();
        let mut hvec = Vec::new();
        if !body.is_empty() {
            hmap.insert("content-type".into(), "application/json".into());
            hvec.push(("content-type".into(), "application/json".into()));
        }
        RequestContext {
            request_id: "t".into(),
            client_ip: ip.into(),
            method: method.into(),
            raw_uri: if query.is_empty() { path.into() } else { format!("{path}?{query}") },
            path: path.into(),
            query: query.into(),
            version: "HTTP/1.1".into(),
            headers: hvec,
            header_map: hmap,
            body: body.as_bytes().to_vec(),
            route_name: "default".into(),
            upstream: "http://127.0.0.1:3000".into(),
            ja4: None,
        }
    }

    #[test]
    fn test_openapi_positive_enforcement_and_zero_fp() {
        let store = SchemaStore::load(None);
        let spec = r#"{
            "openapi": "3.0.3",
            "paths": {
                "/api/v1/users/{id}": {
                    "get": {
                        "parameters": [
                            {"name": "id", "in": "path", "required": true, "schema": {"type": "integer", "minimum": 1}},
                            {"name": "role", "in": "query", "schema": {"type": "string", "enum": ["admin", "member"]}}
                        ]
                    },
                    "post": {
                        "parameters": [
                            {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "required": ["email"],
                                        "properties": {
                                            "email": {"type": "string", "format": "email"},
                                            "age": {"type": "integer", "minimum": 0, "maximum": 150}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }"#;
        store.load_openapi_json(spec).unwrap();

        let cfg = SchemaConfig {
            enabled: true,
            mode: SchemaEnforcementMode::Enforce,
            block_undocumented_paths: true,
            strict_unknown_params: true,
            ..Default::default()
        };
        let l2 = L2AgentConfig::default();

        // Valid GET -> 0 violations
        let ok_get = mk_req("10.0.0.1", "GET", "/api/v1/users/42", "role=member", "");
        let ev_ok = store.evaluate_request(&ok_get, &extract_fields(&ok_get), true, &cfg, &l2);
        assert!(ev_ok.matched_spec && !ev_ok.hard_block && ev_ok.findings.is_empty());

        // Valid POST -> 0 violations
        let ok_post = mk_req("10.0.0.1", "POST", "/api/v1/users/42", "", r#"{"email":"alice@example.com","age":28}"#);
        let ev_ok2 = store.evaluate_request(&ok_post, &extract_fields(&ok_post), true, &cfg, &l2);
        assert!(!ev_ok2.hard_block && ev_ok2.findings.is_empty());

        // Unknown 0-day string injected into integer path param -> hard blocked!
        let bad_path = mk_req("10.0.0.2", "GET", "/api/v1/users/not_an_int_0day", "role=member", "");
        let ev_bad = store.evaluate_request(&bad_path, &extract_fields(&bad_path), true, &cfg, &l2);
        assert!(ev_bad.hard_block && ev_bad.findings.iter().any(|f| f.rule_id == "SCHEMA-PATH-TYPE"));

        // Invalid enum value -> hard blocked!
        let bad_enum = mk_req("10.0.0.2", "GET", "/api/v1/users/42", "role=superroot", "");
        let ev_enum = store.evaluate_request(&bad_enum, &extract_fields(&bad_enum), true, &cfg, &l2);
        assert!(ev_enum.hard_block);

        // Undocumented Shadow API endpoint -> blocked!
        let shadow = mk_req("10.0.0.2", "GET", "/api/v1/secret_debug", "", "");
        let ev_sh = store.evaluate_request(&shadow, &extract_fields(&shadow), true, &cfg, &l2);
        assert!(ev_sh.hard_block && ev_sh.findings.iter().any(|f| f.rule_id == "SCHEMA-SHADOW-API"));
    }

    #[test]
    fn test_type_lattice_quorum_export_and_benign_widening() {
        let store = SchemaStore::load(None);
        let cfg = SchemaConfig {
            enabled: true,
            mode: SchemaEnforcementMode::Enforce,
            auto_discovery: true,
            ..Default::default()
        };
        let l2 = L2AgentConfig::default();

        // Warm up with 36 clean integer requests from 4 distinct clients
        for i in 1..=36 {
            let ip = format!("10.0.1.{}", (i % 4) + 1);
            let r = mk_req(&ip, "GET", &format!("/api/orders/{i}"), &format!("page={i}"), "");
            let ev = store.evaluate_request(&r, &extract_fields(&r), true, &cfg, &l2);
            assert!(ev.findings.is_empty());
        }

        // Benign plain text evolution without metachars MUST NOT false positive (graceful lattice widening!)
        let benign_widen = mk_req("10.0.1.9", "GET", "/api/orders/99", "page=nextpage", "");
        let ev_w = store.evaluate_request(&benign_widen, &extract_fields(&benign_widen), true, &cfg, &l2);
        assert!(ev_w.findings.is_empty(), "Benign widening must not FP!");

        // Metacharacter 0-day injection into hardened strict type -> caught!
        let zero_day = mk_req("10.0.1.10", "GET", "/api/orders/99", "page=0day_payload_{{{;;;$$$'''\"\"\"}}}", "");
        let ev_zd = store.evaluate_request(&zero_day, &extract_fields(&zero_day), true, &cfg, &l2);
        assert!(ev_zd.findings.iter().any(|f| f.rule_id == "SCHEMA-AUTO-LATTICE"));

        // Export valid OpenAPI 3.0.3 JSON
        let exported = store.learner.export_openapi_json(10, 3);
        assert_eq!(exported["openapi"], "3.0.3");
        assert!(exported["paths"].get("/api/orders/{id1}").is_some());
    }
}
