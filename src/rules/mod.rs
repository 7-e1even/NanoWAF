use crate::deception::{CompiledDeceptionPack, HoneypotPackFile, LureDef, TrapDef};
use crate::normalize::{truncate, ExtractionResult};
use crate::types::{Action, Finding, Layer, RequestContext, Severity};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::Result;
use parking_lot::RwLock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{info, warn};

const DEFAULT_WEB_PATCHES_TOML: &str = include_str!("../../rules/web_patches.toml");
const DEFAULT_AGENT_SIGNATURES_TOML: &str = include_str!("../../rules/agent_signatures.toml");
const DEFAULT_HONEYPOTS_TOML: &str = include_str!("../../rules/honeypots.toml");
const DEFAULT_DICTIONARIES_TOML: &str = include_str!("../../rules/dictionaries.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleCondition {
    /// uri | path | query | headers | header | cookie | body | fields | method | filename
    pub target: String,
    #[serde(default)]
    pub header_name: Option<String>,
    /// contains | exact | prefix | regex
    pub match_type: String,
    pub pattern: String,
    #[serde(default)]
    pub negate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_cat")]
    pub category: String,
    #[serde(default = "default_sev")]
    pub severity: Severity,
    #[serde(default = "default_score")]
    pub score: u32,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "all" | "any"
    #[serde(default = "default_logic")]
    pub match_logic: String,
    pub conditions: Vec<RuleCondition>,
}

fn default_cat() -> String {
    "virtual_patch".into()
}
fn default_sev() -> Severity {
    Severity::High
}
fn default_score() -> u32 {
    85
}
fn default_action() -> String {
    "block".into()
}
fn default_true() -> bool {
    true
}
fn default_logic() -> String {
    "all".into()
}

#[derive(Debug, Clone, Deserialize)]
struct WebPatchesFile {
    #[serde(default)]
    rules: Vec<DeclarativeRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUaSigDef {
    pub pattern: String,
    pub score: u32,
    pub label: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AgentSigFile {
    #[serde(default)]
    ua_signatures: Vec<AgentUaSigDef>,
}

pub struct CompiledCondition {
    pub raw: RuleCondition,
    pub regex: Option<Regex>,
    pub pattern_lower: String,
}

pub struct CompiledWebRule {
    pub meta: DeclarativeRule,
    pub conditions: Vec<CompiledCondition>,
}

pub struct CompiledAgentSigs {
    pub ac: AhoCorasick,
    pub defs: Vec<AgentUaSigDef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SemanticDictionaries {
    pub extra_sensitive_files: Vec<String>,
    pub extra_el_gadgets: Vec<String>,
    pub benign_search_hosts: Vec<String>,
}

pub struct CompiledDictionaries {
    pub raw: SemanticDictionaries,
    pub sensitive_ac: Option<AhoCorasick>,
    pub el_gadget_ac: Option<AhoCorasick>,
}

pub struct CompiledRuleBundle {
    pub version: u64,
    pub source_dir: Option<PathBuf>,
    pub web_rules: Vec<CompiledWebRule>,
    pub agent_sigs: CompiledAgentSigs,
    pub deception: CompiledDeceptionPack,
    pub dictionaries: CompiledDictionaries,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleBundleSummary {
    pub version: u64,
    pub source_dir: Option<String>,
    pub web_rules_count: usize,
    pub agent_ua_signatures_count: usize,
    pub honeypot_lures_count: usize,
    pub honeypot_traps_count: usize,
    pub fingerprint_chaos_enabled: bool,
}

/// Lock-free read, atomic hot-reloadable external rule pack store.
pub struct RuleStore {
    rules_dir: Option<PathBuf>,
    current: RwLock<Arc<CompiledRuleBundle>>,
    last_fingerprint: RwLock<u64>,
}

impl RuleStore {
    pub fn load(rules_dir: Option<PathBuf>) -> Result<Arc<Self>> {
        let bundle = compile_bundle(rules_dir.as_deref(), 1)?;
        let fp = rules_dir
            .as_deref()
            .map(dir_mtime_fingerprint)
            .unwrap_or(0);
        Ok(Arc::new(Self {
            rules_dir,
            current: RwLock::new(Arc::new(bundle)),
            last_fingerprint: RwLock::new(fp),
        }))
    }

    pub fn snapshot(&self) -> Arc<CompiledRuleBundle> {
        Arc::clone(&self.current.read())
    }

    pub fn summary(&self) -> RuleBundleSummary {
        let b = self.snapshot();
        RuleBundleSummary {
            version: b.version,
            source_dir: b.source_dir.as_ref().map(|p| p.display().to_string()),
            web_rules_count: b.web_rules.len(),
            agent_ua_signatures_count: b.agent_sigs.defs.len(),
            honeypot_lures_count: b.deception.lures.len(),
            honeypot_traps_count: b.deception.traps.len(),
            fingerprint_chaos_enabled: b.deception.fingerprint.enabled
                && b.deception.fingerprint.chaos_mode,
        }
    }

    pub fn list_web_rules(&self) -> Vec<DeclarativeRule> {
        self.snapshot()
            .web_rules
            .iter()
            .map(|r| r.meta.clone())
            .collect()
    }

    pub fn list_lures(&self) -> Vec<LureDef> {
        self.snapshot().deception.lures.clone()
    }

    pub fn list_traps(&self) -> Vec<TrapDef> {
        self.snapshot()
            .deception
            .traps
            .iter()
            .map(|t| t.raw.clone())
            .collect()
    }

    /// Atomically reload all rule packs from disk (zero request interruption).
    pub fn reload(&self) -> Result<RuleBundleSummary> {
        let next_ver = self.snapshot().version + 1;
        let bundle = compile_bundle(self.rules_dir.as_deref(), next_ver)?;
        *self.current.write() = Arc::new(bundle);
        if let Some(dir) = &self.rules_dir {
            *self.last_fingerprint.write() = dir_mtime_fingerprint(dir);
        }
        Ok(self.summary())
    }

    /// Background watcher: auto-reloads whenever `rules/*.toml` changes on disk.
    pub fn spawn_hot_reload_watcher(self: &Arc<Self>) {
        let Some(dir) = self.rules_dir.clone() else {
            return;
        };
        let store = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let fp = dir_mtime_fingerprint(&dir);
                let prev = *store.last_fingerprint.read();
                if fp != prev && fp != 0 {
                    match store.reload() {
                        Ok(s) => info!(
                            "Hot-reloaded external rules v{} ({} web rules, {} agent sigs, {} lures, {} traps)",
                            s.version,
                            s.web_rules_count,
                            s.agent_ua_signatures_count,
                            s.honeypot_lures_count,
                            s.honeypot_traps_count
                        ),
                        Err(e) => warn!("Rule pack hot-reload failed (keeping previous rules): {e}"),
                    }
                }
            }
        });
    }
}

/// Export built-in default rule packs to a target directory for customization.
pub fn export_default_rules(dest_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dest_dir)?;
    std::fs::write(dest_dir.join("web_patches.toml"), DEFAULT_WEB_PATCHES_TOML)?;
    std::fs::write(
        dest_dir.join("agent_signatures.toml"),
        DEFAULT_AGENT_SIGNATURES_TOML,
    )?;
    std::fs::write(dest_dir.join("honeypots.toml"), DEFAULT_HONEYPOTS_TOML)?;
    std::fs::write(dest_dir.join("dictionaries.toml"), DEFAULT_DICTIONARIES_TOML)?;
    Ok(())
}

fn dir_mtime_fingerprint(dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut acc: u64 = 1469598103934665603;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            let secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            acc = acc.wrapping_mul(1099511628211) ^ secs ^ meta.len();
        }
    }
    acc
}

fn load_or_default(dir: Option<&Path>, filename: &str, fallback: &str) -> String {
    if let Some(d) = dir {
        let p = d.join(filename);
        if let Ok(content) = std::fs::read_to_string(&p) {
            return content;
        }
    }
    fallback.to_string()
}

fn compile_bundle(dir: Option<&Path>, version: u64) -> Result<CompiledRuleBundle> {
    let mut raw_web_rules = Vec::new();
    let main_web = load_or_default(dir, "web_patches.toml", DEFAULT_WEB_PATCHES_TOML);
    let parsed_web: WebPatchesFile = toml::from_str(&main_web)?;
    raw_web_rules.extend(parsed_web.rules);

    if let Some(d) = dir {
        if let Ok(entries) = std::fs::read_dir(d) {
            for entry in entries.flatten() {
                let p = entry.path();
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.ends_with(".toml")
                    && !matches!(
                        name,
                        "web_patches.toml"
                            | "agent_signatures.toml"
                            | "honeypots.toml"
                            | "dictionaries.toml"
                    )
                    && !name.ends_with("_traps.toml")
                {
                    if let Ok(extra) = std::fs::read_to_string(&p) {
                        if let Ok(extra_parsed) = toml::from_str::<WebPatchesFile>(&extra) {
                            raw_web_rules.extend(extra_parsed.rules);
                        }
                    }
                }
            }
        }
    }

    let mut web_rules = Vec::with_capacity(raw_web_rules.len());
    for rule in raw_web_rules {
        if !rule.enabled {
            continue;
        }
        let mut compiled_conds = Vec::with_capacity(rule.conditions.len());
        for cond in &rule.conditions {
            let regex = if cond.match_type == "regex" {
                Some(Regex::new(&cond.pattern)?)
            } else {
                None
            };
            compiled_conds.push(CompiledCondition {
                pattern_lower: cond.pattern.to_ascii_lowercase(),
                raw: cond.clone(),
                regex,
            });
        }
        web_rules.push(CompiledWebRule {
            meta: rule,
            conditions: compiled_conds,
        });
    }

    let raw_agent = load_or_default(dir, "agent_signatures.toml", DEFAULT_AGENT_SIGNATURES_TOML);
    let agent_file: AgentSigFile = toml::from_str(&raw_agent)?;
    let ua_patterns: Vec<&str> = agent_file
        .ua_signatures
        .iter()
        .map(|s| s.pattern.as_str())
        .collect();
    let ua_ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::LeftmostLongest)
        .build(ua_patterns)?;
    let agent_sigs = CompiledAgentSigs {
        ac: ua_ac,
        defs: agent_file.ua_signatures,
    };

    let raw_honeypots = load_or_default(dir, "honeypots.toml", DEFAULT_HONEYPOTS_TOML);
    let mut hp_pack: HoneypotPackFile = toml::from_str(&raw_honeypots)?;

    // Also auto-merge any extra `*_traps.toml` files (e.g. generated by `nanowaf import-yarx`)
    if let Some(d) = dir {
        if let Ok(entries) = std::fs::read_dir(d) {
            let mut extra_paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.ends_with("_traps.toml"))
                        .unwrap_or(false)
                })
                .collect();
            extra_paths.sort();
            for p in extra_paths {
                if let Ok(extra_raw) = std::fs::read_to_string(&p) {
                    if let Ok(extra_hp) = toml::from_str::<HoneypotPackFile>(&extra_raw) {
                        hp_pack.lures.extend(extra_hp.lures);
                        hp_pack.traps.extend(extra_hp.traps);
                    }
                }
            }
        }
    }
    let deception = CompiledDeceptionPack::compile(hp_pack, dir)?;

    let raw_dicts = load_or_default(dir, "dictionaries.toml", DEFAULT_DICTIONARIES_TOML);
    let dict_parsed: SemanticDictionaries = toml::from_str(&raw_dicts).unwrap_or_default();
    let sensitive_ac = if dict_parsed.extra_sensitive_files.is_empty() {
        None
    } else {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(&dict_parsed.extra_sensitive_files)
            .ok()
    };
    let el_gadget_ac = if dict_parsed.extra_el_gadgets.is_empty() {
        None
    } else {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostFirst)
            .build(&dict_parsed.extra_el_gadgets)
            .ok()
    };
    let dictionaries = CompiledDictionaries {
        raw: dict_parsed,
        sensitive_ac,
        el_gadget_ac,
    };

    Ok(CompiledRuleBundle {
        version,
        source_dir: dir.map(|d| d.to_path_buf()),
        web_rules,
        agent_sigs,
        deception,
        dictionaries,
    })
}

pub fn evaluate_web_rules(
    bundle: &CompiledRuleBundle,
    req: &RequestContext,
    extraction: &ExtractionResult,
) -> (bool, Vec<Finding>, Option<Action>) {
    let mut findings = Vec::new();
    let mut forced_action: Option<Action> = None;

    let body_cow = req.body_str();
    let all_headers_joined: String = req
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");

    for rule in &bundle.web_rules {
        if rule.conditions.is_empty() {
            continue;
        }
        let is_any = rule.meta.match_logic.eq_ignore_ascii_case("any");
        let mut matched_sample = String::new();

        let rule_matched = if is_any {
            rule.conditions.iter().any(|c| {
                let (m, sample) = eval_condition(c, req, extraction, &body_cow, &all_headers_joined);
                let final_m = if c.raw.negate { !m } else { m };
                if final_m && matched_sample.is_empty() {
                    matched_sample = sample;
                }
                final_m
            })
        } else {
            rule.conditions.iter().all(|c| {
                let (m, sample) = eval_condition(c, req, extraction, &body_cow, &all_headers_joined);
                let final_m = if c.raw.negate { !m } else { m };
                if final_m && matched_sample.is_empty() {
                    matched_sample = sample;
                }
                final_m
            })
        };

        if rule_matched {
            if rule.meta.action.eq_ignore_ascii_case("allow") {
                return (true, Vec::new(), None);
            }
            let act = match rule.meta.action.to_ascii_lowercase().as_str() {
                "monitor" => Action::Monitor,
                "deceive" => Action::Deceive,
                _ => Action::Block,
            };
            if act != Action::Monitor {
                forced_action = Some(act);
            }
            findings.push(Finding {
                layer: Layer::L1WebSemantic,
                category: rule.meta.category.clone(),
                rule_id: rule.meta.id.clone(),
                severity: rule.meta.severity,
                score: rule.meta.score,
                location: "rule_pack".into(),
                matched_sample: truncate(&matched_sample, 120),
                explanation: format!("Matched external rule `{}` ({})", rule.meta.id, rule.meta.name),
                token_trace: Some(format!("pack_v={}", bundle.version)),
            });
        }
    }

    (false, findings, forced_action)
}

fn eval_condition(
    c: &CompiledCondition,
    req: &RequestContext,
    extraction: &ExtractionResult,
    body_str: &str,
    all_headers: &str,
) -> (bool, String) {
    match c.raw.target.as_str() {
        "uri" => match_str(c, &req.raw_uri),
        "path" => match_str(c, &extraction.canonical_path),
        "query" => match_str(c, &req.query),
        "method" => match_str(c, &req.method),
        "body" => match_str(c, body_str),
        "headers" => match_str(c, all_headers),
        "header" => {
            let val = c
                .raw
                .header_name
                .as_deref()
                .and_then(|h| req.header(&h.to_ascii_lowercase()))
                .unwrap_or("");
            match_str(c, val)
        }
        "cookie" => {
            let val = req.header("cookie").unwrap_or("");
            match_str(c, val)
        }
        "filename" => {
            for f in &extraction.fields {
                if f.location.starts_with("multipart.filename") {
                    let (ok, s) = match_str(c, &f.value.normalized);
                    if ok {
                        return (true, s);
                    }
                }
            }
            (false, String::new())
        }
        "fields" => {
            for f in &extraction.fields {
                let (ok, s) = match_str(c, &f.value.normalized);
                if ok {
                    return (true, s);
                }
            }
            (false, String::new())
        }
        _ => (false, String::new()),
    }
}

fn match_str(c: &CompiledCondition, text: &str) -> (bool, String) {
    if text.is_empty() {
        return (false, String::new());
    }
    let matched = match c.raw.match_type.as_str() {
        "exact" => text.eq_ignore_ascii_case(&c.raw.pattern),
        "prefix" => text.to_ascii_lowercase().starts_with(&c.pattern_lower),
        "contains" => text.to_ascii_lowercase().contains(&c.pattern_lower),
        "regex" => c
            .regex
            .as_ref()
            .map(|re| re.is_match(text))
            .unwrap_or(false),
        _ => false,
    };
    if matched {
        (true, truncate(text, 100))
    } else {
        (false, String::new())
    }
}
