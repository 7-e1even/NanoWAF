use crate::deception::{
    is_valid_canary_prefix, CompiledDeceptionPack, FingerprintConfig, HoneypotPackFile, LureDef,
    SinkholeConfig, TrapDef,
};
use crate::normalize::{truncate, ExtractionResult};
use crate::plugins::PluginPack;
use crate::types::{Action, Finding, Layer, RequestContext, Severity};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::{bail, Result};
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentSigFile {
    #[serde(default)]
    ua_signatures: Vec<AgentUaSigDef>,
    #[serde(default)]
    ai_crawlers: Vec<AgentUaSigDef>,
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
    pub ai_crawler_ac: Option<AhoCorasick>,
    pub ai_crawler_defs: Vec<AgentUaSigDef>,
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
    /// Base disk/embedded rules kept separate from installed plugins so edits never overwrite plugins
    pub base_web_rules: Vec<DeclarativeRule>,
    pub base_agent_sigs: Vec<AgentUaSigDef>,
    pub base_honeypot_pack: HoneypotPackFile,
    /// Maps rule_id / lure_id / trap_id / `ua:<pattern_lower>` -> installed plugin_id
    pub plugin_rule_sources: HashMap<String, String>,
    pub all_web_rules: Vec<DeclarativeRule>,
    pub web_rules: Vec<CompiledWebRule>,
    pub agent_sigs: CompiledAgentSigs,
    pub honeypot_pack: HoneypotPackFile,
    pub deception: CompiledDeceptionPack,
    pub dictionaries: CompiledDictionaries,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleBundleSummary {
    pub version: u64,
    pub source_dir: Option<String>,
    pub web_rules_count: usize,
    pub agent_ua_signatures_count: usize,
    pub ai_crawler_signatures_count: usize,
    pub honeypot_lures_count: usize,
    pub honeypot_traps_count: usize,
    pub fingerprint_chaos_enabled: bool,
}

/// Lock-free read, atomic hot-reloadable external rule pack store.
pub struct RuleStore {
    rules_dir: Option<PathBuf>,
    current: RwLock<Arc<CompiledRuleBundle>>,
    plugin_packs: RwLock<Vec<PluginPack>>,
    last_fingerprint: RwLock<u64>,
    edit_lock: Mutex<()>,
}

impl RuleStore {
    pub fn load(rules_dir: Option<PathBuf>) -> Result<Arc<Self>> {
        let bundle = compile_bundle(rules_dir.as_deref(), 1, &[])?;
        let fp = rules_dir
            .as_deref()
            .map(dir_mtime_fingerprint)
            .unwrap_or(0);
        Ok(Arc::new(Self {
            rules_dir,
            current: RwLock::new(Arc::new(bundle)),
            plugin_packs: RwLock::new(Vec::new()),
            last_fingerprint: RwLock::new(fp),
            edit_lock: Mutex::new(()),
        }))
    }

    pub fn set_plugin_packs(&self, packs: Vec<PluginPack>) -> Result<RuleBundleSummary> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let next_bundle = compile_from_raw(
            self.rules_dir.as_deref(),
            snap.version + 1,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            snap.agent_sigs.ai_crawler_defs.clone(),
            snap.base_honeypot_pack.clone(),
            snap.dictionaries.raw.clone(),
            &packs,
        )?;
        *self.plugin_packs.write() = packs;
        *self.current.write() = Arc::new(next_bundle);
        Ok(self.summary())
    }

    pub fn rule_plugin_sources(&self) -> HashMap<String, String> {
        self.snapshot().plugin_rule_sources.clone()
    }

    pub fn rules_dir(&self) -> Option<&Path> {
        self.rules_dir.as_deref()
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
            ai_crawler_signatures_count: b.agent_sigs.ai_crawler_defs.len(),
            honeypot_lures_count: b.deception.lures.len(),
            honeypot_traps_count: b.deception.traps.len(),
            fingerprint_chaos_enabled: b.deception.fingerprint.enabled
                && b.deception.fingerprint.chaos_mode,
        }
    }

    pub fn list_web_rules(&self) -> Vec<DeclarativeRule> {
        self.snapshot().all_web_rules.clone()
    }

    pub fn list_agent_sigs(&self) -> Vec<AgentUaSigDef> {
        self.snapshot().agent_sigs.defs.clone()
    }

    pub fn list_ai_crawlers(&self) -> Vec<AgentUaSigDef> {
        self.snapshot().agent_sigs.ai_crawler_defs.clone()
    }

    pub fn list_lures(&self) -> Vec<LureDef> {
        self.snapshot().honeypot_pack.lures.clone()
    }

    pub fn list_traps(&self) -> Vec<TrapDef> {
        self.snapshot().honeypot_pack.traps.clone()
    }

    pub fn get_fingerprint(&self) -> FingerprintConfig {
        self.snapshot().honeypot_pack.fingerprint.clone()
    }

    pub fn get_sinkhole(&self) -> SinkholeConfig {
        self.snapshot().honeypot_pack.sinkhole.clone()
    }

    /// Atomically reload all rule packs from disk (zero request interruption).
    pub fn reload(&self) -> Result<RuleBundleSummary> {
        let _guard = self.edit_lock.lock();
        let next_ver = self.snapshot().version + 1;
        let packs = self.plugin_packs.read().clone();
        let bundle = compile_bundle(self.rules_dir.as_deref(), next_ver, &packs)?;
        *self.current.write() = Arc::new(bundle);
        if let Some(dir) = &self.rules_dir {
            *self.last_fingerprint.write() = dir_mtime_fingerprint(dir);
        }
        Ok(self.summary())
    }

    fn persist_and_swap(
        &self,
        new_bundle: CompiledRuleBundle,
        toml_write: Option<(&str, String)>,
    ) -> Result<RuleBundleSummary> {
        if let (Some(dir), Some((filename, content))) = (self.rules_dir.as_deref(), toml_write) {
            write_toml_atomic(dir, filename, &content)?;
            *self.last_fingerprint.write() = dir_mtime_fingerprint(dir);
        }
        *self.current.write() = Arc::new(new_bundle);
        Ok(self.summary())
    }

    fn recompile_with_plugins(
        &self,
        snap: &CompiledRuleBundle,
        base_web: Vec<DeclarativeRule>,
        base_agent: Vec<AgentUaSigDef>,
        base_hp: HoneypotPackFile,
    ) -> Result<CompiledRuleBundle> {
        let packs = self.plugin_packs.read().clone();
        compile_from_raw(
            self.rules_dir.as_deref(),
            snap.version + 1,
            base_web,
            base_agent,
            snap.agent_sigs.ai_crawler_defs.clone(),
            base_hp,
            snap.dictionaries.raw.clone(),
            &packs,
        )
    }

    pub fn upsert_web_rule(
        &self,
        mut rule: DeclarativeRule,
    ) -> Result<(DeclarativeRule, RuleBundleSummary)> {
        validate_web_rule(&mut rule)?;
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap.plugin_rule_sources.get(&rule.id) {
            bail!("规则「{}」由插件「{}」提供，请在插件仓库中管理或卸载该插件", rule.id, pid);
        }
        let mut base_web = snap.base_web_rules.clone();
        if let Some(existing) = base_web.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule.clone();
        } else {
            base_web.push(rule.clone());
        }
        let toml_body = toml::to_string_pretty(&WebPatchesFile {
            rules: base_web.clone(),
        })?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            base_web,
            snap.base_agent_sigs.clone(),
            snap.base_honeypot_pack.clone(),
        )?;
        let summary =
            self.persist_and_swap(next_bundle, Some(("web_patches.toml", toml_body)))?;
        Ok((rule, summary))
    }

    pub fn toggle_web_rule(&self, id: &str, enabled: bool) -> Result<Option<RuleBundleSummary>> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let mut base_web = snap.base_web_rules.clone();
        let Some(target) = base_web.iter_mut().find(|r| r.id == id) else {
            return Ok(None);
        };
        target.enabled = enabled;
        let toml_body = toml::to_string_pretty(&WebPatchesFile {
            rules: base_web.clone(),
        })?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            base_web,
            snap.base_agent_sigs.clone(),
            snap.base_honeypot_pack.clone(),
        )?;
        let summary =
            self.persist_and_swap(next_bundle, Some(("web_patches.toml", toml_body)))?;
        Ok(Some(summary))
    }

    pub fn delete_web_rule(&self, id: &str) -> Result<(bool, RuleBundleSummary)> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap.plugin_rule_sources.get(id) {
            bail!("规则「{}」由插件「{}」提供，请前往插件仓库卸载该插件", id, pid);
        }
        let mut base_web = snap.base_web_rules.clone();
        let before = base_web.len();
        base_web.retain(|r| r.id != id);
        if base_web.len() == before {
            return Ok((false, self.summary()));
        }
        let toml_body = toml::to_string_pretty(&WebPatchesFile {
            rules: base_web.clone(),
        })?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            base_web,
            snap.base_agent_sigs.clone(),
            snap.base_honeypot_pack.clone(),
        )?;
        let summary =
            self.persist_and_swap(next_bundle, Some(("web_patches.toml", toml_body)))?;
        Ok((true, summary))
    }

    pub fn upsert_agent_sig(
        &self,
        original_pattern: Option<&str>,
        mut sig: AgentUaSigDef,
    ) -> Result<(AgentUaSigDef, RuleBundleSummary)> {
        sig.pattern = sig.pattern.trim().to_string();
        sig.label = sig.label.trim().to_string();
        if sig.pattern.is_empty() {
            bail!("UA signature pattern cannot be empty");
        }
        if sig.label.is_empty() {
            sig.label = sig.pattern.clone();
        }
        sig.score = sig.score.min(100);
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let mut defs = snap.base_agent_sigs.clone();
        let lookup = original_pattern
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&sig.pattern);
        if let Some(pos) = defs
            .iter()
            .position(|d| d.pattern.eq_ignore_ascii_case(lookup))
        {
            // If renaming into another existing pattern, drop the duplicate first.
            let target_pat = sig.pattern.clone();
            defs[pos] = sig.clone();
            let mut seen = false;
            defs.retain(|d| {
                if d.pattern.eq_ignore_ascii_case(&target_pat) {
                    if seen {
                        return false;
                    }
                    seen = true;
                }
                true
            });
        } else if let Some(existing) = defs
            .iter_mut()
            .find(|d| d.pattern.eq_ignore_ascii_case(&sig.pattern))
        {
            *existing = sig.clone();
        } else {
            defs.push(sig.clone());
        }
        let toml_body = toml::to_string_pretty(&AgentSigFile {
            ua_signatures: defs.clone(),
            ai_crawlers: snap.agent_sigs.ai_crawler_defs.clone(),
        })?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            defs,
            snap.base_honeypot_pack.clone(),
        )?;
        let summary =
            self.persist_and_swap(next_bundle, Some(("agent_signatures.toml", toml_body)))?;
        Ok((sig, summary))
    }

    pub fn delete_agent_sig(&self, pattern: &str) -> Result<(bool, RuleBundleSummary)> {
        let pat = pattern.trim();
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap
            .plugin_rule_sources
            .get(&format!("ua:{}", pat.to_ascii_lowercase()))
        {
            bail!("特征「{}」由插件「{}」提供，请前往插件仓库卸载该插件", pat, pid);
        }
        let mut defs = snap.base_agent_sigs.clone();
        let before = defs.len();
        defs.retain(|d| !d.pattern.eq_ignore_ascii_case(pat));
        if defs.len() == before {
            return Ok((false, self.summary()));
        }
        let toml_body = toml::to_string_pretty(&AgentSigFile {
            ua_signatures: defs.clone(),
            ai_crawlers: snap.agent_sigs.ai_crawler_defs.clone(),
        })?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            defs,
            snap.base_honeypot_pack.clone(),
        )?;
        let summary =
            self.persist_and_swap(next_bundle, Some(("agent_signatures.toml", toml_body)))?;
        Ok((true, summary))
    }

    pub fn upsert_lure(&self, mut lure: LureDef) -> Result<(LureDef, RuleBundleSummary)> {
        validate_lure(&mut lure)?;
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap.plugin_rule_sources.get(&lure.id) {
            bail!("诱饵「{}」由插件「{}」提供，请前往插件仓库管理该插件", lure.id, pid);
        }
        let mut hp = snap.base_honeypot_pack.clone();
        if let Some(existing) = hp.lures.iter_mut().find(|l| l.id == lure.id) {
            *existing = lure.clone();
        } else {
            hp.lures.push(lure.clone());
        }
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok((lure, summary))
    }

    pub fn toggle_lure(&self, id: &str, enabled: bool) -> Result<Option<RuleBundleSummary>> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let mut hp = snap.base_honeypot_pack.clone();
        let Some(target) = hp.lures.iter_mut().find(|l| l.id == id) else {
            return Ok(None);
        };
        target.enabled = enabled;
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok(Some(summary))
    }

    pub fn delete_lure(&self, id: &str) -> Result<(bool, RuleBundleSummary)> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap.plugin_rule_sources.get(id) {
            bail!("诱饵「{}」由插件「{}」提供，请前往插件仓库卸载该插件", id, pid);
        }
        let mut hp = snap.base_honeypot_pack.clone();
        let before = hp.lures.len();
        hp.lures.retain(|l| l.id != id);
        if hp.lures.len() == before {
            return Ok((false, self.summary()));
        }
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok((true, summary))
    }

    pub fn upsert_trap(&self, mut trap: TrapDef) -> Result<(TrapDef, RuleBundleSummary)> {
        validate_trap(&mut trap)?;
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap.plugin_rule_sources.get(&trap.id) {
            bail!("蜜罐陷阱「{}」由插件「{}」提供，请前往插件仓库管理该插件", trap.id, pid);
        }
        let mut hp = snap.base_honeypot_pack.clone();
        if let Some(existing) = hp.traps.iter_mut().find(|t| t.id == trap.id) {
            *existing = trap.clone();
        } else {
            hp.traps.push(trap.clone());
        }
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok((trap, summary))
    }

    pub fn toggle_trap(&self, id: &str, enabled: bool) -> Result<Option<RuleBundleSummary>> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let mut hp = snap.base_honeypot_pack.clone();
        let Some(target) = hp.traps.iter_mut().find(|t| t.id == id) else {
            return Ok(None);
        };
        target.enabled = enabled;
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok(Some(summary))
    }

    pub fn delete_trap(&self, id: &str) -> Result<(bool, RuleBundleSummary)> {
        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        if let Some(pid) = snap.plugin_rule_sources.get(id) {
            bail!("蜜罐陷阱「{}」由插件「{}」提供，请前往插件仓库卸载该插件", id, pid);
        }
        let mut hp = snap.base_honeypot_pack.clone();
        let before = hp.traps.len();
        hp.traps.retain(|t| t.id != id);
        if hp.traps.len() == before {
            return Ok((false, self.summary()));
        }
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok((true, summary))
    }

    pub fn update_fingerprint(
        &self,
        mut fp: FingerprintConfig,
    ) -> Result<(FingerprintConfig, RuleBundleSummary)> {
        fp.poison_mode = match fp.poison_mode.trim().to_ascii_lowercase().as_str() {
            "off" => "off".into(),
            "all_4xx" => "all_4xx".into(),
            _ => "scanners_and_suspects".into(),
        };
        let mut seen_strip = HashSet::new();
        fp.strip_headers = fp
            .strip_headers
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty() && seen_strip.insert(h.clone()))
            .collect();
        fp.chaos_headers = fp
            .chaos_headers
            .into_iter()
            .map(|mut kv| {
                kv.name = kv.name.trim().to_string();
                kv.value = kv.value.trim().to_string();
                kv
            })
            .filter(|kv| !kv.name.is_empty())
            .collect();
        if let Some(ref p) = fp.fake_favicon_path {
            if p.trim().is_empty() {
                fp.fake_favicon_path = None;
            }
        }

        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let mut hp = snap.base_honeypot_pack.clone();
        hp.fingerprint = fp.clone();
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok((fp, summary))
    }

    pub fn update_sinkhole(
        &self,
        mut sh: SinkholeConfig,
    ) -> Result<(SinkholeConfig, RuleBundleSummary)> {
        sh.duration_secs = sh.duration_secs.clamp(30, 86_400);
        sh.tarpit_ms = sh.tarpit_ms.min(10_000);
        sh.context_drain_entries = sh.context_drain_entries.clamp(2, 64);
        sh.canary_prefix = sh.canary_prefix.trim().to_string();
        if !is_valid_canary_prefix(&sh.canary_prefix) {
            bail!(
                "canary_prefix must be 2..=12 ASCII chars, start with a letter, and end with '_' or '-'"
            );
        }
        if let Some(ref b) = sh.custom_body {
            if b.trim().is_empty() {
                sh.custom_body = None;
            }
        }

        let _guard = self.edit_lock.lock();
        let snap = self.snapshot();
        let mut hp = snap.base_honeypot_pack.clone();
        hp.sinkhole = sh.clone();
        let toml_body = toml::to_string_pretty(&hp)?;
        let next_bundle = self.recompile_with_plugins(
            &snap,
            snap.base_web_rules.clone(),
            snap.base_agent_sigs.clone(),
            hp,
        )?;
        let summary = self.persist_and_swap(next_bundle, Some(("honeypots.toml", toml_body)))?;
        Ok((sh, summary))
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

fn write_toml_atomic(dir: &Path, filename: &str, content: &str) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let target = dir.join(filename);
    let tmp = dir.join(format!(".{filename}.tmp.{}", std::process::id()));
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, &target)?;
    Ok(())
}

pub(crate) fn validate_web_rule(rule: &mut DeclarativeRule) -> Result<()> {
    rule.id = rule.id.trim().to_string();
    rule.name = rule.name.trim().to_string();
    rule.category = rule.category.trim().to_string();
    rule.action = rule.action.trim().to_ascii_lowercase();
    rule.match_logic = rule.match_logic.trim().to_ascii_lowercase();
    if rule.id.is_empty() {
        bail!("Rule ID cannot be empty");
    }
    if rule.name.is_empty() {
        bail!("Rule name cannot be empty");
    }
    if rule.category.is_empty() {
        rule.category = "virtual_patch".into();
    }
    if !matches!(rule.action.as_str(), "block" | "deceive" | "monitor" | "allow") {
        bail!("Unsupported rule action '{}'", rule.action);
    }
    if !matches!(rule.match_logic.as_str(), "all" | "any") {
        bail!("Unsupported match_logic '{}'", rule.match_logic);
    }
    rule.score = rule.score.min(100);
    if rule.conditions.is_empty() {
        bail!("Rule must contain at least one match condition");
    }
    for cond in &mut rule.conditions {
        cond.target = cond.target.trim().to_ascii_lowercase();
        cond.match_type = cond.match_type.trim().to_ascii_lowercase();
        if let Some(h) = &mut cond.header_name {
            let trimmed = h.trim().to_string();
            cond.header_name = if trimmed.is_empty() { None } else { Some(trimmed) };
        }
        if !matches!(
            cond.target.as_str(),
            "uri"
                | "path"
                | "query"
                | "headers"
                | "header"
                | "cookie"
                | "body"
                | "fields"
                | "method"
                | "filename"
        ) {
            bail!("Unsupported condition target '{}'", cond.target);
        }
        if !matches!(cond.match_type.as_str(), "contains" | "exact" | "prefix" | "regex") {
            bail!("Unsupported match_type '{}'", cond.match_type);
        }
        if cond.pattern.is_empty() {
            bail!("Condition pattern cannot be empty");
        }
        if cond.target == "header" && cond.header_name.as_deref().unwrap_or("").is_empty() {
            bail!("header_name is required when target is 'header'");
        }
        if cond.match_type == "regex" {
            Regex::new(&cond.pattern)
                .map_err(|e| anyhow::anyhow!("Invalid regex '{}': {e}", cond.pattern))?;
        }
    }
    Ok(())
}

pub(crate) fn validate_lure(lure: &mut LureDef) -> Result<()> {
    lure.id = lure.id.trim().to_string();
    lure.trigger = lure.trigger.trim().to_string();
    lure.place = lure.place.trim().to_ascii_lowercase();
    if let Some(h) = &mut lure.header_name {
        let trimmed = h.trim().to_string();
        lure.header_name = if trimmed.is_empty() { None } else { Some(trimmed) };
    }
    if lure.id.is_empty() {
        bail!("Lure ID cannot be empty");
    }
    if lure.trigger.is_empty() {
        lure.trigger = "4xx".into();
    }
    if !matches!(
        lure.place.as_str(),
        "header" | "html_comment" | "html_script" | "robots"
    ) {
        bail!("Unsupported lure place '{}'", lure.place);
    }
    if lure.place == "header" && lure.header_name.as_deref().unwrap_or("").is_empty() {
        bail!("header_name is required when place is 'header'");
    }
    if lure.content.trim().is_empty() {
        bail!("Lure content cannot be empty");
    }
    Ok(())
}

fn clean_opt(opt: &mut Option<String>) {
    if let Some(s) = opt {
        let t = s.trim().to_string();
        if t.is_empty() {
            *opt = None;
        } else {
            *s = t;
        }
    }
}

pub(crate) fn validate_trap(trap: &mut TrapDef) -> Result<()> {
    trap.id = trap.id.trim().to_string();
    trap.name = trap.name.trim().to_string();
    trap.action = trap.action.trim().to_ascii_lowercase();
    trap.content_type = trap.content_type.trim().to_string();
    clean_opt(&mut trap.method);
    clean_opt(&mut trap.path);
    clean_opt(&mut trap.path_prefix);
    clean_opt(&mut trap.path_regex);
    clean_opt(&mut trap.query_regex);
    clean_opt(&mut trap.body_regex);
    clean_opt(&mut trap.header_name);
    clean_opt(&mut trap.header_regex);
    if trap.id.is_empty() {
        bail!("Trap ID cannot be empty");
    }
    if trap.name.is_empty() {
        trap.name = trap.id.clone();
    }
    if trap.content_type.is_empty() {
        trap.content_type = "application/json; charset=utf-8".into();
    }
    if !(100..=599).contains(&trap.status) {
        bail!("Trap HTTP status must be between 100 and 599");
    }
    if !matches!(
        trap.action.as_str(),
        "sinkhole" | "quarantine" | "tarpit" | "log_only"
    ) {
        bail!("Unsupported trap action '{}'", trap.action);
    }
    let has_matcher = trap.path.is_some()
        || trap.path_prefix.is_some()
        || trap.path_regex.is_some()
        || trap.query_regex.is_some()
        || trap.body_regex.is_some()
        || trap.header_regex.is_some();
    if !has_matcher {
        bail!("Trap must define at least one match condition (path, prefix, or regex)");
    }
    if trap.header_regex.is_some() && trap.header_name.is_none() {
        bail!("header_name is required when header_regex is set");
    }
    for (field, pat) in [
        ("path_regex", &trap.path_regex),
        ("query_regex", &trap.query_regex),
        ("body_regex", &trap.body_regex),
        ("header_regex", &trap.header_regex),
    ] {
        if let Some(p) = pat {
            Regex::new(p).map_err(|e| anyhow::anyhow!("Invalid {field} '{p}': {e}"))?;
        }
    }
    Ok(())
}

fn compile_bundle(
    dir: Option<&Path>,
    version: u64,
    plugin_packs: &[PluginPack],
) -> Result<CompiledRuleBundle> {
    let mut raw_web_rules = Vec::new();
    let mut seen_web_ids = HashSet::new();
    let main_web = load_or_default(dir, "web_patches.toml", DEFAULT_WEB_PATCHES_TOML);
    let parsed_web: WebPatchesFile = toml::from_str(&main_web)?;
    for rule in parsed_web.rules {
        if seen_web_ids.insert(rule.id.clone()) {
            raw_web_rules.push(rule);
        }
    }

    if let Some(d) = dir {
        if let Ok(entries) = std::fs::read_dir(d) {
            let mut extra_paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    name.ends_with(".toml")
                        && !name.starts_with('.')
                        && !matches!(
                            name,
                            "web_patches.toml"
                                | "agent_signatures.toml"
                                | "honeypots.toml"
                                | "dictionaries.toml"
                        )
                        && !name.ends_with("_traps.toml")
                })
                .collect();
            extra_paths.sort();
            for p in extra_paths {
                if let Ok(extra) = std::fs::read_to_string(&p) {
                    if let Ok(extra_parsed) = toml::from_str::<WebPatchesFile>(&extra) {
                        for rule in extra_parsed.rules {
                            if seen_web_ids.insert(rule.id.clone()) {
                                raw_web_rules.push(rule);
                            }
                        }
                    }
                }
            }
        }
    }

    let raw_agent = load_or_default(dir, "agent_signatures.toml", DEFAULT_AGENT_SIGNATURES_TOML);
    let agent_file: AgentSigFile = toml::from_str(&raw_agent)?;

    let raw_honeypots = load_or_default(dir, "honeypots.toml", DEFAULT_HONEYPOTS_TOML);
    let mut hp_pack: HoneypotPackFile = toml::from_str(&raw_honeypots)?;
    let mut seen_lure_ids: HashSet<String> = hp_pack.lures.iter().map(|l| l.id.clone()).collect();
    let mut seen_trap_ids: HashSet<String> = hp_pack.traps.iter().map(|t| t.id.clone()).collect();

    // Also auto-merge any extra `*_traps.toml` files (e.g. generated by `nanowaf import-yarx`)
    if let Some(d) = dir {
        if let Ok(entries) = std::fs::read_dir(d) {
            let mut extra_paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| !n.starts_with('.') && n.ends_with("_traps.toml"))
                        .unwrap_or(false)
                })
                .collect();
            extra_paths.sort();
            for p in extra_paths {
                if let Ok(extra_raw) = std::fs::read_to_string(&p) {
                    if let Ok(extra_hp) = toml::from_str::<HoneypotPackFile>(&extra_raw) {
                        for lure in extra_hp.lures {
                            if seen_lure_ids.insert(lure.id.clone()) {
                                hp_pack.lures.push(lure);
                            }
                        }
                        for trap in extra_hp.traps {
                            if seen_trap_ids.insert(trap.id.clone()) {
                                hp_pack.traps.push(trap);
                            }
                        }
                    }
                }
            }
        }
    }

    let raw_dicts = load_or_default(dir, "dictionaries.toml", DEFAULT_DICTIONARIES_TOML);
    let dict_parsed: SemanticDictionaries = toml::from_str(&raw_dicts).unwrap_or_default();

    compile_from_raw(
        dir,
        version,
        raw_web_rules,
        agent_file.ua_signatures,
        agent_file.ai_crawlers,
        hp_pack,
        dict_parsed,
        plugin_packs,
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_from_raw(
    dir: Option<&Path>,
    version: u64,
    base_web_rules: Vec<DeclarativeRule>,
    base_agent_sigs: Vec<AgentUaSigDef>,
    ai_crawler_defs: Vec<AgentUaSigDef>,
    base_honeypot_pack: HoneypotPackFile,
    dict_parsed: SemanticDictionaries,
    plugin_packs: &[PluginPack],
) -> Result<CompiledRuleBundle> {
    let mut plugin_rule_sources: HashMap<String, String> = HashMap::new();

    let mut all_web_rules = base_web_rules.clone();
    let mut seen_web_ids: HashSet<String> = all_web_rules.iter().map(|r| r.id.clone()).collect();

    let mut agent_defs = base_agent_sigs.clone();
    let mut honeypot_pack = base_honeypot_pack.clone();
    let mut seen_lure_ids: HashSet<String> =
        honeypot_pack.lures.iter().map(|l| l.id.clone()).collect();
    let mut seen_trap_ids: HashSet<String> =
        honeypot_pack.traps.iter().map(|t| t.id.clone()).collect();

    for pack in plugin_packs {
        for r in &pack.rules {
            if seen_web_ids.insert(r.id.clone()) {
                all_web_rules.push(r.clone());
                plugin_rule_sources.insert(r.id.clone(), pack.id.clone());
            }
        }
        for sig in &pack.ua_signatures {
            if !agent_defs
                .iter()
                .any(|d| d.pattern.eq_ignore_ascii_case(&sig.pattern))
            {
                agent_defs.push(sig.clone());
                plugin_rule_sources.insert(
                    format!("ua:{}", sig.pattern.to_ascii_lowercase()),
                    pack.id.clone(),
                );
            }
        }
        for lure in &pack.lures {
            if seen_lure_ids.insert(lure.id.clone()) {
                honeypot_pack.lures.push(lure.clone());
                plugin_rule_sources.insert(lure.id.clone(), pack.id.clone());
            }
        }
        for trap in &pack.traps {
            if seen_trap_ids.insert(trap.id.clone()) {
                honeypot_pack.traps.push(trap.clone());
                plugin_rule_sources.insert(trap.id.clone(), pack.id.clone());
            }
        }
    }

    let mut web_rules = Vec::with_capacity(all_web_rules.len());
    for rule in &all_web_rules {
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
            meta: rule.clone(),
            conditions: compiled_conds,
        });
    }

    let ua_patterns: Vec<&str> = agent_defs.iter().map(|s| s.pattern.as_str()).collect();
    let ua_ac = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::LeftmostLongest)
        .build(ua_patterns)?;
    let ai_crawler_ac = if ai_crawler_defs.is_empty() {
        None
    } else {
        let crawler_pats: Vec<&str> = ai_crawler_defs.iter().map(|s| s.pattern.as_str()).collect();
        Some(
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::LeftmostLongest)
                .build(crawler_pats)?,
        )
    };
    let agent_sigs = CompiledAgentSigs {
        ac: ua_ac,
        defs: agent_defs,
        ai_crawler_ac,
        ai_crawler_defs,
    };

    let deception = CompiledDeceptionPack::compile(honeypot_pack.clone(), dir)?;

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
        base_web_rules,
        base_agent_sigs,
        base_honeypot_pack,
        plugin_rule_sources,
        all_web_rules,
        web_rules,
        agent_sigs,
        honeypot_pack,
        deception,
        dictionaries,
    })
}

pub fn evaluate_web_rules(
    bundle: &CompiledRuleBundle,
    req: &RequestContext,
    extraction: &ExtractionResult,
) -> (bool, Vec<Finding>, Option<Action>) {
    if bundle.web_rules.is_empty() {
        return (false, Vec::new(), None);
    }

    let mut findings = Vec::new();
    let mut forced_action: Option<Action> = None;

    let body_cow = req.body_str();
    let needs_joined_headers = bundle
        .web_rules
        .iter()
        .any(|r| r.conditions.iter().any(|c| c.raw.target == "headers"));
    let all_headers_joined: String = if needs_joined_headers {
        req.headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        String::new()
    };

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
                token_trace: None,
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
        "prefix" => crate::normalize::starts_with_ascii_ignore_case(text, &c.pattern_lower),
        "contains" => crate::normalize::contains_ascii_ignore_case(text, &c.pattern_lower),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deception::{HeaderKV, LureDef, TrapDef};

    #[test]
    fn test_rule_store_crud_toggle_and_toml_persistence_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "nanowaf_rules_crud_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        export_default_rules(&dir).unwrap();
        let store = RuleStore::load(Some(dir.clone())).unwrap();
        let initial_web = store.list_web_rules().len();
        let initial_active_web = store.summary().web_rules_count;
        let initial_sigs = store.list_agent_sigs().len();
        let initial_lures = store.list_lures().len();
        let initial_active_lures = store.summary().honeypot_lures_count;
        let initial_traps = store.list_traps().len();
        let initial_active_traps = store.summary().honeypot_traps_count;

        // 1. Reject invalid regex without mutating active bundle
        let bad_rule = DeclarativeRule {
            id: "VP-BAD-RE".into(),
            name: "Bad Regex".into(),
            category: "rce".into(),
            severity: Severity::High,
            score: 80,
            action: "block".into(),
            enabled: true,
            match_logic: "all".into(),
            conditions: vec![RuleCondition {
                target: "uri".into(),
                header_name: None,
                match_type: "regex".into(),
                pattern: "[unclosed".into(),
                negate: false,
            }],
        };
        assert!(store.upsert_web_rule(bad_rule).is_err());
        assert_eq!(store.list_web_rules().len(), initial_web);

        // 2. Upsert + toggle off (remains listed, excluded from active count) + persist
        let custom_rule = DeclarativeRule {
            id: "VP-CUSTOM-TEST".into(),
            name: "Custom Virtual Patch".into(),
            category: "virtual_patch".into(),
            severity: Severity::Critical,
            score: 95,
            action: "block".into(),
            enabled: true,
            match_logic: "all".into(),
            conditions: vec![RuleCondition {
                target: "path".into(),
                header_name: None,
                match_type: "contains".into(),
                pattern: "/secret-cve".into(),
                negate: false,
            }],
        };
        let (_, s1) = store.upsert_web_rule(custom_rule).unwrap();
        assert_eq!(store.list_web_rules().len(), initial_web + 1);
        assert_eq!(s1.web_rules_count, initial_active_web + 1);

        let s2 = store.toggle_web_rule("VP-CUSTOM-TEST", false).unwrap().unwrap();
        assert_eq!(store.list_web_rules().len(), initial_web + 1);
        assert_eq!(s2.web_rules_count, initial_active_web);

        // 3. Upsert & rename Agent UA signature
        let (_, s3) = store
            .upsert_agent_sig(
                None,
                AgentUaSigDef {
                    pattern: "my-ai-bot".into(),
                    score: 88,
                    label: "Custom AI Bot".into(),
                },
            )
            .unwrap();
        assert_eq!(s3.agent_ua_signatures_count, initial_sigs + 1);
        let (_, s4) = store
            .upsert_agent_sig(
                Some("my-ai-bot"),
                AgentUaSigDef {
                    pattern: "my-ai-bot-v2".into(),
                    score: 92,
                    label: "Custom AI Bot Updated".into(),
                },
            )
            .unwrap();
        assert_eq!(s4.agent_ua_signatures_count, initial_sigs + 1);

        // 4. Upsert Lure & Trap (ensuring honeypots.toml serializes cleanly without ValueAfterTable!)
        let (_, s5) = store
            .upsert_lure(LureDef {
                id: "LURE-CUSTOM-1".into(),
                enabled: true,
                trigger: "4xx".into(),
                place: "header".into(),
                header_name: Some("X-Decoy-Doc".into()),
                content: "/internal-spec?ref={{token}}".into(),
            })
            .unwrap();
        assert_eq!(store.list_lures().len(), initial_lures + 1);
        assert_eq!(s5.honeypot_lures_count, initial_active_lures + 1);

        let (_, s6) = store
            .upsert_trap(TrapDef {
                id: "TRAP-CUSTOM-1".into(),
                enabled: true,
                name: "Custom Honeypot Trap".into(),
                method: Some("GET".into()),
                path: Some("/.internal-secret".into()),
                path_prefix: None,
                path_regex: None,
                query_regex: None,
                body_regex: None,
                header_name: None,
                header_regex: None,
                status: 200,
                content_type: "application/json".into(),
                tarpit_ms: 250,
                action: "sinkhole".into(),
                scanner_only: false,
                body: r#"{"token":"{{token}}"}"#.into(),
                headers: vec![HeaderKV {
                    name: "X-Trap".into(),
                    value: "1".into(),
                }],
            })
            .unwrap();
        assert_eq!(store.list_traps().len(), initial_traps + 1);
        assert_eq!(s6.honeypot_traps_count, initial_active_traps + 1);

        // 4.5. Update Fingerprint & Sinkhole policies online and verify TOML persistence
        let mut fp = store.get_fingerprint();
        fp.poison_mode = "all_4xx".into();
        fp.strip_headers = vec!["Server".into(), "X-Powered-By".into(), "X-Custom-Tech".into()];
        fp.rotate_favicon = false;
        let (saved_fp, _) = store.update_fingerprint(fp).unwrap();
        assert_eq!(saved_fp.poison_mode, "all_4xx");
        assert_eq!(saved_fp.strip_headers, vec!["server", "x-powered-by", "x-custom-tech"]);

        let mut sh = store.get_sinkhole();
        sh.duration_secs = 1200;
        sh.canary_prefix = "req_".into();
        let (saved_sh, _) = store.update_sinkhole(sh).unwrap();
        assert_eq!(saved_sh.duration_secs, 1200);
        assert_eq!(saved_sh.canary_prefix, "req_");

        // 5. Cold reload from disk proves every change persisted cleanly as valid TOML
        let reloaded = RuleStore::load(Some(dir.clone())).unwrap();
        assert_eq!(reloaded.list_web_rules().len(), initial_web + 1);
        assert!(
            reloaded
                .list_web_rules()
                .iter()
                .any(|r| r.id == "VP-CUSTOM-TEST" && !r.enabled)
        );
        assert!(
            reloaded
                .list_agent_sigs()
                .iter()
                .any(|s| s.pattern == "my-ai-bot-v2" && s.score == 92)
        );
        assert!(reloaded.list_lures().iter().any(|l| l.id == "LURE-CUSTOM-1"));
        assert!(reloaded.list_traps().iter().any(|t| t.id == "TRAP-CUSTOM-1"));
        assert_eq!(reloaded.get_fingerprint().poison_mode, "all_4xx");
        assert!(!reloaded.get_fingerprint().rotate_favicon);
        assert_eq!(reloaded.get_sinkhole().duration_secs, 1200);
        assert_eq!(reloaded.get_sinkhole().canary_prefix, "req_");

        // 6. Delete each created item
        assert!(reloaded.delete_web_rule("VP-CUSTOM-TEST").unwrap().0);
        assert!(reloaded.delete_agent_sig("my-ai-bot-v2").unwrap().0);
        assert!(reloaded.delete_lure("LURE-CUSTOM-1").unwrap().0);
        assert!(reloaded.delete_trap("TRAP-CUSTOM-1").unwrap().0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
