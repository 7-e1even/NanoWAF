//! NanoWAF Rule Hub (Open-Source YAML Rule Pack Repository Engine).
//!
//! Zero hardcoded vulnerability rules inside the Rust binary:
//! - Remote GitHub / private HTTP registries (`index.json` + relative `.yaml` packs)
//! - Automatic `raw.githubusercontent.com` <-> `cdn.jsdelivr.net` fallback
//! - First-run auto-installation of `recommended: true` essential packs from the repository
//! - Hot-pluggable install / uninstall / YAML import persisted to `<rules_dir>/plugins/<id>.yaml`
//! - Strict pre-install syntax, regex, and same-path conflict validation before touching active rules

use crate::deception::{LureDef, TrapDef};
use crate::rules::{validate_lure, validate_trap, validate_web_rule, AgentUaSigDef, DeclarativeRule};
use anyhow::{anyhow, bail, Result};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const OFFICIAL_GITHUB_REPO_URL: &str = "https://github.com/7-e1even/NanoWAF-Plugins";
pub const OFFICIAL_GITHUB_PLUGINS_URL: &str =
    "https://github.com/7-e1even/NanoWAF-Plugins/tree/main/packs";
pub const OFFICIAL_GITHUB_PR_URL: &str =
    "https://github.com/7-e1even/NanoWAF-Plugins#如何贡献插件pr";
pub const OFFICIAL_GITHUB_INDEX_URL: &str =
    "https://raw.githubusercontent.com/7-e1even/NanoWAF-Plugins/main/index.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginPack {
    pub id: String,
    pub name: String,
    #[serde(default = "default_plugin_ver")]
    pub version: String,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub cves: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rules: Vec<DeclarativeRule>,
    #[serde(default)]
    pub ua_signatures: Vec<AgentUaSigDef>,
    #[serde(default)]
    pub lures: Vec<LureDef>,
    #[serde(default)]
    pub traps: Vec<TrapDef>,
}

fn default_plugin_ver() -> String {
    "1.0.0".to_string()
}

fn default_author() -> String {
    "Community".to_string()
}

fn default_category() -> String {
    "custom_patch".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteIndexFile {
    #[serde(default)]
    pub registry_name: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub plugins: Vec<RemoteIndexEntry>,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteIndexEntry {
    pub id: String,
    pub name: String,
    #[serde(default = "default_plugin_ver")]
    pub version: String,
    #[serde(default)]
    pub recommended: bool,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default)]
    pub vendor: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub cves: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Relative path (e.g. "my-pack.yaml") or absolute http(s) URL
    pub file: String,
    #[serde(default)]
    pub rules_count: usize,
    #[serde(default)]
    pub traps_count: usize,
    #[serde(default)]
    pub lures_count: usize,
    #[serde(default)]
    pub ua_sigs_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginCatalogView {
    pub id: String,
    pub name: String,
    pub version: String,
    pub recommended: bool,
    pub author: String,
    pub vendor: String,
    pub category: String,
    pub tags: Vec<String>,
    pub cves: Vec<String>,
    pub description: String,
    pub rules_count: usize,
    pub enabled_rules_count: usize,
    pub traps_count: usize,
    pub lures_count: usize,
    pub ua_sigs_count: usize,
    pub source_registry: String,
    pub download_url: Option<String>,
    pub installed: bool,
    pub installed_version: Option<String>,
    pub has_update: bool,
    pub installed_at: Option<String>,
}

#[derive(Debug, Clone)]
struct InstalledRecord {
    pack: PluginPack,
    raw_yaml: String,
    source_registry: String,
    installed_at: String,
}

#[derive(Debug, Clone)]
struct RemoteCachedEntry {
    entry: RemoteIndexEntry,
    registry_name: String,
    resolved_url: String,
}

pub struct PluginStore {
    plugins_dir: Option<PathBuf>,
    installed: RwLock<HashMap<String, InstalledRecord>>,
    remote_cache: RwLock<HashMap<String, Vec<RemoteCachedEntry>>>,
}

impl PluginStore {
    pub fn load(rules_dir: Option<&Path>) -> Self {
        let plugins_dir = rules_dir.map(|d| d.join("plugins"));
        let mut installed_map = HashMap::new();
        if let Some(ref pdir) = plugins_dir {
            if let Ok(entries) = std::fs::read_dir(pdir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if ext != "yaml" && ext != "yml" {
                        continue;
                    }
                    if let Ok(raw) = std::fs::read_to_string(&path) {
                        if let Ok(mut pack) = serde_yaml_ng::from_str::<PluginPack>(&raw) {
                            if validate_plugin_pack(&mut pack).is_ok() {
                                let installed_at = entry
                                    .metadata()
                                    .ok()
                                    .and_then(|m| m.modified().ok())
                                    .map(|t| {
                                        chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339()
                                    })
                                    .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());
                                installed_map.insert(
                                    pack.id.clone(),
                                    InstalledRecord {
                                        pack,
                                        raw_yaml: raw,
                                        source_registry: "本地已安装".into(),
                                        installed_at,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        Self {
            plugins_dir,
            installed: RwLock::new(installed_map),
            remote_cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn plugins_dir(&self) -> Option<&Path> {
        self.plugins_dir.as_deref()
    }

    pub fn has_bootstrapped(&self) -> bool {
        self.plugins_dir
            .as_ref()
            .map(|d| d.join(".bootstrapped").exists())
            .unwrap_or(false)
    }

    pub fn mark_bootstrapped(&self) {
        if let Some(ref pdir) = self.plugins_dir {
            let _ = std::fs::create_dir_all(pdir);
            let _ = std::fs::write(pdir.join(".bootstrapped"), chrono::Utc::now().to_rfc3339());
        }
    }

    pub fn has_remote_cache_for(&self, registry_id: &str) -> bool {
        self.remote_cache
            .read()
            .get(registry_id)
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }

    pub fn installed_packs(&self) -> Vec<PluginPack> {
        let map = self.installed.read();
        let mut packs: Vec<PluginPack> = map.values().map(|r| r.pack.clone()).collect();
        packs.sort_by(|a, b| a.id.cmp(&b.id));
        packs
    }

    pub fn recommended_uninstalled_ids(&self) -> Vec<String> {
        let inst = self.installed.read();
        let remotes = self.remote_cache.read();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for list in remotes.values() {
            for item in list {
                if item.entry.recommended
                    && !inst.contains_key(&item.entry.id)
                    && seen.insert(item.entry.id.clone())
                {
                    out.push(item.entry.id.clone());
                }
            }
        }
        out.sort();
        out
    }

    pub fn list_catalog(&self) -> Vec<PluginCatalogView> {
        let inst = self.installed.read();
        let remotes = self.remote_cache.read();
        let mut by_id: HashMap<String, PluginCatalogView> = HashMap::new();

        // 1. Synced remote registry packs
        for list in remotes.values() {
            for item in list {
                let e = &item.entry;
                let rec = inst.get(&e.id);
                let enabled_rules = rec
                    .map(|r| r.pack.rules.iter().filter(|rule| rule.enabled).count())
                    .unwrap_or(e.rules_count);
                by_id.insert(
                    e.id.clone(),
                    PluginCatalogView {
                        id: e.id.clone(),
                        name: e.name.clone(),
                        version: e.version.clone(),
                        recommended: e.recommended,
                        author: e.author.clone(),
                        vendor: e.vendor.clone(),
                        category: e.category.clone(),
                        tags: e.tags.clone(),
                        cves: e.cves.clone(),
                        description: e.description.clone(),
                        rules_count: rec.map(|r| r.pack.rules.len()).unwrap_or(e.rules_count),
                        enabled_rules_count: enabled_rules,
                        traps_count: rec.map(|r| r.pack.traps.len()).unwrap_or(e.traps_count),
                        lures_count: rec.map(|r| r.pack.lures.len()).unwrap_or(e.lures_count),
                        ua_sigs_count: rec
                            .map(|r| r.pack.ua_signatures.len())
                            .unwrap_or(e.ua_sigs_count),
                        source_registry: item.registry_name.clone(),
                        download_url: Some(item.resolved_url.clone()),
                        installed: rec.is_some(),
                        installed_version: rec.map(|r| r.pack.version.clone()),
                        has_update: rec
                            .map(|r| r.pack.version != e.version)
                            .unwrap_or(false),
                        installed_at: rec.map(|r| r.installed_at.clone()),
                    },
                );
            }
        }

        // 2. Installed packs not currently in remote cache (custom YAML imports or offline disk packs)
        for (id, rec) in inst.iter() {
            if by_id.contains_key(id) {
                continue;
            }
            let p = &rec.pack;
            let enabled_rules = p.rules.iter().filter(|rule| rule.enabled).count();
            by_id.insert(
                id.clone(),
                PluginCatalogView {
                    id: p.id.clone(),
                    name: p.name.clone(),
                    version: p.version.clone(),
                    recommended: p.recommended,
                    author: p.author.clone(),
                    vendor: p.vendor.clone(),
                    category: p.category.clone(),
                    tags: p.tags.clone(),
                    cves: p.cves.clone(),
                    description: p.description.clone(),
                    rules_count: p.rules.len(),
                    enabled_rules_count: enabled_rules,
                    traps_count: p.traps.len(),
                    lures_count: p.lures.len(),
                    ua_sigs_count: p.ua_signatures.len(),
                    source_registry: rec.source_registry.clone(),
                    download_url: None,
                    installed: true,
                    installed_version: Some(p.version.clone()),
                    has_update: false,
                    installed_at: Some(rec.installed_at.clone()),
                },
            );
        }

        let mut list: Vec<PluginCatalogView> = by_id.into_values().collect();
        // Sort: installed first, then recommended first, then alphabetical by id
        list.sort_by(|a, b| {
            b.installed
                .cmp(&a.installed)
                .then_with(|| b.recommended.cmp(&a.recommended))
                .then_with(|| a.id.cmp(&b.id))
        });
        list
    }

    pub fn get_plugin_detail(&self, id: &str) -> Option<(PluginPack, String, bool)> {
        self.installed
            .read()
            .get(id)
            .map(|rec| (rec.pack.clone(), rec.raw_yaml.clone(), true))
    }

    pub fn resolve_remote_download_url(&self, id: &str) -> Option<(String, String)> {
        let remotes = self.remote_cache.read();
        for list in remotes.values() {
            if let Some(found) = list.iter().find(|x| x.entry.id == id) {
                return Some((found.resolved_url.clone(), found.registry_name.clone()));
            }
        }
        None
    }

    pub fn store_remote_index(
        &self,
        registry_id: &str,
        registry_name: &str,
        index_url: &str,
        index: RemoteIndexFile,
    ) -> usize {
        let base = index_url
            .rsplit_once('/')
            .map(|(prefix, _)| format!("{prefix}/"))
            .unwrap_or_else(|| index_url.to_string());
        let label = if !registry_name.trim().is_empty() {
            registry_name.trim().to_string()
        } else if !index.registry_name.trim().is_empty() {
            index.registry_name
        } else {
            registry_id.to_string()
        };
        let items: Vec<RemoteCachedEntry> = index
            .plugins
            .into_iter()
            .filter(|e| is_safe_plugin_id(&e.id))
            .map(|e| {
                let resolved_url = if e.file.starts_with("http://") || e.file.starts_with("https://")
                {
                    e.file.clone()
                } else {
                    format!("{}{}", base, e.file.trim_start_matches('/'))
                };
                RemoteCachedEntry {
                    entry: e,
                    registry_name: label.clone(),
                    resolved_url,
                }
            })
            .collect();
        let count = items.len();
        self.remote_cache
            .write()
            .insert(registry_id.to_string(), items);
        count
    }

    pub fn remove_remote_cache(&self, registry_id: &str) {
        self.remote_cache.write().remove(registry_id);
    }

    pub fn install_from_yaml(&self, raw_yaml: &str, source: &str) -> Result<PluginPack> {
        let mut pack: PluginPack = serde_yaml_ng::from_str(raw_yaml)
            .map_err(|e| anyhow!("YAML 解析失败: {e}"))?;
        validate_plugin_pack(&mut pack)?;
        let stored_yaml = raw_yaml.trim_start_matches('\u{feff}').to_string();

        self.write_plugin_yaml(&pack.id, &stored_yaml)?;

        self.installed.write().insert(
            pack.id.clone(),
            InstalledRecord {
                pack: pack.clone(),
                raw_yaml: stored_yaml,
                source_registry: source.to_string(),
                installed_at: chrono::Utc::now().to_rfc3339(),
            },
        );
        Ok(pack)
    }

    fn write_plugin_yaml(&self, id: &str, content: &str) -> Result<()> {
        if let Some(ref pdir) = self.plugins_dir {
            std::fs::create_dir_all(pdir)?;
            let target = pdir.join(format!("{id}.yaml"));
            let tmp = pdir.join(format!(".{id}.yaml.tmp.{}", std::process::id()));
            std::fs::write(&tmp, content)?;
            std::fs::rename(&tmp, &target)?;
        }
        Ok(())
    }

    pub fn set_rule_enabled(&self, rule_id: &str, enabled: bool) -> Result<Option<String>> {
        let mut inst = self.installed.write();
        for (pid, rec) in inst.iter_mut() {
            if let Some(rule) = rec.pack.rules.iter_mut().find(|r| r.id == rule_id) {
                rule.enabled = enabled;
                let updated_yaml = serde_yaml_ng::to_string(&rec.pack)?;
                self.write_plugin_yaml(pid, &updated_yaml)?;
                rec.raw_yaml = updated_yaml;
                return Ok(Some(pid.clone()));
            }
        }
        Ok(None)
    }

    pub fn set_lure_enabled(&self, lure_id: &str, enabled: bool) -> Result<Option<String>> {
        let mut inst = self.installed.write();
        for (pid, rec) in inst.iter_mut() {
            if let Some(lure) = rec.pack.lures.iter_mut().find(|l| l.id == lure_id) {
                lure.enabled = enabled;
                let updated_yaml = serde_yaml_ng::to_string(&rec.pack)?;
                self.write_plugin_yaml(pid, &updated_yaml)?;
                rec.raw_yaml = updated_yaml;
                return Ok(Some(pid.clone()));
            }
        }
        Ok(None)
    }

    pub fn set_trap_enabled(&self, trap_id: &str, enabled: bool) -> Result<Option<String>> {
        let mut inst = self.installed.write();
        for (pid, rec) in inst.iter_mut() {
            if let Some(trap) = rec.pack.traps.iter_mut().find(|t| t.id == trap_id) {
                trap.enabled = enabled;
                let updated_yaml = serde_yaml_ng::to_string(&rec.pack)?;
                self.write_plugin_yaml(pid, &updated_yaml)?;
                rec.raw_yaml = updated_yaml;
                return Ok(Some(pid.clone()));
            }
        }
        Ok(None)
    }

    pub fn uninstall(&self, id: &str) -> Result<bool> {
        if !is_safe_plugin_id(id) {
            bail!("非法规则包 ID: {id}");
        }
        let existed = self.installed.write().remove(id).is_some();
        if let Some(ref pdir) = self.plugins_dir {
            for ext in ["yaml", "yml"] {
                let target = pdir.join(format!("{id}.{ext}"));
                if target.exists() {
                    let _ = std::fs::remove_file(target);
                }
            }
        }
        Ok(existed)
    }
}

pub fn is_safe_plugin_id(id: &str) -> bool {
    let t = id.trim();
    !t.is_empty()
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn validate_plugin_pack(pack: &mut PluginPack) -> Result<()> {
    pack.id = pack.id.trim().to_string();
    pack.name = pack.name.trim().to_string();
    if !is_safe_plugin_id(&pack.id) {
        bail!("规则包 id 仅允许英文字母、数字、短横线与下划线（最长 64 字符）");
    }
    if pack.name.is_empty() {
        bail!("规则包 name 不能为空");
    }
    if pack.rules.is_empty()
        && pack.ua_signatures.is_empty()
        && pack.lures.is_empty()
        && pack.traps.is_empty()
    {
        bail!("规则包至少需包含一条防护规则、扫描器特征、诱饵或蜜罐陷阱");
    }
    for rule in &mut pack.rules {
        validate_web_rule(rule)?;
    }
    for sig in &mut pack.ua_signatures {
        sig.pattern = sig.pattern.trim().to_string();
        sig.label = sig.label.trim().to_string();
        if sig.pattern.is_empty() {
            bail!("扫描器 UA 特征 pattern 不能为空");
        }
        sig.score = sig.score.min(100);
    }
    for lure in &mut pack.lures {
        validate_lure(lure)?;
    }
    for trap in &mut pack.traps {
        validate_trap(trap)?;
    }
    // Guard against same-pack conflict: a blocking rule matching exact/prefix path of a trap in the same pack
    for trap in &pack.traps {
        if !trap.enabled {
            continue;
        }
        if let Some(ref trap_path) = trap.path {
            let tp_lower = trap_path.to_ascii_lowercase();
            for rule in &pack.rules {
                if !rule.enabled || !rule.action.eq_ignore_ascii_case("block") {
                    continue;
                }
                let conflicts = rule.conditions.iter().any(|c| {
                    !c.negate
                        && (c.target == "path" || c.target == "uri")
                        && matches!(c.match_type.as_str(), "exact" | "prefix")
                        && {
                            let pat = c.pattern.to_ascii_lowercase();
                            if c.match_type == "exact" {
                                tp_lower == pat
                            } else {
                                tp_lower.starts_with(&pat)
                            }
                        }
                });
                if conflicts {
                    bail!(
                        "规则「{}」与同包蜜罐陷阱「{}」在路径「{}」上冲突，请勿在同一规则包中对同一路径同时配置硬拦截和蜜罐",
                        rule.id,
                        trap.id,
                        trap_path
                    );
                }
            }
        }
    }
    Ok(())
}

/// Returns primary URL plus automatic jsDelivr CDN mirror fallback for `raw.githubusercontent.com`
/// (and vice versa) so Chinese / restricted networks can sync GitHub rule repos reliably.
pub fn github_raw_fallback_urls(url: &str) -> Vec<String> {
    let trimmed = url.trim();
    let mut urls = vec![trimmed.to_string()];
    if let Some(rest) = trimmed.strip_prefix("https://raw.githubusercontent.com/") {
        let mut parts = rest.splitn(4, '/');
        if let (Some(owner), Some(repo), Some(branch), Some(path)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && !owner.is_empty()
            && !repo.is_empty()
            && !branch.is_empty()
            && !path.is_empty()
        {
            urls.push(format!(
                "https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}"
            ));
        }
    } else if let Some(rest) = trimmed.strip_prefix("https://cdn.jsdelivr.net/gh/") {
        let mut parts = rest.splitn(3, '/');
        if let (Some(owner), Some(repo_branch), Some(path)) =
            (parts.next(), parts.next(), parts.next())
            && let Some((repo, branch)) = repo_branch.split_once('@')
            && !owner.is_empty()
            && !repo.is_empty()
            && !branch.is_empty()
            && !path.is_empty()
        {
            urls.push(format!(
                "https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
            ));
        }
    }
    urls
}

#[derive(Debug, Clone)]
pub struct PluginDirCheckReport {
    pub plugins_count: usize,
    pub recommended_count: usize,
    pub total_rules: usize,
    pub total_traps: usize,
    pub total_lures: usize,
    pub total_ua_sigs: usize,
    pub index_written: bool,
}

/// Validate all `*.yaml` packs in a plugin repository directory (`dir/packs/*.yaml` or `dir/*.yaml`),
/// check for duplicate pack/rule IDs, and either write or verify `dir/index.json`.
pub fn validate_and_index_plugin_dir(
    dir: &Path,
    write_index: bool,
) -> Result<PluginDirCheckReport> {
    if !dir.is_dir() {
        bail!("插件目录 `{}` 不存在", dir.display());
    }
    let packs_subdir = dir.join("packs");
    let (scan_dir, file_prefix) = if packs_subdir.is_dir() {
        (packs_subdir, "packs/")
    } else {
        (dir.to_path_buf(), "")
    };
    let mut yaml_paths: Vec<PathBuf> = std::fs::read_dir(&scan_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            ext == "yaml" || ext == "yml"
        })
        .collect();
    yaml_paths.sort();

    if yaml_paths.is_empty() {
        bail!("插件目录 `{}` 下未找到任何 .yaml 文件", scan_dir.display());
    }

    let mut seen_plugin_ids = HashSet::new();
    let mut seen_rule_ids = HashSet::new();
    let mut seen_lure_ids = HashSet::new();
    let mut seen_trap_ids = HashSet::new();

    let mut entries = Vec::with_capacity(yaml_paths.len());
    let mut recommended_count = 0usize;
    let mut total_rules = 0usize;
    let mut total_traps = 0usize;
    let mut total_lures = 0usize;
    let mut total_ua_sigs = 0usize;

    for path in &yaml_paths {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow!("无效文件名: {}", path.display()))?;
        let raw = std::fs::read_to_string(path)?;
        let mut pack: PluginPack = serde_yaml_ng::from_str(&raw)
            .map_err(|e| anyhow!("`{file_name}` YAML 解析失败: {e}"))?;
        validate_plugin_pack(&mut pack)
            .map_err(|e| anyhow!("`{file_name}` 校验失败: {e}"))?;

        let expected_name = format!("{}.yaml", pack.id);
        if file_name != expected_name {
            bail!("`{file_name}` 文件名必须与规则包 id 一致（应为 `{expected_name}`）");
        }
        if !seen_plugin_ids.insert(pack.id.clone()) {
            bail!("发现重复的规则包 id: `{}`", pack.id);
        }
        for r in &pack.rules {
            if !seen_rule_ids.insert(r.id.clone()) {
                bail!("`{file_name}` 中存在跨包重复的规则 id: `{}`", r.id);
            }
        }
        for l in &pack.lures {
            if !seen_lure_ids.insert(l.id.clone()) {
                bail!("`{file_name}` 中存在跨包重复的诱饵 id: `{}`", l.id);
            }
        }
        for t in &pack.traps {
            if !seen_trap_ids.insert(t.id.clone()) {
                bail!("`{file_name}` 中存在跨包重复的蜜罐陷阱 id: `{}`", t.id);
            }
        }

        if pack.recommended {
            recommended_count += 1;
        }
        total_rules += pack.rules.len();
        total_traps += pack.traps.len();
        total_lures += pack.lures.len();
        total_ua_sigs += pack.ua_signatures.len();

        entries.push(RemoteIndexEntry {
            id: pack.id,
            name: pack.name,
            version: pack.version,
            recommended: pack.recommended,
            author: pack.author,
            vendor: pack.vendor,
            category: pack.category,
            tags: pack.tags,
            cves: pack.cves,
            description: pack.description,
            file: format!("{file_prefix}{file_name}"),
            rules_count: pack.rules.len(),
            traps_count: pack.traps.len(),
            lures_count: pack.lures.len(),
            ua_sigs_count: pack.ua_signatures.len(),
        });
    }

    let index_path = dir.join("index.json");
    let existing_index: Option<RemoteIndexFile> = std::fs::read_to_string(&index_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());

    if write_index {
        let index_file = RemoteIndexFile {
            registry_name: "NanoWAF Official GitHub Rule Hub".into(),
            schema_version: 1,
            updated_at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            plugins: entries,
        };
        let rendered = format!("{}\n", serde_json::to_string_pretty(&index_file)?);
        std::fs::write(&index_path, rendered)?;
    } else {
        let existing = existing_index.ok_or_else(|| {
            anyhow!(
                "`{}` 不存在或格式错误，请运行 `cargo run -- check-plugins --dir {} --write-index` 生成",
                index_path.display(),
                dir.display()
            )
        })?;
        let mut expected_map: HashMap<String, &RemoteIndexEntry> = HashMap::new();
        for e in &entries {
            expected_map.insert(e.id.clone(), e);
        }
        let mut actual_map: HashMap<String, &RemoteIndexEntry> = HashMap::new();
        for e in &existing.plugins {
            actual_map.insert(e.id.clone(), e);
        }
        if expected_map.len() != actual_map.len()
            || expected_map
                .iter()
                .any(|(id, exp)| actual_map.get(id) != Some(exp))
        {
            bail!(
                "`{}` 与目录中的 *.yaml 规则包不同步，请运行 `cargo run -- check-plugins --dir {} --write-index` 更新索引",
                index_path.display(),
                dir.display()
            );
        }
    }

    Ok(PluginDirCheckReport {
        plugins_count: yaml_paths.len(),
        recommended_count,
        total_rules,
        total_traps,
        total_lures,
        total_ua_sigs,
        index_written: write_index,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_github_raw_and_jsdelivr_fallback_urls() {
        let raw = "https://raw.githubusercontent.com/7-e1even/NanoWAF-Plugins/main/index.json";
        let urls = github_raw_fallback_urls(raw);
        assert_eq!(urls.len(), 2);
        assert_eq!(urls[0], raw);
        assert_eq!(
            urls[1],
            "https://cdn.jsdelivr.net/gh/7-e1even/NanoWAF-Plugins@main/index.json"
        );

        let rev = github_raw_fallback_urls(&urls[1]);
        assert_eq!(rev.len(), 2);
        assert_eq!(rev[1], raw);

        let custom = "https://internal.corp.local/waf/index.json";
        assert_eq!(github_raw_fallback_urls(custom), vec![custom.to_string()]);
    }

    #[test]
    fn test_validate_and_index_packs_subdir_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "nanowaf_packs_idx_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let packs = root.join("packs");
        std::fs::create_dir_all(&packs).unwrap();
        std::fs::write(
            packs.join("demo-guard.yaml"),
            r#"id: demo-guard
name: Demo Guard
version: "1.0.0"
recommended: true
category: protection
rules:
  - id: PLG-DEMO-1
    name: Demo Rule
    action: block
    conditions:
      - target: path
        match_type: prefix
        pattern: /demo-secret
"#,
        )
        .unwrap();

        let written = validate_and_index_plugin_dir(&root, true).unwrap();
        assert_eq!(written.plugins_count, 1);
        assert_eq!(written.recommended_count, 1);
        assert_eq!(written.total_rules, 1);
        assert!(written.index_written);

        let verified = validate_and_index_plugin_dir(&root, false).unwrap();
        assert_eq!(verified.plugins_count, 1);
        let index_txt = std::fs::read_to_string(root.join("index.json")).unwrap();
        assert!(index_txt.contains("packs/demo-guard.yaml"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_validate_rejects_same_path_block_rule_and_trap_conflict() {
        let conflicting = r#"
id: conflict-pack
name: Conflict Test
rules:
  - id: PLG-CONFLICT-1
    name: Block /secret
    action: block
    conditions:
      - target: path
        match_type: prefix
        pattern: /secret
traps:
  - id: PLG-TRAP-CONFLICT-1
    name: Trap /secret
    path: /secret/env
    action: sinkhole
    body: '{}'
"#;
        let mut pack: PluginPack = serde_yaml_ng::from_str(conflicting).unwrap();
        let err = validate_plugin_pack(&mut pack).unwrap_err().to_string();
        assert!(err.contains("冲突"), "unexpected error: {err}");
    }
}
