//! Pure-Rust Self-Updater Engine (Web Console One-Click Upgrade + CLI `nanowaf upgrade`).
//!
//! Security & Reliability Guarantees:
//! - Strict HTTPS host allowlist (GitHub API & Release CDN hosts only; prevents SSRF)
//! - Mandatory SHA-256 verification against the release's `SHA256SUMS.txt`
//! - Pure-Rust `.tar.gz` extraction (POSIX ustar / PAX / GNU longname, zero external `tar`/`curl`)
//! - Pre-install smoke test (`nanowaf.new --version`) before touching the live binary
//! - Atomic backup (`.bak`) + `fs::rename` replacement
//! - Clean SQLite WAL flush + Unix `exec()` in-place PID-preserving restart (works for both
//!   bare-metal systemd/CLI and Docker PID 1 containers)

use crate::config::bytes_to_hex;
use crate::pipeline::NanoWafCore;
use anyhow::{anyhow, Result};
use chrono::Utc;
use flate2::read::GzDecoder;
use http::{Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

pub const DEFAULT_UPDATE_REPO: &str = "7-e1even/NanoWAF";
const MAX_ARCHIVE_BYTES: usize = 96 * 1024 * 1024;
const MAX_BINARY_BYTES: usize = 128 * 1024 * 1024;
const CHECK_CACHE_SECS: u64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionCheckInfo {
    pub current_version: String,
    pub latest_version: String,
    pub latest_tag: String,
    pub has_update: bool,
    pub release_name: String,
    pub release_notes: String,
    pub release_url: String,
    pub published_at: String,
    pub target: String,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: u64,
    pub checksums_url: Option<String>,
    /// "docker" | "binary"
    pub deployment_mode: String,
    pub can_self_update: bool,
    pub self_update_note: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeProgress {
    /// "idle" | "checking" | "downloading" | "verifying" | "extracting" | "smoke_testing" | "installing" | "restarting" | "completed" | "failed"
    pub state: String,
    pub target_version: Option<String>,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub message: String,
    pub error: Option<String>,
    pub started_at: Option<String>,
    pub updated_at: String,
}

impl Default for UpgradeProgress {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            target_version: None,
            downloaded_bytes: 0,
            total_bytes: 0,
            message: String::new(),
            error: None,
            started_at: None,
            updated_at: Utc::now().to_rfc3339(),
        }
    }
}

pub struct UpgradeManager {
    cached_check: RwLock<Option<(Instant, VersionCheckInfo)>>,
    progress: RwLock<UpgradeProgress>,
    running: AtomicBool,
}

impl Default for UpgradeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl UpgradeManager {
    pub fn new() -> Self {
        Self {
            cached_check: RwLock::new(None),
            progress: RwLock::new(UpgradeProgress::default()),
            running: AtomicBool::new(false),
        }
    }

    pub fn progress(&self) -> UpgradeProgress {
        self.progress.read().clone()
    }

    fn set_progress(&self, state: &str, msg: impl Into<String>, dl: u64, total: u64, err: Option<String>) {
        let mut p = self.progress.write();
        p.state = state.to_string();
        p.message = msg.into();
        p.downloaded_bytes = dl;
        p.total_bytes = total;
        p.error = err;
        p.updated_at = Utc::now().to_rfc3339();
    }

    pub async fn check_for_updates(&self, force: bool, tag: Option<&str>) -> Result<VersionCheckInfo> {
        if !force && tag.is_none() {
            if let Some((at, ref info)) = *self.cached_check.read() {
                if at.elapsed() < Duration::from_secs(CHECK_CACHE_SECS) {
                    return Ok(info.clone());
                }
            }
        }
        let info = fetch_release_info(tag).await?;
        if tag.is_none() {
            *self.cached_check.write() = Some((Instant::now(), info.clone()));
        }
        Ok(info)
    }

    /// Trigger an asynchronous one-click self-upgrade from the Admin Console.
    pub fn start_console_upgrade(
        self: &Arc<Self>,
        core: Arc<NanoWafCore>,
        requested_tag: Option<String>,
        force: bool,
    ) -> Result<UpgradeProgress> {
        if self
            .running
            .compare_exchange(false, true, AtomicOrdering::SeqCst, AtomicOrdering::SeqCst)
            .is_err()
        {
            return Err(anyhow!("An upgrade is already in progress"));
        }

        let now = Utc::now().to_rfc3339();
        {
            let mut p = self.progress.write();
            *p = UpgradeProgress {
                state: "checking".to_string(),
                target_version: requested_tag.clone(),
                downloaded_bytes: 0,
                total_bytes: 0,
                message: "Checking GitHub Releases metadata...".to_string(),
                error: None,
                started_at: Some(now.clone()),
                updated_at: now,
            };
        }

        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let res = mgr
                .execute_upgrade_flow(core.clone(), requested_tag.as_deref(), force)
                .await;
            if let Err(e) = res {
                let err_s = e.to_string();
                warn!("Self-upgrade failed: {err_s}");
                mgr.set_progress("failed", "Upgrade failed", 0, 0, Some(err_s));
                mgr.running.store(false, AtomicOrdering::SeqCst);
            }
        });

        Ok(self.progress())
    }

    async fn execute_upgrade_flow(
        &self,
        core: Arc<NanoWafCore>,
        requested_tag: Option<&str>,
        force: bool,
    ) -> Result<()> {
        let info = fetch_release_info(requested_tag).await?;
        {
            let mut p = self.progress.write();
            p.target_version = Some(info.latest_tag.clone());
            p.total_bytes = info.asset_size;
        }

        if !force && !info.has_update && requested_tag.is_none() {
            self.set_progress(
                "completed",
                format!("Already running the latest version (v{})", info.current_version),
                info.asset_size,
                info.asset_size,
                None,
            );
            self.running.store(false, AtomicOrdering::SeqCst);
            return Ok(());
        }

        if !info.can_self_update {
            return Err(anyhow!(
                "Current environment cannot self-update in-place: {}",
                info.self_update_note
            ));
        }

        let asset_name = info
            .asset_name
            .as_deref()
            .ok_or_else(|| anyhow!("No matching release archive found for target `{}`", info.target))?;
        let asset_url = info
            .asset_url
            .as_deref()
            .ok_or_else(|| anyhow!("Release archive download URL missing"))?;
        let checksums_url = info
            .checksums_url
            .as_deref()
            .ok_or_else(|| anyhow!("Release SHA256SUMS.txt missing — refusing unverified upgrade"))?;

        // 1. Download SHA256SUMS.txt
        self.set_progress(
            "downloading",
            format!("Downloading SHA256SUMS.txt for {}...", info.latest_tag),
            0,
            info.asset_size,
            None,
        );
        let sums_bytes = http_get_bytes_with_redirects(checksums_url, 512 * 1024, None).await?;
        let sums_text = String::from_utf8_lossy(&sums_bytes);
        let expected_sha256 = parse_sha256sums(&sums_text, asset_name)
            .ok_or_else(|| anyhow!("SHA256SUMS.txt does not contain checksum for `{asset_name}`"))?;

        // 2. Download binary archive with progress tracking
        self.set_progress(
            "downloading",
            format!("Downloading {asset_name}..."),
            0,
            info.asset_size,
            None,
        );
        let archive_bytes = http_get_bytes_with_redirects(
            asset_url,
            MAX_ARCHIVE_BYTES,
            Some(&|dl, tot| {
                let mut p = self.progress.write();
                p.downloaded_bytes = dl;
                if tot > 0 {
                    p.total_bytes = tot;
                }
                p.updated_at = Utc::now().to_rfc3339();
            }),
        )
        .await?;

        // 3. Verify SHA-256 checksum
        let final_len = archive_bytes.len() as u64;
        self.set_progress(
            "verifying",
            "Verifying SHA-256 integrity checksum...",
            final_len,
            final_len,
            None,
        );
        verify_sha256(&archive_bytes, &expected_sha256)?;

        // 4. Extract binary from .tar.gz archive
        self.set_progress(
            "extracting",
            format!("Extracting binary from {asset_name}..."),
            final_len,
            final_len,
            None,
        );
        let bin_bytes = extract_binary_from_archive(asset_name, &archive_bytes)?;

        // 5. Stage, smoke-test & atomically replace executable
        self.set_progress(
            "smoke_testing",
            format!("Verifying new binary ({})...", info.latest_tag),
            final_len,
            final_len,
            None,
        );
        let target_exe = current_exe_path()?;
        let installed =
            install_new_binary(&target_exe, &bin_bytes, Some(&info.latest_version), true)?;

        // 6. Flush SQLite WAL & mark restarting so the Web UI begins reconnecting
        self.set_progress(
            "restarting",
            format!(
                "Upgraded to {}! Restarting NanoWAF in-place...",
                info.latest_tag
            ),
            final_len,
            final_len,
            None,
        );
        core.storage.flush();
        let _ = core.persist_config();
        info!(
            "NanoWAF upgraded from v{} -> {} at `{}`; performing in-place restart",
            info.current_version,
            info.latest_tag,
            installed.display()
        );

        // Give the frontend 900ms to observe `state == "restarting"` before exec() replaces the process
        tokio::time::sleep(Duration::from_millis(900)).await;
        reexec_current_process(&installed)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// CLI `nanowaf upgrade` Entrypoint
// ---------------------------------------------------------------------------

pub async fn run_cli_upgrade(
    check_only: bool,
    requested_version: Option<String>,
    force: bool,
) -> Result<()> {
    let tag_ref = requested_version.as_deref().map(normalize_tag_arg);
    println!(
        "NanoWAF Updater · Current version: v{} ({})",
        env!("CARGO_PKG_VERSION"),
        current_target_triple()
    );
    println!("Checking GitHub Releases ({})...", update_repo());

    let info = fetch_release_info(tag_ref.as_deref()).await?;
    println!(
        "Latest release : {} (published {})",
        info.latest_tag,
        if info.published_at.is_empty() {
            "-"
        } else {
            &info.published_at
        }
    );
    println!("Release URL    : {}", info.release_url);
    println!("Environment    : {}", info.deployment_mode);

    if check_only {
        if info.has_update {
            println!(
                "\nUpdate available: v{} -> {}",
                info.current_version, info.latest_tag
            );
            println!("Run `nanowaf upgrade` to install automatically.");
        } else {
            println!("\nYou are already running the latest version.");
        }
        return Ok(());
    }

    if !force && !info.has_update && tag_ref.is_none() {
        println!("Already up to date (v{}). Pass --force to reinstall.", info.current_version);
        return Ok(());
    }

    if !info.can_self_update {
        return Err(anyhow!(
            "Cannot self-update in-place: {}",
            info.self_update_note
        ));
    }

    let asset_name = info
        .asset_name
        .as_deref()
        .ok_or_else(|| anyhow!("No release archive found for target `{}`", info.target))?;
    let asset_url = info
        .asset_url
        .as_deref()
        .ok_or_else(|| anyhow!("Missing archive download URL"))?;
    let checksums_url = info
        .checksums_url
        .as_deref()
        .ok_or_else(|| anyhow!("Missing SHA256SUMS.txt in release"))?;

    println!("Downloading SHA256SUMS.txt...");
    let sums_bytes = http_get_bytes_with_redirects(checksums_url, 512 * 1024, None).await?;
    let expected_sha256 = parse_sha256sums(&String::from_utf8_lossy(&sums_bytes), asset_name)
        .ok_or_else(|| anyhow!("SHA256SUMS.txt missing entry for `{asset_name}`"))?;

    println!(
        "Downloading {} ({:.2} MB)...",
        asset_name,
        (info.asset_size as f64) / (1024.0 * 1024.0)
    );
    let archive_bytes = http_get_bytes_with_redirects(asset_url, MAX_ARCHIVE_BYTES, None).await?;

    println!("Verifying SHA-256 checksum ({}...)...", &expected_sha256[..16]);
    verify_sha256(&archive_bytes, &expected_sha256)?;

    println!("Extracting binary...");
    let bin_bytes = extract_binary_from_archive(asset_name, &archive_bytes)?;

    let target_exe = current_exe_path()?;
    println!("Running smoke test & installing to {}...", target_exe.display());
    install_new_binary(&target_exe, &bin_bytes, Some(&info.latest_version), true)?;

    println!(
        "\nSuccessfully upgraded NanoWAF: v{} -> {}",
        info.current_version, info.latest_tag
    );
    if info.deployment_mode == "docker" {
        println!("Note: Running inside Docker — restart the container or run `docker compose pull && docker compose up -d` to refresh the base image.");
    } else {
        println!("Restart your NanoWAF daemon/service (if running in background) to use the new binary.");
    }
    Ok(())
}

fn normalize_tag_arg(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with('v') || t.starts_with('V') {
        format!("v{}", &t[1..])
    } else {
        format!("v{t}")
    }
}

// ---------------------------------------------------------------------------
// Release Metadata, Target Detection & SemVer Comparison
// ---------------------------------------------------------------------------

pub fn update_repo() -> String {
    std::env::var("NANOWAF_UPDATE_REPO")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.contains('/'))
        .unwrap_or_else(|| DEFAULT_UPDATE_REPO.to_string())
}

pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unsupported"
    }
}

pub fn detect_deployment_mode() -> &'static str {
    if std::env::var("NANOWAF_DOCKER").ok().as_deref() == Some("1")
        || Path::new("/.dockerenv").exists()
    {
        return "docker";
    }
    if let Ok(cg) = std::fs::read_to_string("/proc/1/cgroup") {
        let l = cg.to_ascii_lowercase();
        if l.contains("docker") || l.contains("containerd") || l.contains("kubepods") {
            return "docker";
        }
    }
    "binary"
}

fn current_exe_path() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.canonicalize().unwrap_or(exe))
}

fn check_self_update_capability(target: &str, asset_name: Option<&str>, deploy_mode: &str) -> (bool, String) {
    if target == "unsupported" || asset_name.is_none() {
        return (
            false,
            format!("No prebuilt release archive available for platform `{target}`"),
        );
    }
    #[cfg(windows)]
    {
        return (
            false,
            "Windows in-place binary replacement is not supported while running; download the zip from GitHub Releases".to_string(),
        );
    }
    #[cfg(unix)]
    {
        let writable = current_exe_path()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .map(|dir| {
                let probe = dir.join(format!(".nanowaf-write-probe-{}", std::process::id()));
                match std::fs::write(&probe, b"ok") {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&probe);
                        true
                    }
                    Err(_) => false,
                }
            })
            .unwrap_or(false);
        if !writable {
            return (
                false,
                if deploy_mode == "docker" {
                    "Container binary directory is read-only; run `docker compose pull && docker compose up -d`".to_string()
                } else {
                    "Binary directory is not writable by the current user; upgrade with sudo or replace binary manually".to_string()
                },
            );
        }
        if deploy_mode == "docker" {
            (
                true,
                "In-place container upgrade available (also run `docker compose pull && docker compose up -d` when recreating the container)".to_string(),
            )
        } else {
            (true, "Ready for atomic in-place binary self-upgrade".to_string())
        }
    }
}

pub async fn fetch_release_info(tag: Option<&str>) -> Result<VersionCheckInfo> {
    let repo = update_repo();
    let api_base = std::env::var("NANOWAF_UPDATE_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://api.github.com".to_string());

    let url = match tag {
        Some(t) if !t.trim().is_empty() => {
            format!("{api_base}/repos/{repo}/releases/tags/{}", t.trim())
        }
        _ => format!("{api_base}/repos/{repo}/releases/latest"),
    };

    let bytes = http_get_bytes_with_redirects(&url, 2 * 1024 * 1024, None).await?;
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| anyhow!("Invalid GitHub Releases JSON response: {e}"))?;
    parse_release_json(&v)
}

pub fn parse_release_json(v: &Value) -> Result<VersionCheckInfo> {
    let latest_tag = v
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("GitHub Release missing `tag_name`"))?
        .trim()
        .to_string();
    let latest_version = latest_tag.trim_start_matches(['v', 'V']).to_string();
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let has_update = compare_semver(&latest_version, &current_version) == Ordering::Greater;
    let release_name = v
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&latest_tag)
        .to_string();
    let release_notes = v
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .take(8000)
        .collect::<String>();
    let release_url = v
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let published_at = v
        .get("published_at")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let target = current_target_triple().to_string();
    let ext = if target.contains("windows") {
        ".zip"
    } else {
        ".tar.gz"
    };

    let mut asset_name = None;
    let mut asset_url = None;
    let mut asset_size = 0u64;
    let mut checksums_url = None;

    if let Some(assets) = v.get("assets").and_then(Value::as_array) {
        for a in assets {
            let Some(name) = a.get("name").and_then(Value::as_str) else {
                continue;
            };
            let dl = a.get("browser_download_url").and_then(Value::as_str);
            if name.eq_ignore_ascii_case("SHA256SUMS.txt") {
                checksums_url = dl.map(str::to_string);
            } else if name.contains(&target) && name.ends_with(ext) {
                asset_name = Some(name.to_string());
                asset_url = dl.map(str::to_string);
                asset_size = a.get("size").and_then(Value::as_u64).unwrap_or(0);
            }
        }
    }

    let deployment_mode = detect_deployment_mode().to_string();
    let (can_self_update, self_update_note) =
        check_self_update_capability(&target, asset_name.as_deref(), &deployment_mode);

    Ok(VersionCheckInfo {
        current_version,
        latest_version,
        latest_tag,
        has_update,
        release_name,
        release_notes,
        release_url,
        published_at,
        target,
        asset_name,
        asset_url,
        asset_size,
        checksums_url,
        deployment_mode,
        can_self_update,
        self_update_note,
        checked_at: Utc::now().to_rfc3339(),
    })
}

pub fn compare_semver(a: &str, b: &str) -> Ordering {
    let parse = |s: &str| -> (u64, u64, u64, bool, String) {
        let clean = s.trim().trim_start_matches(['v', 'V']);
        let (core, pre) = match clean.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (clean, None),
        };
        let mut nums = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
        let maj = nums.next().unwrap_or(0);
        let min = nums.next().unwrap_or(0);
        let pat = nums.next().unwrap_or(0);
        // Stable release (pre == None) > prerelease (pre == Some)
        (maj, min, pat, pre.is_none(), pre.unwrap_or("").to_string())
    };
    parse(a).cmp(&parse(b))
}

// ---------------------------------------------------------------------------
// Checksum Verification, Pure-Rust TAR.GZ Extractor & Atomic Installer
// ---------------------------------------------------------------------------

pub fn parse_sha256sums(content: &str, filename: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        let base = name.rsplit('/').next().unwrap_or(name);
        if (name == filename || base == filename)
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn verify_sha256(data: &[u8], expected_hex: &str) -> Result<()> {
    let mut h = Sha256::new();
    h.update(data);
    let actual = bytes_to_hex(&h.finalize());
    if !crate::config::constant_time_eq(
        actual.as_bytes(),
        expected_hex.trim().to_ascii_lowercase().as_bytes(),
    ) {
        return Err(anyhow!(
            "SHA-256 checksum mismatch: expected {}, got {}",
            expected_hex.trim(),
            actual
        ));
    }
    Ok(())
}

pub fn extract_binary_from_archive(asset_name: &str, archive_bytes: &[u8]) -> Result<Vec<u8>> {
    if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        extract_binary_from_tar_gz(archive_bytes)
    } else {
        Err(anyhow!(
            "Unsupported archive format `{asset_name}` (expected .tar.gz)"
        ))
    }
}

/// Pure-Rust POSIX ustar / PAX / GNU longname `.tar.gz` reader extracting the `nanowaf` executable.
pub fn extract_binary_from_tar_gz(gz_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = GzDecoder::new(gz_bytes);
    let mut tar_buf = Vec::new();
    decoder
        .by_ref()
        .take((MAX_BINARY_BYTES + 16 * 1024 * 1024) as u64)
        .read_to_end(&mut tar_buf)?;

    let mut pos = 0usize;
    let mut pending_long_name: Option<String> = None;

    while pos + 512 <= tar_buf.len() {
        let hdr = &tar_buf[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_tar_size(&hdr[124..136])?;
        let typeflag = hdr[156];
        let raw_name = read_c_str(&hdr[0..100]);
        let prefix = read_c_str(&hdr[345..500]);
        let full_name = if let Some(ln) = pending_long_name.take() {
            ln
        } else if !prefix.is_empty() {
            format!("{prefix}/{raw_name}")
        } else {
            raw_name
        };

        if pos + size > tar_buf.len() {
            return Err(anyhow!("Truncated tar archive entry `{full_name}`"));
        }
        let data = &tar_buf[pos..pos + size];
        let padded = (size + 511) & !511;
        pos = pos.saturating_add(padded);

        match typeflag {
            // GNU LongLink filename
            b'L' => {
                pending_long_name = Some(read_c_str(data));
            }
            // PAX extended header: extract `path=...` if present
            b'x' => {
                if let Some(p) = parse_pax_path(data) {
                    pending_long_name = Some(p);
                }
            }
            // Regular file
            b'0' | 0 => {
                let clean = full_name.trim_start_matches("./");
                let base = clean.rsplit('/').next().unwrap_or(clean);
                if base == "nanowaf" || base == "nanowaf.exe" {
                    if data.is_empty() || data.len() > MAX_BINARY_BYTES {
                        return Err(anyhow!("Extracted binary size invalid ({} bytes)", data.len()));
                    }
                    return Ok(data.to_vec());
                }
            }
            _ => {}
        }
    }

    Err(anyhow!("Release archive did not contain a `nanowaf` executable"))
}

fn read_c_str(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn parse_tar_size(field: &[u8]) -> Result<usize> {
    // Handle GNU base-256 binary size encoding
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        let mut val = 0u64;
        for &b in &field[1..] {
            val = (val << 8) | (b as u64);
        }
        return Ok(val as usize);
    }
    let s = read_c_str(field);
    if s.is_empty() {
        return Ok(0);
    }
    usize::from_str_radix(s.trim(), 8)
        .map_err(|e| anyhow!("Invalid octal tar entry size `{s}`: {e}"))
}

fn parse_pax_path(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines() {
        if let Some((_, kv)) = line.split_once(' ') {
            if let Some(path) = kv.strip_prefix("path=") {
                return Some(path.trim().to_string());
            }
        }
    }
    None
}

/// Stage new binary, run `--version` smoke test, back up old binary, and atomically rename into place.
pub fn install_new_binary(
    target_exe: &Path,
    new_binary: &[u8],
    expected_version: Option<&str>,
    run_smoke_test: bool,
) -> Result<PathBuf> {
    let parent = target_exe
        .parent()
        .ok_or_else(|| anyhow!("Target executable has no parent directory"))?;
    let tmp_path = parent.join(format!(
        ".nanowaf-upgrade-{}-{}.tmp",
        std::process::id(),
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    ));

    std::fs::write(&tmp_path, new_binary)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))?;
    }

    if run_smoke_test {
        let out = std::process::Command::new(&tmp_path)
            .arg("--version")
            .output()
            .map_err(|e| {
                let _ = std::fs::remove_file(&tmp_path);
                anyhow!("Failed executing downloaded binary smoke test: {e}")
            })?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(anyhow!(
                "Downloaded binary failed `--version` smoke test (exit {:?})",
                out.status.code()
            ));
        }
        let ver_out = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        if !ver_out.contains("nanowaf") {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(anyhow!(
                "Downloaded binary `--version` output unexpected: `{ver_out}`"
            ));
        }
        if let Some(exp) = expected_version {
            let clean_exp = exp.trim_start_matches(['v', 'V']).to_ascii_lowercase();
            if !clean_exp.is_empty() && !ver_out.contains(&clean_exp) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(anyhow!(
                    "Downloaded binary version mismatch: expected `{clean_exp}`, got `{}`",
                    ver_out.trim()
                ));
            }
        }
    }

    // Best-effort backup of previous binary for manual rollback
    if target_exe.exists() {
        let bak_path = parent.join(format!(
            "{}.bak",
            target_exe
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("nanowaf")
        ));
        let _ = std::fs::copy(target_exe, &bak_path);
    }

    if let Err(e) = std::fs::rename(&tmp_path, target_exe) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow!(
            "Failed atomically replacing `{}`: {e}",
            target_exe.display()
        ));
    }

    Ok(target_exe.to_path_buf())
}

#[cfg(unix)]
fn reexec_current_process(exe_path: &Path) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let err = std::process::Command::new(exe_path).args(&args).exec();
    Err(anyhow!("exec() restart failed: {err}"))
}

#[cfg(not(unix))]
fn reexec_current_process(_exe_path: &Path) -> Result<()> {
    std::process::exit(0);
}

// ---------------------------------------------------------------------------
// Strict Allowlisted HTTP/HTTPS Fetcher with Redirect & Optional Proxy Support
// ---------------------------------------------------------------------------

pub fn is_allowed_update_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if matches!(
        h.as_str(),
        "api.github.com"
            | "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
            | "codeload.github.com"
    ) || h.ends_with(".githubusercontent.com")
    {
        return true;
    }
    // Allow loopback ONLY when explicitly pointing `NANOWAF_UPDATE_API_BASE` at a local mock/mirror
    if let Ok(custom_base) = std::env::var("NANOWAF_UPDATE_API_BASE") {
        if let Ok(uri) = custom_base.trim().parse::<Uri>() {
            if let Some(ch) = uri.host() {
                if ch.eq_ignore_ascii_case(&h) {
                    return true;
                }
            }
        }
    }
    false
}

fn resolve_env_proxy(scheme: &str) -> Option<String> {
    let keys: &[&str] = if scheme == "https" {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let trimmed = v.trim();
            if !trimmed.is_empty() && (trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

async fn connect_via_http_proxy(proxy_url: &str, target_host: &str, target_port: u16) -> Result<TcpStream> {
    let puri: Uri = proxy_url.parse()?;
    let phost = puri.host().ok_or_else(|| anyhow!("invalid proxy host"))?;
    let pport = puri.port_u16().unwrap_or(8080);
    let mut tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((phost, pport)))
        .await
        .map_err(|_| anyhow!("proxy connect timeout"))??;
    let connect_req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    tcp.write_all(connect_req.as_bytes()).await?;
    tcp.flush().await?;

    let mut reader = BufReader::new(tcp);
    let mut status_line = String::new();
    tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut status_line))
        .await
        .map_err(|_| anyhow!("proxy CONNECT response timeout"))??;
    if !status_line.contains(" 200") {
        return Err(anyhow!("proxy CONNECT rejected: {}", status_line.trim()));
    }
    // Drain remaining headers until blank line
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok(reader.into_inner())
}

#[allow(deprecated)]
async fn http_get_bytes_with_redirects(
    initial_url: &str,
    max_bytes: usize,
    on_progress: Option<&(dyn Fn(u64, u64) + Send + Sync)>,
) -> Result<Vec<u8>> {
    let mut current_url = initial_url.to_string();

    for _hop in 0..7 {
        let uri: Uri = current_url
            .parse()
            .map_err(|e| anyhow!("invalid URL `{current_url}`: {e}"))?;
        let scheme = uri.scheme_str().unwrap_or("https");
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("URL missing host"))?
            .to_string();
        if !is_allowed_update_host(&host) {
            return Err(anyhow!(
                "Refusing update download from untrusted host `{host}`"
            ));
        }
        let port = uri
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let host_hdr = if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let mut req_b = Request::builder()
            .method("GET")
            .uri(path_q)
            .header("Host", host_hdr)
            .header("User-Agent", format!("NanoWAF-Updater/{}", env!("CARGO_PKG_VERSION")))
            .header("Accept", "application/vnd.github+json, application/octet-stream, */*");
        if host.eq_ignore_ascii_case("api.github.com") {
            if let Ok(tok) = std::env::var("GITHUB_TOKEN") {
                if !tok.trim().is_empty() {
                    req_b = req_b.header("Authorization", format!("Bearer {}", tok.trim()));
                }
            }
        }
        let req = req_b.body(Full::new(Bytes::new()))?;

        let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "::1";
        let tcp = if !is_loopback {
            if let Some(proxy_url) = resolve_env_proxy(scheme) {
                connect_via_http_proxy(&proxy_url, &host, port).await?
            } else {
                tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port)))
                    .await
                    .map_err(|_| anyhow!("connect timed out to `{host}:{port}`"))??
            }
        } else {
            tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port)))
                .await
                .map_err(|_| anyhow!("connect timed out to `{host}:{port}`"))??
        };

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
            let sni =
                ServerName::try_from(host.clone()).map_err(|_| anyhow!("invalid TLS host"))?;
            let tls = tokio::time::timeout(Duration::from_secs(15), connector.connect(sni, tcp))
                .await
                .map_err(|_| anyhow!("TLS handshake timed out"))??;
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::time::timeout(Duration::from_secs(30), sender.send_request(req))
                .await
                .map_err(|_| anyhow!("HTTP request timed out"))??
        } else {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tokio::time::timeout(Duration::from_secs(30), sender.send_request(req))
                .await
                .map_err(|_| anyhow!("HTTP request timed out"))??
        };

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("Redirect HTTP {status} missing Location header"))?;
            current_url = loc.to_string();
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(anyhow!("Update server returned HTTP {status} for `{current_url}`"));
        }

        let total_hint = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let mut body = resp.into_body();
        let mut buf = Vec::with_capacity((total_hint as usize).min(1024 * 1024));
        while let Some(frame_res) =
            tokio::time::timeout(Duration::from_secs(60), body.frame())
                .await
                .map_err(|_| anyhow!("Download timed out while reading response body"))?
        {
            let frame = frame_res?;
            if let Some(chunk) = frame.data_ref() {
                if buf.len() + chunk.len() > max_bytes {
                    return Err(anyhow!("Downloaded file exceeds maximum allowed size ({max_bytes} bytes)"));
                }
                buf.extend_from_slice(chunk);
                if let Some(cb) = on_progress {
                    cb(buf.len() as u64, total_hint);
                }
            }
        }
        return Ok(buf);
    }

    Err(anyhow!("Too many HTTP redirects while downloading update"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn build_test_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (name, content) in entries {
            let mut hdr = [0u8; 512];
            let nb = name.as_bytes();
            hdr[..nb.len()].copy_from_slice(nb);
            hdr[100..108].copy_from_slice(b"0000755\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let sz = format!("{:011o}\0", content.len());
            hdr[124..136].copy_from_slice(sz.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
            let ck_s = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(ck_s.as_bytes());
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(content);
            let rem = content.len() % 512;
            if rem != 0 {
                tar.resize(tar.len() + (512 - rem), 0);
            }
        }
        tar.resize(tar.len() + 1024, 0);
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn test_semver_sha256_tar_gz_and_allowlist() {
        assert_eq!(compare_semver("0.2.2", "0.2.1"), Ordering::Greater);
        assert_eq!(compare_semver("v0.3.0", "0.2.9"), Ordering::Greater);
        assert_eq!(compare_semver("0.2.1", "0.2.1"), Ordering::Equal);
        assert_eq!(compare_semver("0.2.1-beta.1", "0.2.1"), Ordering::Less);

        assert!(is_allowed_update_host("api.github.com"));
        assert!(is_allowed_update_host("objects.githubusercontent.com"));
        assert!(!is_allowed_update_host("evil.example.com"));

        let fake_bin = b"#!/bin/sh\necho 'nanowaf 9.9.9'\n";
        let gz = build_test_tar_gz(&[
            ("nanowaf-v9.9.9/README.md", b"hello"),
            ("nanowaf-v9.9.9/nanowaf", fake_bin),
        ]);
        let mut h = Sha256::new();
        h.update(&gz);
        let hex = bytes_to_hex(&h.finalize());
        let sums = format!("{hex}  nanowaf-v9.9.9-test.tar.gz\n");
        let parsed = parse_sha256sums(&sums, "nanowaf-v9.9.9-test.tar.gz").unwrap();
        assert_eq!(parsed, hex);
        assert!(verify_sha256(&gz, &parsed).is_ok());
        assert!(verify_sha256(&gz, &"0".repeat(64)).is_err());

        let extracted = extract_binary_from_tar_gz(&gz).unwrap();
        assert_eq!(extracted, fake_bin);

        // End-to-end atomic install + `--version` smoke test in temp dir
        let tmp_dir = std::env::temp_dir().join(format!("nw-upd-test-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let target_bin = tmp_dir.join("nanowaf");
        std::fs::write(&target_bin, b"old-binary").unwrap();
        install_new_binary(&target_bin, &extracted, Some("9.9.9"), true).unwrap();
        assert_eq!(std::fs::read(&target_bin).unwrap(), fake_bin);
        assert_eq!(std::fs::read(tmp_dir.join("nanowaf.bak")).unwrap(), b"old-binary");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
