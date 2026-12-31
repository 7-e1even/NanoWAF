use anyhow::Result;
use clap::{Parser, Subcommand};
use nanowaf::admin::run_admin_server;
use nanowaf::bench::run_benchmark;
use nanowaf::config::{AppConfig, GuardMode};
use nanowaf::pipeline::NanoWafCore;
use nanowaf::proxy::run_proxy_server;
use nanowaf::types::RequestContext;
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "nanowaf",
    version,
    about = "Single-binary Rust reverse-proxy WAF with AST inspection, OpenAPI validation, and honeypot deception"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the NanoWAF reverse proxy and embedded Admin Console
    Serve {
        /// Path to TOML config file (uses built-in defaults if omitted)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Path to external hot-reloadable rules directory (default: ./rules)
        #[arg(long)]
        rules_dir: Option<String>,
        /// Override proxy listen address (e.g. 0.0.0.0:8080)
        #[arg(long)]
        proxy_listen: Option<String>,
        /// Override admin UI listen address (e.g. 127.0.0.1:9090)
        #[arg(long)]
        admin_listen: Option<String>,
        /// Override default upstream URL (e.g. http://127.0.0.1:3000)
        #[arg(long)]
        upstream: Option<String>,
        /// Override guard mode: deceive | block | monitor
        #[arg(long)]
        mode: Option<String>,
        /// Disable Admin Console authentication (for trusted local debugging only)
        #[arg(long, default_value_t = false)]
        no_auth: bool,
    },
    /// Export built-in default rule packs (web patches, agent sigs & honeypots) to disk
    ExportRules {
        /// Target directory to write external *.toml rule packs
        #[arg(default_value = "rules")]
        dir: PathBuf,
    },
    /// Convert a directory of Xray/Yarx YAML POCs into a hot-reloadable NanoWAF `*_traps.toml` pack
    ImportYarx {
        /// Directory containing Xray/Yarx *.yml POC files (e.g. ./references/yarx/pocs)
        pocs_dir: PathBuf,
        /// Destination TOML file path (drop inside rules/ ending with `_traps.toml` for auto hot-reload)
        #[arg(short, long, default_value = "rules/yarx_traps.toml")]
        output: PathBuf,
    },
    /// Train & OOD-validate a white-box NanoScore GBDT model (`models/nanoscore.json`) in pure Rust
    TrainModel {
        /// Optional BlazeHTTP corpus directory (automatically split 80/20 by Host for strict OOD hold-out!)
        #[arg(long)]
        blazehttp: Option<PathBuf>,
        /// Output JSON path for the trained white-box GBDT model
        #[arg(short, long, default_value = "models/nanoscore.json")]
        output: PathBuf,
    },
    /// Run built-in red-team detection, false-positive, anti-AI-agent, and speed benchmarks
    Bench {
        /// Number of iterations for single-core latency/throughput micro-benchmark
        #[arg(short, long, default_value_t = 10000)]
        iterations: usize,
        /// Optional path to BlazeHTTP testcases directory for real-world corpus evaluation
        #[arg(long)]
        blazehttp: Option<PathBuf>,
    },
    /// Inspect a single payload or request from the CLI with full explainable AST/token traces
    TestPayload {
        #[arg(short, long, default_value = "GET")]
        method: String,
        #[arg(short, long, default_value = "/api/test")]
        path: String,
        #[arg(short, long, default_value = "")]
        query: String,
        #[arg(short, long, default_value = "")]
        body: String,
    },
    /// Validate a TOML configuration file
    CheckConfig {
        path: PathBuf,
    },
    /// Validate all YAML vulnerability plugins in a repository directory and verify/regenerate index.json
    CheckPlugins {
        /// Plugin repository directory containing *.yaml files and index.json
        #[arg(short, long, default_value = "plugins")]
        dir: PathBuf,
        /// Regenerate index.json from the validated *.yaml files
        #[arg(long, default_value_t = false)]
        write_index: bool,
    },
    /// Run the built-in Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio
    Mcp {
        /// Optional path to TOML config file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Check for or install the latest NanoWAF release from GitHub (SHA-256 verified)
    Upgrade {
        /// Only check whether a newer release is available without installing
        #[arg(long, default_value_t = false)]
        check: bool,
        /// Install or switch to a specific release tag (e.g. v0.2.1)
        #[arg(long)]
        version: Option<String>,
        /// Reinstall even if already running the latest version
        #[arg(long, default_value_t = false)]
        force: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nanowaf=info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Serve {
            config,
            rules_dir,
            proxy_listen,
            admin_listen,
            upstream,
            mode,
            no_auth,
        } => {
            let config_path = config.clone();
            let mut cfg = match config {
                Some(p) => AppConfig::load_from_file(&p)?,
                None => AppConfig::default(),
            };
            if let Some(rd) = rules_dir {
                cfg.server.rules_dir = Some(rd);
            }
            if let Some(addr) = proxy_listen {
                cfg.server.proxy_listen = addr;
            }
            if let Some(addr) = admin_listen {
                cfg.server.admin_listen = addr;
            }
            if let Some(up) = upstream
                && let Some(first) = cfg.routes.first_mut()
            {
                first.upstream = up.clone();
                first.upstreams = vec![up];
            }
            if let Some(m) = mode {
                cfg.server.mode = match m.to_ascii_lowercase().as_str() {
                    "block" => GuardMode::Block,
                    "monitor" => GuardMode::Monitor,
                    _ => GuardMode::Deceive,
                };
            }
            if no_auth {
                cfg.server.admin_no_auth = true;
            }

            let core = NanoWafCore::with_config_path(cfg.clone(), config_path);
            core.rules.spawn_hot_reload_watcher();
            core.spawn_plugin_bootstrap();
            nanowaf::cluster::spawn_cluster_sync_loop(core.clone());
            let rs = core.rules.summary();
            info!(
                "Starting NanoWAF (mode={:?}, proxy={}, admin={}, rules_v{}: {} web, {} agent_ua, {} lures, {} traps, fp_chaos={})",
                cfg.server.mode,
                cfg.server.proxy_listen,
                cfg.server.admin_listen,
                rs.version,
                rs.web_rules_count,
                rs.agent_ua_signatures_count,
                rs.honeypot_lures_count,
                rs.honeypot_traps_count,
                rs.fingerprint_chaos_enabled
            );
            if let Some(pw) = core.generated_admin_password()
                && !cfg.server.admin_no_auth
            {
                info!("============================================================");
                info!("  NanoWAF Admin Console Initial Credentials");
                info!("  URL:      http://{}", cfg.server.admin_listen);
                info!("  Username: admin");
                info!("  Password: {}", pw);
                info!("  (Override with NANOWAF_ADMIN_PASSWORD or change in UI)");
                info!("============================================================");
            }

            let proxy_core = core.clone();
            let admin_core = core.clone();

            tokio::try_join!(
                run_proxy_server(proxy_core),
                run_admin_server(admin_core)
            )?;
        }
        Commands::ExportRules { dir } => {
            nanowaf::rules::export_default_rules(&dir)?;
            println!("Exported default NanoWAF rule packs to `{}`", dir.display());
        }
        Commands::ImportYarx { pocs_dir, output } => {
            let (toml_content, stats) = nanowaf::deception::import_yarx_pocs_to_toml(&pocs_dir)?;
            if let Some(parent) = output.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&output, toml_content)?;
            println!(
                "Converted {} traps from {} Yarx/Xray YAML POCs ({} skipped) -> `{}`",
                stats.traps_generated,
                stats.files_scanned,
                stats.files_skipped,
                output.display()
            );
        }
        Commands::TrainModel { blazehttp, output } => {
            nanowaf::bench::train_nanoscore_from_corpus(blazehttp.as_deref(), &output)?;
        }
        Commands::Bench {
            iterations,
            blazehttp,
        } => {
            run_benchmark(blazehttp.as_deref(), iterations);
        }
        Commands::TestPayload {
            method,
            path,
            query,
            body,
        } => {
            let core = NanoWafCore::new(AppConfig::default());
            let mut header_map = HashMap::new();
            let mut headers = Vec::new();
            if body.trim_start().starts_with('{') {
                header_map.insert("content-type".into(), "application/json".into());
                headers.push(("content-type".into(), "application/json".into()));
            }
            let ctx = RequestContext {
                request_id: uuid::Uuid::new_v4().to_string(),
                client_ip: "127.0.0.1".into(),
                method,
                raw_uri: if query.is_empty() {
                    path.clone()
                } else {
                    format!("{path}?{query}")
                },
                path,
                query,
                version: "HTTP/1.1".into(),
                headers,
                header_map,
                body: body.into_bytes(),
                route_name: "cli-test".into(),
                upstream: "http://127.0.0.1:3000".into(),
                ja4: None,
            };
            let decision = core.inspect_request(&ctx);
            println!("{}", serde_json::to_string_pretty(&decision)?);
        }
        Commands::CheckConfig { path } => {
            let cfg = AppConfig::load_from_file(&path)?;
            println!(
                "OK: config `{}` is valid ({} routes, mode={:?})",
                path.display(),
                cfg.routes.len(),
                cfg.server.mode
            );
        }
        Commands::CheckPlugins { dir, write_index } => {
            let report = nanowaf::plugins::validate_and_index_plugin_dir(&dir, write_index)?;
            println!(
                "OK: validated {} plugins ({} rules, {} traps, {} lures, {} ua_sigs) in `{}`{}",
                report.plugins_count,
                report.total_rules,
                report.total_traps,
                report.total_lures,
                report.total_ua_sigs,
                dir.display(),
                if report.index_written {
                    " [index.json regenerated]"
                } else {
                    " [index.json in sync]"
                }
            );
        }
        Commands::Mcp { config } => {
            let cfg = match config.as_ref() {
                Some(p) => AppConfig::load_from_file(p)?,
                None => AppConfig::default(),
            };
            let core = NanoWafCore::with_config_path(cfg, config);
            nanowaf::mcp::run_mcp_stdio_server(core).await?;
        }
        Commands::Upgrade {
            check,
            version,
            force,
        } => {
            nanowaf::updater::run_cli_upgrade(check, version, force).await?;
        }
    }

    Ok(())
}
