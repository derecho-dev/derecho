use clap::{Parser, Subcommand, ValueEnum};
use derecho::agent::{run_agent, run_standalone_tailers};
use derecho::cli::{
    doctor::run_doctor,
    health,
    query::run_query,
    snippet::print_snippet,
    upgrade::{UpgradeOptions, run_upgrade},
};
use derecho::server::{AppState, serve_listener};
use derecho_core::config::{Config, Mode};
use derecho_core::hash::{DailySaltStore, compute_visitor_hash, utc_day};
use derecho_core::storage::SqliteStore;
use derecho_core::storage::query::query_agents;
use derecho_core::storage::writer::WriterConfig;
use derecho_core::wire::{BatchPayload, EventSource, IngestEvent, SaltResponse, TrafficKind};
use rand::RngCore;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "derecho",
    version,
    about = "Lightweight single-binary Rust web analytics (agent / server / standalone)"
)]
struct Cli {
    /// Path to derecho.toml configuration file
    #[arg(short, long, global = true, default_value = "derecho.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum InitMode {
    Standalone,
    Server,
    Agent,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a starter derecho.toml with fresh random tokens
    Init {
        #[arg(long, value_enum, default_value_t = InitMode::Standalone)]
        mode: InitMode,
        #[arg(long)]
        force: bool,
    },
    /// Run all-in-one standalone mode (HTTP server + dashboard + optional local log tailers)
    Standalone,
    /// Run hub mode (accepts derecho agent batches + optional JS beacons)
    Server,
    /// Run agent mode (tails local logs into bounded spool and ships batches to hub)
    Agent,
    /// Verify config, log readability, SQLite/spool health, and hub connectivity
    Doctor {
        #[arg(long)]
        json: bool,
        /// Validate and parse only the TOML config file (no DB, log, GeoIP, or network checks)
        #[arg(long)]
        config_only: bool,
    },
    /// Show agent spool or hub fleet status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Query site analytics from local SQLite DB or remote hub
    Query {
        #[arg(long, default_value = "default")]
        site: String,
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        remote: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Print ready-to-drop config snippets (nginx, nginx-proxy, caddy, caddy-proxy, logrotate, systemd, systemd-standalone, systemd-server, systemd-agent, script, cloudflare-worker, cloudflare-pages, vercel-middleware, netlify-edge)
    Snippet { target: String },
    /// Take a consistent online SQLite backup snapshot of the live WAL database
    Backup {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Copy sites, goals, and webhooks from server.toml into SQLite for MCP/UI management
    ConfigImport,
    /// Hash a dashboard password (Argon2id) for server.toml `admin_password_hash`
    HashPassword,
    /// Download/refresh monthly DB-IP City Lite and ASN Lite `.mmdb` databases
    GeoipUpdate {
        /// Target directory (defaults to parent of configured `geoip_db_path`, or current directory)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Force re-download even if current month's stamp is already present
        #[arg(long)]
        force: bool,
    },
    /// Fire synthetic server + JS + AI-crawler hits against a running derecho instance to verify dedup
    TestHit {
        #[arg(long, default_value = "http://127.0.0.1:8090")]
        url: String,
        #[arg(long, default_value = "default")]
        site: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Download, verify (SHA-256 + minisign), and atomically replace the derecho binary
    Upgrade {
        /// Specific release tag to install (e.g. v0.2.0); defaults to latest stable
        #[arg(long)]
        version: Option<String>,
        /// Download source: "r2" (https://dl.derecho.dev) or "github"
        #[arg(long, default_value = "r2")]
        source: String,
        /// Override base download URL (defaults to https://dl.derecho.dev)
        #[arg(long)]
        base_url: Option<String>,
        /// Check for available updates without modifying the binary
        #[arg(long)]
        check: bool,
        /// Re-install even if already on the target version
        #[arg(long)]
        force: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Re-derive verdicts for stored events inside retention using the active agent catalog
    Reclassify {
        /// Optional site ID to limit reclassification to a single site
        #[arg(long)]
        site: Option<String>,
        /// Report how many events would move between audiences without modifying the database
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Init { mode, force } => run_init(&cli.config, mode, force)?,
        Commands::Standalone => {
            let mut cfg = load_or_default(&cli.config)?;
            cfg.mode = Mode::Standalone;
            run_hub(cfg, true).await?;
        }
        Commands::Server => {
            let mut cfg = load_or_default(&cli.config)?;
            cfg.mode = Mode::Server;
            run_hub(cfg, false).await?;
        }
        Commands::Agent => {
            let mut cfg = Config::from_file(&cli.config)?;
            cfg.mode = Mode::Agent;
            let cfg = Arc::new(cfg);
            let (tx, rx) = tokio::sync::watch::channel(false);
            let sig_handle = tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                let _ = tx.send(true);
            });
            tracing::info!(
                agent_id = %cfg.agent.agent_id,
                hub_url = %cfg.agent.hub_url,
                sources = cfg.agent.sources.len(),
                "starting derecho agent"
            );
            run_agent(cfg, rx).await?;
            sig_handle.abort();
        }
        Commands::Doctor { json, config_only } => {
            let ok = run_doctor(&cli.config, json, config_only).await?;
            if !ok {
                std::process::exit(1);
            }
        }
        Commands::Status { json } => {
            let cfg = Config::from_file(&cli.config)?;
            run_status(&cfg, json)?;
        }
        Commands::Query {
            site,
            hours,
            limit,
            remote,
            json,
        } => {
            let cfg = load_or_default(&cli.config)?;
            run_query(&cfg, &site, hours, limit, remote.as_deref(), json).await?;
        }
        Commands::Snippet { target } => print_snippet(&target, &cli.config)?,
        Commands::Backup { output, force } => {
            let cfg = load_or_default(&cli.config)?;
            SqliteStore::backup_online(&cfg.server.db_path, &output, force)?;
            println!(
                "Backed up {} -> {}",
                cfg.server.db_path.display(),
                output.display()
            );
        }
        Commands::HashPassword => {
            use std::io::{IsTerminal, Read, Write};
            let password = if std::io::stdin().is_terminal() {
                eprint!("Enter dashboard password: ");
                let _ = std::io::stderr().flush();
                let pw = read_password_tty()?;
                eprint!("Confirm password: ");
                let _ = std::io::stderr().flush();
                let confirm = read_password_tty()?;
                if pw != confirm {
                    anyhow::bail!("passwords do not match");
                }
                pw
            } else {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf.trim_end_matches(&['\r', '\n'][..]).to_string()
            };
            let hash =
                derecho_core::auth::hash_password(&password).map_err(|e| anyhow::anyhow!(e))?;
            println!("admin_password_hash = \"{hash}\"");
        }
        Commands::ConfigImport => {
            let cfg = Config::from_file(&cli.config)?;
            let store = derecho_core::storage::SqliteStore::open_maintenance(WriterConfig {
                db_path: cfg.server.db_path.clone(),
                flush_interval_ms: cfg.server.flush_interval_ms,
                flush_batch_size: cfg.server.flush_batch_size,
                dedup_window_secs: cfg.server.dedup_window_secs,
                retention_days: cfg.server.retention_days,
                rollup_retention_days: None,
            })?;
            let summary = derecho_core::catalog::RuntimeCatalog::import_from_toml(&cfg, &store)?;
            println!(
                "Imported {} site(s), {} goal(s), and {} webhook(s) into {}",
                summary.sites_imported,
                summary.goals_imported,
                summary.webhooks_imported,
                cfg.server.db_path.display()
            );
        }
        Commands::GeoipUpdate { dir, force } => {
            let cfg = load_or_default(&cli.config).unwrap_or_default();
            let (geo_path, asn_path) = if let Some(d) = dir {
                (
                    d.join("dbip-city-lite.mmdb"),
                    Some(d.join("dbip-asn-lite.mmdb")),
                )
            } else {
                (
                    cfg.server
                        .geoip_db_path
                        .or(cfg.agent.geoip_db_path)
                        .unwrap_or_else(|| PathBuf::from("./dbip-city-lite.mmdb")),
                    cfg.server.asn_db_path.or(cfg.agent.asn_db_path),
                )
            };
            match derecho::updater::update_geoip_files(&geo_path, asn_path.as_deref(), force)
                .await?
            {
                Some((_, ym)) => println!(
                    "updated DB-IP City & ASN Lite ({ym}) -> {}",
                    geo_path.display()
                ),
                None => println!(
                    "DB-IP City & ASN Lite already up to date at {}",
                    geo_path.display()
                ),
            }
        }
        Commands::Upgrade {
            version,
            source,
            base_url,
            check,
            force,
            json,
        } => {
            run_upgrade(UpgradeOptions {
                version,
                source,
                base_url,
                check,
                force,
                json,
            })
            .await?;
        }
        Commands::TestHit {
            url,
            site,
            token,
            json,
        } => {
            let loaded_cfg = Config::from_file(&cli.config).ok();
            let token = token.or_else(|| {
                loaded_cfg.as_ref().and_then(|c| {
                    c.server
                        .agent_tokens
                        .first()
                        .filter(|t| !t.is_empty())
                        .cloned()
                        .or_else(|| (!c.agent.token.is_empty()).then(|| c.agent.token.clone()))
                })
            });
            let admin_token = loaded_cfg.as_ref().and_then(|c| {
                (!c.server.admin_token.is_empty()).then(|| c.server.admin_token.clone())
            });
            run_test_hit(&url, &site, token.as_deref(), admin_token.as_deref(), json).await?;
        }
        Commands::Reclassify {
            site,
            dry_run,
            json,
        } => {
            let cfg = load_or_default(&cli.config)?;
            if cfg.server.db_path.to_string_lossy() != ":memory:"
                && let Some(parent) = cfg.server.db_path.parent()
            {
                let cache_path = if parent.as_os_str().is_empty() {
                    std::path::PathBuf::from("agent-catalog.json")
                } else {
                    parent.join("agent-catalog.json")
                };
                let _ = derecho::updater::load_cached_catalog(&cache_path);
            }
            if !cfg.server.custom_agents.is_empty() {
                derecho_core::agents::set_config_agents(cfg.server.custom_agents.clone())
                    .map_err(|e| anyhow::anyhow!(e))?;
            }
            let store = derecho_core::storage::SqliteStore::open_maintenance(WriterConfig {
                db_path: cfg.server.db_path.clone(),
                flush_interval_ms: cfg.server.flush_interval_ms,
                flush_batch_size: cfg.server.flush_batch_size,
                dedup_window_secs: cfg.server.dedup_window_secs,
                retention_days: cfg.server.retention_days,
                rollup_retention_days: None,
            })?;
            let report = store
                .writer()
                .reclassify_blocking(derecho_core::storage::reclassify::ReclassifyOptions {
                    site_id: site,
                    dry_run,
                    retention_days: cfg.server.retention_days,
                    ..Default::default()
                })
                .map_err(|e| anyhow::anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let mode_tag = if report.dry_run { " (dry-run)" } else { "" };
                println!(
                    "Reclassified{} against catalog {}: scanned {}, changed {}, affected hours {}",
                    mode_tag,
                    report.target_catalog_version,
                    report.scanned,
                    report.changed,
                    report.affected_hours
                );
                for (mv, cnt) in &report.audience_moves {
                    println!("  {mv}: {cnt}");
                }
            }
        }
    }

    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn load_or_default(path: &Path) -> anyhow::Result<Config> {
    match std::fs::metadata(path) {
        Ok(_) => Ok(Config::from_file(path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if path == Path::new("derecho.toml") {
                tracing::warn!(
                    path = %path.display(),
                    "derecho.toml not found; falling back to unauthenticated default config"
                );
                Ok(Config::default())
            } else {
                anyhow::bail!("config file not found: {}", path.display());
            }
        }
        Err(e) => anyhow::bail!("cannot read config file {}: {e}", path.display()),
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("drcho_{}", hex::encode(bytes))
}

fn run_init(path: &Path, mode: InitMode, force: bool) -> anyhow::Result<()> {
    if path.exists() && !force {
        anyhow::bail!(
            "{} already exists (pass --force to overwrite)",
            path.display()
        );
    }
    let mut cfg = Config {
        mode: match mode {
            InitMode::Standalone => Mode::Standalone,
            InitMode::Server => Mode::Server,
            InitMode::Agent => Mode::Agent,
        },
        ..Default::default()
    };
    let agent_token = random_token();
    cfg.server.agent_tokens = vec![agent_token.clone()];
    cfg.agent.token = agent_token;

    if cfg.mode != Mode::Agent {
        cfg.server.admin_token = random_token();
        use std::io::{IsTerminal, Write};
        if std::io::stdin().is_terminal() {
            eprint!("Set a dashboard password? (min 8 chars, leave blank to skip): ");
            let _ = std::io::stderr().flush();
            let pw = read_password_tty()?;
            if !pw.is_empty() {
                if pw.len() < 8 {
                    anyhow::bail!("password must be at least 8 characters");
                }
                eprint!("Confirm password: ");
                let _ = std::io::stderr().flush();
                let confirm = read_password_tty()?;
                if pw != confirm {
                    anyhow::bail!("passwords do not match");
                }
                cfg.server.admin_password_hash =
                    derecho_core::auth::hash_password(&pw).map_err(|e| anyhow::anyhow!(e))?;
            }
        }
    }

    let rendered = toml::to_string_pretty(&cfg)?;
    write_secret_file(path, rendered.as_bytes())?;
    println!(
        "Wrote {} (mode: {:?}, permissions: 0600)",
        path.display(),
        cfg.mode
    );
    Ok(())
}

fn write_secret_file(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    Ok(())
}

fn is_loopback_bind(bind: &str) -> bool {
    if let Ok(sock) = bind.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = bind
        .rsplit_once(':')
        .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
        .unwrap_or(bind);
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

async fn run_hub(cfg: Config, with_local_tailers: bool) -> anyhow::Result<()> {
    let cfg = Arc::new(cfg);
    let store = Arc::new(SqliteStore::open(WriterConfig {
        db_path: cfg.server.db_path.clone(),
        flush_interval_ms: cfg.server.flush_interval_ms,
        flush_batch_size: cfg.server.flush_batch_size,
        dedup_window_secs: cfg.server.dedup_window_secs,
        retention_days: cfg.server.retention_days,
        rollup_retention_days: None,
    })?);
    let salts = Arc::new(DailySaltStore::with_store(store.clone()));
    let asn_path = cfg
        .server
        .asn_db_path
        .clone()
        .or_else(|| cfg.agent.asn_db_path.clone());
    let geo_path = cfg
        .server
        .geoip_db_path
        .clone()
        .or_else(|| cfg.agent.geoip_db_path.clone());
    let initial_geo = geo_path.as_deref().and_then(|p| {
        let resolved_asn = asn_path.clone().or_else(|| {
            let sibling = p.parent()?.join("dbip-asn-lite.mmdb");
            sibling.exists().then_some(sibling)
        });
        match derecho_core::geo::GeoIpResolver::open_with_asn(p, resolved_asn.as_deref()) {
            Ok(r) => {
                tracing::info!(
                    path = %p.display(),
                    asn = ?resolved_asn.as_ref().map(|a| a.display().to_string()),
                    "loaded GeoIP database"
                );
                Some(r)
            }
            Err(e) => {
                tracing::warn!(error = %e, path = %p.display(), "failed to load GeoIP database");
                None
            }
        }
    });
    let initial_ver = geo_path
        .as_deref()
        .and_then(derecho::updater::read_geoip_stamp);
    let geo = derecho_core::geo::GeoIpHolder::new(initial_geo, initial_ver);

    if cfg.server.auto_update_geoip
        && let Some(gp) = geo_path
    {
        derecho::updater::spawn_geoip_auto_updater(gp, asn_path, geo.clone());
    }
    let catalog_cache_path = if cfg.server.db_path.to_string_lossy() != ":memory:" {
        Some(
            cfg.server
                .db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("agent-catalog.json"),
        )
    } else {
        None
    };
    if let Some(ref cache_path) = catalog_cache_path {
        if let Some(ver) = derecho::updater::load_cached_catalog(cache_path) {
            tracing::info!(version = %ver, "loaded cached agent catalog");
        }
        if let Some(dir) = cache_path.parent()
            && let Some(keys) =
                derecho::updater::load_cached_signer_keys(&dir.join("signer-keys.json"))
        {
            tracing::info!(keys, "loaded cached Web Bot Auth signer keys");
        }
    }
    if !cfg.server.custom_agents.is_empty() {
        match derecho_core::agents::set_config_agents(cfg.server.custom_agents.clone()) {
            Ok(ver) => tracing::info!(
                version = %ver,
                count = cfg.server.custom_agents.len(),
                "applied custom agent catalog overrides"
            ),
            Err(e) => tracing::warn!(error = %e, "failed applying custom agent catalog overrides"),
        }
    }
    derecho::updater::spawn_catalog_and_ip_refresher(
        cfg.server.auto_update_catalog,
        cfg.server.catalog_url.clone(),
        catalog_cache_path,
        Some(store.clone()),
        cfg.server.retention_days,
    );

    let db_pw_hash = store
        .get_kv_setting(derecho_core::auth::KV_ADMIN_PASSWORD_HASH)
        .ok()
        .flatten();
    let password_store = Arc::new(derecho_core::auth::PasswordStore::new(
        Some(cfg.server.admin_password_hash.clone()),
        db_pw_hash,
    ));

    let has_dashboard_auth =
        !cfg.server.admin_token.is_empty() || password_store.effective_hash().is_some();
    if !has_dashboard_auth && !is_loopback_bind(&cfg.server.bind) {
        anyhow::bail!(
            "refusing to bind non-loopback address '{}' with empty admin_token and no dashboard password; configure admin_token or admin_password_hash, or bind to 127.0.0.1",
            cfg.server.bind
        );
    }

    let catalog = derecho_core::catalog::RuntimeCatalog::load(&cfg, store.clone())?;

    if with_local_tailers && !cfg.agent.sources.is_empty() {
        let c = cfg.clone();
        let cat = catalog.clone();
        let s = store.clone();
        let sl = salts.clone();
        let g = geo.clone();
        tokio::spawn(async move {
            run_standalone_tailers(c, cat, s, sl, g).await;
        });
    }

    let listener = tokio::net::TcpListener::bind(&cfg.server.bind).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(
        mode = ?cfg.mode,
        addr = %local_addr,
        db = %cfg.server.db_path.display(),
        "derecho listening"
    );

    let script_probes = derecho::server::probe::new_probe_store();
    derecho::server::probe::spawn_daily_probe_loop(catalog.clone(), script_probes.clone());
    let webhooks = derecho::server::webhooks::WebhookDispatcher::start(catalog.webhook_configs());
    derecho::server::webhooks::spawn_alert_monitor(
        catalog.clone(),
        store.clone(),
        webhooks.clone(),
    );

    let state = AppState {
        config: cfg,
        catalog,
        store,
        salts,
        geo,
        script_probes,
        webhooks,
        login_limiter: Arc::new(derecho_core::auth::LoginRateLimiter::new(
            10,
            std::time::Duration::from_secs(300),
        )),
        password_store,
    };
    serve_listener(listener, state).await
}

#[derive(Serialize)]
struct StatusReport {
    mode: Mode,
    spool_depth: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue: Option<health::Queue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    collection_error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sources: Vec<health::Source>,
    agents: Vec<derecho_core::storage::query::AgentStatus>,
}

fn run_status(cfg: &Config, json_output: bool) -> anyhow::Result<()> {
    let local = health::snapshot(cfg);
    let spool_depth = local.queue.as_ref().map(|q| q.pending);

    let agents =
        if matches!(cfg.mode, Mode::Standalone | Mode::Server) && cfg.server.db_path.exists() {
            let conn = SqliteStore::open_readonly(&cfg.server.db_path)?;
            query_agents(&conn)?
        } else {
            vec![]
        };

    let report = StatusReport {
        mode: cfg.mode,
        spool_depth,
        queue: local.queue,
        collection_error: local.database_error,
        sources: local.sources,
        agents,
    };
    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    println!("derecho status ({:?})", report.mode);
    if let Some(err) = &report.collection_error {
        println!("  Collection diagnostics incomplete: {err}");
    }
    if let Some(queue) = report.queue {
        println!("  Local spool: {}", queue.detail());
    } else if cfg.mode == Mode::Agent && report.collection_error.is_none() {
        println!("  No local spool at {}", cfg.agent.spool_path.display());
    }
    for source in report.sources {
        source.print();
    }
    if cfg.mode == Mode::Agent {
        return Ok(());
    }
    if report.agents.is_empty() {
        println!("  Connected agents:  0");
    } else {
        println!("  Connected agents:  {}", report.agents.len());
        for a in &report.agents {
            println!(
                "    - {} (v{}, spool={}, events={})",
                a.agent_id, a.version, a.spool_depth, a.events_total
            );
            if !derecho_core::wire::is_edge_agent(&a.agent_id, &a.version) {
                let (_, note) = derecho_core::delivery::notice(
                    a.health.as_ref(),
                    a.health_received_ts,
                    chrono::Utc::now().timestamp(),
                );
                let stamp = |t| {
                    chrono::DateTime::from_timestamp(t, 0)
                        .map(|d| d.to_rfc3339())
                        .unwrap_or_else(|| "unknown".into())
                };
                println!(
                    "      Contact {} · last delivery {} · {note}",
                    stamp(a.last_seen_ts),
                    a.last_delivery_ts
                        .map(stamp)
                        .unwrap_or_else(|| "unknown".into())
                );
            }
        }
    }
    Ok(())
}

#[derive(Serialize)]
struct TestHitResult {
    rotation_tested: bool,
    ok: bool,
    hub_url: String,
    site_id: String,
    server_batch_accepted: usize,
    js_beacon_status: u16,
}

async fn run_test_hit(
    base_url: &str,
    site_id: &str,
    token: Option<&str>,
    admin_token: Option<&str>,
    json_output: bool,
) -> anyhow::Result<()> {
    let base = base_url.trim_end_matches('/');
    let client = reqwest::Client::new();

    // 1. Fetch hub's daily salt so our synthetic server hit matches the JS beacon hash.
    let mut salt_req = client.get(format!("{base}/ingest/v1/salt?site_id={site_id}"));
    if let Some(t) = token {
        salt_req = salt_req.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let salt_resp: SaltResponse = salt_req.send().await?.error_for_status()?.json().await?;
    let salt_bytes: [u8; 32] = hex::decode(&salt_resp.salt_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid salt from hub"))?;

    let test_ip = "203.0.113.42";
    let test_ua = "Mozilla/5.0 (derecho-test-hit)";
    let visitor_hash = compute_visitor_hash(&salt_bytes, site_id, test_ip, test_ua);
    let now = chrono::Utc::now().timestamp();
    let _day = utc_day(now);

    // 2. Send a synthetic server-side batch (1 human hit + 1 AI crawler hit).
    let batch = BatchPayload {
        agent_id: "derecho-test-hit".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        spool_depth: 0,
        batch_id: None,
        events: vec![
            IngestEvent {
                site_id: site_id.into(),
                ts: now,
                visitor_hash,
                path: "/derecho-smoke".into(),
                status: 200,
                bytes: 2048,
                referrer_host: Some("chatgpt.com".into()),
                traffic_kind: TrafficKind::Human,
                bot_name: None,
                bot_verified: None,
                ai_referral: Some("ChatGPT".into()),
                country: Some("US".into()),
                region: Some("TX".into()),
                city: Some("Tyler".into()),
                browser: Some("Chrome".into()),
                os: Some("macOS".into()),
                device: Some("desktop".into()),
                utm_source: Some("chatgpt".into()),
                utm_medium: Some("referral".into()),
                utm_campaign: None,
                asn: None,
                viewport: None,
                source: EventSource::Server,
                event_name: None,
                ..Default::default()
            },
            IngestEvent {
                site_id: site_id.into(),
                ts: now,
                visitor_hash: [0xEE; 16],
                path: "/derecho-smoke".into(),
                status: 200,
                bytes: 4096,
                referrer_host: None,
                traffic_kind: TrafficKind::AiCrawler,
                bot_name: Some("ClaudeBot".into()),
                bot_verified: Some(false),
                ai_referral: None,
                country: None,
                region: None,
                city: None,
                browser: None,
                os: None,
                device: None,
                utm_source: None,
                utm_medium: None,
                utm_campaign: None,
                asn: None,
                viewport: None,
                source: EventSource::Server,
                event_name: None,
                ..Default::default()
            },
        ],
    };
    let mut batch_req = client.post(format!("{base}/ingest/v1/batch")).json(&batch);
    if let Some(t) = token {
        batch_req = batch_req.header(AUTHORIZATION, format!("Bearer {t}"));
    }
    let ack: derecho_core::wire::BatchAck =
        batch_req.send().await?.error_for_status()?.json().await?;

    // 3. Fire matching JS beacon from the same synthetic IP + UA so they deduplicate to 1 hybrid hit.
    let js_resp = client
        .post(format!("{base}/api/event"))
        .header(CONTENT_TYPE, "application/json")
        .header(USER_AGENT, test_ua)
        .header("x-forwarded-for", test_ip)
        .body(
            serde_json::json!({
                "s": site_id,
                "p": "/derecho-smoke",
                "r": "https://chatgpt.com/",
                "w": "1440x900"
            })
            .to_string(),
        )
        .send()
        .await?;
    let js_status = js_resp.status().as_u16();

    // 4. Ask hub to flush so results are immediately visible.
    let mut flush_req = client.post(format!("{base}/api/v1/flush"));
    if let Some(adm) = admin_token {
        flush_req = flush_req.header(AUTHORIZATION, format!("Bearer {adm}"));
    }
    if let Ok(resp) = flush_req.send().await
        && resp.status() == reqwest::StatusCode::UNAUTHORIZED
        && !json_output
    {
        eprintln!(
            "warning: /api/v1/flush returned 401 (admin_token not configured); hits will flush on the next interval"
        );
    }

    let res = TestHitResult {
        rotation_tested: false,
        ok: ack.accepted == 2 && js_status == 202,
        hub_url: base.to_string(),
        site_id: site_id.to_string(),
        server_batch_accepted: ack.accepted,
        js_beacon_status: js_status,
    };
    if json_output {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!(
            "test-hit {}: server_batch_accepted={}, js_beacon_status={}",
            if res.ok { "OK" } else { "FAILED" },
            res.server_batch_accepted,
            res.js_beacon_status
        );
        println!("Direct ingestion only. This bypasses log collection and does not test rotation.");
    }
    if !res.ok {
        std::process::exit(1);
    }
    Ok(())
}

fn read_password_tty() -> anyhow::Result<String> {
    struct EchoGuard;
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            let _ = std::process::Command::new("stty").arg("echo").status();
        }
    }
    let _ = std::process::Command::new("stty").arg("-echo").status();
    let _guard = EchoGuard;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    eprintln!();
    Ok(line.trim_end_matches(&['\r', '\n'][..]).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bind_detection() {
        assert!(is_loopback_bind("127.0.0.1:8090"));
        assert!(is_loopback_bind("127.0.0.1:0"));
        assert!(is_loopback_bind("[::1]:8090"));
        assert!(is_loopback_bind("localhost:8090"));
        assert!(!is_loopback_bind("0.0.0.0:8090"));
        assert!(!is_loopback_bind("[::]:8090"));
        assert!(!is_loopback_bind("10.0.0.5:8090"));
    }

    #[cfg(unix)]
    #[test]
    fn write_secret_file_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("derecho-perm-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("server.toml");
        // Pre-create with 0644 to verify overwrite tightens permissions too.
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_secret_file(&path, b"admin_token = 'secret'\n").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
