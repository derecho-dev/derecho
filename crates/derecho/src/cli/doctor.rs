use super::health;
use derecho_core::config::{Config, Mode};
use reqwest::header::AUTHORIZATION;
use serde::Serialize;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Pass,
    Unverified,
    Warning,
    Failure,
}

impl Severity {
    fn from_ok(ok: bool) -> Self {
        if ok { Self::Pass } else { Self::Failure }
    }
}

impl CheckItem {
    fn new(name: impl Into<String>, severity: Severity, detail: String) -> Self {
        // Existing JSON consumers treat ok=false as a hard failure.
        Self {
            name: name.into(),
            ok: severity != Severity::Failure,
            severity,
            detail,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CheckItem {
    pub severity: Severity,
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub mode: Mode,
    pub checks: Vec<CheckItem>,
}

pub async fn run_doctor(
    config_path: &Path,
    json_output: bool,
    config_only: bool,
) -> anyhow::Result<bool> {
    let mut checks = Vec::new();

    let cfg = match Config::from_file(config_path) {
        Ok(c) => {
            checks.push(CheckItem::new(
                "config",
                Severity::Pass,
                format!("loaded valid config from {}", config_path.display()),
            ));
            c
        }
        Err(e) => {
            checks.push(CheckItem::new("config", Severity::Failure, e.to_string()));
            let report = DoctorReport {
                ok: false,
                mode: Mode::Standalone,
                checks,
            };
            print_doctor(&report, json_output);
            return Ok(false);
        }
    };

    if config_only {
        let report = DoctorReport {
            ok: true,
            mode: cfg.mode,
            checks,
        };
        print_doctor(&report, json_output);
        return Ok(true);
    }

    // Check database access in standalone / server modes.
    if matches!(cfg.mode, Mode::Standalone | Mode::Server) {
        let db_ok = if cfg.server.db_path.exists() {
            derecho_core::storage::SqliteStore::open_readonly(&cfg.server.db_path)
                .map(|_| format!("readable SQLite DB at {}", cfg.server.db_path.display()))
                .map_err(|e| e.to_string())
        } else {
            let parent = cfg
                .server
                .db_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if parent.exists() {
                Ok(format!(
                    "DB not yet created; parent dir {} exists",
                    parent.display()
                ))
            } else {
                Err(format!(
                    "parent directory {} does not exist",
                    parent.display()
                ))
            }
        };
        checks.push(CheckItem::new(
            "sqlite_db",
            Severity::from_ok(db_ok.is_ok()),
            db_ok.unwrap_or_else(|e| e),
        ));
    }

    // Check optional GeoIP database if configured for the active mode.
    let active_geo = match cfg.mode {
        Mode::Agent => cfg.agent.geoip_db_path.as_deref(),
        Mode::Server => cfg.server.geoip_db_path.as_deref(),
        Mode::Standalone => cfg
            .server
            .geoip_db_path
            .as_deref()
            .or(cfg.agent.geoip_db_path.as_deref()),
    };
    if let Some(geo_path) = active_geo {
        match derecho_core::geo::GeoIpResolver::open(geo_path) {
            Ok(_) => checks.push(CheckItem::new(
                "geoip_db",
                Severity::Pass,
                format!("loaded valid MMDB at {}", geo_path.display()),
            )),
            Err(e) => checks.push(CheckItem::new(
                "geoip_db",
                Severity::Failure,
                format!("{}: {e}", geo_path.display()),
            )),
        }
    }

    // Check log sources and Web Bot Auth signature header capture capability.
    let local = health::snapshot(&cfg);
    if cfg.mode == Mode::Agent || !local.sources.is_empty() {
        checks.push(delivery(&local, cfg.mode));
    }
    for (src, source) in cfg.agent.sources.iter().zip(local.sources) {
        use derecho_core::config::LogFormat;
        if matches!(src.format, LogFormat::NginxCombined | LogFormat::NginxJson) {
            let (severity, detail) = nginx_access(&src.path);
            checks.push(CheckItem::new(
                format!("rotation_access:{}", src.path.display()),
                severity,
                detail,
            ));
        }
        let (severity, detail) = if source.rotation_warning() {
            (
                Severity::Warning,
                "Rotated log still receiving writes. Check worker permissions and reopen logs."
                    .into(),
            )
        } else if let Some(ts) = source.observed() {
            (
                Severity::Pass,
                format!("Event collected from replacement log at Unix time {ts}."),
            )
        } else {
            (Severity::Unverified,"Awaiting a rotation and an event on the replacement. Check again after the next scheduled rotation.".into())
        };
        checks.push(CheckItem::new(
            format!("rotation_observed:{}", src.path.display()),
            severity,
            detail,
        ));
        checks.push(CheckItem::new(
            format!("log_source:{}", src.path.display()),
            if !source.readable() {
                Severity::Failure
            } else if source.is_large() || source.poll_overdue() || source.rotation_warning() {
                Severity::Warning
            } else {
                Severity::Pass
            },
            source.detail(),
        ));
        let sig_detail = match src.format {
            derecho_core::config::LogFormat::CaddyJson => {
                "supported (Caddy JSON captures Signature, Signature-Input, Signature-Agent)"
            }
            derecho_core::config::LogFormat::NginxJson => {
                "supported when nginx log_format includes sig/sig_input/sig_agent (see `derecho snippet nginx`)"
            }
            derecho_core::config::LogFormat::NginxCombined => {
                "not available (nginx combined logs omit Signature headers; switch to nginx_json or Caddy JSON)"
            }
        };
        checks.push(CheckItem::new(
            format!("signature_capture:{}", src.default_site_id),
            Severity::Pass,
            sig_detail.to_string(),
        ));
    }

    // Report active agent catalog version, feed, expiry warning, and Web Bot Auth signer key cache status.
    let (cat_ver, cat_agents, _) = derecho_core::agents::catalog_stats();
    let (cat_feed, cat_expires) = derecho_core::agents::catalog_feed_and_expiry();
    let cat_expired = derecho_core::agents::catalog_is_expired(chrono::Utc::now().timestamp());
    let cat_detail = if cat_expired {
        format!(
            "version {cat_ver} ({cat_feed} feed, {cat_agents} agents) — EXPIRED (expires={}, still in use)",
            cat_expires.unwrap_or(0)
        )
    } else {
        format!("version {cat_ver} ({cat_feed} feed, {cat_agents} agents)")
    };
    checks.push(CheckItem::new(
        "agent_catalog",
        Severity::from_ok(!cat_expired),
        cat_detail,
    ));
    let (signers, keys, key_ts) = derecho_core::webbotauth::signer_key_cache_stats();
    let key_detail = match key_ts {
        Some(ts) => format!("{signers} signer(s), {keys} key(s) cached (updated_ts={ts})"),
        None => format!("{signers} signer(s), {keys} key(s) cached (no refresh yet)"),
    };
    checks.push(CheckItem::new(
        "web_bot_auth_keys",
        Severity::Pass,
        key_detail,
    ));

    if cfg.mode == Mode::Standalone && !cfg.agent.sources.is_empty() {
        if let Some(detail) = local.database_error {
            checks.push(CheckItem::new(
                "standalone_checkpoints",
                Severity::Failure,
                detail,
            ));
        } else {
            checks.push(standalone_checkpoints(&cfg.server.db_path));
        }
    } else if cfg.mode == Mode::Agent {
        let path = &cfg.agent.spool_path;
        checks.push(match (local.database_error, local.queue) {
            (Some(error), _) => CheckItem::new("agent_spool", Severity::Failure, error),
            (_, Some(q)) => CheckItem::new(
                "agent_spool",
                if q.quarantined > 0
                    || q.delivery
                        .as_ref()
                        .and_then(|d| d.oldest_queued_ts)
                        .is_some_and(|t| chrono::Utc::now().timestamp().saturating_sub(t) >= 300)
                {
                    Severity::Warning
                } else {
                    Severity::Pass
                },
                format!(
                    "Readable spool at {} ({}). Write access was not tested.",
                    path.display(),
                    q.detail()
                ),
            ),
            (_, None) => spool_preflight(path),
        });
        let hub_url = cfg.agent.hub_url.trim_end_matches('/');
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()?;

        match client.get(format!("{hub_url}/healthz")).send().await {
            Ok(r) if r.status().is_success() => checks.push(CheckItem::new(
                "hub_healthz",
                Severity::Pass,
                format!("{hub_url}/healthz returned {}", r.status()),
            )),
            Ok(r) => checks.push(CheckItem::new(
                "hub_healthz",
                Severity::Failure,
                format!("{hub_url}/healthz returned {}", r.status()),
            )),
            Err(e) => checks.push(CheckItem::new(
                "hub_healthz",
                Severity::Failure,
                format!("unreachable: {e}"),
            )),
        }

        // Probe /ingest/v1/bot-ips so auth validation does not depend on any specific site ID.
        let mut auth_req = client.get(format!("{hub_url}/ingest/v1/bot-ips"));
        if !cfg.agent.token.is_empty() {
            auth_req = auth_req.header(AUTHORIZATION, format!("Bearer {}", cfg.agent.token));
        }
        match auth_req.send().await {
            Ok(r) if r.status().is_success() => checks.push(CheckItem::new(
                "hub_auth",
                Severity::Pass,
                "agent token accepted by hub".into(),
            )),
            Ok(r) => checks.push(CheckItem::new(
                "hub_auth",
                Severity::Failure,
                format!("hub rejected auth with {}", r.status()),
            )),
            Err(e) => checks.push(CheckItem::new(
                "hub_auth",
                Severity::Failure,
                format!("request failed: {e}"),
            )),
        }
    }

    let ok = checks.iter().all(|c| c.ok);
    let report = DoctorReport {
        ok,
        mode: cfg.mode,
        checks,
    };
    print_doctor(&report, json_output);
    Ok(ok)
}

fn delivery(local: &health::Snapshot, mode: Mode) -> CheckItem {
    let result = |severity, detail| CheckItem::new("delivery", severity, detail);
    let now = chrono::Utc::now().timestamp();
    let (ts, label) = if mode == Mode::Agent {
        let q = local.queue.as_ref();
        let d = q.and_then(|q| q.delivery.as_ref());
        if q.is_some_and(|q| q.quarantined > 0)
            || d.and_then(|d| d.oldest_queued_ts)
                .is_some_and(|ts| now.saturating_sub(ts) >= 300)
        {
            return result(
                Severity::Warning,
                "Delayed or quarantined events. Inspect status --json.".into(),
            );
        }
        (
            d.and_then(|d| d.last_ack_ts),
            "Hub acknowledged an agent batch",
        )
    } else {
        (
            local
                .sources
                .iter()
                .filter_map(|s| s.readiness.admitted_ts)
                .max(),
            "Standalone inbox accepted a log event",
        )
    };
    match ts {
        Some(ts) if (0..300).contains(&now.saturating_sub(ts)) => {
            result(Severity::Pass, format!("{label} at Unix time {ts}."))
        }
        _ => result(
            Severity::Unverified,
            "No delivery confirmed in the last five minutes. Check with a logged request.".into(),
        ),
    }
}

#[cfg(target_os = "linux")]
mod nginx;
fn nginx_access(path: &Path) -> (Severity, String) {
    #[cfg(target_os = "linux")]
    if let Some(check) = nginx::check(path) {
        return check;
    }
    (
        Severity::Unverified,
        format!(
            "Check directory traversal and file write access as the Nginx worker for {}.",
            path.display()
        ),
    )
}

fn spool_preflight(path: &Path) -> CheckItem {
    let (severity, detail) = match missing_spool(path) {
        Ok(Some(dir)) => (
            Severity::Pass,
            format!(
                "No spool at {}. Directory {} appears writable for this user. No files were created.",
                path.display(),
                dir.display()
            ),
        ),
        Ok(None) => (
            Severity::Warning,
            format!(
                "Could not verify whether the agent can create the spool at {}. A missing directory comes before `..`. Use an absolute agent.spool_path without `..` and rerun doctor as the agent user.",
                path.display()
            ),
        ),
        Err(error) => (
            Severity::Failure,
            format!(
                "Spool path {} failed the access check for this user: {error}",
                path.display()
            ),
        ),
    };
    CheckItem::new("agent_spool", severity, detail)
}

// LocalSpool creates missing ancestors. Check the first existing directory
// as the invoking user, without probing by creating a file.
fn missing_spool(path: &Path) -> std::io::Result<Option<&Path>> {
    use std::io::{Error, ErrorKind};
    if path.is_symlink() || path.file_name().is_none() {
        return Err(Error::other("expected a database file path"));
    }
    for dir in path.ancestors().skip(1) {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        let meta = match dir.metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound && !dir.is_symlink() => {
                // Walking past unresolved ".." could check an unrelated directory.
                if matches!(
                    dir.components().next_back(),
                    Some(std::path::Component::ParentDir)
                ) {
                    return Ok(None);
                }
                continue;
            }
            result => result?,
        };
        if !meta.is_dir() {
            return Err(Error::other("expected a parent directory"));
        }
        #[cfg(unix)]
        {
            use rustix::fs::{Access, access};
            access(dir, Access::WRITE_OK | Access::EXEC_OK)?;
        }
        #[cfg(not(unix))]
        if meta.permissions().readonly() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        return Ok(Some(dir));
    }
    Err(ErrorKind::NotFound.into())
}

fn print_doctor(report: &DoctorReport, json_output: bool) {
    if json_output {
        println!("{}", serde_json::to_string_pretty(report).unwrap());
        return;
    }
    println!(
        "derecho doctor ({:?}): {}",
        report.mode,
        if !report.ok {
            "FAILED"
        } else if report
            .checks
            .iter()
            .any(|c| c.severity == Severity::Warning)
        {
            "WARNINGS"
        } else if report
            .checks
            .iter()
            .any(|c| c.severity == Severity::Unverified)
        {
            "UNVERIFIED CHECKS"
        } else {
            "OK"
        }
    );
    for c in &report.checks {
        let icon = match c.severity {
            Severity::Pass => "✓",
            Severity::Unverified => "? unverified",
            Severity::Warning => "⚠",
            Severity::Failure => "✗",
        };
        println!("  {icon} {:24} {}", c.name, c.detail);
    }
}

// Doctor may run as a different user and in a different directory from
// the service. Never create or migrate standalone checkpoint files here.
fn standalone_checkpoints(path: &Path) -> CheckItem {
    if path.is_relative() {
        return CheckItem::new(
            "standalone_checkpoints",
            Severity::Warning,
            format!(
                "Skipped relative path {}. Set an absolute server.db_path to check the service checkpoint database.",
                path.display()
            ),
        );
    }
    let result = if matches!(path.try_exists(), Ok(false)) {
        Ok(format!(
            "Checkpoint database not yet created at {}",
            path.display()
        ))
    } else {
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .and_then(|db| {
                db.prepare("SELECT source, inode, offset FROM log_checkpoints LIMIT 1")?
                    .exists([])
            })
            .map(|_| format!("Checkpoint table readable at {}", path.display()))
    };
    CheckItem::new(
        "standalone_checkpoints",
        Severity::from_ok(result.is_ok()),
        result.unwrap_or_else(|e| format!("{}: {e}", path.display())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_is_not_a_failure_or_delivery_confirmation() {
        let mut local = health::Snapshot::default();
        let c = delivery(&local, Mode::Agent);
        assert_eq!(serde_json::to_value(&c).unwrap()["severity"], "unverified");
        assert!(c.ok);
        local.queue = Some(health::Queue {
            pending: 0,
            quarantined: 0,
            evicted_total: 0,
            payload_bytes: 0,
            capacity_bytes: 100,
            delivery: None,
        });
        assert_eq!(delivery(&local, Mode::Agent).severity, Severity::Unverified);
        local.queue.as_mut().unwrap().quarantined = 1;
        assert_eq!(delivery(&local, Mode::Agent).severity, Severity::Warning);
    }

    #[test]
    fn unresolved_parent_is_a_nonfatal_warning() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing/../other/spool.db");
        let check = spool_preflight(&path);
        let json = serde_json::to_value(check).unwrap();
        assert_eq!(json["severity"], "warning");
        assert_eq!(json["ok"], true);
        assert!(
            json["detail"]
                .as_str()
                .unwrap()
                .contains("Could not verify")
        );
        assert!(!dir.path().join("missing").exists());
        std::fs::create_dir(dir.path().join("missing")).unwrap();
        assert_eq!(spool_preflight(&path).severity, Severity::Pass);
    }

    #[test]
    fn spool_preflight_checks_existing_ancestor_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("missing/spool.db");
        assert_eq!(missing_spool(&nested).unwrap(), Some(dir.path()));
        assert!(!dir.path().join("missing").exists());
        let file = dir.path().join("file");
        std::fs::File::create(&file).unwrap();
        assert!(missing_spool(&file.join("spool.db")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
            if rustix::fs::access(dir.path(), rustix::fs::Access::WRITE_OK).is_err() {
                assert!(missing_spool(&nested).is_err());
            }
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[test]
    fn standalone_check_does_not_initialize_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool");
        assert!(
            standalone_checkpoints(Path::new("./spool"))
                .detail
                .contains("Skipped")
        );
        assert!(standalone_checkpoints(&path).ok);
        assert!(!path.exists());
        drop(rusqlite::Connection::open(&path).unwrap());
        assert!(!standalone_checkpoints(&path).ok);
        derecho_core::storage::migrations::apply_migrations(
            &rusqlite::Connection::open(&path).unwrap(),
        )
        .unwrap();
        assert!(standalone_checkpoints(&path).ok);
    }
}
