pub mod collection;
pub mod intake;
pub mod migrations;
pub mod query;
pub mod reclassify;
pub mod writer;

use crate::storage::query::SiteReport;
use crate::storage::writer::{WriterConfig, WriterHandle};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::OpenFlags;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("connection pool error: {0}")]
    Pool(#[from] r2d2::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid backup destination: {0}")]
    InvalidBackup(String),
}

pub struct SqliteStore {
    db_path: PathBuf,
    writer: WriterHandle,
    read_pool: Pool<SqliteConnectionManager>,
}

impl SqliteStore {
    pub fn open(cfg: WriterConfig) -> Result<Self, StorageError> {
        Self::open_inner(cfg, true)
    }

    /// CLI catalog imports and reclassification must not replay another
    /// process's in-flight inbox.
    pub fn open_maintenance(cfg: WriterConfig) -> Result<Self, StorageError> {
        Self::open_inner(cfg, false)
    }

    fn open_inner(cfg: WriterConfig, ingest: bool) -> Result<Self, StorageError> {
        let db_path = cfg.db_path.clone();
        let writer = WriterHandle::open(cfg, ingest)?;

        let manager = SqliteConnectionManager::file(&db_path)
            .with_flags(OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)
            .with_init(|conn| {
                conn.execute_batch(
                    "PRAGMA query_only = ON;
                     PRAGMA busy_timeout = 5000;
                     PRAGMA mmap_size = 67108864;",
                )
            });

        let read_pool = Pool::builder().max_size(4).build(manager)?;
        Ok(Self {
            db_path,
            writer,
            read_pool,
        })
    }

    /// Open a short-lived WAL read-write connection for low-frequency catalog mutations
    /// (`db_sites`, `db_goals`, `db_webhooks`).
    pub fn open_write_conn(&self) -> Result<rusqlite::Connection, StorageError> {
        let conn = rusqlite::Connection::open(&self.db_path)?;
        conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;")?;
        Ok(conn)
    }

    pub fn writer(&self) -> &WriterHandle {
        &self.writer
    }

    pub fn set_retention(&self, retention_days: u32, rollup_retention_days: Option<u32>) {
        self.writer
            .set_retention(retention_days, rollup_retention_days);
    }

    pub fn retention_days(&self) -> (u32, Option<u32>) {
        self.writer.retention_days()
    }

    pub fn read_conn(
        &self,
    ) -> Result<r2d2::PooledConnection<SqliteConnectionManager>, StorageError> {
        Ok(self.read_pool.get()?)
    }

    pub fn get_kv_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare("SELECT value FROM kv_settings WHERE key = ?1")?;
        let mut rows = stmt.query([key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn set_kv_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let conn = self.open_write_conn()?;
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO kv_settings (key, value, updated_ts) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_ts = excluded.updated_ts",
            rusqlite::params![key, value, now],
        )?;
        Ok(())
    }

    pub fn list_site_goals(
        &self,
        site_id: &str,
    ) -> Result<Vec<crate::config::GoalConfig>, StorageError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT name, event, path FROM db_goals WHERE site_id = ?1 ORDER BY created_ts ASC, name ASC",
        )?;
        let rows = stmt.query_map([site_id], |r| {
            Ok(crate::config::GoalConfig {
                name: r.get(0)?,
                event: r.get(1)?,
                path: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn upsert_site_goal(
        &self,
        site_id: &str,
        name: &str,
        event: Option<&str>,
        path: Option<&str>,
    ) -> Result<(), StorageError> {
        let conn = self.open_write_conn()?;
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO db_goals (site_id, name, event, path, created_ts)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(site_id, name) DO UPDATE SET event = excluded.event, path = excluded.path",
            rusqlite::params![site_id, name, event, path, now],
        )?;
        Ok(())
    }

    pub fn delete_site_goal(&self, site_id: &str, name: &str) -> Result<(), StorageError> {
        let conn = self.open_write_conn()?;
        conn.execute(
            "DELETE FROM db_goals WHERE site_id = ?1 AND name = ?2",
            rusqlite::params![site_id, name],
        )?;
        Ok(())
    }

    pub fn add_annotation(
        &self,
        site_id: &str,
        ts: i64,
        label: &str,
        kind: &str,
        note: Option<&str>,
    ) -> Result<i64, StorageError> {
        let conn = self.open_write_conn()?;
        conn.execute(
            "INSERT INTO site_annotations (site_id, ts, label, kind, note) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![site_id, ts, label, kind, note],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_annotations(
        &self,
        site_id: &str,
        from_ts: i64,
        to_ts: i64,
    ) -> Result<Vec<query::Annotation>, StorageError> {
        let conn = self.read_conn()?;
        Ok(query::query_annotations(&conn, site_id, from_ts, to_ts)?)
    }

    pub fn delete_annotation(&self, site_id: &str, id: i64) -> Result<bool, StorageError> {
        let conn = self.open_write_conn()?;
        let changed = conn.execute(
            "DELETE FROM site_annotations WHERE site_id = ?1 AND id = ?2",
            rusqlite::params![site_id, id],
        )?;
        Ok(changed > 0)
    }

    pub fn list_site_funnels(
        &self,
        site_id: &str,
    ) -> Result<Vec<query::FunnelConfig>, StorageError> {
        let conn = self.read_conn()?;
        Ok(query::query_site_funnels_config(&conn, site_id)?)
    }

    pub fn upsert_site_funnel(
        &self,
        site_id: &str,
        name: &str,
        steps: &[query::FunnelStepConfig],
    ) -> Result<(), StorageError> {
        let conn = self.open_write_conn()?;
        let steps_json = serde_json::to_string(steps).unwrap_or_else(|_| "[]".to_string());
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO site_funnels (site_id, name, steps_json, created_ts)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(site_id, name) DO UPDATE SET
                steps_json = excluded.steps_json,
                created_ts = excluded.created_ts",
            rusqlite::params![site_id, name, steps_json, now],
        )?;
        Ok(())
    }

    pub fn delete_site_funnel(&self, site_id: &str, name: &str) -> Result<bool, StorageError> {
        let conn = self.open_write_conn()?;
        let changed = conn.execute(
            "DELETE FROM site_funnels WHERE site_id = ?1 AND name = ?2",
            rusqlite::params![site_id, name],
        )?;
        Ok(changed > 0)
    }

    pub fn list_kv_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, StorageError> {
        let conn = self.read_conn()?;
        let pattern = format!("{prefix}%");
        let mut stmt = conn.prepare("SELECT key, value FROM kv_settings WHERE key LIKE ?1")?;
        let rows = stmt
            .query_map([pattern], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn delete_kv_setting(&self, key: &str) -> Result<(), StorageError> {
        let conn = self.open_write_conn()?;
        conn.execute("DELETE FROM kv_settings WHERE key = ?1", [key])?;
        Ok(())
    }

    pub fn query_report(
        &self,
        site_id: &str,
        from_ts: i64,
        to_ts: i64,
        limit: usize,
    ) -> Result<SiteReport, StorageError> {
        let conn = self.read_conn()?;
        Ok(query::query_site_report(
            &conn, site_id, from_ts, to_ts, limit,
        )?)
    }

    /// Open a standalone read-only connection to an existing DB file (used by `derecho query`).
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<rusqlite::Connection, StorageError> {
        let conn = rusqlite::Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
        Ok(conn)
    }

    /// Take a consistent online snapshot of a live WAL SQLite database using `sqlite3_backup_*`.
    /// Stages into a sibling temporary file and atomically renames into `dst_path`.
    /// Rejects same-file targets and existing destinations unless `overwrite` is `true`.
    pub fn backup_online(
        src_path: impl AsRef<Path>,
        dst_path: impl AsRef<Path>,
        overwrite: bool,
    ) -> Result<(), StorageError> {
        let src_path = src_path.as_ref();
        let dst_path = dst_path.as_ref();

        if dst_path.exists() && !overwrite {
            return Err(StorageError::InvalidBackup(format!(
                "{} already exists (pass --force to overwrite)",
                dst_path.display()
            )));
        }

        let src_canon = std::fs::canonicalize(src_path)?;
        if dst_path.exists()
            && let Ok(dst_canon) = std::fs::canonicalize(dst_path)
            && dst_canon == src_canon
        {
            return Err(StorageError::InvalidBackup(
                "backup destination cannot be the live source database".to_string(),
            ));
        }

        let parent = dst_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;

        let tmp_name = format!(
            ".{}.tmp.{}.{}",
            dst_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("derecho-backup"),
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_path = parent.join(tmp_name);

        let res = (|| -> Result<(), StorageError> {
            let src = Self::open_readonly(&src_canon)?;
            let mut dst = rusqlite::Connection::open(&tmp_path)?;
            let backup = rusqlite::backup::Backup::new(&src, &mut dst)?;
            backup.run_to_completion(100, std::time::Duration::from_millis(10), None)?;
            drop(backup);
            drop(dst);
            drop(src);
            std::fs::rename(&tmp_path, dst_path)?;
            Ok(())
        })();

        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{EventSource, IngestEvent, TrafficKind};
    use tempfile::tempdir;

    #[test]
    fn writer_dedups_and_queries_exact_uniques_and_ai_crawlers() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("test.db");

        let store = SqliteStore::open(WriterConfig {
            db_path,
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        let ts = 1_733_300_000;
        let visitor = [1u8; 16];

        // Server hit + matching JS beacon should merge into 1 hybrid pageview.
        let srv_hit = IngestEvent {
            site_id: "default".into(),
            ts,
            visitor_hash: visitor,
            path: "/".into(),
            status: 200,
            bytes: 3000,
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
            utm_source: None,
            utm_medium: None,
            utm_campaign: None,
            asn: None,
            viewport: None,
            source: EventSource::Server,
            event_name: None,
            ..Default::default()
        };
        let js_hit = IngestEvent {
            source: EventSource::Js,
            bytes: 0,
            viewport: Some("1920x1080".into()),
            ..srv_hit.clone()
        };
        let crawler_hit = IngestEvent {
            site_id: "default".into(),
            ts,
            visitor_hash: [2u8; 16],
            path: "/docs".into(),
            status: 200,
            bytes: 8192,
            referrer_host: None,
            traffic_kind: TrafficKind::AiCrawler,
            bot_name: Some("ClaudeBot".into()),
            bot_verified: Some(true),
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
        };

        assert!(
            store
                .writer()
                .try_send_events(vec![srv_hit, js_hit, crawler_hit])
        );
        store.writer().flush_blocking();

        let report = store
            .query_report("default", ts - 3600, ts + 3600, 10)
            .unwrap();
        assert_eq!(report.overview.pageviews, 1);
        assert_eq!(report.overview.hybrid_views, 1);
        assert_eq!(report.overview.unique_visitors, 1);
        assert_eq!(report.overview.ai_referral_views, 1);
        assert_eq!(report.overview.ai_crawler_hits, 1);
        assert_eq!(report.ai_crawlers.len(), 1);
        assert_eq!(report.ai_crawlers[0].bot_name, "ClaudeBot");
        assert_eq!(report.ai_crawlers[0].bytes, 8192);

        // Verify recent events + fleet summary + online WAL backup.
        let conn = store.read_conn().unwrap();
        let recent = query::query_recent_events(&conn, "default", 10).unwrap();
        assert_eq!(recent.len(), 2);

        let fleet =
            query::query_fleet_summary(&conn, &["default".into()], ts - 3600, ts + 3600).unwrap();
        assert_eq!(fleet.len(), 1);
        assert_eq!(fleet[0].pageviews, 1);

        let backup_path = dir.path().join("backup.db");
        SqliteStore::backup_online(dir.path().join("test.db"), &backup_path, false).unwrap();
        // Existing destination without overwrite must be refused.
        assert!(
            SqliteStore::backup_online(dir.path().join("test.db"), &backup_path, false).is_err()
        );
        // Backing up onto the live source DB must be refused even with overwrite=true.
        assert!(
            SqliteStore::backup_online(
                dir.path().join("test.db"),
                dir.path().join("test.db"),
                true
            )
            .is_err()
        );
        let bconn = SqliteStore::open_readonly(&backup_path).unwrap();
        let breport =
            query::query_site_report(&bconn, "default", ts - 3600, ts + 3600, 10).unwrap();
        assert_eq!(breport.overview.pageviews, 1);
        assert_eq!(breport.overview.ai_crawler_hits, 1);
    }

    #[test]
    fn server_404_probes_excluded_and_filtered_report_preserves_geo_and_goals() {
        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("invariants.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();
        let ts = chrono::Utc::now().timestamp();

        let make_ev = |path: &str, status: u16, source: EventSource, vh: [u8; 16]| IngestEvent {
            site_id: "s1".into(),
            ts,
            visitor_hash: vh,
            path: path.into(),
            status,
            bytes: 512,
            referrer_host: Some("news.ycombinator.com".into()),
            traffic_kind: TrafficKind::Human,
            bot_name: None,
            bot_verified: None,
            ai_referral: None,
            country: Some("US".into()),
            region: Some("TN".into()),
            city: Some("Gallatin".into()),
            browser: Some("Chrome".into()),
            os: Some("Linux".into()),
            device: Some("desktop".into()),
            utm_source: Some("newsletter".into()),
            utm_medium: Some("email".into()),
            utm_campaign: Some("launch".into()),
            asn: None,
            viewport: Some("1920x1080".into()),
            source,
            event_name: None,
            ..Default::default()
        };

        let js_view = make_ev("/pricing", 200, EventSource::Js, [1u8; 16]);
        let srv_unverified = make_ev("/unverified", 200, EventSource::Server, [2u8; 16]);
        let srv_redirect = make_ev("/pricing.html", 307, EventSource::Server, [1u8; 16]);
        let wp_probe = make_ev("/wp-login.php", 404, EventSource::Server, [3u8; 16]);
        let mut custom_ev = make_ev("/pricing", 200, EventSource::Js, [1u8; 16]);
        custom_ev.event_name = Some("contact_submitted".into());

        assert!(store.writer().try_send_events(vec![
            js_view,
            srv_unverified,
            srv_redirect,
            wp_probe,
            custom_ev
        ]));
        store.writer().flush_blocking();

        store
            .upsert_site_goal("s1", "Contact", Some("contact_submitted"), None)
            .unwrap();
        let goals = store.list_site_goals("s1").unwrap();
        assert_eq!(goals.len(), 1);

        let conn = store.read_conn().unwrap();
        // Auto report on a hybrid/JS site counts ONLY browser-verified views (1),
        // excludes both the unverified server 200 and the 404 scanner probe,
        // and still exposes the 404 probe in `error_pages`.
        let auto = query::query_site_report_auto(
            &conn,
            "s1",
            ts - 3600,
            ts + 3600,
            10,
            &query::ReportFilter::default(),
            &goals,
        )
        .unwrap();
        assert_eq!(auto.overview.pageviews, 1);
        assert_eq!(auto.sessions.pages_per_visit, 1.0);
        // Even with verified_only=false, server 307 redirect and 404 probe are excluded from
        // human pageviews (only js_view + srv_unverified = 2), while Requests slice still sees 3xx.
        let unverified_report = query::query_site_report_filtered(
            &conn,
            "s1",
            ts - 3600,
            ts + 3600,
            10,
            &query::ReportFilter {
                country: Some("US".into()),
                verified_only: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(unverified_report.overview.pageviews, 2);
        let req_slice = query::query_requests_slice(&conn, "s1", ts - 3600, ts + 3600, 10).unwrap();
        assert!(
            req_slice
                .status_buckets
                .iter()
                .any(|b| b.label == "3xx" && b.count == 1)
        );
        assert_eq!(auto.error_pages.len(), 1);
        assert_eq!(auto.error_pages[0].path, "/wp-login.php");
        assert_eq!(auto.goals.len(), 1);
        assert_eq!(auto.goals[0].conversions, 1);

        // Filtered report with country + utm_source preserves geo, geo_locations, campaigns, and goals.
        let filtered = query::query_site_report_auto(
            &conn,
            "s1",
            ts - 3600,
            ts + 3600,
            10,
            &query::ReportFilter {
                country: Some("US".into()),
                utm_source: Some("newsletter".into()),
                ..Default::default()
            },
            &goals,
        )
        .unwrap();
        assert_eq!(filtered.overview.pageviews, 1);
        assert_eq!(filtered.geo.len(), 1);
        assert_eq!(filtered.geo[0].country, "US");
        assert_eq!(filtered.geo_locations.len(), 1);
        assert_eq!(filtered.campaigns.len(), 1);
        assert_eq!(filtered.goals.len(), 1);
        assert_eq!(filtered.goals[0].conversions, 1);

        // Annotations roundtrip & appear in auto report.
        let ann_id = store
            .add_annotation("s1", ts, "Deployed v0.2.3", "deploy", Some("edge worker"))
            .unwrap();
        let with_ann = query::query_site_report_auto(
            &conn,
            "s1",
            ts - 3600,
            ts + 3600,
            10,
            &query::ReportFilter::default(),
            &goals,
        )
        .unwrap();
        assert_eq!(with_ann.audience.people, 1);
        assert_eq!(with_ann.audience.junk, 1);
        assert_eq!(with_ann.annotations.len(), 1);
        assert_eq!(with_ann.annotations[0].id, ann_id);
        assert_eq!(with_ann.annotations[0].label, "Deployed v0.2.3");
        assert!(store.delete_annotation("s1", ann_id).unwrap());
        assert!(
            store
                .list_annotations("s1", ts - 3600, ts + 3600)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn ordered_funnel_conversion_and_dropoff() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("funnel.db");
        let store = SqliteStore::open(WriterConfig {
            db_path,
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        let base_ts = 1_733_500_000;
        let mk_page = |v: u8, ts: i64, path: &str| IngestEvent {
            site_id: "f1".into(),
            ts,
            visitor_hash: [v; 16],
            path: path.into(),
            status: 200,
            bytes: 1000,
            referrer_host: None,
            traffic_kind: TrafficKind::Human,
            bot_name: None,
            bot_verified: None,
            source: EventSource::Js,
            country: Some("US".into()),
            region: None,
            city: None,
            ai_referral: None,
            event_name: None,
            browser: Some("Chrome".into()),
            os: Some("Linux".into()),
            device: Some("desktop".into()),
            utm_source: None,
            utm_medium: None,
            utm_campaign: None,
            asn: None,
            viewport: Some("1920x1080".into()),
            ..Default::default()
        };
        let mk_ev = |v: u8, ts: i64, path: &str, ev: &str| {
            let mut e = mk_page(v, ts, path);
            e.event_name = Some(ev.into());
            e
        };

        // v1: completes all 3 steps in order (/ -> /pricing -> signup)
        // v2: reaches / and /pricing, drops before signup
        // v3: reaches / only
        // v4: fires signup BEFORE /pricing (out of order -> stops at step 2)
        assert!(store.writer().try_send_events(vec![
            mk_page(1, base_ts, "/"),
            mk_page(1, base_ts + 10, "/pricing"),
            mk_ev(1, base_ts + 20, "/pricing", "signup"),
            mk_page(2, base_ts, "/"),
            mk_page(2, base_ts + 15, "/pricing/pro"),
            mk_page(3, base_ts, "/"),
            mk_page(4, base_ts, "/"),
            mk_ev(4, base_ts + 5, "/", "signup"),
            mk_page(4, base_ts + 10, "/pricing"),
        ]));
        store.writer().flush_blocking();

        store
            .upsert_site_funnel(
                "f1",
                "Signup Flow",
                &[
                    query::FunnelStepConfig {
                        label: "Home".into(),
                        kind: "page".into(),
                        target: "/".into(),
                    },
                    query::FunnelStepConfig {
                        label: "Pricing".into(),
                        kind: "page".into(),
                        target: "/pricing*".into(),
                    },
                    query::FunnelStepConfig {
                        label: "Signup".into(),
                        kind: "event".into(),
                        target: "signup".into(),
                    },
                ],
            )
            .unwrap();

        let conn = store.read_conn().unwrap();
        let report = query::query_site_report_auto(
            &conn,
            "f1",
            base_ts - 3600,
            base_ts + 3600,
            10,
            &query::ReportFilter::default(),
            &[],
        )
        .unwrap();

        assert_eq!(report.funnels.len(), 1);
        let f = &report.funnels[0];
        assert_eq!(f.name, "Signup Flow");
        assert_eq!(f.steps.len(), 3);
        assert_eq!(f.steps[0].visitors, 4);
        assert_eq!(f.steps[1].visitors, 3); // v1, v2 (/pricing/pro wildcard), v4
        assert_eq!(f.steps[2].visitors, 1); // only v1 fired signup AFTER /pricing
        assert_eq!(f.overall_conversion_pct, 25.0);

        assert!(store.delete_site_funnel("f1", "Signup Flow").unwrap());
        assert!(store.list_site_funnels("f1").unwrap().is_empty());
    }

    #[test]
    fn v12_backfill_and_impersonated_hits_move_to_junk_never_assistants() {
        use crate::wire::{AddressCheck, ClassificationBasis};

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("v12_test.db");
        let store = SqliteStore::open(WriterConfig {
            db_path: db_path.clone(),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        let now = chrono::Utc::now().timestamp();
        let hour = now - now.rem_euclid(3600);

        // 1. Seed a legacy pre-V12 row directly and run the V12 backfill SQL to verify history preservation.
        {
            let conn = store.open_write_conn().unwrap();
            conn.execute(
                "INSERT INTO stats_ai_crawlers_hourly (
                    site_id, hour_ts, bot_name, status_class, hits, bytes, verified_hits, spoofed_hits
                 ) VALUES ('s1', ?1, 'GPTBot', 200, 10, 10000, 6, 3)",
                [hour],
            )
            .unwrap();
            conn.execute_batch(
                "UPDATE stats_ai_crawlers_hourly
                 SET address_verified_hits = verified_hits,
                     impersonated_hits = spoofed_hits,
                     declared_hits = MAX(0, hits - verified_hits - spoofed_hits);",
            )
            .unwrap();
        }

        // 2. Ingest a verified ChatGPT-User hit, an impersonated ChatGPT-User hit, and a legacy
        //    (no-evidence-fields) ClaudeBot hit.
        let verified_assistant = IngestEvent {
            site_id: "s1".into(),
            ts: now,
            visitor_hash: [1; 16],
            path: "/docs".into(),
            status: 200,
            bytes: 2048,
            traffic_kind: TrafficKind::AiCrawler,
            bot_name: Some("ChatGPT-User".into()),
            bot_verified: Some(true),
            agent_id: Some("chatgpt-user".into()),
            basis: Some(ClassificationBasis::AddressVerified),
            address_check: Some(AddressCheck::InRange),
            ua_products: Some(vec!["Mozilla".into(), "ChatGPT-User".into()]),
            catalog_version: Some(crate::agents::catalog_version()),
            ..Default::default()
        };
        let impersonated_assistant = IngestEvent {
            site_id: "s1".into(),
            ts: now,
            visitor_hash: [2; 16],
            path: "/docs".into(),
            status: 200,
            bytes: 1024,
            traffic_kind: TrafficKind::Bot,
            bot_name: Some("Impersonating ChatGPT-User".into()),
            bot_verified: Some(false),
            agent_id: Some("chatgpt-user".into()),
            basis: Some(ClassificationBasis::Impersonated),
            address_check: Some(AddressCheck::OutOfRange),
            ua_products: Some(vec!["Mozilla".into(), "ChatGPT-User".into()]),
            catalog_version: Some(crate::agents::catalog_version()),
            ..Default::default()
        };
        // Legacy event from an older agent (no basis/agent_id/catalog_version)
        let legacy_crawler = IngestEvent {
            site_id: "s1".into(),
            ts: now,
            visitor_hash: [3; 16],
            path: "/blog".into(),
            status: 200,
            bytes: 512,
            traffic_kind: TrafficKind::AiCrawler,
            bot_name: Some("ClaudeBot".into()),
            bot_verified: None,
            ..Default::default()
        };

        assert!(store.writer().try_send_events(vec![
            verified_assistant,
            impersonated_assistant,
            legacy_crawler,
        ]));
        store.writer().flush_blocking();

        let report = store
            .query_report("s1", now - 3600, now + 3600, 10)
            .unwrap();

        // Valid AI hits = GPTBot (6 verified + 1 declared = 7) + ChatGPT-User (1 verified) + ClaudeBot (1 declared) = 9
        assert_eq!(report.overview.ai_crawler_hits, 9);
        // Junk (bot_hits) = GPTBot impersonated (3) + ChatGPT-User impersonated (1) = 4
        assert_eq!(report.overview.bot_hits, 4);

        let gpt = report
            .ai_crawlers
            .iter()
            .find(|c| c.bot_name == "GPTBot")
            .unwrap();
        assert_eq!(gpt.address_verified_hits, 6);
        assert_eq!(gpt.declared_hits, 1);
        assert_eq!(gpt.impersonated_hits, 3);
        assert_eq!(gpt.hits, 7);
        assert_eq!(gpt.basis, ClassificationBasis::AddressVerified);

        let chatgpt = report
            .ai_crawlers
            .iter()
            .find(|c| c.bot_name == "ChatGPT-User")
            .unwrap();
        assert_eq!(chatgpt.hits, 1);
        assert_eq!(chatgpt.impersonated_hits, 1);
        assert_eq!(chatgpt.role, crate::agents::AgentRole::Assistant);

        // Recent events expose basis and agent_id.
        let conn = store.read_conn().unwrap();
        let recent = query::query_recent_events(&conn, "s1", 10).unwrap();
        assert!(recent.iter().any(|e| {
            e.bot_name.as_deref() == Some("Impersonating ChatGPT-User")
                && e.basis == Some(ClassificationBasis::Impersonated)
                && e.agent_id.as_deref() == Some("chatgpt-user")
        }));
    }

    #[test]
    fn signed_datacenter_browser_agent_counts_as_one_assistant_in_all_modes_and_asymmetric_hybrid()
    {
        use crate::webbotauth::{
            SignerKey, SignerKeySet, ed25519_jwk_thumbprint, replace_signer_key_set,
        };
        use crate::wire::{ClassificationBasis, SignatureEvidence};
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
        use ed25519_dalek::{Signer, SigningKey};

        struct KeyResetGuard;
        impl Drop for KeyResetGuard {
            fn drop(&mut self) {
                replace_signer_key_set(SignerKeySet::default());
            }
        }
        let _guard = KeyResetGuard;

        let sk = SigningKey::from_bytes(&[21u8; 32]);
        let x_b64 = B64_URL.encode(sk.verifying_key().to_bytes());
        let thumbprint = ed25519_jwk_thumbprint(&x_b64);
        let mut key_set = SignerKeySet::default();
        key_set.insert_host_keys(
            "chatgpt.com".into(),
            vec![SignerKey {
                thumbprint: thumbprint.clone(),
                kid: None,
                x_b64url: x_b64,
            }],
            1_765_000_000,
        );
        replace_signer_key_set(key_set);

        let now = chrono::Utc::now().timestamp();
        let make_sig = |ts: i64| -> SignatureEvidence {
            let sig_agent = r#"sig1="https://chatgpt.com""#;
            let raw_params = format!(
                r#"("@authority" "signature-agent");created={};expires={};keyid="{}";alg="ed25519";tag="web-bot-auth""#,
                ts - 5,
                ts + 300,
                thumbprint
            );
            let base = format!(
                "\"@authority\": example.com\n\"signature-agent\": {sig_agent}\n\"@signature-params\": {raw_params}"
            );
            let sig = sk.sign(base.as_bytes());
            SignatureEvidence {
                signature: format!("sig1=:{}:", B64_STD.encode(sig.to_bytes())),
                signature_input: format!("sig1={raw_params}"),
                signature_agent: Some(sig_agent.into()),
                authority: Some("example.com".into()),
                method: Some("GET".into()),
                scheme: Some("https".into()),
                target_uri: Some("/pricing".into()),
            }
        };

        let make_dc_event =
            |site: &str, source: EventSource, vh: u8, signed: bool| -> IngestEvent {
                IngestEvent {
                    site_id: site.into(),
                    ts: now,
                    visitor_hash: [vh; 16],
                    path: "/pricing".into(),
                    status: 200,
                    bytes: if source == EventSource::Server {
                        2048
                    } else {
                        0
                    },
                    traffic_kind: TrafficKind::Bot,
                    bot_name: Some("Datacenter:AWS".into()),
                    basis: Some(ClassificationBasis::Network),
                    asn: Some(16509),
                    source,
                    catalog_version: Some(crate::agents::catalog_version()),
                    signature_evidence: signed.then(|| make_sig(now)),
                    ..Default::default()
                }
            };

        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("signed_modes.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        // 1. Logs-only (signed)
        // 2. Script-only (signed)
        // 3. Hybrid (both signed)
        // 4. Hybrid (page signed, beacon unsigned datacenter/human)
        // 5. Hybrid (page unsigned datacenter/human, beacon signed)
        assert!(store.writer().try_send_events(vec![
            make_dc_event("logs-only", EventSource::Server, 1, true),
            make_dc_event("script-only", EventSource::Js, 2, true),
            make_dc_event("hybrid-both", EventSource::Server, 3, true),
            make_dc_event("hybrid-both", EventSource::Js, 3, true),
            make_dc_event("hybrid-page-only", EventSource::Server, 4, true),
            make_dc_event("hybrid-page-only", EventSource::Js, 4, false),
            make_dc_event("hybrid-beacon-only", EventSource::Server, 5, false),
            make_dc_event("hybrid-beacon-only", EventSource::Js, 5, true),
        ]));
        store.writer().flush_blocking();

        for site in [
            "logs-only",
            "script-only",
            "hybrid-both",
            "hybrid-page-only",
            "hybrid-beacon-only",
        ] {
            let r = store
                .query_report(site, now - 3600, now + 3600, 10)
                .unwrap();
            assert_eq!(
                r.overview.ai_crawler_hits, 1,
                "site {site} expected 1 assistant"
            );
            let counts = r.evidence.as_ref().unwrap();
            assert_eq!((counts.claims, counts.signed, counts.checked), (1, 1, 0));
            assert_eq!(r.overview.pageviews, 0, "site {site} expected 0 people");
            assert_eq!(r.overview.bot_hits, 0, "site {site} expected 0 junk");
            assert_eq!(r.ai_crawlers.len(), 1);
            assert_eq!(r.ai_crawlers[0].bot_name, "ChatGPT-User");
            assert_eq!(r.ai_crawlers[0].basis, ClassificationBasis::Signed);
            assert_eq!(r.ai_crawlers[0].signed_hits, 1);
            assert_eq!(r.ai_crawlers[0].role, crate::agents::AgentRole::Assistant);
        }
    }

    #[test]
    fn unrecognised_signed_agent_flood_stays_within_per_site_hour_cap() {
        use crate::storage::writer::MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR;
        use crate::wire::SignatureEvidence;

        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("flood.db"),
            flush_interval_ms: 50,
            flush_batch_size: 200,
            dedup_window_secs: 0,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        let now = chrono::Utc::now().timestamp();
        let events: Vec<IngestEvent> = (0..100u32)
            .map(|i| IngestEvent {
                site_id: "s1".into(),
                ts: now,
                visitor_hash: [i as u8; 16],
                path: "/".into(),
                traffic_kind: TrafficKind::Human,
                source: EventSource::Server,
                signature_evidence: Some(SignatureEvidence {
                    signature: "sig1=:AAAA:".into(),
                    signature_input: format!(
                        r#"sig1=("@authority");created={now};keyid="k";alg="ed25519";tag="web-bot-auth""#
                    ),
                    signature_agent: Some(format!(r#"sig1="https://bot-{i}.example""#)),
                    authority: Some("example.com".into()),
                    method: Some("GET".into()),
                    scheme: Some("https".into()),
                    target_uri: Some("/".into()),
                }),
                ..Default::default()
            })
            .collect();

        assert!(store.writer().try_send_events(events));
        store.writer().flush_blocking();

        let report = store
            .query_report("s1", now - 3600, now + 3600, 10)
            .unwrap();
        assert_eq!(report.overview.bot_hits, 100);
        assert_eq!(report.overview.ai_crawler_hits, 0);
        assert_eq!(report.overview.pageviews, 0);

        let conn = store.read_conn().unwrap();
        let distinct_rows: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT bot_name) FROM stats_bots_hourly WHERE site_id = 's1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            distinct_rows as usize,
            MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR + 1
        );
        let overflow_hits: i64 = conn
            .query_row(
                "SELECT SUM(hits) FROM stats_bots_hourly WHERE site_id = 's1' AND bot_name = 'Unrecognised signed agent (other)'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            overflow_hits as usize,
            100 - MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR
        );
    }

    #[test]
    fn reclassification_moves_past_events_rebuilds_rollups_and_is_idempotent() {
        let _catalog_lock = crate::agents::CATALOG_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::agents::{
            AddressPolicy, AgentEntry, AgentRole, reset_to_builtin, set_config_agents,
        };
        use crate::storage::reclassify::ReclassifyOptions;
        use crate::wire::{ClassificationBasis, SignatureStatus};

        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                reset_to_builtin();
            }
        }
        let _guard = ResetGuard;
        reset_to_builtin();

        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("reclassify.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 0,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        let now = chrono::Utc::now().timestamp();
        let old_ts = now - 100 * 86_400; // outside 90d retention

        // Keep both moves in one UTC bucket even just after the hour.
        let event_hour = (now - 120).div_euclid(3600) * 3600;
        // Seed 3 events:
        // 1. Inside retention: Datacenter:AWS browser with ua_products containing `FutureAssist`
        // 2. Inside retention: Unrecognised signed agent from `later-signer.example`
        // 3. Outside retention (100d old): Datacenter:AWS browser with `FutureAssist` (must keep verdict!)
        assert!(store.writer().try_send_events(vec![
            IngestEvent {
                site_id: "s1".into(),
                ts: event_hour,
                visitor_hash: [1; 16],
                path: "/pricing".into(),
                status: 200,
                bytes: 2048,
                traffic_kind: TrafficKind::Bot,
                bot_name: Some("Datacenter:AWS".into()),
                basis: Some(ClassificationBasis::Network),
                ua_products: Some(vec![
                    "Mozilla".into(),
                    "Chrome".into(),
                    "FutureAssist".into(),
                ]),
                source: EventSource::Server,
                catalog_version: Some("2025-01-01.1".into()),
                ..Default::default()
            },
            IngestEvent {
                site_id: "s1".into(),
                ts: event_hour + 60,
                visitor_hash: [2; 16],
                path: "/docs".into(),
                status: 200,
                bytes: 1024,
                traffic_kind: TrafficKind::Bot,
                bot_name: Some("Unrecognised signed agent (later-signer.example)".into()),
                basis: Some(ClassificationBasis::UnverifiedSignature),
                signer: Some("later-signer.example".into()),
                signature: Some(SignatureStatus::Unverified),
                source: EventSource::Server,
                catalog_version: Some("2025-01-01.1".into()),
                ..Default::default()
            },
            IngestEvent {
                site_id: "s1".into(),
                ts: old_ts,
                visitor_hash: [3; 16],
                path: "/old".into(),
                status: 200,
                bytes: 512,
                traffic_kind: TrafficKind::Bot,
                bot_name: Some("Datacenter:AWS".into()),
                basis: Some(ClassificationBasis::Network),
                ua_products: Some(vec!["Mozilla".into(), "FutureAssist".into()]),
                source: EventSource::Server,
                catalog_version: Some("2025-01-01.1".into()),
                ..Default::default()
            },
        ]));
        store.writer().flush_blocking();

        let before = store
            .query_report("s1", now - 7200, now + 3600, 10)
            .unwrap();
        assert_eq!(before.overview.ai_crawler_hits, 0);
        assert_eq!(before.overview.bot_hits, 2);

        // Add `FutureAssist` (via UA token) and `LaterSigner` (via signer host) to the catalog.
        set_config_agents(vec![
            AgentEntry {
                id: "future-assist".into(),
                name: "FutureAssist".into(),
                operator: "Future".into(),
                role: crate::agents::AgentRole::Assistant,
                ua_tokens: vec!["futureassist".into()],
                signers: vec![],
                address_feed: None,
                fallback_cidrs: vec![],
                address_policy: AddressPolicy::Advisory,
                ai: None,
                min_derecho: None,
            },
            AgentEntry {
                id: "later-signer".into(),
                name: "LaterSigner".into(),
                operator: "Later".into(),
                role: crate::agents::AgentRole::Assistant,
                ua_tokens: vec![],
                signers: vec!["https://later-signer.example".into()],
                address_feed: None,
                fallback_cidrs: vec![],
                address_policy: AddressPolicy::Advisory,
                ai: None,
                min_derecho: None,
            },
        ])
        .unwrap();

        // 1. Dry-run reports moves without mutating DB or adding annotations.
        let dry = store
            .writer()
            .reclassify_blocking(ReclassifyOptions {
                site_id: Some("s1".into()),
                dry_run: true,
                retention_days: 90,
                batch_size: 10,
            })
            .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.scanned, 2);
        assert_eq!(dry.changed, 1);
        assert_eq!(dry.audience_moves.get("junk->assistants").copied(), Some(1));
        assert!(
            store
                .list_annotations("s1", now - 3600, now + 3600)
                .unwrap()
                .is_empty()
        );

        // 2. Real run updates raw_events, rebuilds hourly rollups, and adds timeline annotation.
        let real = store
            .writer()
            .reclassify_blocking(ReclassifyOptions {
                site_id: Some("s1".into()),
                dry_run: false,
                retention_days: 90,
                batch_size: 1, // exercise multi-batch pagination
            })
            .unwrap();
        assert!(!real.dry_run);
        assert_eq!(real.scanned, 2);
        assert_eq!(real.changed, 1);
        assert_eq!(real.affected_hours, 1);

        let after = store
            .query_report("s1", now - 7200, now + 3600, 10)
            .unwrap();
        assert_eq!(after.overview.ai_crawler_hits, 1);
        assert_eq!(after.overview.bot_hits, 1);
        assert_eq!(after.ai_crawlers.len(), 1);
        for row in &after.ai_crawlers {
            assert_eq!(row.basis, ClassificationBasis::Declared);
            assert_eq!(row.declared_hits, 1);
            assert_eq!(row.role, AgentRole::Assistant);
        }

        // Timeline annotation was recorded.
        let anns = store
            .list_annotations("s1", now - 3600, now + 3600)
            .unwrap();
        assert_eq!(anns.len(), 1);
        assert_eq!(anns[0].kind, "catalog");

        // 3. Repeated run is a 0-row no-op (idempotent).
        let repeat = store
            .writer()
            .reclassify_blocking(ReclassifyOptions {
                site_id: Some("s1".into()),
                dry_run: false,
                retention_days: 90,
                batch_size: 100,
            })
            .unwrap();
        assert_eq!(repeat.scanned, 0);
        assert_eq!(repeat.changed, 0);

        // 4. Event outside retention kept its original verdict.
        let conn = store.read_conn().unwrap();
        let old_kind: String = conn
            .query_row(
                "SELECT traffic_kind FROM raw_events WHERE path = '/old'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old_kind, "bot");
    }

    #[test]
    fn reclassification_rebuilds_sessions_and_daily_visitors_and_blocks_forged_wba_promotion() {
        let _catalog_lock = crate::agents::CATALOG_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::agents::{
            AddressPolicy, AgentEntry, AgentRole, reset_to_builtin, set_config_agents,
        };
        use crate::storage::reclassify::ReclassifyOptions;
        use crate::wire::{ClassificationBasis, SignatureStatus};

        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                reset_to_builtin();
            }
        }
        let _guard = ResetGuard;

        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("reclassify-sessions.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 0,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();
        let now = chrono::Utc::now().timestamp();
        let old_ver = "2025-01-01.1".to_string();

        // 1. Human pageview whose UA product will become a new AI assistant (creates session + daily_visitor).
        // 2. Known catalog signer (`chatgpt.com`) with Unverified signature ("Unverified signed agent")
        //    must NEVER be promoted to Declared AI on reclassification.
        assert!(store.writer().try_send_events(vec![
            IngestEvent {
                site_id: "s1".into(),
                ts: now - 300,
                visitor_hash: [42; 16],
                path: "/pricing".into(),
                status: 200,
                traffic_kind: TrafficKind::Human,
                basis: Some(ClassificationBasis::None),
                ua_products: Some(vec!["Mozilla".into(), "StealthAssist".into()]),
                source: EventSource::Js,
                catalog_version: Some(old_ver.clone()),
                ..Default::default()
            },
            IngestEvent {
                site_id: "s1".into(),
                ts: now - 250,
                visitor_hash: [43; 16],
                path: "/forged".into(),
                status: 200,
                traffic_kind: TrafficKind::Bot,
                bot_name: Some("Unverified signed agent (chatgpt.com)".into()),
                basis: Some(ClassificationBasis::UnverifiedSignature),
                signer: Some("chatgpt.com".into()),
                signature: Some(SignatureStatus::Unverified),
                source: EventSource::Server,
                catalog_version: Some(old_ver),
                ..Default::default()
            },
        ]));
        store.writer().flush_blocking();

        let before = store
            .query_report("s1", now - 7200, now + 3600, 10)
            .unwrap();
        assert_eq!(before.overview.pageviews, 1);
        assert_eq!(before.sessions.visits, 1);
        assert_eq!(before.overview.unique_visitors, 1);

        // Register `StealthAssist` in catalog and reclassify.
        set_config_agents(vec![AgentEntry {
            id: "stealth-assist".into(),
            name: "StealthAssist".into(),
            operator: "Test".into(),
            role: AgentRole::Assistant,
            ua_tokens: vec!["stealthassist".into()],
            signers: vec![],
            address_feed: None,
            fallback_cidrs: vec![],
            address_policy: AddressPolicy::Advisory,
            ai: None,
            min_derecho: None,
        }])
        .unwrap();

        let rep = store
            .writer()
            .reclassify_blocking(ReclassifyOptions {
                site_id: Some("s1".into()),
                dry_run: false,
                retention_days: 90,
                batch_size: 10,
            })
            .unwrap();
        // Only the StealthAssist human row changed; the forged/unverified chatgpt.com row did NOT.
        assert_eq!(rep.changed, 1);

        let after = store
            .query_report("s1", now - 7200, now + 3600, 10)
            .unwrap();
        assert_eq!(after.overview.pageviews, 0);
        assert_eq!(
            after.sessions.visits, 0,
            "reclassified human session must be removed"
        );
        assert_eq!(
            after.overview.unique_visitors, 0,
            "reclassified human daily visitor must be removed"
        );
        assert_eq!(after.overview.ai_crawler_hits, 1);
        assert_eq!(
            after.overview.bot_hits, 1,
            "unverified known signer must stay Junk"
        );

        let conn = store.read_conn().unwrap();
        let sess_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE site_id = 's1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let dv_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM daily_visitors WHERE site_id = 's1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sess_count, 0);
        assert_eq!(dv_count, 0);
    }

    #[test]
    fn audience_split_independent_of_limit_and_no_bot_404_double_count() {
        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("audience.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 0,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();
        let now = chrono::Utc::now().timestamp();

        let mut events = Vec::new();
        for i in 0..20u8 {
            events.push(IngestEvent {
                site_id: "aud".into(),
                ts: now - 60,
                visitor_hash: [i; 16],
                path: "/docs".into(),
                status: 200,
                traffic_kind: TrafficKind::AiCrawler,
                bot_name: Some("GPTBot".into()),
                source: EventSource::Server,
                ..Default::default()
            });
        }
        for i in 20..30u8 {
            events.push(IngestEvent {
                site_id: "aud".into(),
                ts: now - 60,
                visitor_hash: [i; 16],
                path: "/docs".into(),
                status: 200,
                traffic_kind: TrafficKind::AiCrawler,
                bot_name: Some("ChatGPT-User".into()),
                source: EventSource::Server,
                ..Default::default()
            });
        }
        // 1 bot 404 + 1 human server 404 + 1 human 200.
        events.push(IngestEvent {
            site_id: "aud".into(),
            ts: now - 60,
            visitor_hash: [90; 16],
            path: "/wp-login.php".into(),
            status: 404,
            traffic_kind: TrafficKind::Bot,
            bot_name: Some("Scanner".into()),
            source: EventSource::Server,
            ..Default::default()
        });
        events.push(IngestEvent {
            site_id: "aud".into(),
            ts: now - 60,
            visitor_hash: [91; 16],
            path: "/missing-page".into(),
            status: 404,
            traffic_kind: TrafficKind::Human,
            source: EventSource::Server,
            ..Default::default()
        });
        events.push(IngestEvent {
            site_id: "aud".into(),
            ts: now - 60,
            visitor_hash: [92; 16],
            path: "/".into(),
            status: 200,
            traffic_kind: TrafficKind::Human,
            source: EventSource::Server,
            ..Default::default()
        });
        // Separate site with ONLY a single bot 404 to verify zero double-counting.
        events.push(IngestEvent {
            site_id: "bot404".into(),
            ts: now - 60,
            visitor_hash: [99; 16],
            path: "/.env".into(),
            status: 404,
            traffic_kind: TrafficKind::Bot,
            bot_name: Some("Scanner".into()),
            source: EventSource::Server,
            ..Default::default()
        });

        assert!(store.writer().try_send_events(events));
        store.writer().flush_blocking();

        let r1 = store
            .query_report("aud", now - 7200, now + 3600, 1)
            .unwrap();
        let r20 = store
            .query_report("aud", now - 7200, now + 3600, 20)
            .unwrap();
        assert_eq!(r1.overview.ai_crawler_hits, 30);
        assert_eq!(r1.audience.crawlers, 20);
        assert_eq!(r1.audience.assistants, 10);
        assert_eq!(r1.audience.crawlers, r20.audience.crawlers);
        assert_eq!(r1.audience.assistants, r20.audience.assistants);
        assert_eq!(r1.audience.junk, r20.audience.junk);
        assert_eq!(r1.overview.bot_hits, 1);
        assert_eq!(
            r1.audience.junk, 2,
            "1 bot 404 + 1 human server 404 = 2 junk (not 3)"
        );

        let b404 = store
            .query_report("bot404", now - 7200, now + 3600, 10)
            .unwrap();
        assert_eq!(b404.overview.bot_hits, 1);
        assert_eq!(
            b404.audience.junk, 1,
            "single bot 404 must count once as junk, not twice"
        );

        // Verify query_site_report_auto uses the same hour-aligned window as overview
        // (regression test: an event in the hour before cur_from must not leak into audience).
        let auto_from = now - 24 * 3600;
        let auto_to = now;
        let conn = store.read_conn().unwrap();
        let auto_report = query::query_site_report_auto(
            &conn,
            "aud",
            auto_from,
            auto_to,
            1,
            &query::ReportFilter::default(),
            &[],
        )
        .unwrap();
        assert_eq!(
            auto_report.audience.crawlers + auto_report.audience.assistants,
            auto_report.overview.ai_crawler_hits,
            "auto report audience AI totals must match aligned overview AI hits"
        );
    }

    #[test]
    fn set_retention_updates_existing_writer_in_place() {
        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("retention.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 0,
            retention_days: 30,
            rollup_retention_days: Some(365),
        })
        .unwrap();
        assert_eq!(store.retention_days(), (30, Some(365)));
        store.set_retention(90, Some(730));
        assert_eq!(store.retention_days(), (90, Some(730)));
    }

    #[test]
    fn verified_report_aligns_sessions_goals_and_funnels_with_overview() {
        use crate::config::GoalConfig;
        use query::{FunnelConfig, FunnelStepConfig};

        let dir = tempdir().unwrap();
        let store = SqliteStore::open(WriterConfig {
            db_path: dir.path().join("parity.db"),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 0,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap();

        // Pick a timestamp 30 minutes past an hour boundary so `from_ts = to_ts - 8*3600`
        // precedes hour-aligned `cur_from = to_hour - 7*3600` by 30 minutes.
        let to_ts: i64 = 1_796_940_000 + 1800;
        let from_ts: i64 = to_ts - 8 * 3600;
        let cur_from: i64 = (to_ts - to_ts.rem_euclid(3600)) - 7 * 3600;
        let before_cur_from = cur_from - 600; // inside [from_ts, cur_from)
        let in_window = cur_from + 600;

        let make_ev =
            |ts: i64, visitor: u8, path: &str, status: u16, source: EventSource| IngestEvent {
                ts,
                site_id: "s1".into(),
                visitor_hash: [visitor; 16],
                path: path.into(),
                status,
                traffic_kind: TrafficKind::Human,
                source,
                ..Default::default()
            };

        assert!(store.writer().try_send_events(vec![
            // Visitor 1: hit `/` in the unaligned pre-window slice (must be excluded from overview, goals, funnels).
            make_ev(before_cur_from, 1, "/", 200, EventSource::Hybrid),
            // Visitor 2: 2 verified views (`/` and `/login`) + 1 unpaired server-only hit (`/extra`) + 1 server 302 on `/login`.
            make_ev(in_window, 2, "/", 200, EventSource::Hybrid),
            make_ev(in_window + 20, 2, "/extra", 200, EventSource::Server),
            make_ev(in_window + 30, 2, "/login", 302, EventSource::Server),
            make_ev(in_window + 40, 2, "/login", 200, EventSource::Js),
        ]));
        store.writer().flush_blocking();

        let goals = vec![GoalConfig {
            name: "Member Login".into(),
            path: Some("/login".into()),
            event: None,
        }];
        let funnels = vec![FunnelConfig {
            name: "Home to Login".into(),
            steps: vec![
                FunnelStepConfig {
                    label: "Home".into(),
                    kind: "page".into(),
                    target: "/".into(),
                },
                FunnelStepConfig {
                    label: "Login".into(),
                    kind: "page".into(),
                    target: "/login".into(),
                },
            ],
        }];

        let conn = store.read_conn().unwrap();
        let report = query::query_site_report_auto_with_funnels(
            &conn,
            "s1",
            from_ts,
            to_ts,
            10,
            &query::ReportFilter::default(),
            &goals,
            &funnels,
        )
        .unwrap();

        assert_eq!(report.overview.pageviews, 2);
        assert_eq!(report.overview.unique_visitors, 1);
        assert_eq!(report.sessions.visits, 1);
        assert!(
            (report.sessions.pages_per_visit - 2.0).abs() < 1e-6,
            "verified session pages_per_visit should match overview.pageviews (2.0), got {}",
            report.sessions.pages_per_visit
        );
        assert_eq!(report.goals.len(), 1);
        assert_eq!(
            report.goals[0].conversions, 1,
            "302 server redirect must not count as a page goal conversion"
        );
        assert_eq!(report.funnels.len(), 1);
        assert_eq!(
            report.funnels[0].steps[0].visitors, 1,
            "funnel step 1 must use aligned cur_from and not exceed overview.unique_visitors"
        );
        assert_eq!(report.funnels[0].steps[1].visitors, 1);

        // Visitor 3 on `s1`: server-only pageview + JS custom event (no verified pageview) must not count as a verified session.
        let mut custom_ev = make_ev(in_window + 50, 3, "/", 200, EventSource::Js);
        custom_ev.event_name = Some("clicked_cta".into());
        assert!(store.writer().try_send_events(vec![
            make_ev(in_window + 45, 3, "/", 200, EventSource::Server),
            custom_ev,
        ]));
        // Logs-only site `s2`: exercises `RAW_HUMAN_STATUS_SQL` in `query_goals` under `verified_only = false`
        // (server 302 redirect excluded, server 304 not-modified included).
        let mut s2_302 = make_ev(in_window + 10, 4, "/login", 302, EventSource::Server);
        s2_302.site_id = "s2".into();
        let mut s2_304 = make_ev(in_window + 20, 4, "/login", 304, EventSource::Server);
        s2_304.site_id = "s2".into();
        assert!(store.writer().try_send_events(vec![s2_302, s2_304]));
        store.writer().flush_blocking();

        let conn = store.read_conn().unwrap();
        let s1_after = query::query_site_report_auto_with_funnels(
            &conn,
            "s1",
            from_ts,
            to_ts,
            10,
            &query::ReportFilter::default(),
            &goals,
            &funnels,
        )
        .unwrap();
        assert_eq!(
            s1_after.sessions.visits, 1,
            "server-only pageview + JS custom event must not create a verified visit"
        );

        let s2_report = query::query_site_report_auto_with_funnels(
            &conn,
            "s2",
            from_ts,
            to_ts,
            10,
            &query::ReportFilter::default(),
            &goals,
            &[],
        )
        .unwrap();
        assert_eq!(
            s2_report.goals[0].conversions, 1,
            "logs-only page goal must exclude 302 redirect and count 304"
        );
    }
}
