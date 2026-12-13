//! Local diagnostics only. Never initialize a database or send paths to a hub.
use crate::agent::{oversized, tailer::file_inode};
use derecho_core::{
    config::{Config, Mode},
    storage::{collection, intake},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

#[derive(Serialize)]
pub struct Queue {
    pub pending: u64,
    pub quarantined: u64,
    pub evicted_total: u64,
    pub payload_bytes: u64,
    pub capacity_bytes: u64,
    pub delivery: Option<derecho_core::delivery::Delivery>,
}

impl Queue {
    pub fn detail(&self) -> String {
        let mut detail = format!(
            "{} pending events, {} quarantined, {} evicted since counting began, {} of {} used",
            self.pending,
            self.quarantined,
            self.evicted_total,
            units(self.payload_bytes),
            units(self.capacity_bytes)
        );
        if let Some(d) = &self.delivery {
            let fmt = |ts: Option<i64>| {
                ts.and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .unwrap_or_else(|| "unknown".into())
            };
            detail.push_str(&format!(
                " · last batch acknowledged {} · {} events used fallback salts since counting began",
                fmt(d.last_ack_ts),
                d.fallback_events_total
            ));
            if self.pending > 0 {
                detail.push_str(&format!(
                    " · oldest queued since {} · event time {}",
                    fmt(d.oldest_queued_ts),
                    fmt(d.head_event_ts)
                ));
                if d.oldest_queued_ts
                    .is_some_and(|t| chrono::Utc::now().timestamp().saturating_sub(t) >= 300)
                {
                    detail.push_str(" · Delivery delayed. Check hub connectivity.");
                }
            }
        }
        detail
    }
}

#[derive(Serialize)]
pub struct Source {
    number: usize,
    path: String,
    size_bytes: Option<u64>,
    unread_bytes: Option<u64>,
    large: Option<bool>,
    state: &'static str,
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history: Option<collection::History>,
}

fn units(bytes: u64) -> String {
    for (shift, unit) in [(40, "TiB"), (30, "GiB"), (20, "MiB"), (10, "KiB")] {
        if bytes >= 1 << shift {
            return format!("{:.1} {unit}", bytes as f64 / (1u64 << shift) as f64);
        }
    }
    format!("{bytes} B")
}

impl Source {
    pub fn poll_overdue(&self) -> bool {
        self.state == "poll_overdue"
    }

    // A snapshot cannot tell when the pending line arrived. Report stale
    // sampling as a warning, never as proof of a sustained commit failure.
    fn check_progress(&mut self, now: i64, threshold: u64, interval_ms: u64) {
        let Some(history) = &self.history else { return };
        let grace = 2 * interval_ms.clamp(100, 10_000).div_ceil(1000);
        let last = history.last_sampled_poll_ts;
        if self.state == "pending"
            && threshold > 0
            && last > 0
            && now > last
            && now.abs_diff(last) >= threshold.max(grace)
        {
            self.state = "poll_overdue";
        }
    }

    pub fn is_large(&self) -> bool {
        self.large == Some(true)
    }

    pub fn readable(&self) -> bool {
        self.error.is_none()
    }

    pub fn detail(&self) -> String {
        let mut text = format!("Log {} · {}", self.number, self.current_detail());
        if let Some(h) = &self.history {
            for (label, ts) in [
                ("sampled poll", Some(h.last_sampled_poll_ts)),
                ("last complete line", h.last_record_read_ts),
                ("rotation observed", h.last_rotation_ts),
                ("truncation observed", h.last_truncation_ts),
            ] {
                if let Some(time) = ts.and_then(|ts| chrono::DateTime::from_timestamp(ts, 0)) {
                    text.push_str(&format!(
                        " · {label} {}",
                        time.format("%Y-%m-%d %H:%M:%S UTC")
                    ));
                }
            }
            text.push_str(&format!(
                " · {} rejected since counting began",
                h.rejected_records_total
            ));
        }
        text
    }

    fn current_detail(&self) -> String {
        if let Some(err) = &self.error {
            return format!("cannot read: {err}");
        }
        let mut detail = format!(
            "{} · {}",
            units(self.size_bytes.unwrap()),
            self.state.replace('_', " ")
        );
        if let Some(n) = self.unread_bytes {
            detail.push_str(&format!(" · {} unread", units(n)));
        }
        if self.poll_overdue() {
            detail.push_str(" · Complete records are waiting. The last saved poll is overdue. Check the collector and storage permissions.");
        }
        if self.is_large() {
            detail.push_str(" · Large log file. Check rotation and free disk space.");
        }
        detail
    }

    pub fn print(&self) {
        println!("  {}  {}", self.path, self.detail());
    }

    fn inspect(
        &mut self,
        path: &Path,
        limit: Option<u64>,
        cursor: Option<(u64, u64)>,
    ) -> io::Result<()> {
        if !path.metadata()?.is_file() {
            return Err(io::Error::other("expected regular log file"));
        }
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("expected regular log file"));
        }
        let size = meta.len();
        self.size_bytes = Some(size);
        self.large = Some(oversized(size, limit));
        let Some((inode, offset)) = cursor else {
            return Ok(());
        };
        if inode != file_inode(&meta) {
            self.state = "rotation_detected";
        } else if offset > size {
            self.state = "truncation_detected";
        } else {
            let unread = size - offset;
            self.state = if unread == 0 {
                "caught_up"
            } else {
                // Only diagnose a partial line when we can check the entire tail.
                let mut buf = [0; 8192];
                file.seek(SeekFrom::Start(offset))?;
                let sample = unread.min(buf.len() as u64);
                let tail = &mut buf[..sample as usize];
                file.read_exact(tail)?;
                if tail.contains(&b'\n') {
                    "pending"
                } else if sample == unread {
                    "waiting_for_newline"
                } else {
                    "record_boundary_unknown"
                }
            };
            self.unread_bytes = Some(unread);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Snapshot {
    pub sources: Vec<Source>,
    pub queue: Option<Queue>,
    pub database_error: Option<String>,
}

#[derive(Default)]
struct Saved {
    cursor: Option<(u64, u64)>,
    history: Option<collection::History>,
}

// Keep the queue and all checkpoints on one SQLite snapshot. Release it
// before touching the logs so slow files never pin the WAL.
fn read_store(cfg: &Config, path: &Path, report: &mut Snapshot) -> rusqlite::Result<Vec<Saved>> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    report.queue = if cfg.mode == Mode::Agent {
        let delivery = if tx
            .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='delivery_state'")?
            .exists([])?
        {
            Some(crate::agent::spool::read_delivery(&tx)?)
        } else {
            None
        };
        Some(tx.query_row(
            "SELECT COUNT(*) FILTER (WHERE id NOT IN quarantined),
            (SELECT COUNT(*) FROM quarantined), (SELECT evictions FROM spool_losses WHERE id=1),
            COALESCE(SUM(bytes),0) FROM spool",
            [],
            |row| {
                Ok(Queue {
                    delivery,
                    pending: row.get(0)?,
                    quarantined: row.get(1)?,
                    evicted_total: row.get(2)?,
                    payload_bytes: row.get(3)?,
                    capacity_bytes: cfg.agent.spool_max_mb.max(1).saturating_mul(1024 * 1024),
                })
            },
        )?)
    } else {
        None
    };
    // Older databases still have usable checkpoints.
    let has_history = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='log_observations')",
        [],
        |r| r.get::<_, bool>(0),
    )?;
    let mut cursors = Vec::new();
    for src in &cfg.agent.sources {
        let key = src.path.to_string_lossy();
        let cursor = if cfg.mode == Mode::Agent {
            tx.query_row(
                "SELECT inode,offset FROM checkpoints WHERE path=?1",
                [key.as_ref()],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)),
            )
            .optional()?
        } else {
            intake::checkpoint(&tx, &key)?
        };
        let history = if has_history {
            collection::history(&tx, &key)?
        } else {
            None
        };
        cursors.push(Saved { cursor, history });
    }
    Ok(cursors)
}

pub fn snapshot(cfg: &Config) -> Snapshot {
    let mut report = Snapshot::default();
    let path = match cfg.mode {
        Mode::Server => return report,
        Mode::Standalone if cfg.agent.sources.is_empty() => return report,
        Mode::Standalone => &cfg.server.db_path,
        Mode::Agent => &cfg.agent.spool_path,
    };
    let mut cursors = vec![];
    let mut initial = "checkpoint_unavailable";
    // The standalone service's working directory may differ from the CLI's.
    if cfg.mode == Mode::Agent || path.is_absolute() {
        if matches!(path.try_exists(), Ok(false)) {
            initial = "waiting_for_first_poll";
        } else {
            match read_store(cfg, path, &mut report) {
                Ok(rows) => {
                    cursors = rows;
                    initial = "waiting_for_first_poll";
                }
                Err(e) => report.database_error = Some(format!("{}: {e}", path.display())),
            }
        }
    }
    let mut saved = cursors.into_iter();
    for src in &cfg.agent.sources {
        let row = saved.next().unwrap_or_default();
        let mut source = Source {
            number: report.sources.len() + 1,
            path: src.path.display().to_string(),
            size_bytes: None,
            unread_bytes: None,
            large: None,
            state: initial,
            error: None,
            history: row.history,
        };
        if let Err(e) = source.inspect(&src.path, cfg.agent.log_warn_mb, row.cursor) {
            source.state = "unreadable";
            source.error = Some(e.to_string());
        }
        source.check_progress(
            chrono::Utc::now().timestamp(),
            cfg.agent.stall_seconds(),
            cfg.agent.flush_interval_ms,
        );
        report.sources.push(source);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::spool::LocalSpool;
    use derecho_core::config::{LogFormat, LogSourceConfig};
    use sha2::{Digest, Sha256};

    fn setup(mode: Mode) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            mode,
            ..Config::default()
        };
        cfg.agent.spool_path = dir.path().join("spool");
        cfg.server.db_path = dir.path().join("analytics");
        cfg.agent.sources.push(LogSourceConfig {
            path: dir.path().join("access"),
            format: LogFormat::NginxJson,
            default_site_id: "default".into(),
        });
        (dir, cfg)
    }

    #[test]
    fn never_initialize_or_migrate_spool() {
        let (_dir, cfg) = setup(Mode::Agent);
        assert!(!snapshot(&cfg).sources[0].readable());
        assert!(!cfg.agent.spool_path.exists());
        File::create(&cfg.agent.sources[0].path).unwrap();
        let report = snapshot(&cfg);
        assert_eq!(report.sources[0].state, "waiting_for_first_poll");
        assert_eq!(report.sources[0].unread_bytes, None);
        assert!(report.queue.is_none());
        File::create(&cfg.agent.spool_path).unwrap();
        let report = snapshot(&cfg);
        assert!(report.database_error.is_some());
        assert_eq!(report.sources[0].state, "checkpoint_unavailable");
        assert_eq!(cfg.agent.spool_path.metadata().unwrap().len(), 0);
    }

    #[test]
    fn agent_queue_and_log_are_independent() {
        let (_dir, mut cfg) = setup(Mode::Agent);
        let path = &cfg.agent.sources[0].path;
        let file = File::create(path).unwrap();
        let inode = file_inode(&file.metadata().unwrap());
        file.set_len(1 << 30).unwrap();
        let spool = LocalSpool::open(&cfg.agent.spool_path, 1).unwrap();
        spool
            .save_checkpoint(path.to_str().unwrap(), inode, 1 << 30)
            .unwrap();
        Connection::open(&cfg.agent.spool_path)
            .unwrap()
            .execute_batch(
                "
            INSERT INTO spool(bytes,payload) VALUES (3,'abc'), (4,'abcd');
            INSERT INTO quarantined VALUES (2);
            UPDATE spool_losses SET evictions=5;",
            )
            .unwrap();
        let report = snapshot(&cfg);
        let q = report.queue.unwrap();
        assert_eq!(
            (q.pending, q.quarantined, q.evicted_total, q.payload_bytes),
            (1, 1, 5, 7)
        );
        let src = &report.sources[0];
        assert_eq!(src.state, "caught_up");
        assert_eq!(src.unread_bytes, Some(0));
        assert!(src.readable() && src.detail().contains("Large log"));
        cfg.agent.log_warn_mb = Some(0);
        assert_eq!(snapshot(&cfg).sources[0].large, Some(false));
        file.set_len(1).unwrap();
        let report = snapshot(&cfg);
        assert_eq!(report.sources[0].state, "truncation_detected");
        assert_eq!(report.sources[0].unread_bytes, None);
        spool
            .save_checkpoint(path.to_str().unwrap(), inode ^ 1, 0)
            .unwrap();
        let report = snapshot(&cfg);
        assert_eq!(report.sources[0].state, "rotation_detected");
        assert_eq!(report.sources[0].unread_bytes, None);
    }

    #[test]
    fn standalone_uses_analytics_checkpoint_and_waits_for_newline() {
        let (_dir, cfg) = setup(Mode::Standalone);
        let path = &cfg.agent.sources[0].path;
        std::fs::write(path, b"a\npart").unwrap();
        let db = Connection::open(&cfg.server.db_path).unwrap();
        derecho_core::storage::migrations::apply_migrations(&db).unwrap();
        let key = Sha256::digest(path.to_str().unwrap().as_bytes());
        db.execute(
            "INSERT INTO log_checkpoints VALUES (?1,?2,2)",
            rusqlite::params![&key[..], file_inode(&path.metadata().unwrap()) as i64],
        )
        .unwrap();
        let report = snapshot(&cfg);
        assert_eq!(report.sources[0].state, "waiting_for_newline");
        assert_eq!(report.sources[0].unread_bytes, Some(4));
        std::fs::write(path, b"a\npart\n").unwrap();
        assert_eq!(snapshot(&cfg).sources[0].state, "pending");
        assert!(!cfg.agent.spool_path.exists());
        std::fs::write(path, vec![b'x'; 8195]).unwrap();
        assert_eq!(snapshot(&cfg).sources[0].state, "record_boundary_unknown");
        db.execute("ALTER TABLE log_checkpoints RENAME TO old_table", [])
            .unwrap();
        let report = snapshot(&cfg);
        assert!(report.database_error.is_some());
        assert_eq!(report.sources[0].state, "checkpoint_unavailable");
        assert_eq!(report.sources[0].size_bytes, Some(8195));
    }

    #[test]
    fn missing_checkpoint_table_preserves_queue() {
        let (_dir, cfg) = setup(Mode::Agent);
        let _spool = LocalSpool::open(&cfg.agent.spool_path, 1).unwrap();
        let db = Connection::open(&cfg.agent.spool_path).unwrap();
        db.execute_batch("INSERT INTO spool(bytes,payload) VALUES (3,'abc'); ALTER TABLE checkpoints RENAME TO old_table").unwrap();
        let report = snapshot(&cfg);
        assert!(report.database_error.is_some());
        assert_eq!(report.queue.unwrap().pending, 1);
    }

    #[test]
    fn stale_sample_needs_complete_records_and_a_matching_checkpoint() {
        let (_dir, cfg) = setup(Mode::Agent);
        let path = &cfg.agent.sources[0].path;
        std::fs::write(path, b"partial").unwrap();
        let spool = LocalSpool::open(&cfg.agent.spool_path, 1).unwrap();
        let key = path.to_str().unwrap();
        let inode = file_inode(&path.metadata().unwrap());
        spool.save_checkpoint(key, inode, 0).unwrap();
        let db = Connection::open(&cfg.agent.spool_path).unwrap();
        let poll = collection::Poll {
            ts: 100,
            ..Default::default()
        };
        poll.record(&db, &collection::source_key(key)).unwrap();
        assert_eq!(snapshot(&cfg).sources[0].state, "waiting_for_newline");
        std::fs::write(path, b"complete\n").unwrap();
        let mut src = snapshot(&cfg).sources.pop().unwrap();
        assert!(src.poll_overdue());
        assert!(src.detail().contains("Complete records"));
        src.state = "pending";
        for (now, limit) in [(99, 300), (399, 300), (500, 0)] {
            src.check_progress(now, limit, 100);
            assert!(!src.poll_overdue());
        }
        src.check_progress(400, 300, 100);
        assert!(src.poll_overdue());
        spool.save_checkpoint(key, inode, 9).unwrap();
        assert_eq!(snapshot(&cfg).sources[0].state, "caught_up");
        spool.save_checkpoint(key, inode ^ 1, 0).unwrap();
        assert_eq!(snapshot(&cfg).sources[0].state, "rotation_detected");
    }
}
