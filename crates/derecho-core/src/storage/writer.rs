use super::intake::{self, Admission, Origin};
use crate::classify::apply_hub_authority;
use crate::dedup::{BurstScannerDetector, SlidingDeduplicator};
use crate::hash::utc_day;
use crate::storage::migrations::apply_migrations;
use crate::storage::reclassify::{ReclassifyOptions, ReclassifyReport, ReclassifySession};
use crate::wire::{ClassificationBasis, EventSource, IngestEvent, TrafficKind};
use chrono::Utc;
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

/// Maximum distinct unrecognised signed agent hostnames tracked per site per hour
/// in `stats_bots_hourly` before folding overflow into `"Unrecognised signed agent (other)"`.
pub const MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR: usize = 64;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum WriterMsg {
    Events(Vec<IngestEvent>),
    Admit {
        origin: Origin,
        events: Vec<IngestEvent>,
        reply: tokio::sync::oneshot::Sender<Admission>,
    },
    AgentHeartbeat {
        health: Option<Box<crate::delivery::Health>>,
        agent_id: String,
        version: String,
        spool_depth: u64,
        events_count: usize,
        site_counts: Vec<(String, usize)>,
        seen_at: i64,
    },
    /// Drain all pending dedup + buffered events to SQLite and signal completion.
    Flush(SyncSender<()>),
    /// Re-derive verdicts and rebuild affected hourly rollups through the single writer.
    Reclassify {
        opts: ReclassifyOptions,
        reply: Option<SyncSender<Result<ReclassifyReport, String>>>,
    },
    /// Drain everything and exit the writer thread cleanly.
    Shutdown(SyncSender<()>),
}

#[derive(Debug, Clone)]
pub struct WriterConfig {
    pub db_path: PathBuf,
    pub flush_interval_ms: u64,
    pub flush_batch_size: usize,
    pub dedup_window_secs: i64,
    pub retention_days: u32,
    /// Optional explicit retention (in days) for hourly rollups and `daily_visitors`.
    /// When `None`, defaults to `max(2 * retention_days, 1095)` (3 years).
    pub rollup_retention_days: Option<u32>,
}

pub struct WriterHandle {
    pub(super) tx: SyncSender<WriterMsg>,
    pub(super) ingest: bool,
    retention: Arc<(AtomicU32, AtomicU32)>,
    join: Option<JoinHandle<()>>,
}

impl WriterHandle {
    pub fn spawn(cfg: WriterConfig) -> rusqlite::Result<Self> {
        Self::open(cfg, true)
    }

    pub(super) fn open(cfg: WriterConfig, ingest: bool) -> rusqlite::Result<Self> {
        // Ensure parent directory exists and migrations succeed synchronously before returning.
        if let Some(parent) = cfg.db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&cfg.db_path)?;
        apply_migrations(&conn)?;
        tighten_db_permissions(&cfg.db_path);
        // Serialize replay with shutdown, including asynchronous Cloud LRU
        // eviction. Never use an advisory lock on the SQLite file itself.
        let lease = if ingest && cfg.db_path != std::path::Path::new(":memory:") {
            let lease = (|| -> std::io::Result<_> {
                let mut name = cfg.db_path.canonicalize()?.into_os_string();
                name.push(".writer.lock");
                let file = std::fs::File::options()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(name)?;
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match file.try_lock() {
                        Ok(()) => break,
                        Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Ok(file)
            })()
            .map_err(|e| {
                rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    Some(format!("cannot acquire inbox writer lock: {e}")),
                )
            })?;
            Some(lease)
        } else {
            None
        };
        let recovered = if ingest {
            intake::recover(&conn)?
        } else {
            Vec::new()
        };

        let retention = Arc::new((
            AtomicU32::new(cfg.retention_days),
            AtomicU32::new(cfg.rollup_retention_days.unwrap_or(0)),
        ));
        let loop_retention = Arc::clone(&retention);

        let (tx, rx) = mpsc::sync_channel::<WriterMsg>(256);
        let join = thread::Builder::new()
            .name("derecho-writer".to_string())
            .spawn(move || {
                let _lease = lease;
                run_writer_loop(conn, rx, cfg, loop_retention, recovered)
            })
            .expect("failed to spawn derecho-writer thread");

        Ok(Self {
            ingest,
            tx,
            retention,
            join: Some(join),
        })
    }

    /// Update retention settings in place on the single active writer without replacing it.
    pub fn set_retention(&self, retention_days: u32, rollup_retention_days: Option<u32>) {
        self.retention.0.store(retention_days, Ordering::Relaxed);
        self.retention
            .1
            .store(rollup_retention_days.unwrap_or(0), Ordering::Relaxed);
    }

    pub fn retention_days(&self) -> (u32, Option<u32>) {
        let raw = self.retention.0.load(Ordering::Relaxed);
        let rollup = self.retention.1.load(Ordering::Relaxed);
        (raw, if rollup == 0 { None } else { Some(rollup) })
    }

    /// Non-blocking enqueue into the bounded ingestion channel.
    /// Returns `false` if the channel is full (backpressure).
    pub fn try_send_events(&self, events: Vec<IngestEvent>) -> bool {
        if events.is_empty() {
            return true;
        }
        self.tx.try_send(WriterMsg::Events(events)).is_ok()
    }

    pub fn try_send_heartbeat(
        &self,
        agent_id: String,
        version: String,
        spool_depth: u64,
        events_count: usize,
        site_counts: Vec<(String, usize)>,
        seen_at: i64,
    ) {
        self.try_send_health(
            agent_id,
            version,
            spool_depth,
            events_count,
            site_counts,
            seen_at,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn try_send_health(
        &self,
        agent_id: String,
        version: String,
        spool_depth: u64,
        events_count: usize,
        site_counts: Vec<(String, usize)>,
        seen_at: i64,
        health: Option<crate::delivery::Health>,
    ) {
        let _ = self.tx.try_send(WriterMsg::AgentHeartbeat {
            health: health.map(Box::new),
            agent_id,
            version,
            spool_depth,
            events_count,
            site_counts,
            seen_at,
        });
    }

    /// Force-flush all pending deduplication buffers and queued events to SQLite.
    pub fn flush_blocking(&self) {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.tx.send(WriterMsg::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
    }

    /// Run reclassification synchronously through the single writer thread.
    pub fn reclassify_blocking(&self, opts: ReclassifyOptions) -> Result<ReclassifyReport, String> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.tx
            .send(WriterMsg::Reclassify {
                opts,
                reply: Some(tx),
            })
            .map_err(|_| "writer channel closed".to_string())?;
        rx.recv()
            .map_err(|_| "writer exited before replying".to_string())?
    }

    /// Queue a non-blocking background reclassification pass through the single writer thread.
    pub fn try_send_reclassify(&self, opts: ReclassifyOptions) -> bool {
        self.tx
            .try_send(WriterMsg::Reclassify { opts, reply: None })
            .is_ok()
    }

    pub fn shutdown(mut self) {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.tx.send(WriterMsg::Shutdown(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for WriterHandle {
    fn drop(&mut self) {
        if let Some(j) = self.join.take() {
            let (done_tx, done_rx) = mpsc::sync_channel(1);
            if self.tx.send(WriterMsg::Shutdown(done_tx)).is_ok() {
                let _ = done_rx.recv_timeout(Duration::from_secs(5));
            }
            let _ = j.join();
        }
    }
}

fn current_retention(retention: &(AtomicU32, AtomicU32)) -> (u32, Option<u32>) {
    let raw = retention.0.load(Ordering::Relaxed);
    let rollup = retention.1.load(Ordering::Relaxed);
    (raw, if rollup == 0 { None } else { Some(rollup) })
}

fn run_writer_loop(
    mut conn: Connection,
    rx: mpsc::Receiver<WriterMsg>,
    cfg: WriterConfig,
    retention: Arc<(AtomicU32, AtomicU32)>,
    recovered: Vec<(i64, IngestEvent)>,
) {
    let flush_interval = Duration::from_millis(cfg.flush_interval_ms.max(50));
    let mut dedup = SlidingDeduplicator::new(cfg.dedup_window_secs);
    let mut burst = BurstScannerDetector::default();
    let mut ready_buf: Vec<IngestEvent> = Vec::with_capacity(cfg.flush_batch_size);
    let mut last_flush = Instant::now();
    let mut last_dedup_drain = Instant::now();
    let mut last_prune = Instant::now();
    let max_retry_buf = (cfg.flush_batch_size * 10).max(10_000);

    // Initial prune on startup.
    let (raw_days, rollup_days) = current_retention(&retention);
    if let Err(e) = prune_old_raw_events(&conn, raw_days, rollup_days) {
        tracing::warn!(error = %e, "failed initial raw_events retention prune");
    }

    #[allow(clippy::type_complexity)]
    let mut active_reclassify: Option<(
        ReclassifySession,
        Option<SyncSender<Result<ReclassifyReport, String>>>,
    )> = None;

    let mut deferred = None;
    let mut recovery = Some(recovered).filter(|v| !v.is_empty());
    loop {
        let timeout = if active_reclassify.is_some() {
            Duration::ZERO
        } else {
            flush_interval.saturating_sub(last_flush.elapsed())
        };
        let message = if recovery.is_some() {
            Ok(WriterMsg::Events(Vec::new()))
        } else if let Some(msg) = deferred.take() {
            Ok(msg)
        } else {
            rx.recv_timeout(timeout)
        };
        match message {
            Ok(msg @ (WriterMsg::Events(_) | WriterMsg::Admit { .. })) => {
                let now_ts = Utc::now().timestamp();
                // Never discard a durable row to make room for new work.
                if ready_buf.len() >= max_retry_buf {
                    flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                    if !ready_buf.is_empty() {
                        tracing::warn!("analytics backlog full, rejecting new events");
                        continue;
                    }
                }
                let events: Vec<_> = if let Some(rows) = recovery.take() {
                    rows.into_iter().map(|(id, ev)| (Some(id), ev)).collect()
                } else if let WriterMsg::Events(events) = msg {
                    events
                        .into_iter()
                        .map(|mut ev| {
                            apply_hub_authority(&mut ev);
                            (None, ev)
                        })
                        .collect()
                } else {
                    intake::accept_group(&mut conn, msg, &rx, &mut deferred, now_ts)
                        .into_iter()
                        .map(|(id, ev)| (Some(id), ev))
                        .collect()
                };
                for (id, ev) in events {
                    burst.record_verified(&ev);
                    if let Some(mut ready) = dedup.push_tracked(ev, now_ts, id) {
                        burst.observe_and_classify(&mut ready);
                        ready_buf.push(ready);
                    }
                }
                // Drain expired dedup entries even under sustained traffic.
                if last_dedup_drain.elapsed() >= flush_interval {
                    for mut ready in dedup.drain_expired(now_ts) {
                        burst.observe_and_classify(&mut ready);
                        ready_buf.push(ready);
                    }
                    last_dedup_drain = Instant::now();
                }
                if ready_buf.len() >= cfg.flush_batch_size || last_flush.elapsed() >= flush_interval
                {
                    flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                    last_flush = Instant::now();
                }
                if last_prune.elapsed() >= Duration::from_secs(3600) {
                    let (raw_days, rollup_days) = current_retention(&retention);
                    if let Err(e) = prune_old_raw_events(&conn, raw_days, rollup_days) {
                        tracing::warn!(error = %e, "failed periodic raw_events retention prune");
                    }
                    last_prune = Instant::now();
                }
            }
            Ok(WriterMsg::AgentHeartbeat {
                health,
                agent_id,
                version,
                spool_depth,
                events_count,
                site_counts,
                seen_at,
            }) => {
                if let Err(e) = upsert_agent_heartbeat(
                    &conn,
                    &agent_id,
                    &version,
                    spool_depth,
                    events_count,
                    &site_counts,
                    seen_at,
                    health.as_deref(),
                ) {
                    tracing::warn!(error = %e, agent_id, "failed to record agent heartbeat");
                }
            }
            Ok(WriterMsg::Flush(done)) => {
                for mut ready in dedup.drain_all() {
                    burst.observe_and_classify(&mut ready);
                    ready_buf.push(ready);
                }
                flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                last_flush = Instant::now();
                last_dedup_drain = Instant::now();
                let _ = done.send(());
            }
            Ok(WriterMsg::Reclassify { opts, reply }) => {
                for mut ready in dedup.drain_all() {
                    burst.observe_and_classify(&mut ready);
                    ready_buf.push(ready);
                }
                flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                last_flush = Instant::now();
                last_dedup_drain = Instant::now();
                if let Some((_, Some(prev_reply))) = active_reclassify.take() {
                    let _ = prev_reply.send(Err("superseded by newer reclassify request".into()));
                }
                active_reclassify = Some((ReclassifySession::new(opts), reply));
            }
            Ok(WriterMsg::Shutdown(done)) => {
                for mut ready in dedup.drain_all() {
                    burst.observe_and_classify(&mut ready);
                    ready_buf.push(ready);
                }
                flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                let _ = done.send(());
                break;
            }
            Err(RecvTimeoutError::Timeout) => {
                if let Some((mut session, reply)) = active_reclassify.take() {
                    match session.step(&mut conn) {
                        Ok(true) => {
                            active_reclassify = Some((session, reply));
                        }
                        Ok(false) => {
                            let report = session.into_report();
                            if report.changed > 0 {
                                tracing::info!(
                                    scanned = report.scanned,
                                    changed = report.changed,
                                    hours = report.affected_hours,
                                    version = %report.target_catalog_version,
                                    "catalog reclassification complete"
                                );
                            }
                            if let Some(tx) = reply {
                                let _ = tx.send(Ok(report));
                            }
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            tracing::warn!(error = %msg, "catalog reclassification failed");
                            if let Some(tx) = reply {
                                let _ = tx.send(Err(msg));
                            }
                        }
                    }
                    if last_flush.elapsed() < flush_interval {
                        continue;
                    }
                }
                let now_ts = Utc::now().timestamp();
                for mut ready in dedup.drain_expired(now_ts) {
                    burst.observe_and_classify(&mut ready);
                    ready_buf.push(ready);
                }
                last_dedup_drain = Instant::now();
                if !ready_buf.is_empty() {
                    flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                }
                last_flush = Instant::now();

                if last_prune.elapsed() >= Duration::from_secs(3600) {
                    let (raw_days, rollup_days) = current_retention(&retention);
                    if let Err(e) = prune_old_raw_events(&conn, raw_days, rollup_days) {
                        tracing::warn!(error = %e, "failed periodic raw_events retention prune");
                    }
                    last_prune = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                ready_buf.extend(dedup.drain_all());
                flush_batch(&mut conn, &mut ready_buf, &mut dedup.completed);
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn upsert_agent_heartbeat(
    conn: &Connection,
    agent_id: &str,
    version: &str,
    spool_depth: u64,
    events_count: usize,
    site_counts: &[(String, usize)],
    seen_at: i64,
    health: Option<&crate::delivery::Health>,
) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO agents (agent_id, last_seen_ts, version, spool_depth, events_total)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(agent_id) DO UPDATE SET
             last_seen_ts = excluded.last_seen_ts,
             version = excluded.version,
             spool_depth = excluded.spool_depth,
             events_total = agents.events_total + excluded.events_total",
        params![
            agent_id,
            seen_at,
            version,
            spool_depth as i64,
            events_count as i64
        ],
    )?;
    if let Some(health) = health {
        let report = serde_json::to_string(health)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        tx.execute("INSERT INTO agent_health(agent_id,received_ts,report) VALUES(?1,?2,?3)
            ON CONFLICT(agent_id) DO UPDATE SET received_ts=excluded.received_ts,report=excluded.report
            WHERE excluded.received_ts>=agent_health.received_ts",params![agent_id,seen_at,report])?;
    }
    if !site_counts.is_empty() {
        let mut stmt = tx.prepare_cached(
            "INSERT INTO agent_sites (agent_id, site_id, last_seen_ts, events_total)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(agent_id, site_id) DO UPDATE SET
                 last_seen_ts = excluded.last_seen_ts,
                 events_total = agent_sites.events_total + excluded.events_total",
        )?;
        for (site_id, cnt) in site_counts {
            stmt.execute(params![agent_id, site_id, seen_at, *cnt as i64])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn prune_old_raw_events(
    conn: &Connection,
    retention_days: u32,
    rollup_retention_days: Option<u32>,
) -> rusqlite::Result<usize> {
    let now = Utc::now().timestamp();
    conn.execute(
        "DELETE FROM ingest_receipts WHERE received_at < ?1",
        [now - 7 * 86400],
    )?;
    // Always purge persisted daily salts older than yesterday from kv_settings,
    // even when raw_events retention is disabled (`retention_days == 0`).
    let min_salt_day = crate::hash::prev_utc_day(utc_day(now));
    if let Ok(mut stmt) = conn.prepare("SELECT key FROM kv_settings WHERE key LIKE 'salt:%'")
        && let Ok(keys) = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .and_then(|rows| rows.collect::<rusqlite::Result<Vec<_>>>())
    {
        for k in keys {
            let is_old = k
                .rsplit_once(':')
                .and_then(|(_, d)| d.parse::<i32>().ok())
                .is_none_or(|d| d < min_salt_day);
            if is_old {
                let _ = conn.execute("DELETE FROM kv_settings WHERE key = ?1", [&k]);
            }
        }
    }
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = now - (retention_days as i64) * 86_400;
    let deleted = conn.execute("DELETE FROM raw_events WHERE ts < ?1", [cutoff])?;
    let _ = conn.execute("DELETE FROM sessions WHERE last_ts < ?1", [cutoff])?;
    // Prune hourly rollup tables according to explicit plan rollup_retention_days (if configured)
    // or at least 3 years (1095 days, or 2x retention_days) for standalone instances.
    let rollup_days = match rollup_retention_days {
        Some(days) => (days as i64).max(retention_days as i64),
        None => (retention_days as i64).saturating_mul(2).max(1095),
    };
    let visitor_days = match rollup_retention_days {
        Some(_) => rollup_days,
        None => (retention_days as i64).saturating_mul(2).max(730),
    };
    let visitor_cutoff_day = utc_day(now - visitor_days * 86_400);
    let _ = conn.execute(
        "DELETE FROM daily_visitors WHERE day < ?1",
        [visitor_cutoff_day],
    )?;
    let rollup_cutoff_hour = now - rollup_days * 86_400;
    for table in [
        "stats_hourly",
        "stats_referrers_hourly",
        "stats_ai_crawlers_hourly",
        "stats_bots_hourly",
        "stats_geo_hourly",
        "stats_events_hourly",
        "stats_geo_locations_hourly",
        "stats_clients_hourly",
        "stats_campaigns_hourly",
    ] {
        let sql = format!("DELETE FROM {table} WHERE hour_ts < ?1");
        conn.execute(&sql, [rollup_cutoff_hour])?;
    }
    Ok(deleted)
}

#[cfg(unix)]
fn tighten_db_permissions(db_path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    if db_path.as_os_str() == ":memory:" {
        return;
    }
    let mode = std::fs::Permissions::from_mode(0o600);
    let _ = std::fs::set_permissions(db_path, mode.clone());
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = std::path::PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let _ = std::fs::set_permissions(&sidecar_path, mode.clone());
        }
    }
}

#[cfg(not(unix))]
fn tighten_db_permissions(_db_path: &std::path::Path) {}

fn flush_batch(conn: &mut Connection, buf: &mut Vec<IngestEvent>, completed: &mut Vec<i64>) {
    if buf.is_empty() {
        return;
    }
    match commit_events(conn, buf, completed) {
        Ok(()) => {
            buf.clear();
            completed.clear();
        }
        Err(e) => {
            tracing::error!(error = %e, count = buf.len(), "failed to flush batch to SQLite; retaining for retry");
        }
    }
}

pub(super) fn excluded_ai_status(status: i64) -> bool {
    ((300..400).contains(&status) && status != 304) || status == 404
}

#[cfg(test)]
fn write_events_tx(conn: &mut Connection, events: &[IngestEvent]) -> rusqlite::Result<()> {
    commit_events(conn, events, &[])
}

fn commit_events(
    conn: &mut Connection,
    events: &[IngestEvent],
    completed: &[i64],
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut delete = tx.prepare_cached("DELETE FROM ingest_inbox WHERE id=?1")?;
        for id in completed {
            if delete.execute([id])? != 1 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        }
    }
    let mut unrecognised_signers: HashMap<(String, i64), HashSet<String>> = HashMap::new();
    // Pre-seed distinct unrecognised signer counts for any (site_id, hour_ts) present in this batch
    // that contains an UnverifiedSignature event so the per-site-per-hour cap holds across batches.
    for ev in events {
        if ev.basis == Some(ClassificationBasis::UnverifiedSignature) {
            let hour_ts = ev.ts - ev.ts.rem_euclid(3600);
            let key = (ev.site_id.clone(), hour_ts);
            if let std::collections::hash_map::Entry::Vacant(e) = unrecognised_signers.entry(key) {
                let mut existing = HashSet::new();
                let mut stmt = tx.prepare_cached(
                    "SELECT bot_name FROM stats_bots_hourly
                     WHERE site_id = ?1 AND hour_ts = ?2
                       AND bot_name LIKE 'Unrecognised signed agent (%'
                       AND bot_name != 'Unrecognised signed agent (other)'",
                )?;
                let rows =
                    stmt.query_map(params![ev.site_id, hour_ts], |r| r.get::<_, String>(0))?;
                for name in rows.flatten() {
                    existing.insert(name);
                }
                e.insert(existing);
            }
        }
    }
    {
        let mut raw_stmt = tx.prepare_cached(
            "INSERT INTO raw_events (
                site_id, ts, visitor_hash, path, status, bytes,
                referrer_host, traffic_kind, bot_name, ai_referral,
                country, region, city, browser, os, device,
                utm_source, utm_medium, utm_campaign, viewport, source, event_name,
                agent_id, basis, signer, signature, ua_products, asn, address_check, catalog_version, signature_reason
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31
             )",
        )?;

        let mut visitor_stmt = tx.prepare_cached(
            "INSERT INTO daily_visitors (site_id, day, visitor_hash, js_verified)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(site_id, day, visitor_hash) DO UPDATE SET
                 js_verified = MAX(daily_visitors.js_verified, excluded.js_verified)",
        )?;

        let mut hourly_stmt = tx.prepare_cached(
            "INSERT INTO stats_hourly (
                site_id, hour_ts, path, pageviews, hybrid_views, js_only_views, server_only_views, verified_ai_referrals
             ) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7)
             ON CONFLICT(site_id, hour_ts, path) DO UPDATE SET
                 pageviews = stats_hourly.pageviews + 1,
                 hybrid_views = stats_hourly.hybrid_views + excluded.hybrid_views,
                 js_only_views = stats_hourly.js_only_views + excluded.js_only_views,
                 server_only_views = stats_hourly.server_only_views + excluded.server_only_views,
             verified_ai_referrals = verified_ai_referrals + excluded.verified_ai_referrals",
        )?;

        let mut ref_stmt = tx.prepare_cached(
            "INSERT INTO stats_referrers_hourly (site_id, hour_ts, referrer_host, ai_referral, hits)
             VALUES (?1, ?2, ?3, ?4, 1)
             ON CONFLICT(site_id, hour_ts, referrer_host, ai_referral) DO UPDATE SET
                 hits = stats_referrers_hourly.hits + 1",
        )?;

        let mut ai_crawler_stmt = tx.prepare_cached(
            "INSERT INTO stats_ai_crawlers_hourly (
                site_id, hour_ts, bot_name, status_class, hits, bytes,
                verified_hits, spoofed_hits,
                signed_hits, address_verified_hits, declared_hits, impersonated_hits, excluded_hits
             ) VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(site_id, hour_ts, bot_name, status_class) DO UPDATE SET
                 hits = stats_ai_crawlers_hourly.hits + 1,
                 bytes = stats_ai_crawlers_hourly.bytes + excluded.bytes,
                 verified_hits = stats_ai_crawlers_hourly.verified_hits + excluded.verified_hits,
                 spoofed_hits = stats_ai_crawlers_hourly.spoofed_hits + excluded.spoofed_hits,
                 signed_hits = stats_ai_crawlers_hourly.signed_hits + excluded.signed_hits,
                 address_verified_hits = stats_ai_crawlers_hourly.address_verified_hits + excluded.address_verified_hits,
                 declared_hits = stats_ai_crawlers_hourly.declared_hits + excluded.declared_hits,
                 impersonated_hits = stats_ai_crawlers_hourly.impersonated_hits + excluded.impersonated_hits,
             excluded_hits = excluded_hits + excluded.excluded_hits",
        )?;

        let mut custom_event_stmt = tx.prepare_cached(
            "INSERT INTO stats_events_hourly (site_id, hour_ts, event_name, hits)
             VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(site_id, hour_ts, event_name) DO UPDATE SET
                 hits = stats_events_hourly.hits + 1",
        )?;

        let mut bot_stmt = tx.prepare_cached(
            "INSERT INTO stats_bots_hourly (site_id, hour_ts, bot_name, hits)
             VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(site_id, hour_ts, bot_name) DO UPDATE SET
                 hits = stats_bots_hourly.hits + 1",
        )?;

        let mut geo_stmt = tx.prepare_cached(
            "INSERT INTO stats_geo_hourly (site_id, hour_ts, country, hits)
             VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(site_id, hour_ts, country) DO UPDATE SET
                 hits = stats_geo_hourly.hits + 1",
        )?;

        let mut geo_loc_stmt = tx.prepare_cached(
            "INSERT INTO stats_geo_locations_hourly (site_id, hour_ts, country, region, city, hits)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(site_id, hour_ts, country, region, city) DO UPDATE SET
                 hits = stats_geo_locations_hourly.hits + 1",
        )?;

        let mut client_stmt = tx.prepare_cached(
            "INSERT INTO stats_clients_hourly (site_id, hour_ts, browser, os, device, hits)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(site_id, hour_ts, browser, os, device) DO UPDATE SET
                 hits = stats_clients_hourly.hits + 1",
        )?;

        let mut campaign_stmt = tx.prepare_cached(
            "INSERT INTO stats_campaigns_hourly (site_id, hour_ts, utm_source, utm_medium, utm_campaign, hits)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(site_id, hour_ts, utm_source, utm_medium, utm_campaign) DO UPDATE SET
                 hits = stats_campaigns_hourly.hits + 1",
        )?;

        // ORDER BY ... LIMIT can otherwise make SQLite scan every session
        // for this site in start order on each new visitor.
        let mut session_lookup_stmt = tx.prepare_cached(
            "SELECT id FROM sessions INDEXED BY idx_sessions_site_visitor_last
             WHERE site_id = ?1 AND visitor_hash = ?2
               AND ?3 >= started_ts - 1800 AND last_ts >= ?3 - 1800
             ORDER BY started_ts ASC
             LIMIT 2",
        )?;

        let mut session_insert_stmt = tx.prepare_cached(
            "INSERT INTO sessions (
                site_id, visitor_hash, started_ts, last_ts, entry_path, exit_path, pageviews,
                referrer_host, ai_referral, utm_source, utm_medium, utm_campaign,
                country, region, city, browser, os, device
             ) VALUES (?1, ?2, ?3, ?3, ?4, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        )?;

        let mut session_update_stmt = tx.prepare_cached(
            "UPDATE sessions
             SET started_ts = MIN(started_ts, ?2),
                 last_ts = MAX(last_ts, ?2),
                 entry_path = CASE WHEN ?2 < started_ts THEN ?3 ELSE entry_path END,
                 referrer_host = CASE WHEN ?2 < started_ts THEN ?10 ELSE referrer_host END,
                 ai_referral = CASE WHEN ?2 < started_ts THEN ?11 ELSE ai_referral END,
                 utm_source = CASE WHEN ?2 < started_ts THEN ?12 ELSE utm_source END,
                 utm_medium = CASE WHEN ?2 < started_ts THEN ?13 ELSE utm_medium END,
                 utm_campaign = CASE WHEN ?2 < started_ts THEN ?14 ELSE utm_campaign END,
                 exit_path = CASE WHEN ?2 >= last_ts THEN ?3 ELSE exit_path END,
                 pageviews = pageviews + 1,
                 country = COALESCE(country, ?4),
                 region = COALESCE(region, ?5),
                 city = COALESCE(city, ?6),
                 browser = COALESCE(browser, ?7),
                 os = COALESCE(os, ?8),
                 device = COALESCE(device, ?9)
             WHERE id = ?1",
        )?;

        for ev in events {
            let hour_ts = ev.ts - ev.ts.rem_euclid(3600);
            let day = utc_day(ev.ts);

            let ua_products_str = ev
                .ua_products
                .as_ref()
                .filter(|v| !v.is_empty())
                .map(|v| v.join(" "));
            let asn_i64 = ev.asn.map(i64::from);

            let basis = ev.basis.or_else(|| {
                (ev.traffic_kind == TrafficKind::AiCrawler).then_some(match ev.bot_verified {
                    Some(true) => ClassificationBasis::AddressVerified,
                    Some(false) => ClassificationBasis::Impersonated,
                    None => ClassificationBasis::Declared,
                })
            });
            raw_stmt.execute(params![
                ev.site_id,
                ev.ts,
                ev.visitor_hash.as_slice(),
                ev.path,
                ev.status as i64,
                ev.bytes as i64,
                ev.referrer_host,
                ev.traffic_kind.as_str(),
                ev.bot_name,
                ev.ai_referral,
                ev.country,
                ev.region,
                ev.city,
                ev.browser,
                ev.os,
                ev.device,
                ev.utm_source,
                ev.utm_medium,
                ev.utm_campaign,
                ev.viewport,
                ev.source.as_str(),
                ev.event_name,
                ev.agent_id,
                basis.map(ClassificationBasis::as_str),
                ev.signer,
                ev.signature.map(|s| s.as_str()),
                ua_products_str,
                asn_i64,
                ev.address_check.map(|a| a.as_str()),
                ev.catalog_version,
                ev.signature_reason,
            ])?;

            match ev.traffic_kind {
                TrafficKind::Human
                    if ev.status >= 500
                        || ((ev.status >= 400
                            || ((300..400).contains(&ev.status) && ev.status != 304))
                            && matches!(ev.source, EventSource::Server | EventSource::Pixel)) =>
                {
                    // Human 5xx errors and unverified server-only 3xx redirects (excluding 304
                    // Not Modified) / 4xx probes (e.g. /docs -> /docs/, /wp-login.php) are
                    // persisted in `raw_events` so the 404s tab, status breakdown, and 5xx spike
                    // alerting can see them, without inflating pageviews, visitors, or sessions.
                }
                TrafficKind::Human => {
                    let js_verified =
                        matches!(ev.source, EventSource::Js | EventSource::Hybrid) as i64;
                    visitor_stmt.execute(params![
                        ev.site_id,
                        day,
                        ev.visitor_hash.as_slice(),
                        js_verified,
                    ])?;

                    if let Some(ref event_name) = ev.event_name {
                        custom_event_stmt.execute(params![ev.site_id, hour_ts, event_name])?;
                    } else {
                        let hybrid = (ev.source == EventSource::Hybrid) as i64;
                        let js_only = (ev.source == EventSource::Js) as i64;
                        let server_only =
                            matches!(ev.source, EventSource::Server | EventSource::Pixel) as i64;
                        hourly_stmt.execute(params![
                            ev.site_id,
                            hour_ts,
                            ev.path,
                            hybrid,
                            js_only,
                            server_only,
                            (hybrid + js_only)
                                * i64::from(
                                    ev.ai_referral.as_deref().is_some_and(|a| !a.is_empty())
                                ),
                        ])?;

                        // Materialize 30-minute inactivity session for visit-level attribution
                        // (matched by event-time interval so delayed spooled batches attach cleanly).
                        let (first, second) = {
                            let mut matches = session_lookup_stmt.query_map(
                                params![ev.site_id, ev.visitor_hash.as_slice(), ev.ts],
                                |r| r.get::<_, i64>(0),
                            )?;
                            (matches.next().transpose()?, matches.next().transpose()?)
                        };
                        if let Some(sess_id) = first {
                            session_update_stmt.execute(params![
                                sess_id,
                                ev.ts,
                                ev.path,
                                ev.country,
                                ev.region,
                                ev.city,
                                ev.browser,
                                ev.os,
                                ev.device,
                                ev.referrer_host,
                                ev.ai_referral,
                                ev.utm_source,
                                ev.utm_medium,
                                ev.utm_campaign,
                            ])?;
                            if let Some(later) = second {
                                // A delayed hit bridges two visits. Preserve the earlier
                                // entry even if raw retention already pruned that page.
                                tx.execute(
                                    "UPDATE sessions AS a SET
                                    last_ts=b.last_ts, exit_path=b.exit_path,
                                    pageviews=a.pageviews+b.pageviews,
                                    country=COALESCE(a.country,b.country),
                                    region=COALESCE(a.region,b.region),
                                    city=COALESCE(a.city,b.city),
                                    browser=COALESCE(a.browser,b.browser),
                                    os=COALESCE(a.os,b.os), device=COALESCE(a.device,b.device)
                                    FROM sessions AS b WHERE a.id=?1 AND b.id=?2",
                                    params![sess_id, later],
                                )?;
                                tx.execute("DELETE FROM sessions WHERE id=?1", [later])?;
                            }
                        } else {
                            session_insert_stmt.execute(params![
                                ev.site_id,
                                ev.visitor_hash.as_slice(),
                                ev.ts,
                                ev.path,
                                ev.referrer_host,
                                ev.ai_referral,
                                ev.utm_source,
                                ev.utm_medium,
                                ev.utm_campaign,
                                ev.country,
                                ev.region,
                                ev.city,
                                ev.browser,
                                ev.os,
                                ev.device,
                            ])?;
                        }

                        if let Some(ref host) = ev.referrer_host {
                            ref_stmt.execute(params![
                                ev.site_id,
                                hour_ts,
                                host,
                                ev.ai_referral.as_deref().unwrap_or(""),
                            ])?;
                        } else if let Some(ref ai_ref) = ev.ai_referral {
                            ref_stmt.execute(params![ev.site_id, hour_ts, "(direct)", ai_ref])?;
                        }

                        if let Some(ref country) = ev.country {
                            geo_stmt.execute(params![ev.site_id, hour_ts, country])?;
                            geo_loc_stmt.execute(params![
                                ev.site_id,
                                hour_ts,
                                country,
                                ev.region.as_deref().unwrap_or(""),
                                ev.city.as_deref().unwrap_or(""),
                            ])?;
                        }

                        if ev.browser.is_some() || ev.os.is_some() || ev.device.is_some() {
                            client_stmt.execute(params![
                                ev.site_id,
                                hour_ts,
                                ev.browser.as_deref().unwrap_or(""),
                                ev.os.as_deref().unwrap_or(""),
                                ev.device.as_deref().unwrap_or(""),
                            ])?;
                        }

                        if ev.utm_source.is_some()
                            || ev.utm_medium.is_some()
                            || ev.utm_campaign.is_some()
                        {
                            campaign_stmt.execute(params![
                                ev.site_id,
                                hour_ts,
                                ev.utm_source.as_deref().unwrap_or(""),
                                ev.utm_medium.as_deref().unwrap_or(""),
                                ev.utm_campaign.as_deref().unwrap_or(""),
                            ])?;
                        }
                    }
                }
                TrafficKind::AiCrawler => {
                    let status_class = ((ev.status / 100) * 100) as i64;
                    let raw_basis = basis.unwrap_or_default();
                    let basis = match raw_basis {
                        ClassificationBasis::Signed
                        | ClassificationBasis::AddressVerified
                        | ClassificationBasis::Declared
                        | ClassificationBasis::Impersonated => raw_basis,
                        _ => ClassificationBasis::Declared,
                    };
                    let signed = (basis == ClassificationBasis::Signed) as i64;
                    let addr_ver = (basis == ClassificationBasis::AddressVerified) as i64;
                    let declared = (basis == ClassificationBasis::Declared) as i64;
                    let impersonated = (basis == ClassificationBasis::Impersonated) as i64;
                    let verified = (signed > 0 || addr_ver > 0) as i64;
                    let spoofed = impersonated;
                    ai_crawler_stmt.execute(params![
                        ev.site_id,
                        hour_ts,
                        ev.bot_name.as_deref().unwrap_or("UnknownAI"),
                        status_class,
                        ev.bytes as i64,
                        verified,
                        spoofed,
                        signed,
                        addr_ver,
                        declared,
                        impersonated,
                        impersonated == 0 && excluded_ai_status(ev.status.into()),
                    ])?;
                }
                TrafficKind::Bot if ev.basis == Some(ClassificationBasis::Impersonated) => {
                    // Impersonated AI agents count in Junk (via impersonated_hits) and remain
                    // visible in the AI agents table with basis = Impersonated, never double-counted.
                    let status_class = ((ev.status / 100) * 100) as i64;
                    let raw_name = ev.bot_name.as_deref().unwrap_or("UnknownAI");
                    let canonical = raw_name.strip_prefix("Impersonating ").unwrap_or(raw_name);
                    ai_crawler_stmt.execute(params![
                        ev.site_id,
                        hour_ts,
                        canonical,
                        status_class,
                        ev.bytes as i64,
                        0i64,
                        1i64,
                        0i64,
                        0i64,
                        0i64,
                        1i64,
                        0i64,
                    ])?;
                }
                TrafficKind::Bot => {
                    let mut bot_label = ev.bot_name.as_deref().unwrap_or("UnknownBot").to_string();
                    if ev.basis == Some(ClassificationBasis::UnverifiedSignature)
                        && bot_label.starts_with("Unrecognised signed agent (")
                        && bot_label != "Unrecognised signed agent (other)"
                    {
                        let seen = unrecognised_signers
                            .entry((ev.site_id.clone(), hour_ts))
                            .or_default();
                        if !seen.contains(&bot_label) {
                            if seen.len() >= MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR {
                                bot_label = "Unrecognised signed agent (other)".to_string();
                            } else {
                                seen.insert(bot_label.clone());
                            }
                        }
                    }
                    bot_stmt.execute(params![ev.site_id, hour_ts, bot_label])?;
                }
            }
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::apply_migrations;

    #[test]
    fn late_bridge_matches_chronological_sessions() {
        let mut db = Connection::open_in_memory().unwrap();
        apply_migrations(&db).unwrap();
        let events = [0, 60, 3000, 1500].map(|ts| IngestEvent {
            ts: 86400 + ts,
            path: format!("/{ts}"),
            ..Default::default()
        });
        write_events_tx(&mut db, &events[..3]).unwrap();
        db.execute("DELETE FROM raw_events WHERE ts=86400", [])
            .unwrap();
        write_events_tx(&mut db, &events[3..]).unwrap();
        let result: (i64, i64, String, String) = db
            .query_row(
                "SELECT COUNT(*),SUM(pageviews),MIN(entry_path),MAX(exit_path) FROM sessions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(result, (1, 4, "/0".into(), "/3000".into()));
    }

    #[test]
    fn interrupted_hour_can_be_retried_without_losing_visitors() {
        let _guard = crate::agents::CATALOG_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut db = Connection::open_in_memory().unwrap();
        apply_migrations(&db).unwrap();
        let event = IngestEvent {
            ts: 86400,
            ua_products: Some(vec!["GPTBot".into()]),
            catalog_version: Some("old".into()),
            ..Default::default()
        };
        write_events_tx(&mut db, &[event]).unwrap();
        db.execute(
            "INSERT INTO daily_visitors VALUES ('',?1,x'01',1)",
            [utc_day(86400)],
        )
        .unwrap();
        let opts = ReclassifyOptions {
            retention_days: 0,
            batch_size: 1,
            ..Default::default()
        };
        let mut interrupted = ReclassifySession::new(opts.clone());
        assert!(interrupted.step(&mut db).unwrap());
        assert_eq!(interrupted.into_report().changed, 1);
        let mut resumed = ReclassifySession::new(opts);
        while resumed.step(&mut db).unwrap() {}
        assert_eq!(resumed.into_report().changed, 1);
        for table in ["sessions", "stats_hourly"] {
            assert_eq!(
                db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r
                    .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM daily_visitors", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
    }

    #[test]
    fn rollups_keep_verified_referrals_and_exact_status_exclusions() {
        let mut db = Connection::open_in_memory().unwrap();
        apply_migrations(&db).unwrap();
        let people = [EventSource::Js, EventSource::Server].map(|source| IngestEvent {
            ts: 86400,
            source,
            ai_referral: Some("ChatGPT".into()),
            ..Default::default()
        });
        write_events_tx(&mut db, &people).unwrap();
        let bots = [301, 304, 404, 403].map(|status| IngestEvent {
            ts: 86400,
            status,
            traffic_kind: TrafficKind::AiCrawler,
            basis: Some(ClassificationBasis::Declared),
            ..Default::default()
        });
        write_events_tx(&mut db, &bots).unwrap();
        for rebuild in [false, true] {
            if rebuild {
                super::super::reclassify::rebuild_hour_rollups(&mut db, "", 86400).unwrap();
            }
            assert_eq!(
                db.query_row(
                    "SELECT SUM(excluded_hits) FROM stats_ai_crawlers_hourly",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
                2
            );
        }
        db.execute("DELETE FROM raw_events", []).unwrap();
        let report = super::super::query::query_site_report_auto(
            &db,
            "",
            86400,
            89999,
            10,
            &Default::default(),
            &[],
        )
        .unwrap();
        assert_eq!(report.overview.pageviews, 1);
        assert_eq!(report.overview.ai_referral_views, 1);
    }

    #[test]
    fn prune_old_raw_events_also_prunes_old_hourly_rollups() {
        let conn = Connection::open_in_memory().unwrap();
        apply_migrations(&conn).unwrap();

        let now = Utc::now().timestamp();
        let old_hour = now - 1200 * 86_400; // > 1095 days
        let recent_hour = now - 30 * 86_400; // within 1095 days

        conn.execute(
            "INSERT INTO stats_hourly (site_id, hour_ts, path, pageviews) VALUES ('s', ?1, '/', 5)",
            [old_hour],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stats_hourly (site_id, hour_ts, path, pageviews) VALUES ('s', ?1, '/', 9)",
            [recent_hour],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stats_ai_crawlers_hourly (site_id, hour_ts, bot_name, status_class, hits) VALUES ('s', ?1, 'GPTBot', 200, 3)",
            [old_hour],
        )
        .unwrap();

        prune_old_raw_events(&conn, 90, None).unwrap();

        let hourly_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM stats_hourly", [], |r| r.get(0))
            .unwrap();
        assert_eq!(hourly_count, 1, "old stats_hourly row should be pruned");
        let ai_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM stats_ai_crawlers_hourly", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            ai_count, 0,
            "old stats_ai_crawlers_hourly row should be pruned"
        );
    }

    #[test]
    fn explicit_rollup_retention_days_preserves_five_year_rollups() {
        let conn = Connection::open_in_memory().unwrap();
        apply_migrations(&conn).unwrap();
        let now = Utc::now().timestamp();
        let day_1200 = now - 1200 * 86_400; // within 5 years (1825d), > default 3 years (1095d)
        let day_2000 = now - 2000 * 86_400; // older than 5 years

        conn.execute(
            "INSERT INTO stats_hourly (site_id, hour_ts, path, pageviews) VALUES ('s', ?1, '/', 7)",
            [day_1200],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stats_hourly (site_id, hour_ts, path, pageviews) VALUES ('s', ?1, '/', 2)",
            [day_2000],
        )
        .unwrap();

        prune_old_raw_events(&conn, 90, Some(1825)).unwrap();

        let kept: i64 = conn
            .query_row("SELECT COUNT(*) FROM stats_hourly", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            kept, 1,
            "1200-day rollup must survive 5-year retention while 2000-day is pruned"
        );
    }
}
