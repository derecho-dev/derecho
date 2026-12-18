use derecho_core::delivery::{Delivery, Health};
use derecho_core::storage::collection::{self, Poll};
use derecho_core::wire::IngestEvent;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;

/// Queue delay uses insertion time, never the timestamp in a replayed log.
/// Rows queued before the upgrade have unknown insertion time.
pub(crate) fn read_delivery(db: &Connection) -> rusqlite::Result<Delivery> {
    db.query_row(
        "SELECT d.last_ack_ts,d.fallback_total,s.queued_ts,
        CASE WHEN json_valid(s.payload) THEN json_extract(s.payload,'$.ts') END
        FROM delivery_state d LEFT JOIN spool s ON s.id=(
            SELECT id FROM spool WHERE id NOT IN quarantined ORDER BY id LIMIT 1
        ) WHERE d.id=1",
        [],
        |r| {
            Ok(Delivery {
                last_ack_ts: r.get(0)?,
                fallback_events_total: r.get(1)?,
                oldest_queued_ts: r.get(2)?,
                head_event_ts: r.get::<_, i64>(3).ok(),
            })
        },
    )
}

pub struct Shipment {
    pub batch_id: Option<u64>,
    pub rows: Vec<(i64, IngestEvent)>,
    pub depth: u64,
    pub version: String,
}

pub struct LocalSpool {
    conn: Mutex<Connection>,
    max_bytes: u64,
}

impl LocalSpool {
    pub fn open(path: impl AsRef<Path>, max_mb: u64) -> rusqlite::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS spool (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 bytes INTEGER NOT NULL,
                 payload TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS shipment (
                 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                 max_id INTEGER NOT NULL,
                 depth INTEGER NOT NULL,
                 version TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS shipment_identity (
                 max_id INTEGER PRIMARY KEY,
                 nonce INTEGER NOT NULL
             );
             CREATE TRIGGER IF NOT EXISTS clear_identity AFTER DELETE ON shipment
                 BEGIN DELETE FROM shipment_identity WHERE max_id = OLD.max_id; END;
             CREATE TABLE IF NOT EXISTS quarantined (id INTEGER PRIMARY KEY);
             CREATE TRIGGER IF NOT EXISTS cleanup_quarantined AFTER DELETE ON spool
                 BEGIN DELETE FROM quarantined WHERE id = OLD.id; END;
             CREATE TABLE IF NOT EXISTS spool_losses (
                 id INTEGER PRIMARY KEY CHECK(id=1),
                 evictions INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO spool_losses VALUES (1,0);
             CREATE TABLE IF NOT EXISTS checkpoints (
                 path TEXT PRIMARY KEY,
                 inode INTEGER NOT NULL,
                 offset INTEGER NOT NULL
             );",
        )?;
        conn.execute_batch(collection::SCHEMA)?;
        conn.execute_batch(collection::READINESS)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS delivery_state (
            id INTEGER PRIMARY KEY CHECK (id=1), last_ack_ts INTEGER,
            fallback_total INTEGER NOT NULL DEFAULT 0);
            INSERT OR IGNORE INTO delivery_state(id) VALUES (1);",
        )?;
        if !tx
            .prepare("SELECT 1 FROM pragma_table_info('spool') WHERE name='queued_ts'")?
            .exists([])?
        {
            tx.execute_batch("ALTER TABLE spool ADD COLUMN queued_ts INTEGER")?;
        }
        tx.commit()?;
        Ok(Self {
            conn: Mutex::new(conn),
            max_bytes: max_mb.max(1) * 1024 * 1024,
        })
    }

    pub fn push_events(&self, events: &[IngestEvent]) -> rusqlite::Result<usize> {
        self.persist(events, None, 0)
    }

    pub(super) fn push_beacons(
        &self,
        events: &[IngestEvent],
        fallback: u64,
    ) -> rusqlite::Result<usize> {
        self.persist(events, None, fallback)
    }

    /// Advance the cursor only with its corresponding rows, including
    /// polls containing only skipped records.
    pub fn push_poll(
        &self,
        events: &[IngestEvent],
        path: &str,
        inode: u64,
        offset: u64,
    ) -> rusqlite::Result<usize> {
        self.persist(events, Some((path, inode, offset, None)), 0)
    }

    pub fn push_observed_poll(
        &self,
        events: &[IngestEvent],
        path: &str,
        next: &super::tailer::TailState,
    ) -> rusqlite::Result<usize> {
        self.persist(
            events,
            Some((path, next.cursor.inode, next.cursor.offset, Some(next.poll))),
            next.poll.fallback_events,
        )
    }

    fn persist(
        &self,
        events: &[IngestEvent],
        checkpoint: Option<(&str, u64, u64, Option<Poll>)>,
        fallback: u64,
    ) -> rusqlite::Result<usize> {
        if events.is_empty() && checkpoint.is_none() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().expect("spool lock poisoned");
        let tx = conn.transaction()?;
        if fallback > 0 {
            tx.execute(
                "UPDATE delivery_state SET fallback_total=fallback_total+?1 WHERE id=1",
                [fallback],
            )?;
        }
        if let Some((path, inode, offset, poll)) = checkpoint {
            if let Some(poll) = poll {
                poll.record(&tx, &collection::source_key(path))?;
            }
            Self::write_checkpoint(&tx, path, inode, offset)?;
        }
        if events.is_empty() {
            tx.commit()?;
            return Ok(0);
        }
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO spool (bytes, payload, queued_ts) VALUES (?1, ?2, unixepoch())",
            )?;
            for ev in events {
                let json = serde_json::to_string(ev)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                stmt.execute(params![json.len() as i64, json])?;
            }
        }
        // Enforce bounded spool size by dropping oldest rows if over budget.
        let total_bytes: i64 =
            tx.query_row("SELECT COALESCE(SUM(bytes), 0) FROM spool", [], |r| {
                r.get(0)
            })?;
        if total_bytes as u64 > self.max_bytes {
            let excess = (total_bytes as u64) - self.max_bytes;
            // Never change an in-flight retry body after losing the ACK.
            // When pinned rows fill the spool, evict newer unclaimed rows.
            let pinned: i64 =
                tx.query_row("SELECT COALESCE(MAX(max_id),0) FROM shipment", [], |r| {
                    r.get(0)
                })?;
            let mut dropped: u64 = 0;
            let mut cutoff_id: i64 = 0;
            {
                let mut stmt = tx.prepare(
                    "SELECT id, bytes FROM spool WHERE id>?1 OR id IN quarantined ORDER BY id ASC",
                )?;
                let mut rows = stmt.query([pinned])?;
                while let Some(row) = rows.next()? {
                    let id: i64 = row.get(0)?;
                    let b: i64 = row.get(1)?;
                    cutoff_id = id;
                    dropped += b.max(0) as u64;
                    if dropped >= excess {
                        break;
                    }
                }
            }
            if cutoff_id > 0 {
                let lost = tx.execute(
                    "DELETE FROM spool WHERE id <= ?1 AND (id>?2 OR id IN quarantined)",
                    [cutoff_id, pinned],
                )?;
                tx.execute(
                    "UPDATE spool_losses SET evictions=evictions+?1 WHERE id=1",
                    [lost],
                )?;
            }
        }
        tx.commit()?;
        Ok(events.len())
    }

    /// Persist the exact retry boundary before sending. A config change on
    /// restart must not split an already accepted batch whose ACK was lost.
    pub fn claim_batch(&self, limit: usize) -> rusqlite::Result<Shipment> {
        let mut conn = self.conn.lock().expect("spool lock poisoned");
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM shipment WHERE NOT EXISTS
            (SELECT 1 FROM spool WHERE id <= shipment.max_id AND id NOT IN quarantined)",
            [],
        )?;
        let pinned: Option<(i64, u64, String)> = tx
            .query_row("SELECT max_id,depth,version FROM shipment", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let (end, count) = pinned
            .as_ref()
            .map_or((i64::MAX, limit as i64), |(id, _, _)| (*id, -1));
        let mut rows = Vec::new();
        let mut invalid = Vec::new();
        {
            let mut stmt=tx.prepare("SELECT id,payload FROM spool WHERE id<=?1 AND id NOT IN quarantined ORDER BY id LIMIT ?2")?;
            let mut cursor = stmt.query(params![end, count])?;
            while let Some(row) = cursor.next()? {
                let id: i64 = row.get(0)?;
                let payload: String = row.get(1)?;
                match serde_json::from_str(&payload) {
                    Ok(event) => rows.push((id, event)),
                    Err(_) => invalid.push(id),
                }
            }
        }
        for id in invalid {
            tx.execute("INSERT INTO quarantined VALUES(?1)", [id])?;
            tracing::error!(id, "unreadable event quarantined in bounded spool");
        }
        // Freeze metadata too. A larger depth on retry could otherwise turn
        // an accepted request with a lost ACK into a 413 and split it.
        let (depth, version) = if let Some((_, depth, version)) = pinned {
            (depth, version)
        } else {
            let version = env!("CARGO_PKG_VERSION").to_owned();
            let mut depth = 0u64;
            if let Some((id, _)) = rows.last() {
                depth = tx.query_row(
                    "SELECT COUNT(*) FROM spool WHERE id>?1 AND id NOT IN quarantined",
                    [id],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "INSERT INTO shipment VALUES(1,?1,?2,?3)",
                    params![id, depth, version],
                )?;
                tx.execute("INSERT INTO shipment_identity VALUES (?1,random())", [id])?;
            }
            (depth, version)
        };
        // A shipment pinned by a pre-0.5 binary retains its old wire ID.
        let batch_id = tx.query_row("SELECT COALESCE(nonce, shipment.max_id) FROM shipment LEFT JOIN shipment_identity USING(max_id)", [], |r| r.get::<_,i64>(0)).optional()?.map(|id|id as u64);
        tx.commit()?;
        Ok(Shipment {
            batch_id,
            rows,
            depth,
            version,
        })
    }

    /// Only a definitive 413 allows changing a retry boundary. Quarantine
    /// individual rejections within the same bounded FIFO for inspection.
    pub fn reject_oversized(&self, max_id: i64, smaller: Option<i64>) -> rusqlite::Result<()> {
        let mut conn = self.conn.lock().expect("spool lock poisoned");
        let tx = conn.transaction()?;
        if let Some(id) = smaller {
            tx.execute("DELETE FROM shipment_identity WHERE max_id=?1", [max_id])?;
            tx.execute(
                "INSERT INTO shipment_identity SELECT ?1,random() FROM shipment WHERE max_id=?2",
                [id, max_id],
            )?;
            tx.execute(
                "UPDATE shipment SET max_id=?1, depth=(SELECT COUNT(*) FROM spool WHERE id>?1 AND id NOT IN quarantined) WHERE max_id=?2",
                params![id, max_id],
            )?;
        } else {
            tx.execute(
                "INSERT OR IGNORE INTO quarantined SELECT id FROM spool WHERE id=?1",
                [max_id],
            )?;
            tx.execute("DELETE FROM shipment WHERE max_id=?1", [max_id])?;
        }
        tx.commit()
    }

    /// A conflict proves this ID belongs to different content. Persist a
    /// replacement before retry, retaining the pinned body and boundary.
    pub fn renew_conflicting_id(&self, max_id: i64, old: u64) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("spool lock poisoned");
        conn.execute(
            "UPDATE shipment_identity SET nonce=random() WHERE max_id=?1 AND nonce=?2",
            params![max_id, old as i64],
        )?;
        Ok(())
    }

    pub fn ack_up_to(&self, max_id: i64) -> rusqlite::Result<usize> {
        let mut conn = self.conn.lock().expect("spool lock poisoned");
        let tx = conn.transaction()?;
        let n = tx.execute(
            "DELETE FROM spool WHERE id <= ?1 AND id NOT IN quarantined",
            [max_id],
        )?;
        tx.execute("DELETE FROM shipment WHERE max_id=?1", [max_id])?;
        if n > 0 {
            tx.execute(
                "UPDATE delivery_state SET last_ack_ts=unixepoch() WHERE id=1",
                [],
            )?;
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn health(&self) -> rusqlite::Result<Health> {
        let conn = self.conn.lock().expect("spool lock poisoned");
        let tx = conn.unchecked_transaction()?;
        let delivery = read_delivery(&tx)?;
        tx.query_row(
            "SELECT COUNT(*), (SELECT COUNT(*) FROM quarantined),
            (SELECT evictions FROM spool_losses WHERE id=1) FROM spool WHERE id NOT IN quarantined",
            [],
            |r| {
                Ok(Health {
                    pending: r.get(0)?,
                    quarantined: r.get(1)?,
                    evicted_total: r.get(2)?,
                    sampled_ts: chrono::Utc::now().timestamp(),
                    delivery,
                    ..Default::default()
                })
            },
        )
    }

    pub fn depth(&self) -> rusqlite::Result<u64> {
        let conn = self.conn.lock().expect("spool lock poisoned");
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM spool WHERE id NOT IN quarantined",
            [],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    pub fn quarantined(&self) -> rusqlite::Result<u64> {
        self.conn.lock().expect("spool lock poisoned").query_row(
            "SELECT COUNT(*) FROM quarantined",
            [],
            |r| r.get(0),
        )
    }

    /// Return current spool byte utilization as a percentage (0..=100) of `max_bytes`.
    pub fn utilization_pct(&self) -> u8 {
        if self.max_bytes == 0 {
            return 100;
        }
        let Ok(conn) = self.conn.lock() else {
            return 100;
        };
        let total: i64 = conn
            .query_row("SELECT COALESCE(SUM(bytes), 0) FROM spool", [], |r| {
                r.get(0)
            })
            .unwrap_or(0);
        ((total.max(0) as u64).saturating_mul(100) / self.max_bytes).min(100) as u8
    }

    pub fn overlap(&self, path: &str) -> rusqlite::Result<Option<collection::Overlap>> {
        collection::overlap(&self.conn.lock().expect("spool lock poisoned"), path)
    }

    pub fn get_checkpoint(&self, path: &str) -> rusqlite::Result<Option<(u64, u64)>> {
        let conn = self.conn.lock().expect("spool lock poisoned");
        let mut stmt = conn.prepare("SELECT inode, offset FROM checkpoints WHERE path = ?1")?;
        let mut rows = stmt.query([path])?;
        if let Some(row) = rows.next()? {
            let inode: i64 = row.get(0)?;
            let offset: i64 = row.get(1)?;
            return Ok(Some((inode as u64, offset as u64)));
        }
        Ok(None)
    }

    pub fn save_checkpoint(&self, path: &str, inode: u64, offset: u64) -> rusqlite::Result<()> {
        let conn = self.conn.lock().expect("spool lock poisoned");
        Self::write_checkpoint(&conn, path, inode, offset)
    }

    pub fn evictions(&self) -> rusqlite::Result<u64> {
        self.conn.lock().expect("spool lock poisoned").query_row(
            "SELECT evictions FROM spool_losses WHERE id=1",
            [],
            |r| r.get(0),
        )
    }

    fn write_checkpoint(
        conn: &Connection,
        path: &str,
        inode: u64,
        offset: u64,
    ) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO checkpoints (path, inode, offset) VALUES (?1, ?2, ?3)
             ON CONFLICT(path) DO UPDATE SET inode = excluded.inode, offset = excluded.offset",
            params![path, inode as i64, offset as i64],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use derecho_core::wire::{EventSource, TrafficKind};
    use tempfile::tempdir;

    #[test]
    fn unreadable_event_does_not_block_valid_rows() {
        let spool = LocalSpool::open(":memory:", 1).unwrap();
        spool
            .conn
            .lock()
            .unwrap()
            .execute("INSERT INTO spool(bytes,payload) VALUES(1,'{')", [])
            .unwrap();
        spool.push_events(&[IngestEvent::default()]).unwrap();
        let batch = spool.claim_batch(10).unwrap();
        assert_eq!(batch.rows.len(), 1);
        spool.ack_up_to(batch.rows[0].0).unwrap();
        assert_eq!(spool.depth().unwrap(), 0);
        assert_eq!(spool.quarantined().unwrap(), 1);
    }

    #[test]
    fn retry_survives_restart_and_413_does_not_block_later_rows() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("retry.db");
        let spool = LocalSpool::open(&path, 5).unwrap();
        spool
            .push_events(&[IngestEvent::default(), IngestEvent::default()])
            .unwrap();
        let first = spool.claim_batch(10).unwrap().rows;
        spool.push_events(&[IngestEvent::default()]).unwrap();
        drop(spool);
        let spool = LocalSpool::open(path, 5).unwrap();
        assert_eq!(spool.claim_batch(1).unwrap().depth, 0);
        assert_eq!(spool.claim_batch(1).unwrap().rows.len(), 2);
        assert_eq!(
            spool.claim_batch(10).unwrap().rows.last().unwrap().0,
            first[1].0
        );
        spool
            .reject_oversized(first[1].0, Some(first[0].0))
            .unwrap();
        assert_eq!(spool.claim_batch(10).unwrap().rows.len(), 1);
        spool.reject_oversized(first[0].0, None).unwrap();
        let rest = spool.claim_batch(10).unwrap().rows;
        assert_eq!(rest.len(), 2);
        assert_eq!(spool.ack_up_to(rest[1].0).unwrap(), 2);
        assert!(spool.claim_batch(10).unwrap().rows.is_empty());
        assert_eq!(spool.depth().unwrap(), 0);
        assert_eq!(spool.quarantined().unwrap(), 1);
    }

    #[test]
    fn spool_push_peek_ack_and_checkpoint_roundtrip() {
        let dir = tempdir().unwrap();
        let spool = LocalSpool::open(dir.path().join("spool.db"), 5).unwrap();
        let ev = IngestEvent {
            site_id: "default".into(),
            ts: 1_733_300_000,
            visitor_hash: [3u8; 16],
            path: "/".into(),
            status: 200,
            bytes: 100,
            referrer_host: None,
            traffic_kind: TrafficKind::Human,
            bot_name: None,
            bot_verified: None,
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
        spool.push_events(&[ev.clone(), ev]).unwrap();
        assert_eq!(spool.depth().unwrap(), 2);
        let batch = spool.claim_batch(10).unwrap().rows;
        assert_eq!(batch.len(), 2);
        spool.ack_up_to(batch.last().unwrap().0).unwrap();
        assert_eq!(spool.depth().unwrap(), 0);

        spool
            .save_checkpoint("/var/log/caddy.log", 42, 1024)
            .unwrap();
        assert_eq!(
            spool.get_checkpoint("/var/log/caddy.log").unwrap(),
            Some((42, 1024))
        );
    }
}
