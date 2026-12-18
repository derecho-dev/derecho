//! One local observation per configured log, committed alongside its cursor.
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS log_observations (
    source BLOB PRIMARY KEY,
    poll_ts INTEGER NOT NULL,
    record_ts INTEGER,
    rotation_ts INTEGER,
    truncation_ts INTEGER,
    rejected_total INTEGER NOT NULL
) WITHOUT ROWID;";

// Kept separate so older observation databases stay readable. The overlap
// cursor is committed in the same transaction as both files' events.
pub const READINESS: &str = "
CREATE TABLE IF NOT EXISTS log_readiness (
    source BLOB PRIMARY KEY,
    admitted_ts INTEGER,
    replacement_ts INTEGER,
    detached INTEGER NOT NULL,
    old_inode INTEGER, old_offset INTEGER, started INTEGER, last_growth INTEGER
) WITHOUT ROWID;";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlap {
    pub inode: u64,
    pub offset: u64,
    pub started: i64,
    pub last_growth: i64,
}

pub fn overlap(db: &Connection, path: &str) -> rusqlite::Result<Option<Overlap>> {
    db.query_row("SELECT old_inode,old_offset,started,last_growth FROM log_readiness WHERE source=? AND old_inode IS NOT NULL",
        [source_key(path)], |r| Ok(Overlap { inode:r.get::<_,i64>(0)? as u64, offset:r.get(1)?, started:r.get(2)?, last_growth:r.get(3)? })).optional()
}

#[derive(Debug, Default, Copy, Clone)]
pub struct Poll {
    pub ts: i64,
    pub records: usize,
    pub rejected: u64,
    pub fallback_events: u64,
    pub rotated: bool,
    pub overlap: Option<Overlap>,
    pub detached: bool,
    pub admitted: bool,
    pub active_event: bool,
    pub truncated: bool,
}

impl Poll {
    /// The caller must use the same transaction as the corresponding checkpoint.
    pub fn record(&self, db: &Connection, source: &[u8; 32]) -> rusqlite::Result<()> {
        db.execute(
            "INSERT INTO log_observations
             (source, poll_ts, record_ts, rotation_ts, truncation_ts, rejected_total)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(source) DO UPDATE SET
               poll_ts=excluded.poll_ts,
               record_ts=COALESCE(excluded.record_ts, record_ts),
               rotation_ts=COALESCE(excluded.rotation_ts, rotation_ts),
               truncation_ts=COALESCE(excluded.truncation_ts, truncation_ts),
               rejected_total=rejected_total+excluded.rejected_total",
            params![
                source,
                self.ts,
                (self.records > 0).then_some(self.ts),
                self.rotated.then_some(self.ts),
                self.truncated.then_some(self.ts),
                self.rejected
            ],
        )?;
        let old = self.overlap;
        // NULL: no known replacement. Zero: switched, waiting for an
        // accepted event. A simultaneous truncation belongs to the old log.
        let active = self.active_event.then_some(self.ts);
        let replacement = self.rotated.then_some(active.unwrap_or(0));
        db.execute(
            "INSERT INTO log_readiness
             (source,admitted_ts,replacement_ts,detached,old_inode,old_offset,started,last_growth)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(source) DO UPDATE SET
               admitted_ts=COALESCE(excluded.admitted_ts, admitted_ts),
               replacement_ts=CASE
                 WHEN excluded.replacement_ts IS NOT NULL THEN excluded.replacement_ts
                 WHEN ?9 THEN NULL
                 WHEN replacement_ts=0 THEN COALESCE(?10,0)
                 ELSE replacement_ts END,
               detached=excluded.detached,old_inode=excluded.old_inode,old_offset=excluded.old_offset,
               started=excluded.started,last_growth=excluded.last_growth",
            params![
                source, self.admitted.then_some(self.ts), replacement, self.detached,
                old.map(|o| o.inode as i64), old.map(|o| o.offset),
                old.map(|o| o.started), old.map(|o| o.last_growth),
                self.truncated, active,
            ],
        )?;
        Ok(())
    }
}

#[derive(Debug, serde::Serialize)]
pub struct History {
    pub last_sampled_poll_ts: i64,
    pub last_record_read_ts: Option<i64>,
    pub last_rotation_ts: Option<i64>,
    pub last_truncation_ts: Option<i64>,
    pub rejected_records_total: u64,
}

pub fn source_key(path: &str) -> [u8; 32] {
    Sha256::digest(path.as_bytes()).into()
}

pub fn history(db: &Connection, path: &str) -> rusqlite::Result<Option<History>> {
    db.query_row(
        "SELECT poll_ts, record_ts, rotation_ts, truncation_ts, rejected_total
        FROM log_observations WHERE source=?1",
        [source_key(path)],
        |r| {
            Ok(History {
                last_sampled_poll_ts: r.get(0)?,
                last_record_read_ts: r.get(1)?,
                last_rotation_ts: r.get(2)?,
                last_truncation_ts: r.get(3)?,
                rejected_records_total: r.get(4)?,
            })
        },
    )
    .optional()
}
