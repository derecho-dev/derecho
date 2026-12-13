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

#[derive(Debug, Default, Copy, Clone)]
pub struct Poll {
    pub ts: i64,
    pub records: usize,
    pub rejected: u64,
    pub fallback_events: u64,
    pub rotated: bool,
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
