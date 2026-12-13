//! The acknowledgement boundary is the SQLite inbox commit. Analytics
//! transactions consume its rows only as the sliding window emits them.
use super::collection::{Poll, source_key};
use super::writer::{WriterHandle, WriterMsg};
use crate::classify::apply_hub_authority;
use crate::wire::{BatchPayload, IngestEvent};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Stored,
    Duplicate,
    Conflict,
    Unavailable,
}

#[derive(Debug)]
pub enum Origin {
    Unkeyed,
    Legacy(Vec<[u8; 32]>),
    Batch {
        identity: [u8; 32],
        digest: [u8; 32],
    },
    Log {
        source: [u8; 32],
        inode: u64,
        offset: u64,
        poll: Option<Poll>,
    },
}

fn hash(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

impl Origin {
    /// Each database is a separate tenant. Hash before filtering so that
    /// changes to ignore rules cannot change a retry's identity.
    pub fn batch(batch: &BatchPayload) -> Self {
        let Some(id) = batch.batch_id else {
            return Self::Unkeyed;
        };
        let mut key = Sha256::new();
        key.update(id.to_be_bytes());
        key.update(batch.agent_id.as_bytes());
        // Through 0.4 the ID was the last spool row number. Resetting
        // the spool can reuse it. Evicting a prefix after a lost ACK
        // produces a suffix retry with the same ID. Index all nonempty
        // suffixes in linear time, scoped to this agent and boundary.
        let legacy = batch
            .version
            .trim_start_matches('v')
            .strip_prefix("0.")
            .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
            .is_some_and(|minor| minor < 5);
        if legacy {
            let mut keys = Vec::with_capacity(batch.events.len());
            let mut digest: [u8; 32] = key.finalize().into();
            for ev in batch.events.iter().rev() {
                let mut chain = Sha256::new();
                chain.update(b"derecho-legacy-suffix");
                chain.update(digest);
                chain.update(serde_json::to_vec(ev).expect("event serialization"));
                digest = chain.finalize().into();
                keys.push(digest);
            }
            return Self::Legacy(keys);
        }
        Self::Batch {
            identity: key.finalize().into(),
            digest: hash(&serde_json::to_vec(&batch.events).expect("event serialization")),
        }
    }

    pub fn log(path: &str, inode: u64, offset: u64) -> Self {
        Self::log_poll(path, inode, offset, None)
    }

    pub fn log_poll(path: &str, inode: u64, offset: u64, poll: Option<Poll>) -> Self {
        Self::Log {
            poll,
            source: source_key(path),
            inode,
            offset,
        }
    }
}

pub fn checkpoint(conn: &Connection, path: &str) -> rusqlite::Result<Option<(u64, u64)>> {
    conn.query_row(
        "SELECT inode,offset FROM log_checkpoints WHERE source=?1",
        [source_key(path)],
        |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)? as u64)),
    )
    .optional()
}

impl WriterHandle {
    pub async fn admit(&self, origin: Origin, events: Vec<IngestEvent>) -> Admission {
        if !self.ingest {
            return Admission::Unavailable;
        }
        let (reply, wait) = oneshot::channel();
        if self
            .tx
            .try_send(WriterMsg::Admit {
                origin,
                events,
                reply,
            })
            .is_err()
        {
            return Admission::Unavailable;
        }
        wait.await.unwrap_or(Admission::Unavailable)
    }
}

pub(super) fn stage(
    conn: &Connection,
    origin: Origin,
    events: &mut [IngestEvent],
    now: i64,
) -> rusqlite::Result<(Admission, Vec<i64>)> {
    match origin {
        Origin::Unkeyed => {}
        Origin::Legacy(keys) => {
            let mut insert =
                conn.prepare_cached("INSERT OR IGNORE INTO ingest_receipts VALUES (?1,x'',?2)")?;
            for (index, key) in keys.into_iter().rev().enumerate() {
                if insert.execute(params![key, now])? == 0 && index == 0 {
                    return Ok((Admission::Duplicate, Vec::new()));
                }
            }
        }
        Origin::Batch { identity, digest } => {
            let prior: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT digest FROM ingest_receipts WHERE identity=?1",
                    [identity],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(prior) = prior {
                return Ok((
                    if prior == digest {
                        Admission::Duplicate
                    } else {
                        Admission::Conflict
                    },
                    Vec::new(),
                ));
            }
            conn.execute(
                "INSERT INTO ingest_receipts VALUES (?1,?2,?3)",
                params![identity, digest, now],
            )?;
        }
        Origin::Log {
            source,
            inode,
            offset,
            poll,
        } => {
            if let Some(poll) = poll {
                poll.record(conn, &source)?;
            }
            conn.execute(
                "INSERT OR REPLACE INTO log_checkpoints VALUES (?1,?2,?3)",
                params![source, inode as i64, offset as i64],
            )?;
        }
    }
    let mut ids = Vec::with_capacity(events.len());
    let mut insert = conn.prepare_cached("INSERT INTO ingest_inbox(payload) VALUES(?1)")?;
    for event in events {
        // Consume ephemeral signature evidence before any persistent write.
        apply_hub_authority(event);
        ids.push(
            insert.insert([serde_json::to_vec(event)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?])?,
        );
    }
    Ok((Admission::Stored, ids))
}

pub(super) fn recover(conn: &Connection) -> rusqlite::Result<Vec<(i64, IngestEvent)>> {
    let mut stmt = conn.prepare("SELECT id,payload FROM ingest_inbox ORDER BY id")?;
    stmt.query_map([], |row| {
        let bytes: Vec<u8> = row.get(1)?;
        let event = serde_json::from_slice(&bytes).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Blob, Box::new(e))
        })?;
        Ok((row.get(0)?, event))
    })?
    .collect()
}

/// Share a commit among requests already waiting, without delaying an
/// isolated caller. Stop at control messages to preserve flush ordering.
pub(super) fn accept_group(
    conn: &mut Connection,
    first: WriterMsg,
    rx: &std::sync::mpsc::Receiver<WriterMsg>,
    deferred: &mut Option<WriterMsg>,
    now: i64,
) -> Vec<(i64, IngestEvent)> {
    let mut requests = Vec::new();
    let mut next = Some(first);
    let mut total = 0;
    while let Some(msg) = next {
        let WriterMsg::Admit {
            origin,
            events,
            reply,
        } = msg
        else {
            *deferred = Some(msg);
            break;
        };
        total += events.len();
        requests.push((origin, events, reply));
        if requests.len() >= 32 || total >= 5000 {
            break;
        }
        next = rx.try_recv().ok();
    }
    let mut accepted = Vec::with_capacity(total);
    let mut replies = Vec::with_capacity(requests.len());
    let result = (|| -> rusqlite::Result<()> {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for (origin, mut events, reply) in requests {
            let (status, ids) = stage(&tx, origin, &mut events, now)?;
            accepted.extend(ids.into_iter().zip(events));
            replies.push((reply, status));
        }
        tx.commit()
    })();
    if let Err(error) = result {
        // Dropping all senders maps to Unavailable, even on commit failure.
        tracing::error!(%error,"inbox transaction failed");
        return Vec::new();
    }
    for (reply, status) in replies {
        let _ = reply.send(status);
    }
    accepted
}
