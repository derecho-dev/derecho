use derecho_core::storage::{
    SqliteStore,
    collection::{Poll, history},
    intake::{Admission, Origin, checkpoint},
    writer::WriterConfig,
};
use derecho_core::wire::{BatchPayload, EventSource, IngestEvent};
use rusqlite::Connection;
use std::time::Instant;
use tempfile::tempdir;

fn config(dir: &std::path::Path) -> WriterConfig {
    WriterConfig {
        db_path: dir.join("analytics.db"),
        flush_interval_ms: 60_000,
        flush_batch_size: 1000,
        dedup_window_secs: 10,
        retention_days: 30,
        rollup_retention_days: None,
    }
}
fn batch() -> BatchPayload {
    BatchPayload {
        agent_id: "a".into(),
        version: "test".into(),
        batch_id: Some(42),
        spool_depth: 0,
        events: vec![IngestEvent {
            site_id: "x".into(),
            ts: chrono::Utc::now().timestamp(),
            ..Default::default()
        }],
    }
}
fn count(db: &Connection, table: &str) -> i64 {
    db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn failures_roll_back_receipt_cursor_and_consumption() {
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    let store = SqliteStore::open(cfg.clone()).unwrap();
    let db = Connection::open(&cfg.db_path).unwrap();
    let w = store.writer();
    let b = batch();
    db.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON ingest_inbox BEGIN SELECT RAISE(ABORT,'write failure'); END;").unwrap();
    assert_eq!(
        w.admit(Origin::batch(&b), b.events.clone()).await,
        Admission::Unavailable
    );
    assert_eq!(
        w.admit(
            Origin::log_poll(
                "x",
                4,
                5,
                Some(Poll {
                    ts: 100,
                    records: 1,
                    ..Default::default()
                })
            ),
            b.events.clone()
        )
        .await,
        Admission::Unavailable
    );
    assert_eq!(checkpoint(&db, "x").unwrap(), None);
    assert!(history(&db, "x").unwrap().is_none());
    assert_eq!(count(&db, "ingest_receipts"), 0);
    db.execute_batch("DROP TRIGGER fail; CREATE TRIGGER fail BEFORE INSERT ON raw_events BEGIN SELECT RAISE(ABORT,'analytics failure'); END;").unwrap();
    let (a, z) = tokio::join!(
        w.admit(Origin::batch(&b), b.events.clone()),
        w.admit(Origin::batch(&b), b.events.clone())
    );
    assert!(matches!(
        (a, z),
        (Admission::Duplicate, Admission::Stored) | (Admission::Stored, Admission::Duplicate)
    ));
    let mut js = b.events[0].clone();
    js.source = EventSource::Js;
    assert_eq!(w.admit(Origin::Unkeyed, vec![js]).await, Admission::Stored);
    w.flush_blocking();
    assert_eq!(count(&db, "raw_events"), 0);
    assert_eq!(count(&db, "ingest_inbox"), 2);
    assert!(SqliteStore::open(cfg.clone()).is_err());
    let reader = SqliteStore::open_maintenance(cfg.clone()).unwrap();
    reader.writer().flush_blocking();
    assert_eq!(count(&db, "ingest_inbox"), 2);
    drop(reader);
    drop(store);
    db.execute_batch("DROP TRIGGER fail").unwrap();
    let reopened = SqliteStore::open(cfg).unwrap();
    reopened.writer().flush_blocking();
    assert_eq!(count(&db, "ingest_inbox"), 0);
    assert_eq!(count(&db, "raw_events"), 1);
    assert_eq!(
        db.query_row("SELECT source FROM raw_events", [], |r| r
            .get::<_, String>(0))
            .unwrap(),
        "hybrid"
    );
    let mut other = b.clone();
    other.events[0].path = "/changed".into();
    assert_eq!(
        reopened
            .writer()
            .admit(Origin::batch(&other), other.events.clone())
            .await,
        Admission::Conflict
    );
    other.agent_id = "b".into();
    assert_eq!(
        reopened
            .writer()
            .admit(Origin::batch(&other), other.events)
            .await,
        Admission::Stored
    );
}

#[tokio::test]
async fn measure_committed_intake_and_check_same_source_repeats() {
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    let db = SqliteStore::open(cfg).unwrap();
    let mut samples = Vec::new();
    for i in 0..30 {
        let mut b = batch();
        b.events = vec![b.events.remove(0); 100];
        b.batch_id = Some(i);
        let start = Instant::now();
        assert_eq!(
            db.writer().admit(Origin::batch(&b), b.events).await,
            Admission::Stored
        );
        samples.push(start.elapsed().as_micros());
        db.writer().flush_blocking();
    }
    samples.sort();
    println!(
        "100-event admission p50={}us p95={}us",
        samples[14], samples[28]
    );
    let conn = db.read_conn().unwrap();
    assert_eq!(count(&conn, "raw_events"), 3000);
    assert_eq!(count(&conn, "ingest_inbox"), 0);
}

#[tokio::test]
async fn saturated_writer_returns_unavailable_without_acknowledging() {
    use std::sync::Arc;
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    let db = Arc::new(SqliteStore::open(cfg.clone()).unwrap());
    db.writer().flush_blocking();
    let lock = Connection::open(&cfg.db_path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..300 {
        let store = Arc::clone(&db);
        tasks.spawn(async move { store.writer().admit(Origin::Unkeyed, batch().events).await });
    }
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), tasks.join_next()).await;
    lock.execute_batch("ROLLBACK").unwrap();
    assert_eq!(first.unwrap().unwrap().unwrap(), Admission::Unavailable);
    let mut accepted = 0;
    while let Some(status) = tasks.join_next().await {
        match status.unwrap() {
            Admission::Stored => accepted += 1,
            Admission::Unavailable => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(accepted > 0);
    db.writer().flush_blocking();
    assert_eq!(count(&lock, "raw_events"), accepted);
}

#[tokio::test]
async fn standalone_imports_legacy_cursor_once() {
    support::warm_ranges();
    use derecho::agent::{run_standalone_tailers, spool::LocalSpool};
    use derecho_core::{
        catalog::RuntimeCatalog,
        config::{Config, LogFormat, LogSourceConfig},
        geo::GeoIpHolder,
        hash::DailySaltStore,
    };
    use std::{sync::Arc, time::Duration};
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    let db = Arc::new(SqliteStore::open(cfg.clone()).unwrap());
    let mut app = Config::default();
    app.server.db_path = cfg.db_path;
    app.agent.flush_interval_ms = 200;
    app.agent.spool_path = dir.path().join("legacy.db");
    let path = dir.path().join("access");
    let line = format!(
        "203.0.113.5 - - [{}] \"GET /docs HTTP/2.0\" 200 4321 \"-\" \"Mozilla/5.0 Chrome/131.0.0.0\"\n",
        chrono::Utc::now().format("%d/%b/%Y:%T %z")
    );
    std::fs::write(&path, line.repeat(2)).unwrap();
    #[cfg(unix)]
    let inode = std::os::unix::fs::MetadataExt::ino(&path.metadata().unwrap());
    #[cfg(not(unix))]
    let inode = 0;
    let key = path.to_str().unwrap();
    LocalSpool::open(&app.agent.spool_path, 1)
        .unwrap()
        .save_checkpoint(key, inode, line.len() as u64)
        .unwrap();
    app.agent.sources = vec![LogSourceConfig {
        path: path.clone(),
        format: LogFormat::NginxCombined,
        default_site_id: "default".into(),
    }];
    let catalog = RuntimeCatalog::load(&app, db.clone()).unwrap();
    let app = Arc::new(app);
    for lines in [1, 2, 3] {
        std::fs::write(&path, line.repeat(lines)).unwrap();
        let task = tokio::spawn(run_standalone_tailers(
            app.clone(),
            catalog.clone(),
            db.clone(),
            Arc::new(DailySaltStore::new()),
            GeoIpHolder::empty(),
        ));
        let expected = (lines * line.len()) as u64;
        tokio::time::timeout(Duration::from_secs(4), async {
            while checkpoint(&db.read_conn().unwrap(), key).unwrap() != Some((inode, expected)) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        let _ = task.await;
        db.writer().flush_blocking();
        assert_eq!(
            count(&db.read_conn().unwrap(), "raw_events"),
            lines as i64 - 1
        );
    }
}

#[tokio::test]
async fn legacy_retries_may_lose_a_prefix_or_reuse_a_row_number() {
    let dir = tempdir().unwrap();
    let db = SqliteStore::open(config(dir.path())).unwrap();
    let mut old = batch();
    old.version = "0.4.0".into();
    let mut second = old.events[0].clone();
    second.path = "/second".into();
    old.events.push(second);
    for expected in [Admission::Stored, Admission::Duplicate] {
        assert_eq!(
            db.writer()
                .admit(Origin::batch(&old), old.events.clone())
                .await,
            expected
        );
    }
    old.events.remove(0);
    assert_eq!(
        db.writer()
            .admit(Origin::batch(&old), old.events.clone())
            .await,
        Admission::Duplicate
    );
    old.events[0].path = "/reset".into();
    assert_eq!(
        db.writer()
            .admit(Origin::batch(&old), old.events.clone())
            .await,
        Admission::Stored
    );
    db.writer().flush_blocking();
    assert_eq!(count(&db.read_conn().unwrap(), "raw_events"), 3);
}

// A changed digest can turn a lost-ACK retry across an upgrade into a
// conflict. Preserve the old encoding or provide a compatibility path.
#[test]
fn receipt_digest_is_stable_for_existing_events() {
    let mut b = batch();
    b.events[0].ts = 1_735_689_600;
    let Origin::Batch { digest, .. } = Origin::batch(&b) else {
        panic!("expected keyed batch")
    };
    assert_eq!(
        digest,
        [
            201, 206, 249, 237, 122, 60, 197, 80, 208, 229, 236, 204, 141, 179, 117, 219, 239, 90,
            80, 24, 101, 42, 216, 3, 149, 167, 133, 66, 70, 97, 93, 163
        ]
    );
}

#[tokio::test]
async fn standalone_observations_keep_distinct_transition_times() {
    let dir = tempdir().unwrap();
    let cfg = config(dir.path());
    let store = SqliteStore::open(cfg.clone()).unwrap();
    let db = Connection::open(&cfg.db_path).unwrap();
    let w = store.writer();
    assert_eq!(
        w.admit(Origin::log("log", 1, 50), vec![]).await,
        Admission::Stored
    );
    assert!(history(&db, "log").unwrap().is_none());
    for (offset, poll) in [
        (
            10,
            Poll {
                ts: 100,
                rotated: true,
                records: 2,
                rejected: 1,
                ..Default::default()
            },
        ),
        (
            0,
            Poll {
                ts: 110,
                truncated: true,
                ..Default::default()
            },
        ),
        (
            0,
            Poll {
                ts: 170,
                ..Default::default()
            },
        ),
    ] {
        assert_eq!(
            w.admit(Origin::log_poll("log", 2, offset, Some(poll)), vec![])
                .await,
            Admission::Stored
        );
    }
    let h = history(&db, "log").unwrap().unwrap();
    assert_eq!(h.last_sampled_poll_ts, 170);
    assert_eq!(h.last_rotation_ts, Some(100));
    assert_eq!(h.last_truncation_ts, Some(110));
    assert_eq!(h.last_record_read_ts, Some(100));
    assert_eq!(h.rejected_records_total, 1);
    assert_eq!(checkpoint(&db, "log").unwrap(), Some((2, 0)));
}

mod support;
