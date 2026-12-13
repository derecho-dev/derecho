use derecho::agent::{spool::LocalSpool, tailer::poll_log_source};
use derecho_core::{
    config::{Config, LogFormat, LogSourceConfig},
    hash::DailySaltStore,
    wire::IngestEvent,
};
use rusqlite::Connection;
use std::io::Write;
use tempfile::tempdir;

const HIT: &str = r#"203.0.113.5 - - [04/Dec/2026:21:20:01 +0000] "GET /docs HTTP/2.0" 200 4321 "-" "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0""#;

#[test]
fn malformed_and_oversized_lines_do_not_block_the_next_record() {
    let dir = tempdir().unwrap();
    let src = LogSourceConfig {
        path: dir.path().join("access"),
        format: LogFormat::NginxCombined,
        default_site_id: "default".into(),
    };
    let mut file = std::fs::File::create(&src.path).unwrap();
    writeln!(file, "{HIT}").unwrap();
    file.write_all(b"\xff\ninvalid\n").unwrap();
    file.write_all(&vec![b'a'; 300_000]).unwrap();
    writeln!(file, "{HIT}").unwrap();
    writeln!(file, "{HIT}").unwrap();
    let complete = file.metadata().unwrap().len();
    write!(file, "{HIT}").unwrap();
    let cfg = Config::default();
    let salts = DailySaltStore::new();
    let (events, one) = poll_log_source(&src, None, &cfg, &salts, None).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(one.cursor.offset, complete);
    assert_eq!(one.poll.rejected, 3);
    assert!(!one.poll.rotated && !one.poll.truncated);
    writeln!(file).unwrap();
    let (events, two) = poll_log_source(&src, Some(&one), &cfg, &salts, None).unwrap();
    assert_eq!(events.len(), 1);
    file.set_len(0).unwrap();
    writeln!(std::fs::File::create(&src.path).unwrap(), "{HIT}").unwrap();
    let (events, three) = poll_log_source(&src, Some(&two), &cfg, &salts, None).unwrap();
    assert!(three.poll.truncated);
    assert_eq!(events.len(), 1);
    #[cfg(unix)]
    {
        std::fs::rename(&src.path, dir.path().join("old")).unwrap();
        writeln!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(dir.path().join("old"))
                .unwrap(),
            "{HIT}"
        )
        .unwrap();
        writeln!(std::fs::File::create(&src.path).unwrap(), "{HIT}").unwrap();
        let (events, four) = poll_log_source(&src, Some(&three), &cfg, &salts, None).unwrap();
        assert!(four.poll.rotated);
        assert_eq!(four.poll.records, 2);
        assert_eq!(events.len(), 2);
    }
}

#[test]
fn failed_insert_and_checkpoint_both_roll_back_then_survive_restart() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("spool.db");
    let spool = LocalSpool::open(&path, 1).unwrap();
    spool.push_poll(&[], "log", 7, 12).unwrap();
    let db = Connection::open(&path).unwrap();
    for table in ["spool", "checkpoints"] {
        db.execute_batch(&format!(
            "CREATE TRIGGER fail BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'test'); END;"
        ))
        .unwrap();
        assert!(
            spool
                .push_poll(&[IngestEvent::default()], "log", 7, 25)
                .is_err()
        );
        assert_eq!(spool.depth().unwrap(), 0);
        assert_eq!(spool.get_checkpoint("log").unwrap(), Some((7, 12)));
        db.execute_batch("DROP TRIGGER fail").unwrap();
    }
    spool
        .push_poll(&[IngestEvent::default()], "log", 7, 25)
        .unwrap();
    let first = spool.claim_batch(100).unwrap().rows;
    drop(db);
    drop(spool);
    let spool = LocalSpool::open(&path, 1).unwrap();
    assert_eq!(spool.get_checkpoint("log").unwrap(), Some((7, 25)));
    assert_eq!(first, spool.claim_batch(1).unwrap().rows);
    spool.ack_up_to(first[0].0).unwrap();
    assert_eq!(spool.depth().unwrap(), 0);
    assert_eq!(spool.evictions().unwrap(), 0);
    let large = IngestEvent {
        path: "x".repeat(600_000),
        ..Default::default()
    };
    spool
        .push_poll(&[large.clone(), large], "log", 7, 200)
        .unwrap();
    assert_eq!(spool.evictions().unwrap(), 1);
    assert_eq!(spool.depth().unwrap(), 1);
}

#[test]
fn pinned_identity_survives_pressure_and_changes_after_split() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("spool");
    let spool = LocalSpool::open(&path, 1).unwrap();
    let ev = IngestEvent {
        path: "x".repeat(400_000),
        ..Default::default()
    };
    spool.push_events(&[ev.clone(), ev.clone()]).unwrap();
    let first = spool.claim_batch(2).unwrap();
    assert!(first.batch_id.is_some());
    spool.push_events(&[ev]).unwrap();
    drop(spool);
    let spool = LocalSpool::open(&path, 1).unwrap();
    let retry = spool.claim_batch(1).unwrap();
    assert_eq!(first.rows, retry.rows);
    assert_eq!(first.batch_id, retry.batch_id);
    spool
        .reject_oversized(first.rows[1].0, Some(first.rows[0].0))
        .unwrap();
    let split = spool.claim_batch(10).unwrap();
    assert_ne!(split.batch_id, first.batch_id);
    assert_eq!(split.rows.len(), 1);
    spool.ack_up_to(split.rows[0].0).unwrap();
    let last = spool.claim_batch(10).unwrap();
    assert_ne!(last.batch_id, first.batch_id);
    assert_ne!(last.batch_id, split.batch_id);
}

#[test]
fn observations_follow_commits_and_survive_idle_polls_and_restart() {
    use derecho_core::storage::collection::history;
    let dir = tempdir().unwrap();
    let src = LogSourceConfig {
        path: dir.path().join("access"),
        format: LogFormat::NginxCombined,
        default_site_id: "default".into(),
    };
    let cfg = Config {
        mode: derecho_core::config::Mode::Agent,
        ..Default::default()
    };
    let salts = DailySaltStore::new();
    let key = src.path.to_str().unwrap();
    std::fs::write(&src.path, format!("bad\n{HIT}\npartial")).unwrap();
    let path = dir.path().join("spool.db");
    let spool = LocalSpool::open(&path, 1).unwrap();
    let db = Connection::open(&path).unwrap();
    let (events, mut next) = poll_log_source(&src, None, &cfg, &salts, None).unwrap();
    next.poll.ts = 100;
    assert_eq!(next.poll.fallback_events, 1);
    let day = derecho_core::hash::utc_day(events[0].ts);
    assert!(salts.get_with_origin("default", day).1);
    salts.insert("default", day, [7; 32]);
    assert!(!salts.get_with_origin("default", day).1);
    db.execute_batch(
        "CREATE TRIGGER abort_poll BEFORE INSERT ON spool BEGIN SELECT RAISE(ABORT,'test'); END;",
    )
    .unwrap();
    assert!(spool.push_observed_poll(&events, key, &next).is_err());
    assert!(history(&db, key).unwrap().is_none());
    assert_eq!(spool.health().unwrap().delivery.fallback_events_total, 0);
    assert!(spool.get_checkpoint(key).unwrap().is_none());
    db.execute_batch("DROP TRIGGER abort_poll").unwrap();
    spool.push_observed_poll(&events, key, &next).unwrap();
    let (_, mut idle) = poll_log_source(&src, Some(&next), &cfg, &salts, None).unwrap();
    idle.poll.ts = 159;
    assert!(!idle.should_commit(Some(&next)));
    idle.poll.ts = 160;
    assert!(idle.should_commit(Some(&next)));
    spool.push_observed_poll(&[], key, &idle).unwrap();
    drop(spool);
    drop(db);
    let reopened = LocalSpool::open(&path, 1).unwrap();
    let h = reopened.health().unwrap();
    assert_eq!(h.delivery.fallback_events_total, 1);
    assert_eq!(h.delivery.head_event_ts, Some(events[0].ts));
    assert!(h.delivery.last_ack_ts.is_none());
    assert!(!h.delayed());
    let id = reopened.claim_batch(1).unwrap().rows[0].0;
    reopened.ack_up_to(id).unwrap();
    let done = reopened.health().unwrap();
    assert!(done.delivery.last_ack_ts.is_some());
    assert!(done.delivery.oldest_queued_ts.is_none());
    let db = Connection::open(path).unwrap();
    let saved = history(&db, key).unwrap().unwrap();
    assert_eq!(saved.last_sampled_poll_ts, 160);
    assert_eq!(saved.last_record_read_ts, Some(100));
    assert_eq!(saved.rejected_records_total, 1);
    assert!(history(&db, "another").unwrap().is_none());
}
