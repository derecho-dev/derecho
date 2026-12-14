// Keep this test in its own process: bot ranges are shared by all agents in a binary.
use axum::{Json, Router, routing::get};
use derecho::agent::run_agent;
use derecho_core::{
    botip::BotIpFeedPayload,
    client::{RawHit, enrich_hit},
    config::{Config, Mode},
    wire::{ClassificationBasis, EventSource, TrafficKind},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn crawler(config: &Config) -> (TrafficKind, Option<ClassificationBasis>) {
    let hit = RawHit {
        site_id: "example".into(),
        site_domains: &[],
        ignore_paths: &[],
        ts: chrono::Utc::now().timestamp(),
        ip: "203.0.113.77",
        user_agent: "GPTBot/1.2",
        raw_path: "/docs",
        raw_referer: None,
        status: 200,
        bytes: 500,
        viewport: None,
        event_name: None,
        source: EventSource::Server,
        apply_log_human_filter: true,
        signature_evidence: None,
    };
    let event = enrich_hit(config, None, &[0; 32], hit).unwrap();
    (event.traffic_kind, event.basis)
}

#[tokio::test]
async fn agent_recovers_from_empty_ranges_even_while_catalog_is_stalled() {
    let temp = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config {
        mode: Mode::Agent,
        ..Default::default()
    };
    cfg.agent.hub_url = format!("http://{}", listener.local_addr().unwrap());
    cfg.agent.spool_path = temp.path().join("spool.db");
    cfg.agent.auto_update_geoip = false;
    let log = temp.path().join("access.json");
    let ts = chrono::Utc::now().timestamp();
    std::fs::write(&log, format!(r#"{{"ts":{ts},"host":"example.com","method":"GET","uri":"/docs","status":200,"bytes":500,"ip":"203.0.113.77","ua":"GPTBot/1.2","referer":"-"}}
"#)).unwrap();
    cfg.agent
        .sources
        .push(derecho_core::config::LogSourceConfig {
            path: log.clone(),
            format: derecho_core::config::LogFormat::NginxJson,
            default_site_id: "default".into(),
        });
    let spool = derecho::agent::spool::LocalSpool::open(&cfg.agent.spool_path, 1).unwrap();
    let config = Arc::new(cfg);
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let app = Router::new()
        .route("/ingest/v1/catalog", get(std::future::pending::<String>))
        .route(
            "/ingest/v1/bot-ips",
            get(move || async move {
                let mut payload = BotIpFeedPayload::default();
                let attempt = seen.fetch_add(1, Ordering::SeqCst);
                if attempt > 0 {
                    payload.updated_ts = Some(chrono::Utc::now().timestamp());
                    for (name, _) in derecho_core::agents::address_feeds() {
                        if attempt > 1 || name != "GPTBot" {
                            payload.ranges.insert(name, vec!["192.0.2.0/24".into()]);
                        }
                    }
                }
                Json(payload)
            }),
        );
    let hub = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (stop, rx) = tokio::sync::watch::channel(false);
    let agent = tokio::spawn(run_agent(config.clone(), rx));
    let cache = config.agent.spool_path.with_extension("bot-ips.json");
    tokio::time::timeout(Duration::from_secs(1), async {
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial range request");
    assert_eq!(
        crawler(&config),
        (TrafficKind::AiCrawler, Some(ClassificationBasis::Declared))
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while !cache.exists() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("agent should retry before the stalled catalog times out");
    // Beyond the old four-second deadline, all feeds except GPTBot are fresh.
    tokio::time::sleep(Duration::from_millis(2400)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(spool.depth().unwrap(), 0);
    assert_eq!(spool.get_checkpoint(log.to_str().unwrap()).unwrap(), None);
    tokio::time::timeout(Duration::from_secs(5), async {
        while !derecho_core::botip::has_fresh_ranges() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("partial response must trigger another prompt retry");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        crawler(&config),
        (TrafficKind::Bot, Some(ClassificationBasis::Impersonated))
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while spool.depth().unwrap() == 0 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("first backlog should be collected");
    let batch = spool.claim_batch(10).unwrap();
    assert_eq!(
        batch.rows[0].1.basis,
        Some(ClassificationBasis::Impersonated)
    );
    stop.send(true).unwrap();
    agent.await.unwrap().unwrap();
    hub.abort();
}

#[tokio::test]
async fn authenticated_contact_wakes_a_failed_initial_range_request_only_once() {
    let temp = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config {
        mode: Mode::Agent,
        ..Default::default()
    };
    config.agent.hub_url = format!("http://{}", listener.local_addr().unwrap());
    config.agent.spool_path = temp.path().join("spool.db");
    config.agent.auto_update_geoip = false;
    let (tx, mut calls) = tokio::sync::mpsc::unbounded_channel();
    let app = Router::new()
        .route(
            "/ingest/v1/bot-ips",
            get(move || async move {
                tx.send(()).unwrap();
                axum::http::StatusCode::UNAUTHORIZED
            }),
        )
        .route(
            "/ingest/v1/salt",
            get(|| async {
                Json(serde_json::json!({
                    "site_id": "default",
                    "day": 0,
                    "salt_hex": "ab".repeat(32),
                    "expires_at": 0,
                }))
            }),
        );
    let hub = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (stop, rx) = tokio::sync::watch::channel(false);
    let agent = tokio::spawn(run_agent(Arc::new(config), rx));
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(5), calls.recv())
            .await
            .expect("retry on first authenticated contact")
            .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(1), calls.recv())
            .await
            .is_err()
    );
    stop.send(true).unwrap();
    agent.await.unwrap().unwrap();
    hub.abort();
}
