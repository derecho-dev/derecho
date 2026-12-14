use chrono::Utc;
use derecho::agent::run_agent;
use derecho::agent::spool::LocalSpool;
use derecho::server::{AppState, build_router};
use derecho_core::config::{Config, LogFormat, LogSourceConfig, Mode, SiteConfig};
use derecho_core::hash::DailySaltStore;
use derecho_core::storage::SqliteStore;
use derecho_core::storage::query::SiteReport;
use derecho_core::storage::writer::WriterConfig;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;

async fn spawn_test_hub(
    db_path: PathBuf,
    bind: &str,
    sites: Vec<SiteConfig>,
) -> (SocketAddr, Arc<SqliteStore>, tokio::task::JoinHandle<()>) {
    let mut cfg = Config {
        mode: Mode::Server,
        sites,
        ..Default::default()
    };
    cfg.server.db_path = db_path.clone();
    cfg.server.flush_interval_ms = 50;
    cfg.server.dedup_window_secs = 5;
    cfg.server.agent_tokens = vec!["sim-agent-token".into()];
    cfg.server.admin_token = "sim-admin-token".into();

    let store = Arc::new(
        SqliteStore::open(WriterConfig {
            db_path,
            flush_interval_ms: 50,
            flush_batch_size: 200,
            dedup_window_secs: 5,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap(),
    );
    let salts = Arc::new(DailySaltStore::new());
    let catalog = derecho_core::catalog::RuntimeCatalog::load(&cfg, store.clone()).unwrap();
    let state = AppState {
        config: Arc::new(cfg),
        catalog,
        store: store.clone(),
        salts,
        geo: derecho_core::geo::GeoIpHolder::empty(),
        script_probes: derecho::server::probe::new_probe_store(),
        webhooks: derecho::server::webhooks::WebhookDispatcher::disabled(),
        login_limiter: Arc::new(derecho_core::auth::LoginRateLimiter::new(
            10,
            std::time::Duration::from_secs(300),
        )),
        password_store: Arc::new(derecho_core::auth::PasswordStore::new(None, None)),
    };

    let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (addr, store, handle)
}

async fn wait_for_events(
    client: &reqwest::Client,
    base_url: &str,
    site: &str,
    expected_pageviews: i64,
    expected_ai_crawlers: i64,
    timeout: Duration,
) -> SiteReport {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let _ = client
            .post(format!("{base_url}/api/v1/flush"))
            .header(AUTHORIZATION, "Bearer sim-admin-token")
            .send()
            .await;

        if let Ok(resp) = client
            .get(format!(
                "{base_url}/api/v1/stats/report?site={site}&hours=24"
            ))
            .header(AUTHORIZATION, "Bearer sim-admin-token")
            .send()
            .await
            && let Ok(report) = resp.json::<SiteReport>().await
            && report.overview.pageviews >= expected_pageviews
            && report.overview.ai_crawler_hits >= expected_ai_crawlers
        {
            return report;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for site={site} pageviews>={expected_pageviews} ai_crawlers>={expected_ai_crawlers}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn sim_multi_agent_load_balanced_and_multi_site() {
    support::warm_ranges();
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("hub.db");
    let sites = vec![
        SiteConfig {
            id: "app".into(),
            domains: vec!["app.example.com".into()],
            ignore_paths: vec!["/healthz".into()],
            goals: vec![],
            funnels: vec![],
        },
        SiteConfig {
            id: "blog".into(),
            domains: vec!["blog.example.com".into()],
            ignore_paths: vec!["/healthz".into()],
            goals: vec![],
            funnels: vec![],
        },
    ];

    let (addr, _store, server_task) = spawn_test_hub(db_path, "127.0.0.1:0", sites.clone()).await;
    let base_url = format!("http://{addr}");

    // Spawn 3 agents: 2 load-balanced Nginx/Caddy agents for "app" + 1 agent for "blog".
    let log_a1 = dir.path().join("app-1.log");
    let log_a2 = dir.path().join("app-2.log");
    let log_b1 = dir.path().join("blog-1.log");
    for p in [&log_a1, &log_a2, &log_b1] {
        std::fs::File::create(p).unwrap();
    }

    let (shutdown_tx, _) = tokio::sync::watch::channel(false);
    let mut agent_tasks = Vec::new();
    for (id, fmt, path, default_site) in [
        ("app-web-01", LogFormat::CaddyJson, &log_a1, "app"),
        ("app-web-02", LogFormat::NginxJson, &log_a2, "app"),
        ("blog-web-01", LogFormat::CaddyJson, &log_b1, "blog"),
    ] {
        let mut cfg = Config {
            mode: Mode::Agent,
            sites: sites.clone(),
            ..Default::default()
        };
        cfg.agent.agent_id = id.into();
        cfg.agent.hub_url = base_url.clone();
        cfg.agent.token = "sim-agent-token".into();
        cfg.agent.spool_path = dir.path().join(format!("{id}-spool.db"));
        cfg.agent.flush_interval_ms = 100;
        cfg.agent.sources = vec![LogSourceConfig {
            format: fmt,
            path: path.clone(),
            default_site_id: default_site.into(),
        }];
        agent_tasks.push(tokio::spawn(run_agent(
            Arc::new(cfg),
            shutdown_tx.subscribe(),
        )));
    }

    // Let all 3 agents sync hub salts.
    tokio::time::sleep(Duration::from_millis(250)).await;

    let now = Utc::now().timestamp();
    let ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0";

    // Same visitor bounces across app-web-01 (/home) and app-web-02 (/pricing):
    // must count as 1 unique visitor across both load-balanced nodes!
    let mut f1 = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_a1)
        .unwrap();
    writeln!(
        f1,
        r#"{{"ts":{now},"request":{{"remote_ip":"198.51.100.5","method":"GET","host":"app.example.com","uri":"/home","headers":{{"User-Agent":["{ua}"],"Referer":["https://perplexity.ai/"]}}}},"status":200,"size":1500}}"#
    )
    .unwrap();
    writeln!(
        f1,
        r#"{{"ts":{now},"request":{{"remote_ip":"203.0.113.10","method":"GET","host":"app.example.com","uri":"/docs","headers":{{"User-Agent":["ClaudeBot/1.0"]}}}},"status":200,"size":4200}}"#
    )
    .unwrap();

    let mut f2 = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_a2)
        .unwrap();
    writeln!(
        f2,
        r#"{{"ts":{now},"host":"app.example.com","method":"GET","uri":"/pricing","status":200,"bytes":2200,"ip":"198.51.100.5","ua":"{ua}","referer":"-"}}"#
    )
    .unwrap();

    let mut f3 = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_b1)
        .unwrap();
    writeln!(
        f3,
        r#"{{"ts":{now},"request":{{"remote_ip":"198.51.100.99","method":"GET","host":"blog.example.com","uri":"/post-1","headers":{{"User-Agent":["{ua}"]}}}},"status":200,"size":3100}}"#
    )
    .unwrap();

    // Fire JS beacon matching app-web-02 (/pricing) + 1 SPA-only JS beacon (/settings).
    let client = reqwest::Client::new();
    for path in ["/pricing", "/settings"] {
        let r = client
            .post(format!("{base_url}/api/event"))
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, ua)
            .header("x-forwarded-for", "198.51.100.5")
            .body(serde_json::json!({"s": "app", "p": path, "w": "1920x1080"}).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 202);
    }

    // Wait for all 3 agents to ship their 4 total log events BEFORE calling /api/v1/flush
    // (calling /api/v1/flush early would drain the dedup window before agent batches arrive).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let agents: Vec<derecho_core::storage::query::AgentStatus> = client
            .get(format!("{base_url}/api/v1/agents"))
            .header(AUTHORIZATION, "Bearer sim-admin-token")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let total: i64 = agents.iter().map(|a| a.events_total).sum();
        if agents.len() == 3 && total >= 4 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for all 3 agents to ship (got {} agents, {} events)",
            agents.len(),
            total
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let app_report = wait_for_events(&client, &base_url, "app", 3, 1, Duration::from_secs(5)).await;
    let blog_report =
        wait_for_events(&client, &base_url, "blog", 1, 0, Duration::from_secs(5)).await;

    assert_eq!(app_report.overview.pageviews, 3);
    assert_eq!(app_report.overview.hybrid_views, 1);
    assert_eq!(app_report.overview.server_only_views, 1);
    assert_eq!(app_report.overview.js_only_views, 1);
    assert_eq!(
        app_report.overview.unique_visitors, 1,
        "same visitor across 2 load-balanced agents + JS must be 1 unique"
    );
    assert_eq!(app_report.overview.ai_referral_views, 1);
    assert_eq!(app_report.overview.ai_crawler_hits, 1);
    assert_eq!(app_report.agents.len(), 2);

    assert_eq!(blog_report.overview.pageviews, 1);
    assert_eq!(blog_report.overview.unique_visitors, 1);
    assert_eq!(blog_report.agents.len(), 1);

    let _ = shutdown_tx.send(true);
    for t in agent_tasks {
        let _ = t.await;
    }
    server_task.abort();
}

#[tokio::test]
async fn sim_log_rotation_over_poll_cap_zero_loss() {
    support::warm_ranges();
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("hub.db");
    let log_path = dir.path().join("access.log");
    let rotated_path = dir.path().join("access.log.1");
    std::fs::File::create(&log_path).unwrap();

    let sites = vec![SiteConfig {
        id: "default".into(),
        domains: vec!["example.com".into()],
        ignore_paths: vec![],
        goals: vec![],
        funnels: vec![],
    }];
    let (addr, _store, server_task) = spawn_test_hub(db_path, "127.0.0.1:0", sites.clone()).await;
    let base_url = format!("http://{addr}");

    let mut cfg = Config {
        mode: Mode::Agent,
        sites,
        ..Default::default()
    };
    cfg.agent.agent_id = "rot-agent".into();
    cfg.agent.hub_url = base_url.clone();
    cfg.agent.token = "sim-agent-token".into();
    cfg.agent.spool_path = dir.path().join("rot-spool.db");
    cfg.agent.flush_interval_ms = 100;
    cfg.agent.batch_size = 500;
    cfg.agent.sources = vec![LogSourceConfig {
        format: LogFormat::NginxJson,
        path: log_path.clone(),
        default_site_id: "default".into(),
    }];

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let agent_task = tokio::spawn(run_agent(Arc::new(cfg), shutdown_rx));

    let now = Utc::now().timestamp();
    let client = reqwest::Client::new();

    // Write 1 warmup line and wait until the hub sees it, proving deterministically that the
    // agent has opened and checkpointed the original inode FD before we rotate.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        writeln!(
            f,
            r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/old/warmup","status":200,"bytes":100,"ip":"20.171.206.42","ua":"GPTBot/1.0","referer":"-"}}"#
        )
        .unwrap();
        f.flush().unwrap();
    }
    let _ = wait_for_events(&client, &base_url, "default", 0, 1, Duration::from_secs(5)).await;

    // Write 2,499 more lines (> MAX_LINES_PER_POLL = 2000) to old inode, then immediately rotate
    // and write 300 lines to the new inode (total = 2,800).
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        for i in 1..2500 {
            writeln!(
                f,
                r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/old/{i}","status":200,"bytes":100,"ip":"20.171.206.42","ua":"GPTBot/1.0","referer":"-"}}"#
            )
            .unwrap();
        }
        f.flush().unwrap();
    }
    std::fs::rename(&log_path, &rotated_path).unwrap();
    {
        let mut f = std::fs::File::create(&log_path).unwrap();
        for i in 0..300 {
            writeln!(
                f,
                r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/new/{i}","status":200,"bytes":100,"ip":"20.171.206.43","ua":"GPTBot/1.0","referer":"-"}}"#
            )
            .unwrap();
        }
        f.flush().unwrap();
    }

    let report = wait_for_events(
        &client,
        &base_url,
        "default",
        0,
        2800,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(report.overview.ai_crawler_hits, 2800);

    let _ = shutdown_tx.send(true);
    let _ = agent_task.await;
    server_task.abort();
}

#[tokio::test]
async fn sim_hub_outage_spool_recovery() {
    support::warm_ranges();
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("hub.db");
    let spool_path = dir.path().join("outage-spool.db");
    let log_path = dir.path().join("access.log");
    std::fs::File::create(&log_path).unwrap();

    let sites = vec![SiteConfig {
        id: "default".into(),
        domains: vec!["example.com".into()],
        ignore_paths: vec![],
        goals: vec![],
        funnels: vec![],
    }];

    // 1. Start hub #1 and agent.
    let (addr, store1, server1) =
        spawn_test_hub(db_path.clone(), "127.0.0.1:0", sites.clone()).await;
    let base_url = format!("http://{addr}");

    let mut cfg = Config {
        mode: Mode::Agent,
        sites: sites.clone(),
        ..Default::default()
    };
    cfg.agent.agent_id = "outage-agent".into();
    cfg.agent.hub_url = base_url.clone();
    cfg.agent.token = "sim-agent-token".into();
    cfg.agent.spool_path = spool_path.clone();
    cfg.agent.flush_interval_ms = 100;
    cfg.agent.sources = vec![LogSourceConfig {
        format: LogFormat::NginxJson,
        path: log_path.clone(),
        default_site_id: "default".into(),
    }];

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let agent_task = tokio::spawn(run_agent(Arc::new(cfg), shutdown_rx));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let now = Utc::now().timestamp();
    // Write 50 initial crawler hits while hub is UP.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        for i in 0..50 {
            writeln!(
                f,
                r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/before/{i}","status":200,"bytes":100,"ip":"107.20.236.150","ua":"PerplexityBot/1.0","referer":"-"}}"#
            )
            .unwrap();
        }
    }

    let client = reqwest::Client::new();
    let _ = wait_for_events(&client, &base_url, "default", 0, 50, Duration::from_secs(5)).await;

    // 2. Kill hub #1 cleanly to simulate hub outage.
    server1.abort();
    let _ = server1.await;
    store1.writer().flush_blocking();
    drop(store1);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 3. Append 150 lines while hub is DOWN -> must accumulate in local spool.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        for i in 0..150 {
            writeln!(
                f,
                r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/during/{i}","status":200,"bytes":100,"ip":"107.20.236.150","ua":"PerplexityBot/1.0","referer":"-"}}"#
            )
            .unwrap();
        }
    }

    // Wait for agent to spool those 150 events while hub is unreachable.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(spool) = LocalSpool::open(&spool_path, 50)
            && spool.depth().unwrap_or(0) >= 150
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "events did not spool during outage"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 4. Restart hub #2 on the exact same address & DB -> agent must drain spool with 0 loss.
    let (_addr2, _store2, server2) = spawn_test_hub(db_path, &addr.to_string(), sites).await;

    let report = wait_for_events(
        &client,
        &base_url,
        "default",
        0,
        200,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(report.overview.ai_crawler_hits, 200);

    let spool = LocalSpool::open(&spool_path, 50).unwrap();
    assert_eq!(spool.depth().unwrap(), 0, "spool should be fully drained");

    let _ = shutdown_tx.send(true);
    let _ = agent_task.await;
    server2.abort();
}

#[tokio::test]
async fn durable_http_retry_after_process_exit() {
    use derecho_core::storage::intake::{self, Admission, Origin};
    use derecho_core::wire::{BatchAck, BatchPayload, IngestEvent};
    use std::process::Command;

    let sites = vec![SiteConfig {
        id: "app".into(),
        domains: vec![],
        ignore_paths: vec![],
        goals: vec![],
        funnels: vec![],
    }];
    let batch = BatchPayload {
        agent_id: "test".into(),
        batch_id: Some(u64::MAX),
        spool_depth: 0,
        version: "test".into(),
        events: vec![IngestEvent {
            site_id: "app".into(),
            ts: std::env::var("DR_TEST_TIME")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| Utc::now().timestamp()),
            ..Default::default()
        }],
    };
    let request = |addr: SocketAddr| {
        reqwest::Client::new()
            .post(format!("http://{addr}/ingest/v1/batch"))
            .bearer_auth("sim-agent-token")
            .json(&batch)
    };
    if let Ok(path) = std::env::var("DR_TEST_HUB") {
        let (addr, store, _task) = spawn_test_hub(path.into(), "127.0.0.1:0", sites).await;
        let response = request(addr).send().await.unwrap();
        assert_eq!(response.json::<BatchAck>().await.unwrap().accepted, 1);
        let mut log = batch.events[0].clone();
        log.path = "/log".into();
        assert_eq!(
            store
                .writer()
                .admit(Origin::log("access", 42, 70), vec![log])
                .await,
            Admission::Stored
        );
        if std::env::var("DR_TEST_FLUSH").unwrap() == "yes" {
            store.writer().flush_blocking();
        }
        // No graceful shutdown, ACK lost to the caller.
        std::process::exit(77);
    }
    for flush in ["no", "yes"] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("hub.db");
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "durable_http_retry_after_process_exit"])
            .env("DR_TEST_HUB", &path)
            .env("DR_TEST_TIME", batch.events[0].ts.to_string())
            .env("DR_TEST_FLUSH", flush)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(77));
        let db = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(intake::checkpoint(&db, "access").unwrap(), Some((42, 70)));
        let count = |table: &str| {
            db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap()
        };
        assert_eq!(count("ingest_inbox"), if flush == "yes" { 0 } else { 2 });
        let (addr, store, server) = spawn_test_hub(path, "127.0.0.1:0", sites.clone()).await;
        let response = request(addr).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.json::<BatchAck>().await.unwrap().accepted, 0);
        store.writer().flush_blocking();
        assert_eq!(count("raw_events"), 2);
        assert_eq!(count("ingest_inbox"), 0);
        server.abort();
    }
}

#[tokio::test]
async fn retry_mixed_versions() {
    use derecho::agent::shipper::HubShipper;
    use derecho_core::{
        config::AgentConfig,
        wire::{BatchAck, BatchPayload, IngestEvent},
    };
    let dir = tempdir().unwrap();
    let (addr, store, task) = spawn_test_hub(
        dir.path().join("hub"),
        "127.0.0.1:0",
        vec![SiteConfig {
            id: "app".into(),
            domains: vec![],
            ignore_paths: vec![],
            goals: vec![],
            funnels: vec![],
        }],
    )
    .await;
    let cfg = AgentConfig {
        hub_url: format!("http://{addr}"),
        token: "sim-agent-token".into(),
        ..Default::default()
    };
    let post = |b: &BatchPayload| {
        reqwest::Client::new()
            .post(format!("http://{addr}/ingest/v1/batch"))
            .bearer_auth(&cfg.token)
            .json(b)
            .send()
    };
    let ev = IngestEvent {
        site_id: "app".into(),
        ts: Utc::now().timestamp(),
        ..Default::default()
    };
    let mut old = BatchPayload {
        agent_id: cfg.agent_id.clone(),
        version: "0.4.0".into(),
        batch_id: Some(3),
        spool_depth: 0,
        events: vec![ev.clone(); 3],
    };
    for n in [3, 0, 0] {
        assert_eq!(
            post(&old)
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json::<BatchAck>()
                .await
                .unwrap()
                .accepted,
            n
        );
        old.events.pop();
    }
    old.events.push(IngestEvent {
        path: "/reset".into(),
        ..ev.clone()
    });
    assert_eq!(
        post(&old)
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<BatchAck>()
            .await
            .unwrap()
            .accepted,
        1
    );
    let spool = LocalSpool::open(dir.path().join("spool"), 1).unwrap();
    spool.push_events(&[ev]).unwrap();
    old.batch_id = spool.claim_batch(10).unwrap().batch_id;
    old.version = "0.5.0".into();
    assert_eq!(
        post(&old)
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<BatchAck>()
            .await
            .unwrap()
            .accepted,
        1
    );
    let shipper = HubShipper::new(&cfg).unwrap();
    assert!(shipper.ship_once(&spool).await.is_err());
    assert_ne!(old.batch_id, spool.claim_batch(10).unwrap().batch_id);
    assert_eq!(shipper.ship_once(&spool).await.unwrap(), 1);
    assert_eq!(spool.depth().unwrap(), 0);
    store.writer().flush_blocking();
    assert_eq!(
        store
            .read_conn()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM raw_events", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        6
    );
    task.abort();
}

#[tokio::test]
async fn blocked_hub_requests_do_not_stop_local_polling_or_shutdown() {
    support::warm_ranges();
    use axum::{
        Router,
        routing::{get, post},
    };
    let dir = tempdir().unwrap();
    let log = dir.path().join("access.log");
    let mut f = std::fs::File::create(&log).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let batch = seen.clone();
    let app = Router::new()
        .route(
            "/ingest/v1/sites",
            get(move || async move {
                let _ = seen.send("sites");
                std::future::pending::<()>().await
            }),
        )
        .route(
            "/ingest/v1/batch",
            post(move || async move {
                let _ = batch.send("batch");
                std::future::pending::<()>().await
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut cfg = Config {
        mode: Mode::Agent,
        ..Default::default()
    };
    cfg.agent.hub_url = format!("http://{addr}");
    cfg.agent.spool_path = dir.path().join("agent.db");
    cfg.agent.flush_interval_ms = 100;
    cfg.agent.sources = vec![LogSourceConfig {
        path: log.clone(),
        format: LogFormat::NginxJson,
        default_site_id: "default".into(),
    }];
    let spool = LocalSpool::open(&cfg.agent.spool_path, 1).unwrap();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_agent(Arc::new(cfg), rx));
    tokio::time::timeout(Duration::from_secs(6),async {
        let first=requests.recv().await.unwrap();
        assert_ne!(requests.recv().await.unwrap(),first);
        let now=Utc::now().timestamp();
        for n in 1..=2 {
            writeln!(f,r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/pending/{n}","status":200,"bytes":100,"ip":"192.0.2.1","ua":"Mozilla/5.0","referer":"-"}}"#).unwrap();
            let end=f.metadata().unwrap().len();
            while spool.get_checkpoint(log.to_str().unwrap()).unwrap().map(|c| c.1)!=Some(end) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(spool.depth().unwrap(),n);
        }
    }).await.expect("local polls must not wait for the HTTP timeout");
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    server.abort();
    assert_eq!(spool.depth().unwrap(), 2);
    let shipment = spool.claim_batch(100).unwrap();
    // A separate heartbeat can be blocked while the first event is already
    // pinned. Both records must be recoverable in order across that boundary.
    assert_eq!(shipment.batch_id, spool.claim_batch(100).unwrap().batch_id);
    let mut recovered = vec![];
    while spool.depth().unwrap() > 0 {
        let batch = spool.claim_batch(100).unwrap();
        recovered.extend(batch.rows.iter().map(|(_, event)| event.path.clone()));
        spool.ack_up_to(batch.rows.last().unwrap().0).unwrap();
    }
    assert_eq!(recovered, ["/pending/1", "/pending/2"]);
}

mod support;
