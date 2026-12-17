use chrono::Utc;
use derecho::agent::run_agent;
use derecho::server::{AppState, build_router};
use derecho_core::config::{Config, LogFormat, LogSourceConfig, Mode, SiteConfig};
use derecho_core::hash::DailySaltStore;
use derecho_core::storage::SqliteStore;
use derecho_core::storage::query::SiteReport;
use derecho_core::storage::writer::WriterConfig;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;

#[tokio::test]
async fn e2e_agent_tails_caddy_log_ships_zstd_batch_and_dedups_with_js_beacon() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("hub.db");
    let spool_path = dir.path().join("agent-spool.db");
    let log_path = dir.path().join("caddy-access.log");
    std::fs::File::create(&log_path).unwrap();

    // A strict negative requires a fresh operator feed, never just bundled ranges.
    support::warm_ranges();
    // 1. Start derecho server on an ephemeral port.
    let mut server_cfg = Config {
        mode: Mode::Server,
        ..Default::default()
    };
    server_cfg.server.db_path = db_path;
    server_cfg.server.flush_interval_ms = 50;
    server_cfg.server.dedup_window_secs = 10;
    server_cfg.server.agent_tokens = vec!["secret-agent-token".into()];
    server_cfg.server.admin_token = "secret-admin-token".into();
    server_cfg.sites = vec![SiteConfig {
        id: "default".into(),
        domains: vec!["example.com".into()],
        ignore_paths: vec!["/healthz".into()],
        goals: vec![
            derecho_core::config::GoalConfig {
                name: "Pricing Page".into(),
                path: Some("/pricing".into()),
                event: None,
            },
            derecho_core::config::GoalConfig {
                name: "Signup".into(),
                path: None,
                event: Some("signup".into()),
            },
        ],
        funnels: vec![],
    }];

    let store = Arc::new(
        SqliteStore::open(WriterConfig {
            db_path: server_cfg.server.db_path.clone(),
            flush_interval_ms: 50,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap(),
    );
    let salts = Arc::new(DailySaltStore::new());
    let catalog = derecho_core::catalog::RuntimeCatalog::load(&server_cfg, store.clone()).unwrap();
    let state = AppState {
        config: Arc::new(server_cfg),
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

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let app = build_router(state);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();

    // 2. Verify auth enforcement on agent and admin endpoints.
    let unauth_salt = client
        .get(format!("{base_url}/ingest/v1/salt?site_id=default"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_salt.status(), 401);

    let unauth_report = client
        .get(format!("{base_url}/api/v1/stats/report"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_report.status(), 401);

    // 3. Start derecho agent pointing at the ephemeral hub and temp Caddy JSON log.
    let mut agent_cfg = Config {
        mode: Mode::Agent,
        ..Default::default()
    };
    agent_cfg.agent.agent_id = "e2e-web-01".into();
    agent_cfg.agent.hub_url = base_url.clone();
    agent_cfg.agent.token = "secret-agent-token".into();
    agent_cfg.agent.spool_path = spool_path;
    agent_cfg.agent.flush_interval_ms = 100;
    agent_cfg.agent.sources = vec![LogSourceConfig {
        format: LogFormat::CaddyJson,
        path: log_path.clone(),
        default_site_id: "default".into(),
    }];

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let agent_task = tokio::spawn(run_agent(Arc::new(agent_cfg), shutdown_rx));

    // Give agent a moment to sync the hub's daily salt.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 4. Append Caddy JSON log lines: human A (ChatGPT referral), static noise, GPTBot, ad-blocked human B.
    let now = Utc::now().timestamp();
    let ua_a = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
    let ip_a = "198.51.100.10";
    let log_lines = format!(
        r#"{{"ts":{now},"request":{{"remote_ip":"{ip_a}","method":"GET","host":"example.com","uri":"/pricing","headers":{{"User-Agent":["{ua_a}"],"Referer":["https://chatgpt.com/"]}}}},"status":200,"size":3200}}
{{"ts":{now},"request":{{"remote_ip":"{ip_a}","method":"GET","host":"example.com","uri":"/assets/app.js","headers":{{"User-Agent":["{ua_a}"]}}}},"status":200,"size":1024}}
{{"ts":{now},"request":{{"remote_ip":"203.0.113.77","method":"GET","host":"example.com","uri":"/docs","headers":{{"User-Agent":["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)"]}}}},"status":200,"size":5000}}
{{"ts":{now},"request":{{"remote_ip":"198.51.100.22","method":"GET","host":"example.com","uri":"/about","headers":{{"User-Agent":["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Firefox/132.0"]}}}},"status":200,"size":1800}}
"#
    );
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .unwrap();
        f.write_all(log_lines.as_bytes()).unwrap();
        f.flush().unwrap();
    }

    // 5. Fire matching JS beacon for visitor A on /pricing -> must merge into 1 hybrid hit.
    let js_resp = client
        .post(format!("{base_url}/api/event"))
        .header(CONTENT_TYPE, "application/json")
        .header(USER_AGENT, ua_a)
        .header("x-forwarded-for", ip_a)
        .body(
            serde_json::json!({
                "s": "default",
                "p": "/pricing",
                "r": "https://chatgpt.com/",
                "w": "1440x900"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(js_resp.status(), 202);

    // Wait for agent to tail and ship batch, then flush hub.
    tokio::time::sleep(Duration::from_millis(450)).await;
    let flush_resp = client
        .post(format!("{base_url}/api/v1/flush"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap();
    assert_eq!(flush_resp.status(), 204);

    // 6. Query report and assert two-vector dedup, exact uniques, AI traffic, and fleet health.
    let report: SiteReport = client
        .get(format!(
            "{base_url}/api/v1/stats/report?site=default&hours=24"
        ))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        report.overview.pageviews, 2,
        "expected 1 hybrid + 1 server-only"
    );
    assert_eq!(report.overview.hybrid_views, 1);
    assert_eq!(report.overview.server_only_views, 1);
    assert_eq!(report.overview.js_only_views, 0);
    assert_eq!(report.overview.unique_visitors, 2);
    assert_eq!(report.overview.ai_referral_views, 1);
    // Spoofed GPTBot (outside OpenAI's strict IP range) counts as Junk (bot_hits), not AI crawlers.
    assert_eq!(report.overview.ai_crawler_hits, 0);
    assert_eq!(report.overview.bot_hits, 1);
    assert_eq!(report.ai_crawlers.len(), 1);
    assert_eq!(report.ai_crawlers[0].bot_name, "GPTBot");
    assert_eq!(report.ai_crawlers[0].bytes, 5000);
    assert_eq!(report.ai_crawlers[0].spoofed_hits, 1);
    assert_eq!(report.ai_crawlers[0].impersonated_hits, 1);
    assert_eq!(
        report.ai_crawlers[0].basis,
        derecho_core::wire::ClassificationBasis::Impersonated
    );
    assert_eq!(report.ai_crawlers[0].verified_hits, 0);
    assert_eq!(report.agents.len(), 1);
    assert_eq!(report.agents[0].agent_id, "e2e-web-01");
    assert_eq!(report.agents[0].events_total, 3);
    assert!(report.agents[0].last_delivery_ts.is_some());
    assert!(report.agents[0].health.is_none());

    // 7. Verify collector script (<2 KB raw / ~1 KB gzip), pixel, and embedded HTML dashboard.
    let script = client.get(format!("{base_url}/d.js")).send().await.unwrap();
    assert_eq!(script.status(), 200);
    let script_bytes = script.bytes().await.unwrap();
    assert!(
        script_bytes.len() < 2048,
        "d.js should be <2 KB raw, got {} bytes",
        script_bytes.len()
    );
    let script_text = std::str::from_utf8(&script_bytes).unwrap();
    assert!(
        script_text.contains("outbound:")
            && script_text.contains("download:")
            && script_text.contains("scroll:")
    );

    let pixel = client
        .get(format!("{base_url}/t.gif?s=default&p=/pixel"))
        .send()
        .await
        .unwrap();
    assert_eq!(pixel.status(), 200);
    assert_eq!(pixel.headers().get(CONTENT_TYPE).unwrap(), "image/gif");

    // Verify unknown site_id is rejected on public beacon (prevents salt-map DoS).
    let bogus_site = client
        .post(format!("{base_url}/api/event"))
        .header(CONTENT_TYPE, "application/json")
        .body(r#"{"s":"unconfigured-site","p":"/"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(bogus_site.status(), 404);

    // Verify dashboard enforces admin_token when configured.
    let unauth_dash = client
        .get(format!("{base_url}/?site=default&hours=24"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_dash.status(), 401);

    // Query-string `&token=` auth is rejected (prevents proxy-log & Referer leaks).
    let query_tok_dash = client
        .get(format!(
            "{base_url}/?site=default&hours=24&token=secret-admin-token"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(query_tok_dash.status(), 401);

    let dash = client
        .get(format!("{base_url}/?site=default&hours=24"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap();
    assert_eq!(dash.status(), 200);
    let html = dash.text().await.unwrap();
    assert!(html.contains("/pricing"));
    assert!(html.contains("GPTBot"));
    assert!(html.contains("e2e-web-01"));

    // Verify cross-property overview at / renders site rows, sparklines, and Fleet health.
    let overview = client
        .get(format!("{base_url}/?hours=24"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap();
    assert_eq!(overview.status(), 200);
    let ov_html = overview.text().await.unwrap();
    assert!(ov_html.contains("derecho: All sites"));
    assert!(ov_html.contains(r#"<table class="sites-table""#));
    assert!(ov_html.contains(r#"aria-sort="descending"><button type="button">Pageviews"#));
    assert!(ov_html.contains(r#"href="/?site=default"#));
    assert!(ov_html.contains("canvas class=\"sparkline\""));
    assert!(ov_html.contains("view=fleet"));
    assert!(!ov_html.contains("Last delivery"));
    let fleet = client
        .get(format!("{base_url}/?view=fleet"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(fleet.contains("Fleet health"));
    assert!(fleet.contains("e2e-web-01"));
    assert!(fleet.contains("Last delivery"));
    assert!(fleet.contains("Check d.js"));
    assert!(fleet.contains("Diagnostics"));
    assert!(!fleet.contains("sites-table"));

    // 8. Verify v0.2 recent-hits, multi-site summary, and built-in MCP JSON-RPC endpoint.
    let recent: Vec<derecho_core::storage::query::RecentEvent> = client
        .get(format!(
            "{base_url}/api/v1/stats/recent?site=default&limit=10"
        ))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(recent.len() >= 3);

    let sites_summary: Vec<derecho_core::storage::query::SiteSummary> = client
        .get(format!("{base_url}/api/v1/stats/sites?hours=24"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sites_summary.len(), 1);
    assert_eq!(sites_summary[0].site_id, "default");

    let unauth_mcp = client
        .post(format!("{base_url}/mcp"))
        .body("{malformed")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_mcp.status(), 401);

    let bad_json_mcp: serde_json::Value = client
        .post(format!("{base_url}/mcp"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .body("{malformed")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_json_mcp["error"]["code"], -32700);

    let mcp_list: serde_json::Value = client
        .post(format!("{base_url}/mcp"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_list["result"]["tools"].as_array().unwrap().len(), 21);

    let mcp_call: serde_json::Value = client
        .post(format!("{base_url}/mcp"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "list_sites", "arguments": { "hours": 24 } }
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let txt = mcp_call["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("\"site_id\": \"default\""));

    // 9. Verify v0.3 custom event rollup and Prometheus /metrics endpoint.
    let custom_ev = client
        .post(format!("{base_url}/api/event"))
        .header(CONTENT_TYPE, "application/json")
        .header(USER_AGENT, ua_a)
        .header("x-forwarded-for", ip_a)
        .body(r#"{"s":"default","p":"/pricing","e":"signup"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(custom_ev.status(), 202);
    let _ = client
        .post(format!("{base_url}/api/v1/flush"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap();

    let report2: SiteReport = client
        .get(format!(
            "{base_url}/api/v1/stats/report?site=default&hours=24"
        ))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(report2.top_events.len(), 1);
    assert_eq!(report2.top_events[0].event_name, "signup");
    assert_eq!(report2.top_events[0].hits, 1);
    assert_eq!(report2.goals.len(), 2);
    assert_eq!(report2.goals[0].name, "Pricing Page");
    assert_eq!(report2.goals[0].conversions, 1);
    assert_eq!(report2.goals[1].name, "Signup");
    assert_eq!(report2.goals[1].conversions, 1);

    let unauth_metrics = client
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_metrics.status(), 401);

    let metrics_text = client
        .get(format!("{base_url}/metrics"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("derecho_up 1"));
    assert!(metrics_text.contains("derecho_site_pageviews_24h{site_id=\"default\"} 2"));
    assert!(metrics_text.contains("derecho_agent_spool_depth{agent_id=\"e2e-web-01\"} 0"));

    // Verify an idle agent with an empty spool still sends a keepalive heartbeat to the hub.
    let idle_spool =
        derecho::agent::spool::LocalSpool::open(dir.path().join("idle-spool.db"), 10).unwrap();
    let idle_shipper =
        derecho::agent::shipper::HubShipper::new(&derecho_core::config::AgentConfig {
            agent_id: "e2e-idle-02".to_string(),
            hub_url: base_url.clone(),
            token: "secret-agent-token".to_string(),
            ..derecho_core::config::AgentConfig::default()
        })
        .unwrap();
    let sent = idle_shipper.ship_once(&idle_spool).await.unwrap();
    assert_eq!(sent, 0);
    // Second immediate call within HEARTBEAT_INTERVAL is a no-op.
    assert_eq!(idle_shipper.ship_once(&idle_spool).await.unwrap(), 0);
    client
        .post(format!("{base_url}/api/v1/flush"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let agents: Vec<derecho_core::storage::query::AgentStatus> = client
        .get(format!("{base_url}/api/v1/agents"))
        .header(AUTHORIZATION, "Bearer secret-admin-token")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(agents.iter().any(|a| a.agent_id == "e2e-idle-02"));
    let fleet = agents.iter().find(|a| a.agent_id == "e2e-web-01").unwrap();
    assert_eq!(fleet.health.as_ref().unwrap().sources[0].number, 1);
    assert!(fleet.last_delivery_ts.is_some());
    assert!(
        agents
            .iter()
            .find(|a| a.agent_id == "e2e-idle-02")
            .unwrap()
            .last_delivery_ts
            .is_none()
    );

    // Verify local on-box agent HTTP listener (first-party /_d.js + /_d) spools & ships to hub.
    let probe_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let local_port = probe_sock.local_addr().unwrap().port();
    drop(probe_sock);

    let mut local_cfg = Config {
        mode: Mode::Agent,
        sites: vec![SiteConfig {
            id: "default".into(),
            domains: vec!["example.com".into()],
            ignore_paths: vec![],
            goals: vec![],
            funnels: vec![],
        }],
        ..Default::default()
    };
    local_cfg.agent.agent_id = "e2e-local-js".into();
    local_cfg.agent.hub_url = base_url.clone();
    local_cfg.agent.token = "secret-agent-token".into();
    local_cfg.agent.spool_path = dir.path().join("local-js-spool.db");
    local_cfg.agent.flush_interval_ms = 100;
    local_cfg.agent.listen = Some(format!("127.0.0.1:{local_port}"));

    let (local_sd_tx, local_sd_rx) = tokio::sync::watch::channel(false);
    let local_agent_task = tokio::spawn(run_agent(Arc::new(local_cfg), local_sd_rx));

    // Wait briefly for listener bind + initial salt sync.
    let local_base = format!("http://127.0.0.1:{local_port}");
    let mut script_ok = false;
    for _ in 0..30 {
        if let Ok(r) = client.get(format!("{local_base}/_d.js")).send().await
            && r.status() == 200
        {
            let body = r.text().await.unwrap();
            assert!(body.contains("fetch(ep"));
            script_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(script_ok, "agent local listener did not serve /_d.js");

    // Post a first-party beacon via the local agent listener (retry briefly until salt synced).
    let mut beacon_accepted = false;
    for _ in 0..30 {
        let r = client
            .post(format!("{local_base}/_d"))
            .header("Host", "example.com")
            .header("X-Forwarded-For", "198.51.100.88")
            .header(
                USER_AGENT,
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/125.0.0.0",
            )
            .header(CONTENT_TYPE, "text/plain")
            .body(r#"{"s":"default","p":"/local-first-party","r":"https://chatgpt.com/"}"#)
            .send()
            .await
            .unwrap();
        if r.status() == 202 {
            beacon_accepted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        beacon_accepted,
        "local agent listener did not accept /_d beacon"
    );

    // Wait for agent spool flush + ship to hub.
    let mut landed = false;
    for _ in 0..40 {
        let _ = client
            .post(format!("{base_url}/api/v1/flush"))
            .header(AUTHORIZATION, "Bearer secret-admin-token")
            .send()
            .await;
        let recent_local: Vec<derecho_core::storage::query::RecentEvent> = client
            .get(format!(
                "{base_url}/api/v1/stats/recent?site=default&kind=visits&limit=20"
            ))
            .header(AUTHORIZATION, "Bearer secret-admin-token")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if recent_local
            .iter()
            .any(|e| e.path == "/local-first-party" && e.source == "js")
        {
            landed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(landed, "local agent JS beacon did not arrive at hub");

    let _ = local_sd_tx.send(true);
    let _ = local_agent_task.await;

    let _ = shutdown_tx.send(true);
    let _ = agent_task.await;
    server_task.abort();
}

#[tokio::test]
async fn mcp_password_setup_link_and_toml_hard_win_e2e() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("setup-link.db");

    let mut cfg = Config {
        mode: Mode::Server,
        ..Config::default()
    };
    cfg.server.db_path = db_path.clone();
    cfg.server.admin_token = "adm-link-test".to_string();
    cfg.validate().unwrap();

    let store = Arc::new(
        SqliteStore::open(WriterConfig {
            db_path,
            flush_interval_ms: 100,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap(),
    );
    let salts = Arc::new(DailySaltStore::new());
    let catalog = derecho_core::catalog::RuntimeCatalog::load(&cfg, store.clone()).unwrap();
    let password_store = Arc::new(derecho_core::auth::PasswordStore::new(None, None));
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
            Duration::from_secs(60),
        )),
        password_store: password_store.clone(),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(state);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Agent calls MCP create_password_link
    let mcp_resp: serde_json::Value = client
        .post(format!("{base_url}/mcp"))
        .bearer_auth("adm-link-test")
        .json(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "create_password_link",
                "arguments": { "ttl_secs": 120 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = mcp_resp["result"]["content"][0]["text"].as_str().unwrap();
    let link_obj: serde_json::Value = serde_json::from_str(text).unwrap();
    let setup_url = link_obj["url"].as_str().unwrap().to_string();
    assert!(setup_url.contains("/setup-password?code="));
    let code = setup_url.split("code=").nth(1).unwrap().to_string();

    // 2. User opens setup URL in browser
    let get_r = client.get(&setup_url).send().await.unwrap();
    assert_eq!(get_r.status(), reqwest::StatusCode::OK);
    assert!(
        get_r
            .text()
            .await
            .unwrap()
            .contains("Set dashboard password")
    );

    // 3. User submits password -> 303 + signed cookie, saved to SQLite
    let post_r = client
        .post(format!("{base_url}/setup-password"))
        .form(&[
            ("code", code.as_str()),
            ("password", "my-brand-new-pass"),
            ("confirm", "my-brand-new-pass"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(post_r.status(), reqwest::StatusCode::SEE_OTHER);
    let set_cookie = post_r
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();
    assert!(cookie_pair.starts_with("derecho_session="));

    // 4. Reusing the same one-time link returns 410 Gone
    let reuse_r = client.get(&setup_url).send().await.unwrap();
    assert_eq!(reuse_r.status(), reqwest::StatusCode::GONE);

    // 5. Persisted in SQLite and works on POST /login
    assert!(
        store
            .get_kv_setting(derecho_core::auth::KV_ADMIN_PASSWORD_HASH)
            .unwrap()
            .is_some()
    );
    let login_r = client
        .post(format!("{base_url}/login"))
        .form(&[("credential", "my-brand-new-pass")])
        .send()
        .await
        .unwrap();
    assert_eq!(login_r.status(), reqwest::StatusCode::SEE_OTHER);

    // 6. Settings shows Password (DB) + Admin token
    let settings_r = client
        .get(format!("{base_url}/settings"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(settings_r.status(), reqwest::StatusCode::OK);
    assert!(
        settings_r
            .text()
            .await
            .unwrap()
            .contains("Password (DB) + Admin token")
    );

    server_task.abort();
}

#[tokio::test]
async fn password_login_session_and_rate_limit_e2e() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("pw.db");
    let pw_hash = derecho_core::auth::hash_password("s3cur3-p@ssphrase").unwrap();

    let mut cfg = Config {
        mode: Mode::Server,
        ..Config::default()
    };
    cfg.server.db_path = db_path.clone();
    cfg.server.admin_token = String::new(); // Password-only mode
    cfg.server.admin_password_hash = pw_hash;
    cfg.validate().unwrap();

    let store = Arc::new(
        SqliteStore::open(WriterConfig {
            db_path,
            flush_interval_ms: 100,
            flush_batch_size: 100,
            dedup_window_secs: 10,
            retention_days: 90,
            rollup_retention_days: None,
        })
        .unwrap(),
    );
    let salts = Arc::new(DailySaltStore::new());
    let catalog = derecho_core::catalog::RuntimeCatalog::load(&cfg, store.clone()).unwrap();
    let toml_pw = Some(cfg.server.admin_password_hash.clone());
    let state = AppState {
        config: Arc::new(cfg),
        catalog,
        store,
        salts,
        geo: derecho_core::geo::GeoIpHolder::empty(),
        script_probes: derecho::server::probe::new_probe_store(),
        webhooks: derecho::server::webhooks::WebhookDispatcher::disabled(),
        login_limiter: Arc::new(derecho_core::auth::LoginRateLimiter::new(
            3,
            Duration::from_secs(60),
        )),
        password_store: Arc::new(derecho_core::auth::PasswordStore::new(toml_pw, None)),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(state);
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Unauthenticated dashboard returns 401 with Password form
    let r = client.get(format!("{base_url}/")).send().await.unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    let body = r.text().await.unwrap();
    assert!(body.contains(r#"action="/login""#));
    assert!(body.contains("Password"));

    // 2. Unauthenticated MCP stays 401 even when admin_token is empty (password-only mode)
    let r_mcp = client
        .post(format!("{base_url}/mcp"))
        .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_mcp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Wrong password returns 401
    let r_bad = client
        .post(format!("{base_url}/login"))
        .form(&[("credential", "wrong-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 4. Correct password returns 303 with signed HttpOnly derecho_session cookie
    let r_ok = client
        .post(format!("{base_url}/login"))
        .form(&[("credential", "s3cur3-p@ssphrase")])
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), reqwest::StatusCode::SEE_OTHER);
    let set_cookie = r_ok
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.starts_with("derecho_session="));
    assert!(set_cookie.contains("HttpOnly"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // 5. Signed session cookie authorizes /, /settings, and /api/v1/sites
    let r_dash = client
        .get(format!("{base_url}/"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(r_dash.status(), reqwest::StatusCode::OK);

    let r_settings = client
        .get(format!("{base_url}/settings"))
        .header(reqwest::header::COOKIE, &cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(r_settings.status(), reqwest::StatusCode::OK);
    assert!(r_settings.text().await.unwrap().contains("Password (TOML)"));

    // 6. Rate limiting triggers 429 after 3 consecutive failures
    for _ in 0..3 {
        let r_f = client
            .post(format!("{base_url}/login"))
            .form(&[("credential", "nope")])
            .send()
            .await
            .unwrap();
        assert_eq!(r_f.status(), reqwest::StatusCode::UNAUTHORIZED);
    }
    let r_429 = client
        .post(format!("{base_url}/login"))
        .form(&[("credential", "s3cur3-p@ssphrase")])
        .send()
        .await
        .unwrap();
    assert_eq!(r_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    server_task.abort();
}

#[tokio::test]
async fn agent_catalog_hot_swaps_and_syncs_to_agent_without_restart() {
    use axum::{Router, routing::get};
    use derecho_core::agents::{
        AddressPolicy, AgentCatalog, AgentEntry, AgentRole, builtin_catalog, catalog_version,
        reset_to_builtin, role_for_agent,
    };
    use derecho_core::classify::classify_request;
    use derecho_core::wire::TrafficKind;

    struct CatalogResetGuard;
    impl Drop for CatalogResetGuard {
        fn drop(&mut self) {
            reset_to_builtin();
        }
    }
    let _reset_guard = CatalogResetGuard;
    reset_to_builtin();

    // 1. Start a mock hub serving /ingest/v1/catalog with a newly published agent entry
    //    AND a mock catalog feed serving an unsigned/tampered signature to prove rejection.
    let mut updated = builtin_catalog();
    updated.catalog_version = Some(99);
    updated.version = "99".to_string();
    updated.agents.insert(
        0,
        AgentEntry {
            id: "nova-assistant".to_string(),
            name: "Nova-Assistant".to_string(),
            operator: "Nova".to_string(),
            role: AgentRole::Assistant,
            ua_tokens: vec!["nova-assistant".to_string()],
            signers: vec![],
            address_feed: None,
            fallback_cidrs: vec![],
            address_policy: AddressPolicy::Advisory,
            ai: None,
            min_derecho: None,
        },
    );
    let feed_json = serde_json::to_string(&updated).unwrap();
    let forged_envelope = serde_json::to_string(&derecho_core::agents::CatalogEnvelope {
        payload: feed_json.clone(),
        signature: "untrusted comment: forged\nAAAA\ntrusted comment: forged\nBBBB\n".to_string(),
    })
    .unwrap();
    let hub_catalog = updated.clone();

    let mock_app = Router::new()
        .route(
            "/ingest/v1/catalog",
            get({
                let c = hub_catalog.clone();
                move || {
                    let c = c.clone();
                    async move { axum::Json(c) }
                }
            }),
        )
        .route(
            "/catalog/latest.json",
            get({
                let j = forged_envelope.clone();
                move || {
                    let j = j.clone();
                    async move { j }
                }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    // 2. Verify a tampered/forged minisign envelope is rejected and leaves active catalog untouched.
    let before_ver = catalog_version();
    let err =
        derecho::updater::refresh_catalog_feed(&format!("{base_url}/catalog/latest.json"), None)
            .await
            .unwrap_err();
    assert!(
        err.to_string().contains("minisig") || err.to_string().contains("signature"),
        "expected minisign failure, got: {err}"
    );
    assert_eq!(catalog_version(), before_ver);

    // 3. Before syncing, Nova-Assistant is not recognized as an AI agent.
    let before_cls = classify_request("Mozilla/5.0 Nova-Assistant/1.0", None, None);
    assert_ne!(before_cls.traffic_kind, TrafficKind::AiCrawler);

    // 4. Remote agent syncs catalog from running hub with no restart or binary upgrade.
    let agent_cfg = derecho_core::config::AgentConfig {
        hub_url: base_url.clone(),
        token: "test-token".to_string(),
        agent_id: "test-agent".to_string(),
        ..Default::default()
    };
    let shipper = derecho::agent::shipper::HubShipper::new(&agent_cfg).unwrap();
    let synced_ver = shipper.sync_catalog().await.unwrap();
    assert_eq!(synced_ver.as_deref(), Some("99"));
    assert_eq!(catalog_version(), "99");

    // 5. Immediately classifies Nova-Assistant as an AI Assistant.
    let after_cls = classify_request("Mozilla/5.0 Nova-Assistant/1.0", None, None);
    assert_eq!(after_cls.traffic_kind, TrafficKind::AiCrawler);
    assert_eq!(after_cls.bot_name.as_deref(), Some("Nova-Assistant"));
    assert_eq!(role_for_agent("Nova-Assistant"), AgentRole::Assistant);

    // 6. Verify cached catalog round-trip on disk (newer loads; older does not downgrade).
    let tmp = tempfile::tempdir().unwrap();
    let cache_path = tmp.path().join("agent-catalog.json");
    std::fs::write(&cache_path, &feed_json).unwrap();
    reset_to_builtin();
    assert_ne!(catalog_version(), "99");
    let loaded: Option<String> = derecho::updater::load_cached_catalog(&cache_path);
    assert_eq!(loaded.as_deref(), Some("99"));
    assert_eq!(role_for_agent("Nova-Assistant"), AgentRole::Assistant);

    let mut older = builtin_catalog();
    older.catalog_version = Some(0);
    older.version = "0".to_string();
    let older_path = tmp.path().join("older-catalog.json");
    std::fs::write(&older_path, serde_json::to_string(&older).unwrap()).unwrap();
    reset_to_builtin();
    assert_eq!(derecho::updater::load_cached_catalog(&older_path), None);

    // Ensure AgentCatalog round-trip compiles cleanly; Drop guard resets global state.
    let _: AgentCatalog = derecho_core::agents::current_catalog();
    srv.abort();
}

mod support;
