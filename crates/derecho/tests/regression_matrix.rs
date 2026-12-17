use derecho::server::{AppState, build_router};
use derecho_core::config::{Config, Mode, WebhookConfig};
use derecho_core::hash::DailySaltStore;
use derecho_core::logparse::parse_nginx_combined;
use derecho_core::storage::SqliteStore;
use derecho_core::storage::writer::WriterConfig;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

async fn spawn_test_hub(
    cfg: Config,
) -> (
    String,
    Arc<SqliteStore>,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
) {
    let dir = tempfile::TempDir::new().unwrap();
    let mut cfg = cfg;
    cfg.server.db_path = dir.path().join("reg.db");
    cfg.validate().unwrap();

    let store = Arc::new(
        SqliteStore::open(WriterConfig {
            db_path: cfg.server.db_path.clone(),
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
    let db_pw = store
        .get_kv_setting(derecho_core::auth::KV_ADMIN_PASSWORD_HASH)
        .ok()
        .flatten();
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
        password_store: Arc::new(derecho_core::auth::PasswordStore::new(toml_pw, db_pw)),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let app = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (base_url, store, handle, dir)
}

#[test]
fn regression_1_nginx_main_format_and_probe_unquoted_html() {
    // Nginx default `main` format appends `"$http_x_forwarded_for"` after `"$http_user_agent"`.
    let line = r#"203.0.113.5 - - [04/Dec/2026:21:20:01 +0000] "GET /docs HTTP/2.0" 200 1234 "https://google.com/" "Mozilla/5.0 Chrome/131" "-""#;
    let parsed = parse_nginx_combined(line).expect("should parse nginx main format");
    assert_eq!(parsed.user_agent, "Mozilla/5.0 Chrome/131");
    assert_eq!(parsed.uri, "/docs");

    // Probe detects quoted and unquoted HTML-minified data-site attributes.
    assert_eq!(
        derecho::server::probe::detect_djs_in_html(
            r#"<script defer src="/_d.js" data-site="myblog"></script>"#,
            "myblog"
        ),
        (true, true)
    );
    // Commented-out script tags must NOT trigger false positives.
    assert_eq!(
        derecho::server::probe::detect_djs_in_html(
            r#"<!-- <script defer src="/_d.js" data-site="myblog"></script> -->"#,
            "myblog"
        ),
        (false, false)
    );
    assert_eq!(
        derecho::server::probe::detect_djs_in_html(
            r#"<script defer src=/_d.js data-site=myblog></script>"#,
            "myblog"
        ),
        (true, true)
    );
    assert_eq!(
        derecho::server::probe::detect_djs_in_html(
            r#"<script defer src=/_d.js data-site=myblog2></script>"#,
            "myblog"
        ),
        (true, false)
    );
}

#[tokio::test]
async fn regression_2_db_site_self_referral_and_ignore_paths() {
    let mut cfg = Config {
        mode: Mode::Server,
        ..Config::default()
    };
    cfg.server.admin_token = "reg-adm".into();
    let (base, _store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::new();

    // Create DB-managed site with domains and ignore_paths
    let r = client
        .post(format!("{base}/api/v1/sites"))
        .bearer_auth("reg-adm")
        .json(&serde_json::json!({
            "id": "myblog",
            "domains": ["myblog.com"],
            "ignore_paths": ["/admin/*"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), reqwest::StatusCode::OK);

    // TOML site collision returns 409
    let r_409 = client
        .post(format!("{base}/api/v1/sites"))
        .bearer_auth("reg-adm")
        .json(&serde_json::json!({
            "id": "default",
            "domains": ["conflict.test"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_409.status(), reqwest::StatusCode::CONFLICT);

    // Send JS beacon with same-site Referer -> self-referral must be stripped
    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
    let r_js = client
        .post(format!("{base}/_d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("x-forwarded-for", "198.51.100.12")
        .body(r#"{"s":"myblog","p":"/about","r":"https://myblog.com/","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_js.status(), reqwest::StatusCode::ACCEPTED);

    // Send JS beacon to ignored path /admin/secret -> must be dropped
    let r_ign = client
        .post(format!("{base}/_d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("x-forwarded-for", "198.51.100.12")
        .body(r#"{"s":"myblog","p":"/admin/secret","r":"","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ign.status(), reqwest::StatusCode::ACCEPTED);

    // Blank/whitespace custom event name must NOT bypass ignore_paths
    let r_ign_blank_ev = client
        .post(format!("{base}/_d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("x-forwarded-for", "198.51.100.13")
        .body(r#"{"s":"myblog","p":"/admin/secret","r":"","e":"   ","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ign_blank_ev.status(), reqwest::StatusCode::ACCEPTED);

    // Flush and verify report
    client
        .post(format!("{base}/api/v1/flush"))
        .bearer_auth("reg-adm")
        .send()
        .await
        .unwrap();
    let rep: serde_json::Value = client
        .get(format!("{base}/api/v1/stats/report?site=myblog&hours=24"))
        .bearer_auth("reg-adm")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rep["overview"]["pageviews"], 1);
    assert_eq!(rep["top_referrers"].as_array().unwrap().len(), 0);
    assert_eq!(rep["top_pages"][0]["path"], "/about");

    handle.abort();
}

#[tokio::test]
async fn regression_3_goals_matching_and_webhooks_validation_and_list_mcp() {
    let mut cfg = Config {
        mode: Mode::Server,
        ..Config::default()
    };
    cfg.server.admin_token = "reg-adm".into();
    let (base, _store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::new();

    // Create exact path goal, wildcard prefix goal, and JS event goal
    for payload in [
        serde_json::json!({"name": "Pricing", "path": "/pricing"}),
        serde_json::json!({"name": "Blog Read", "path": "/blog/*"}),
        serde_json::json!({"name": "Signup", "event": "signup"}),
    ] {
        let r = client
            .post(format!("{base}/api/v1/sites/default/goals"))
            .bearer_auth("reg-adm")
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
    }

    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
    for body in [
        r#"{"s":"default","p":"/pricing","r":"","w":"1440x900"}"#,
        r#"{"s":"default","p":"/pricing/enterprise","r":"","w":"1440x900"}"#,
        r#"{"s":"default","p":"/blog/post-1","r":"","w":"1440x900"}"#,
        r#"{"s":"default","p":"/","r":"","w":"1440x900","e":"signup"}"#,
    ] {
        client
            .post(format!("{base}/_d"))
            .header("content-type", "text/plain")
            .header("user-agent", ua)
            .header("x-forwarded-for", "198.51.100.22")
            .body(body)
            .send()
            .await
            .unwrap();
    }
    client
        .post(format!("{base}/api/v1/flush"))
        .bearer_auth("reg-adm")
        .send()
        .await
        .unwrap();

    let rep: serde_json::Value = client
        .get(format!("{base}/api/v1/stats/report?site=default&hours=24"))
        .bearer_auth("reg-adm")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let goals = rep["goals"].as_array().unwrap();
    let count_for = |name: &str| {
        goals.iter().find(|g| g["name"] == name).unwrap()["conversions"]
            .as_i64()
            .unwrap()
    };
    assert_eq!(count_for("Pricing"), 1); // exact match: /pricing/enterprise does not match
    assert_eq!(count_for("Blog Read"), 1); // wildcard match: /blog/* matches /blog/post-1
    assert_eq!(count_for("Signup"), 1);

    // Webhook rejects unknown event name (prevents silent typo drops)
    let r_bad_ev = client
        .post(format!("{base}/api/v1/webhooks"))
        .bearer_auth("reg-adm")
        .json(&serde_json::json!({
            "url": "https://discord.com/api/webhooks/123456/secret",
            "events": ["goal_hits"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_ev.status(), reqwest::StatusCode::BAD_REQUEST);

    // Add canary.discord.com webhook, verify list_webhooks MCP returns numeric ID, then delete it
    let r_wh = client
        .post(format!("{base}/api/v1/webhooks"))
        .bearer_auth("reg-adm")
        .json(&serde_json::json!({
            "url": "https://canary.discord.com/api/webhooks/123456/secret",
            "events": ["goal_hit"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_wh.status(), reqwest::StatusCode::CREATED);

    // Verify canary.discord.com formats as Discord embed
    let wh_cfg = WebhookConfig {
        url: "https://canary.discord.com/api/webhooks/123456/secret".into(),
        events: vec!["goal_hit".into()],
        sites: vec![],
        secret: None,
    };
    let ev = derecho::server::webhooks::WebhookEvent {
        event: "goal_hit".into(),
        site_id: Some("default".into()),
        ts: 1700000000,
        data: serde_json::json!({"goal": "Signup", "path": "/"}),
    };
    let body = String::from_utf8(derecho::server::webhooks::serialize_webhook_body(
        &wh_cfg, &ev,
    ))
    .unwrap();
    assert!(body.contains("\"embeds\""));

    let list_res: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("reg-adm")
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "list_webhooks", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hooks: Vec<serde_json::Value> =
        serde_json::from_str(list_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(hooks.len(), 1);
    let wh_id = hooks[0]["id"].as_i64().unwrap();

    let del_res: serde_json::Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("reg-adm")
        .json(&serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "delete_webhook", "arguments": { "id": wh_id } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(del_res["error"].is_null());

    handle.abort();
}

#[tokio::test]
async fn regression_4_password_rotation_logout_and_90d_rollup_fallback() {
    let mut cfg = Config {
        mode: Mode::Server,
        ..Config::default()
    };
    cfg.server.admin_token = "reg-adm".into();
    let (base, store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Sign in with admin_token via POST /login to get session cookie #1
    let r1 = client
        .post(format!("{base}/login"))
        .form(&[("credential", "reg-adm")])
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), reqwest::StatusCode::SEE_OTHER);
    let cookie1 = r1
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Set DB password -> returns refreshed session cookie #2 and invalidates cookie #1
    let r_pw = client
        .post(format!("{base}/api/v1/password"))
        .header(reqwest::header::COOKIE, &cookie1)
        .json(&serde_json::json!({ "new_password": "new-strong-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pw.status(), reqwest::StatusCode::OK);
    let cookie2 = r_pw
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let r_old = client
        .get(format!("{base}/settings"))
        .header(reqwest::header::COOKIE, &cookie1)
        .send()
        .await
        .unwrap();
    assert_eq!(r_old.status(), reqwest::StatusCode::UNAUTHORIZED);

    let r_new = client
        .get(format!("{base}/settings"))
        .header(reqwest::header::COOKIE, &cookie2)
        .send()
        .await
        .unwrap();
    assert_eq!(r_new.status(), reqwest::StatusCode::OK);

    // GET /logout clears session cookies
    let r_out = client.get(format!("{base}/logout")).send().await.unwrap();
    assert_eq!(r_out.status(), reqwest::StatusCode::SEE_OTHER);
    let set_cookies: Vec<String> = r_out
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    assert!(set_cookies.iter().any(|c| c.contains("derecho_session=;")));

    // 90d rollup fallback: insert stats_hourly + daily_visitors (with NO raw_events) 120 days ago
    let now = chrono::Utc::now().timestamp();
    let old_ts = now - 120 * 86_400;
    let old_hour = old_ts - old_ts.rem_euclid(3600);
    let old_day = derecho_core::hash::utc_day(old_ts);
    {
        let conn = store.open_write_conn().unwrap();
        conn.execute(
            "INSERT INTO stats_hourly (site_id, hour_ts, path, pageviews, hybrid_views, js_only_views, server_only_views)
             VALUES ('default', ?1, '/', 42, 30, 12, 5)",
            [old_hour],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO daily_visitors (site_id, day, visitor_hash, js_verified)
             VALUES ('default', ?1, X'01020304', 1)",
            [old_day],
        )
        .unwrap();
    }
    let conn = store.read_conn().unwrap();
    let (cards, _agents) = derecho_core::storage::query::query_fleet_overview(
        &conn,
        &["default".to_string()],
        now - 90 * 86_400,
        now,
    )
    .unwrap();
    assert_eq!(cards[0].previous.pageviews, 42);
    assert_eq!(cards[0].previous.unique_visitors, 1);

    handle.abort();
}

#[tokio::test]
async fn regression_5_human_5xx_visibility_and_out_of_order_sessions() {
    let dir = tempfile::TempDir::new().unwrap();
    let db_path = dir.path().join("reg5.db");
    let cfg = Config::default();
    let store = SqliteStore::open(WriterConfig {
        db_path,
        flush_interval_ms: 100,
        flush_batch_size: 100,
        dedup_window_secs: 0,
        retention_days: 90,
        rollup_retention_days: None,
    })
    .unwrap();
    let salt = [42u8; 32];
    let now = chrono::Utc::now().timestamp();
    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";

    // 1. Out-of-order delayed human events: ts=now-7200, ts=now, then delayed ts=now-6900.
    //    Should produce 2 sessions (not 3), attaching now-6900 to the now-7200 session.
    let mut batch = Vec::new();
    for (ts, path) in [(now - 7200, "/"), (now, "/pricing"), (now - 6900, "/about")] {
        let ev = derecho_core::client::enrich_hit(
            &cfg,
            None,
            &salt,
            derecho_core::client::RawHit {
                site_id: "default".into(),
                site_domains: &[],
                ignore_paths: &[],
                ts,
                ip: "198.51.100.77",
                user_agent: ua,
                raw_path: path,
                raw_referer: None,
                status: 200,
                bytes: 512,
                viewport: None,
                event_name: None,
                source: derecho_core::wire::EventSource::Js,
                apply_log_human_filter: false,
                signature_evidence: None,
            },
        )
        .unwrap();
        batch.push(ev);
    }

    // 2. Five human 500 log hits via the log tailer filter: must be visible to 5xx spike alerting
    //    without inflating human pageviews or sessions.
    for i in 0..5 {
        let ev = derecho_core::client::enrich_hit(
            &cfg,
            None,
            &salt,
            derecho_core::client::RawHit {
                site_id: "default".into(),
                site_domains: &[],
                ignore_paths: &[],
                ts: now - 60 + i,
                ip: "198.51.100.88",
                user_agent: ua,
                raw_path: "/checkout",
                raw_referer: None,
                status: 500,
                bytes: 128,
                viewport: None,
                event_name: None,
                source: derecho_core::wire::EventSource::Server,
                apply_log_human_filter: true,
                signature_evidence: None,
            },
        )
        .expect("human 500 must pass through for 5xx alerting");
        batch.push(ev);
    }

    assert!(store.writer().try_send_events(batch));
    store.writer().flush_blocking();

    let conn = store.read_conn().unwrap();
    let (e5, tot) = derecho_core::storage::query::query_site_errors_24h_for_site(
        &conn,
        "default",
        now - 86_400,
    )
    .unwrap();
    assert_eq!(e5, 5);
    assert_eq!(tot, 8);
    assert!(derecho_core::storage::query::is_5xx_spike(e5, tot));

    let rep = derecho_core::storage::query::query_site_report_filtered(
        &conn,
        "default",
        now - 24 * 3600,
        now + 60,
        10,
        &derecho_core::storage::query::ReportFilter {
            verified_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.overview.pageviews, 3);
    assert_eq!(rep.sessions.visits, 2);
}

#[tokio::test]
async fn regression_6_web_app_icons_and_manifest() {
    let mut cfg = Config::default();
    cfg.server.admin_token = "icon-adm".into();
    let (base, _store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::new();

    for (path, expected_ct) in [
        ("/favicon.ico", "icon"),
        ("/apple-touch-icon.png", "image/png"),
        ("/assets/favicon.svg", "image/svg+xml"),
        ("/assets/favicon-32x32.png", "image/png"),
        ("/assets/icon-192.png", "image/png"),
        ("/assets/icon-512.png", "image/png"),
        ("/assets/icon-maskable-512.png", "image/png"),
        ("/manifest.webmanifest", "application/manifest+json"),
    ] {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "path {path} failed");
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            ct.contains(expected_ct),
            "path {path} had content-type {ct}, expected {expected_ct}"
        );
        let bytes = resp.bytes().await.unwrap();
        assert!(!bytes.is_empty(), "path {path} returned empty body");
        if path == "/manifest.webmanifest" {
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["name"], "derecho");
            assert_eq!(v["display"], "standalone");
            assert_eq!(v["icons"].as_array().unwrap().len(), 3);
        }
    }

    handle.abort();
}

#[tokio::test]
async fn regression_7_remote_agent_syncs_db_sites_and_burst_scanner() {
    let mut cfg = Config::default();
    cfg.server.admin_token = "r7-adm".into();
    cfg.server.agent_tokens = vec!["r7-agt".into()];
    let (base, store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::new();

    // 1. Add a Day-2 DB-managed site live via REST API (zero restart).
    let r_add = client
        .post(format!("{base}/api/v1/sites"))
        .bearer_auth("r7-adm")
        .json(&serde_json::json!({
            "id": "newapp",
            "domains": ["newapp.example.com"],
            "ignore_paths": ["/secret/*"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_add.status(), reqwest::StatusCode::OK);

    // 2. /ingest/v1/sites rejects unauthorized requests and returns merged TOML+DB sites for agents.
    let r_unauth = client
        .get(format!("{base}/ingest/v1/sites"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let agent_cfg = derecho_core::config::AgentConfig {
        hub_url: base.clone(),
        token: "r7-agt".into(),
        agent_id: "r7-test-agent".into(),
        ..Default::default()
    };
    let shipper = derecho::agent::shipper::HubShipper::new(&agent_cfg).unwrap();
    let synced = shipper
        .sync_sites()
        .await
        .unwrap()
        .expect("initial sync must return hub sites");
    let newapp = synced
        .iter()
        .find(|s| s.id == "newapp")
        .expect("hub DB site must be synced to remote agent");
    assert_eq!(newapp.domains, vec!["newapp.example.com".to_string()]);
    assert_eq!(newapp.ignore_paths, vec!["/secret/*".to_string()]);
    // Second call within 60s TTL is a no-op.
    assert!(shipper.sync_sites().await.unwrap().is_none());

    // 3. Burst-scanner E2E via writer: 25 unverified server hits in 2s -> 6 reclassified as BurstScanner,
    //    while 1 JS hit + 25 SPA preload server hits from another visitor -> 0 bots.
    let now = chrono::Utc::now().timestamp();
    let mut batch = Vec::new();
    let make_ev = |vh: u8, ts: i64, source: derecho_core::wire::EventSource, path: &str| {
        derecho_core::wire::IngestEvent {
            site_id: "default".into(),
            ts,
            visitor_hash: [vh; 16],
            path: path.into(),
            status: 200,
            bytes: 512,
            referrer_host: None,
            traffic_kind: derecho_core::wire::TrafficKind::Human,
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
            source,
            event_name: None,
            ..Default::default()
        }
    };
    // Unverified scraper burst (25 hits in 2s)
    for i in 0..25 {
        batch.push(make_ev(
            1,
            now - 30 + (i / 13),
            derecho_core::wire::EventSource::Server,
            &format!("/page-{i}"),
        ));
    }
    // JS-verified SPA visitor + 25 rapid server-only preloads
    batch.push(make_ev(
        2,
        now - 30,
        derecho_core::wire::EventSource::Js,
        "/",
    ));
    for i in 0..25 {
        batch.push(make_ev(
            2,
            now - 29 + (i / 13),
            derecho_core::wire::EventSource::Server,
            &format!("/spa-{i}"),
        ));
    }
    assert!(store.writer().try_send_events(batch));
    store.writer().flush_blocking();

    let conn = store.read_conn().unwrap();
    let burst_bots: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM raw_events WHERE bot_name = 'BurstScanner'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(burst_bots, 6);

    let spa_bots: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM raw_events WHERE visitor_hash = ?1 AND traffic_kind != 'human'",
            [vec![2u8; 16]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(spa_bots, 0);

    handle.abort();
}

#[tokio::test]
async fn regression_8_exact_hour_uniques_salt_persistence_and_origin_guard() {
    let mut cfg = Config::default();
    cfg.server.admin_token = "r8-adm".into();
    cfg.server.trusted_proxies = vec!["127.0.0.0/8".into()];
    cfg.sites = vec![derecho_core::config::SiteConfig {
        id: "myblog".into(),
        domains: vec!["myblog.example.com".into()],
        ignore_paths: vec![],
        goals: vec![],
        funnels: vec![],
    }];
    let (base, store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::new();

    // 1. Short-term SQLite salt persistence across restart + purge of expired salts.
    let now = chrono::Utc::now().timestamp();
    let today = derecho_core::hash::utc_day(now);
    let old_day = derecho_core::hash::prev_utc_day(derecho_core::hash::prev_utc_day(today));
    store
        .set_kv_setting(&format!("salt:myblog:{old_day}"), &"aa".repeat(32))
        .unwrap();
    let salt_before = {
        let s1 = DailySaltStore::with_store(store.clone());
        s1.get_or_create("myblog", today)
    };
    let s2 = DailySaltStore::with_store(store.clone());
    assert_eq!(s2.get_or_create("myblog", today), salt_before);
    assert!(
        store
            .get_kv_setting(&format!("salt:myblog:{old_day}"))
            .unwrap()
            .is_none(),
        "salts older than yesterday must be purged on load"
    );

    // 2. query_overview exact-hour uniques: visitor outside [from_ts, to_ts] on same UTC day
    //    must not inflate the 24h unique count.
    let ts_old = now - 30 * 3600;
    let ts_cur = now - 2 * 3600;
    let make_log = |vh: u8, ts: i64| derecho_core::wire::IngestEvent {
        site_id: "myblog".into(),
        ts,
        visitor_hash: [vh; 16],
        path: "/".into(),
        status: 200,
        bytes: 512,
        referrer_host: None,
        traffic_kind: derecho_core::wire::TrafficKind::Human,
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
        source: derecho_core::wire::EventSource::Server,
        event_name: None,
        ..Default::default()
    };
    assert!(
        store
            .writer()
            .try_send_events(vec![make_log(10, ts_old), make_log(11, ts_cur)])
    );
    store.writer().flush_blocking();
    let conn = store.read_conn().unwrap();
    let ov = derecho_core::storage::query::query_overview(&conn, "myblog", now - 24 * 3600, now)
        .unwrap();
    assert_eq!(ov.unique_visitors, 1);

    // 3. Public /d Origin domain guard + per-IP rate limit (120/min).
    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";
    let r_spoof = client
        .post(format!("{base}/d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("origin", "https://evil.example.net")
        .header("x-forwarded-for", "198.51.100.50")
        .body(r#"{"s":"myblog","p":"/","r":"","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_spoof.status(), reqwest::StatusCode::FORBIDDEN);

    let r_null = client
        .post(format!("{base}/d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("origin", "null")
        .header("x-forwarded-for", "198.51.100.50")
        .body(r#"{"s":"myblog","p":"/","r":"","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_null.status(), reqwest::StatusCode::FORBIDDEN);

    let r_www = client
        .post(format!("{base}/d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("origin", "https://www.myblog.example.com")
        .header("x-forwarded-for", "198.51.100.52")
        .body(r#"{"s":"myblog","p":"/","r":"","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_www.status(), reqwest::StatusCode::ACCEPTED);

    let r_ok = client
        .post(format!("{base}/d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("origin", "https://myblog.example.com")
        .header("x-forwarded-for", "198.51.100.51")
        .body(r#"{"s":"myblog","p":"/","r":"","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), reqwest::StatusCode::ACCEPTED);

    // 120th request succeeds, 121st from same IP hits 429 Too Many Requests.
    for _ in 0..119 {
        let r = client
            .post(format!("{base}/d"))
            .header("content-type", "text/plain")
            .header("user-agent", ua)
            .header("origin", "https://myblog.example.com")
            .header("x-forwarded-for", "198.51.100.51")
            .body(r#"{"s":"myblog","p":"/","r":"","w":"1440x900"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::ACCEPTED);
    }
    let r_429 = client
        .post(format!("{base}/d"))
        .header("content-type", "text/plain")
        .header("user-agent", ua)
        .header("origin", "https://myblog.example.com")
        .header("x-forwarded-for", "198.51.100.51")
        .body(r#"{"s":"myblog","p":"/","r":"","w":"1440x900"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r_429.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    handle.abort();
}

#[tokio::test]
async fn regression_9_overview_hybrid_badge_and_kpi_slice_pages() {
    let mut cfg = Config::default();
    cfg.server.admin_token = "adm_test".into();
    cfg.sites = vec![derecho_core::config::SiteConfig {
        id: "myblog".into(),
        domains: vec!["myblog.example.com".into()],
        ignore_paths: vec![],
        goals: vec![],
        funnels: vec![],
    }];
    let (base, store, handle, _dir) = spawn_test_hub(cfg).await;
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp();

    let make_event = |path: &str,
                      status: u16,
                      kind: derecho_core::wire::TrafficKind,
                      source: derecho_core::wire::EventSource,
                      bot_name: Option<&str>,
                      ai_referral: Option<&str>,
                      vh: u8| {
        derecho_core::wire::IngestEvent {
            site_id: "myblog".into(),
            ts: now - 120,
            visitor_hash: [vh; 16],
            path: path.into(),
            status,
            bytes: 1024,
            referrer_host: ai_referral.map(|_| "chatgpt.com".into()),
            traffic_kind: kind,
            bot_name: bot_name.map(|s| s.into()),
            bot_verified: bot_name.map(|_| true),
            ai_referral: ai_referral.map(|s| s.into()),
            country: Some("US".into()),
            region: Some("TX".into()),
            city: Some("Austin".into()),
            browser: Some("Chrome".into()),
            os: Some("Linux".into()),
            device: Some("Desktop".into()),
            utm_source: None,
            utm_medium: None,
            utm_campaign: None,
            asn: None,
            viewport: None,
            source,
            event_name: None,
            ..Default::default()
        }
    };

    assert!(store.writer().try_send_events(vec![
        make_event(
            "/pricing",
            200,
            derecho_core::wire::TrafficKind::Human,
            derecho_core::wire::EventSource::Hybrid,
            None,
            Some("ChatGPT"),
            1,
        ),
        make_event(
            "/docs",
            200,
            derecho_core::wire::TrafficKind::AiCrawler,
            derecho_core::wire::EventSource::Server,
            Some("GPTBot"),
            None,
            2,
        ),
        make_event(
            "/wp-login.php",
            404,
            derecho_core::wire::TrafficKind::Bot,
            derecho_core::wire::EventSource::Server,
            Some("scanner"),
            None,
            3,
        ),
        make_event(
            "/about",
            200,
            derecho_core::wire::TrafficKind::Human,
            derecho_core::wire::EventSource::Server,
            None,
            None,
            4,
        ),
    ]));
    store.writer().flush_blocking();

    // Query-string `?token=` auth is rejected (prevents proxy-log & Referer leaks).
    let query_tok_html = client
        .get(format!("{base}/?token=adm_test"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !query_tok_html.contains(">Hybrid<"),
        "?token= query auth must not authenticate dashboard"
    );

    // Overview shows clean "Hybrid" mode badge (not "Verified 50%").
    let ov_html = client
        .get(format!("{base}/"))
        .header("Authorization", "Bearer adm_test")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        ov_html.contains(">Hybrid<"),
        "expected Hybrid badge in overview"
    );
    assert!(
        !ov_html.contains("Verified 50%"),
        "misleading Verified % badge must not appear"
    );

    // Unauthenticated slice request returns 401.
    let unauth = client
        .get(format!("{base}/sites/myblog/pageviews"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Unknown slice & unknown site return 404.
    let bad_slice = client
        .get(format!("{base}/sites/myblog/nope"))
        .header("Authorization", "Bearer adm_test")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_slice.status(), reqwest::StatusCode::NOT_FOUND);
    let bad_site = client
        .get(format!("{base}/sites/missing/pageviews"))
        .header("Authorization", "Bearer adm_test")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_site.status(), reqwest::StatusCode::NOT_FOUND);

    // All 5 KPI slice routes return 200 with expected slice content.
    for (slug, expected) in [
        ("pageviews", "Hourly pageviews"),
        ("visitors", "Hourly visitors"),
        ("ai-referrals", "ChatGPT"),
        ("ai-crawlers", "GPTBot"),
        ("requests", "/wp-login.php"),
    ] {
        let resp = client
            .get(format!("{base}/sites/myblog/{slug}?hours=24"))
            .header("Authorization", "Bearer adm_test")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "slice {slug}");
        let body = resp.text().await.unwrap();
        assert!(
            body.contains(expected),
            "slice {slug} missing expected text {expected}"
        );
    }

    handle.abort();
}

mod mcp_site_tools {
    use super::*;
    use derecho_core::config::{GoalConfig, SiteFunnelConfig, SiteFunnelStepConfig};
    use serde_json::{Value, json};

    struct Mcp(reqwest::RequestBuilder);

    impl Mcp {
        async fn rpc(&self, method: &str, params: Value) -> Value {
            let reply: Value = self
                .0
                .try_clone()
                .unwrap()
                .json(&json!({"jsonrpc":"2.0","id":7,"method":method,"params":params}))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(reply["id"], 7);
            reply
        }

        async fn call(&self, name: &str, args: Value) -> Value {
            let reply = self
                .rpc("tools/call", json!({"name":name,"arguments":args}))
                .await;
            assert!(reply.get("error").is_none(), "{name}: {reply}");
            serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
        }

        async fn rejects(&self, name: &str, args: Value, reason: &str) {
            let reply = self
                .rpc("tools/call", json!({"name":name,"arguments":args}))
                .await;
            assert_eq!(reply["error"]["code"], -32602, "{name}: {reply}");
            assert!(
                reply["error"]["message"].as_str().unwrap().contains(reason),
                "{name}: {reply}"
            );
        }
    }

    async fn hub() -> (
        Mcp,
        Arc<SqliteStore>,
        tokio::task::JoinHandle<()>,
        tempfile::TempDir,
    ) {
        let mut cfg = Config {
            mode: Mode::Server,
            ..Default::default()
        };
        cfg.server.admin_token = "mcp-test".into();
        cfg.sites[0].goals.push(GoalConfig {
            name: "Signup".into(),
            event: Some("signup".into()),
            path: None,
        });
        cfg.sites[0].funnels.push(SiteFunnelConfig {
            name: "Signup flow".into(),
            steps: vec![
                SiteFunnelStepConfig {
                    label: "Home".into(),
                    event: None,
                    path: Some("/".into()),
                },
                SiteFunnelStepConfig {
                    label: "Signup".into(),
                    event: Some("signup".into()),
                    path: None,
                },
            ],
        });
        let (base, store, task, dir) = spawn_test_hub(cfg).await;
        let client = Mcp(reqwest::Client::new()
            .post(format!("{base}/mcp"))
            .bearer_auth("mcp-test"));
        (client, store, task, dir)
    }

    #[tokio::test]
    async fn discovery_and_site_validation() {
        let (m, _store, task, _dir) = hub().await;
        let reply = m.rpc("tools/list", json!({})).await;
        let tools = reply["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 21);
        for name in [
            "list_goals",
            "list_funnels",
            "upsert_funnel",
            "delete_funnel",
            "list_annotations",
            "annotate_site",
            "delete_annotation",
        ] {
            let schema = &tools.iter().find(|t| t["name"] == name).unwrap()["inputSchema"];
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("site"))
            );
            if name == "upsert_funnel" {
                assert_eq!(schema["properties"]["steps"]["minItems"], 2);
                assert_eq!(schema["properties"]["steps"]["maxItems"], 5);
            }
            m.rejects(name, json!({}), "site").await;
            m.rejects(name, json!({"site":"missing"}), "does not exist")
                .await;
        }
        assert!(!tools.iter().any(|t| t["name"] == "get_recent_events"
            || t["name"].as_str().unwrap().contains("share_link")));
        task.abort();
    }

    #[tokio::test]
    async fn merged_goals_and_funnels() {
        let (m, _store, task, _dir) = hub().await;
        let site = json!({"site":"default"});
        for path in ["/start", "/finish"] {
            m.call(
                "upsert_goal",
                json!({"site":"default","name":"Visit","path":path}),
            )
            .await;
            let goals = m.call("list_goals", site.clone()).await;
            assert_eq!(goals["goals"].as_array().unwrap().len(), 2);
            assert_eq!(goals["goals"][0]["source"], "toml");
            assert_eq!(goals["goals"][1]["source"], "db");
            assert_eq!(goals["goals"][1]["path"], path);
        }
        m.call("delete_goal", json!({"site":"default","name":"Visit"}))
            .await;
        assert_eq!(
            m.call("list_goals", site.clone()).await["goals"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let step = json!({"kind":"page","target":"/start"});
        let finish = json!({"label":"Done","kind":"event","target":"signup"});
        for tool in ["upsert_funnel", "delete_funnel"] {
            m.rejects(
                tool,
                json!({"site":"default","name":" signup FLOW ","steps":[step,finish]}),
                "server.toml",
            )
            .await;
        }
        for count in [0, 1, 6] {
            m.rejects(
                "upsert_funnel",
                json!({"site":"default","name":"Flow","steps":vec![step.clone();count]}),
                "2 to 5",
            )
            .await;
        }
        for (bad, field) in [
            (json!({"kind":"visit","target":"/"}), "kind"),
            (json!({"kind":"event","target":" "}), "target"),
            (json!({"kind":"event","target":"x","label":1}), "label"),
        ] {
            m.rejects(
                "upsert_funnel",
                json!({"site":"default","name":"Flow","steps":[step,bad]}),
                field,
            )
            .await;
        }
        for count in [2, 5] {
            let mut steps = vec![step.clone(); count - 1];
            steps.push(finish.clone());
            m.call(
                "upsert_funnel",
                json!({"site":"default","name":"Flow","steps":steps}),
            )
            .await;
            let result = m.call("list_funnels", site.clone()).await;
            assert_eq!(result["funnels"].as_array().unwrap().len(), 2);
            assert_eq!(result["funnels"][0]["name"], "Signup flow");
            let saved = &result["funnels"][1]["steps"];
            assert_eq!(saved.as_array().unwrap().len(), count);
            assert_eq!(saved[0]["label"], "/start");
            assert_eq!(saved[count - 1], finish);
        }
        let key = json!({"site":"default","name":"Flow"});
        m.call("delete_funnel", key.clone()).await;
        m.rejects("delete_funnel", key, "not found").await;
        assert_eq!(
            m.call("list_funnels", site).await["funnels"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        task.abort();
    }

    #[tokio::test]
    async fn funnel_ownership_is_site_scoped_and_survives_catalog_changes() {
        let (m, store, task, _dir) = hub().await;
        // Simulate a DB funnel created before its TOML override was installed.
        let step = derecho_core::storage::query::FunnelStepConfig {
            kind: "page".into(),
            target: "/".into(),
            label: "Original".into(),
        };
        let steps = [step.clone(), step];
        store
            .upsert_site_funnel("default", "signup FLOW", &steps)
            .unwrap();
        let list = m.call("list_funnels", json!({"site":"default"})).await;
        assert_eq!(list["funnels"].as_array().unwrap().len(), 1);
        assert_eq!(list["funnels"][0]["steps"][0]["label"], "Home");
        let second = json!({"site":"second"});
        let config = json!({"id":"second","domains":["second.example"]});
        m.call("upsert_site", config.clone()).await;
        assert_eq!(
            m.call("list_goals", second.clone()).await["goals"],
            json!([])
        );
        m.call(
            "upsert_funnel",
            json!({"site":"second","name":"Trial","steps":steps}),
        )
        .await;
        m.rejects(
            "upsert_funnel",
            json!({"site":"second","name":"trial","steps":steps}),
            "capitalization",
        )
        .await;
        m.rejects(
            "delete_funnel",
            json!({"site":"default","name":"Trial"}),
            "not found",
        )
        .await;
        assert_eq!(
            m.call("list_funnels", second.clone()).await["funnels"][0]["name"],
            "Trial"
        );
        m.call("annotate_site", json!({"site":"second","label":"Launch"}))
            .await;
        assert_eq!(
            m.call("list_annotations", json!({"site":"default"})).await["annotations"],
            json!([])
        );
        m.call(
            "upsert_funnel",
            json!({"site":"default","name":"Trial","steps":steps}),
        )
        .await;
        m.call("delete_site", json!({"id":"second"})).await;
        let surviving = m.call("list_funnels", json!({"site":"default"})).await;
        assert_eq!(surviving["funnels"][1]["name"], "Trial");
        m.call("upsert_site", config).await;
        assert_eq!(
            m.call("list_funnels", second.clone()).await["funnels"],
            json!([])
        );
        assert_eq!(
            m.call("list_annotations", second).await["annotations"][0]["label"],
            "Launch"
        );
        task.abort();
    }

    #[tokio::test]
    async fn annotations_flow_from_mcp_to_reports_and_chart_without_traffic() {
        let (m, store, task, _dir) = hub().await;
        let base =
            m.0.try_clone()
                .unwrap()
                .build()
                .unwrap()
                .url()
                .origin()
                .ascii_serialization();
        let get = |path: &str| {
            reqwest::Client::new()
                .get(format!("{base}{path}"))
                .bearer_auth("mcp-test")
        };
        let end = chrono::Utc::now().timestamp() / 3600 * 3600;
        let create = |ts, label: &str| {
            m.call(
                "annotate_site",
                json!({
                    "site":"default","ts":ts,"label":label,"note":"<script>test()</script>"
                }),
            )
        };
        create(end - 86401, "OutsideBefore").await;
        create(end - 86400, "FirstBucket").await;
        let entry = create(end - 1, "LastBucket").await;
        create(end, "OutsideAfter").await;
        let url = format!("/?site=default&hours=24&end={end}");
        let html = get(&url).send().await.unwrap().text().await.unwrap();
        let plot = html
            .split_once("data-plot=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        assert!(plot.contains("FirstBucket") && plot.contains("LastBucket"));
        assert!(!plot.contains("Outside"));
        assert!(plot.contains("test()") && !html.contains("<script>test()"));

        // A page filter uses exact raw-event bounds, including the partial first hour.
        let filtered = derecho_core::storage::query::query_site_report_filtered(
            &store.read_conn().unwrap(),
            "default",
            end - 86401,
            end - 1,
            10,
            &derecho_core::storage::query::ReportFilter {
                page: Some("/".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(filtered.overview.from_ts, end - 86401);
        assert_eq!(filtered.annotations[0].label, "OutsideBefore");

        let args = json!({"site":"default","hours":24});
        let report = m.call("get_report", args.clone()).await;
        let api: Value = get("/api/v1/stats/report?site=default&hours=24")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(api["annotations"], report["annotations"]);
        assert!(
            report["annotations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["id"] == entry["id"])
        );
        m.call(
            "delete_annotation",
            json!({"site":"default","id":entry["id"]}),
        )
        .await;
        let html = get(&url).send().await.unwrap().text().await.unwrap();
        assert!(html.contains("FirstBucket") && !html.contains("LastBucket"));
        task.abort();
    }

    #[tokio::test]
    async fn annotations_are_site_scoped_and_time_bounded() {
        let (m, _store, task, _dir) = hub().await;
        m.call(
            "upsert_site",
            json!({"id":"second","domains":["second.example"]}),
        )
        .await;
        let now = chrono::Utc::now().timestamp();
        let entry = m
            .call(
                "annotate_site",
                json!({"site":"second","label":"  Launch  "}),
            )
            .await;
        let id = entry["id"].as_i64().unwrap();
        assert!(entry["ts"].as_i64().unwrap() >= now);
        assert_eq!(entry["label"], "Launch");
        assert_eq!(entry["kind"], "deploy");
        assert!(entry["note"].is_null());
        let label = "é".repeat(120);
        let note = "文".repeat(300);
        let payload = json!({
            "site": "second", "label": label, "note": format!(" {note} "),
            "kind": "post", "ts": now - 7200
        });
        let old = m.call("annotate_site", payload).await;
        assert_eq!(
            old,
            json!({"site":"second","id":old["id"],"label":label,"note":note,"kind":"post","ts":now-7200})
        );
        m.call(
            "annotate_site",
            json!({"site":"second","label":"Future","ts":now+3600}),
        )
        .await;
        let list = m.call("list_annotations", json!({"site":"second"})).await;
        assert_eq!(list["hours"], 720);
        assert_eq!(list["annotations"].as_array().unwrap().len(), 2);
        assert_eq!(list["annotations"][0]["note"], note);
        let short = m
            .call("list_annotations", json!({"site":"second","hours":0}))
            .await;
        assert_eq!(short["hours"], 1);
        assert_eq!(short["annotations"].as_array().unwrap().len(), 1);
        assert_eq!(short["annotations"][0]["id"], id);
        assert_eq!(
            m.call("list_annotations", json!({"site":"second","hours":99999}))
                .await["hours"],
            8760
        );
        m.rejects(
            "delete_annotation",
            json!({"site":"default","id":id}),
            "not found",
        )
        .await;
        let key = json!({"site":"second","id":id});
        assert_eq!(
            m.call("delete_annotation", key.clone()).await,
            json!({"deleted":id})
        );
        m.rejects("delete_annotation", key, "not found").await;
        for (field, bad) in [
            ("label", json!(" ")),
            ("label", json!("é".repeat(121))),
            ("note", json!("文".repeat(301))),
            ("kind", json!("push")),
            ("ts", json!("12")),
        ] {
            let mut args = json!({"site":"second","label":"x"});
            args[field] = bad;
            m.rejects("annotate_site", args, field).await;
        }
        task.abort();
    }
}
