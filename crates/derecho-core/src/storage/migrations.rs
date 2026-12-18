use rusqlite::Connection;

const V1_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS raw_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    visitor_hash BLOB NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    bytes INTEGER NOT NULL DEFAULT 0,
    referrer_host TEXT,
    traffic_kind TEXT NOT NULL,
    bot_name TEXT,
    ai_referral TEXT,
    country TEXT,
    viewport TEXT,
    source TEXT NOT NULL,
    event_name TEXT
);

CREATE INDEX IF NOT EXISTS idx_raw_events_site_ts
    ON raw_events (site_id, ts);

CREATE INDEX IF NOT EXISTS idx_raw_events_site_kind_ts
    ON raw_events (site_id, traffic_kind, ts);

CREATE TABLE IF NOT EXISTS daily_visitors (
    site_id TEXT NOT NULL,
    day INTEGER NOT NULL,
    visitor_hash BLOB NOT NULL,
    js_verified INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, day, visitor_hash)
);

CREATE TABLE IF NOT EXISTS stats_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    path TEXT NOT NULL,
    pageviews INTEGER NOT NULL DEFAULT 0,
    hybrid_views INTEGER NOT NULL DEFAULT 0,
    js_only_views INTEGER NOT NULL DEFAULT 0,
    server_only_views INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, path)
);

CREATE TABLE IF NOT EXISTS stats_referrers_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    referrer_host TEXT NOT NULL,
    ai_referral TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, referrer_host, ai_referral)
);

CREATE TABLE IF NOT EXISTS stats_ai_crawlers_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    bot_name TEXT NOT NULL,
    status_class INTEGER NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, bot_name, status_class)
);

CREATE TABLE IF NOT EXISTS stats_bots_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    bot_name TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, bot_name)
);

CREATE TABLE IF NOT EXISTS stats_geo_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    country TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, country)
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    last_seen_ts INTEGER NOT NULL,
    version TEXT NOT NULL,
    spool_depth INTEGER NOT NULL DEFAULT 0,
    events_total INTEGER NOT NULL DEFAULT 0
);
"#;

pub fn configure_pragmas(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA mmap_size = 67108864;",
    )
}

const V2_SCHEMA: &str = r#"
ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN verified_hits INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN spoofed_hits INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS stats_events_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    event_name TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, event_name)
);
"#;

const V3_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS agent_sites (
    agent_id TEXT NOT NULL,
    site_id TEXT NOT NULL,
    last_seen_ts INTEGER NOT NULL,
    events_total INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent_id, site_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_sites_site ON agent_sites (site_id, last_seen_ts DESC);
"#;

const V4_SCHEMA: &str = r#"
ALTER TABLE raw_events ADD COLUMN region TEXT;
ALTER TABLE raw_events ADD COLUMN city TEXT;
ALTER TABLE raw_events ADD COLUMN browser TEXT;
ALTER TABLE raw_events ADD COLUMN os TEXT;
ALTER TABLE raw_events ADD COLUMN device TEXT;

CREATE TABLE IF NOT EXISTS stats_geo_locations_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    country TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, country, region, city)
);

CREATE TABLE IF NOT EXISTS stats_clients_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    browser TEXT NOT NULL DEFAULT '',
    os TEXT NOT NULL DEFAULT '',
    device TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, browser, os, device)
);
"#;

const V5_SCHEMA: &str = r#"
ALTER TABLE raw_events ADD COLUMN utm_source TEXT;
ALTER TABLE raw_events ADD COLUMN utm_medium TEXT;
ALTER TABLE raw_events ADD COLUMN utm_campaign TEXT;

CREATE TABLE IF NOT EXISTS stats_campaigns_hourly (
    site_id TEXT NOT NULL,
    hour_ts INTEGER NOT NULL,
    utm_source TEXT NOT NULL DEFAULT '',
    utm_medium TEXT NOT NULL DEFAULT '',
    utm_campaign TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site_id, hour_ts, utm_source, utm_medium, utm_campaign)
);
"#;

const V6_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL,
    visitor_hash BLOB NOT NULL,
    started_ts INTEGER NOT NULL,
    last_ts INTEGER NOT NULL,
    entry_path TEXT NOT NULL,
    exit_path TEXT NOT NULL,
    pageviews INTEGER NOT NULL DEFAULT 1,
    referrer_host TEXT,
    ai_referral TEXT,
    utm_source TEXT,
    utm_medium TEXT,
    utm_campaign TEXT,
    country TEXT,
    region TEXT,
    city TEXT,
    browser TEXT,
    os TEXT,
    device TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_site_visitor_last ON sessions (site_id, visitor_hash, last_ts DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_site_started ON sessions (site_id, started_ts);
CREATE INDEX IF NOT EXISTS idx_sessions_last_ts ON sessions (last_ts);
"#;

const V7_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS db_sites (
    id TEXT PRIMARY KEY,
    domains_json TEXT NOT NULL,
    ignore_paths_json TEXT NOT NULL,
    created_ts INTEGER NOT NULL,
    updated_ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS db_goals (
    site_id TEXT NOT NULL,
    name TEXT NOT NULL,
    event TEXT,
    path TEXT,
    created_ts INTEGER NOT NULL,
    PRIMARY KEY (site_id, name)
);

CREATE TABLE IF NOT EXISTS db_webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL UNIQUE,
    secret TEXT,
    events_json TEXT NOT NULL,
    sites_json TEXT NOT NULL,
    created_ts INTEGER NOT NULL
);
"#;

const V8_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS kv_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_ts INTEGER NOT NULL
);
"#;

const V9_SCHEMA: &str = r#"
CREATE INDEX IF NOT EXISTS idx_raw_events_ts ON raw_events(ts);
"#;

const V10_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS site_annotations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    label TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'deploy',
    note TEXT
);
CREATE INDEX IF NOT EXISTS idx_site_annotations_site_ts ON site_annotations(site_id, ts);
"#;

const V11_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS site_funnels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id TEXT NOT NULL,
    name TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    created_ts INTEGER NOT NULL,
    UNIQUE(site_id, name)
);
"#;

const V12_SCHEMA: &str = r#"
ALTER TABLE raw_events ADD COLUMN agent_id TEXT;
ALTER TABLE raw_events ADD COLUMN basis TEXT;
ALTER TABLE raw_events ADD COLUMN signer TEXT;
ALTER TABLE raw_events ADD COLUMN signature TEXT;
ALTER TABLE raw_events ADD COLUMN ua_products TEXT;
ALTER TABLE raw_events ADD COLUMN asn INTEGER;
ALTER TABLE raw_events ADD COLUMN address_check TEXT;
ALTER TABLE raw_events ADD COLUMN catalog_version TEXT;

ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN signed_hits INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN address_verified_hits INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN declared_hits INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN impersonated_hits INTEGER NOT NULL DEFAULT 0;

UPDATE stats_ai_crawlers_hourly
SET address_verified_hits = verified_hits,
    impersonated_hits = spoofed_hits,
    declared_hits = MAX(0, hits - verified_hits - spoofed_hits);
"#;

// Existing rollups cannot distinguish verified referrals or individual HTTP
// statuses after raw retention. Backfill only evidence we still have.
const V13_SCHEMA: &str = r#"
CREATE INDEX IF NOT EXISTS idx_raw_site_visitor_ts ON raw_events(site_id, visitor_hash, ts);
ALTER TABLE stats_hourly ADD COLUMN verified_ai_referrals INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stats_ai_crawlers_hourly ADD COLUMN excluded_hits INTEGER NOT NULL DEFAULT 0;
UPDATE stats_hourly AS h SET verified_ai_referrals = r.n
FROM (
    SELECT site_id, ts - ts % 3600 AS hour_ts, path, COUNT(*) AS n FROM raw_events
    WHERE traffic_kind = 'human' AND source IN ('hybrid','js') AND event_name IS NULL
      AND status < 500 AND ai_referral != ''
    GROUP BY site_id, hour_ts, path
) AS r WHERE h.site_id=r.site_id AND h.hour_ts=r.hour_ts AND h.path=r.path;
-- Legacy NULL basis cannot distinguish impersonated rows inside a mixed
-- bucket. Subtract only exclusions supported by unambiguous evidence.
UPDATE stats_ai_crawlers_hourly AS h
SET excluded_hits = MAX(r.known, r.n - h.impersonated_hits)
FROM (
    SELECT site_id, ts - ts % 3600 AS hour_ts, COALESCE(bot_name,'UnknownAI') AS name,
           status / 100 * 100 AS class, COUNT(*) AS n, COUNT(basis) AS known FROM raw_events
    WHERE traffic_kind='ai_crawler' AND COALESCE(basis,'declared') != 'impersonated'
      AND ((status BETWEEN 300 AND 399 AND status != 304) OR status=404)
    GROUP BY site_id, hour_ts, name, class
) AS r WHERE h.site_id=r.site_id AND h.hour_ts=r.hour_ts AND h.bot_name=r.name AND h.status_class=r.class;
"#;

const V14_SCHEMA: &str = r#"
CREATE TABLE ingest_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    payload BLOB NOT NULL
);
CREATE TABLE ingest_receipts (
    identity BLOB PRIMARY KEY,
    digest BLOB NOT NULL,
    received_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX ingest_receipts_age ON ingest_receipts(received_at);
CREATE TABLE log_checkpoints (
    source BLOB PRIMARY KEY,
    inode INTEGER NOT NULL,
    offset INTEGER NOT NULL
) WITHOUT ROWID;
"#;

const MIGRATIONS: &[(i64, &str)] = &[
    (2, V2_SCHEMA),
    (3, V3_SCHEMA),
    (4, V4_SCHEMA),
    (5, V5_SCHEMA),
    (6, V6_SCHEMA),
    (7, V7_SCHEMA),
    (8, V8_SCHEMA),
    (9, V9_SCHEMA),
    (10, V10_SCHEMA),
    (11, V11_SCHEMA),
    (12, V12_SCHEMA),
    (13, V13_SCHEMA),
    (14, V14_SCHEMA),
    (15, super::collection::SCHEMA),
    (
        16,
        "CREATE TABLE IF NOT EXISTS agent_health (
         agent_id TEXT PRIMARY KEY, received_ts INTEGER NOT NULL, report TEXT NOT NULL
     ) WITHOUT ROWID;",
    ),
    (
        17,
        "ALTER TABLE raw_events ADD COLUMN signature_reason TEXT;
        CREATE INDEX IF NOT EXISTS idx_raw_evidence ON raw_events(site_id,ts)
        WHERE traffic_kind='ai_crawler' OR basis='impersonated' OR signature IS NOT NULL;",
    ),
    // A negative site-wide source lookup must not visit every browser event.
    (
        18,
        "CREATE INDEX IF NOT EXISTS idx_raw_server_ts ON raw_events(site_id,ts)
         WHERE source IN ('server','hybrid');",
    ),
    (19, super::collection::READINESS),
];

pub fn apply_migrations(conn: &Connection) -> rusqlite::Result<()> {
    configure_pragmas(conn)?;
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(V1_SCHEMA)?;
    let now = chrono::Utc::now().timestamp();
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
        [now],
    )?;

    for &(version, sql) in MIGRATIONS {
        let applied: i64 = tx.query_row(
            "SELECT COUNT(*) FROM schema_migrations WHERE version = ?1",
            [version],
            |r| r.get(0),
        )?;
        if applied == 0 {
            tx.execute_batch(sql)?;
            if version == 6 {
                backfill_sessions_v6(&tx)?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                rusqlite::params![version, now],
            )?;
        }
    }

    tx.commit()?;
    Ok(())
}

fn backfill_sessions_v6(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    let mut read_stmt = tx.prepare(
        "SELECT site_id, visitor_hash, ts, path, referrer_host, ai_referral,
                utm_source, utm_medium, utm_campaign, country, region, city, browser, os, device
         FROM raw_events
         WHERE traffic_kind = 'human' AND event_name IS NULL
         ORDER BY site_id ASC, visitor_hash ASC, ts ASC",
    )?;
    let mut insert_stmt = tx.prepare(
        "INSERT INTO sessions (
            site_id, visitor_hash, started_ts, last_ts, entry_path, exit_path, pageviews,
            referrer_host, ai_referral, utm_source, utm_medium, utm_campaign,
            country, region, city, browser, os, device
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
    )?;

    #[allow(clippy::type_complexity)]
    struct PendingSession {
        site_id: String,
        visitor_hash: Vec<u8>,
        started_ts: i64,
        last_ts: i64,
        entry_path: String,
        exit_path: String,
        pageviews: i64,
        referrer_host: Option<String>,
        ai_referral: Option<String>,
        utm_source: Option<String>,
        utm_medium: Option<String>,
        utm_campaign: Option<String>,
        country: Option<String>,
        region: Option<String>,
        city: Option<String>,
        browser: Option<String>,
        os: Option<String>,
        device: Option<String>,
    }

    let mut cur: Option<PendingSession> = None;
    let mut rows = read_stmt.query([])?;
    while let Some(r) = rows.next()? {
        let site_id: String = r.get(0)?;
        let visitor_hash: Vec<u8> = r.get(1)?;
        let ts: i64 = r.get(2)?;
        let path: String = r.get(3)?;
        let referrer_host: Option<String> = r.get(4)?;
        let ai_referral: Option<String> = r.get(5)?;
        let utm_source: Option<String> = r.get(6)?;
        let utm_medium: Option<String> = r.get(7)?;
        let utm_campaign: Option<String> = r.get(8)?;
        let country: Option<String> = r.get(9)?;
        let region: Option<String> = r.get(10)?;
        let city: Option<String> = r.get(11)?;
        let browser: Option<String> = r.get(12)?;
        let os: Option<String> = r.get(13)?;
        let device: Option<String> = r.get(14)?;

        let same_session = cur.as_ref().is_some_and(|s| {
            s.site_id == site_id && s.visitor_hash == visitor_hash && ts - s.last_ts <= 1800
        });
        if same_session {
            if let Some(ref mut s) = cur {
                s.last_ts = ts;
                s.exit_path = path;
                s.pageviews += 1;
                if s.country.is_none() {
                    s.country = country;
                }
                if s.region.is_none() {
                    s.region = region;
                }
                if s.city.is_none() {
                    s.city = city;
                }
                if s.browser.is_none() {
                    s.browser = browser;
                }
                if s.os.is_none() {
                    s.os = os;
                }
                if s.device.is_none() {
                    s.device = device;
                }
            }
        } else {
            if let Some(s) = cur.take() {
                insert_stmt.execute(rusqlite::params![
                    s.site_id,
                    s.visitor_hash,
                    s.started_ts,
                    s.last_ts,
                    s.entry_path,
                    s.exit_path,
                    s.pageviews,
                    s.referrer_host,
                    s.ai_referral,
                    s.utm_source,
                    s.utm_medium,
                    s.utm_campaign,
                    s.country,
                    s.region,
                    s.city,
                    s.browser,
                    s.os,
                    s.device,
                ])?;
            }
            cur = Some(PendingSession {
                site_id,
                visitor_hash,
                started_ts: ts,
                last_ts: ts,
                entry_path: path.clone(),
                exit_path: path,
                pageviews: 1,
                referrer_host,
                ai_referral,
                utm_source,
                utm_medium,
                utm_campaign,
                country,
                region,
                city,
                browser,
                os,
                device,
            });
        }
    }
    if let Some(s) = cur.take() {
        insert_stmt.execute(rusqlite::params![
            s.site_id,
            s.visitor_hash,
            s.started_ts,
            s.last_ts,
            s.entry_path,
            s.exit_path,
            s.pageviews,
            s.referrer_host,
            s.ai_referral,
            s.utm_source,
            s.utm_medium,
            s.utm_campaign,
            s.country,
            s.region,
            s.city,
            s.browser,
            s.os,
            s.device,
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_v12_backfills_once_from_retained_evidence() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(V1_SCHEMA).unwrap();
        db.execute("INSERT INTO schema_migrations VALUES(1,0)", [])
            .unwrap();
        for &(version, sql) in MIGRATIONS.iter().take_while(|(v, _)| *v < 13) {
            db.execute_batch(sql).unwrap();
            db.execute("INSERT INTO schema_migrations VALUES(?1,0)", [version])
                .unwrap();
        }
        db.execute_batch("INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source,ai_referral,bot_name)
            VALUES ('s',3601,x'01','/',200,'human','js','ChatGPT',NULL),
                   ('s',3602,x'02','/',200,'human','server','ChatGPT',NULL),
                   ('s',3603,x'03','/',304,'ai_crawler','server',NULL,'GPTBot'),
                   ('s',3604,x'04','/',302,'ai_crawler','server',NULL,'GPTBot'),
                   ('s',3605,x'05','/',404,'ai_crawler','server',NULL,'GPTBot'),
                   ('s',3606,x'06','/',403,'ai_crawler','server',NULL,'GPTBot'),
                   ('s',7201,x'07','/',404,'ai_crawler','server',NULL,'GPTBot'),
                   ('s',7202,x'08','/',404,'ai_crawler','server',NULL,'GPTBot');
            INSERT INTO stats_ai_crawlers_hourly(site_id,hour_ts,bot_name,status_class,hits,declared_hits,impersonated_hits)
            VALUES('s',3600,'GPTBot',400,2,1,1), ('s',7200,'GPTBot',400,2,1,1);
            INSERT INTO stats_hourly(site_id,hour_ts,path,pageviews) VALUES('s',3600,'/',2);
            INSERT INTO stats_ai_crawlers_hourly(site_id,hour_ts,bot_name,status_class,hits,declared_hits)
            VALUES('s',3600,'GPTBot',300,2,2);").unwrap();
        apply_migrations(&db).unwrap();
        apply_migrations(&db).unwrap();
        for sql in [
            "SELECT verified_ai_referrals FROM stats_hourly",
            "SELECT excluded_hits FROM stats_ai_crawlers_hourly WHERE status_class=300",
            "SELECT excluded_hits FROM stats_ai_crawlers_hourly WHERE hour_ts=7200",
            "SELECT 1-excluded_hits FROM stats_ai_crawlers_hourly WHERE hour_ts=3600 AND status_class=400",
        ] {
            assert_eq!(db.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap(), 1);
        }
    }
}
