//! Role and provenance are dimensions of the same requests. Derive totals before
//! limiting display rows so a short leaderboard cannot change a percentage.
use super::*;
use crate::agents::lookup_agent;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Provider {
    pub name: String,
    pub assistants: i64,
    pub crawlers: i64,
    pub referrals: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AudienceHour {
    pub hour_ts: i64,
    pub assistants: i64,
    pub crawlers: i64,
    pub referrals: i64,
    pub requests: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Readership {
    pub providers: Vec<Provider>,
    pub hourly: Vec<AudienceHour>,
    pub signed: i64,
    pub address_verified: i64,
    pub declared: i64,
    pub impersonated: i64,
    pub has_server: bool,
    pub has_browser: bool,
    pub partial_referrals: bool,
    pub active_agents: usize,
}

fn referral_provider(name: &str) -> &str {
    match name {
        "ChatGPT" => "OpenAI",
        "Claude" => "Anthropic",
        "Gemini" => "Google",
        "Copilot" => "Microsoft",
        "Grok" => "xAI",
        _ => name,
    }
}

impl AiCrawlerStat {
    pub fn evidence_label(&self) -> &'static str {
        if self.hits == 0 {
            "Impersonated"
        } else if self.hits == self.signed_hits {
            "Signed"
        } else if self.hits == self.address_verified_hits {
            "IP Verified"
        } else if self.hits == self.declared_hits {
            "Declared"
        } else {
            "Mixed"
        }
    }
}

pub(super) fn has_server_data(conn: &Connection, ov: &OverviewStats) -> rusqlite::Result<bool> {
    // JS beacons can be classified as bots. Only a hybrid match or an
    // observed server event establishes coverage in the retained window.
    if ov.hybrid_views > 0 {
        return Ok(true);
    }
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM raw_events WHERE site_id=?1 AND ts BETWEEN ?2 AND ?3 AND source IN ('server','hybrid'))
            OR (?4 AND NOT EXISTS(SELECT 1 FROM raw_events WHERE site_id=?1 AND ts BETWEEN ?2 AND ?3))",
        params![ov.site_id,ov.from_ts,ov.to_ts,ov.server_only_views + ov.ai_crawler_hits > 0], |r|r.get(0),
    )
}

pub(super) fn populate(
    conn: &Connection,
    report: &mut SiteReport,
    filter: &ReportFilter,
    limit: usize,
) -> rusqlite::Result<()> {
    let ov = &mut report.overview;
    let info = &mut report.readership;
    let (site, from, to) = (&ov.site_id, ov.from_ts, ov.to_ts);
    let mut hours = BTreeMap::<i64, AudienceHour>::new();
    let mut agents = BTreeMap::<String, AiCrawlerStat>::new();
    let mut providers = BTreeMap::<String, Provider>::new();
    let mut probes = 0;
    let filtered = filter.has_drilldown();
    macro_rules! bindings {
        ($verified:expr) => { rusqlite::named_params! {
        ":site_id": site, ":from_ts": from, ":to_ts": to,
        ":page": filter.page, ":referrer": filter.referrer, ":country": filter.country,
        ":region": filter.region, ":city": filter.city, ":browser": filter.browser, ":os": filter.os,
        ":device": filter.device, ":utm_source": filter.utm_source, ":utm_campaign": filter.utm_campaign,
        ":verified_only": $verified,
        } };
    }
    // Only the human referral population uses the browser requirement.

    let sql = if filtered {
        format!(
            "SELECT ts-ts%3600, COALESCE(bot_name,'UnknownAI'), status/100*100, SUM(bytes),
          SUM(COALESCE(basis,'')='signed'), SUM(COALESCE(basis,'')='address_verified'),
          SUM(COALESCE(basis,'') NOT IN ('signed','address_verified','impersonated')),
          SUM(COALESCE(basis,'')='impersonated')
          FROM raw_events WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts
          AND (traffic_kind='ai_crawler' OR (traffic_kind='bot' AND basis='impersonated'))
          {RAW_FILTER_SQL} GROUP BY 1,2,3"
        )
    } else {
        "SELECT hour_ts, bot_name, status_class, bytes, signed_hits, address_verified_hits,
         declared_hits, impersonated_hits FROM stats_ai_crawlers_hourly
         WHERE site_id=:site_id AND hour_ts BETWEEN :from_ts AND :to_ts"
            .into()
    };
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = if filtered {
        stmt.query(bindings!(false))?
    } else {
        stmt.query(rusqlite::named_params! {":site_id":site,":from_ts":from,":to_ts":to})?
    };
    while let Some(row) = rows.next()? {
        let hour: i64 = row.get(0)?;
        let raw_name: String = row.get(1)?;
        let name = raw_name.strip_prefix("Impersonating ").unwrap_or(&raw_name);
        let agent = agents
            .entry(name.to_owned())
            .or_insert_with(|| AiCrawlerStat {
                bot_name: name.to_owned(),
                role: role_for_agent(name),
                ..Default::default()
            });
        let signed: i64 = row.get(4)?;
        let ip: i64 = row.get(5)?;
        let declared: i64 = row.get(6)?;
        let fake: i64 = row.get(7)?;
        let valid = signed + ip + declared;
        agent.hits += valid;
        agent.signed_hits += signed;
        agent.address_verified_hits += ip;
        agent.declared_hits += declared;
        agent.impersonated_hits += fake;
        agent.verified_hits += signed + ip;
        agent.spoofed_hits += fake;
        agent.bytes += row.get::<_, i64>(3)?;
        match row.get::<_, i64>(2)? {
            200 => agent.status_2xx += valid + fake,
            400 => agent.status_4xx += valid + fake,
            500 => agent.status_5xx += valid + fake,
            _ => {}
        }
        let slot = hours.entry(hour).or_default();
        if agent.role.is_assistant() {
            slot.assistants += valid;
        } else {
            slot.crawlers += valid;
        }
    }
    for mut agent in agents.into_values() {
        agent.basis = if agent.signed_hits > 0 {
            ClassificationBasis::Signed
        } else if agent.address_verified_hits > 0 {
            ClassificationBasis::AddressVerified
        } else if agent.declared_hits > 0 {
            ClassificationBasis::Declared
        } else {
            ClassificationBasis::Impersonated
        };
        info.signed += agent.signed_hits;
        info.address_verified += agent.address_verified_hits;
        info.declared += agent.declared_hits;
        info.impersonated += agent.impersonated_hits;
        if agent.hits > 0 {
            info.active_agents += 1;
            let operator = lookup_agent(&agent.bot_name)
                .map(|a| a.operator)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| agent.bot_name.clone());
            let provider = providers.entry(operator).or_default();
            if agent.role.is_assistant() {
                provider.assistants += agent.hits;
                report.audience.assistants += agent.hits;
            } else {
                provider.crawlers += agent.hits;
                report.audience.crawlers += agent.hits;
            }
        }
        report.ai_crawlers.push(agent);
    }
    report
        .ai_crawlers
        .sort_by_key(|a| std::cmp::Reverse((a.hits, a.impersonated_hits)));
    report.ai_crawlers.truncate(limit);
    ov.ai_crawler_hits = report.audience.assistants + report.audience.crawlers;

    let sql=format!("SELECT ts-ts%3600, ai_referral, COUNT(*) FROM raw_events
        WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts AND traffic_kind='human'
        AND event_name IS NULL AND COALESCE(ai_referral,'')!='' {RAW_HUMAN_STATUS_SQL} {RAW_FILTER_SQL}
        GROUP BY 1,2");
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(bindings!(filter.verified_only))?;
    let mut referred = 0;
    while let Some(row) = rows.next()? {
        let n: i64 = row.get(2)?;
        referred += n;
        hours.entry(row.get(0)?).or_default().referrals += n;
        let engine: String = row.get(1)?;
        providers
            .entry(referral_provider(&engine).to_owned())
            .or_default()
            .referrals += n;
    }
    info.partial_referrals = referred != ov.ai_referral_views;
    info.providers = providers
        .into_iter()
        .map(|(name, p)| Provider { name, ..p })
        .collect();
    info.providers
        .sort_by_key(|p| std::cmp::Reverse((p.referrals, p.assistants + p.crawlers)));

    let mut times: BTreeMap<_, _> = report
        .timeseries
        .drain(..)
        .map(|p| (p.hour_ts, p))
        .collect();
    if !filtered {
        // Retain hourly request totals after raw events expire. The timeseries
        // already includes ordinary bots and impersonators exactly once.
        for point in times.values() {
            hours.entry(point.hour_ts).or_default().requests = point.bot_hits;
        }
        let mut stmt = conn.prepare(
            "SELECT hour_ts, SUM(server_only_views) FROM stats_hourly
            WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 GROUP BY hour_ts",
        )?;
        let mut rows = stmt.query(params![site, from, to])?;
        while let Some(row) = rows.next()? {
            hours.entry(row.get(0)?).or_default().requests += row.get::<_, i64>(1)?;
        }
        // Referring provider names need raw data, but the hourly total
        // survives retention. Keep the chart aligned with the overview.
        if info.partial_referrals {
            let sql = if filter.verified_only {
                "SELECT hour_ts, SUM(verified_ai_referrals) FROM stats_hourly
                 WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 GROUP BY hour_ts"
            } else {
                "SELECT hour_ts, SUM(hits) FROM stats_referrers_hourly
                 WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 AND ai_referral != '' GROUP BY hour_ts"
            };
            let mut stmt = conn.prepare(sql)?;
            let mut rows = stmt.query(params![site, from, to])?;
            while let Some(row) = rows.next()? {
                hours.entry(row.get(0)?).or_default().referrals = row.get(1)?;
            }
        }
        probes = conn.query_row(
            "SELECT COUNT(*) FROM raw_events WHERE site_id=?1 AND ts BETWEEN ?2 AND ?3
            AND traffic_kind='human' AND status=404 AND source='server'",
            params![site, from, to],
            |r| r.get(0),
        )?;
    } else {
        // Log-only requests, conventional bots and impersonators stay outside browser counts.
        let sql = format!(
            "SELECT ts-ts%3600, SUM(traffic_kind='human' AND status=404 AND source='server'),
        SUM(traffic_kind='human' AND event_name IS NULL {RAW_HUMAN_STATUS_SQL}),
        SUM(traffic_kind='bot' OR (traffic_kind='ai_crawler' AND COALESCE(basis,'')='impersonated'))
        FROM raw_events WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts
        AND (source IN ('server','pixel') OR traffic_kind='bot') {RAW_FILTER_SQL} GROUP BY 1"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(bindings!(false))?;
        while let Some(row) = rows.next()? {
            let hour = row.get(0)?;
            probes += row.get::<_, i64>(1)?;
            let logs: i64 = row.get(2)?;
            let bots: i64 = row.get(3)?;
            hours.entry(hour).or_default().requests = logs + bots;
            ov.bot_hits += bots;
            if filter.verified_only {
                ov.server_only_views += logs;
            }
            times
                .entry(hour)
                .or_insert(TimeseriesPoint {
                    hour_ts: hour,
                    pageviews: 0,
                    bot_hits: 0,
                    ai_crawler_hits: 0,
                })
                .bot_hits = bots;
        }
    }
    for (hour, mut slot) in hours {
        slot.hour_ts = hour;
        if filtered && slot.assistants + slot.crawlers > 0 {
            times
                .entry(hour)
                .or_insert(TimeseriesPoint {
                    hour_ts: hour,
                    pageviews: 0,
                    bot_hits: 0,
                    ai_crawler_hits: 0,
                })
                .ai_crawler_hits = slot.assistants + slot.crawlers;
        }
        info.hourly.push(slot);
    }
    report.timeseries = times.into_values().collect();
    report.audience.people = ov.pageviews;
    report.audience.junk = ov.bot_hits + probes;
    info.has_browser = filter.verified_only || ov.has_browser_data();
    info.has_server = has_server_data(conn, ov)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::apply_migrations;

    fn fixture() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        apply_migrations(&db).unwrap();
        db.execute("INSERT INTO stats_hourly(site_id,hour_ts,path,pageviews,hybrid_views,server_only_views) VALUES ('a',3600,'/guide',2,1,1)",[]).unwrap();
        for (kind, source, bot, basis, referral, status) in [
            ("human", "hybrid", None, "none", Some("ChatGPT"), 200),
            ("human", "server", None, "none", Some("Claude"), 200),
            ("human", "server", None, "none", Some("Claude"), 404),
            (
                "ai_crawler",
                "server",
                Some("ChatGPT-User"),
                "address_verified",
                None,
                200,
            ),
            ("ai_crawler", "server", Some("GPTBot"), "signed", None, 200),
            (
                "ai_crawler",
                "server",
                Some("GPTBot"),
                "declared",
                None,
                200,
            ),
            (
                "bot",
                "server",
                Some("Impersonating GPTBot"),
                "impersonated",
                None,
                404,
            ),
            ("bot", "server", Some("Googlebot"), "pattern", None, 200),
        ] {
            db.execute("INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,bytes,traffic_kind,source,bot_name,basis,ai_referral)
                VALUES ('a',3601,zeroblob(16),'/guide',?1,10,?2,?3,?4,?5,?6)",
                params![status,kind,source,bot,basis,referral]).unwrap();
        }
        db
    }

    #[test]
    fn filtered_counts_reconcile_even_with_truncated_agent_table() {
        let db = fixture();
        db.execute("INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,bytes,traffic_kind,source,bot_name,basis)
                VALUES ('a',3601,zeroblob(16),'/other',200,10,'ai_crawler','server','GPTBot','signed')",[]).unwrap();
        let r = query_site_report_auto(
            &db,
            "a",
            3600,
            7199,
            1,
            &ReportFilter {
                page: Some("/guide".into()),
                ..Default::default()
            },
            &[],
        )
        .unwrap();
        assert_eq!(
            (
                r.audience.people,
                r.audience.assistants,
                r.audience.crawlers,
                r.audience.junk
            ),
            (1, 1, 2, 3)
        );
        assert_eq!(
            (
                r.overview.ai_crawler_hits,
                r.overview.ai_referral_views,
                r.overview.server_requests()
            ),
            (3, 1, 3)
        );
        assert_eq!(r.timeseries[0].ai_crawler_hits, 3);
        assert_eq!(r.ai_crawlers.len(), 1);
        assert_eq!(r.ai_crawlers[0].evidence_label(), "Mixed");
        let i = r.readership;
        assert_eq!(
            (i.signed, i.address_verified, i.declared, i.impersonated),
            (1, 1, 1, 1)
        );
        assert_eq!(i.providers.len(), 1);
        let p = &i.providers[0];
        assert_eq!(
            (p.name.as_str(), p.assistants, p.crawlers, p.referrals),
            ("OpenAI", 1, 2, 1)
        );
        assert_eq!((i.hourly[0].requests, i.hourly[0].referrals), (3, 1));
    }

    #[test]
    fn server_index_upgrades_existing_sites_and_skips_browser_only_rows() {
        let db = fixture();
        db.execute_batch(
            "DROP INDEX idx_raw_server_ts;
            DELETE FROM schema_migrations WHERE version=18;
            INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source)
            VALUES ('js',3601,zeroblob(16),'/',200,'bot','js'),
                   ('logs',3601,zeroblob(16),'/',404,'bot','server');",
        )
        .unwrap();
        apply_migrations(&db).unwrap();
        apply_migrations(&db).unwrap();
        assert!(!recent_sources(&db, "js", 7199).unwrap().server);
        assert!(recent_sources(&db, "logs", 7199).unwrap().server);
        let plan:String = db.query_row(
            "EXPLAIN QUERY PLAN SELECT 1 FROM raw_events WHERE site_id=?1 AND ts BETWEEN ?2 AND ?3
                AND source IN ('server','hybrid')",
            params!["js",0,7199], |r| r.get(3)).unwrap();
        assert!(plan.contains("idx_raw_server_ts"), "{plan}");
    }

    #[test]
    fn quiet_day_preserves_recent_sources_without_changing_window_counts() {
        let db = fixture();
        let now = 3 * 86400;
        db.execute("INSERT INTO stats_hourly(site_id,hour_ts,path,pageviews,server_only_views) VALUES ('a',?1,'/',65,65)",[now-3600]).unwrap();
        let report =
            query_site_report_auto(&db, "a", now - 86400, now, 5, &ReportFilter::default(), &[])
                .unwrap();
        assert!(!report.readership.has_browser);
        assert_eq!(report.overview.server_only_views, 65);
        let (cards, _) = query_fleet_overview(&db, &["a".to_string()], now - 86400, now).unwrap();
        assert_eq!(
            cards[0].recent_sources,
            RecentSources {
                browser: true,
                server: true
            }
        );
        assert_eq!(
            recent_sources(&db, "other", now).unwrap(),
            RecentSources::default()
        );
        assert_eq!(
            recent_sources(&db, "a", 32 * 86400).unwrap(),
            RecentSources {
                browser: false,
                server: true
            }
        );
    }

    #[test]
    fn fleet_and_dashboard_include_server_errors_in_coverage() {
        let db = fixture();
        db.execute(
            "INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source)
            VALUES ('quiet',3601,zeroblob(16),'/missing',404,'human','server')",
            [],
        )
        .unwrap();
        let r = query_site_report_auto(&db, "quiet", 3600, 7199, 5, &ReportFilter::default(), &[])
            .unwrap();
        let (cards, _) = query_fleet_overview(&db, &["quiet".into()], 3600, 7199).unwrap();
        assert!(cards[0].has_server && r.readership.has_server);
        assert!(!r.readership.has_browser);
        assert_eq!(r.audience.junk, 1);
    }

    #[test]
    fn js_bot_does_not_imply_server_coverage() {
        let db = fixture();
        db.execute(
            "INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source)
            VALUES ('browser',3601,zeroblob(16),'/page',200,'bot','js')",
            [],
        )
        .unwrap();
        db.execute("INSERT INTO stats_bots_hourly(site_id,hour_ts,bot_name,hits) VALUES ('browser',3600,'Bot',1)",[]).unwrap();
        let r =
            query_site_report_auto(&db, "browser", 3600, 7199, 5, &ReportFilter::default(), &[])
                .unwrap();
        assert_eq!(r.overview.bot_hits, 1);
        assert!(!r.readership.has_server);
    }

    #[test]
    fn hourly_other_requests_survive_raw_retention() {
        let db = fixture();
        db.execute("INSERT INTO stats_bots_hourly(site_id,hour_ts,bot_name,hits) VALUES ('a',3600,'Googlebot',3)",[]).unwrap();
        db.execute("UPDATE stats_hourly SET verified_ai_referrals=1", [])
            .unwrap();
        db.execute("DELETE FROM raw_events", []).unwrap();
        let r =
            query_site_report_auto(&db, "a", 3600, 7199, 5, &ReportFilter::default(), &[]).unwrap();
        assert!(r.readership.partial_referrals);
        assert_eq!(r.readership.hourly[0].referrals, 1);
        assert_eq!(r.readership.hourly[0].requests, 4);
        assert_eq!(r.overview.server_requests(), 4);
    }

    #[test]
    fn referral_breakdown_excludes_error_pages_and_respects_coverage() {
        let db = fixture();
        for (verified, expected) in [(true, 1), (false, 2)] {
            let slice = query_ai_referrals_slice(&db, "a", 3600, 7200, 50, verified).unwrap();
            assert_eq!(slice.timeseries[0].value, expected);
        }
    }
}
