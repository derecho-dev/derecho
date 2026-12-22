//! Bounded, read-only comparison queries for the embedded dashboard.
use super::*;
const WEEK: i64 = 604800;

pub fn has_history(db: &Connection, site: &str, at: i64) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM stats_hourly WHERE site_id=?1 AND hour_ts<=?2)
    OR EXISTS(SELECT 1 FROM stats_ai_crawlers_hourly WHERE site_id=?1 AND hour_ts<=?2)
    OR EXISTS(SELECT 1 FROM stats_bots_hourly WHERE site_id=?1 AND hour_ts<=?2)",
        params![site, at],
        |r| r.get(0),
    )
}

/// An incomplete raw window must never become a row of artificial zeros.
pub fn retained(db: &Connection, site: &str, from: i64, to: i64) -> rusqlite::Result<bool> {
    // Pruning can split an hour. Compare the first surviving hour against
    // its rollups, without scanning the entire raw history for every chart.
    let first: Option<i64> = db.query_row(
        "SELECT MIN(ts)/3600*3600 FROM raw_events WHERE site_id=?1",
        [site],
        |r| r.get(0),
    )?;
    if first.is_some_and(|h| h < from) {
        return Ok(true);
    }
    let edge = first.unwrap_or(to + 1);
    db.query_row(&format!(
        "SELECT NOT EXISTS(SELECT 1 FROM stats_hourly WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 AND hour_ts<?4)
        AND NOT EXISTS(SELECT 1 FROM stats_ai_crawlers_hourly WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 AND hour_ts<?4)
        AND NOT EXISTS(SELECT 1 FROM stats_bots_hourly WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 AND hour_ts<?4)
        AND (?4>?3 OR (
        (SELECT COALESCE(SUM(pageviews),0) FROM stats_hourly WHERE site_id=?1 AND hour_ts=?4)
        +(SELECT COALESCE(SUM(hits),0) FROM stats_ai_crawlers_hourly WHERE site_id=?1 AND hour_ts=?4)
        +(SELECT COALESCE(SUM(hits),0) FROM stats_bots_hourly WHERE site_id=?1 AND hour_ts=?4)
        <=(SELECT COUNT(*) FROM raw_events WHERE site_id=?1 AND ts>=?4 AND ts<?4+3600
            AND (traffic_kind!='human' OR (event_name IS NULL {RAW_HUMAN_STATUS_SQL})))))"),
        params![site,from,to,edge],|r| r.get(0))
}

pub fn server_observed(db: &Connection, ov: &OverviewStats) -> rusqlite::Result<bool> {
    readership::has_server_data(db, ov)
}

#[derive(Default, Serialize, Debug, Clone)]
pub struct Bucket {
    pub views: i64,
    pub ai: i64,
    pub referrals: i64,
    pub requests: i64,
    pub assistants: i64,
    pub crawlers: i64,
    pub visitors: Option<i64>,
    pub duration: Option<i64>,
    pub bounce: Option<i64>,
}
macro_rules! filters {
    ($site:expr,$from:expr,$to:expr,$f:expr $(,$key:literal=>$value:expr)*) => {
        rusqlite::named_params!{
        ":site_id":$site,":from_ts":$from,":to_ts":$to,":page":$f.page,":referrer":$f.referrer,
        ":country":$f.country,":region":$f.region,":city":$f.city,":browser":$f.browser,":os":$f.os,
        ":device":$f.device,":utm_source":$f.utm_source,":utm_campaign":$f.utm_campaign,
        ":verified_only":$f.verified_only,$($key:$value,)*}
    }
}
/// Counts for the recent feed, independent of the active tab and page.
/// Keep these predicates aligned with recent_in_window, including custom events.
#[derive(Default)]
pub struct FeedCounts {
    pub visits: i64,
    pub requests: i64,
    pub all: i64,
}

pub fn feed_counts(
    db: &Connection,
    ov: &OverviewStats,
    filter: &ReportFilter,
) -> rusqlite::Result<FeedCounts> {
    let mut f = filter.clone();
    f.verified_only = false;
    db.query_row(
        &format!(
            "SELECT
        COUNT(*) FILTER (WHERE traffic_kind='human' AND source IN ('hybrid','js')),
        COUNT(*) FILTER (WHERE source IN ('server','pixel')), COUNT(*)
        FROM raw_events WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts {RAW_FILTER_SQL}"
        ),
        filters!(ov.site_id, ov.from_ts, ov.to_ts, f),
        |r| {
            Ok(FeedCounts {
                visits: r.get(0)?,
                requests: r.get(1)?,
                all: r.get(2)?,
            })
        },
    )
}

/// View-based dimensions for the OSS report. Session attributes and pageview
/// attributes need separate denominators, especially on multi-page visits.
#[derive(Default)]
pub struct ViewBreakdown {
    pub countries: Vec<ClientStat>,
    pub browsers: Vec<ClientStat>,
    pub systems: Vec<ClientStat>,
    pub devices: Vec<ClientStat>,
    pub direct: i64,
}

pub fn view_breakdown(
    db: &Connection,
    ov: &OverviewStats,
    f: &ReportFilter,
) -> rusqlite::Result<ViewBreakdown> {
    let dimension = |column: &str| -> rusqlite::Result<Vec<ClientStat>> {
        let mut stmt = db.prepare(&format!(
            "SELECT {column}, COUNT(*) AS n FROM raw_events
            WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts
            AND traffic_kind='human' AND event_name IS NULL AND {column} != ''
            {RAW_HUMAN_STATUS_SQL} {RAW_FILTER_SQL}
            GROUP BY {column} ORDER BY n DESC, {column} LIMIT 20"
        ))?;
        stmt.query_map(filters!(ov.site_id, ov.from_ts, ov.to_ts, f), |r| {
            Ok(ClientStat {
                name: r.get(0)?,
                hits: r.get(1)?,
            })
        })?
        .collect()
    };
    let direct = db.query_row(
        &format!(
            "SELECT COUNT(*) FROM sessions
        WHERE site_id=:site_id AND started_ts BETWEEN :from_ts AND :to_ts
        AND COALESCE(referrer_host,'')='' AND COALESCE(ai_referral,'')=''
        AND COALESCE(utm_source,'')='' AND COALESCE(utm_campaign,'')='' {SESSION_FILTER_SQL}"
        ),
        filters!(ov.site_id, ov.from_ts, ov.to_ts, f),
        |r| r.get(0),
    )?;
    Ok(ViewBreakdown {
        countries: dimension("country")?,
        browsers: dimension("browser")?,
        systems: dimension("os")?,
        devices: dimension("device")?,
        direct,
    })
}

/// Aggregate distinct visitors and session metrics in their final buckets.
/// Neither hourly distinct counts nor percentages can be added.
pub fn buckets(
    db: &Connection,
    r: &SiteReport,
    f: &ReportFilter,
    step: i64,
    raw: bool,
) -> rusqlite::Result<Vec<Bucket>> {
    let ov = &r.overview;
    let (site, from, to) = (&ov.site_id, ov.from_ts, ov.to_ts);
    if step < 3600 || to < from || (to - from) / step > 8760 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let index = |ts: i64| ((ts - from) / step) as usize;
    let mut out = vec![Bucket::default(); index(to) + 1];
    for p in &r.timeseries {
        let b = &mut out[index(p.hour_ts)];
        b.views += p.pageviews;
        b.ai += p.ai_crawler_hits;
    }
    for p in &r.readership.hourly {
        let b = &mut out[index(p.hour_ts)];
        b.referrals += p.referrals;
        b.requests += p.requests;
        b.assistants += p.assistants;
        b.crawlers += p.crawlers;
    }
    if !raw || !f.verified_only {
        return Ok(out);
    }
    for b in &mut out {
        b.visitors = Some(0);
    }
    let mut stmt=db.prepare(&format!("SELECT (ts-:from_ts)/:step, COUNT(DISTINCT visitor_hash)
        FROM raw_events WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts
        AND traffic_kind='human' AND event_name IS NULL {RAW_HUMAN_STATUS_SQL} {RAW_FILTER_SQL} GROUP BY 1"))?;
    let mut rows = stmt.query(filters!(site,from,to,f,":step"=>step))?;
    while let Some(row) = rows.next()? {
        out[row.get::<_, usize>(0)?].visitors = Some(row.get(1)?);
    }
    let mut stmt = db.prepare(&format!(
        "SELECT (started_ts-:from_ts)/:step,
        ROUND(AVG(eff_pv=1)*100), ROUND(AVG(last_ts-started_ts))
        FROM ({}) WHERE eff_pv>0 GROUP BY 1",
        session_rows_sql()
    ))?;
    let mut rows = stmt.query(filters!(site,from,to,f,":step"=>step))?;
    while let Some(row) = rows.next()? {
        let b = &mut out[row.get::<_, usize>(0)?];
        b.bounce = Some(row.get::<_, f64>(1)? as i64);
        b.duration = Some(row.get::<_, f64>(2)? as i64);
    }
    Ok(out)
}

pub type WeeklyBands = BTreeMap<&'static str, Vec<Option<[i64; 2]>>>;

/// Compute the middle half of matching weekday slots for each possible stack.
/// Sum within each week first: independently computed quartiles are not additive.
pub fn weekly_bands(
    db: &Connection,
    site: &str,
    from: i64,
    to: i64,
    step: i64,
) -> rusqlite::Result<WeeklyBands> {
    let mut bands = WeeklyBands::new();
    if step < 3600 || WEEK % step != 0 || to < from || to - from >= 366 * 86400 {
        return Ok(bands);
    }
    let start = from - 8 * WEEK;
    let mut history = BTreeMap::new();
    let mut stmt = db.prepare(
        "SELECT slot, SUM(views), SUM(referrals), SUM(ai) FROM (
          SELECT (hour_ts-?2)/?3 AS slot, SUM(hybrid_views+js_only_views) AS views,
                 SUM(verified_ai_referrals) AS referrals, NULL AS ai
          FROM stats_hourly WHERE site_id=?1 AND hour_ts>=?2 AND hour_ts<?4 GROUP BY 1
          UNION ALL
          SELECT (hour_ts-?2)/?3, NULL, NULL, SUM(signed_hits+address_verified_hits+declared_hits)
          FROM stats_ai_crawlers_hourly WHERE site_id=?1 AND hour_ts>=?2 AND hour_ts<?4 GROUP BY 1
        ) GROUP BY slot",
    )?;
    let mut rows = stmt.query(params![site, start, step, from])?;
    while let Some(row) = rows.next()? {
        let views: Option<i64> = row.get(1)?;
        let referrals = views
            .zip(row.get::<_, Option<i64>>(2)?)
            .map(|(v, r)| r.min(v));
        let other = views.zip(referrals).map(|(v, r)| v - r);
        history.insert(row.get::<_, i64>(0)?, [other, referrals, row.get(3)?]);
    }
    let period = WEEK / step;
    let buckets = (to - from) / step + 1;
    // Keys follow chart stack order. Unseen weeks are not zero samples.
    for (mask, key) in [
        "other",
        "referrals",
        "other+referrals",
        "ai",
        "other+ai",
        "referrals+ai",
        "other+referrals+ai",
    ]
    .iter()
    .enumerate()
    {
        let mut band = Vec::new();
        for i in 0..buckets.min(period) {
            let mut values: Vec<i64> = (0..8)
                .filter_map(|w| history.get(&(i + w * period)))
                .filter_map(|parts| {
                    parts
                        .iter()
                        .enumerate()
                        .filter(|(idx, _)| (mask + 1) & (1 << idx) != 0)
                        .map(|(_, v)| *v)
                        .sum::<Option<i64>>()
                })
                .collect();
            values.sort_unstable();
            let n = values.len();
            band.push(
                (values.iter().filter(|&&x| x > 0).count() >= 4)
                    .then(|| [values[n / 4], values[n - 1 - n / 4]]),
            );
        }
        if band.iter().any(Option::is_some) {
            for i in period..buckets {
                band.push(band[(i % period) as usize]);
            }
            if buckets * step > to - from + 1 {
                band[buckets as usize - 1] = None;
            }
            bands.insert(*key, band);
        }
    }
    Ok(bands)
}

pub fn weekly_band(
    db: &Connection,
    site: &str,
    from: i64,
    to: i64,
    step: i64,
) -> rusqlite::Result<Vec<Option<[i64; 2]>>> {
    if step < 3600 || WEEK % step != 0 || to < from || to - from >= 366 * 86400 {
        return Ok(vec![]);
    }
    Ok(weekly_bands(db, site, from, to, step)?
        .remove("other+referrals")
        .unwrap_or_else(|| vec![None; ((to - from) / step + 1) as usize]))
}

#[derive(Debug)]
pub struct Movement {
    pub label: String,
    pub detail: String,
    pub current: i64,
    pub previous: Option<i64>,
    pub hybrid: i64,
    pub browser: i64,
    pub logs: i64,
}
pub enum Dimension {
    Pages,
    Referrers,
    Campaigns,
}
/// Rank after grouping both periods, so declines to zero and movers outside
/// today's leaders are discoverable. Return at most two sets of 25 rows.
pub fn movements(
    db: &Connection,
    ov: &OverviewStats,
    f: &ReportFilter,
    dim: Dimension,
    compare: bool,
) -> rusqlite::Result<Vec<Movement>> {
    let (site, split, to) = (&ov.site_id, ov.from_ts, ov.to_ts);
    let from = if compare {
        split - (to - split + 1).max(86400)
    } else {
        split
    };
    let raw = f.has_drilldown() || (f.verified_only && matches!(dim, Dimension::Referrers));
    let input=match dim{
        Dimension::Pages if raw=>format!("SELECT path,'','',ts,1,source='hybrid',source='js',source IN ('server','pixel')
            FROM raw_events WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts AND traffic_kind='human'
            AND event_name IS NULL {RAW_HUMAN_STATUS_SQL} {RAW_FILTER_SQL}"),
        Dimension::Pages if f.verified_only=>"SELECT path,'','',hour_ts,hybrid_views+js_only_views,hybrid_views,js_only_views,0 FROM stats_hourly
            WHERE site_id=:site_id AND hour_ts BETWEEN :from_ts AND :to_ts".into(),
        Dimension::Pages=>"SELECT path,'','',hour_ts,pageviews,hybrid_views,js_only_views,server_only_views FROM stats_hourly
            WHERE site_id=:site_id AND hour_ts BETWEEN :from_ts AND :to_ts".into(),
        Dimension::Referrers if raw=>format!("SELECT COALESCE(referrer_host,'(direct)'),COALESCE(ai_referral,''),'',started_ts,1,0,0,0
            FROM sessions WHERE site_id=:site_id AND started_ts BETWEEN :from_ts AND :to_ts
            AND (referrer_host IS NOT NULL OR ai_referral IS NOT NULL) {SESSION_FILTER_SQL}"),
        Dimension::Referrers=>"SELECT referrer_host,ai_referral,'',hour_ts,hits,0,0,0 FROM stats_referrers_hourly
            WHERE site_id=:site_id AND hour_ts BETWEEN :from_ts AND :to_ts".into(),
        Dimension::Campaigns if raw=>format!("SELECT COALESCE(utm_source,''),COALESCE(utm_medium,''),COALESCE(utm_campaign,''),ts,1,0,0,0
            FROM raw_events WHERE site_id=:site_id AND ts BETWEEN :from_ts AND :to_ts AND traffic_kind='human'
            AND (utm_source IS NOT NULL OR utm_medium IS NOT NULL OR utm_campaign IS NOT NULL)
            AND event_name IS NULL {RAW_HUMAN_STATUS_SQL} {RAW_FILTER_SQL}"),
        Dimension::Campaigns=>"SELECT utm_source,utm_medium,utm_campaign,hour_ts,hits,0,0,0 FROM stats_campaigns_hourly
            WHERE site_id=:site_id AND hour_ts BETWEEN :from_ts AND :to_ts".into(),
    };
    let mut stmt = db.prepare(&format!(
        "WITH data(a,b,c,t,n,h,j,l) AS ({input}), totals AS (
        SELECT a,b,c,SUM((t>=:split)*n) AS cur,SUM((t<:split)*n) AS prev,
        SUM((t>=:split)*h),SUM((t>=:split)*j),SUM((t>=:split)*l)
        FROM data WHERE t>=:split OR t<:split-MAX(0,86400-(:to_ts-:split+1)) GROUP BY a,b,c), ranked AS (
        SELECT *,ROW_NUMBER() OVER (ORDER BY cur DESC,a,b,c) AS volume,
        ROW_NUMBER() OVER (ORDER BY ABS(cur-prev) DESC,a,b,c) AS movement FROM totals)
        SELECT * FROM ranked WHERE (volume<=25 OR movement<=25) AND cur+prev>0 ORDER BY volume"
    ))?;
    let mut rows = if raw {
        stmt.query(filters!(site,from,to,f,":split"=>split))?
    } else {
        stmt.query(
            rusqlite::named_params! {":site_id":site,":from_ts":from,":to_ts":to,":split":split},
        )?
    };
    let mut out = vec![];
    while let Some(row) = rows.next()? {
        let (mut label, mut detail) = (row.get(0)?, row.get(1)?);
        if matches!(dim, Dimension::Campaigns) {
            label = CampaignStat {
                utm_source: label,
                utm_medium: detail,
                utm_campaign: row.get(2)?,
                hits: 0,
            }
            .format_label();
            detail = String::new();
        }
        out.push(Movement {
            label,
            detail,
            current: row.get(3)?,
            previous: compare.then_some(row.get(4)?),
            hybrid: row.get(5)?,
            browser: row.get(6)?,
            logs: row.get(7)?,
        });
    }
    Ok(out)
}

/// Use the overview already computed by the report. Fetch just the previous
/// series and verification counts instead of all the secondary reports again.
pub fn previous_report(
    db: &Connection,
    current: &SiteReport,
    f: &ReportFilter,
    from: i64,
    to: i64,
) -> rusqlite::Result<SiteReport> {
    let site = &current.overview.site_id;
    if f.has_drilldown() {
        return query_site_report_filtered(db, site, from, to, 1, f);
    }
    let overview = match &current.previous {
        Some(p)
            if p.from_ts == from
                && p.to_ts == to
                && f.verified_only == current.readership.has_browser =>
        {
            p.clone()
        }
        _ if f.verified_only => query_verified_overview_rollup(db, site, from, to)?,
        _ => query_overview(db, site, from, to)?,
    };
    let timeseries = if f.verified_only {
        query_verified_timeseries_rollup(db, site, from, to)?
    } else {
        query_timeseries(db, site, from, to)?
    };
    let mut report = SiteReport {
        overview,
        timeseries,
        sessions: query_session_stats(db, site, from, to, 0, f)?,
        ..Default::default()
    };
    readership::populate(db, &mut report, f, 1)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        crate::storage::migrations::apply_migrations(&conn).unwrap();
        conn
    }
    fn insert(db: &Connection, h: i64, path: &str, n: i64) {
        db.execute("INSERT INTO stats_hourly(site_id,hour_ts,path,pageviews,hybrid_views) VALUES('test',?1,?2,?3,?3)",params![h,path,n]).unwrap();
    }
    #[test]
    fn retained_rollups_outlive_partial_raw_hours() {
        let db = db();
        insert(&db, 3600, "/old", 4);
        db.execute("INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source) VALUES('test',6001,zeroblob(16),'/old',200,'human','hybrid')",[]).unwrap();
        assert!(!retained(&db, "test", 3600, 7199).unwrap());
        db.execute(
            "INSERT INTO stats_bots_hourly(site_id,hour_ts,bot_name,hits) VALUES('test',0,'Bot',2)",
            [],
        )
        .unwrap();
        assert!(!retained(&db, "test", 0, 3599).unwrap());
        let ov = OverviewStats {
            site_id: "test".into(),
            from_ts: 3600,
            to_ts: 7199,
            ..Default::default()
        };
        let f = ReportFilter {
            verified_only: true,
            ..Default::default()
        };
        assert_eq!(
            movements(&db, &ov, &f, Dimension::Pages, false).unwrap()[0].current,
            4
        );
    }
    #[test]
    fn weekday_band_needs_independent_history_and_never_sees_current_period() {
        let db = db();
        let start = 10 * WEEK;
        for i in 1..=3 {
            insert(&db, start - i * WEEK, "/", i);
        }
        insert(&db, start, "/", 900);
        insert(&db, start - 86400, "/", 500);
        let band = || weekly_band(&db, "test", start, start + WEEK + 3599, 3600).unwrap();
        assert_eq!(band()[0], None);
        insert(&db, start - 4 * WEEK, "/", 4);
        assert_eq!(band()[0], Some([2, 3]));
        assert_eq!(band()[1], None);
        assert_eq!(band()[168], Some([2, 3]));
        assert_eq!(
            weekly_band(&db, "test", start, start + 2700, 3600).unwrap(),
            vec![None]
        );
    }
    #[test]
    fn chart_bands_require_rows_for_each_selected_source() {
        let db = db();
        let start = 10 * WEEK;
        for i in 1..=4 {
            insert(&db, start - i * WEEK, "/", 90 + i * 10);
            db.execute("INSERT INTO stats_ai_crawlers_hourly(site_id,hour_ts,bot_name,status_class,declared_hits) VALUES('test',?1,'bot',2,10)",params![start-(i+4)*WEEK]).unwrap();
        }
        let b = weekly_bands(&db, "test", start, start + 3599, 3600).unwrap();
        assert_eq!(b["other+referrals"][0], Some([110, 120]));
        assert_eq!(b["ai"][0], Some([10, 10]));
        assert!(!b.contains_key("other+referrals+ai"));
    }

    #[test]
    fn chart_bands_sum_each_week_before_ranking_and_exclude_impersonations() {
        let db = db();
        let start = 10 * WEEK;
        for i in 1..=4 {
            let h = start - i * WEEK;
            insert(&db, h, "/", i * 10);
            db.execute(
                "UPDATE stats_hourly SET verified_ai_referrals=?1 WHERE hour_ts=?2",
                params![i, h],
            )
            .unwrap();
            db.execute("INSERT INTO stats_ai_crawlers_hourly(site_id,hour_ts,bot_name,status_class,declared_hits,impersonated_hits) VALUES('test',?1,'bot',2,?2,99)",params![h,50-i*10]).unwrap();
        }
        let b = weekly_bands(&db, "test", start, start + 3599, 3600).unwrap();
        assert_eq!(b["other+referrals+ai"][0], Some([50, 50]));
        assert_eq!(b["other+referrals"][0], Some([20, 30]));
        assert_eq!(b["ai"][0], Some([20, 30]));
        assert_eq!(b["other"][0], Some([18, 27]));
        assert_eq!(b["referrals+ai"][0], Some([23, 32]));
    }

    #[test]
    fn ranking_includes_losses_outside_top_list_and_no_invented_prior() {
        let db = db();
        insert(&db, 3600, "/gone", 600);
        insert(&db, 7200, "/gap", 999);
        for n in 1..=50 {
            insert(&db, 90000, &format!("/{n}"), n);
        }
        let ov = OverviewStats {
            site_id: "test".into(),
            from_ts: 90000,
            to_ts: 93599,
            ..Default::default()
        };
        let rank = |compare| {
            movements(
                &db,
                &ov,
                &ReportFilter::default(),
                Dimension::Pages,
                compare,
            )
            .unwrap()
        };
        let rows = rank(true);
        assert!(rows.len() <= 50);
        assert!(!rows.iter().any(|r| r.label == "/gap"));
        assert_eq!(rows[0].current, 50);
        let page = rows.iter().find(|m| m.label == "/gone").unwrap();
        assert_eq!((page.current, page.previous), (0, Some(600)));
        assert!(
            rank(false)
                .iter()
                .all(|m| m.previous.is_none() && m.current > 0)
        );
        assert!(!retained(&db, "test", 3600, 10799).unwrap());
        assert!(!has_history(&db, "test", 3599).unwrap());
    }
    #[test]
    fn feed_totals_match_each_tab_and_dimensions_only_include_views() {
        let db = db();
        let ov = OverviewStats {
            site_id: "test".into(),
            from_ts: 1,
            to_ts: 60,
            ..Default::default()
        };
        for (kind, source, path, event) in [
            ("human", "hybrid", "/", None),
            ("human", "js", "/", None),
            ("human", "js", "/", Some("signup")),
            ("human", "server", "/", None),
            ("bot", "js", "/", None),
            ("ai_crawler", "server", "/", None),
            ("human", "js", "/other", None),
        ] {
            db.execute("INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source,event_name,browser,country)
                VALUES('test',10,zeroblob(16),?1,200,?2,?3,?4,'Safari','US')",params![path,kind,source,event]).unwrap();
        }
        let f = ReportFilter {
            page: Some("/".into()),
            verified_only: true,
            ..Default::default()
        };
        let c = feed_counts(&db, &ov, &f).unwrap();
        assert_eq!((c.visits, c.requests, c.all), (3, 2, 6));
        for (tab, count) in [
            (Some("visits"), c.visits),
            (Some("requests"), c.requests),
            (None, c.all),
        ] {
            assert_eq!(
                recent_in_window(&db, "test", tab, 10, 0, 1..=60, &f)
                    .unwrap()
                    .len() as i64,
                count
            );
        }
        let dimensions = view_breakdown(&db, &ov, &f).unwrap();
        assert_eq!(dimensions.browsers[0].hits, 2);
        assert_eq!(dimensions.countries[0].hits, 2);
    }

    #[test]
    fn request_evidence_tracks_scope_and_visitors_are_distinct_per_final_bucket() {
        let db = db();
        for (ts, path) in [
            (3599, "/a"),
            (3600, "/a"),
            (7200, "/a"),
            (7201, "/b"),
            (10800, "/a"),
        ] {
            db.execute("INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source,address_check) VALUES('test',?1,zeroblob(16),?2,200,'human','hybrid','unknown')",params![ts,path]).unwrap();
        }
        let f = ReportFilter {
            page: Some("/a".into()),
            verified_only: true,
            ..Default::default()
        };
        db.execute(
            "UPDATE raw_events SET utm_campaign='beta' WHERE ts>=3600",
            [],
        )
        .unwrap();
        let clock = query_calendar_report(&db, "test", 3600, 7200, 5, &f, &[]).unwrap();
        assert_eq!(clock.overview.from_ts, 3600);
        assert_eq!(clock.overview.pageviews, 2);
        let campaigns = movements(
            &db,
            &OverviewStats {
                site_id: "test".into(),
                from_ts: 3600,
                to_ts: 10799,
                ..Default::default()
            },
            &f,
            Dimension::Campaigns,
            false,
        )
        .unwrap();
        assert_eq!(campaigns[0].current, 2);
        let recent = recent_in_window(&db, "test", None, 10, 0, 3600..=10799, &f).unwrap();
        assert_eq!(recent.len(), 2);
        assert_eq!(recent[0].ts, 7200);
        assert_eq!(recent[0].address_check.as_deref(), Some("unknown"));
        let report = query_site_report_filtered(&db, "test", 3600, 10799, 5, &f).unwrap();
        let data = buckets(&db, &report, &f, 7200, true).unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(
            (data[0].views, data[0].visitors, data[0].duration),
            (2, Some(1), None)
        );
        assert_eq!(
            buckets(&db, &report, &f, 7200, false).unwrap()[0].visitors,
            None
        );
    }
}
