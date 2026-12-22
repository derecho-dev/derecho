mod readership;
pub mod trends;
use crate::agents::{AgentRole, role_for_agent};
use crate::config::GoalConfig;
use crate::hash::utc_day;
use crate::wire::ClassificationBasis;
pub use readership::*;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OverviewStats {
    pub site_id: String,
    pub from_ts: i64,
    pub to_ts: i64,
    pub pageviews: i64,
    pub unique_visitors: i64,
    pub hybrid_views: i64,
    pub js_only_views: i64,
    pub server_only_views: i64,
    pub ai_referral_views: i64,
    pub ai_crawler_hits: i64,
    pub bot_hits: i64,
}

impl OverviewStats {
    /// Browser-confirmed pageviews (`hybrid` + `js`).
    pub fn verified_pageviews(&self) -> i64 {
        self.hybrid_views + self.js_only_views
    }

    /// Server-log-only requests without a browser JS beacon (`unverified` + `automated`).
    pub fn server_requests(&self) -> i64 {
        self.server_only_views + self.bot_hits
    }

    /// True if this site has received browser-verified (`d.js`) traffic in the window.
    pub fn has_browser_data(&self) -> bool {
        self.verified_pageviews() > 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeseriesPoint {
    pub hour_ts: i64,
    pub pageviews: i64,
    pub ai_crawler_hits: i64,
    pub bot_hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopPage {
    pub path: String,
    pub pageviews: i64,
    pub hybrid_views: i64,
    pub server_only_views: i64,
    pub js_only_views: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopReferrer {
    pub referrer_host: String,
    pub ai_referral: Option<String>,
    pub hits: i64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct AiCrawlerStat {
    pub bot_name: String,
    #[serde(default)]
    pub role: AgentRole,
    #[serde(default)]
    pub basis: ClassificationBasis,
    /// Valid AI hits (`signed_hits + address_verified_hits + declared_hits`); excludes impersonated hits.
    pub hits: i64,
    pub bytes: i64,
    pub status_2xx: i64,
    pub status_4xx: i64,
    pub status_5xx: i64,
    pub verified_hits: i64,
    pub spoofed_hits: i64,
    #[serde(default)]
    pub signed_hits: i64,
    #[serde(default)]
    pub address_verified_hits: i64,
    #[serde(default)]
    pub declared_hits: i64,
    #[serde(default)]
    pub impersonated_hits: i64,
}

impl AiCrawlerStat {
    /// Total hits to display in the AI agents table (valid hits, or impersonated hits if only impersonated).
    pub fn display_hits(&self) -> &i64 {
        if self.hits > 0 {
            &self.hits
        } else {
            &self.impersonated_hits
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopEvent {
    pub event_name: String,
    pub hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoStat {
    pub country: String,
    pub hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStatus {
    pub agent_id: String,
    pub last_seen_ts: i64,
    pub version: String,
    pub spool_depth: i64,
    #[serde(default)]
    pub last_delivery_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<crate::delivery::Health>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_received_ts: Option<i64>,
    pub events_total: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoLocationStat {
    pub country: String,
    pub region: String,
    pub city: String,
    pub hits: i64,
}

impl GeoLocationStat {
    pub fn format_label(&self) -> String {
        let region = if self.region == self.city {
            ""
        } else {
            self.region.as_str()
        };
        match (self.city.is_empty(), region.is_empty()) {
            (false, false) => format!("{}, {} · {}", self.city, region, self.country),
            (false, true) => format!("{} · {}", self.city, self.country),
            (true, false) => format!("{} · {}", region, self.country),
            (true, true) => self.country.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientStat {
    pub name: String,
    pub hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentEvent {
    pub ts: i64,
    pub path: String,
    pub status: i64,
    pub bytes: i64,
    pub referrer_host: Option<String>,
    pub traffic_kind: String,
    pub bot_name: Option<String>,
    pub ai_referral: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub device: Option<String>,
    pub source: String,
    pub event_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<ClassificationBasis>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub signature_reason: Option<String>,
    #[serde(default)]
    pub address_check: Option<String>,
}

impl RecentEvent {
    pub fn basis_label(&self) -> String {
        let basis = self
            .basis
            .map(ClassificationBasis::display_label)
            .unwrap_or("—");
        let status = match self.signature.as_deref() {
            Some("invalid") => "Signature failed",
            Some("unverified") => "Signature unchecked",
            _ => return basis.to_owned(),
        };
        if matches!(
            self.basis,
            None | Some(ClassificationBasis::None | ClassificationBasis::UnverifiedSignature)
        ) {
            status.to_owned()
        } else {
            format!("{basis} · {status}")
        }
    }

    pub fn format_location(&self) -> String {
        let Some(ref cc) = self.country else {
            return "—".to_string();
        };
        let city = self.city.as_deref().unwrap_or("");
        let region = self
            .region
            .as_deref()
            .filter(|r| !r.is_empty() && *r != city)
            .unwrap_or("");
        match (city.is_empty(), region.is_empty()) {
            (false, false) => format!("{city}, {region} ({cc})"),
            (false, true) => format!("{city} ({cc})"),
            (true, false) => format!("{region} ({cc})"),
            (true, true) => cc.clone(),
        }
    }

    pub fn location_label(&self) -> Option<String> {
        let city = self.city.as_deref().unwrap_or("");
        let region = self
            .region
            .as_deref()
            .filter(|r| !r.is_empty() && *r != city)
            .unwrap_or("");
        let country = self.country.as_deref().unwrap_or("");
        let parts: Vec<&str> = [city, region, country]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(", "))
        }
    }

    pub fn format_client(&self) -> String {
        if self.traffic_kind != "human" {
            return self
                .bot_name
                .clone()
                .unwrap_or_else(|| self.traffic_kind.clone());
        }
        let mut parts: Vec<&str> = Vec::new();
        if let Some(ref b) = self.browser
            && !b.is_empty()
        {
            parts.push(b);
        }
        if let Some(ref o) = self.os
            && !o.is_empty()
        {
            parts.push(o);
        }
        if let Some(ref d) = self.device
            && (d == "mobile" || d == "tablet")
        {
            parts.push(d);
        }
        if parts.is_empty() {
            "human".to_string()
        } else {
            parts.join(" · ")
        }
    }

    pub fn source_label(&self) -> &'static str {
        match self.source.as_str() {
            "hybrid" => "Browser + log",
            "js" => "Browser",
            "pixel" => "Pixel",
            _ => "Log",
        }
    }

    pub fn source_tooltip(&self) -> &'static str {
        match self.source.as_str() {
            "hybrid" => "Confirmed by both server log and browser script",
            "js" => "Captured by browser script",
            "pixel" => "Captured by image pixel fallback",
            _ => "Server access log only (no browser script beacon)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteSummary {
    pub site_id: String,
    pub pageviews: i64,
    pub unique_visitors: i64,
    pub ai_referral_views: i64,
    pub ai_crawler_hits: i64,
    pub bot_hits: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CampaignStat {
    pub utm_source: String,
    pub utm_medium: String,
    pub utm_campaign: String,
    pub hits: i64,
}

impl CampaignStat {
    pub fn format_label(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if !self.utm_source.is_empty() {
            parts.push(&self.utm_source);
        }
        if !self.utm_medium.is_empty() {
            parts.push(&self.utm_medium);
        }
        if !self.utm_campaign.is_empty() {
            parts.push(&self.utm_campaign);
        }
        if parts.is_empty() {
            "(none)".to_string()
        } else {
            parts.join(" / ")
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionStats {
    pub visits: i64,
    pub bounces: i64,
    pub bounce_rate_pct: i64,
    #[serde(default)]
    pub avg_duration_secs: i64,
    #[serde(default)]
    pub pages_per_visit: f64,
    pub entry_pages: Vec<ClientStat>,
    #[serde(default)]
    pub exit_pages: Vec<ClientStat>,
}

impl SessionStats {
    pub fn format_duration(&self) -> String {
        let s = self.avg_duration_secs.max(0);
        if s < 60 {
            format!("{s}s")
        } else {
            format!("{}m {}s", s / 60, s % 60)
        }
    }

    pub fn format_pages_per_visit(&self) -> String {
        format!("{:.1}", self.pages_per_visit)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportFilter {
    pub page: Option<String>,
    pub referrer: Option<String>,
    pub country: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    pub city: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub device: Option<String>,
    #[serde(default)]
    pub utm_source: Option<String>,
    #[serde(default)]
    pub utm_campaign: Option<String>,
    #[serde(default)]
    pub verified_only: bool,
}

impl ReportFilter {
    pub fn is_empty(&self) -> bool {
        !self.has_drilldown() && !self.verified_only
    }

    pub fn has_drilldown(&self) -> bool {
        self.page.is_some()
            || self.referrer.is_some()
            || self.country.is_some()
            || self.region.is_some()
            || self.city.is_some()
            || self.browser.is_some()
            || self.os.is_some()
            || self.device.is_some()
            || self.utm_source.is_some()
            || self.utm_campaign.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalStat {
    pub name: String,
    pub kind: String,
    pub target: String,
    pub conversions: i64,
    pub unique_visitors: i64,
    pub conversion_rate_pct: f64,
}

impl GoalStat {
    pub fn format_rate(&self) -> String {
        format!("{:.1}%", self.conversion_rate_pct)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AudienceSplit {
    pub people: i64,
    pub assistants: i64,
    pub crawlers: i64,
    pub junk: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeFinding {
    pub direction: String,
    pub audience: String,
    pub headline: String,
    pub detail: String,
    #[serde(default)]
    pub filter_key: Option<String>,
    #[serde(default)]
    pub filter_val: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Annotation {
    pub id: i64,
    pub ts: i64,
    pub label: String,
    pub kind: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunnelStepConfig {
    pub label: String,
    pub kind: String,
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunnelConfig {
    pub name: String,
    pub steps: Vec<FunnelStepConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunnelStepStat {
    pub label: String,
    pub kind: String,
    pub target: String,
    pub visitors: i64,
    pub conversion_rate_pct: f64,
    pub dropoff_pct: f64,
}

impl FunnelStepStat {
    pub fn format_rate(&self) -> String {
        format!("{:.1}%", self.conversion_rate_pct)
    }

    pub fn format_dropoff(&self) -> String {
        format!("{:.1}%", self.dropoff_pct)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunnelStat {
    pub name: String,
    pub steps: Vec<FunnelStepStat>,
    pub overall_conversion_pct: f64,
}

impl FunnelStat {
    pub fn format_overall_rate(&self) -> String {
        format!("{:.1}%", self.overall_conversion_pct)
    }
}

/// Returns true when an AI bot name represents an interactive user-triggered assistant
/// fetching a page on behalf of a person (distinct from background training/indexing crawlers).
/// Backed by the active agent catalog.
pub fn is_user_assistant_bot(bot_name: &str) -> bool {
    role_for_agent(bot_name).is_assistant()
}

/// Site-wide counts over retained raw events only. Signatures may accompany
/// ordinary bots, and can overlap an address check.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct EvidenceCounts {
    pub claims: i64,
    pub checked: i64,
    pub legacy: i64,
    pub signed: i64,
    pub invalid: i64,
    pub unverified: i64,
}

fn query_evidence(
    conn: &Connection,
    site: &str,
    from: i64,
    to: i64,
) -> rusqlite::Result<EvidenceCounts> {
    conn.query_row(
        "SELECT
        COUNT(*) FILTER (WHERE (traffic_kind='ai_crawler' AND basis IS NOT NULL) OR basis='impersonated'),
        COUNT(*) FILTER (WHERE (traffic_kind='ai_crawler' OR basis='impersonated') AND basis IS NOT NULL AND address_check IN ('in_range','out_of_range')),
        COUNT(*) FILTER (WHERE traffic_kind='ai_crawler' AND basis IS NULL),
        COUNT(*) FILTER (WHERE signature='verified'),
        COUNT(*) FILTER (WHERE signature='invalid'),
        COUNT(*) FILTER (WHERE signature='unverified')
        FROM raw_events WHERE site_id=?1 AND ts>=?2 AND ts<=?3
          AND (traffic_kind='ai_crawler' OR basis='impersonated' OR signature IS NOT NULL)",
        params![site, from, to],
        |r| Ok(EvidenceCounts {
            claims: r.get(0)?,
            checked: r.get(1)?,
            legacy: r.get(2)?,
            signed: r.get(3)?,
            invalid: r.get(4)?,
            unverified: r.get(5)?,
        }),
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SiteReport {
    #[serde(default)]
    pub evidence: Option<EvidenceCounts>,
    pub overview: OverviewStats,
    #[serde(default)]
    pub previous: Option<OverviewStats>,
    #[serde(default)]
    pub live_visitors: i64,
    #[serde(default)]
    pub sessions: SessionStats,
    pub timeseries: Vec<TimeseriesPoint>,
    pub top_pages: Vec<TopPage>,
    #[serde(default)]
    pub error_pages: Vec<TopPage>,
    pub top_referrers: Vec<TopReferrer>,
    pub ai_crawlers: Vec<AiCrawlerStat>,
    pub top_events: Vec<TopEvent>,
    pub geo: Vec<GeoStat>,
    #[serde(default)]
    pub geo_locations: Vec<GeoLocationStat>,
    #[serde(default)]
    pub browsers: Vec<ClientStat>,
    #[serde(default)]
    pub operating_systems: Vec<ClientStat>,
    #[serde(default)]
    pub devices: Vec<ClientStat>,
    #[serde(default)]
    pub campaigns: Vec<CampaignStat>,
    #[serde(default)]
    pub goals: Vec<GoalStat>,
    #[serde(default)]
    pub audience: AudienceSplit,
    #[serde(default)]
    pub readership: Readership,
    #[serde(default)]
    pub changes: Vec<ChangeFinding>,
    #[serde(default)]
    pub annotations: Vec<Annotation>,
    #[serde(default)]
    pub funnels: Vec<FunnelStat>,
    pub agents: Vec<AgentStatus>,
}

pub fn query_overview(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<OverviewStats> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);
    let from_day = utc_day(from_ts);
    let to_day = utc_day(to_ts);

    let (pageviews, hybrid_views, js_only_views, server_only_views): (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT
                COALESCE(SUM(pageviews), 0),
                COALESCE(SUM(hybrid_views), 0),
                COALESCE(SUM(js_only_views), 0),
                COALESCE(SUM(server_only_views), 0)
             FROM stats_hourly
             WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
            params![site_id, from_hour, to_hour],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;

    // Inside raw_events retention, compute exact unique visitors over [from_hour, to_ts] so a
    // 24h window crossing UTC midnight doesn't pull in an extra partial day from `daily_visitors`.
    // Fall back to `daily_visitors` only when pruned rollup rows exist before `min_raw_ts`.
    let min_raw_ts: Option<i64> = conn.query_row(
        "SELECT MIN(ts) FROM raw_events WHERE site_id = ?1",
        params![site_id],
        |r| r.get(0),
    )?;
    let has_pruned_rollups = match min_raw_ts {
        Some(m) if from_hour < m => {
            let m_hour = m - m.rem_euclid(3600);
            let older_rollups: i64 = conn.query_row(
                "SELECT COALESCE(SUM(pageviews), 0) FROM stats_hourly
                 WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts < ?3",
                params![site_id, from_hour, m_hour],
                |r| r.get(0),
            )?;
            older_rollups > 0
        }
        None => pageviews > 0,
        _ => false,
    };
    let unique_visitors: i64 = if !has_pruned_rollups {
        conn.query_row(
            "SELECT COUNT(DISTINCT visitor_hash)
             FROM raw_events
             WHERE site_id = ?1
               AND traffic_kind = 'human'
               AND event_name IS NULL
               AND status < 500
               AND NOT (status >= 300 AND status != 304 AND source IN ('server', 'pixel'))
               AND ts >= ?2 AND ts <= ?3",
            params![site_id, from_hour, to_ts],
            |r| r.get(0),
        )?
    } else {
        conn.query_row(
            "SELECT COUNT(DISTINCT visitor_hash)
             FROM daily_visitors
             WHERE site_id = ?1 AND day >= ?2 AND day <= ?3",
            params![site_id, from_day, to_day],
            |r| r.get(0),
        )?
    };

    let ai_referral_views: i64 = conn.query_row(
        "SELECT COALESCE(SUM(hits), 0)
         FROM stats_referrers_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3 AND ai_referral != ''",
        params![site_id, from_hour, to_hour],
        |r| r.get(0),
    )?;

    let (ai_crawler_hits, impersonated_hits): (i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(signed_hits + address_verified_hits + declared_hits), 0),
            COALESCE(SUM(impersonated_hits), 0)
         FROM stats_ai_crawlers_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
        params![site_id, from_hour, to_hour],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let regular_bot_hits: i64 = conn.query_row(
        "SELECT COALESCE(SUM(hits), 0)
         FROM stats_bots_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
        params![site_id, from_hour, to_hour],
        |r| r.get(0),
    )?;
    let bot_hits = regular_bot_hits + impersonated_hits;

    Ok(OverviewStats {
        site_id: site_id.to_string(),
        from_ts,
        to_ts,
        pageviews,
        unique_visitors,
        hybrid_views,
        js_only_views,
        server_only_views,
        ai_referral_views,
        ai_crawler_hits,
        bot_hits,
    })
}

pub fn query_timeseries(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<Vec<TimeseriesPoint>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);

    let mut map: BTreeMap<i64, TimeseriesPoint> = BTreeMap::new();

    let mut stmt = conn.prepare(
        "SELECT hour_ts, SUM(pageviews)
         FROM stats_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY hour_ts",
    )?;
    for row in stmt.query_map(params![site_id, from_hour, to_hour], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (h, pv) = row?;
        map.entry(h)
            .or_insert(TimeseriesPoint {
                hour_ts: h,
                pageviews: 0,
                ai_crawler_hits: 0,
                bot_hits: 0,
            })
            .pageviews = pv;
    }

    let mut stmt = conn.prepare(
        "SELECT
            hour_ts,
            COALESCE(SUM(signed_hits + address_verified_hits + declared_hits), 0),
            COALESCE(SUM(impersonated_hits), 0)
         FROM stats_ai_crawlers_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY hour_ts",
    )?;
    for row in stmt.query_map(params![site_id, from_hour, to_hour], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })? {
        let (h, valid_hits, imp_hits) = row?;
        let pt = map.entry(h).or_insert(TimeseriesPoint {
            hour_ts: h,
            pageviews: 0,
            ai_crawler_hits: 0,
            bot_hits: 0,
        });
        pt.ai_crawler_hits = valid_hits;
        pt.bot_hits += imp_hits;
    }

    let mut stmt = conn.prepare(
        "SELECT hour_ts, SUM(hits)
         FROM stats_bots_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY hour_ts",
    )?;
    for row in stmt.query_map(params![site_id, from_hour, to_hour], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (h, hits) = row?;
        map.entry(h)
            .or_insert(TimeseriesPoint {
                hour_ts: h,
                pageviews: 0,
                ai_crawler_hits: 0,
                bot_hits: 0,
            })
            .bot_hits += hits;
    }

    Ok(map.into_values().collect())
}

pub fn query_top_pages(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<TopPage>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);

    let mut stmt = conn.prepare(
        "SELECT path, SUM(pageviews) AS pv, SUM(hybrid_views), SUM(server_only_views), SUM(js_only_views)
         FROM stats_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY path
         ORDER BY pv DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        Ok(TopPage {
            path: r.get(0)?,
            pageviews: r.get(1)?,
            hybrid_views: r.get(2)?,
            server_only_views: r.get(3)?,
            js_only_views: r.get(4)?,
        })
    })?;
    rows.collect()
}

pub fn query_top_referrers(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<TopReferrer>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);

    let mut stmt = conn.prepare(
        "SELECT referrer_host, ai_referral, SUM(hits) AS total
         FROM stats_referrers_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY referrer_host, ai_referral
         ORDER BY total DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        let ai: String = r.get(1)?;
        Ok(TopReferrer {
            referrer_host: r.get(0)?,
            ai_referral: if ai.is_empty() { None } else { Some(ai) },
            hits: r.get(2)?,
        })
    })?;
    rows.collect()
}

pub fn query_ai_crawlers(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<AiCrawlerStat>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);

    let mut stmt = conn.prepare(
        "SELECT
            bot_name,
            SUM(hits) AS total_hits,
            SUM(bytes) AS total_bytes,
            SUM(CASE WHEN status_class = 200 THEN hits ELSE 0 END),
            SUM(CASE WHEN status_class = 400 THEN hits ELSE 0 END),
            SUM(CASE WHEN status_class = 500 THEN hits ELSE 0 END),
            SUM(verified_hits),
            SUM(spoofed_hits),
            SUM(signed_hits),
            SUM(address_verified_hits),
            SUM(declared_hits),
            SUM(impersonated_hits)
         FROM stats_ai_crawlers_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY bot_name
         ORDER BY (SUM(signed_hits) + SUM(address_verified_hits) + SUM(declared_hits)) DESC, total_hits DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        let bot_name: String = r.get(0)?;
        let role = role_for_agent(&bot_name);
        let signed_hits: i64 = r.get(8)?;
        let address_verified_hits: i64 = r.get(9)?;
        let declared_hits: i64 = r.get(10)?;
        let impersonated_hits: i64 = r.get(11)?;
        let valid_hits = signed_hits + address_verified_hits + declared_hits;
        let basis = if signed_hits > 0 {
            ClassificationBasis::Signed
        } else if address_verified_hits > 0 {
            ClassificationBasis::AddressVerified
        } else if declared_hits > 0 {
            ClassificationBasis::Declared
        } else {
            ClassificationBasis::Impersonated
        };
        Ok(AiCrawlerStat {
            bot_name,
            role,
            basis,
            hits: valid_hits,
            bytes: r.get(2)?,
            status_2xx: r.get(3)?,
            status_4xx: r.get(4)?,
            status_5xx: r.get(5)?,
            verified_hits: r.get(6)?,
            spoofed_hits: r.get(7)?,
            signed_hits,
            address_verified_hits,
            declared_hits,
            impersonated_hits,
        })
    })?;
    rows.collect()
}

pub fn query_top_events(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<TopEvent>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);

    let mut stmt = conn.prepare(
        "SELECT event_name, SUM(hits) AS total
         FROM stats_events_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY event_name
         ORDER BY total DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        Ok(TopEvent {
            event_name: r.get(0)?,
            hits: r.get(1)?,
        })
    })?;
    rows.collect()
}

pub fn query_geo(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<GeoStat>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);

    let mut stmt = conn.prepare(
        "SELECT country, SUM(hits) AS total
         FROM stats_geo_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY country
         ORDER BY total DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        Ok(GeoStat {
            country: r.get(0)?,
            hits: r.get(1)?,
        })
    })?;
    rows.collect()
}

pub fn query_agents(conn: &Connection) -> rusqlite::Result<Vec<AgentStatus>> {
    // Read-only status must also work against pre-health databases.
    let has_health = conn
        .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_health'")?
        .exists([])?;
    let mut stmt = conn.prepare(if has_health {
        "SELECT a.agent_id,a.last_seen_ts,a.version,a.spool_depth,a.events_total,
            (SELECT MAX(last_seen_ts) FROM agent_sites WHERE agent_id=a.agent_id),h.report,h.received_ts
         FROM agents a LEFT JOIN agent_health h ON h.agent_id=a.agent_id ORDER BY a.last_seen_ts DESC"
    } else {
        "SELECT a.agent_id,a.last_seen_ts,a.version,a.spool_depth,a.events_total,
            (SELECT MAX(last_seen_ts) FROM agent_sites WHERE agent_id=a.agent_id),NULL,NULL
         FROM agents a ORDER BY a.last_seen_ts DESC"
    })?;
    let rows = stmt.query_map([], |r| {
        let report: Option<String> = r.get(6)?;
        Ok(AgentStatus {
            agent_id: r.get(0)?,
            last_seen_ts: r.get(1)?,
            version: r.get(2)?,
            spool_depth: r.get(3)?,
            events_total: r.get(4)?,
            last_delivery_ts: r.get(5)?,
            health: report.and_then(|s| serde_json::from_str(&s).ok()),
            health_received_ts: r.get(7)?,
        })
    })?;
    rows.collect()
}

pub fn query_agents_for_site(
    conn: &Connection,
    site_id: &str,
) -> rusqlite::Result<Vec<AgentStatus>> {
    let mut stmt = conn.prepare(
        "SELECT a.agent_id, a.last_seen_ts, a.version, a.spool_depth, s.events_total, s.last_seen_ts
         FROM agent_sites s
         JOIN agents a ON a.agent_id = s.agent_id
         WHERE s.site_id = ?1
         ORDER BY a.last_seen_ts DESC",
    )?;
    let rows = stmt.query_map([site_id], |r| {
        Ok(AgentStatus {
            agent_id: r.get(0)?,
            last_seen_ts: r.get(1)?,
            version: r.get(2)?,
            spool_depth: r.get(3)?,
            events_total: r.get(4)?,
            last_delivery_ts: r.get(5)?,
            health: None,
            health_received_ts: None,
        })
    })?;
    rows.collect()
}

pub fn query_geo_locations(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<GeoLocationStat>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);
    let mut stmt = conn.prepare(
        "SELECT country, region, city, SUM(hits) AS total
         FROM stats_geo_locations_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY country, region, city
         ORDER BY total DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        Ok(GeoLocationStat {
            country: r.get(0)?,
            region: r.get(1)?,
            city: r.get(2)?,
            hits: r.get(3)?,
        })
    })?;
    rows.collect()
}

fn query_client_dimension(
    conn: &Connection,
    column: &str,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<ClientStat>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);
    let sql = format!(
        "SELECT {column}, SUM(hits) AS total
         FROM stats_clients_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3 AND {column} != ''
         GROUP BY {column}
         ORDER BY total DESC
         LIMIT ?4"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        Ok(ClientStat {
            name: r.get(0)?,
            hits: r.get(1)?,
        })
    })?;
    rows.collect()
}

pub fn query_recent_events(
    conn: &Connection,
    site_id: &str,
    limit: usize,
) -> rusqlite::Result<Vec<RecentEvent>> {
    query_recent_events_filtered(conn, site_id, None, limit)
}

/// Query recent events for a site, optionally filtering by traffic kind (`"human"`, `"bot"`,
/// `"ai_crawler"`, or `"bots"` for both `bot` and `ai_crawler`).
pub fn query_recent_events_filtered(
    conn: &Connection,
    site_id: &str,
    kind_filter: Option<&str>,
    limit: usize,
) -> rusqlite::Result<Vec<RecentEvent>> {
    query_recent_events_page(conn, site_id, kind_filter, limit, 0)
}

/// Paginated recent events query with `limit` and `offset`.
/// `kind_filter` supports:
/// - `"visits"` (browser-confirmed `hybrid`/`js`/`pixel` human pageviews)
/// - `"requests"` (server-log-only hits: unverified, AI crawlers, automated)
/// - `"human"`, `"bots"`, `"bot"`, `"ai_crawler"` (legacy/API filters)
pub fn query_recent_events_page(
    conn: &Connection,
    site_id: &str,
    kind_filter: Option<&str>,
    limit: usize,
    offset: usize,
) -> rusqlite::Result<Vec<RecentEvent>> {
    recent_in_window(
        conn,
        site_id,
        kind_filter,
        limit,
        offset,
        0..=i64::MAX,
        &ReportFilter::default(),
    )
}

/// The request list follows the report window and dimensions. Source selection
/// is explicit in kind_filter, so AI requests remain visible on hybrid sites.
pub fn recent_in_window(
    conn: &Connection,
    site_id: &str,
    kind_filter: Option<&str>,
    limit: usize,
    offset: usize,
    range: std::ops::RangeInclusive<i64>,
    filter: &ReportFilter,
) -> rusqlite::Result<Vec<RecentEvent>> {
    let where_kind = match kind_filter {
        Some("visits") => " AND traffic_kind = 'human' AND source IN ('hybrid', 'js')",
        Some("requests") => " AND source IN ('server', 'pixel')",
        Some("requests_non_ai") => {
            " AND source IN ('server', 'pixel') AND traffic_kind != 'ai_crawler'"
        }
        Some("human") => " AND traffic_kind = 'human'",
        Some("bots") => " AND traffic_kind IN ('bot', 'ai_crawler')",
        Some("bot") => " AND traffic_kind = 'bot'",
        Some("ai_crawler") => " AND traffic_kind = 'ai_crawler'",
        Some("ai_referral") => " AND ai_referral IS NOT NULL AND ai_referral != ''",
        _ => "",
    };
    let sql = format!(
        "SELECT ts, path, status, bytes, referrer_host, traffic_kind, bot_name,
                ai_referral, country, region, city, browser, os, device, source, event_name,
                agent_id, basis, signature, signature_reason, address_check
         FROM raw_events
         WHERE site_id = :site_id AND ts BETWEEN :from_ts AND :to_ts {where_kind} {RAW_FILTER_SQL}
         ORDER BY ts DESC, id DESC
         LIMIT :limit OFFSET :offset"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::named_params! {
        ":site_id":site_id, ":from_ts":range.start(), ":to_ts":range.end(),
        ":limit":limit as i64, ":offset":offset as i64, ":page":filter.page,
        ":referrer":filter.referrer, ":country":filter.country, ":region":filter.region, ":city":filter.city,
        ":browser":filter.browser, ":os":filter.os, ":device":filter.device,
        ":utm_source":filter.utm_source, ":utm_campaign":filter.utm_campaign, ":verified_only":false,
    }, |r| {
        let basis_raw: Option<String> = r.get(17)?;
        Ok(RecentEvent {
            ts: r.get(0)?,
            path: r.get(1)?,
            status: r.get(2)?,
            bytes: r.get(3)?,
            referrer_host: r.get(4)?,
            traffic_kind: r.get(5)?,
            bot_name: r.get(6)?,
            ai_referral: r.get(7)?,
            country: r.get(8)?,
            region: r.get(9)?,
            city: r.get(10)?,
            browser: r.get(11)?,
            os: r.get(12)?,
            device: r.get(13)?,
            source: r.get(14)?,
            event_name: r.get(15)?,
            agent_id: r.get(16)?,
            signature: r.get(18)?,
            signature_reason: r.get(19)?,
            address_check: r.get(20)?,
            basis: basis_raw
                .as_deref()
                .and_then(ClassificationBasis::from_str_opt),
        })
    })?;
    rows.collect()
}

pub fn query_fleet_summary(
    conn: &Connection,
    site_ids: &[String],
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<Vec<SiteSummary>> {
    let mut out = Vec::with_capacity(site_ids.len());
    for site_id in site_ids {
        let ov = query_overview(conn, site_id, from_ts, to_ts)?;
        out.push(SiteSummary {
            site_id: ov.site_id,
            pageviews: ov.pageviews,
            unique_visitors: ov.unique_visitors,
            ai_referral_views: ov.ai_referral_views,
            ai_crawler_hits: ov.ai_crawler_hits,
            bot_hits: ov.bot_hits,
        });
    }
    Ok(out)
}

pub fn query_campaigns(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<Vec<CampaignStat>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);
    let mut stmt = conn.prepare(
        "SELECT utm_source, utm_medium, utm_campaign, SUM(hits) AS total
         FROM stats_campaigns_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY utm_source, utm_medium, utm_campaign
         ORDER BY total DESC
         LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![site_id, from_hour, to_hour, limit as i64], |r| {
        Ok(CampaignStat {
            utm_source: r.get(0)?,
            utm_medium: r.get(1)?,
            utm_campaign: r.get(2)?,
            hits: r.get(3)?,
        })
    })?;
    rows.collect()
}

pub fn query_live_visitors(
    conn: &Connection,
    site_id: &str,
    since_ts: i64,
) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(DISTINCT visitor_hash)
         FROM raw_events
         WHERE site_id = ?1
           AND traffic_kind = 'human'
           AND status < 500
           AND NOT (status >= 300 AND status != 304 AND source IN ('server', 'pixel'))
           AND ts >= ?2",
        params![site_id, since_ts],
        |r| r.get(0),
    )
}

pub fn query_live_visitors_verified(
    conn: &Connection,
    site_id: &str,
    since_ts: i64,
) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(DISTINCT visitor_hash)
         FROM raw_events
         WHERE site_id = ?1
           AND traffic_kind = 'human'
           AND source IN ('hybrid', 'js')
           AND ts >= ?2",
        params![site_id, since_ts],
        |r| r.get(0),
    )
}

/// Reports use whole hourly buckets. Presets pass an exact duration ending
/// now (including the current bucket). Calendar ranges pass inclusive bounds,
/// e.g. midnight through 23:59:59, and include both boundary buckets.
/// Exact hour multiples are indistinguishable from presets in this API.
struct ReportHours {
    current_start: i64,
    previous_start: i64,
    previous_end: i64,
}

fn report_hours(from: i64, to: i64) -> ReportHours {
    let last = to - to.rem_euclid(3600);
    let duration = to - from;
    let current_start = if duration > 0 && duration % 3600 == 0 {
        last - duration + 3600
    } else {
        (from - from.rem_euclid(3600)).min(last)
    };
    aligned_hours(current_start, last)
}

fn aligned_hours(current_start: i64, last: i64) -> ReportHours {
    ReportHours {
        current_start,
        previous_start: current_start - (last - current_start + 3600),
        previous_end: current_start - 1,
    }
}

/// Returns true if `site_id` has any browser-confirmed (`hybrid` or `js`) views in the
/// aligned N-hour window ending at `to_ts` (matching `query_site_report_filtered` & `query_fleet_overview`).
pub fn site_has_browser_data(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<bool> {
    browser_data_in_hours(
        conn,
        site_id,
        report_hours(from_ts, to_ts).current_start,
        to_ts,
    )
}

pub fn browser_data_in_hours(
    conn: &Connection,
    site_id: &str,
    cur_from: i64,
    to_ts: i64,
) -> rusqlite::Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COALESCE(SUM(hybrid_views + js_only_views), 0)
         FROM stats_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
        params![site_id, cur_from, to_ts],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

/// Query materialized 30-min sessions for visits, bounce rate, avg duration, pages/visit,
/// and top entry/exit pages in `[from_ts, to_ts]`, optionally scoped by `filter`.
pub const DIRECT_REFERRER: &str = "(direct)";

/// Shared 5xx spike threshold used by both Overview health checks and `5xx_spike` webhooks.
pub fn is_5xx_spike(errors_5xx: i64, total_requests: i64) -> bool {
    errors_5xx >= 5 && total_requests > 0 && (errors_5xx * 100 / total_requests) >= 2
}

/// Shared predicate matching `writer.rs`: excludes server/pixel 3xx redirects (except 304
/// Not Modified, which represents a valid cached page load on logs-only sites) and 4xx probes
/// from human pageview/visitor/session queries while preserving them in `raw_events`.
const RAW_HUMAN_STATUS_SQL: &str =
    "AND status < 500 AND NOT (status >= 300 AND status != 304 AND source IN ('server', 'pixel'))";

const RAW_FILTER_SQL: &str = "
           AND (:page IS NULL OR path = :page)
           AND (:referrer IS NULL OR (:referrer = '(direct)' AND referrer_host IS NULL) OR referrer_host = :referrer)
           AND (:country IS NULL OR country = :country)
           AND (:region IS NULL OR region = :region)
           AND (:city IS NULL OR city = :city)
           AND (:browser IS NULL OR browser = :browser)
           AND (:os IS NULL OR os = :os)
           AND (:device IS NULL OR device = :device)
           AND (:utm_source IS NULL OR utm_source = :utm_source)
           AND (:utm_campaign IS NULL OR utm_campaign = :utm_campaign)
           AND (:verified_only = 0 OR source IN ('hybrid', 'js'))";

const SESSION_FILTER_BASE_SQL: &str = "
           AND (:page IS NULL OR EXISTS (
               SELECT 1 FROM raw_events r
               WHERE r.site_id = sessions.site_id
                 AND r.visitor_hash = sessions.visitor_hash
                 AND r.traffic_kind = 'human' AND r.event_name IS NULL AND r.status < 500
                 AND NOT (r.status >= 300 AND r.status != 304 AND r.source IN ('server', 'pixel'))
                 AND r.ts >= sessions.started_ts AND r.ts <= sessions.last_ts
                 AND r.path = :page
           ))
           AND (:referrer IS NULL OR (:referrer = '(direct)' AND referrer_host IS NULL) OR referrer_host = :referrer)
           AND (:country IS NULL OR country = :country)
           AND (:region IS NULL OR region = :region)
           AND (:city IS NULL OR city = :city)
           AND (:browser IS NULL OR browser = :browser)
           AND (:os IS NULL OR os = :os)
           AND (:device IS NULL OR device = :device)
           AND (:utm_source IS NULL OR utm_source = :utm_source)
           AND (:utm_campaign IS NULL OR utm_campaign = :utm_campaign)";

const SESSION_FILTER_SQL: &str = "
           AND (:page IS NULL OR EXISTS (
               SELECT 1 FROM raw_events r
               WHERE r.site_id = sessions.site_id
                 AND r.visitor_hash = sessions.visitor_hash
                 AND r.traffic_kind = 'human' AND r.event_name IS NULL AND r.status < 500
                 AND NOT (r.status >= 300 AND r.status != 304 AND r.source IN ('server', 'pixel'))
                 AND r.ts >= sessions.started_ts AND r.ts <= sessions.last_ts
                 AND r.path = :page
           ))
           AND (:referrer IS NULL OR (:referrer = '(direct)' AND referrer_host IS NULL) OR referrer_host = :referrer)
           AND (:country IS NULL OR country = :country)
           AND (:region IS NULL OR region = :region)
           AND (:city IS NULL OR city = :city)
           AND (:browser IS NULL OR browser = :browser)
           AND (:os IS NULL OR os = :os)
           AND (:device IS NULL OR device = :device)
           AND (:utm_source IS NULL OR utm_source = :utm_source)
           AND (:utm_campaign IS NULL OR utm_campaign = :utm_campaign)
           AND (:verified_only = 0 OR EXISTS (
               SELECT 1 FROM raw_events rv
               WHERE rv.site_id = sessions.site_id
                 AND rv.visitor_hash = sessions.visitor_hash
                 AND rv.traffic_kind = 'human' AND rv.event_name IS NULL AND rv.status < 500
                 AND rv.source IN ('hybrid', 'js')
                 AND rv.ts >= sessions.started_ts AND rv.ts <= sessions.last_ts
           ))";

/// Query top HTTP 404 paths over `[from_ts, to_ts]`, optionally scoped by `filter`.
pub fn query_error_pages(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
) -> rusqlite::Result<Vec<TopPage>> {
    let sql = format!(
        "SELECT path, COUNT(*) AS hits
         FROM raw_events
         WHERE site_id = :site_id
           AND status = 404
           AND event_name IS NULL
           AND ts >= :from_ts AND ts <= :to_ts
           {RAW_FILTER_SQL}
         GROUP BY path
         ORDER BY hits DESC
         LIMIT :limit"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(
        rusqlite::named_params! {
            ":site_id": site_id,
            ":from_ts": from_ts,
            ":to_ts": to_ts,
            ":page": filter.page.as_deref(),
            ":referrer": filter.referrer.as_deref(),
            ":country": filter.country.as_deref(),
            ":region": filter.region.as_deref(),
            ":city": filter.city.as_deref(),
            ":browser": filter.browser.as_deref(),
            ":os": filter.os.as_deref(),
            ":device": filter.device.as_deref(),
            ":utm_source": filter.utm_source.as_deref(),
            ":utm_campaign": filter.utm_campaign.as_deref(),
            // 404 probes are server-observed HTTP status errors; don't hide them under verified_only.
            ":verified_only": 0i64,
            ":limit": limit as i64,
        },
        |r| {
            Ok(TopPage {
                path: r.get(0)?,
                pageviews: r.get(1)?,
                hybrid_views: 0,
                js_only_views: 0,
                server_only_views: 0,
            })
        },
    )?;
    rows.collect()
}

fn session_rows_sql() -> String {
    format!(
        "             SELECT
                 sessions.started_ts,
                 sessions.last_ts,
                 CASE
                     WHEN :verified_only = 0 THEN sessions.pageviews
                     ELSE (
                         SELECT COUNT(*)
                         FROM raw_events rv
                         WHERE rv.site_id = sessions.site_id
                           AND rv.visitor_hash = sessions.visitor_hash
                           AND rv.traffic_kind = 'human'
                           AND rv.event_name IS NULL
                           AND rv.status < 500
                           AND rv.source IN ('hybrid', 'js')
                           AND rv.ts >= sessions.started_ts AND rv.ts <= sessions.last_ts
                     )
                 END AS eff_pv
             FROM sessions
             WHERE site_id = :site_id AND started_ts >= :from_ts AND started_ts <= :to_ts
               {SESSION_FILTER_BASE_SQL}
"
    )
}

pub fn query_session_stats(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
) -> rusqlite::Result<SessionStats> {
    let session_rows = session_rows_sql();
    let summary_sql = format!(
        "SELECT
            COUNT(*),
            COALESCE(SUM(CASE WHEN eff_pv = 1 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(eff_pv), 0),
            COALESCE(AVG(last_ts - started_ts), 0.0)
         FROM (
{session_rows}
         )
         WHERE :verified_only = 0 OR eff_pv > 0"
    );
    let (visits, bounces, total_pv, avg_dur): (i64, i64, i64, f64) = conn.query_row(
        &summary_sql,
        rusqlite::named_params! {
            ":site_id": site_id,
            ":from_ts": from_ts,
            ":to_ts": to_ts,
            ":page": filter.page.as_deref(),
            ":referrer": filter.referrer.as_deref(),
            ":country": filter.country.as_deref(),
            ":region": filter.region.as_deref(),
            ":city": filter.city.as_deref(),
            ":browser": filter.browser.as_deref(),
            ":os": filter.os.as_deref(),
            ":device": filter.device.as_deref(),
            ":utm_source": filter.utm_source.as_deref(),
            ":utm_campaign": filter.utm_campaign.as_deref(),
            ":verified_only": filter.verified_only as i64,
        },
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;

    let bounce_rate_pct = if visits > 0 {
        ((bounces as f64 / visits as f64) * 100.0).round() as i64
    } else {
        0
    };
    let pages_per_visit = if visits > 0 {
        total_pv as f64 / visits as f64
    } else {
        0.0
    };

    let query_session_path = |col: &str| -> rusqlite::Result<Vec<ClientStat>> {
        if limit == 0 {
            return Ok(vec![]);
        }
        let sql = format!(
            "SELECT {col}, COUNT(*) AS total
             FROM sessions
             WHERE site_id = :site_id AND started_ts >= :from_ts AND started_ts <= :to_ts
               {SESSION_FILTER_SQL}
             GROUP BY {col}
             ORDER BY total DESC
             LIMIT :limit"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": from_ts,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                Ok(ClientStat {
                    name: r.get(0)?,
                    hits: r.get(1)?,
                })
            },
        )?;
        rows.collect()
    };

    let entry_pages = query_session_path("entry_path")?;
    let exit_pages = query_session_path("exit_path")?;

    Ok(SessionStats {
        visits,
        bounces,
        bounce_rate_pct,
        avg_duration_secs: avg_dur.round() as i64,
        pages_per_visit,
        entry_pages,
        exit_pages,
    })
}

pub fn query_site_report(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<SiteReport> {
    query_site_report_filtered(
        conn,
        site_id,
        from_ts,
        to_ts,
        limit,
        &ReportFilter::default(),
    )
}

pub fn query_site_report_filtered(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
) -> rusqlite::Result<SiteReport> {
    report_in_hours(
        conn,
        site_id,
        from_ts,
        to_ts,
        limit,
        filter,
        report_hours(from_ts, to_ts),
    )
}

fn report_in_hours(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
    hours: ReportHours,
) -> rusqlite::Result<SiteReport> {
    let live_since = chrono::Utc::now().timestamp() - 300;
    let live_visitors = if filter.verified_only {
        query_live_visitors_verified(conn, site_id, live_since)?
    } else {
        query_live_visitors(conn, site_id, live_since)?
    };

    // Align current and previous periods to identical N-hour bucket counts (e.g. 24 vs 24).
    let ReportHours {
        current_start: cur_from,
        previous_start: prev_from,
        previous_end: prev_to,
    } = hours;

    if filter.is_empty() {
        let previous = Some(query_overview(conn, site_id, prev_from, prev_to)?);
        let sessions = query_session_stats(conn, site_id, cur_from, to_ts, limit, filter)?;

        let mut report = SiteReport {
            overview: query_overview(conn, site_id, cur_from, to_ts)?,
            previous,
            live_visitors,
            sessions,
            timeseries: query_timeseries(conn, site_id, cur_from, to_ts)?,
            top_pages: query_top_pages(conn, site_id, cur_from, to_ts, limit)?,
            error_pages: query_error_pages(conn, site_id, cur_from, to_ts, limit, filter)?,
            top_referrers: query_top_referrers(conn, site_id, cur_from, to_ts, limit)?,
            ai_crawlers: vec![],
            top_events: query_top_events(conn, site_id, cur_from, to_ts, limit)?,
            geo: query_geo(conn, site_id, cur_from, to_ts, limit)?,
            geo_locations: query_geo_locations(conn, site_id, cur_from, to_ts, limit)?,
            browsers: query_client_dimension(conn, "browser", site_id, cur_from, to_ts, limit)?,
            operating_systems: query_client_dimension(conn, "os", site_id, cur_from, to_ts, limit)?,
            devices: query_client_dimension(conn, "device", site_id, cur_from, to_ts, limit)?,
            campaigns: query_campaigns(conn, site_id, cur_from, to_ts, limit)?,
            goals: vec![],
            audience: AudienceSplit::default(),
            readership: Readership::default(),
            evidence: (!filter.has_drilldown())
                .then(|| query_evidence(conn, site_id, cur_from, to_ts))
                .transpose()?,
            changes: vec![],
            annotations: query_annotations(conn, site_id, cur_from, to_ts)?,
            funnels: vec![],
            agents: query_agents_for_site(conn, site_id)?,
        };
        readership::populate(conn, &mut report, filter, limit)?;
        return Ok(report);
    }

    let q_from = if !filter.has_drilldown() {
        cur_from
    } else {
        from_ts
    };
    let sessions = query_session_stats(conn, site_id, q_from, to_ts, limit, filter)?;

    // When showing the top-level verified view (no drill-down filters), use the exact same
    // `query_verified_overview_rollup` helper as Fleet Overview so Site Dashboard and Fleet
    // Overview numbers and deltas always match 1-for-1 (including post-retention 90d/365d views).
    let (overview, previous, ai_crawlers, top_events, campaigns) = if !filter.has_drilldown()
        && filter.verified_only
    {
        let cur = query_verified_overview_rollup(conn, site_id, cur_from, to_ts)?;
        let prev = query_verified_overview_rollup(conn, site_id, prev_from, prev_to)?;
        (
            cur,
            Some(prev),
            vec![],
            query_top_events(conn, site_id, cur_from, to_ts, limit)?,
            query_campaigns(conn, site_id, cur_from, to_ts, limit)?,
        )
    } else {
        let ov_sql = format!(
                "SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN source = 'hybrid' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN source = 'js' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN source IN ('server', 'pixel') THEN 1 ELSE 0 END), 0),
                    COUNT(DISTINCT visitor_hash),
                    COALESCE(SUM(CASE WHEN ai_referral IS NOT NULL AND ai_referral != '' THEN 1 ELSE 0 END), 0)
                 FROM raw_events
                 WHERE site_id = :site_id AND traffic_kind = 'human' AND event_name IS NULL
                   {RAW_HUMAN_STATUS_SQL}
                   AND ts >= :from_ts AND ts <= :to_ts
                   {RAW_FILTER_SQL}"
            );
        let (
            pageviews,
            hybrid_views,
            js_only_views,
            server_only_views,
            unique_visitors,
            ai_referral_views,
        ): (i64, i64, i64, i64, i64, i64) = conn.query_row(
            &ov_sql,
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
            },
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )?;
        (
            OverviewStats {
                site_id: site_id.to_string(),
                from_ts: q_from,
                to_ts,
                pageviews,
                unique_visitors,
                hybrid_views,
                js_only_views,
                server_only_views,
                ai_referral_views,
                ai_crawler_hits: 0,
                bot_hits: 0,
            },
            None,
            vec![],
            vec![],
            vec![],
        )
    };

    let timeseries = if !filter.has_drilldown() && filter.verified_only {
        query_verified_timeseries_rollup(conn, site_id, cur_from, to_ts)?
    } else {
        let ts_sql = format!(
            "SELECT (ts - (ts % 3600)) AS hr, COUNT(*)
             FROM raw_events
             WHERE site_id = :site_id AND traffic_kind = 'human' AND event_name IS NULL
               {RAW_HUMAN_STATUS_SQL}
               AND ts >= :from_ts AND ts <= :to_ts
               {RAW_FILTER_SQL}
             GROUP BY hr
             ORDER BY hr ASC"
        );
        let mut ts_stmt = conn.prepare(&ts_sql)?;
        ts_stmt
            .query_map(
                rusqlite::named_params! {
                    ":site_id": site_id,
                    ":from_ts": q_from,
                    ":to_ts": to_ts,
                    ":page": filter.page.as_deref(),
                    ":referrer": filter.referrer.as_deref(),
                    ":country": filter.country.as_deref(),
                    ":region": filter.region.as_deref(),
                    ":city": filter.city.as_deref(),
                    ":browser": filter.browser.as_deref(),
                    ":os": filter.os.as_deref(),
                    ":device": filter.device.as_deref(),
                    ":utm_source": filter.utm_source.as_deref(),
                    ":utm_campaign": filter.utm_campaign.as_deref(),
                    ":verified_only": filter.verified_only as i64,
                },
                |r| {
                    Ok(TimeseriesPoint {
                        hour_ts: r.get(0)?,
                        pageviews: r.get(1)?,
                        ai_crawler_hits: 0,
                        bot_hits: 0,
                    })
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };

    let pages_sql = format!(
        "SELECT path, COUNT(*) AS pv,
                COALESCE(SUM(CASE WHEN source = 'hybrid' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN source IN ('server', 'pixel') THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN source = 'js' THEN 1 ELSE 0 END), 0)
         FROM raw_events
         WHERE site_id = :site_id AND traffic_kind = 'human' AND event_name IS NULL
           {RAW_HUMAN_STATUS_SQL}
           AND ts >= :from_ts AND ts <= :to_ts
           {RAW_FILTER_SQL}
         GROUP BY path
         ORDER BY pv DESC
         LIMIT :limit"
    );
    let mut pages_stmt = conn.prepare(&pages_sql)?;
    let top_pages = pages_stmt
        .query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                Ok(TopPage {
                    path: r.get(0)?,
                    pageviews: r.get(1)?,
                    hybrid_views: r.get(2)?,
                    server_only_views: r.get(3)?,
                    js_only_views: r.get(4)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let ref_sql = format!(
        "SELECT COALESCE(referrer_host, '(direct)') AS rh, COALESCE(ai_referral, '') AS ar, COUNT(*) AS total
         FROM sessions
         WHERE site_id = :site_id
           AND (referrer_host IS NOT NULL OR ai_referral IS NOT NULL)
           AND started_ts >= :from_ts AND started_ts <= :to_ts
           {SESSION_FILTER_SQL}
         GROUP BY rh, ar
         ORDER BY total DESC
         LIMIT :limit"
    );
    let mut ref_stmt = conn.prepare(&ref_sql)?;
    let top_referrers = ref_stmt
        .query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                let ar: String = r.get(1)?;
                Ok(TopReferrer {
                    referrer_host: r.get(0)?,
                    ai_referral: if ar.is_empty() { None } else { Some(ar) },
                    hits: r.get(2)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let geo_sql = format!(
        "SELECT country, COUNT(*) AS total
         FROM sessions
         WHERE site_id = :site_id
           AND country IS NOT NULL AND country != ''
           AND started_ts >= :from_ts AND started_ts <= :to_ts
           {SESSION_FILTER_SQL}
         GROUP BY country
         ORDER BY total DESC
         LIMIT :limit"
    );
    let mut geo_stmt = conn.prepare(&geo_sql)?;
    let geo = geo_stmt
        .query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                Ok(GeoStat {
                    country: r.get(0)?,
                    hits: r.get(1)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let loc_sql = format!(
        "SELECT country, COALESCE(region, ''), COALESCE(city, ''), COUNT(*) AS total
         FROM sessions
         WHERE site_id = :site_id
           AND country IS NOT NULL AND country != ''
           AND started_ts >= :from_ts AND started_ts <= :to_ts
           {SESSION_FILTER_SQL}
         GROUP BY country, region, city
         ORDER BY total DESC
         LIMIT :limit"
    );
    let mut loc_stmt = conn.prepare(&loc_sql)?;
    let geo_locations = loc_stmt
        .query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                Ok(GeoLocationStat {
                    country: r.get(0)?,
                    region: r.get(1)?,
                    city: r.get(2)?,
                    hits: r.get(3)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let query_session_client = |col: &str| -> rusqlite::Result<Vec<ClientStat>> {
        let sql = format!(
            "SELECT {col}, COUNT(*) AS total
             FROM sessions
             WHERE site_id = :site_id
               AND {col} IS NOT NULL AND {col} != ''
               AND started_ts >= :from_ts AND started_ts <= :to_ts
               {SESSION_FILTER_SQL}
             GROUP BY {col}
             ORDER BY total DESC
             LIMIT :limit"
        );
        let mut s = conn.prepare(&sql)?;
        let rows = s.query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                Ok(ClientStat {
                    name: r.get(0)?,
                    hits: r.get(1)?,
                })
            },
        )?;
        rows.collect()
    };

    let browsers = query_session_client("browser")?;
    let operating_systems = query_session_client("os")?;
    let devices = query_session_client("device")?;
    let error_pages = query_error_pages(conn, site_id, q_from, to_ts, limit, filter)?;

    let campaigns = if campaigns.is_empty() && filter.has_drilldown() {
        let camp_sql = format!(
            "SELECT COALESCE(utm_source, ''), COALESCE(utm_medium, ''), COALESCE(utm_campaign, ''), COUNT(*) AS total
             FROM sessions
             WHERE site_id = :site_id
               AND (COALESCE(utm_source, '') != '' OR COALESCE(utm_medium, '') != '' OR COALESCE(utm_campaign, '') != '')
               AND started_ts >= :from_ts AND started_ts <= :to_ts
               {SESSION_FILTER_SQL}
             GROUP BY utm_source, utm_medium, utm_campaign
             ORDER BY total DESC
             LIMIT :limit"
        );
        let mut camp_stmt = conn.prepare(&camp_sql)?;
        let rows = camp_stmt.query_map(
            rusqlite::named_params! {
                ":site_id": site_id,
                ":from_ts": q_from,
                ":to_ts": to_ts,
                ":page": filter.page.as_deref(),
                ":referrer": filter.referrer.as_deref(),
                ":country": filter.country.as_deref(),
                ":region": filter.region.as_deref(),
                ":city": filter.city.as_deref(),
                ":browser": filter.browser.as_deref(),
                ":os": filter.os.as_deref(),
                ":device": filter.device.as_deref(),
                ":utm_source": filter.utm_source.as_deref(),
                ":utm_campaign": filter.utm_campaign.as_deref(),
                ":verified_only": filter.verified_only as i64,
                ":limit": limit as i64,
            },
            |r| {
                Ok(CampaignStat {
                    utm_source: r.get(0)?,
                    utm_medium: r.get(1)?,
                    utm_campaign: r.get(2)?,
                    hits: r.get(3)?,
                })
            },
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        campaigns
    };

    let mut report = SiteReport {
        overview,
        previous,
        live_visitors,
        sessions,
        timeseries,
        top_pages,
        error_pages,
        top_referrers,
        ai_crawlers,
        top_events,
        geo,
        geo_locations,
        browsers,
        operating_systems,
        devices,
        campaigns,
        goals: vec![],
        audience: AudienceSplit::default(),
        readership: Readership::default(),
        evidence: (!filter.has_drilldown())
            .then(|| query_evidence(conn, site_id, cur_from, to_ts))
            .transpose()?,
        changes: vec![],
        annotations: query_annotations(conn, site_id, q_from, to_ts)?,
        funnels: vec![],
        agents: query_agents_for_site(conn, site_id)?,
    };
    readership::populate(conn, &mut report, filter, limit)?;
    Ok(report)
}

pub fn query_annotations(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<Vec<Annotation>> {
    let mut stmt = conn.prepare(
        "SELECT id, ts, label, kind, note
         FROM site_annotations
         WHERE site_id = ?1 AND ts >= ?2 AND ts <= ?3
         ORDER BY ts ASC, id ASC",
    )?;
    let rows = stmt.query_map(rusqlite::params![site_id, from_ts, to_ts], |r| {
        Ok(Annotation {
            id: r.get(0)?,
            ts: r.get(1)?,
            label: r.get(2)?,
            kind: r.get(3)?,
            note: r.get(4)?,
        })
    })?;
    rows.collect()
}

pub fn query_site_funnels_config(
    conn: &Connection,
    site_id: &str,
) -> rusqlite::Result<Vec<FunnelConfig>> {
    let mut stmt = conn
        .prepare("SELECT name, steps_json FROM site_funnels WHERE site_id = ?1 ORDER BY id ASC")?;
    let rows = stmt.query_map([site_id], |r| {
        let name: String = r.get(0)?;
        let steps_json: String = r.get(1)?;
        let steps: Vec<FunnelStepConfig> = serde_json::from_str(&steps_json).unwrap_or_default();
        Ok(FunnelConfig { name, steps })
    })?;
    let mut out = Vec::new();
    for row in rows {
        let cfg = row?;
        if cfg.steps.len() >= 2 {
            out.push(cfg);
        }
    }
    Ok(out)
}

fn step_matches_event(step: &FunnelStepConfig, path: &str, event_name: Option<&str>) -> bool {
    let target = step.target.as_str();
    match step.kind.as_str() {
        "event" => match event_name {
            Some(ev) => {
                if let Some(prefix) = target.strip_suffix('*') {
                    ev.starts_with(prefix)
                } else {
                    ev == target
                }
            }
            None => false,
        },
        _ => {
            if event_name.is_some() {
                return false;
            }
            if let Some(prefix) = target.strip_suffix('*') {
                path.starts_with(prefix)
            } else {
                path == target
            }
        }
    }
}

/// Evaluate ordered multi-step funnels over `raw_events` in `[from_ts, to_ts]`.
/// A visitor converts on step `i` only after matching steps `0..i` in chronological order.
pub fn query_funnels(
    conn: &Connection,
    site_id: &str,
    funnels: &[FunnelConfig],
    from_ts: i64,
    to_ts: i64,
    filter: &ReportFilter,
) -> rusqlite::Result<Vec<FunnelStat>> {
    if funnels.is_empty() {
        return Ok(vec![]);
    }

    let sql = format!(
        "SELECT visitor_hash, path, event_name
         FROM raw_events
         WHERE site_id = :site_id
           AND ts >= :from_ts AND ts <= :to_ts
           AND traffic_kind = 'human'
           {RAW_HUMAN_STATUS_SQL}
           {RAW_FILTER_SQL}
         ORDER BY visitor_hash ASC, ts ASC, (event_name IS NOT NULL) ASC, id ASC"
    );

    let verified_flag: i64 = if filter.verified_only { 1 } else { 0 };
    let no_page: Option<&str> = None;
    let params: &[(&str, &dyn rusqlite::ToSql)] = &[
        (":site_id", &site_id),
        (":from_ts", &from_ts),
        (":to_ts", &to_ts),
        (":page", &no_page),
        (":referrer", &filter.referrer),
        (":country", &filter.country),
        (":region", &filter.region),
        (":city", &filter.city),
        (":browser", &filter.browser),
        (":os", &filter.os),
        (":device", &filter.device),
        (":utm_source", &filter.utm_source),
        (":utm_campaign", &filter.utm_campaign),
        (":verified_only", &verified_flag),
    ];

    let mut counts: Vec<Vec<i64>> = funnels.iter().map(|f| vec![0i64; f.steps.len()]).collect();
    let mut current_visitor: Option<Vec<u8>> = None;
    let mut progress: Vec<usize> = vec![0usize; funnels.len()];

    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params)?;
    while let Some(row) = rows.next()? {
        let visitor: Vec<u8> = row.get(0)?;
        let path: String = row.get(1)?;
        let event_name: Option<String> = row.get(2)?;

        if current_visitor.as_deref() != Some(visitor.as_slice()) {
            current_visitor = Some(visitor);
            progress.fill(0);
        }

        for (fi, funnel) in funnels.iter().enumerate() {
            let step_idx = progress[fi];
            if step_idx < funnel.steps.len()
                && step_matches_event(&funnel.steps[step_idx], &path, event_name.as_deref())
            {
                counts[fi][step_idx] += 1;
                progress[fi] = step_idx + 1;
            }
        }
    }

    let mut out = Vec::with_capacity(funnels.len());
    for (fi, funnel) in funnels.iter().enumerate() {
        let first_visitors = counts[fi].first().copied().unwrap_or(0);
        let mut step_stats = Vec::with_capacity(funnel.steps.len());
        for (si, step) in funnel.steps.iter().enumerate() {
            let v = counts[fi][si];
            let conv = if first_visitors > 0 {
                (v as f64 / first_visitors as f64) * 100.0
            } else {
                0.0
            };
            let dropoff = if si == 0 {
                0.0
            } else {
                let prev = counts[fi][si - 1];
                if prev > 0 {
                    ((prev - v) as f64 / prev as f64) * 100.0
                } else {
                    0.0
                }
            };
            step_stats.push(FunnelStepStat {
                label: step.label.clone(),
                kind: step.kind.clone(),
                target: step.target.clone(),
                visitors: v,
                conversion_rate_pct: (conv * 10.0).round() / 10.0,
                dropoff_pct: (dropoff * 10.0).round() / 10.0,
            });
        }
        let overall = step_stats
            .last()
            .map(|s| s.conversion_rate_pct)
            .unwrap_or(0.0);
        out.push(FunnelStat {
            name: funnel.name.clone(),
            steps: step_stats,
            overall_conversion_pct: overall,
        });
    }
    Ok(out)
}

// Page rollups survive raw retention. Verified session attribution needs
// the matching raw views, so guard those comparisons independently.
fn has_verified_detail(conn: &Connection, period: &OverviewStats) -> rusqlite::Result<bool> {
    if period.pageviews == 0 {
        return Ok(true);
    }
    let oldest: Option<i64> = conn.query_row(
        "SELECT MIN(ts) FROM raw_events WHERE site_id=?1",
        [&period.site_id],
        |r| r.get(0),
    )?;
    if oldest.is_some_and(|ts| ts <= period.from_ts) {
        return Ok(true);
    }
    let retained: i64 = conn.query_row(
        "SELECT COUNT(*) FROM raw_events WHERE site_id=?1 AND ts BETWEEN ?2 AND ?3
         AND traffic_kind='human' AND event_name IS NULL AND status < 500
         AND source IN ('hybrid','js')",
        params![period.site_id, period.from_ts, period.to_ts],
        |r| r.get(0),
    )?;
    Ok(retained == period.pageviews)
}

fn traffic_changes(
    conn: &Connection,
    report: &SiteReport,
    findings: &mut Vec<(i64, ChangeFinding)>,
) -> rusqlite::Result<()> {
    let Some(previous) = &report.previous else {
        return Ok(());
    };
    let site_id = &report.overview.site_id;
    let (prev_from, prev_to) = (previous.from_ts, previous.to_ts);
    let verified = report.readership.has_browser;
    // A change in capture mode cannot establish a change in readership.
    if previous.has_browser_data() != verified
        && previous.server_only_views + previous.verified_pageviews() > 0
    {
        return Ok(());
    }

    if verified && !has_verified_detail(conn, &report.overview)? {
        return Ok(());
    }

    // Look up the displayed candidates directly. Log-heavy paths must not
    // displace a browser page from a separately ranked previous top list.
    let candidates: Vec<_> = report
        .top_pages
        .iter()
        .take(10)
        .filter(|p| p.pageviews >= 10)
        .map(|p| &p.path)
        .collect();
    let mut prev_pages = BTreeMap::new();
    if !candidates.is_empty() {
        let mut stmt = conn.prepare(
            "SELECT path,SUM(CASE WHEN ?4 THEN js_only_views+hybrid_views ELSE pageviews END)
             FROM stats_hourly WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3
             AND path IN (SELECT value FROM json_each(?5)) GROUP BY path",
        )?;
        let mut rows = stmt.query(params![
            site_id,
            prev_from,
            prev_to,
            verified,
            serde_json::json!(candidates).to_string()
        ])?;
        while let Some(row) = rows.next()? {
            prev_pages.insert(row.get::<_, String>(0)?, row.get::<_, i64>(1)?);
        }
    }
    for p in report.top_pages.iter().take(10) {
        let prev = *prev_pages.get(&p.path).unwrap_or(&0);
        if p.pageviews >= 10 && prev > 0 {
            let ratio = p.pageviews as f64 / prev as f64;
            if ratio >= 1.6 {
                findings.push((
                    p.pageviews,
                    ChangeFinding {
                        direction: "up".into(),
                        audience: "People".into(),
                        headline: format!("{} has {:.1}x its usual views", p.path, ratio),
                        detail: format!("{} views vs {} in the prior period", p.pageviews, prev),
                        filter_key: Some("page".into()),
                        filter_val: Some(p.path.clone()),
                    },
                ));
                break;
            } else if ratio <= 0.5 && prev >= 10 {
                let drop_pct = ((1.0 - ratio) * 100.0).round() as i64;
                findings.push((
                    prev,
                    ChangeFinding {
                        direction: "down".into(),
                        audience: "People".into(),
                        headline: format!("{} is down {}%", p.path, drop_pct),
                        detail: format!("{} views vs {} in the prior period", p.pageviews, prev),
                        filter_key: Some("page".into()),
                        filter_val: Some(p.path.clone()),
                    },
                ));
                break;
            }
        }
    }

    // The headline and drilldown identify a host. Combine all attribution
    // labels before ranking, and measure visits on both sides in browser mode.
    if report.top_referrers.is_empty() || (verified && !has_verified_detail(conn, previous)?) {
        return Ok(());
    }
    let (source, timestamp, weight) = if verified {
        ("sessions", "started_ts", "1")
    } else {
        ("stats_referrers_hourly", "hour_ts", "hits")
    };
    let verified_clause = if verified {
        "AND EXISTS (SELECT 1 FROM raw_events rv
         WHERE rv.site_id = sessions.site_id AND rv.visitor_hash = sessions.visitor_hash
         AND rv.traffic_kind = 'human' AND rv.event_name IS NULL AND rv.status < 500
         AND rv.source IN ('hybrid', 'js') AND rv.ts BETWEEN sessions.started_ts AND sessions.last_ts)"
    } else {
        ""
    };
    let sql=format!(
        "SELECT referrer_host,
         SUM(CASE WHEN {timestamp} >= ?3 THEN {weight} ELSE 0 END) AS current_hits,
         SUM(CASE WHEN {timestamp} < ?3 THEN {weight} ELSE 0 END)
         FROM {source} WHERE site_id=?1 AND {timestamp} BETWEEN ?2 AND ?4
         AND referrer_host != '' AND referrer_host != ?5 {verified_clause}
         GROUP BY referrer_host HAVING current_hits >= 5 ORDER BY current_hits DESC,referrer_host LIMIT 8"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![
        site_id,
        prev_from,
        report.overview.from_ts,
        report.overview.to_ts,
        DIRECT_REFERRER
    ])?;
    while let Some(row) = rows.next()? {
        let host: String = row.get(0)?;
        let hits: i64 = row.get(1)?;
        let prev: i64 = row.get(2)?;
        if prev == 0 || (hits as f64 / prev as f64) >= 1.8 {
            let headline = if prev == 0 {
                format!("New traffic from {}", host)
            } else {
                format!("{} referrals up {:.1}x", host, hits as f64 / prev as f64)
            };
            let unit = if verified { "visits" } else { "hits" };
            let detail = if prev == 0 {
                format!("{} {unit} in this period (none previously)", hits)
            } else {
                format!("{} {unit} vs {} in the prior period", hits, prev)
            };
            findings.push((
                hits * 2,
                ChangeFinding {
                    direction: "up".into(),
                    audience: "People".into(),
                    headline,
                    detail,
                    filter_key: Some("referrer".into()),
                    filter_val: Some(host),
                },
            ));
            break;
        }
    }

    Ok(())
}

fn compute_change_findings(
    conn: &Connection,
    report: &SiteReport,
) -> rusqlite::Result<Vec<ChangeFinding>> {
    let mut findings = Vec::new();
    traffic_changes(conn, report, &mut findings)?;

    // 3. User-triggered AI assistant reading activity (floor = 3 fetches).
    let assistant_bots: Vec<&AiCrawlerStat> = report
        .ai_crawlers
        .iter()
        .filter(|b| is_user_assistant_bot(&b.bot_name))
        .collect();
    let assistant_total = report.audience.assistants;
    if assistant_total >= 3 {
        let names = assistant_bots
            .iter()
            .take(3)
            .map(|b| format!("{} ({})", b.bot_name, b.hits))
            .collect::<Vec<_>>()
            .join(", ");
        findings.push((
            assistant_total * 2,
            ChangeFinding {
                direction: "info".into(),
                audience: "Assistants".into(),
                headline: format!("AI assistants fetched {} pages for users", assistant_total),
                detail: names,
                filter_key: Some("metric".into()),
                filter_val: Some("ai-crawlers".into()),
            },
        ));
    }

    // 4. Elevated 404 probe / broken path activity (floor = 5 hits on top 404).
    if let Some(top_err) = report.error_pages.first()
        && top_err.pageviews >= 5
    {
        findings.push((
            top_err.pageviews,
            ChangeFinding {
                direction: "warn".into(),
                audience: "Junk".into(),
                headline: format!("{} 404 hits on {}", top_err.pageviews, top_err.path),
                detail: format!(
                    "{} distinct 404 path(s) excluded from human pageviews",
                    report.error_pages.len()
                ),
                filter_key: Some("tab".into()),
                filter_val: Some("errors".into()),
            },
        ));
    }

    findings.sort_by_key(|a| std::cmp::Reverse(a.0));
    Ok(findings.into_iter().take(4).map(|(_, f)| f).collect())
}

/// Merge funnels with the same ASCII case-insensitive TOML precedence as goals.
pub fn merge_funnel_configs(
    toml_funnels: &[FunnelConfig],
    db_funnels: Vec<FunnelConfig>,
) -> Vec<FunnelConfig> {
    if toml_funnels.is_empty() {
        return db_funnels;
    }
    let mut merged: Vec<FunnelConfig> = toml_funnels.to_vec();
    let names: std::collections::HashSet<String> = toml_funnels
        .iter()
        .map(|f| f.name.to_ascii_lowercase())
        .collect();
    for f in db_funnels {
        if !names.contains(&f.name.to_ascii_lowercase()) {
            merged.push(f);
        }
    }
    merged
}

/// Canonical site report entry point shared by OSS and Cloud:
/// automatically enables `verified_only` when browser beacon data exists in `[from_ts, to_ts]`
/// (falling back to all views for logs-only sites) and evaluates configured goals under the
/// same effective filter so both surfaces stay 1-for-1 identical.
pub fn query_site_report_auto(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
    goals: &[GoalConfig],
) -> rusqlite::Result<SiteReport> {
    query_site_report_auto_with_funnels(conn, site_id, from_ts, to_ts, limit, filter, goals, &[])
}

#[allow(clippy::too_many_arguments)]
pub fn query_site_report_auto_with_funnels(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
    goals: &[GoalConfig],
    extra_funnels: &[FunnelConfig],
) -> rusqlite::Result<SiteReport> {
    automatic_report(
        conn,
        site_id,
        from_ts,
        to_ts,
        limit,
        filter,
        goals,
        extra_funnels,
        report_hours(from_ts, to_ts),
    )
}

/// Inclusive UTC calendar bounds, even when "today" ends on an exact hour.
/// The duration alone cannot distinguish that case from a rolling preset.
pub fn query_calendar_report(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
    goals: &[GoalConfig],
) -> rusqlite::Result<SiteReport> {
    query_calendar_report_with_funnels(conn, site_id, from_ts, to_ts, limit, filter, goals, &[])
}

/// Explicit inclusive calendar bounds, even when the last second is exactly HH:00:00.
#[allow(clippy::too_many_arguments)]
pub fn query_calendar_report_with_funnels(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
    goals: &[GoalConfig],
    extra_funnels: &[FunnelConfig],
) -> rusqlite::Result<SiteReport> {
    let first = from_ts - from_ts.rem_euclid(3600);
    let last = to_ts - to_ts.rem_euclid(3600);
    automatic_report(
        conn,
        site_id,
        from_ts,
        to_ts,
        limit,
        filter,
        goals,
        extra_funnels,
        aligned_hours(first, last),
    )
}

#[allow(clippy::too_many_arguments)]
fn automatic_report(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    filter: &ReportFilter,
    goals: &[GoalConfig],
    extra_funnels: &[FunnelConfig],
    hours: ReportHours,
) -> rusqlite::Result<SiteReport> {
    let mut effective = filter.clone();
    effective.verified_only = browser_data_in_hours(conn, site_id, hours.current_start, to_ts)?;
    let mut report = report_in_hours(conn, site_id, from_ts, to_ts, limit, &effective, hours)?;
    let report_from = report.overview.from_ts;
    if !goals.is_empty() {
        report.goals = query_goals(
            conn,
            site_id,
            goals,
            report_from,
            to_ts,
            &effective,
            report.overview.unique_visitors,
        )?;
    }
    if !filter.has_drilldown() {
        report.changes = compute_change_findings(conn, &report)?;
    }
    let db_funnels = query_site_funnels_config(conn, site_id)?;
    let funnel_configs = merge_funnel_configs(extra_funnels, db_funnels);
    if !funnel_configs.is_empty() {
        report.funnels = query_funnels(
            conn,
            site_id,
            &funnel_configs,
            report_from,
            to_ts,
            &effective,
        )?;
    }
    Ok(report)
}

/// Agent heartbeat row enriched with the list of site IDs the agent has reported for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHealthRow {
    pub agent_id: String,
    pub last_seen_ts: i64,
    pub version: String,
    pub spool_depth: i64,
    #[serde(default)]
    pub last_delivery_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<crate::delivery::Health>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_received_ts: Option<i64>,
    pub events_total: i64,
    pub sites: Vec<String>,
}

/// Sitewide sources seen in the last 720 hourly buckets. For badges only.
/// Never use this to select an analytics denominator or infer tracker health.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RecentSources {
    pub browser: bool,
    pub server: bool,
}

pub fn recent_sources(
    conn: &Connection,
    site_id: &str,
    now: i64,
) -> rusqlite::Result<RecentSources> {
    let from = now - now.rem_euclid(3600) - 719 * 3600;
    // Rollups survive raw retention. Only raw server evidence can establish
    // that bot-only traffic came from logs rather than a JS beacon.
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM stats_hourly WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3
                        AND (hybrid_views>0 OR js_only_views>0)),
                CASE WHEN EXISTS(SELECT 1 FROM stats_hourly WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3
                                 AND (hybrid_views>0 OR server_only_views>0)) THEN 1
                     ELSE EXISTS(SELECT 1 FROM raw_events WHERE site_id=?1 AND ts BETWEEN ?2 AND ?3
                                 AND source IN ('server','hybrid')) END",
        params![site_id, from, now],
        |r| Ok(RecentSources { browser: r.get(0)?, server: r.get(1)? }),
    )
}

/// Per-site summary card data for the cross-property overview dashboard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteCardData {
    #[serde(default)]
    pub recent_sources: RecentSources,
    #[serde(default)]
    pub has_server: bool,
    pub site_id: String,
    pub overview: OverviewStats,
    pub previous: OverviewStats,
    pub live_visitors: i64,
    pub timeseries: Vec<TimeseriesPoint>,
    pub agents: Vec<AgentStatus>,
    pub errors_5xx_24h: i64,
    pub total_hits_24h: i64,
}

/// Query all agents with their associated site IDs from `agent_sites`.
pub fn query_agents_with_sites(conn: &Connection) -> rusqlite::Result<Vec<AgentHealthRow>> {
    let agents = query_agents(conn)?;
    let mut site_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut stmt =
        conn.prepare("SELECT agent_id, site_id FROM agent_sites ORDER BY site_id ASC")?;
    for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (aid, sid) = row?;
        site_map.entry(aid).or_default().push(sid);
    }
    Ok(agents
        .into_iter()
        .map(|a| {
            let sites = site_map.remove(&a.agent_id).unwrap_or_default();
            AgentHealthRow {
                agent_id: a.agent_id,
                last_seen_ts: a.last_seen_ts,
                version: a.version,
                spool_depth: a.spool_depth,
                last_delivery_ts: a.last_delivery_ts,
                health: a.health,
                health_received_ts: a.health_received_ts,
                events_total: a.events_total,
                sites,
            }
        })
        .collect())
}

/// Query 5xx error count and total raw hits for one site over the last 24h using `(site_id, ts)` index.
pub fn query_site_errors_24h_for_site(
    conn: &Connection,
    site_id: &str,
    since_ts: i64,
) -> rusqlite::Result<(i64, i64)> {
    conn.query_row(
        "SELECT COALESCE(SUM(CASE WHEN status >= 500 AND status < 600 THEN 1 ELSE 0 END), 0),
                COUNT(*)
         FROM raw_events
         WHERE site_id = ?1 AND ts >= ?2",
        params![site_id, since_ts],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
}

/// Overview where `pageviews`, `unique_visitors`, and `ai_referral_views` reflect exact
/// browser-confirmed (`hybrid` + `js`) traffic over `[from_ts, to_ts]`, while preserving
/// `server_only_views`, `ai_crawler_hits`, and `bot_hits` from hourly rollups.
/// Used identically by both `query_fleet_overview` and `query_site_report_filtered` so
/// Overview and Site Dashboard numbers and deltas match 1-for-1.
fn query_verified_overview_rollup(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<OverviewStats> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);
    let min_raw_ts: Option<i64> = conn.query_row(
        "SELECT MIN(ts) FROM raw_events WHERE site_id = ?1",
        params![site_id],
        |r| r.get(0),
    )?;
    let (mut pv, mut uv, mut hybrid, mut js_only, mut ai_ref): (i64, i64, i64, i64, i64) = conn.query_row(
        "SELECT
            COUNT(*),
            COUNT(DISTINCT visitor_hash),
            COALESCE(SUM(CASE WHEN source = 'hybrid' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN source = 'js' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN ai_referral IS NOT NULL AND ai_referral != '' THEN 1 ELSE 0 END), 0)
         FROM raw_events
         WHERE site_id = ?1
           AND traffic_kind = 'human'
           AND event_name IS NULL
           AND status < 500
           AND source IN ('hybrid', 'js')
           AND ts >= ?2 AND ts <= ?3",
        params![site_id, from_ts, to_ts],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    // When the requested window starts before the oldest surviving raw event (e.g. 90d comparison
    // window or a window straddling raw_events retention), fall back to permanent hourly rollups
    // and `daily_visitors` whenever rollups hold more verified views than the surviving raw slice.
    let window_predates_raw = min_raw_ts.is_none_or(|m| from_ts < m);
    if window_predates_raw {
        let (rh, rj): (i64, i64) = conn.query_row(
            "SELECT COALESCE(SUM(hybrid_views), 0), COALESCE(SUM(js_only_views), 0)
             FROM stats_hourly
             WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
            params![site_id, from_hour, to_hour],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if rh + rj > pv {
            hybrid = rh;
            js_only = rj;
            pv = rh + rj;
            let from_day = crate::hash::utc_day(from_ts);
            let to_day = crate::hash::utc_day(to_ts);
            uv = conn.query_row(
                "SELECT COUNT(DISTINCT visitor_hash)
                 FROM daily_visitors
                 WHERE site_id = ?1 AND day >= ?2 AND day <= ?3 AND js_verified = 1",
                params![site_id, from_day, to_day],
                |r| r.get(0),
            )?;
            ai_ref = conn.query_row(
                "SELECT COALESCE(SUM(verified_ai_referrals), 0)
                 FROM stats_hourly
                 WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
                params![site_id, from_hour, to_hour],
                |r| r.get(0),
            )?;
        }
    }
    let server_only_views: i64 = conn.query_row(
        "SELECT COALESCE(SUM(server_only_views), 0)
         FROM stats_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
        params![site_id, from_hour, to_hour],
        |r| r.get(0),
    )?;
    let (ai_crawler_hits, impersonated_hits): (i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(signed_hits + address_verified_hits + declared_hits), 0),
            COALESCE(SUM(impersonated_hits), 0)
         FROM stats_ai_crawlers_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
        params![site_id, from_hour, to_hour],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let regular_bot_hits: i64 = conn.query_row(
        "SELECT COALESCE(SUM(hits), 0)
         FROM stats_bots_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3",
        params![site_id, from_hour, to_hour],
        |r| r.get(0),
    )?;
    let bot_hits = regular_bot_hits + impersonated_hits;
    Ok(OverviewStats {
        site_id: site_id.to_string(),
        from_ts,
        to_ts,
        pageviews: pv,
        unique_visitors: uv,
        hybrid_views: hybrid,
        js_only_views: js_only,
        server_only_views,
        ai_referral_views: ai_ref,
        ai_crawler_hits,
        bot_hits,
    })
}

/// Fast rollup-based hourly timeseries where `pageviews` reflects browser-confirmed (`hybrid` + `js`) views.
fn query_verified_timeseries_rollup(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<Vec<TimeseriesPoint>> {
    let from_hour = from_ts - from_ts.rem_euclid(3600);
    let to_hour = to_ts - to_ts.rem_euclid(3600);
    let mut map: BTreeMap<i64, TimeseriesPoint> = BTreeMap::new();
    for pt in query_timeseries(conn, site_id, from_ts, to_ts)? {
        map.insert(
            pt.hour_ts,
            TimeseriesPoint {
                hour_ts: pt.hour_ts,
                pageviews: 0,
                ai_crawler_hits: pt.ai_crawler_hits,
                bot_hits: pt.bot_hits,
            },
        );
    }
    let mut stmt = conn.prepare(
        "SELECT hour_ts, COALESCE(SUM(hybrid_views + js_only_views), 0)
         FROM stats_hourly
         WHERE site_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
         GROUP BY hour_ts",
    )?;
    for row in stmt.query_map(params![site_id, from_hour, to_hour], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (h, pv) = row?;
        map.entry(h)
            .or_insert(TimeseriesPoint {
                hour_ts: h,
                pageviews: 0,
                ai_crawler_hits: 0,
                bot_hits: 0,
            })
            .pageviews = pv;
    }
    Ok(map.into_values().collect())
}

/// Query cross-property overview data for all configured sites plus fleet agent health.
/// `overview.pageviews` and `overview.unique_visitors` always reflect browser-confirmed (`hybrid` + `js`)
/// traffic, while `server_only_views` and `bot_hits` provide server-request totals.
pub fn query_fleet_overview(
    conn: &Connection,
    site_ids: &[String],
    from_ts: i64,
    to_ts: i64,
) -> rusqlite::Result<(Vec<SiteCardData>, Vec<AgentHealthRow>)> {
    fleet_with_clock(conn, site_ids, from_ts, to_ts, to_ts, false)
}

/// Historical analytics must not move the health or capture clocks.
pub fn fleet_at(
    conn: &Connection,
    site_ids: &[String],
    from_ts: i64,
    to_ts: i64,
    now: i64,
) -> rusqlite::Result<(Vec<SiteCardData>, Vec<AgentHealthRow>)> {
    fleet_with_clock(conn, site_ids, from_ts, to_ts, now, true)
}

fn fleet_with_clock(
    conn: &Connection,
    site_ids: &[String],
    from_ts: i64,
    to_ts: i64,
    now: i64,
    calendar: bool,
) -> rusqlite::Result<(Vec<SiteCardData>, Vec<AgentHealthRow>)> {
    // Align current and previous periods identically to `query_site_report_filtered`
    // (N hourly buckets vs N hourly buckets, zero boundary overlap).
    let ReportHours {
        current_start: cur_from,
        previous_start: prev_from,
        previous_end: prev_to,
    } = if calendar {
        aligned_hours(from_ts, to_ts - to_ts.rem_euclid(3600))
    } else {
        report_hours(from_ts, to_ts)
    };
    let (prev_from, prev_to) = if calendar && to_ts - cur_from < 86400 {
        (cur_from - 86400, to_ts - 86400)
    } else {
        (prev_from, prev_to)
    };

    let agents = query_agents_with_sites(conn)?;

    let mut cards = Vec::with_capacity(site_ids.len());
    for site_id in site_ids {
        let overview = query_verified_overview_rollup(conn, site_id, cur_from, to_ts)?;
        let previous = query_verified_overview_rollup(conn, site_id, prev_from, prev_to)?;
        // Sites with browser data plot verified views; log-only sites plot unverified server requests.
        let timeseries = if overview.has_browser_data() {
            query_verified_timeseries_rollup(conn, site_id, cur_from, to_ts)?
        } else {
            query_timeseries(conn, site_id, cur_from, to_ts)?
        };
        let live_visitors = if overview.has_browser_data() {
            query_live_visitors_verified(conn, site_id, now - 300)?
        } else {
            0
        };
        let site_agents = query_agents_for_site(conn, site_id)?;
        let (errors_5xx_24h, total_hits_24h) =
            query_site_errors_24h_for_site(conn, site_id, now - 86_400)?;

        cards.push(SiteCardData {
            recent_sources: recent_sources(conn, site_id, now)?,
            has_server: readership::has_server_data(conn, &overview)?,
            site_id: site_id.clone(),
            overview,
            previous,
            live_visitors,
            timeseries,
            agents: site_agents,
            errors_5xx_24h,
            total_hits_24h,
        });
    }

    Ok((cards, agents))
}

/// Evaluate configured goals (page path or custom event) over `[from_ts, to_ts]`,
/// applying the same `ReportFilter` predicates as `query_site_report_filtered` so conversion
/// rates stay accurate under drill-down filters.
pub fn query_goals(
    conn: &Connection,
    site_id: &str,
    goals: &[GoalConfig],
    from_ts: i64,
    to_ts: i64,
    filter: &ReportFilter,
    total_unique_visitors: i64,
) -> rusqlite::Result<Vec<GoalStat>> {
    let mut out = Vec::with_capacity(goals.len());
    for g in goals {
        let (kind, target, conversions, unique_visitors) = if let Some(ref ev) = g.event {
            let sql = format!(
                "SELECT COUNT(*), COUNT(DISTINCT visitor_hash)
                 FROM raw_events
                 WHERE site_id = :site_id
                   AND traffic_kind = 'human'
                   AND event_name = :target
                   AND ts >= :from_ts AND ts <= :to_ts
                   {RAW_FILTER_SQL}"
            );
            let (c, u): (i64, i64) = conn.query_row(
                &sql,
                rusqlite::named_params! {
                    ":site_id": site_id,
                    ":target": ev,
                    ":from_ts": from_ts,
                    ":to_ts": to_ts,
                    ":page": filter.page.as_deref(),
                    ":referrer": filter.referrer.as_deref(),
                    ":country": filter.country.as_deref(),
                    ":region": filter.region.as_deref(),
                    ":city": filter.city.as_deref(),
                    ":browser": filter.browser.as_deref(),
                    ":os": filter.os.as_deref(),
                    ":device": filter.device.as_deref(),
                    ":utm_source": filter.utm_source.as_deref(),
                    ":utm_campaign": filter.utm_campaign.as_deref(),
                    ":verified_only": filter.verified_only as i64,
                },
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            ("event".to_string(), ev.clone(), c, u)
        } else if let Some(ref p) = g.path {
            let (match_clause, target_val) = if let Some(prefix) = p.strip_suffix('*') {
                ("substr(path, 1, length(:target)) = :target", prefix)
            } else {
                ("path = :target", p.as_str())
            };
            let sql = format!(
                "SELECT COUNT(*), COUNT(DISTINCT visitor_hash)
                 FROM raw_events
                 WHERE site_id = :site_id
                   AND traffic_kind = 'human'
                   AND event_name IS NULL
                   {RAW_HUMAN_STATUS_SQL}
                   AND {match_clause}
                   AND ts >= :from_ts AND ts <= :to_ts
                   {RAW_FILTER_SQL}"
            );
            let (c, u): (i64, i64) = conn.query_row(
                &sql,
                rusqlite::named_params! {
                    ":site_id": site_id,
                    ":target": target_val,
                    ":from_ts": from_ts,
                    ":to_ts": to_ts,
                    ":page": filter.page.as_deref(),
                    ":referrer": filter.referrer.as_deref(),
                    ":country": filter.country.as_deref(),
                    ":region": filter.region.as_deref(),
                    ":city": filter.city.as_deref(),
                    ":browser": filter.browser.as_deref(),
                    ":os": filter.os.as_deref(),
                    ":device": filter.device.as_deref(),
                    ":utm_source": filter.utm_source.as_deref(),
                    ":utm_campaign": filter.utm_campaign.as_deref(),
                    ":verified_only": filter.verified_only as i64,
                },
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            ("page".to_string(), p.clone(), c, u)
        } else {
            continue;
        };

        let conversion_rate_pct = if total_unique_visitors > 0 {
            ((unique_visitors as f64 / total_unique_visitors as f64) * 100.0).min(100.0)
        } else {
            0.0
        };
        out.push(GoalStat {
            name: g.name.clone(),
            kind,
            target,
            conversions,
            unique_visitors,
            conversion_rate_pct,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountRow {
    pub label: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceTimePoint {
    pub hour_ts: i64,
    pub value: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiReferralsSlice {
    pub unique_visitors: i64,
    pub by_engine: Vec<CountRow>,
    pub top_pages: Vec<CountRow>,
    pub timeseries: Vec<SliceTimePoint>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiCrawlersSlice {
    pub top_paths: Vec<CountRow>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestsSlice {
    pub status_buckets: Vec<CountRow>,
    pub top_bots: Vec<CountRow>,
    pub top_paths: Vec<CountRow>,
    pub errors_4xx: i64,
    pub errors_5xx: i64,
    pub timeseries: Vec<SliceTimePoint>,
}

pub fn query_visitors_timeseries(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    verified_only: bool,
) -> rusqlite::Result<Vec<SliceTimePoint>> {
    query_filtered_visitors_timeseries(
        conn,
        site_id,
        from_ts,
        to_ts,
        &ReportFilter {
            verified_only,
            ..Default::default()
        },
    )
}

pub fn query_filtered_visitors_timeseries(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    filter: &ReportFilter,
) -> rusqlite::Result<Vec<SliceTimePoint>> {
    distinct_visitor_buckets(conn, site_id, from_ts, to_ts, filter, 3600)
}

#[derive(Debug, Serialize)]
pub struct VisitorSeries {
    pub points: Vec<SliceTimePoint>,
    pub step_seconds: i64,
    pub partial: bool,
}

/// Dense UTC buckets over the supported portion of a report. Do not sum
/// hourly distinct counts. Earlier complete UTC days can use daily_visitors,
/// but partial days and drilldowns require retained raw rows.
pub fn visitor_series(
    conn: &Connection,
    report: &SiteReport,
    filter: &ReportFilter,
    raw_since: i64,
) -> rusqlite::Result<VisitorSeries> {
    let ov = &report.overview;
    let (from, to) = (ov.from_ts, ov.to_ts);
    let span = to - from;
    let step = if span < 7 * 86400 {
        3600
    } else if span < 31 * 86400 {
        21600
    } else {
        86400
    };
    let mut effective = filter.clone();
    effective.verified_only = report.readership.has_browser;
    let first = from - from.rem_euclid(step);
    // Increasing retention cannot bring back pruned rows. Only move the
    // boundary if rollups prove there was earlier traffic (a new site can
    // legitimately have a long run of zeros before its first event).
    let oldest: Option<i64> = conn.query_row(
        "SELECT MIN(ts) FROM raw_events WHERE site_id=?1",
        [&ov.site_id],
        |r| r.get(0),
    )?;
    let first_hour = oldest.map(|ts| ts - ts.rem_euclid(3600)).unwrap_or(to + 1);
    let raw_since = if first_hour > raw_since.max(from)
        && conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM stats_hourly WHERE site_id=?1
             AND hour_ts >= ?3 AND hour_ts < ?2 AND pageviews > 0)",
            params![ov.site_id, first_hour, raw_since.max(from)],
            |r| r.get::<_, bool>(0),
        )? {
        first_hour
    } else {
        raw_since
    };
    let raw_from = if from >= raw_since {
        from
    } else {
        raw_since + (-raw_since).rem_euclid(step)
    };
    let raw = if raw_from <= to {
        distinct_visitor_buckets(conn, &ov.site_id, raw_from, to, &effective, step)?
    } else {
        Vec::new()
    };
    let counts: BTreeMap<_, _> = raw.into_iter().map(|p| (p.hour_ts, p.value)).collect();

    let daily = if step == 86400 && !filter.has_drilldown() && from < raw_since {
        let mut stmt = conn.prepare(
            "SELECT day, COUNT(*) FROM daily_visitors WHERE site_id=?1
             AND day BETWEEN ?2 AND ?3 AND (?4=0 OR js_verified=1) GROUP BY day",
        )?;
        stmt.query_map(
            params![
                ov.site_id,
                utc_day(from),
                utc_day(to.min(raw_from - 1)),
                effective.verified_only
            ],
            |r| Ok((r.get::<_, i32>(0)?, r.get::<_, i64>(1)?)),
        )?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?
        .into()
    } else {
        None
    };
    let mut partial = false;
    let mut points = Vec::new();
    for hour_ts in (first..=to).step_by(step as usize) {
        let value = if hour_ts.max(from) >= raw_from {
            counts.get(&hour_ts).copied().unwrap_or(0)
        } else if let Some(days) = &daily
            && hour_ts >= from
            && hour_ts + step - 1 <= to
        {
            days.get(&utc_day(hour_ts)).copied().unwrap_or(0)
        } else {
            partial = true;
            continue;
        };
        points.push(SliceTimePoint { hour_ts, value });
    }
    Ok(VisitorSeries {
        points,
        step_seconds: step,
        partial,
    })
}

fn distinct_visitor_buckets(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    filter: &ReportFilter,
    step: i64,
) -> rusqlite::Result<Vec<SliceTimePoint>> {
    let sql = format!(
        "SELECT (ts / :step) * :step AS hour_ts, COUNT(DISTINCT visitor_hash)
         FROM raw_events
         WHERE site_id = :site_id AND ts BETWEEN :from_ts AND :to_ts
           AND traffic_kind = 'human' AND event_name IS NULL
           {RAW_HUMAN_STATUS_SQL} {RAW_FILTER_SQL}
         GROUP BY hour_ts ORDER BY hour_ts ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::named_params! {
        ":step":step, ":site_id": site_id, ":from_ts": from_ts, ":to_ts": to_ts,
        ":page": filter.page, ":referrer": filter.referrer, ":country": filter.country,
        ":region": filter.region, ":city": filter.city, ":browser": filter.browser, ":os": filter.os,
        ":device": filter.device, ":utm_source": filter.utm_source, ":utm_campaign": filter.utm_campaign,
        ":verified_only": filter.verified_only,
    }, |r| {
        Ok(SliceTimePoint {
            hour_ts: r.get(0)?,
            value: r.get(1)?,
        })
    })?;
    rows.collect()
}

pub fn query_ai_referrals_slice(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
    verified_only: bool,
) -> rusqlite::Result<AiReferralsSlice> {
    let source_clause = if verified_only {
        " AND source IN ('hybrid', 'js')"
    } else {
        ""
    };
    let base_where = format!(
        "site_id = ?1
           AND ts >= ?2 AND ts <= ?3
           AND traffic_kind = 'human'
           AND event_name IS NULL
           {RAW_HUMAN_STATUS_SQL}
           AND ai_referral IS NOT NULL AND ai_referral != ''
           {source_clause}"
    );

    let unique_visitors: i64 = conn.query_row(
        &format!("SELECT COUNT(DISTINCT visitor_hash) FROM raw_events WHERE {base_where}"),
        params![site_id, from_ts, to_ts],
        |r| r.get(0),
    )?;

    let mut stmt_eng = conn.prepare(&format!(
        "SELECT ai_referral, COUNT(*) AS c
         FROM raw_events
         WHERE {base_where}
         GROUP BY ai_referral
         ORDER BY c DESC
         LIMIT ?4"
    ))?;
    let by_engine = stmt_eng
        .query_map(params![site_id, from_ts, to_ts, limit as i64], |r| {
            Ok(CountRow {
                label: r.get(0)?,
                count: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut stmt_pages = conn.prepare(&format!(
        "SELECT path, COUNT(*) AS c
         FROM raw_events
         WHERE {base_where}
         GROUP BY path
         ORDER BY c DESC
         LIMIT ?4"
    ))?;
    let top_pages = stmt_pages
        .query_map(params![site_id, from_ts, to_ts, limit as i64], |r| {
            Ok(CountRow {
                label: r.get(0)?,
                count: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut stmt_ts = conn.prepare(&format!(
        "SELECT (ts / 3600) * 3600 AS hour_ts, COUNT(*) AS c
         FROM raw_events
         WHERE {base_where}
         GROUP BY hour_ts
         ORDER BY hour_ts ASC"
    ))?;
    let timeseries = stmt_ts
        .query_map(params![site_id, from_ts, to_ts], |r| {
            Ok(SliceTimePoint {
                hour_ts: r.get(0)?,
                value: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(AiReferralsSlice {
        unique_visitors,
        by_engine,
        top_pages,
        timeseries,
    })
}

pub fn query_ai_crawlers_slice(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<AiCrawlersSlice> {
    let mut stmt = conn.prepare(
        "SELECT path, COUNT(*) AS c
         FROM raw_events
         WHERE site_id = ?1
           AND ts >= ?2 AND ts <= ?3
           AND traffic_kind = 'ai_crawler' AND COALESCE(basis,'') != 'impersonated'
         GROUP BY path
         ORDER BY c DESC
         LIMIT ?4",
    )?;
    let top_paths = stmt
        .query_map(params![site_id, from_ts, to_ts, limit as i64], |r| {
            Ok(CountRow {
                label: r.get(0)?,
                count: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(AiCrawlersSlice { top_paths })
}

pub fn query_requests_slice(
    conn: &Connection,
    site_id: &str,
    from_ts: i64,
    to_ts: i64,
    limit: usize,
) -> rusqlite::Result<RequestsSlice> {
    let mut stmt_status = conn.prepare(
        "SELECT
            CASE
                WHEN status >= 200 AND status < 300 THEN '2xx'
                WHEN status >= 300 AND status < 400 THEN '3xx'
                WHEN status >= 400 AND status < 500 THEN '4xx'
                WHEN status >= 500 THEN '5xx'
                ELSE 'Other'
            END AS bucket,
            COUNT(*) AS c
         FROM raw_events
         WHERE site_id = ?1
           AND ts >= ?2 AND ts <= ?3
           AND source IN ('server', 'pixel')
           AND traffic_kind != 'ai_crawler'
         GROUP BY bucket
         ORDER BY bucket ASC",
    )?;
    let status_buckets = stmt_status
        .query_map(params![site_id, from_ts, to_ts], |r| {
            Ok(CountRow {
                label: r.get(0)?,
                count: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let errors_4xx = status_buckets
        .iter()
        .find(|b| b.label == "4xx")
        .map(|b| b.count)
        .unwrap_or(0);
    let errors_5xx = status_buckets
        .iter()
        .find(|b| b.label == "5xx")
        .map(|b| b.count)
        .unwrap_or(0);

    let mut stmt_bots = conn.prepare(
        "SELECT COALESCE(NULLIF(bot_name, ''), 'Automated / Unknown') AS name, COUNT(*) AS c
         FROM raw_events
         WHERE site_id = ?1
           AND ts >= ?2 AND ts <= ?3
           AND traffic_kind = 'bot'
         GROUP BY name
         ORDER BY c DESC
         LIMIT ?4",
    )?;
    let top_bots = stmt_bots
        .query_map(params![site_id, from_ts, to_ts, limit as i64], |r| {
            Ok(CountRow {
                label: r.get(0)?,
                count: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut stmt_paths = conn.prepare(
        "SELECT path, COUNT(*) AS c
         FROM raw_events
         WHERE site_id = ?1
           AND ts >= ?2 AND ts <= ?3
           AND source IN ('server', 'pixel')
           AND traffic_kind != 'ai_crawler'
           AND NOT (traffic_kind = 'human' AND status >= 500)
         GROUP BY path
         ORDER BY c DESC
         LIMIT ?4",
    )?;
    let top_paths = stmt_paths
        .query_map(params![site_id, from_ts, to_ts, limit as i64], |r| {
            Ok(CountRow {
                label: r.get(0)?,
                count: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut stmt_ts = conn.prepare(
        "SELECT (ts / 3600) * 3600 AS hour_ts, COUNT(*) AS c
         FROM raw_events
         WHERE site_id = ?1
           AND ts >= ?2 AND ts <= ?3
           AND source IN ('server', 'pixel')
           AND traffic_kind != 'ai_crawler'
           AND NOT (traffic_kind = 'human' AND status >= 500)
         GROUP BY hour_ts
         ORDER BY hour_ts ASC",
    )?;
    let timeseries = stmt_ts
        .query_map(params![site_id, from_ts, to_ts], |r| {
            Ok(SliceTimePoint {
                hour_ts: r.get(0)?,
                value: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(RequestsSlice {
        status_buckets,
        top_bots,
        top_paths,
        errors_4xx,
        errors_5xx,
        timeseries,
    })
}

#[cfg(test)]
mod geo_tests {
    use super::*;

    fn event_with_geo(
        city: Option<&str>,
        region: Option<&str>,
        country: Option<&str>,
    ) -> RecentEvent {
        RecentEvent {
            ts: 0,
            path: "/".into(),
            status: 200,
            bytes: 0,
            referrer_host: None,
            traffic_kind: "human".into(),
            bot_name: None,
            ai_referral: None,
            country: country.map(str::to_owned),
            region: region.map(str::to_owned),
            city: city.map(str::to_owned),
            browser: None,
            os: None,
            device: None,
            source: "js".into(),
            event_name: None,
            agent_id: None,
            basis: None,
            signature: None,
            signature_reason: None,
            address_check: None,
        }
    }

    #[test]
    fn geo_location_formatting_includes_region_and_deduplicates_city_states() {
        assert_eq!(
            GeoLocationStat {
                country: "US".into(),
                region: "TX".into(),
                city: "Tyler".into(),
                hits: 1,
            }
            .format_label(),
            "Tyler, TX · US"
        );
        assert_eq!(
            GeoLocationStat {
                country: "SG".into(),
                region: "Singapore".into(),
                city: "Singapore".into(),
                hits: 1,
            }
            .format_label(),
            "Singapore · SG"
        );
        assert_eq!(
            event_with_geo(Some("Portland"), Some("OR"), Some("US")).location_label(),
            Some("Portland, OR, US".into())
        );
        assert_eq!(
            event_with_geo(Some("Portland"), Some("OR"), Some("US")).format_location(),
            "Portland, OR (US)"
        );
        assert_eq!(
            event_with_geo(Some("Singapore"), Some("Singapore"), Some("SG")).location_label(),
            Some("Singapore, SG".into())
        );
        assert_eq!(
            event_with_geo(None, Some("Texas"), Some("US")).location_label(),
            Some("Texas, US".into())
        );
        assert_eq!(event_with_geo(None, None, None).location_label(), None);
    }

    #[test]
    fn report_filter_disambiguates_same_city_by_region() {
        let db = Connection::open_in_memory().unwrap();
        crate::storage::migrations::apply_migrations(&db).unwrap();
        db.execute_batch(
            "INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source,country,region,city,bytes) VALUES
               ('s',100,X'00000000000000000000000000000001','/or',200,'human','js','US','OR','Portland',0),
               ('s',101,X'00000000000000000000000000000002','/me',200,'human','js','US','ME','Portland',0);
             INSERT INTO sessions(site_id,visitor_hash,started_ts,last_ts,entry_path,exit_path,pageviews,country,region,city) VALUES
               ('s',X'00000000000000000000000000000001',100,100,'/or','/or',1,'US','OR','Portland'),
               ('s',X'00000000000000000000000000000002',101,101,'/me','/me',1,'US','ME','Portland');",
        )
        .unwrap();
        let f = ReportFilter {
            country: Some("US".into()),
            region: Some("OR".into()),
            city: Some("Portland".into()),
            ..ReportFilter::default()
        };
        let events = recent_in_window(&db, "s", Some("all"), 10, 0, 0..=200, &f).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].path, "/or");
        assert_eq!(events[0].region.as_deref(), Some("OR"));
        let report = query_site_report_filtered(&db, "s", 0, 200, 10, &f).unwrap();
        assert_eq!(report.overview.pageviews, 1);
        assert_eq!(report.geo_locations.len(), 1);
        assert_eq!(report.geo_locations[0].region, "OR");
    }
}
