use super::*;
use derecho_core::storage::query::{
    Provider, query_goals,
    trends::{self, Dimension, Movement},
};

#[derive(Clone, Copy)]
pub(super) struct Period {
    pub end: i64,
    pub hours: i64,
    pub custom: bool,
    pub live: bool,
}
impl Period {
    pub fn new(now: i64, hours: i64, end: Option<i64>, live: bool) -> Self {
        let boundary = now - now.rem_euclid(3600);
        let custom = end.is_some_and(|e| e != boundary) || !matches!(hours, 24 | 168 | 720 | 2160);
        let live = live && end.is_none();
        let end = if live {
            now + 1
        } else {
            end.unwrap_or(boundary).clamp(hours * 3600, boundary) / 3600 * 3600
        };
        Self {
            end,
            hours,
            custom,
            live,
        }
    }
    /// Only the initial default range may auto-include the first partial hour.
    pub fn initial(
        self,
        db: &rusqlite::Connection,
        site: &str,
        explicit: bool,
    ) -> rusqlite::Result<Self> {
        if !explicit
            && !self.custom
            && !self.live
            && !trends::has_history(db, site, self.end - 3600)?
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM raw_events WHERE site_id=?1 AND ts>=?2)",
                rusqlite::params![site, self.end],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(Self::new(Utc::now().timestamp(), self.hours, None, true));
        }
        Ok(self)
    }
    pub fn start(&self) -> i64 {
        (self.end - 1) / 3600 * 3600 - (self.hours - 1) * 3600
    }
    pub fn previous_start(&self) -> i64 {
        self.start() - self.hours.max(24) * 3600
    }
    pub fn suffix(&self) -> String {
        if self.live {
            "&live=true".into()
        } else if self.custom {
            format!("&end={}", self.end)
        } else {
            "&live=false".into()
        }
    }
}

#[derive(Default)]
pub(super) struct History {
    pub chart: String,
    pub feed: trends::FeedCounts,
    pub dimensions: trends::ViewBreakdown,
    pub established: bool,
    pub pages: Vec<Movement>,
    pub refs: Vec<Movement>,
    pub campaigns: Vec<Movement>,
    pub previous: Option<SiteReport>,
    pub raw: bool,
    pub prior_raw: bool,
    pub same_sources: bool,
    pub providers: Vec<Provider>,
}
impl History {
    pub fn provider(&self, name: &str, kind: &str) -> Option<i64> {
        let prev = self.previous.as_ref()?;
        if kind == "referrals"
            && (!self.same_sources || !self.prior_raw || prev.readership.partial_referrals)
        {
            return None;
        }
        if kind != "referrals" && !prev.readership.has_server {
            return None;
        }
        Some(
            prev.readership
                .providers
                .iter()
                .find(|v| v.name == name)
                .map_or(0, |p| match kind {
                    "assistants" => p.assistants,
                    "crawlers" => p.crawlers,
                    _ => p.referrals,
                }),
        )
    }
    pub fn goal(&self, name: &str) -> Option<i64> {
        if !self.prior_raw || !self.same_sources {
            return None;
        }
        self.previous
            .as_ref()?
            .goals
            .iter()
            .find(|g| g.name == name)
            .map(|g| g.conversions)
    }
    pub fn duration_note(&self, r: &SiteReport, logs: &bool) -> &'static str {
        session_note(*logs, self.raw, r.sessions.visits)
    }

    pub fn duration_available(&self, report: &SiteReport) -> bool {
        self.raw && measurable_duration(report)
    }

    pub fn session_delta(&self, r: &SiteReport, bounce: bool) -> String {
        let Some(p) = &self.previous else {
            return String::new();
        };
        if !self.prior_raw || !self.same_sources || p.sessions.visits < 10 || r.sessions.visits < 10
        {
            return String::new();
        }
        if bounce {
            format!(
                "{:+} pp",
                r.sessions.bounce_rate_pct - p.sessions.bounce_rate_pct
            )
        } else {
            format!(
                "{:+}s",
                r.sessions.avg_duration_secs - p.sessions.avg_duration_secs
            )
        }
    }
}

fn measurable_duration(report: &SiteReport) -> bool {
    report.sessions.visits >= 10
}

pub(super) fn session_note(logs: bool, raw: bool, visits: i64) -> &'static str {
    if logs {
        "Requires browser data"
    } else if !raw {
        "Details expired"
    } else if visits < 10 {
        "Insufficient data"
    } else {
        ""
    }
}

pub(super) fn history(
    db: &rusqlite::Connection,
    r: &SiteReport,
    f: &ReportFilter,
    period: Period,
    goals: &[derecho_core::config::GoalConfig],
) -> rusqlite::Result<History> {
    let ov = &r.overview;
    let site = &ov.site_id;
    let from = period.start();
    let end = period.end - 1;
    let prior = period.previous_start();
    let prior_end = prior + period.hours * 3600 - 1;
    let raw = trends::retained(db, site, from, end)?;
    let prior_raw = raw && trends::retained(db, site, prior, prior_end)?;
    let compare =
        !period.live && trends::has_history(db, site, prior)? && (!f.has_drilldown() || prior_raw);
    let mut previous = None;
    let mut same_sources = false;
    let step = if period.hours <= 168 {
        3600
    } else if period.hours <= 720 {
        21600
    } else {
        86400
    };
    let mut prev_points = None;
    let mut providers = r.readership.providers.clone();
    if !f.verified_only {
        providers.retain(|p| p.assistants + p.crawlers > 0);
        for provider in &mut providers {
            provider.referrals = 0;
        }
        providers.sort_by_key(|p| std::cmp::Reverse(p.assistants + p.crawlers));
    }
    if compare {
        let mut pf = f.clone();
        pf.verified_only = browser_data_in_hours(db, site, prior, prior_end)?;
        same_sources = pf.verified_only == f.verified_only;
        let mut p = trends::previous_report(db, r, &pf, prior, prior_end)?;
        if prior_raw && same_sources && !goals.is_empty() {
            p.goals = query_goals(
                db,
                site,
                goals,
                prior,
                prior_end,
                &pf,
                p.overview.unique_visitors,
            )?;
        }
        for v in &p.readership.providers {
            let requests =
                r.readership.has_server && p.readership.has_server && v.assistants + v.crawlers > 0;
            let referrals = f.verified_only
                && same_sources
                && prior_raw
                && !p.readership.partial_referrals
                && !r.readership.partial_referrals
                && v.referrals > 0;
            if (requests || referrals) && !providers.iter().any(|c| c.name == v.name) {
                providers.push(Provider {
                    name: v.name.clone(),
                    ..Default::default()
                });
            }
        }
        let mut points = trends::buckets(db, &p, &pf, step, prior_raw)?;
        if !measurable_duration(&p) {
            for bucket in &mut points {
                bucket.bounce = None;
                bucket.duration = None;
            }
        }
        prev_points = Some(points);
        previous = Some(p);
    }
    let current = trends::buckets(db, r, f, step, raw)?;
    let bands = if !f.has_drilldown() && !period.live {
        let mut bands = trends::weekly_bands(db, site, from, end, step)?;
        if !f.verified_only {
            // Log-only slices count unverified requests, not browser pageviews.
            bands.retain(|key, _| *key == "ai");
        }
        bands
    } else {
        Default::default()
    };
    let chart = serde_json::json!({
        "from": from, "end": period.end, "step": step,
        "current": current, "previous": prev_points, "bands": bands,
        "annotations": r.annotations,
        "same": same_sources,
        "server": previous.as_ref().is_some_and(|p| p.readership.has_server) && r.readership.has_server
    }).to_string();
    let comparable = compare && same_sources && (prior_raw || f.is_empty());
    Ok(History {
        feed: trends::feed_counts(db, ov, f)?,
        dimensions: if raw {
            trends::view_breakdown(db, ov, f)?
        } else {
            trends::ViewBreakdown::default()
        },
        chart,
        established: trends::has_history(db, site, Utc::now().timestamp())?,
        raw,
        prior_raw,
        same_sources,
        previous,
        providers,
        pages: trends::movements(db, ov, f, Dimension::Pages, compare && same_sources)?,
        refs: trends::movements(db, ov, f, Dimension::Referrers, comparable)?,
        campaigns: trends::movements(
            db,
            ov,
            f,
            Dimension::Campaigns,
            compare && (!f.has_drilldown() || same_sources),
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equal_elapsed_hours_with_disjoint_boundaries() {
        let now = 100 * 86400 + 14 * 3600 + 1723;
        let today = Period::new(now, 14, None, false);
        assert_eq!(today.start(), 100 * 86400);
        assert_eq!(today.end, now - 1723);
        let yesterday = Period::new(now, 14, Some(today.end - 86400), false);
        assert_eq!(yesterday.start(), 99 * 86400);
        assert_eq!(today.previous_start(), yesterday.start());
        assert_eq!(yesterday.end - yesterday.start(), today.end - today.start());
        assert_eq!(Period::new(now, 24, None, true).end, now + 1);
        assert_eq!(Period::new(now, 24, Some(i64::MAX), false).end, today.end);
        assert_eq!(format_delta(4, 1).as_deref(), Some("+3"));
        assert_eq!(format_delta(110, 100).as_deref(), Some("+10%"));
    }
}
