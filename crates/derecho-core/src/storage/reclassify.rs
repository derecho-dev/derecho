use crate::agents::{AddressPolicy, catalog_version, classify_ua_products, role_for_agent};
use crate::hash::utc_day;
use crate::storage::writer::MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR;
use crate::wire::{AddressCheck, ClassificationBasis, TrafficKind};
use chrono::Utc;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const DEFAULT_RECLASSIFY_BATCH_SIZE: usize = 1000;
const SESSION_TIMEOUT_SECS: i64 = 1800;

#[derive(Debug, Clone)]
pub struct ReclassifyOptions {
    pub site_id: Option<String>,
    pub dry_run: bool,
    pub retention_days: u32,
    pub batch_size: usize,
}

impl Default for ReclassifyOptions {
    fn default() -> Self {
        Self {
            site_id: None,
            dry_run: false,
            retention_days: 90,
            batch_size: DEFAULT_RECLASSIFY_BATCH_SIZE,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReclassifyReport {
    pub target_catalog_version: String,
    pub dry_run: bool,
    pub scanned: usize,
    pub changed: usize,
    pub affected_hours: usize,
    pub affected_sites: Vec<String>,
    /// Counts of events that moved between audiences, keyed as `"<from>-><to>"`
    /// (e.g. `"junk->assistants"`, `"people->crawlers"`).
    pub audience_moves: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Audience {
    People,
    Assistants,
    Crawlers,
    Junk,
}

impl Audience {
    fn as_str(self) -> &'static str {
        match self {
            Self::People => "people",
            Self::Assistants => "assistants",
            Self::Crawlers => "crawlers",
            Self::Junk => "junk",
        }
    }
}

fn audience_of(
    traffic_kind: &str,
    bot_name: Option<&str>,
    basis: Option<ClassificationBasis>,
) -> Audience {
    if traffic_kind == "human" {
        return Audience::People;
    }
    if traffic_kind == "ai_crawler" {
        let effective_basis = basis.unwrap_or(ClassificationBasis::Declared);
        if !effective_basis.counts_as_ai_audience() {
            return Audience::Junk;
        }
        let name = bot_name.unwrap_or("");
        if role_for_agent(name).is_assistant() {
            return Audience::Assistants;
        }
        return Audience::Crawlers;
    }
    Audience::Junk
}

struct StoredRow {
    id: i64,
    site_id: String,
    ts: i64,
    status: i64,
    bytes: i64,
    visitor_hash: Option<Vec<u8>>,
    traffic_kind: String,
    bot_name: Option<String>,
    agent_id: Option<String>,
    basis: Option<ClassificationBasis>,
    ua_products: Option<String>,
    address_check: Option<AddressCheck>,
}

#[derive(Clone)]
struct DerivedVerdict {
    traffic_kind: &'static str,
    bot_name: Option<String>,
    agent_id: Option<String>,
    basis: ClassificationBasis,
}

/// Delta for `stats_ai_crawlers_hourly` used when an hour contains pre-V12 legacy AI rows
/// (`basis IS NULL`) so rebuilding that boundary hour never destroys migrated verified/spoofed counts.
#[derive(Clone)]
struct AiRollupDelta {
    bot_name: String,
    status_class: i64,
    bytes_delta: i64,
    hits_delta: i64,
    verified_delta: i64,
    spoofed_delta: i64,
    signed_delta: i64,
    address_verified_delta: i64,
    declared_delta: i64,
    impersonated_delta: i64,
    excluded_delta: i64,
}

fn ai_rollup_contribution(
    traffic_kind: &str,
    bot_name: Option<&str>,
    basis: Option<ClassificationBasis>,
    status: i64,
    bytes: i64,
    sign: i64,
) -> Option<AiRollupDelta> {
    let status_class = (status / 100) * 100;
    if traffic_kind == "ai_crawler" {
        let eff_basis = match basis {
            Some(
                b @ (ClassificationBasis::Signed
                | ClassificationBasis::AddressVerified
                | ClassificationBasis::Declared
                | ClassificationBasis::Impersonated),
            ) => b,
            _ => ClassificationBasis::Declared,
        };
        let signed = (eff_basis == ClassificationBasis::Signed) as i64 * sign;
        let addr_ver = (eff_basis == ClassificationBasis::AddressVerified) as i64 * sign;
        let declared = (eff_basis == ClassificationBasis::Declared) as i64 * sign;
        let impersonated = (eff_basis == ClassificationBasis::Impersonated) as i64 * sign;
        let verified = ((eff_basis == ClassificationBasis::Signed
            || eff_basis == ClassificationBasis::AddressVerified) as i64)
            * sign;
        return Some(AiRollupDelta {
            bot_name: bot_name.unwrap_or("UnknownAI").to_string(),
            status_class,
            bytes_delta: bytes * sign,
            hits_delta: sign,
            verified_delta: verified,
            spoofed_delta: impersonated,
            signed_delta: signed,
            address_verified_delta: addr_ver,
            declared_delta: declared,
            impersonated_delta: impersonated,
            excluded_delta: if impersonated == 0 && super::writer::excluded_ai_status(status) {
                sign
            } else {
                0
            },
        });
    }
    if basis == Some(ClassificationBasis::Impersonated) {
        let raw_name = bot_name.unwrap_or("UnknownAI");
        let canonical = raw_name.strip_prefix("Impersonating ").unwrap_or(raw_name);
        return Some(AiRollupDelta {
            bot_name: canonical.to_string(),
            status_class,
            bytes_delta: bytes * sign,
            hits_delta: sign,
            verified_delta: 0,
            spoofed_delta: sign,
            signed_delta: 0,
            address_verified_delta: 0,
            declared_delta: 0,
            impersonated_delta: sign,
            excluded_delta: 0,
        });
    }
    None
}

fn rederive_verdict(row: &StoredRow) -> Option<DerivedVerdict> {
    // Already cryptographically verified — never downgrade.
    if row.basis == Some(ClassificationBasis::Signed) {
        return None;
    }

    // 1. Evaluate `ua_products` against rungs 2-4 first so AddressVerified / Impersonated
    //    verdicts are never overwritten by a weaker signer fallback.
    if let Some(ref raw_products) = row.ua_products {
        let products: Vec<String> = raw_products
            .split_whitespace()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if let Some(m) = classify_ua_products(&products) {
            let canonical_existing = row
                .bot_name
                .as_deref()
                .map(|b| b.strip_prefix("Impersonating ").unwrap_or(b));
            let same_agent = row.agent_id.as_deref() == Some(m.id.as_str())
                || canonical_existing == Some(m.name.as_str());

            if m.kind == TrafficKind::AiCrawler {
                let addr = if same_agent {
                    row.address_check.unwrap_or(AddressCheck::NoRange)
                } else {
                    AddressCheck::NoRange
                };
                return match addr {
                    AddressCheck::InRange => Some(DerivedVerdict {
                        traffic_kind: "ai_crawler",
                        bot_name: Some(m.name),
                        agent_id: Some(m.id),
                        basis: ClassificationBasis::AddressVerified,
                    }),
                    AddressCheck::OutOfRange if m.address_policy == AddressPolicy::Strict => {
                        Some(DerivedVerdict {
                            traffic_kind: "bot",
                            bot_name: Some(format!("Impersonating {}", m.name)),
                            agent_id: Some(m.id),
                            basis: ClassificationBasis::Impersonated,
                        })
                    }
                    _ => Some(DerivedVerdict {
                        traffic_kind: "ai_crawler",
                        bot_name: Some(m.name),
                        agent_id: Some(m.id),
                        basis: ClassificationBasis::Declared,
                    }),
                };
            } else {
                return Some(DerivedVerdict {
                    traffic_kind: "bot",
                    bot_name: Some(m.name),
                    agent_id: Some(m.id),
                    basis: ClassificationBasis::Declared,
                });
            }
        }
    }

    // A claimed signer alone cannot be authenticated after evidence was discarded.
    None
}

#[derive(Default)]
struct HourChanges {
    updates: Vec<(i64, DerivedVerdict)>,
    deltas: Vec<AiRollupDelta>,
    visitors: BTreeSet<Vec<u8>>,
}

/// Stateful, incremental reclassification runner that processes one bounded batch per `step()`
/// call so the single-writer loop can interleave incoming `Events` between batches, while
/// rebuilding each affected `(site_id, hour_ts)` strictly once.
pub struct ReclassifySession {
    opts: ReclassifyOptions,
    target_ver: String,
    batch_size: i64,
    now: i64,
    cutoff_ts: i64,
    cursor: Option<(String, i64, i64)>,
    scanned: usize,
    changed: usize,
    affected_hours: BTreeSet<(String, i64)>,
    // Keep changed rows at their old version until all dependent aggregates can
    // commit with them. A cancelled scan can simply rediscover the open hour.
    pending_hours: BTreeMap<(String, i64), HourChanges>,
    site_changed_counts: BTreeMap<String, usize>,
    site_affected_hours: BTreeMap<String, BTreeSet<i64>>,
    audience_moves: BTreeMap<String, usize>,
    finished: bool,
}

impl ReclassifySession {
    pub fn new(opts: ReclassifyOptions) -> Self {
        let target_ver = catalog_version();
        let batch_size = opts.batch_size.max(1) as i64;
        let now = Utc::now().timestamp();
        let cutoff_ts = if opts.retention_days == 0 {
            i64::MIN
        } else {
            // Only process complete UTC days. Neither sessions nor unique visitors can be
            // rebuilt from incomplete `raw_events`.
            let raw_cutoff = now - (opts.retention_days as i64) * 86_400;
            raw_cutoff - raw_cutoff.rem_euclid(86_400) + 86_400
        };
        Self {
            opts,
            target_ver,
            batch_size,
            now,
            cutoff_ts,
            cursor: None,
            scanned: 0,
            changed: 0,
            affected_hours: BTreeSet::new(),
            pending_hours: BTreeMap::new(),
            site_changed_counts: BTreeMap::new(),
            site_affected_hours: BTreeMap::new(),
            audience_moves: BTreeMap::new(),
            finished: false,
        }
    }

    /// Execute one bounded batch. Returns `Ok(true)` if more work remains, `Ok(false)` when done.
    pub fn step(&mut self, conn: &mut Connection) -> rusqlite::Result<bool> {
        if self.finished {
            return Ok(false);
        }

        let batch = self.fetch_next_batch(conn)?;
        if batch.is_empty() {
            if !self.opts.dry_run {
                let tx = conn.transaction()?;
                self.flush_pending_rollups_in_tx(&tx, None)?;
                self.write_annotations_in_tx(&tx)?;
                tx.commit()?;
            }
            self.finished = true;
            return Ok(false);
        }

        if let Some(last) = batch.last() {
            self.cursor = Some((last.site_id.clone(), last.ts, last.id));
        }
        let batch_tail_hour = batch
            .last()
            .map(|r| (r.site_id.clone(), r.ts - r.ts.rem_euclid(3600)));

        self.scanned += batch.len();

        let mut unchanged: Vec<i64> = Vec::with_capacity(batch.len());

        for row in &batch {
            let derived = rederive_verdict(row);
            let is_changed = match &derived {
                Some(d) => {
                    row.traffic_kind != d.traffic_kind
                        || row.bot_name != d.bot_name
                        || row.agent_id != d.agent_id
                        || row.basis != Some(d.basis)
                }
                None => false,
            };

            if is_changed && let Some(ref d) = derived {
                self.changed += 1;
                let from_aud = audience_of(&row.traffic_kind, row.bot_name.as_deref(), row.basis);
                let to_aud = audience_of(d.traffic_kind, d.bot_name.as_deref(), Some(d.basis));
                if from_aud != to_aud {
                    let key = format!("{}->{}", from_aud.as_str(), to_aud.as_str());
                    *self.audience_moves.entry(key).or_insert(0) += 1;
                }
                let hour_ts = row.ts - row.ts.rem_euclid(3600);
                let hour_key = (row.site_id.clone(), hour_ts);
                self.affected_hours.insert(hour_key.clone());
                *self
                    .site_changed_counts
                    .entry(row.site_id.clone())
                    .or_insert(0) += 1;
                self.site_affected_hours
                    .entry(row.site_id.clone())
                    .or_default()
                    .insert(hour_ts);
                if self.opts.dry_run {
                    continue;
                }
                let changes = self.pending_hours.entry(hour_key).or_default();
                changes.updates.push((row.id, d.clone()));
                if let Some(old_delta) = ai_rollup_contribution(
                    &row.traffic_kind,
                    row.bot_name.as_deref(),
                    row.basis,
                    row.status,
                    row.bytes,
                    -1,
                ) {
                    changes.deltas.push(old_delta);
                }
                if let Some(new_delta) = ai_rollup_contribution(
                    d.traffic_kind,
                    d.bot_name.as_deref(),
                    Some(d.basis),
                    row.status,
                    row.bytes,
                    1,
                ) {
                    changes.deltas.push(new_delta);
                }

                if (row.traffic_kind == "human" || d.traffic_kind == "human")
                    && let Some(ref vh) = row.visitor_hash
                {
                    changes.visitors.insert(vh.clone());
                }
            } else {
                unchanged.push(row.id);
            }
        }

        if !self.opts.dry_run {
            let tx = conn.transaction()?;
            {
                let mut upd_ver =
                    tx.prepare_cached("UPDATE raw_events SET catalog_version = ?1 WHERE id = ?2")?;
                for id in unchanged {
                    upd_ver.execute(params![self.target_ver, id])?;
                }
            }
            // Rebuild every completed hour (strictly before `batch_tail_hour`) inside the same
            // transaction. The single open tail hour is deferred until the next batch moves past
            // it or reaches EOF, guaranteeing each hour is rebuilt at most once.
            self.flush_pending_rollups_in_tx(&tx, batch_tail_hour.as_ref())?;
            tx.commit()?;
        }

        Ok(true)
    }

    pub fn into_report(self) -> ReclassifyReport {
        ReclassifyReport {
            target_catalog_version: self.target_ver,
            dry_run: self.opts.dry_run,
            scanned: self.scanned,
            changed: self.changed,
            affected_hours: self.affected_hours.len(),
            affected_sites: self.site_changed_counts.into_keys().collect(),
            audience_moves: self.audience_moves,
        }
    }

    fn fetch_next_batch(&self, conn: &Connection) -> rusqlite::Result<Vec<StoredRow>> {
        match (&self.opts.site_id, &self.cursor) {
            (Some(site_id), Some((_, last_ts, last_id))) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, site_id, ts, status, bytes, visitor_hash, traffic_kind, bot_name,
                            agent_id, basis, signer, signature, ua_products, address_check
                     FROM raw_events
                     WHERE ts >= ?1 AND site_id = ?2
                       AND (catalog_version IS NULL OR catalog_version != ?3)
                       AND (ts > ?4 OR (ts = ?4 AND id > ?5))
                     ORDER BY ts ASC, id ASC
                     LIMIT ?6",
                )?;
                let rows = stmt.query_map(
                    params![
                        self.cutoff_ts,
                        site_id,
                        self.target_ver,
                        last_ts,
                        last_id,
                        self.batch_size
                    ],
                    map_stored_row,
                )?;
                rows.collect()
            }
            (Some(site_id), None) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, site_id, ts, status, bytes, visitor_hash, traffic_kind, bot_name,
                            agent_id, basis, signer, signature, ua_products, address_check
                     FROM raw_events
                     WHERE ts >= ?1 AND site_id = ?2
                       AND (catalog_version IS NULL OR catalog_version != ?3)
                     ORDER BY ts ASC, id ASC
                     LIMIT ?4",
                )?;
                let rows = stmt.query_map(
                    params![self.cutoff_ts, site_id, self.target_ver, self.batch_size],
                    map_stored_row,
                )?;
                rows.collect()
            }
            (None, Some((last_site, last_ts, last_id))) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, site_id, ts, status, bytes, visitor_hash, traffic_kind, bot_name,
                            agent_id, basis, signer, signature, ua_products, address_check
                     FROM raw_events
                     WHERE ts >= ?1
                       AND (catalog_version IS NULL OR catalog_version != ?2)
                       AND (site_id > ?3 OR (site_id = ?3 AND (ts > ?4 OR (ts = ?4 AND id > ?5))))
                     ORDER BY site_id ASC, ts ASC, id ASC
                     LIMIT ?6",
                )?;
                let rows = stmt.query_map(
                    params![
                        self.cutoff_ts,
                        self.target_ver,
                        last_site,
                        last_ts,
                        last_id,
                        self.batch_size
                    ],
                    map_stored_row,
                )?;
                rows.collect()
            }
            (None, None) => {
                let mut stmt = conn.prepare_cached(
                    "SELECT id, site_id, ts, status, bytes, visitor_hash, traffic_kind, bot_name,
                            agent_id, basis, signer, signature, ua_products, address_check
                     FROM raw_events
                     WHERE ts >= ?1
                       AND (catalog_version IS NULL OR catalog_version != ?2)
                     ORDER BY site_id ASC, ts ASC, id ASC
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(
                    params![self.cutoff_ts, self.target_ver, self.batch_size],
                    map_stored_row,
                )?;
                rows.collect()
            }
        }
    }

    fn flush_pending_rollups_in_tx(
        &mut self,
        tx: &rusqlite::Transaction<'_>,
        keep_open_hour: Option<&(String, i64)>,
    ) -> rusqlite::Result<()> {
        let ready_keys: Vec<(String, i64)> = self
            .pending_hours
            .keys()
            .filter(|k| keep_open_hour.is_none_or(|open| *k < open))
            .cloned()
            .collect();

        let mut upd_changed = tx.prepare_cached(
            "UPDATE raw_events
                     SET traffic_kind = ?1,
                         bot_name = ?2,
                         agent_id = ?3,
                         basis = ?4,
                         ai_referral = CASE WHEN ?1 = 'human' THEN ai_referral ELSE NULL END,
                         catalog_version = ?5
                     WHERE id = ?6",
        )?;
        for key in ready_keys {
            if let Some(changes) = self.pending_hours.remove(&key) {
                for (id, d) in changes.updates {
                    upd_changed.execute(params![
                        d.traffic_kind,
                        d.bot_name,
                        d.agent_id,
                        d.basis.as_str(),
                        self.target_ver,
                        id
                    ])?;
                }
                rebuild_hour_rollups_in_tx_with_deltas(tx, &key.0, key.1, Some(&changes.deltas))?;
                let day_start = key.1 - key.1.rem_euclid(86_400);
                for visitor in changes.visitors {
                    rebuild_daily_visitor_in_tx(tx, &key.0, utc_day(key.1), day_start, &visitor)?;
                    rebuild_visitor_sessions_in_tx(tx, &key.0, &visitor)?;
                }
            }
        }
        Ok(())
    }

    fn write_annotations_in_tx(&self, tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
        if self.changed == 0 {
            return Ok(());
        }
        let mut ann_stmt = tx.prepare_cached(
            "INSERT INTO site_annotations (site_id, ts, label, kind, note)
             VALUES (?1, ?2, ?3, 'catalog', ?4)",
        )?;
        let label = format!("Catalog reclassified ({})", self.target_ver);
        for (site_id, site_cnt) in &self.site_changed_counts {
            let hrs = self
                .site_affected_hours
                .get(site_id)
                .map_or(0, BTreeSet::len);
            let note = format!("{site_cnt} event(s) updated across {hrs} hour(s)");
            ann_stmt.execute(params![site_id, self.now, label, note])?;
        }
        Ok(())
    }
}

/// Re-derive verdicts for `raw_events` inside retention whose `catalog_version` is older than
/// the active catalog, and rebuild affected rollups (`stats_*`, `daily_visitors`, `sessions`).
/// Runs in bounded batches; idempotent and resumable.
pub fn reclassify_events(
    conn: &mut Connection,
    opts: &ReclassifyOptions,
) -> rusqlite::Result<ReclassifyReport> {
    let mut session = ReclassifySession::new(opts.clone());
    while session.step(conn)? {}
    Ok(session.into_report())
}

fn map_stored_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredRow> {
    let basis_raw: Option<String> = r.get(9)?;
    let addr_raw: Option<String> = r.get(13)?;
    Ok(StoredRow {
        id: r.get(0)?,
        site_id: r.get(1)?,
        ts: r.get(2)?,
        status: r.get(3)?,
        bytes: r.get(4)?,
        visitor_hash: r.get(5)?,
        traffic_kind: r.get(6)?,
        bot_name: r.get(7)?,
        agent_id: r.get(8)?,
        basis: basis_raw
            .as_deref()
            .and_then(ClassificationBasis::from_str_opt),
        ua_products: r.get(12)?,
        address_check: addr_raw.as_deref().and_then(AddressCheck::from_str_opt),
    })
}

fn is_human_excluded(status: i64, source: &str) -> bool {
    let is_server_like = source == "server" || source == "pixel";
    status >= 500
        || ((status >= 400 || ((300..400).contains(&status) && status != 304)) && is_server_like)
}

fn rebuild_daily_visitor_in_tx(
    tx: &rusqlite::Transaction<'_>,
    site_id: &str,
    day: i32,
    day_start: i64,
    visitor: &[u8],
) -> rusqlite::Result<()> {
    let day_end = day_start + 86_400;
    tx.execute(
        "DELETE FROM daily_visitors WHERE site_id = ?1 AND day = ?2 AND visitor_hash = ?3",
        params![site_id, day, visitor],
    )?;
    tx.execute(
        "INSERT INTO daily_visitors (site_id, day, visitor_hash, js_verified)
         SELECT site_id, ?2, visitor_hash,
                MAX(CASE WHEN source IN ('js', 'hybrid') THEN 1 ELSE 0 END)
         FROM raw_events
         WHERE site_id = ?1 AND ts >= ?3 AND ts < ?4
           AND traffic_kind = 'human'
           AND visitor_hash = ?5
           AND NOT (
               status >= 500
               OR ((status >= 400 OR (status >= 300 AND status < 400 AND status != 304))
                   AND source IN ('server', 'pixel'))
           )
         GROUP BY site_id, visitor_hash",
        params![site_id, day, day_start, day_end, visitor],
    )?;
    Ok(())
}

fn rebuild_visitor_sessions_in_tx(
    tx: &rusqlite::Transaction<'_>,
    site_id: &str,
    visitor_hash: &[u8],
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM sessions WHERE site_id = ?1 AND visitor_hash = ?2",
        params![site_id, visitor_hash],
    )?;

    let mut sel = tx.prepare_cached(
        "SELECT ts, path, status, source, referrer_host, ai_referral,
                utm_source, utm_medium, utm_campaign,
                country, region, city, browser, os, device
         FROM raw_events
         WHERE site_id = ?1 AND visitor_hash = ?2
           AND traffic_kind = 'human'
           AND event_name IS NULL
         ORDER BY ts ASC, id ASC",
    )?;

    let mut ins = tx.prepare_cached(
        "INSERT INTO sessions (
            site_id, visitor_hash, started_ts, last_ts, entry_path, exit_path, pageviews,
            referrer_host, ai_referral, utm_source, utm_medium, utm_campaign,
            country, region, city, browser, os, device
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
    )?;

    struct AccSession {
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

    let mut current: Option<AccSession> = None;

    let mut rows = sel.query(params![site_id, visitor_hash])?;
    while let Some(r) = rows.next()? {
        let ts: i64 = r.get(0)?;
        let path: String = r.get(1)?;
        let status: i64 = r.get(2)?;
        let source: String = r.get(3)?;
        if is_human_excluded(status, &source) {
            continue;
        }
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

        if let Some(ref mut acc) = current
            && ts <= acc.last_ts + SESSION_TIMEOUT_SECS
        {
            acc.last_ts = ts;
            acc.exit_path = path;
            acc.pageviews += 1;
            if acc.country.is_none() {
                acc.country = country;
            }
            if acc.region.is_none() {
                acc.region = region;
            }
            if acc.city.is_none() {
                acc.city = city;
            }
            if acc.browser.is_none() {
                acc.browser = browser;
            }
            if acc.os.is_none() {
                acc.os = os;
            }
            if acc.device.is_none() {
                acc.device = device;
            }
            continue;
        }

        if let Some(acc) = current.take() {
            ins.execute(params![
                site_id,
                visitor_hash,
                acc.started_ts,
                acc.last_ts,
                acc.entry_path,
                acc.exit_path,
                acc.pageviews,
                acc.referrer_host,
                acc.ai_referral,
                acc.utm_source,
                acc.utm_medium,
                acc.utm_campaign,
                acc.country,
                acc.region,
                acc.city,
                acc.browser,
                acc.os,
                acc.device,
            ])?;
        }

        current = Some(AccSession {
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

    if let Some(acc) = current {
        ins.execute(params![
            site_id,
            visitor_hash,
            acc.started_ts,
            acc.last_ts,
            acc.entry_path,
            acc.exit_path,
            acc.pageviews,
            acc.referrer_host,
            acc.ai_referral,
            acc.utm_source,
            acc.utm_medium,
            acc.utm_campaign,
            acc.country,
            acc.region,
            acc.city,
            acc.browser,
            acc.os,
            acc.device,
        ])?;
    }

    Ok(())
}

/// Rebuild all hourly rollup tables for a single `(site_id, hour_ts)` from `raw_events`
/// inside a single transaction so rollups equal a from-scratch rebuild.
pub fn rebuild_hour_rollups(
    conn: &mut Connection,
    site_id: &str,
    hour_ts: i64,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    rebuild_hour_rollups_in_tx_with_deltas(&tx, site_id, hour_ts, None)?;
    tx.commit()?;
    Ok(())
}

fn rebuild_hour_rollups_in_tx_with_deltas(
    tx: &rusqlite::Transaction<'_>,
    site_id: &str,
    hour_ts: i64,
    ai_deltas: Option<&[AiRollupDelta]>,
) -> rusqlite::Result<()> {
    let hour_end = hour_ts + 3600;

    // Check whether this hour contains pre-V12 legacy AI rows (`basis IS NULL`).
    // If so (and we have exact per-row deltas), preserve existing `stats_ai_crawlers_hourly`
    // migrated `verified_hits`/`spoofed_hits` and apply only the changed-row deltas.
    let preserve_legacy_ai = ai_deltas.is_some()
        && tx.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM raw_events
                 WHERE site_id = ?1 AND ts >= ?2 AND ts < ?3
                   AND traffic_kind = 'ai_crawler' AND basis IS NULL
             )",
            params![site_id, hour_ts, hour_end],
            |r| r.get::<_, i64>(0),
        )? != 0;

    for table in [
        "stats_hourly",
        "stats_referrers_hourly",
        "stats_bots_hourly",
        "stats_geo_hourly",
        "stats_events_hourly",
        "stats_geo_locations_hourly",
        "stats_clients_hourly",
        "stats_campaigns_hourly",
    ] {
        let sql = format!("DELETE FROM {table} WHERE site_id = ?1 AND hour_ts = ?2");
        tx.execute(&sql, params![site_id, hour_ts])?;
    }

    if !preserve_legacy_ai {
        tx.execute(
            "DELETE FROM stats_ai_crawlers_hourly WHERE site_id = ?1 AND hour_ts = ?2",
            params![site_id, hour_ts],
        )?;
    } else if let Some(deltas) = ai_deltas {
        let mut delta_stmt = tx.prepare_cached(
            "INSERT INTO stats_ai_crawlers_hourly (
                site_id, hour_ts, bot_name, status_class, hits, bytes,
                verified_hits, spoofed_hits,
                signed_hits, address_verified_hits, declared_hits, impersonated_hits, excluded_hits
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(site_id, hour_ts, bot_name, status_class)
             DO UPDATE SET
                 hits = MAX(0, hits + excluded.hits),
                 bytes = MAX(0, bytes + excluded.bytes),
                 verified_hits = MAX(0, verified_hits + excluded.verified_hits),
                 spoofed_hits = MAX(0, spoofed_hits + excluded.spoofed_hits),
                 signed_hits = MAX(0, signed_hits + excluded.signed_hits),
                 address_verified_hits = MAX(0, address_verified_hits + excluded.address_verified_hits),
                 declared_hits = MAX(0, declared_hits + excluded.declared_hits),
                 impersonated_hits = MAX(0, impersonated_hits + excluded.impersonated_hits),
                 excluded_hits = MAX(0,excluded_hits + excluded.excluded_hits)",
        )?;
        for d in deltas {
            delta_stmt.execute(params![
                site_id,
                hour_ts,
                d.bot_name,
                d.status_class,
                d.hits_delta,
                d.bytes_delta,
                d.verified_delta,
                d.spoofed_delta,
                d.signed_delta,
                d.address_verified_delta,
                d.declared_delta,
                d.impersonated_delta,
                d.excluded_delta,
            ])?;
        }
        tx.execute(
            "DELETE FROM stats_ai_crawlers_hourly
             WHERE site_id = ?1 AND hour_ts = ?2 AND hits <= 0",
            params![site_id, hour_ts],
        )?;
    }

    let mut hourly_stmt = tx.prepare_cached(
        "INSERT INTO stats_hourly (site_id, hour_ts, path, pageviews, hybrid_views, js_only_views, server_only_views, verified_ai_referrals)
         VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6, ?7)
         ON CONFLICT(site_id, hour_ts, path)
         DO UPDATE SET
             pageviews = pageviews + 1,
             hybrid_views = hybrid_views + excluded.hybrid_views,
             js_only_views = js_only_views + excluded.js_only_views,
             server_only_views = server_only_views + excluded.server_only_views,
             verified_ai_referrals = verified_ai_referrals + excluded.verified_ai_referrals",
    )?;

    let mut ref_stmt = tx.prepare_cached(
        "INSERT INTO stats_referrers_hourly (site_id, hour_ts, referrer_host, ai_referral, hits)
         VALUES (?1, ?2, ?3, ?4, 1)
         ON CONFLICT(site_id, hour_ts, referrer_host, ai_referral)
         DO UPDATE SET hits = hits + 1",
    )?;

    let mut ai_crawler_stmt = tx.prepare_cached(
        "INSERT INTO stats_ai_crawlers_hourly (
            site_id, hour_ts, bot_name, status_class, hits, bytes,
            verified_hits, spoofed_hits,
            signed_hits, address_verified_hits, declared_hits, impersonated_hits, excluded_hits
         )
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(site_id, hour_ts, bot_name, status_class)
         DO UPDATE SET
             hits = hits + 1,
             bytes = bytes + excluded.bytes,
             verified_hits = verified_hits + excluded.verified_hits,
             spoofed_hits = spoofed_hits + excluded.spoofed_hits,
             signed_hits = signed_hits + excluded.signed_hits,
             address_verified_hits = address_verified_hits + excluded.address_verified_hits,
             declared_hits = declared_hits + excluded.declared_hits,
             impersonated_hits = impersonated_hits + excluded.impersonated_hits,
             excluded_hits = excluded_hits + excluded.excluded_hits",
    )?;

    let mut bot_stmt = tx.prepare_cached(
        "INSERT INTO stats_bots_hourly (site_id, hour_ts, bot_name, hits)
         VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(site_id, hour_ts, bot_name)
         DO UPDATE SET hits = hits + 1",
    )?;

    let mut geo_stmt = tx.prepare_cached(
        "INSERT INTO stats_geo_hourly (site_id, hour_ts, country, hits)
         VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(site_id, hour_ts, country)
         DO UPDATE SET hits = hits + 1",
    )?;

    let mut geo_loc_stmt = tx.prepare_cached(
        "INSERT INTO stats_geo_locations_hourly (site_id, hour_ts, country, region, city, hits)
         VALUES (?1, ?2, ?3, ?4, ?5, 1)
         ON CONFLICT(site_id, hour_ts, country, region, city)
         DO UPDATE SET hits = hits + 1",
    )?;

    let mut client_stmt = tx.prepare_cached(
        "INSERT INTO stats_clients_hourly (site_id, hour_ts, browser, os, device, hits)
         VALUES (?1, ?2, ?3, ?4, ?5, 1)
         ON CONFLICT(site_id, hour_ts, browser, os, device)
         DO UPDATE SET hits = hits + 1",
    )?;

    let mut campaign_stmt = tx.prepare_cached(
        "INSERT INTO stats_campaigns_hourly (site_id, hour_ts, utm_source, utm_medium, utm_campaign, hits)
         VALUES (?1, ?2, ?3, ?4, ?5, 1)
         ON CONFLICT(site_id, hour_ts, utm_source, utm_medium, utm_campaign)
         DO UPDATE SET hits = hits + 1",
    )?;

    let mut custom_event_stmt = tx.prepare_cached(
        "INSERT INTO stats_events_hourly (site_id, hour_ts, event_name, hits)
         VALUES (?1, ?2, ?3, 1)
         ON CONFLICT(site_id, hour_ts, event_name)
         DO UPDATE SET hits = hits + 1",
    )?;

    // Stream rows directly from SQLite (O(1) memory per hour).
    let mut sel_stmt = tx.prepare_cached(
        "SELECT path, status, bytes, referrer_host, traffic_kind, bot_name, ai_referral,
                country, region, city, browser, os, device,
                utm_source, utm_medium, utm_campaign, source, event_name, basis
         FROM raw_events
         WHERE site_id = ?1 AND ts >= ?2 AND ts < ?3
         ORDER BY id ASC",
    )?;

    let mut unrecognised_signers: HashSet<String> = HashSet::new();
    let mut rows = sel_stmt.query(params![site_id, hour_ts, hour_end])?;

    while let Some(r) = rows.next()? {
        let path: String = r.get(0)?;
        let status: i64 = r.get(1)?;
        let bytes: i64 = r.get(2)?;
        let referrer_host: Option<String> = r.get(3)?;
        let traffic_kind: String = r.get(4)?;
        let bot_name: Option<String> = r.get(5)?;
        let ai_referral: Option<String> = r.get(6)?;
        let country: Option<String> = r.get(7)?;
        let region: Option<String> = r.get(8)?;
        let city: Option<String> = r.get(9)?;
        let browser: Option<String> = r.get(10)?;
        let os: Option<String> = r.get(11)?;
        let device: Option<String> = r.get(12)?;
        let utm_source: Option<String> = r.get(13)?;
        let utm_medium: Option<String> = r.get(14)?;
        let utm_campaign: Option<String> = r.get(15)?;
        let source: String = r.get(16)?;
        let event_name: Option<String> = r.get(17)?;
        let basis_raw: Option<String> = r.get(18)?;
        let basis = basis_raw
            .as_deref()
            .and_then(ClassificationBasis::from_str_opt);

        match traffic_kind.as_str() {
            "human" => {
                if is_human_excluded(status, &source) {
                    continue;
                }
                if let Some(ref ev_name) = event_name {
                    custom_event_stmt.execute(params![site_id, hour_ts, ev_name])?;
                } else {
                    let is_server_like = source == "server" || source == "pixel";
                    let hybrid = (source == "hybrid") as i64;
                    let js_only = (source == "js") as i64;
                    let server_only = is_server_like as i64;
                    hourly_stmt.execute(params![
                        site_id,
                        hour_ts,
                        path,
                        hybrid,
                        js_only,
                        server_only,
                        (hybrid + js_only)
                            * i64::from(ai_referral.as_deref().is_some_and(|a| !a.is_empty())),
                    ])?;

                    if let Some(ref host) = referrer_host {
                        ref_stmt.execute(params![
                            site_id,
                            hour_ts,
                            host,
                            ai_referral.as_deref().unwrap_or(""),
                        ])?;
                    } else if let Some(ref ai_ref) = ai_referral {
                        ref_stmt.execute(params![site_id, hour_ts, "(direct)", ai_ref])?;
                    }

                    if let Some(ref cc) = country {
                        geo_stmt.execute(params![site_id, hour_ts, cc])?;
                        geo_loc_stmt.execute(params![
                            site_id,
                            hour_ts,
                            cc,
                            region.as_deref().unwrap_or(""),
                            city.as_deref().unwrap_or(""),
                        ])?;
                    }

                    if browser.is_some() || os.is_some() || device.is_some() {
                        client_stmt.execute(params![
                            site_id,
                            hour_ts,
                            browser.as_deref().unwrap_or(""),
                            os.as_deref().unwrap_or(""),
                            device.as_deref().unwrap_or(""),
                        ])?;
                    }

                    if utm_source.is_some() || utm_medium.is_some() || utm_campaign.is_some() {
                        campaign_stmt.execute(params![
                            site_id,
                            hour_ts,
                            utm_source.as_deref().unwrap_or(""),
                            utm_medium.as_deref().unwrap_or(""),
                            utm_campaign.as_deref().unwrap_or(""),
                        ])?;
                    }
                }
            }
            "ai_crawler" => {
                if preserve_legacy_ai {
                    continue;
                }
                let status_class = (status / 100) * 100;
                let eff_basis = match basis {
                    Some(
                        b @ (ClassificationBasis::Signed
                        | ClassificationBasis::AddressVerified
                        | ClassificationBasis::Declared
                        | ClassificationBasis::Impersonated),
                    ) => b,
                    _ => ClassificationBasis::Declared,
                };
                let signed = (eff_basis == ClassificationBasis::Signed) as i64;
                let addr_ver = (eff_basis == ClassificationBasis::AddressVerified) as i64;
                let declared = (eff_basis == ClassificationBasis::Declared) as i64;
                let impersonated = (eff_basis == ClassificationBasis::Impersonated) as i64;
                let verified = (signed > 0 || addr_ver > 0) as i64;
                let spoofed = impersonated;
                ai_crawler_stmt.execute(params![
                    site_id,
                    hour_ts,
                    bot_name.as_deref().unwrap_or("UnknownAI"),
                    status_class,
                    bytes,
                    verified,
                    spoofed,
                    signed,
                    addr_ver,
                    declared,
                    impersonated,
                    impersonated == 0 && super::writer::excluded_ai_status(status),
                ])?;
            }
            _ => {
                if basis == Some(ClassificationBasis::Impersonated) {
                    if preserve_legacy_ai {
                        continue;
                    }
                    let status_class = (status / 100) * 100;
                    let raw_name = bot_name.as_deref().unwrap_or("UnknownAI");
                    let canonical = raw_name.strip_prefix("Impersonating ").unwrap_or(raw_name);
                    ai_crawler_stmt.execute(params![
                        site_id,
                        hour_ts,
                        canonical,
                        status_class,
                        bytes,
                        0i64,
                        1i64,
                        0i64,
                        0i64,
                        0i64,
                        1i64,
                        0i64,
                    ])?;
                } else {
                    let mut label = bot_name.unwrap_or_else(|| "UnknownBot".to_string());
                    if basis == Some(ClassificationBasis::UnverifiedSignature)
                        && label.starts_with("Unrecognised signed agent (")
                        && label != "Unrecognised signed agent (other)"
                        && !unrecognised_signers.contains(&label)
                    {
                        if unrecognised_signers.len() >= MAX_UNRECOGNISED_SIGNERS_PER_SITE_HOUR {
                            label = "Unrecognised signed agent (other)".to_string();
                        } else {
                            unrecognised_signers.insert(label.clone());
                        }
                    }
                    bot_stmt.execute(params![site_id, hour_ts, label])?;
                }
            }
        }
    }

    Ok(())
}
