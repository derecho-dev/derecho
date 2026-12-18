use crate::agent::spool::LocalSpool;
use chrono::Utc;
use derecho_core::config::{AgentConfig, SiteConfig};
use derecho_core::hash::{DailySaltStore, utc_day};
use derecho_core::wire::{AgentSitesPayload, BatchAck, BatchPayload, SaltResponse};
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const SALT_REFRESH_TTL: Duration = Duration::from_secs(300);
const BOT_IP_REFRESH_TTL: Duration = Duration::from_secs(1800);
const CATALOG_REFRESH_TTL: Duration = Duration::from_secs(3_600);
const SITES_REFRESH_TTL: Duration = Duration::from_secs(60);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

// A hub can answer before its first fetch finishes. Retry promptly then
// back off to the old five-minute interval for permanently offline hubs.
#[derive(Default)]
struct BotIpSchedule {
    due: Option<Instant>,
    empty_retry: Duration,
}

impl BotIpSchedule {
    fn schedule(&mut self, now: Instant, installed: bool) -> Instant {
        let delay = if installed {
            self.empty_retry = Duration::ZERO;
            BOT_IP_REFRESH_TTL
        } else {
            self.empty_retry =
                (self.empty_retry * 2).clamp(Duration::from_secs(2), Duration::from_secs(300));
            self.empty_retry
        };
        let deadline = now + delay;
        self.due = Some(deadline);
        deadline
    }
}

fn startup_retry_allowed(error: &anyhow::Error) -> bool {
    error.downcast_ref::<reqwest::Error>().is_some_and(|e| {
        e.is_connect()
            || e.status().is_some_and(|status| {
                status.is_server_error() || status == reqwest::StatusCode::UNAUTHORIZED
            })
    })
}

pub struct HubShipper {
    client: Client,
    hub_url: String,
    token: String,
    agent_id: String,
    batch_size: usize,
    last_synced: Mutex<HashMap<(String, i32), Instant>>,
    bot_ip_schedule: Mutex<BotIpSchedule>,
    first_salt: tokio::sync::Notify,
    ip_cache: std::path::PathBuf,
    next_catalog_sync: Mutex<Option<Instant>>,
    next_sites_sync: Mutex<Option<Instant>>,
    last_contact: Mutex<Option<Instant>>,
}

impl HubShipper {
    pub fn new(cfg: &AgentConfig) -> anyhow::Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(format!("derecho-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()?;
        let ip_cache = cfg.spool_path.with_extension("bot-ips.json");
        let _ = derecho_core::botip::load_cache(&ip_cache);
        Ok(Self {
            ip_cache,
            client,
            hub_url: cfg.hub_url.trim_end_matches('/').to_string(),
            token: cfg.token.clone(),
            agent_id: cfg.agent_id.clone(),
            batch_size: cfg.batch_size.max(1),
            last_synced: Mutex::new(HashMap::new()),
            bot_ip_schedule: Mutex::default(),
            first_salt: tokio::sync::Notify::new(),
            next_catalog_sync: Mutex::new(None),
            next_sites_sync: Mutex::new(None),
            last_contact: Mutex::new(None),
        })
    }

    /// Fetch today's ephemeral salt for `site_id` from the hub and store it locally.
    /// Re-fetches periodically (`SALT_REFRESH_TTL`) and whenever a previous sync failed,
    /// so a temporary hub outage or hub restart never poisons deduplication for the day.
    pub async fn sync_salt(&self, site_id: &str, salts: &DailySaltStore) -> anyhow::Result<()> {
        let day = utc_day(Utc::now().timestamp());
        {
            let guard = self.last_synced.lock().expect("salt sync lock poisoned");
            if let Some(ts) = guard.get(&(site_id.to_string(), day))
                && ts.elapsed() < SALT_REFRESH_TTL
            {
                return Ok(());
            }
        }

        let url = format!("{}/ingest/v1/salt?site_id={}", self.hub_url, site_id);
        let mut req = self.client.get(&url);
        if !self.token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", self.token));
        }
        let resp = req.send().await?.error_for_status()?;
        let body: SaltResponse = resp.json().await?;
        let raw = hex::decode(&body.salt_hex)?;
        let salt: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("hub returned invalid salt length"))?;
        salts.insert(&body.site_id, body.day, salt);
        if let (Some(nd), Some(nhex)) = (body.next_day, body.next_salt_hex.as_deref())
            && let Ok(nraw) = hex::decode(nhex)
            && let Ok(nsalt) = <[u8; 32]>::try_from(nraw)
        {
            salts.insert(&body.site_id, nd, nsalt);
        }

        let mut guard = self.last_synced.lock().expect("salt sync lock poisoned");
        if guard.is_empty() {
            self.first_salt.notify_one();
        }
        guard.retain(|(_, d), _| *d >= day);
        guard.insert((body.site_id, body.day), Instant::now());
        Ok(())
    }

    /// Refresh crawler IP ranges from the hub, keeping valid feeds on partial failure.
    pub async fn sync_bot_ips(&self) -> anyhow::Result<()> {
        self.sync_bot_ips_if_due().await.map(|_| ())
    }

    pub(super) async fn refresh_bot_ips(&self) {
        let mut startup = true;
        loop {
            match self.sync_bot_ips_if_due().await {
                Ok(deadline) => {
                    tokio::time::sleep_until(
                        deadline
                            .min(Instant::now() + Duration::from_secs(30))
                            .into(),
                    )
                    .await
                }
                Err(e) => {
                    tracing::debug!(error = %e, "AI crawler IP sync deferred");
                    // On simultaneous startup the first request can race hub
                    // readiness or token provisioning. A successful salt fetch
                    // proves authenticated contact. Shorten at most one wait.
                    let wait = Duration::from_secs(30);
                    if startup && startup_retry_allowed(&e) {
                        if tokio::time::timeout(wait, self.first_salt.notified())
                            .await
                            .is_err()
                        {
                            // A slow hub may still be offline. Keep listening for
                            // first contact while retrying at the normal interval.
                            continue;
                        }
                    } else {
                        tokio::time::sleep(wait).await;
                    }
                }
            }
            startup = false;
        }
    }

    async fn sync_bot_ips_if_due(&self) -> anyhow::Result<Instant> {
        let schedule = || {
            self.bot_ip_schedule
                .lock()
                .expect("bot_ip sync lock poisoned")
        };
        {
            let state = schedule();
            if let Some(deadline) = state.due
                && (!state.empty_retry.is_zero() || derecho_core::botip::has_fresh_ranges())
                && Instant::now() < deadline
            {
                return Ok(deadline);
            }
        }
        let url = format!("{}/ingest/v1/bot-ips", self.hub_url);
        let mut req = self.client.get(&url);
        if !self.token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", self.token));
        }
        let resp = req.send().await?.error_for_status()?;
        let body: derecho_core::botip::BotIpFeedPayload = resp.json().await?;
        let installed = derecho_core::botip::install_payload(body) > 0;
        if installed && let Err(e) = derecho_core::botip::save_cache(&self.ip_cache) {
            tracing::warn!(error=%e,"cannot cache bot ranges");
        }
        Ok(schedule().schedule(
            Instant::now(),
            installed && derecho_core::botip::has_fresh_ranges(),
        ))
    }

    /// Fetch the hub's active agent catalog (`GET /ingest/v1/catalog`) and hot-swap it locally
    /// so newly published or configured agents reach collectors with no restart or binary upgrade.
    pub async fn sync_catalog(&self) -> anyhow::Result<Option<String>> {
        {
            let guard = self
                .next_catalog_sync
                .lock()
                .expect("catalog sync lock poisoned");
            if let Some(deadline) = *guard
                && Instant::now() < deadline
            {
                return Ok(None);
            }
        }
        let url = format!("{}/ingest/v1/catalog", self.hub_url);
        let mut req = self.client.get(&url);
        if !self.token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", self.token));
        }
        let resp = req.send().await?.error_for_status()?;
        let body: derecho_core::agents::AgentCatalog = resp.json().await?;
        let version = derecho_core::agents::replace_feed_catalog(body)
            .map_err(|e| anyhow::anyhow!("hub returned invalid agent catalog: {e}"))?;
        *self
            .next_catalog_sync
            .lock()
            .expect("catalog sync lock poisoned") = Some(Instant::now() + CATALOG_REFRESH_TTL);
        Ok(Some(version))
    }

    /// Fetch the hub's merged site catalog (TOML + SQLite DB sites) once per minute so
    /// Day-2 sites added via MCP or `/settings` work on remote agents with zero SSH or restarts.
    /// Returns `Ok(Some(sites))` when refreshed, `Ok(None)` when within TTL.
    pub async fn sync_sites(&self) -> anyhow::Result<Option<Vec<SiteConfig>>> {
        {
            let guard = self
                .next_sites_sync
                .lock()
                .expect("sites sync lock poisoned");
            if let Some(deadline) = *guard
                && Instant::now() < deadline
            {
                return Ok(None);
            }
        }
        let url = format!("{}/ingest/v1/sites", self.hub_url);
        let mut req = self.client.get(&url);
        if !self.token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", self.token));
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                // Back off for 60s on network error so a blackholed hub never stalls log tailing.
                *self
                    .next_sites_sync
                    .lock()
                    .expect("sites sync lock poisoned") = Some(Instant::now() + SITES_REFRESH_TTL);
                return Err(e.into());
            }
        };
        if !resp.status().is_success() {
            // Back off 5 minutes on 404 (older hub without /ingest/v1/sites) or 60s on other errors.
            let backoff = if resp.status() == reqwest::StatusCode::NOT_FOUND {
                Duration::from_secs(300)
            } else {
                SITES_REFRESH_TTL
            };
            *self
                .next_sites_sync
                .lock()
                .expect("sites sync lock poisoned") = Some(Instant::now() + backoff);
            return Err(resp.error_for_status().unwrap_err().into());
        }
        let body: AgentSitesPayload = resp.json().await?;
        *self
            .next_sites_sync
            .lock()
            .expect("sites sync lock poisoned") = Some(Instant::now() + SITES_REFRESH_TTL);
        let sites = body
            .sites
            .into_iter()
            .map(|s| SiteConfig {
                id: s.id,
                domains: s.domains,
                ignore_paths: s.ignore_paths,
                goals: vec![],
                funnels: vec![],
            })
            .collect();
        Ok(Some(sites))
    }

    async fn post(&self, json: &[u8]) -> anyhow::Result<reqwest::Response> {
        let compressed = zstd::encode_all(json, 3)?;

        let url = format!("{}/ingest/v1/batch", self.hub_url);
        let mut req = self
            .client
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_ENCODING, "zstd")
            .body(compressed);
        if !self.token.is_empty() {
            req = req.header(AUTHORIZATION, format!("Bearer {}", self.token));
        }

        Ok(req.send().await?)
    }

    /// Send a separate empty heartbeat. Diagnostics never change the size
    /// or contents of a pinned shipment, even across an agent upgrade.
    pub(super) async fn heartbeat(
        &self,
        spool: &LocalSpool,
        mut sources: Vec<derecho_core::delivery::Source>,
    ) -> anyhow::Result<()> {
        let mut health = spool.health()?;
        let (feeds, _, oldest) = derecho_core::botip::dynamic_bot_ip_stats();
        health.fresh_address_feeds = Some(feeds);
        health.oldest_feed_ts = oldest;
        sources.sort_by_key(|s| (!s.writer_detached, !s.stalled && !s.unreadable, !s.large));
        health.omitted_sources = sources
            .len()
            .saturating_sub(derecho_core::delivery::SOURCE_LIMIT);
        sources.truncate(derecho_core::delivery::SOURCE_LIMIT);
        health.sources = sources;
        let payload = serde_json::json!({
            "agent_id":self.agent_id, "version":env!("CARGO_PKG_VERSION"),
            "events":[], "spool_depth":health.pending, "health":health
        });
        let resp = self
            .post(&serde_json::to_vec(&payload)?)
            .await?
            .error_for_status()?;
        let _: BatchAck = resp.json().await?;
        Ok(())
    }

    pub(super) async fn ship_events(&self, spool: &LocalSpool) -> anyhow::Result<usize> {
        self.ship(spool, false).await
    }

    /// Drain one batch from `spool`, zstd-compress it, and ship to `derecho server`.
    /// When `spool` is empty, sends a lightweight keepalive heartbeat every `HEARTBEAT_INTERVAL`
    /// (and once on startup) so Fleet Health can distinguish quiet agents from offline ones.
    /// Returns the number of accepted events.
    pub async fn ship_once(&self, spool: &LocalSpool) -> anyhow::Result<usize> {
        self.ship(spool, true).await
    }

    async fn ship(&self, spool: &LocalSpool, allow_idle: bool) -> anyhow::Result<usize> {
        let shipment = spool.claim_batch(self.batch_size)?;
        let rows = shipment.rows;
        let smaller = (rows.len() > 1).then(|| rows[rows.len() / 2 - 1].0);
        let (max_id, events, spool_depth) = if rows.is_empty() {
            if !allow_idle {
                return Ok(0);
            }
            let needs_heartbeat = {
                let guard = self.last_contact.lock().expect("heartbeat lock poisoned");
                guard.is_none_or(|ts| ts.elapsed() >= HEARTBEAT_INTERVAL)
            };
            if !needs_heartbeat {
                return Ok(0);
            }
            (None, Vec::new(), 0)
        } else {
            let max_id = rows.last().unwrap().0;
            let events: Vec<_> = rows.into_iter().map(|(_, ev)| ev).collect();
            (Some(max_id), events, shipment.depth)
        };

        let payload = BatchPayload {
            agent_id: self.agent_id.clone(),
            version: shipment.version,
            spool_depth,
            batch_id: shipment.batch_id,
            events,
        };
        let json = serde_json::to_vec(&payload)?;
        let resp = self.post(&json).await?;

        if resp.status() == reqwest::StatusCode::CONFLICT
            && let (Some(id), Some(nonce)) = (max_id, payload.batch_id)
        {
            if resp.text().await? != "batch id reused with different events" {
                anyhow::bail!("unexpected conflict from upstream; keeping shipment identity");
            }
            spool.renew_conflicting_id(id, nonce)?;
            anyhow::bail!(
                "hub reported conflicting shipment identity for row {id}; retrying pinned batch with a fresh ID"
            );
        }
        if resp.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE
            && let Some(id) = max_id
        {
            spool.reject_oversized(id, smaller)?;
            if smaller.is_none() {
                tracing::error!(
                    id,
                    "single event rejected with 413; quarantined in bounded spool"
                );
            } else {
                tracing::warn!(
                    id,
                    ?smaller,
                    "batch rejected with 413; retrying smaller prefix on next poll"
                );
            }
            return Ok(0);
        }
        let resp = resp.error_for_status()?;
        let ack: BatchAck = resp.json().await?;
        if ack.dropped == 0
            && let Some(id) = max_id
        {
            spool.ack_up_to(id)?;
        }
        *self.last_contact.lock().expect("heartbeat lock poisoned") = Some(Instant::now());
        Ok(ack.accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_feed_backoff_caps_and_resets_after_success() {
        let mut schedule = BotIpSchedule::default();
        let mut now = Instant::now();
        for seconds in [2, 4, 8, 16, 32, 64, 128, 256, 300, 300] {
            let next = schedule.schedule(now, false);
            assert_eq!(next - now, Duration::from_secs(seconds));
            now = next;
        }
        let refreshed = schedule.schedule(now, true);
        assert_eq!(refreshed - now, Duration::from_secs(1800));
        assert_eq!(
            schedule.schedule(refreshed, false) - refreshed,
            Duration::from_secs(2)
        );
    }
}
