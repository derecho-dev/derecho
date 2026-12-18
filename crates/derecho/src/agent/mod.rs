pub mod listener;
pub mod shipper;
pub mod spool;
mod stall;
pub mod tailer;

pub(crate) fn oversized(bytes: u64, limit_mb: Option<u64>) -> bool {
    let limit = limit_mb.unwrap_or(1024);
    limit > 0 && bytes / (1024 * 1024) >= limit
}

#[derive(Default)]
struct LargeLogs(std::collections::HashSet<String>);

impl LargeLogs {
    fn observe(&mut self, path: &str, bytes: u64, limit_mb: Option<u64>) {
        if oversized(bytes, limit_mb) {
            if !self.0.contains(path) {
                self.0.insert(path.to_owned());
                tracing::warn!(
                    path,
                    bytes,
                    "large log file, check rotation and free disk space"
                );
            }
        } else if self.0.remove(path) {
            tracing::info!(path, bytes, "large log advisory cleared");
        }
    }
}

use crate::agent::shipper::HubShipper;
use crate::agent::spool::LocalSpool;
use crate::agent::tailer::{TailCursor, TailState, poll_log_source};
use derecho_core::config::Config;
use derecho_core::geo::{GeoIpHolder, GeoIpResolver};
use derecho_core::hash::DailySaltStore;
use derecho_core::storage::SqliteStore;
use derecho_core::storage::intake::{self, Admission, Origin};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Run `derecho agent` loop: sync daily salts from hub, tail configured logs into bounded
/// local spool, and ship compressed batches to `hub_url` with backoff on errors.
pub async fn run_agent(
    config: Arc<Config>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let spool = Arc::new(LocalSpool::open(
        &config.agent.spool_path,
        config.agent.spool_max_mb,
    )?);
    let shipper = HubShipper::new(&config.agent)?;
    let salts = Arc::new(DailySaltStore::new());
    let initial_geo = config.agent.geoip_db_path.as_deref().and_then(|p| {
        let resolved_asn = config.agent.asn_db_path.clone().or_else(|| {
            let sibling = p.parent()?.join("dbip-asn-lite.mmdb");
            sibling.exists().then_some(sibling)
        });
        match GeoIpResolver::open_with_asn(p, resolved_asn.as_deref()) {
            Ok(r) => {
                tracing::info!(
                    path = %p.display(),
                    asn = ?resolved_asn.as_ref().map(|a| a.display().to_string()),
                    "loaded GeoIP database"
                );
                Some(r)
            }
            Err(e) => {
                tracing::warn!(error = %e, path = %p.display(), "failed to load GeoIP database");
                None
            }
        }
    });
    let initial_ver = config
        .agent
        .geoip_db_path
        .as_deref()
        .and_then(crate::updater::read_geoip_stamp);
    let geo = GeoIpHolder::new(initial_geo, initial_ver);
    if config.agent.auto_update_geoip
        && let Some(geo_path) = config.agent.geoip_db_path.clone()
    {
        crate::updater::spawn_geoip_auto_updater(
            geo_path,
            config.agent.asn_db_path.clone(),
            geo.clone(),
        );
    }

    // Shared live config updated from hub `/ingest/v1/sites` so Day-2 DB sites work on remote
    // agents for log host-routing, `ignore_paths`, salt sync, and local `/_d` authorization.
    let live_config = Arc::new(std::sync::RwLock::new(config.clone()));

    // Load saved checkpoints from spool.
    let mut large_logs = LargeLogs::default();
    let mut stalls = stall::Stalls::default();
    let threshold = config.agent.stall_seconds();
    let mut states: HashMap<String, TailState> = HashMap::new();
    for src in &config.agent.sources {
        let key = src.path.to_string_lossy().to_string();
        if let Some((inode, offset)) = spool.get_checkpoint(&key)? {
            let mut state = TailState::resume(src, TailCursor { inode, offset });
            state.restore_overlap(src, spool.overlap(&key)?);
            states.insert(key, state);
        }
    }

    let poll_interval = Duration::from_millis(config.agent.flush_interval_ms.clamp(100, 10_000));
    // The listener owns graceful shutdown and drains queued beacons. With no
    // listener the shutdown signal itself ends the independent loops.
    let stop = async {
        if let Some(addr) = config.agent.listen.clone() {
            listener::run_agent_listener(
                addr,
                live_config.clone(),
                salts.clone(),
                geo.clone(),
                spool.clone(),
                shutdown,
            )
            .await
        } else {
            let _ = shutdown.wait_for(|stop| *stop).await;
            Ok(())
        }
    };
    let (ready, startup) = tokio::sync::oneshot::channel();
    // The snapshot is in memory and contains only one-based source numbers.
    let observations = std::sync::Mutex::new(Vec::<derecho_core::delivery::Source>::new());
    let first_poll = tokio::sync::Notify::new();
    let collect = async {
        // Give a healthy hub the first chance to supply host routing and salts.
        // Never let a slow startup request block offline spooling indefinitely.
        if tokio::time::timeout(Duration::from_secs(2), startup)
            .await
            .is_err()
        {
            tracing::warn!("hub route and salt sync still pending");
        }
        loop {
            if !config.agent.sources.is_empty() {
                if !derecho_core::botip::has_fresh_ranges() {
                    first_poll.notify_one();
                }
                crate::updater::wait_for_ranges().await;
            }
            let active_cfg = live_config
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let active_geo = geo.load();
            for (i, src) in active_cfg.agent.sources.iter().enumerate() {
                let key = src.path.to_string_lossy().to_string();
                let prev = states.get(&key);
                let result = poll_log_source(src, prev, &active_cfg, &salts, active_geo.as_deref());
                let large = result
                    .as_ref()
                    .is_ok_and(|(_, s)| oversized(s.current_len, active_cfg.agent.log_warn_mb));
                let unreadable = result.is_err();
                match result {
                    Ok((events, next)) => {
                        large_logs.observe(&key, next.current_len, active_cfg.agent.log_warn_mb);
                        if next.commit_due(prev, threshold) {
                            match spool.push_observed_poll(&events, &key, &next) {
                                Ok(_) => {
                                    stalls.committed(&key);
                                    next.report_transition(prev, &key);
                                    states.insert(key.clone(), next);
                                }
                                Err(e) => {
                                    stalls.failed(&key, next.poll.records, threshold, e);
                                    let retry = next.retry_from(states.remove(&key));
                                    states.insert(key.clone(), retry);
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tracing::debug!(path = %key, "log file not yet created");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, path = %key, "failed to poll log source");
                    }
                }

                let stalled = stalls.active(&key);
                let writer_detached = states.get(&key).is_some_and(TailState::writer_detached);
                let mut rows = observations.lock().expect("source health lock");
                if rows.len() == i {
                    rows.push(Default::default());
                }
                let old = &rows[i];
                let issue_since_ts = if !large && !stalled && !unreadable && !writer_detached {
                    None
                } else if (large, stalled, unreadable, writer_detached)
                    == (old.large, old.stalled, old.unreadable, old.writer_detached)
                {
                    old.issue_since_ts
                } else {
                    Some(chrono::Utc::now().timestamp())
                };
                rows[i] = derecho_core::delivery::Source {
                    number: (i + 1) as u32,
                    large,
                    stalled,
                    unreadable,
                    writer_detached,
                    sampled: true,
                    signature_capable: Some(!matches!(
                        src.format,
                        derecho_core::config::LogFormat::NginxCombined
                    )),
                    issue_since_ts,
                };
            }
            first_poll.notify_one();
            tokio::time::sleep(poll_interval).await;
        }
    };

    let report = async {
        first_poll.notified().await;
        loop {
            let snapshot = observations.lock().expect("source health lock").clone();
            if let Err(error) = shipper.heartbeat(&spool, snapshot).await {
                tracing::debug!(%error,"health report deferred");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    };

    // Dropping the network futures cancels their waits. A cancelled shipment
    // remains pinned in SQLite and can safely retry with the same identity.
    tokio::select! {
        result = stop => result?,
        _ = collect => unreachable!(),
        _ = report => unreachable!(),
        _ = refresh_routes(&config, &live_config, &shipper, &salts, ready, poll_interval) => unreachable!(),
        // A slow catalog request must not hold up cold-start IP retries.
        _ = shipper.refresh_bot_ips() => unreachable!(),
        _ = refresh_catalog(&shipper) => unreachable!(),
        _ = deliver(&shipper, &spool, config.agent.batch_size.max(1), poll_interval) => unreachable!(),
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), shipper.ship_events(&spool)).await;
    Ok(())
}

async fn refresh_routes(
    config: &Config,
    live_config: &std::sync::RwLock<Arc<Config>>,
    shipper: &HubShipper,
    salts: &DailySaltStore,
    ready: tokio::sync::oneshot::Sender<()>,
    interval: Duration,
) {
    let mut ready = Some(ready);
    loop {
        // Sync hub site catalog (TOML + DB sites) periodically so remote agents learn Day-2
        // sites automatically without SSH or restarts.
        match shipper.sync_sites().await {
            Ok(Some(hub_sites)) => {
                let mut merged = config.clone();
                for hs in hub_sites {
                    if let Some(existing) = merged.sites.iter_mut().find(|s| s.id == hs.id) {
                        for d in hs.domains {
                            if !existing.domains.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
                                existing.domains.push(d);
                            }
                        }
                        for p in hs.ignore_paths {
                            if !existing.ignore_paths.iter().any(|x| x == &p) {
                                existing.ignore_paths.push(p);
                            }
                        }
                    } else {
                        merged.sites.push(hs);
                    }
                }
                *live_config.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(merged);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::debug!(error = %e, "hub site catalog sync deferred");
            }
        }

        let active_cfg = live_config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        // Sync salts for configured + hub-synced sites and default source sites.
        for site in &active_cfg.sites {
            if let Err(e) = shipper.sync_salt(&site.id, salts).await {
                tracing::debug!(error = %e, site_id = %site.id, "salt sync deferred");
            }
        }
        for src in &active_cfg.agent.sources {
            if let Err(e) = shipper.sync_salt(&src.default_site_id, salts).await {
                tracing::debug!(error = %e, site_id = %src.default_site_id, "salt sync deferred");
            }
        }
        if let Some(tx) = ready.take() {
            let _ = tx.send(());
        }
        tokio::time::sleep(interval.max(Duration::from_secs(1))).await;
    }
}

async fn refresh_catalog(shipper: &HubShipper) {
    loop {
        if let Err(e) = shipper.sync_catalog().await {
            tracing::debug!(error = %e, "agent catalog sync deferred");
        }

        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

async fn deliver(
    shipper: &HubShipper,
    spool: &LocalSpool,
    batch_cap: usize,
    poll_interval: Duration,
) {
    let mut backoff_secs: u64 = 0;
    loop {
        // Ship spooled batches to hub (bounded drain so backlogs & >250 req/s traffic catch up fast).
        for _ in 0..10 {
            match shipper.ship_events(spool).await {
                Ok(sent) => {
                    backoff_secs = 0;
                    if sent > 0 {
                        tracing::debug!(sent, "shipped batch to hub");
                    }
                    if sent < batch_cap {
                        break;
                    }
                }
                Err(e) => {
                    backoff_secs = if backoff_secs == 0 {
                        2
                    } else {
                        (backoff_secs * 2).min(30)
                    };
                    tracing::warn!(error = %e, backoff_secs, "hub ship failed; events remain spooled");
                    break;
                }
            }
        }

        let wait = if backoff_secs > 0 {
            Duration::from_secs(backoff_secs)
        } else {
            poll_interval
        };

        tokio::time::sleep(wait).await;
    }
}

/// Run local log tailing directly into `SqliteStore` for `standalone` mode (zero network hop),
/// persisting file checkpoints atomically with inbox rows. Import old spool cursors on upgrade.
pub async fn run_standalone_tailers(
    config: Arc<Config>,
    catalog: derecho_core::catalog::RuntimeCatalog,
    store: Arc<SqliteStore>,
    salts: Arc<DailySaltStore>,
    geo: GeoIpHolder,
) {
    if config.agent.sources.is_empty() {
        return;
    }
    let mut delay = Duration::from_secs(1);
    let mut large_logs = LargeLogs::default();
    let mut stalls = stall::Stalls::default();
    let threshold = config.agent.stall_seconds();
    let mut states = loop {
        match load_standalone_checkpoints(&config, &store).await {
            Ok(loaded) => break loaded,
            Err(e) => {
                tracing::error!(error=%e, retry_secs=delay.as_secs(), "standalone log collection paused until checkpoints are readable");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        }
    };

    let interval = Duration::from_millis(config.agent.flush_interval_ms.clamp(200, 10_000));

    loop {
        crate::updater::wait_for_ranges().await;
        let active_geo = geo.load();
        let mut tick_cfg = (*config).clone();
        tick_cfg.sites = catalog.site_configs();
        for src in &config.agent.sources {
            let key = src.path.to_string_lossy().to_string();
            let prev = states.get(&key);
            match poll_log_source(src, prev, &tick_cfg, &salts, active_geo.as_deref()) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    tracing::debug!(path=%key,"standalone source not present")
                }
                Err(e) => tracing::warn!(error=%e,path=%key,"failed to poll standalone source"),
                Ok((events, next)) => {
                    large_logs.observe(&key, next.current_len, tick_cfg.agent.log_warn_mb);
                    if !next.commit_due(prev, threshold) {
                        continue;
                    }
                    let cursor = next.cursor;
                    let origin =
                        Origin::log_poll(&key, cursor.inode, cursor.offset, Some(next.poll));
                    if store.writer().admit(origin, events).await == Admission::Stored {
                        stalls.committed(&key);
                        next.report_transition(prev, &key);
                        states.insert(key, next);
                    } else {
                        stalls.failed(
                            &key,
                            next.poll.records,
                            threshold,
                            "standalone inbox unavailable",
                        );
                        let retry = next.retry_from(states.remove(&key));
                        states.insert(key, retry);
                    }
                }
            }
        }
        tokio::time::sleep(interval).await;
    }
}

async fn load_standalone_checkpoints(
    config: &Config,
    store: &SqliteStore,
) -> anyhow::Result<HashMap<String, TailState>> {
    let mut states = HashMap::new();
    let mut legacy = None;
    for src in &config.agent.sources {
        let key = src.path.to_string_lossy().to_string();
        let saved = {
            let db = store.read_conn()?;
            intake::checkpoint(&db, &key)?
        };
        let cursor = match saved {
            Some(cursor) => Some(cursor),
            None if config.agent.spool_path.try_exists()? => {
                if legacy.is_none() {
                    legacy = Some(LocalSpool::open(
                        &config.agent.spool_path,
                        config.agent.spool_max_mb,
                    )?);
                }
                let saved = legacy.as_ref().unwrap().get_checkpoint(&key)?;
                if let Some((inode, offset)) = saved
                    && store
                        .writer()
                        .admit(Origin::log(&key, inode, offset), Vec::new())
                        .await
                        != Admission::Stored
                {
                    anyhow::bail!("could not migrate standalone cursor");
                }
                saved
            }
            None => None,
        };
        if let Some((inode, offset)) = cursor {
            let mut state = TailState::resume(src, TailCursor { inode, offset });
            state.restore_overlap(
                src,
                derecho_core::storage::collection::overlap(&*store.read_conn()?, &key)?,
            );
            states.insert(key, state);
        }
    }
    Ok(states)
}
