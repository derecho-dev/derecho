use crate::agent::spool::LocalSpool;
use crate::server::ingest::{JsEventBody, PixelQuery, handle_script};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Extension, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::Utc;
use derecho_core::client::{build_client_event, extract_client_ip};
use derecho_core::config::Config;
use derecho_core::geo::GeoIpHolder;
use derecho_core::hash::{DailySaltStore, utc_day};
use derecho_core::wire::{EventSource, IngestEvent};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tower_http::limit::RequestBodyLimitLayer;

const BEACON_QUEUE_CAPACITY: usize = 512;
const BEACON_FLUSH_BATCH: usize = 64;
const BEACON_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
/// Reserve the top 25% of local spool capacity for server access logs so a public beacon flood
/// can never evict unshipped server-log telemetry during a hub outage.
const BEACON_SPOOL_CAP_PCT: u8 = 75;

const TRANSPARENT_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

#[derive(Clone)]
pub struct AgentListenerState {
    pub config: Arc<std::sync::RwLock<Arc<Config>>>,
    pub salts: Arc<DailySaltStore>,
    pub geo: GeoIpHolder,
    pub tx: mpsc::Sender<(IngestEvent, bool)>,
}

pub fn build_agent_router(state: AgentListenerState) -> Router {
    Router::new()
        .route("/d.js", get(handle_script))
        .route("/_d.js", get(handle_script))
        .route("/d", post(handle_agent_js_event))
        .route("/_d", post(handle_agent_js_event))
        .route("/api/event", post(handle_agent_js_event))
        .route("/t.gif", get(handle_agent_pixel))
        .layer(RequestBodyLimitLayer::new(8 * 1024))
        .with_state(state)
}

/// Resolve and authorize `site_id` against `config.sites` AND `config.agent.sources`
/// (binding to `Host` when the Host header matches a configured site so site A cannot forge
/// beacons for site B).
fn resolve_authorized_site(
    config: &Config,
    headers: &HeaderMap,
    submitted_site: &str,
) -> Option<String> {
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let matched = config.site_for_host(host, "");
        if !matched.is_empty() {
            if submitted_site == "default" || submitted_site == matched {
                return Some(matched.to_string());
            }
            return None;
        }
    }
    if config.has_site(submitted_site)
        || config
            .agent
            .sources
            .iter()
            .any(|s| s.default_site_id == submitted_site)
    {
        Some(submitted_site.to_string())
    } else {
        None
    }
}

async fn handle_agent_js_event(
    State(state): State<AgentListenerState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let payload: JsEventBody = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(site_id) = resolve_authorized_site(&cfg, &headers, &payload.s) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let req_target = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    enqueue_local_beacon(
        &state,
        connect_info.map(|e| e.0.0.ip()),
        &headers,
        req_target,
        site_id,
        &payload.p,
        payload.r.as_deref(),
        payload.w,
        payload.e,
        EventSource::Js,
    )
}

async fn handle_agent_pixel(
    State(state): State<AgentListenerState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Query(q): Query<PixelQuery>,
) -> Response {
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(site_id) = resolve_authorized_site(&cfg, &headers, &q.s) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let referer =
        q.r.as_deref()
            .or_else(|| headers.get(header::REFERER).and_then(|v| v.to_str().ok()));
    let req_target = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    let status = enqueue_local_beacon(
        &state,
        connect_info.map(|e| e.0.0.ip()),
        &headers,
        req_target,
        site_id,
        &q.p,
        referer,
        None,
        None,
        EventSource::Pixel,
    )
    .status();
    if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
        return status.into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/gif"),
            (header::CACHE_CONTROL, "no-store, max-age=0"),
        ],
        TRANSPARENT_GIF,
    )
        .into_response()
}

#[allow(clippy::too_many_arguments)]
fn enqueue_local_beacon(
    state: &AgentListenerState,
    peer_ip: Option<std::net::IpAddr>,
    headers: &HeaderMap,
    req_target_uri: &str,
    site_id: String,
    raw_path: &str,
    raw_referer: Option<&str>,
    viewport: Option<String>,
    event_name: Option<String>,
    source: EventSource,
) -> Response {
    let now = Utc::now().timestamp();
    let day = utc_day(now);
    // Never generate a salt here. Offline tailing may have cached a local one.
    let Some((salt, local)) = state.salts.cached_with_origin(&site_id, day) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };

    let xff_joined: String = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let xff = (!xff_joined.is_empty()).then_some(xff_joined.as_str());
    let x_real_ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    let cfg = state
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(ip) = extract_client_ip(peer_ip, xff, x_real_ip, &cfg.agent.trusted_proxies) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let mut own_domains: Vec<String> = cfg
        .site(&site_id)
        .map(|s| s.domains.clone())
        .unwrap_or_default();
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let bare = host.split(':').next().unwrap_or(host).trim();
        if !bare.is_empty() && !own_domains.iter().any(|d| d.eq_ignore_ascii_case(bare)) {
            own_domains.push(bare.to_string());
        }
    }
    let ignore_paths: Vec<String> = cfg
        .site(&site_id)
        .map(|s| s.ignore_paths.clone())
        .unwrap_or_default();

    let geo_guard = state.geo.load();
    let Some(mut ev) = build_client_event(
        &cfg,
        geo_guard.as_deref(),
        &salt,
        site_id,
        &own_domains,
        &ignore_paths,
        now,
        &ip,
        ua,
        raw_path,
        raw_referer,
        viewport,
        event_name,
        source,
    ) else {
        return StatusCode::ACCEPTED.into_response();
    };
    let req_method = if source == EventSource::Pixel {
        "GET"
    } else {
        "POST"
    };
    let req_scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    derecho_core::client::attach_signature_from_headers(
        &mut ev,
        headers.get("signature").and_then(|v| v.to_str().ok()),
        headers.get("signature-input").and_then(|v| v.to_str().ok()),
        headers.get("signature-agent").and_then(|v| v.to_str().ok()),
        headers.get(header::HOST).and_then(|v| v.to_str().ok()),
        Some(req_method),
        Some(req_scheme),
        Some(req_target_uri),
    );

    match state.tx.try_send((ev, local)) {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(mpsc::error::TrySendError::Full(_)) => StatusCode::TOO_MANY_REQUESTS.into_response(),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// Spawn the batched spool-writer task that drains `rx` into `LocalSpool` in bounded batches,
/// preserving headroom for server access logs during hub outages.
fn spawn_beacon_spooler(
    spool: Arc<LocalSpool>,
    mut rx: mpsc::Receiver<(IngestEvent, bool)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf: Vec<(IngestEvent, bool)> = Vec::with_capacity(BEACON_FLUSH_BATCH);
        let mut tick = tokio::time::interval(BEACON_FLUSH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                maybe_ev = rx.recv() => {
                    match maybe_ev {
                        Some(ev) => {
                            buf.push(ev);
                            if buf.len() >= BEACON_FLUSH_BATCH {
                                flush_beacon_buf(&spool, &mut buf).await;
                            }
                        }
                        None => {
                            if !buf.is_empty() {
                                flush_beacon_buf(&spool, &mut buf).await;
                            }
                            break;
                        }
                    }
                }
                _ = tick.tick() => {
                    if !buf.is_empty() {
                        flush_beacon_buf(&spool, &mut buf).await;
                    }
                }
            }
        }
    })
}

async fn flush_beacon_buf(spool: &Arc<LocalSpool>, buf: &mut Vec<(IngestEvent, bool)>) {
    let batch = std::mem::take(buf);
    let sp = spool.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if sp.utilization_pct() >= BEACON_SPOOL_CAP_PCT {
            tracing::warn!(
                dropped = batch.len(),
                "local spool >= 75% full; dropping JS beacons to preserve server-log capacity"
            );
            return;
        }
        let fallback = batch.iter().filter(|(_, local)| *local).count() as u64;
        let events = batch.into_iter().map(|(ev, _)| ev).collect::<Vec<_>>();
        if let Err(e) = sp.push_beacons(&events, fallback) {
            tracing::warn!(error = %e, "failed to spool local JS beacon batch");
        }
    })
    .await;
}

/// Run the local first-party HTTP/Unix listener for `derecho agent` until `shutdown` fires,
/// then flush any queued beacons into `LocalSpool` before returning.
pub async fn run_agent_listener(
    listen: String,
    config: Arc<std::sync::RwLock<Arc<Config>>>,
    salts: Arc<DailySaltStore>,
    geo: GeoIpHolder,
    spool: Arc<LocalSpool>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let (tx, rx) = mpsc::channel::<(IngestEvent, bool)>(BEACON_QUEUE_CAPACITY);
    let spooler = spawn_beacon_spooler(spool, rx);

    let state = AgentListenerState {
        config,
        salts,
        geo,
        tx,
    };
    let app = build_agent_router(state);

    let shutdown_fut = async move {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if shutdown.changed().await.is_err() {
                break;
            }
        }
    };

    if let Some(sock_path) = listen.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = Path::new(sock_path);
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            let listener = tokio::net::UnixListener::bind(path)?;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
            tracing::info!(socket = %sock_path, "derecho agent local listener bound (unix)");
            let res = axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_fut)
                .await;
            let _ = std::fs::remove_file(path);
            drop(spooler.await);
            res?;
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!("unix socket listeners are only supported on Unix platforms");
        }
    } else {
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        tracing::info!(addr = %listener.local_addr()?, "derecho agent local listener bound (tcp)");
        let res = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_fut)
        .await;
        // `app` is dropped when `serve` returns, closing `tx` so `spooler` drains cleanly.
        let _ = spooler.await;
        res?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use derecho_core::config::{LogFormat, LogSourceConfig};
    use std::path::PathBuf;

    #[tokio::test]
    async fn only_committed_local_salt_events_count_across_logs_and_beacons() {
        use crate::agent::tailer::poll_log_source;
        let dir = tempfile::tempdir().unwrap();
        let spool = Arc::new(LocalSpool::open(dir.path().join("queue"), 1).unwrap());
        let salts = DailySaltStore::new();
        let src = LogSourceConfig {
            format: LogFormat::NginxJson,
            path: dir.path().join("log"),
            default_site_id: "default".into(),
        };
        let now = Utc::now().timestamp();
        std::fs::write(&src.path,format!(r#"{{"ts":{now},"host":"example.com","method":"GET","uri":"/test","status":200,"bytes":100,"ip":"192.0.2.1","ua":"Mozilla/5.0","referer":"-"}}
"#)).unwrap();
        let cfg = Config {
            mode: derecho_core::config::Mode::Agent,
            ..Default::default()
        };
        let (events, next) = poll_log_source(&src, None, &cfg, &salts, None).unwrap();
        spool.push_observed_poll(&events, "log", &next).unwrap();
        let day = utc_day(now);
        let (_, fallback) = salts.cached_with_origin("default", day).unwrap();
        salts.insert("default", day, [7; 32]);
        let (_, synced) = salts.cached_with_origin("default", day).unwrap();
        let mut beacons = vec![
            (IngestEvent::default(), fallback),
            (IngestEvent::default(), synced),
        ];
        flush_beacon_buf(&spool, &mut beacons).await;
        let h = spool.health().unwrap();
        assert_eq!((h.pending, h.delivery.fallback_events_total), (3, 2));
    }

    #[test]
    fn authorizes_site_declared_in_agent_sources_without_duplicate_sites_block() {
        let mut cfg = Config::default();
        cfg.sites.clear();
        cfg.agent.sources.push(LogSourceConfig {
            format: LogFormat::NginxCombined,
            path: PathBuf::from("/var/log/nginx/derecho.log"),
            default_site_id: "derecho".to_string(),
        });

        let headers = HeaderMap::new();
        assert_eq!(
            resolve_authorized_site(&cfg, &headers, "derecho"),
            Some("derecho".to_string())
        );
        assert_eq!(resolve_authorized_site(&cfg, &headers, "unknown"), None);
    }
}
