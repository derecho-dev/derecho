use crate::server::AppState;
use crate::server::ui::Assets;
use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{Timelike, Utc};
use derecho_core::client::{build_client_event, extract_client_ip};
use derecho_core::hash::{day_expiry_ts, next_utc_day, utc_day};
use derecho_core::storage::intake::{Admission, Origin};
use derecho_core::wire::{BatchAck, BatchPayload, EventSource, SaltResponse, TrafficKind};
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Minimal 1x1 transparent GIF (43 bytes).
const TRANSPARENT_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

fn authorize_agent(state: &AppState, headers: &HeaderMap) -> bool {
    if state.config.server.agent_tokens.is_empty() {
        // Only allow unauthenticated agent ingest in explicit auth-disabled local dev.
        return !state.has_dashboard_auth();
    }
    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(token) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    state
        .config
        .server
        .agent_tokens
        .iter()
        .any(|t| derecho_core::auth::constant_time_eq(t.as_bytes(), token.as_bytes()))
}

use derecho_core::wire::MAX_BATCH_EVENTS;
const MAX_PATH_BYTES: usize = 2048;
const MAX_FIELD_BYTES: usize = 256;
fn truncate_str(s: &mut String, max_bytes: usize) {
    if s.len() > max_bytes {
        let mut end = max_bytes;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

fn sanitize_batch_event(ev: &mut derecho_core::wire::IngestEvent) {
    truncate_str(&mut ev.path, MAX_PATH_BYTES);
    if let Some(ref mut s) = ev.referrer_host {
        truncate_str(s, MAX_FIELD_BYTES);
    }
    if let Some(ref mut s) = ev.event_name {
        truncate_str(s, MAX_FIELD_BYTES);
    }
    if let Some(ref mut s) = ev.bot_name {
        truncate_str(s, MAX_FIELD_BYTES);
    }
    if let Some(ref mut s) = ev.utm_source {
        truncate_str(s, MAX_FIELD_BYTES);
    }
    if let Some(ref mut s) = ev.utm_medium {
        truncate_str(s, MAX_FIELD_BYTES);
    }
    if let Some(ref mut s) = ev.utm_campaign {
        truncate_str(s, MAX_FIELD_BYTES);
    }
    if let Some(ref mut s) = ev.agent_id {
        truncate_str(s, 64);
    }
    if let Some(ref mut s) = ev.signer {
        ev.signer = derecho_core::agents::normalize_signer_host(s);
    }
    if let Some(ref mut s) = ev.catalog_version {
        truncate_str(s, 64);
    }
    if let Some(products) = ev.ua_products.take() {
        ev.ua_products = derecho_core::classify::sanitize_ua_products(products);
    }
    if let Some(ref se) = ev.signature_evidence
        && se.approx_bytes() > derecho_core::wire::SignatureEvidence::MAX_BYTES
    {
        ev.signer = se
            .signature_agent
            .as_deref()
            .and_then(|sa| derecho_core::webbotauth::extract_agent_host(sa, None));
        ev.signature = Some(derecho_core::wire::SignatureStatus::Unverified);
        ev.signature_evidence = None;
    }
    derecho_core::logparse::reclassify_server_noise_event(ev);
}

#[derive(Debug, Deserialize)]
pub struct SaltQuery {
    pub site_id: Option<String>,
}

pub async fn handle_get_salt(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SaltQuery>,
) -> Response {
    if !authorize_agent(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let site_id = q.site_id.unwrap_or_else(|| "default".to_string());
    if !state.catalog.has_site(&site_id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let now_dt = Utc::now();
    let now = now_dt.timestamp();
    let day = utc_day(now);
    let salt = state.salts.get_or_create(&site_id, day);
    // Pre-issue tomorrow's salt during the final UTC hour (23:00–23:59) so agents never
    // diverge from the hub across UTC midnight rollover.
    let (next_day, next_salt_hex) = if now_dt.hour() >= 23 {
        let nd = next_utc_day(day);
        let ns = state.salts.get_or_create(&site_id, nd);
        (Some(nd), Some(hex::encode(ns)))
    } else {
        (None, None)
    };
    let resp = SaltResponse {
        site_id,
        day,
        salt_hex: hex::encode(salt),
        expires_at: day_expiry_ts(day),
        next_day,
        next_salt_hex,
    };
    Json(resp).into_response()
}

pub async fn handle_get_bot_ips(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !authorize_agent(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(derecho_core::botip::export_dynamic_bot_ips()).into_response()
}

pub async fn handle_get_catalog(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !authorize_agent(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(derecho_core::agents::current_catalog()).into_response()
}

pub async fn handle_get_sites(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !authorize_agent(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let sites = state
        .catalog
        .sites()
        .into_iter()
        .map(|s| derecho_core::wire::AgentSiteSyncItem {
            id: s.id,
            domains: s.domains,
            ignore_paths: s.ignore_paths,
        })
        .collect();
    Json(derecho_core::wire::AgentSitesPayload { sites }).into_response()
}

pub async fn handle_batch(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorize_agent(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let is_zstd = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("zstd"));

    let raw_bytes: Vec<u8> = if is_zstd {
        let mut decoder = match zstd::stream::read::Decoder::new(&body[..]) {
            Ok(d) => d,
            Err(_) => return (StatusCode::BAD_REQUEST, "invalid zstd stream").into_response(),
        };
        let mut out = Vec::new();
        // Cap decompressed payload at 8 MiB to prevent zip-bomb DoS.
        let mut limited = decoder.by_ref().take(8 * 1024 * 1024 + 1);
        if limited.read_to_end(&mut out).is_err() || out.len() > 8 * 1024 * 1024 {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "decompressed batch too large",
            )
                .into_response();
        }
        out
    } else {
        body.to_vec()
    };

    let payload: BatchPayload = match serde_json::from_slice(&raw_bytes) {
        Ok(p) => p,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, format!("invalid batch JSON: {e}")).into_response();
        }
    };

    // Check size cap BEFORE claiming batch_id so 413-rejected batches are never marked seen.
    let health = derecho_core::delivery::from_heartbeat(&raw_bytes, &payload);
    let total_in = payload.events.len();
    if total_in > MAX_BATCH_EVENTS {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("batch exceeds max {MAX_BATCH_EVENTS} events"),
        )
            .into_response();
    }

    let now = Utc::now().timestamp();
    // Drop events for ignored paths or unconfigured site IDs so rogue/misconfigured agents cannot pollute storage.
    let origin = Origin::batch(&payload);
    let valid_events: Vec<_> = payload
        .events
        .into_iter()
        .filter(|ev| {
            state.catalog.site_by_id(&ev.site_id).is_some_and(|site| {
                derecho_core::client::accepts_batch_event(ev, &site.ignore_paths)
            })
        })
        .map(|mut ev| {
            sanitize_batch_event(&mut ev);
            derecho_core::classify::normalize_legacy_address(&mut ev, &payload.version);
            if ev.signature_evidence.is_some()
                || ev.signature.is_some()
                || ev.basis == Some(derecho_core::wire::ClassificationBasis::Signed)
            {
                let site = state.catalog.site_by_id(&ev.site_id);
                derecho_core::classify::bind_signature(
                    &mut ev,
                    site.as_ref().map_or(&[], |s| s.domains.as_slice()),
                );
            } else {
                ev.signature_reason = None;
            }
            ev
        })
        .collect();
    let rejected_sites = total_in - valid_events.len();
    if rejected_sites > 0 {
        tracing::warn!(
            agent_id = %payload.agent_id,
            rejected = rejected_sites,
            "dropped agent batch events for ignored paths or unconfigured site IDs"
        );
    }
    let count = valid_events.len();

    let mut site_tally: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for ev in &valid_events {
        *site_tally.entry(ev.site_id.clone()).or_insert(0) += 1;
    }
    let site_counts: Vec<(String, usize)> = site_tally.into_iter().collect();

    struct PendingGoalHit {
        site_id: String,
        goal_name: String,
        visitor_hash: [u8; 16],
        path: String,
        event_name: Option<String>,
        referrer_host: Option<String>,
        ts: i64,
    }

    // Collect fresh browser-confirmed goal hits before moving `valid_events` to the writer.
    let goal_hits: Vec<PendingGoalHit> = if state.webhooks.is_enabled() && count > 0 {
        let mut hits = Vec::new();
        for ev in &valid_events {
            if ev.traffic_kind == TrafficKind::Human
                && ev.source == EventSource::Js
                && now.abs_diff(ev.ts) <= 300
                && let Some(sc) = state.catalog.site_by_id(&ev.site_id)
            {
                for goal in &sc.goals {
                    if goal.matches(&ev.path, ev.event_name.as_deref()) {
                        hits.push(PendingGoalHit {
                            site_id: ev.site_id.clone(),
                            goal_name: goal.name.clone(),
                            visitor_hash: ev.visitor_hash,
                            path: ev.path.clone(),
                            event_name: ev.event_name.clone(),
                            referrer_host: ev.referrer_host.clone(),
                            ts: ev.ts,
                        });
                    }
                }
            }
        }
        hits
    } else {
        Vec::new()
    };

    let accepted = match state.store.writer().admit(origin, valid_events).await {
        Admission::Stored => count,
        Admission::Duplicate => {
            return Json(BatchAck {
                accepted: 0,
                dropped: 0,
            })
            .into_response();
        }
        Admission::Conflict => {
            return (
                StatusCode::CONFLICT,
                "batch id reused with different events",
            )
                .into_response();
        }
        Admission::Unavailable => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(BatchAck {
                    accepted: 0,
                    dropped: count,
                }),
            )
                .into_response();
        }
    };

    for hit in goal_hits {
        if state.webhooks.record_goal_once(
            &hit.site_id,
            &hit.goal_name,
            hit.visitor_hash,
            &hit.path,
            hit.event_name.as_deref(),
            hit.ts,
        ) {
            state.webhooks.emit_goal_hit(
                &hit.site_id,
                &hit.goal_name,
                &hit.path,
                hit.event_name.as_deref(),
                hit.referrer_host.as_deref(),
                hit.ts,
            );
        }
    }

    state.store.writer().try_send_health(
        payload.agent_id,
        payload.version,
        payload.spool_depth,
        accepted,
        site_counts,
        now,
        health,
    );

    // Report only transient queue drops in `dropped`; permanently rejected unknown sites
    // must not trigger infinite spool retries on the agent.
    Json(BatchAck {
        accepted,
        dropped: count - accepted,
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct JsEventBody {
    #[serde(default = "default_site")]
    pub s: String,
    #[serde(default = "default_path")]
    pub p: String,
    #[serde(default)]
    pub r: Option<String>,
    #[serde(default)]
    pub w: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

fn default_site() -> String {
    "default".to_string()
}
fn default_path() -> String {
    "/".to_string()
}

const PUBLIC_BEACON_LIMIT_PER_MIN: u32 = 120;
const PUBLIC_BEACON_WINDOW: Duration = Duration::from_secs(60);
const PUBLIC_BEACON_MAX_IPS: usize = 16_384;

/// Lightweight per-IP sliding-window rate limiter for public beacon endpoints (`/d`, `/_d`, `/t.gif`).
#[derive(Default)]
pub struct BeaconRateLimiter {
    counts: Mutex<HashMap<String, (Instant, u32)>>,
}

impl BeaconRateLimiter {
    pub fn allow(&self, ip: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= PUBLIC_BEACON_MAX_IPS && !guard.contains_key(ip) {
            guard.retain(|_, (start, _)| now.duration_since(*start) < PUBLIC_BEACON_WINDOW);
            if guard.len() >= PUBLIC_BEACON_MAX_IPS {
                guard.clear();
            }
        }
        let entry = guard.entry(ip.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= PUBLIC_BEACON_WINDOW {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= PUBLIC_BEACON_LIMIT_PER_MIN {
            return false;
        }
        entry.1 += 1;
        true
    }
}

fn origin_allowed_for_site(
    headers: &HeaderMap,
    site_domains: &[String],
    check_referer: bool,
) -> bool {
    if site_domains.is_empty() {
        return true;
    }
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.split(':').next())
        .map(str::trim)
        .filter(|h| !h.is_empty());

    fn strip_www(h: &str) -> &str {
        h.strip_prefix("www.")
            .or_else(|| h.strip_prefix("WWW."))
            .unwrap_or(h)
    }
    let host_matches = |candidate: &str| {
        let cand_norm = strip_www(candidate);
        candidate.eq_ignore_ascii_case("localhost")
            || candidate == "127.0.0.1"
            || candidate == "::1"
            || candidate == "[::1]"
            || site_domains
                .iter()
                .any(|d| strip_www(d).eq_ignore_ascii_case(cand_norm))
            || req_host.is_some_and(|h| strip_www(h).eq_ignore_ascii_case(cand_norm))
    };

    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let origin = origin.trim();
        if !origin.is_empty() {
            let Some(host) = url::Url::parse(origin)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
            else {
                // Reject opaque origins (`Origin: null`) and malformed origins when domains are set.
                return false;
            };
            return host_matches(&host);
        }
    }

    if check_referer
        && let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok())
        && let Some(host) = url::Url::parse(referer.trim())
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
    {
        return host_matches(&host);
    }

    true
}

pub async fn handle_js_event(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<BeaconRateLimiter>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let payload: JsEventBody = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Some(site_entry) = state.catalog.site_by_id(&payload.s) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !origin_allowed_for_site(&headers, &site_entry.domains, false) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let req_target = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    enqueue_client_hit(
        &state,
        &limiter,
        addr,
        &headers,
        req_target,
        payload.s,
        &payload.p,
        payload.r.as_deref(),
        payload.w,
        payload.e,
        EventSource::Js,
    )
    .await
}

#[derive(Debug, Deserialize)]
pub struct PixelQuery {
    #[serde(default = "default_site")]
    pub s: String,
    #[serde(default = "default_path")]
    pub p: String,
    #[serde(default)]
    pub r: Option<String>,
}

pub async fn handle_pixel(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<BeaconRateLimiter>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Query(q): Query<PixelQuery>,
) -> Response {
    let Some(site_entry) = state.catalog.site_by_id(&q.s) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !origin_allowed_for_site(&headers, &site_entry.domains, true) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let referer = q.r.or_else(|| {
        headers
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    });
    let req_target = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| uri.path());
    let status = enqueue_client_hit(
        &state,
        &limiter,
        addr,
        &headers,
        req_target,
        q.s,
        &q.p,
        referer.as_deref(),
        None,
        None,
        EventSource::Pixel,
    )
    .await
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

pub async fn handle_script() -> Response {
    match Assets::get("d.js") {
        Some(file) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            file.data.into_owned(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn enqueue_client_hit(
    state: &AppState,
    limiter: &BeaconRateLimiter,
    addr: SocketAddr,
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
    let xff_joined: String = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let xff = (!xff_joined.is_empty()).then_some(xff_joined.as_str());
    let x_real_ip = headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    let Some(ip) = extract_client_ip(
        Some(addr.ip()),
        xff,
        x_real_ip,
        &state.config.server.trusted_proxies,
    ) else {
        return StatusCode::ACCEPTED.into_response();
    };
    if !limiter.allow(&ip) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let salt = state.salts.get_or_create(&site_id, day);
    let site_entry = state.catalog.site_by_id(&site_id);
    let mut site_domains: Vec<String> = site_entry
        .as_ref()
        .map(|s| s.domains.clone())
        .unwrap_or_default();
    if let Some(req_host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.split(':').next())
        .map(str::trim)
        .filter(|h| !h.is_empty())
        && !site_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(req_host))
    {
        site_domains.push(req_host.to_string());
    }
    let ignore_paths: Vec<String> = site_entry
        .as_ref()
        .map(|s| s.ignore_paths.clone())
        .unwrap_or_default();
    let geo_guard = state.geo.load();
    let Some(mut ev) = build_client_event(
        &state.config,
        geo_guard.as_deref(),
        &salt,
        site_id,
        &site_domains,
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
    derecho_core::classify::bind_signature(
        &mut ev,
        site_entry.as_ref().map_or(&[], |s| s.domains.as_slice()),
    );

    if state
        .store
        .writer()
        .admit(Origin::Unkeyed, vec![ev.clone()])
        .await
        != Admission::Stored
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if ev.traffic_kind == TrafficKind::Human
        && ev.source == EventSource::Js
        && state.webhooks.is_enabled()
        && let Some(sc) = state.catalog.site_by_id(&ev.site_id)
    {
        for goal in &sc.goals {
            if goal.matches(&ev.path, ev.event_name.as_deref()) {
                state.webhooks.emit_goal_hit(
                    &ev.site_id,
                    &goal.name,
                    &ev.path,
                    ev.event_name.as_deref(),
                    ev.referrer_host.as_deref(),
                    ev.ts,
                );
            }
        }
    }

    StatusCode::ACCEPTED.into_response()
}
