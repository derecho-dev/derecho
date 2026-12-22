mod history;
use crate::server::AppState;
use askama::Template;
use axum::Form;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use chrono::Utc;
use derecho_core::auth::{
    constant_time_eq, sign_session_cookie, verify_password, verify_session_cookie,
};
use derecho_core::client::extract_client_ip;
use derecho_core::storage::query::{
    AgentStatus, FunnelConfig, FunnelStat, RecentEvent, ReportFilter, SiteReport,
    browser_data_in_hours, fleet_at, query_ai_crawlers_slice, query_ai_referrals_slice,
    query_calendar_report, query_calendar_report_with_funnels, query_requests_slice,
    recent_in_window, trends,
};
use history::{History, Period, history};
use rust_embed::Embed;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

#[derive(Embed)]
#[folder = "assets/"]
pub struct Assets;

#[derive(Debug, Clone)]
struct SiteRow {
    site_id: String,
    primary_domain: String,
    has_browser_data: bool,
    pageviews: i64,
    pv_delta: Option<String>,
    unique_visitors: i64,
    ai_referrals: i64,
    ai_crawlers: i64,
    ai_change: Option<String>,
    visitor_change: Option<String>,
    has_server: bool,
    server_requests: i64,
    automated_requests: i64,
    req_delta: Option<String>,
    live_visitors: i64,
    mode: String,
    capture_tooltip: String,
    status: String,
    agent_last_seen: Option<i64>,
    agent_state: &'static str,
    timeseries_json: String,
}

#[derive(Debug, Clone)]
struct FleetAgentView {
    agent_id: String,
    status: String,
    status_class: String,
    version: String,
    version_mismatch: bool,
    spool_depth: i64,
    last_seen_ts: i64,
    sites_csv: String,
    delivery_ts: Option<i64>,
    health_note: String,
    attention: bool,
}

#[derive(Debug, Clone)]
struct HealthCheckItem {
    level: String,
    label: String,
    detail: String,
}

#[derive(Template)]
#[template(path = "overview.html")]
struct OverviewTemplate {
    fleet: bool,
    period: Period,
    attention: bool,
    sites: Vec<String>,
    hours: i64,
    has_auth: bool,
    hub_version: String,
    total_live: i64,
    sites_with_js: usize,
    total_sites: usize,
    server_seen: bool,
    browser_seen: bool,
    total_pv: i64,
    pv_delta: Option<String>,
    total_uv: i64,
    uv_delta: Option<String>,
    total_ai_ref: i64,
    ai_ref_delta: Option<String>,
    total_ai_crawl: i64,
    ai_crawl_delta: Option<String>,
    total_requests: i64,
    total_unverified: i64,
    total_automated: i64,
    req_delta: Option<String>,
    cards: Vec<SiteRow>,
    agents: Vec<FleetAgentView>,
    checks: Vec<HealthCheckItem>,
    overall_status_class: String,
    overall_status_label: String,
}

fn fmt_num(n: i64) -> String {
    let neg = n < 0;
    let digits = n.unsigned_abs().to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + usize::from(neg));
    if neg {
        out.push('-');
    }
    for (i, ch) in digits.chars().enumerate() {
        let rem = digits.len() - i;
        if i > 0 && rem.is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

impl SiteRow {
    fn show_slug(&self) -> bool {
        !self.primary_domain.is_empty()
            && self.primary_domain.split('.').next() != Some(self.site_id.as_str())
    }
}

impl OverviewTemplate {
    fn site_delta<'a>(&self, delta: &'a Option<String>) -> Option<(&'a str, &'static str)> {
        let text = delta.as_deref()?;
        let pct = text.strip_suffix('%');
        let value = pct.unwrap_or(text).parse::<i64>().ok()?;
        if value == 0 {
            return None;
        }
        let tone = match (pct, value) {
            (Some(_), 10..) => "gain",
            (Some(_), ..=-10) => "loss",
            _ => "",
        };
        Some((text, tone))
    }

    fn enc(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    fn num(&self, n: &i64) -> String {
        fmt_num(*n)
    }

    fn url_self(&self) -> String {
        format!("/?hours={}{}", self.hours, self.period.suffix())
    }

    fn url_hours(&self, hours: i64) -> String {
        format!(
            "/?hours={hours}{}",
            if self.fleet { "&view=fleet" } else { "" }
        )
    }

    fn url_site(&self, site_id: &str) -> String {
        format!(
            "/?site={}&hours={}{}",
            Self::enc(site_id),
            self.hours,
            self.period.suffix()
        )
    }
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    attention: bool,
    period: Period,
    history: History,
    site_id: String,
    sites: Vec<String>,
    hours: i64,
    is_log_only: bool,
    activity_filter: String,
    recent_page: usize,
    recent_has_next: bool,
    filter: ReportFilter,
    active_filters: Vec<(String, String)>,
    pv_delta: Option<String>,
    uv_delta: Option<String>,
    ai_ref_delta: Option<String>,
    ai_crawl_delta: Option<String>,
    server_requests: i64,
    unverified_requests: i64,
    automated_requests: i64,
    req_delta: Option<String>,
    has_auth: bool,
    is_zero_data: bool,
    tracking_snippet: String,

    report: SiteReport,
    recent_events: Vec<RecentEvent>,
    now: i64,
}

const DURATION_HELP: &str = "Average time between the first and last pageview. Single-page visits count as zero seconds. Requires at least 10 visits.";
const STALE_SECS: i64 = 600;
const OFFLINE_SECS: i64 = 3600;

// The site report has heartbeat and queue information. Edge collectors only
// contact the server on traffic, so their contact age is not a health check.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Contact {
    Edge,
    Reporting,
    Queued,
    Stale,
    Offline,
}
impl Contact {
    fn of(a: &AgentStatus, now: i64) -> Self {
        let age = now.saturating_sub(a.last_seen_ts);
        if derecho_core::wire::is_edge_agent(&a.agent_id, &a.version) {
            Self::Edge
        } else if age > OFFLINE_SECS {
            Self::Offline
        } else if age > STALE_SECS {
            Self::Stale
        } else if a.spool_depth > 0 {
            Self::Queued
        } else {
            Self::Reporting
        }
    }
    fn class(self) -> &'static str {
        match self {
            Self::Edge => "edge",
            Self::Reporting => "ok",
            Self::Stale | Self::Queued => "warn",
            Self::Offline => "err",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Edge => "Edge contact",
            Self::Reporting => "Reporting",
            Self::Queued => "Queued",
            Self::Stale => "Overdue",
            Self::Offline => "Offline",
        }
    }
}
fn contact_summary(agents: &[AgentStatus], now: i64) -> Option<(Contact, i64)> {
    // Use the oldest contact in the worst state. For edge-only sites show
    // the most recent request instead.
    agents
        .iter()
        .map(|a| (Contact::of(a, now), a.last_seen_ts))
        .max_by_key(|&(state, ts)| {
            (
                state,
                if state == Contact::Edge {
                    ts
                } else {
                    ts.saturating_neg()
                },
            )
        })
}

impl DashboardTemplate {
    fn view_unit(&self) -> &'static str {
        if self.is_log_only { "req" } else { "views" }
    }
    fn has_pages(&self) -> bool {
        self.history.pages.iter().any(|row| row.current > 0)
    }
    fn page_filtered(&self) -> bool {
        self.filter.page.is_some()
    }
    fn has_providers(&self) -> bool {
        self.history
            .providers
            .iter()
            .any(|row| row.assistants + row.crawlers + row.referrals > 0)
    }
    fn has_referrers(&self) -> bool {
        self.history.refs.iter().any(|row| row.current > 0)
    }
    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }
    fn share(&self, value: &i64, total: &i64) -> String {
        if *total <= 0 {
            return String::new();
        }
        let pct = 100.0 * *value as f64 / *total as f64;
        if *value > 0 && pct < 1.0 {
            "<1%".into()
        } else if *value < *total && pct > 99.0 {
            ">99%".into()
        } else {
            format!("{pct:.0}%")
        }
    }
    fn feed_total(&self) -> i64 {
        let feed = &self.history.feed;
        match self.activity_filter.as_str() {
            "requests" => feed.requests,
            "visits" => feed.visits,
            _ => feed.all,
        }
    }
    fn goal_share(&self, converted: &i64, rate: &f64) -> String {
        goal_share(*converted, self.report.overview.unique_visitors, *rate)
    }
    fn proof_summary(&self) -> String {
        let rows = self.verification();
        let total = rows.iter().map(|r| r.2).sum();
        if total == 0 {
            return "0 AI requests".into();
        }
        let (_, label, count) = rows.into_iter().max_by_key(|r| r.2).unwrap();
        format!(
            "{} {} · {} AI requests",
            self.share(&count, &total),
            label,
            fmt_num(total)
        )
    }

    fn grouped_funnels(&self) -> (Vec<&FunnelStat>, Vec<&FunnelStat>) {
        self.report
            .funnels
            .iter()
            .partition(|f| f.steps.first().is_some_and(|step| step.visitors > 0))
    }

    fn contact_summary(&self) -> Option<(Contact, i64)> {
        contact_summary(&self.report.agents, self.now)
    }
    fn contact(&self, a: &AgentStatus) -> Contact {
        Contact::of(a, self.now)
    }
    fn overdue_agent(&self) -> bool {
        self.report
            .agents
            .iter()
            .any(|a| Contact::of(a, self.now) >= Contact::Stale)
    }
    fn verification(&self) -> [(&'static str, &'static str, i64); 3] {
        let r = &self.report.readership;
        [
            ("signed", "Signed", r.signed),
            ("address", "IP matched", r.address_verified),
            ("declared", "Declared", r.declared),
        ]
    }

    fn enc(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    fn num(&self, n: &i64) -> String {
        fmt_num(*n)
    }

    fn build_url(&self, hours: i64, activity: &str, f: &ReportFilter) -> String {
        let mut out = format!(
            "/?site={}&hours={hours}&activity={}",
            Self::enc(&self.site_id),
            Self::enc(activity)
        );
        if let Some(ref v) = f.page {
            out.push_str(&format!("&page={}", Self::enc(v)));
        }
        if let Some(ref v) = f.referrer {
            out.push_str(&format!("&ref={}", Self::enc(v)));
        }
        if let Some(ref v) = f.country {
            out.push_str(&format!("&country={}", Self::enc(v)));
        }
        if let Some(ref v) = f.region {
            out.push_str(&format!("&region={}", Self::enc(v)));
        }
        if let Some(ref v) = f.city {
            out.push_str(&format!("&city={}", Self::enc(v)));
        }
        if let Some(ref v) = f.browser {
            out.push_str(&format!("&browser={}", Self::enc(v)));
        }
        if let Some(ref v) = f.os {
            out.push_str(&format!("&os={}", Self::enc(v)));
        }
        if let Some(ref v) = f.device {
            out.push_str(&format!("&device={}", Self::enc(v)));
        }
        out.push_str(&self.period.suffix());
        out
    }

    fn url_hours(&self, hours: i64) -> String {
        self.build_url(hours, &self.activity_filter, &self.filter)
            .trim_end_matches(&self.period.suffix())
            .to_string()
    }

    fn url_activity(&self, activity: &str) -> String {
        self.build_url(self.hours, activity, &self.filter)
    }

    fn url_recent_prev(&self) -> String {
        let prev = self.recent_page.saturating_sub(1).max(1);
        let mut out = self.build_url(self.hours, &self.activity_filter, &self.filter);
        if prev > 1 {
            out.push_str(&format!("&rpage={prev}"));
        }
        out
    }

    fn url_recent_next(&self) -> String {
        let next = self.recent_page + 1;
        let mut out = self.build_url(self.hours, &self.activity_filter, &self.filter);
        out.push_str(&format!("&rpage={next}"));
        out
    }

    fn url_filter(&self, key: &str, value: &str) -> String {
        let mut f = self.filter.clone();
        match key {
            "page" => f.page = Some(value.to_string()),
            "ref" => f.referrer = Some(value.to_string()),
            "country" => {
                f.country = Some(value.to_string());
                f.region = None;
                f.city = None;
            }
            "browser" => f.browser = Some(value.to_string()),
            "os" => f.os = Some(value.to_string()),
            "device" => f.device = Some(value.to_string()),
            _ => {}
        }
        self.build_url(self.hours, &self.activity_filter, &f)
    }

    fn url_location(&self, country: &str, region: &str, city: &str) -> String {
        let mut f = self.filter.clone();
        f.country = Some(country.to_string());
        f.region = if region.is_empty() {
            None
        } else {
            Some(region.to_string())
        };
        f.city = if city.is_empty() {
            None
        } else {
            Some(city.to_string())
        };
        self.build_url(self.hours, &self.activity_filter, &f)
    }
}

#[derive(Debug, Deserialize)]
pub struct DashboardQuery {
    pub view: Option<String>,
    pub end: Option<i64>,
    pub live: Option<bool>,
    pub site: Option<String>,
    pub hours: Option<i64>,
    pub activity: Option<String>,
    pub rpage: Option<usize>,
    pub page: Option<String>,
    #[serde(rename = "ref")]
    pub ref_host: Option<String>,
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    pub browser: Option<String>,
    pub os: Option<String>,
    pub device: Option<String>,
    pub token: Option<String>,
}

const RECENT_PAGE_SIZE: usize = 20;
const SLICE_PAGE_SIZE: usize = 10;

fn format_delta(current: i64, previous: i64) -> Option<String> {
    if current == previous {
        return Some("0".into());
    }
    if previous < 20 {
        return Some(format!("{:+}", current - previous));
    }
    let pct = (((current - previous) as f64 / previous as f64) * 100.0).round() as i64;
    if pct > 0 {
        Some(format!("+{pct}%"))
    } else {
        Some(format!("{pct}%"))
    }
}

const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;

fn render_login_html(state: &AppState, error_msg: Option<&str>) -> String {
    let has_pw = state.password_store.effective_hash().is_some();
    let has_tok = !state.config.server.admin_token.is_empty();
    let (label, placeholder, copy) = match (has_pw, has_tok) {
        (true, true) => (
            "Password",
            "Enter your password",
            "Sign in with your dashboard password (or paste an admin token).",
        ),
        (true, false) => (
            "Password",
            "Enter your password",
            "Enter your password to view site traffic, AI requests, and agents.",
        ),
        _ => (
            "Admin token",
            "drcho_adm_...",
            "Enter your admin token to view site traffic, AI requests, and agents.",
        ),
    };
    let error_html = match error_msg {
        Some(msg) => format!(r#"<p class="login-error" role="alert">{msg}</p>"#),
        None => String::new(),
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sign in: derecho</title>
  <link rel="icon" href="/favicon.ico" sizes="32x32" />
  <link rel="icon" type="image/svg+xml" href="/assets/favicon.svg" />
  <link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32x32.png" />
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <meta name="theme-color" content="#141619" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-title" content="derecho" />
  <link rel="stylesheet" href="/assets/style.css" />
</head>
<body class="login-page">
  <main class="login-shell">
    <div class="login-brand">
      <span class="wordmark">derecho<span class="wordmark-slash">/</span></span>
    </div>
    <h1>Sign in to analytics</h1>
    <p class="login-copy">{copy}</p>
    {error_html}
    <form method="post" action="/login" class="login-form">
      <label for="credential-input">{label}</label>
      <input id="credential-input" type="password" name="credential" placeholder="{placeholder}" required autofocus autocomplete="current-password" />
      <button type="submit" class="btn-primary">Sign in</button>
    </form>
  </main>
</body>
</html>"##
    )
}

#[derive(Deserialize)]
pub struct LoginForm {
    pub credential: String,
}

fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';').find_map(|pair| {
        let (k, v) = pair.trim().split_once('=')?;
        if k == name && !v.is_empty() {
            Some(v)
        } else {
            None
        }
    })
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
}

pub(crate) fn infer_origin(headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty())
        .unwrap_or("127.0.0.1:8090");
    let bare = host.split(':').next().unwrap_or(host);
    let has_explicit_port = host.contains(':') && !host.ends_with(']');
    let is_ip_or_local = bare.eq_ignore_ascii_case("localhost")
        || bare.starts_with('[')
        || bare.parse::<IpAddr>().is_ok();
    let scheme = if is_https_request(headers) {
        "https"
    } else if is_ip_or_local || has_explicit_port {
        "http"
    } else {
        "https"
    };
    format!("{scheme}://{host}")
}

pub(crate) fn build_session_cookie(state: &AppState, headers: &HeaderMap) -> String {
    let exp = Utc::now().timestamp() + SESSION_TTL_SECS;
    let signed = sign_session_cookie(&state.session_key(), exp);
    let secure = if is_https_request(headers) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "derecho_session={signed}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECS}{secure}"
    )
}

pub async fn handle_login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    if !state.has_dashboard_auth() {
        return Redirect::to("/").into_response();
    }

    let xff_joined: String = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let xff = (!xff_joined.is_empty()).then_some(xff_joined.as_str());
    let xri = headers.get("x-real-ip").and_then(|v| v.to_str().ok());
    let client_ip: IpAddr = extract_client_ip(
        Some(peer.ip()),
        xff,
        xri,
        &state.config.server.trusted_proxies,
    )
    .and_then(|s| s.parse().ok())
    .unwrap_or_else(|| peer.ip());

    static ARGON2_SEM: std::sync::LazyLock<tokio::sync::Semaphore> =
        std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(2));

    if !state.login_limiter.check_and_record_attempt(client_ip) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(render_login_html(
                &state,
                Some("Too many failed sign-in attempts. Wait a few minutes and try again."),
            )),
        )
            .into_response();
    }

    let trimmed_token = form.credential.trim();
    let mut valid = false;

    if !state.config.server.admin_token.is_empty()
        && constant_time_eq(
            trimmed_token.as_bytes(),
            state.config.server.admin_token.as_bytes(),
        )
    {
        valid = true;
    } else if let Some(hash) = state.password_store.effective_hash()
        && !form.credential.is_empty()
    {
        let Ok(_permit) = ARGON2_SEM.try_acquire() else {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Html(render_login_html(
                    &state,
                    Some("Server busy verifying sign-ins. Try again in a moment."),
                )),
            )
                .into_response();
        };
        let pw = form.credential;
        valid = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
            .await
            .unwrap_or(false);
    }

    if valid {
        state.login_limiter.clear(client_ip);
        let cookie = build_session_cookie(&state, &headers);
        return (
            StatusCode::SEE_OTHER,
            [
                (header::SET_COOKIE, cookie),
                (header::LOCATION, "/".to_string()),
            ],
        )
            .into_response();
    }

    (
        StatusCode::UNAUTHORIZED,
        Html(render_login_html(&state, Some("Invalid credentials."))),
    )
        .into_response()
}

pub(crate) fn authorize_dashboard(
    state: &AppState,
    headers: &HeaderMap,
    _query_token: Option<&str>,
) -> bool {
    if !state.has_dashboard_auth() {
        return true;
    }
    let has_tok = !state.config.server.admin_token.is_empty();
    if has_tok {
        if let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            && constant_time_eq(auth.as_bytes(), state.config.server.admin_token.as_bytes())
        {
            return true;
        }
        if cookie_value(headers, "derecho_token").is_some_and(|t| {
            constant_time_eq(t.as_bytes(), state.config.server.admin_token.as_bytes())
        }) {
            return true;
        }
    }
    if let Some(sess) = cookie_value(headers, "derecho_session")
        && verify_session_cookie(&state.session_key(), sess, Utc::now().timestamp())
    {
        return true;
    }
    false
}

#[derive(Deserialize)]
pub struct SetupPasswordQuery {
    pub code: Option<String>,
}

#[derive(Deserialize)]
pub struct SetupPasswordForm {
    pub code: String,
    pub password: String,
    pub confirm: String,
}

fn render_setup_password_html(code: Option<&str>, error_msg: Option<&str>) -> String {
    let error_html = match error_msg {
        Some(msg) => format!(r#"<p class="login-error" role="alert">{msg}</p>"#),
        None => String::new(),
    };
    let body = match code {
        Some(c) => format!(
            r#"<h1>Set dashboard password</h1>
    <p class="login-copy">Choose a password for signing into derecho. This link works once and expires automatically.</p>
    {error_html}
    <form method="post" action="/setup-password" class="login-form">
      <input type="hidden" name="code" value="{c}" />
      <label for="pw-input">New password</label>
      <input id="pw-input" type="password" name="password" placeholder="At least 8 characters" minlength="8" required autofocus autocomplete="new-password" />
      <label for="pw-confirm">Confirm password</label>
      <input id="pw-confirm" type="password" name="confirm" placeholder="Repeat password" minlength="8" required autocomplete="new-password" />
      <button type="submit" class="btn-primary">Save password &amp; sign in</button>
    </form>"#
        ),
        None => format!(
            r#"<h1>Link expired</h1>
    <p class="login-copy">{}</p>
    <a href="/" class="btn-primary" style="display:inline-block;text-align:center;text-decoration:none;">Go to sign in</a>"#,
            error_msg.unwrap_or(
                "This password setup link has expired or was already used. Ask the administrator to generate a new one."
            )
        ),
    };
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Set password: derecho</title>
  <link rel="icon" href="/favicon.ico" sizes="32x32" />
  <link rel="icon" type="image/svg+xml" href="/assets/favicon.svg" />
  <link rel="icon" type="image/png" sizes="32x32" href="/assets/favicon-32x32.png" />
  <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <meta name="theme-color" content="#141619" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-title" content="derecho" />
  <link rel="stylesheet" href="/assets/style.css" />
</head>
<body class="login-page">
  <main class="login-shell">
    <div class="login-brand">
      <span class="wordmark">derecho<span class="wordmark-slash">/</span></span>
    </div>
    {body}
  </main>
</body>
</html>"##
    )
}

pub async fn handle_setup_password_get(
    State(state): State<AppState>,
    Query(q): Query<SetupPasswordQuery>,
) -> Response {
    if state.password_store.is_toml_owned() {
        return (
            StatusCode::CONFLICT,
            Html(render_setup_password_html(
                None,
                Some("Dashboard password is managed in the configuration file and cannot be changed here."),
            )),
        )
            .into_response();
    }
    let code = q.code.as_deref().unwrap_or_default().trim();
    if !state.password_store.peek_setup_code(code) {
        return (
            StatusCode::GONE,
            Html(render_setup_password_html(None, None)),
        )
            .into_response();
    }
    Html(render_setup_password_html(Some(code), None)).into_response()
}

pub async fn handle_setup_password_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SetupPasswordForm>,
) -> Response {
    if state.password_store.is_toml_owned() {
        return (
            StatusCode::CONFLICT,
            Html(render_setup_password_html(
                None,
                Some("Dashboard password is managed in the configuration file and cannot be changed here."),
            )),
        )
            .into_response();
    }
    let code = form.code.trim();
    if !state.password_store.peek_setup_code(code) {
        return (
            StatusCode::GONE,
            Html(render_setup_password_html(None, None)),
        )
            .into_response();
    }
    if form.password.len() < 8 {
        return (
            StatusCode::BAD_REQUEST,
            Html(render_setup_password_html(
                Some(code),
                Some("Password must be at least 8 characters."),
            )),
        )
            .into_response();
    }
    if form.password != form.confirm {
        return (
            StatusCode::BAD_REQUEST,
            Html(render_setup_password_html(
                Some(code),
                Some("Passwords do not match."),
            )),
        )
            .into_response();
    }
    if !state.password_store.consume_setup_code(code) {
        return (
            StatusCode::GONE,
            Html(render_setup_password_html(None, None)),
        )
            .into_response();
    }

    let pw = form.password;
    let hash =
        match tokio::task::spawn_blocking(move || derecho_core::auth::hash_password(&pw)).await {
            Ok(Ok(h)) => h,
            _ => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Html(render_setup_password_html(
                        None,
                        Some("Failed to hash password. Ask the administrator for a new link."),
                    )),
                )
                    .into_response();
            }
        };

    let store = state.store.clone();
    let hash_for_db = hash.clone();
    if !matches!(
        tokio::task::spawn_blocking(move || {
            store.set_kv_setting(derecho_core::auth::KV_ADMIN_PASSWORD_HASH, &hash_for_db)
        })
        .await,
        Ok(Ok(()))
    ) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Html(render_setup_password_html(
                None,
                Some("Failed to save password to database."),
            )),
        )
            .into_response();
    }

    state.password_store.set_db_hash(hash);
    let cookie = build_session_cookie(&state, &headers);
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, "/".to_string()),
        ],
    )
        .into_response()
}

pub async fn handle_logout() -> Response {
    (
        axum::response::AppendHeaders([
            (
                header::SET_COOKIE,
                "derecho_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
            ),
            (
                header::SET_COOKIE,
                "derecho_token=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
            ),
        ]),
        Redirect::to("/"),
    )
        .into_response()
}

fn finish_html_response(
    _state: &AppState,
    _headers: &HeaderMap,
    _query_token: Option<&str>,
    html: String,
) -> Response {
    Html(html).into_response()
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

// Read only collector state for the nav dot, without running the fleet's traffic queries.
fn fleet_attention(state: &AppState, conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let agents = derecho_core::storage::query::query_agents(conn)?;
    let now = Utc::now().timestamp();
    if !agents.is_empty() && derecho_core::botip::dynamic_bot_ip_stats().0 == 0 {
        return Ok(true);
    }
    if agents.iter().any(|a| match Contact::of(a, now) {
        Contact::Edge => false,
        Contact::Reporting => {
            derecho_core::delivery::notice(a.health.as_ref(), a.health_received_ts, now).0
        }
        _ => true,
    }) {
        return Ok(true);
    }
    if state
        .config
        .server
        .expected_agents
        .iter()
        .any(|id| !agents.iter().any(|a| &a.agent_id == id))
    {
        return Ok(true);
    }
    Ok(state.script_probes.read().is_ok_and(|probes| {
        probes
            .iter()
            .any(|(site, p)| p.installed && !p.matched_site && state.catalog.has_site(site))
    }))
}

async fn render_overview(
    state: AppState,
    headers: HeaderMap,
    period: Period,
    explicit: bool,
    fleet: bool,
    query_token: Option<String>,
) -> Response {
    let catalog_sites = state.catalog.sites();
    let sites: Vec<String> = catalog_sites.iter().map(|s| s.id.clone()).collect();
    let domain_map: HashMap<String, String> = catalog_sites
        .iter()
        .map(|s| (s.id.clone(), s.domains.first().cloned().unwrap_or_default()))
        .collect();

    let to_ts = Utc::now().timestamp();
    let hours = period.hours;
    let store = state.store.clone();
    let q_sites = sites.clone();

    let fetched = tokio::task::spawn_blocking(move || {
        let conn = store.read_conn()?;
        // Include the first partial hour only on an entirely new installation.
        let mut initial = period;
        if !explicit && !period.live && !period.custom {
            for site in &q_sites {
                if trends::has_history(&conn, site, period.end - 3600)? {
                    initial = period;
                    break;
                }
                if !initial.live {
                    initial = period.initial(&conn, site, false)?;
                }
            }
        }
        let period = initial;
        let (mut cards, agents) = fleet_at(&conn, &q_sites, period.start(), period.end - 1, to_ts)?;
        let mut comparable = HashSet::new();
        let mut visitors = HashSet::new();
        let mut servers = HashSet::new();
        for c in &mut cards {
            let site = &c.site_id;
            // Shape only the local overview copy. Log-only series put unmatched
            // requests in pageviews, while verified series omit them entirely.
            if !c.overview.has_browser_data() {
                for point in &mut c.timeseries {
                    point.bot_hits += std::mem::take(&mut point.pageviews);
                }
            } else if c.overview.server_only_views > 0 {
                let mut stmt = conn.prepare_cached(
                    "SELECT hour_ts, SUM(server_only_views) FROM stats_hourly
                     WHERE site_id=?1 AND hour_ts BETWEEN ?2 AND ?3 GROUP BY hour_ts",
                )?;
                let mut hours =
                    stmt.query(rusqlite::params![site, period.start(), period.end - 1])?;
                while let Some(hour) = hours.next()? {
                    let ts: i64 = hour.get(0)?;
                    if let Ok(i) = c.timeseries.binary_search_by_key(&ts, |p| p.hour_ts) {
                        c.timeseries[i].bot_hits += hour.get::<_, i64>(1)?;
                    }
                }
            }
            if period.live || !trends::has_history(&conn, site, period.previous_start())? {
                continue;
            }
            if c.overview.has_browser_data() == c.previous.has_browser_data() {
                comparable.insert(site.clone());
                if trends::retained(&conn, site, c.previous.from_ts, c.previous.to_ts)?
                    && trends::retained(&conn, site, c.overview.from_ts, c.overview.to_ts)?
                {
                    visitors.insert(site.clone());
                }
            }
            if c.has_server == trends::server_observed(&conn, &c.previous)? {
                servers.insert(site.clone());
            }
        }
        Ok::<_, derecho_core::storage::StorageError>((
            period, cards, agents, comparable, visitors, servers,
        ))
    })
    .await;

    let (period, raw_cards, raw_agents, comparable, visitors, servers) = match fetched {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let hub_version = env!("CARGO_PKG_VERSION").to_string();

    // Build FleetAgentView list (reported agents + any missing expected_agents)
    let mut seen_agents: HashSet<String> = HashSet::new();
    let mut agents_view: Vec<FleetAgentView> = Vec::new();
    let mut err_count: usize = 0;
    let mut warn_count: usize = 0;

    let mut offline_agents: Vec<String> = Vec::new();
    let mut stale_agents: Vec<String> = Vec::new();
    let mut attention_agents = Vec::new();
    let mut spool_agents: Vec<String> = Vec::new();
    let mut mismatch_agents: Vec<String> = Vec::new();
    let mut missing_agents: Vec<String> = Vec::new();

    for a in &raw_agents {
        seen_agents.insert(a.agent_id.clone());
        let edge = derecho_core::wire::is_edge_agent(&a.agent_id, &a.version);
        let age = (to_ts - a.last_seen_ts).max(0);
        let (status, status_class) = if edge {
            ("edge", "ok")
        } else if age > OFFLINE_SECS {
            offline_agents.push(a.agent_id.clone());
            ("Offline", "err")
        } else if age > STALE_SECS {
            stale_agents.push(a.agent_id.clone());
            ("Overdue", "warn")
        } else {
            ("Reporting", "ok")
        };
        let version_mismatch = !edge && !a.version.is_empty() && a.version != hub_version;
        if version_mismatch {
            mismatch_agents.push(format!("{} (v{})", a.agent_id, a.version));
        }
        if !edge && a.spool_depth > 0 {
            spool_agents.push(format!("{} ({})", a.agent_id, a.spool_depth));
        }
        let (attention, health_note) = if edge {
            (false, String::new())
        } else {
            derecho_core::delivery::notice(a.health.as_ref(), a.health_received_ts, to_ts)
        };
        if attention {
            attention_agents.push(a.agent_id.clone());
        }
        agents_view.push(FleetAgentView {
            attention,
            health_note,
            delivery_ts: a.last_delivery_ts,
            agent_id: a.agent_id.clone(),
            status: status.to_string(),
            status_class: status_class.to_string(),
            version: if a.version.is_empty() {
                "—".to_string()
            } else if edge {
                a.version.clone()
            } else {
                format!("v{}", a.version)
            },
            version_mismatch,
            spool_depth: a.spool_depth,
            last_seen_ts: a.last_seen_ts,
            sites_csv: if a.sites.is_empty() {
                "—".to_string()
            } else {
                a.sites.join(", ")
            },
        });
    }

    for expected in &state.config.server.expected_agents {
        if !seen_agents.contains(expected) {
            missing_agents.push(expected.clone());
            agents_view.push(FleetAgentView {
                agent_id: expected.clone(),
                delivery_ts: None,
                health_note: String::new(),
                attention: false,
                status: "missing".to_string(),
                status_class: "err".to_string(),
                version: "—".to_string(),
                version_mismatch: false,
                spool_depth: 0,
                last_seen_ts: 0,
                sites_csv: "never reported".to_string(),
            });
        }
    }

    // Rollups & per-site cards
    let mut total_pv: i64 = 0;
    let mut prev_pv: i64 = 0;
    let mut total_uv: i64 = 0;
    let mut prev_uv: i64 = 0;
    let mut total_ai_ref: i64 = 0;
    let mut prev_ai_ref: i64 = 0;
    let mut total_ai_crawl: i64 = 0;
    let mut prev_ai_crawl: i64 = 0;
    let mut total_unverified: i64 = 0;
    let mut total_automated: i64 = 0;
    let mut prev_requests: i64 = 0;
    let mut total_live: i64 = 0;
    let mut sites_with_visits: usize = 0;
    let mut sites_with_djs_installed: usize = 0;

    let probe_snapshot = state
        .script_probes
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    let mut log_only_sites: Vec<String> = Vec::new();
    let mut misconfigured_djs_sites: Vec<String> = Vec::new();
    let mut quiet_sites: Vec<String> = Vec::new();
    let mut err_5xx_sites: Vec<String> = Vec::new();

    let mut cards: Vec<SiteRow> = Vec::with_capacity(raw_cards.len());
    for c in raw_cards {
        let has_browser_data = c.overview.has_browser_data();
        // Use recent observations only to distinguish quiet counts from unavailable
        // sources on current presets. Historical ranges keep their own evidence.
        let current = period.end >= to_ts - to_ts.rem_euclid(3600);
        let probe = probe_snapshot.get(&c.site_id);
        let probe_installed = probe.is_some_and(|p| p.installed && p.matched_site);
        if probe.is_some_and(|p| p.installed && !p.matched_site) {
            misconfigured_djs_sites.push(c.site_id.clone());
        }
        let djs_installed = probe_installed || c.recent_sources.browser;
        if djs_installed {
            sites_with_djs_installed += 1;
        }
        let server_requests = c.overview.server_requests();
        let prev_site_requests = c.previous.server_requests();

        total_pv += c.overview.pageviews;
        prev_pv += c.previous.pageviews;
        total_uv += c.overview.unique_visitors;
        prev_uv += c.previous.unique_visitors;
        total_ai_ref += c.overview.ai_referral_views;
        prev_ai_ref += c.previous.ai_referral_views;
        total_ai_crawl += c.overview.ai_crawler_hits;
        prev_ai_crawl += c.previous.ai_crawler_hits;
        total_unverified += c.overview.server_only_views;
        total_automated += c.overview.bot_hits;
        prev_requests += prev_site_requests;
        total_live += c.live_visitors;
        if has_browser_data {
            sites_with_visits += 1;
        }
        if !has_browser_data && server_requests == 0 && c.overview.ai_crawler_hits == 0 {
            quiet_sites.push(c.site_id.clone());
        }

        let label = match (c.recent_sources.browser, c.recent_sources.server) {
            (true, true) => "Hybrid",
            (true, false) => "Browser",
            (false, _) if probe_installed => "d.js detected",
            (false, true) => {
                log_only_sites.push(c.site_id.clone());
                "Logs only"
            }
            (false, false) => "No data",
        };
        let verified_pv = c.overview.hybrid_views + c.overview.js_only_views;
        let match_rate = if verified_pv > 0 && c.has_server {
            format!(
                " ({:.0}% of pageviews)",
                100.0 * c.overview.hybrid_views as f64 / verified_pv as f64
            )
        } else {
            String::new()
        };
        let scope = if label == "d.js detected" {
            "Script detected in HTML. No browser views in the last 30 days."
        } else {
            "Hybrid = Browser script + server logs. Sources observed in the last 30 days."
        };
        let capture_tooltip = format!(
            "{scope} Selected period: {} Hybrid{match_rate}, {} browser-only, {} unverified log",
            c.overview.hybrid_views, c.overview.js_only_views, c.overview.server_only_views
        );

        let (status, agent_last_seen, agent_state) = match contact_summary(&c.agents, to_ts) {
            Some((Contact::Offline, ts)) => ("Offline", Some(ts), "offline"),
            Some((Contact::Stale, ts)) => ("Overdue", Some(ts), "offline"),
            Some((Contact::Queued, ts)) => ("Queued", Some(ts), "queued"),
            Some((Contact::Edge, ts)) => (label, Some(ts), "unknown"),
            Some((Contact::Reporting, ts)) => (label, Some(ts), "healthy"),
            None => (label, None, "unknown"),
        };
        let has_5xx_spike =
            derecho_core::storage::query::is_5xx_spike(c.errors_5xx_24h, c.total_hits_24h);
        if has_5xx_spike {
            err_5xx_sites.push(format!("{} ({} 5xx)", c.site_id, c.errors_5xx_24h));
        }

        let timeseries_json = serde_json::to_string(&c.timeseries).unwrap_or_else(|_| "[]".into());

        let has_prior = comparable.contains(&c.site_id);
        let delta = |a, b| {
            if has_prior { format_delta(a, b) } else { None }
        };
        let server_delta = |a, b| {
            if servers.contains(&c.site_id) {
                format_delta(a, b)
            } else {
                None
            }
        };
        let visitor_change = delta(c.overview.unique_visitors, c.previous.unique_visitors)
            .filter(|_| visitors.contains(&c.site_id));
        cards.push(SiteRow {
            primary_domain: domain_map.get(&c.site_id).cloned().unwrap_or_default(),
            has_browser_data: has_browser_data || (current && c.recent_sources.browser),
            pv_delta: delta(c.overview.pageviews, c.previous.pageviews),
            req_delta: server_delta(server_requests, prev_site_requests),
            site_id: c.site_id.clone(),
            pageviews: c.overview.pageviews,
            unique_visitors: c.overview.unique_visitors,
            ai_referrals: c.overview.ai_referral_views,
            ai_crawlers: c.overview.ai_crawler_hits,
            ai_change: server_delta(c.overview.ai_crawler_hits, c.previous.ai_crawler_hits),
            visitor_change,
            has_server: c.has_server || (current && c.recent_sources.server),
            server_requests,

            automated_requests: c.overview.bot_hits,
            live_visitors: c.live_visitors,
            mode: label.to_owned(),
            status: status.to_owned(),
            capture_tooltip,
            agent_last_seen,
            agent_state,
            timeseries_json,
        });
    }

    cards.sort_by(|a, b| {
        b.pageviews
            .cmp(&a.pageviews)
            .then_with(|| b.server_requests.cmp(&a.server_requests))
            .then_with(|| b.ai_crawlers.cmp(&a.ai_crawlers))
            .then_with(|| a.site_id.cmp(&b.site_id))
    });

    // Build doctor-style live fleet diagnostics
    let mut checks: Vec<HealthCheckItem> = Vec::new();

    // 1. Agent heartbeats & expected agents (surface all anomalies without masking)
    let mut agent_issues: Vec<String> = Vec::new();
    if !missing_agents.is_empty() {
        agent_issues.push(format!("missing: {}", missing_agents.join(", ")));
    }
    if !offline_agents.is_empty() {
        agent_issues.push(format!("offline (>1h): {}", offline_agents.join(", ")));
    }
    if !stale_agents.is_empty() {
        agent_issues.push(format!("overdue (>10m): {}", stale_agents.join(", ")));
    }
    if !attention_agents.is_empty() {
        agent_issues.push(format!("check collection: {}", attention_agents.join(", ")));
    }
    if !spool_agents.is_empty() {
        agent_issues.push(format!("queued: {}", spool_agents.join(", ")));
    }
    if !mismatch_agents.is_empty() {
        agent_issues.push(format!("version mismatch: {}", mismatch_agents.join(", ")));
    }

    if !missing_agents.is_empty() || !offline_agents.is_empty() {
        err_count += 1;
        checks.push(HealthCheckItem {
            level: "err".into(),
            label: "Agent reporting".into(),
            detail: agent_issues.join(" · "),
        });
    } else if !agent_issues.is_empty() {
        warn_count += 1;
        checks.push(HealthCheckItem {
            level: "warn".into(),
            label: "Agent reporting".into(),
            detail: agent_issues.join(" · "),
        });
    } else if agents_view.is_empty() {
        checks.push(HealthCheckItem {
            level: "ok".into(),
            label: "Agent reporting".into(),
            detail: "Standalone / browser-beacon mode (no remote log agents)".into(),
        });
    } else {
        checks.push(HealthCheckItem {
            level: "ok".into(),
            label: "Agent reporting".into(),
            detail: {
                let edges = raw_agents
                    .iter()
                    .filter(|a| derecho_core::wire::is_edge_agent(&a.agent_id, &a.version))
                    .count();
                format!(
                    "Reporting agents · {} · 0 queued · Edge collectors · {edges}",
                    raw_agents.len() - edges
                )
            },
        });
    }

    // 2. GeoIP + ASN enrichment & AI crawler IP feeds
    let (geo_loaded, has_asn, geo_ver) = state.geo.status();
    let ver_str = geo_ver.map(|v| format!(" ({v})")).unwrap_or_default();
    let (ai_feeds, ai_cidrs, _ai_ts) = derecho_core::botip::dynamic_bot_ip_stats();
    let ai_suffix = if ai_feeds > 0 {
        format!(" · AI crawler IP ranges: {ai_cidrs} CIDRs ({ai_feeds} live feeds)")
    } else {
        " · AI crawler IP ranges: built-in fallback".to_string()
    };
    match (geo_loaded, has_asn) {
        (true, true) => checks.push(HealthCheckItem {
            level: "ok".into(),
            label: "GeoIP & ASN".into(),
            detail: format!("City GeoIP + ASN filter active{ver_str}{ai_suffix}"),
        }),
        (true, false) => {
            warn_count += 1;
            checks.push(HealthCheckItem {
                level: "warn".into(),
                label: "GeoIP & ASN".into(),
                detail: format!(
                    "GeoIP loaded{ver_str}, but ASN database not loaded (cloud datacenter filter inactive){ai_suffix}"
                ),
            });
        }
        (false, _) => {
            warn_count += 1;
            checks.push(HealthCheckItem {
                level: "warn".into(),
                label: "GeoIP & ASN".into(),
                detail: format!("No GeoIP database configured on hub{ai_suffix}"),
            });
        }
    }

    // 3. Capture coverage (d.js HTML probe + activity)
    if sites.is_empty() {
        warn_count += 1;
        checks.push(HealthCheckItem {
            level: "warn".into(),
            label: "Site coverage".into(),
            detail: "No sites configured on this hub".into(),
        });
    } else if !misconfigured_djs_sites.is_empty() {
        warn_count += 1;
        checks.push(HealthCheckItem {
            level: "warn".into(),
            label: "Site coverage".into(),
            detail: format!(
                "{sites_with_djs_installed}/{} sites · d.js detected or browser data in the last 30 days · data-site mismatch: {}",
                sites.len(),
                misconfigured_djs_sites.join(", ")
            ),
        });
    } else if !log_only_sites.is_empty() || !quiet_sites.is_empty() {
        let mut parts = vec![format!(
            "{sites_with_djs_installed}/{} sites · d.js detected or browser data in the last 30 days",
            sites.len()
        )];
        if !log_only_sites.is_empty() {
            parts.push(format!("log-only: {}", log_only_sites.join(", ")));
        }
        if !quiet_sites.is_empty() {
            parts.push(format!(
                "no data in selected period: {}",
                quiet_sites.join(", ")
            ));
        }
        checks.push(HealthCheckItem {
            level: "ok".into(),
            label: "Site coverage".into(),
            detail: parts.join(" · "),
        });
    } else {
        checks.push(HealthCheckItem {
            level: "ok".into(),
            label: "Site coverage".into(),
            detail: format!("{sites_with_djs_installed}/{} sites · d.js detected or browser data in the last 30 days", sites.len()),
        });
    }

    // 4. 5xx errors in last 24h
    if !err_5xx_sites.is_empty() {
        warn_count += 1;
        checks.push(HealthCheckItem {
            level: "warn".into(),
            label: "Server errors (24h)".into(),
            detail: format!("Elevated 5xx rate on {}", err_5xx_sites.join(", ")),
        });
    } else {
        checks.push(HealthCheckItem {
            level: "ok".into(),
            label: "Server errors (24h)".into(),
            detail: "No elevated 5xx error spikes across sites".into(),
        });
    }

    // 5. Storage & retention
    let db_size = std::fs::metadata(&state.config.server.db_path)
        .map(|m| format_bytes_human(m.len()))
        .unwrap_or_else(|_| "in-memory".into());
    checks.push(HealthCheckItem {
        level: "ok".into(),
        label: "Storage".into(),
        detail: match state.config.server.retention_days {
            0 => format!("SQLite {db_size} · Event pruning disabled"),
            days => format!("SQLite {db_size} · {days}d event retention"),
        },
    });

    if ai_feeds == 0 && !agents_view.is_empty() {
        warn_count += 1;
        checks.push(HealthCheckItem {
            level: "warn".into(),
            label: "AI crawler IP ranges".into(),
            detail: "No fresh provider ranges available".into(),
        });
    }
    let (overall_status_class, overall_status_label) = if err_count > 0 {
        (
            "err".to_string(),
            if err_count == 1 {
                "1 issue".to_string()
            } else {
                format!("{err_count} issues")
            },
        )
    } else if warn_count > 0 {
        (
            "warn".to_string(),
            if warn_count == 1 {
                "1 notice".to_string()
            } else {
                format!("{warn_count} notices")
            },
        )
    } else {
        ("ok".to_string(), "All systems healthy".to_string())
    };

    let has_auth = state.has_dashboard_auth();
    let total_sites = sites.len();
    let total_requests = total_unverified + total_automated;
    let attention = (ai_feeds == 0 && !agents_view.is_empty())
        || err_count > 0
        || !attention_agents.is_empty()
        || !spool_agents.is_empty()
        || !stale_agents.is_empty()
        || !misconfigured_djs_sites.is_empty();
    let browser_seen = cards.iter().any(|c| c.has_browser_data);
    let server_seen = cards.iter().any(|c| c.has_server);
    let all = browser_seen && comparable.len() == sites.len() && !sites.is_empty();
    let fleet_delta = |a, b| {
        if all && a != b {
            format_delta(a, b)
        } else {
            None
        }
    };
    let server_delta = |a, b| {
        if a != b && server_seen && servers.len() == total_sites && total_sites > 0 {
            format_delta(a, b)
        } else {
            None
        }
    };
    let tmpl = OverviewTemplate {
        fleet,
        period,
        attention,
        sites,
        hours,
        has_auth,
        hub_version,
        total_live,
        sites_with_js: sites_with_visits,
        total_sites,
        server_seen,
        browser_seen,
        total_pv,
        pv_delta: fleet_delta(total_pv, prev_pv),
        total_uv,
        uv_delta: fleet_delta(total_uv, prev_uv).filter(|_| visitors.len() == total_sites),
        total_ai_ref,
        ai_ref_delta: fleet_delta(total_ai_ref, prev_ai_ref),
        total_ai_crawl,
        ai_crawl_delta: server_delta(total_ai_crawl, prev_ai_crawl),
        total_requests,
        total_unverified,
        total_automated,
        req_delta: server_delta(total_requests, prev_requests),
        cards,
        agents: agents_view,
        checks,
        overall_status_class,
        overall_status_label,
    };

    match tmpl.render() {
        Ok(html) => finish_html_response(&state, &headers, query_token.as_deref(), html),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn handle_dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DashboardQuery>,
) -> Response {
    if !authorize_dashboard(&state, &headers, q.token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_html(&state, None)),
        )
            .into_response();
    }

    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 365);

    let period = Period::new(
        Utc::now().timestamp(),
        hours,
        q.end,
        q.live.unwrap_or(false),
    );
    // Cross-property overview when no site is selected or site=all
    let requested_site = q.site.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if requested_site.is_none() || requested_site == Some("all") {
        return render_overview(
            state,
            headers,
            period,
            q.end.is_some() || q.live.is_some(),
            q.view.as_deref() == Some("fleet"),
            q.token,
        )
        .await;
    }

    let sites = state.catalog.site_ids();
    let site_id = q
        .site
        .filter(|s| state.catalog.has_site(s))
        .unwrap_or_else(|| {
            sites
                .first()
                .cloned()
                .unwrap_or_else(|| "default".to_string())
        });
    let explicit_activity = q.activity.as_deref().map(|a| match a {
        "all" => "all".to_string(),
        "requests" | "bots" => "requests".to_string(),
        _ => "visits".to_string(),
    });
    let recent_page = q.rpage.unwrap_or(1).clamp(1, 500);

    let filter = ReportFilter {
        page: q.page.filter(|s| !s.trim().is_empty()),
        referrer: q.ref_host.filter(|s| !s.trim().is_empty()),
        country: q.country.filter(|s| !s.trim().is_empty()),
        region: q.region.filter(|s| !s.trim().is_empty()),
        city: q.city.filter(|s| !s.trim().is_empty()),
        browser: q.browser.filter(|s| !s.trim().is_empty()),
        os: q.os.filter(|s| !s.trim().is_empty()),
        device: q.device.filter(|s| !s.trim().is_empty()),
        ..ReportFilter::default()
    };
    let mut active_filters: Vec<(String, String)> = Vec::new();
    if let Some(ref p) = filter.page {
        active_filters.push(("page".into(), p.clone()));
    }
    if let Some(ref r) = filter.referrer {
        active_filters.push(("referrer".into(), r.clone()));
    }
    if let Some(ref c) = filter.country {
        active_filters.push(("country".into(), c.clone()));
    }
    if let Some(ref r) = filter.region {
        active_filters.push(("region".into(), r.clone()));
    }
    if let Some(ref c) = filter.city {
        active_filters.push(("city".into(), c.clone()));
    }
    if let Some(ref b) = filter.browser {
        active_filters.push(("browser".into(), b.clone()));
    }
    if let Some(ref o) = filter.os {
        active_filters.push(("os".into(), o.clone()));
    }
    if let Some(ref d) = filter.device {
        active_filters.push(("device".into(), d.clone()));
    }

    let site_goals = state
        .catalog
        .site_by_id(&site_id)
        .map(|s| s.goals)
        .unwrap_or_default();
    let toml_funnels: Vec<FunnelConfig> = state
        .config
        .sites
        .iter()
        .find(|s| s.id == site_id)
        .map(|s| {
            s.funnels
                .iter()
                .filter_map(|f| f.to_query_config())
                .collect()
        })
        .unwrap_or_default();
    let store = state.store.clone();
    let nav_state = state.clone();
    let q_site = site_id.clone();
    let q_explicit_activity = explicit_activity.clone();
    let q_filter = filter.clone();
    let fetched = tokio::task::spawn_blocking(move || {
        let conn = store.read_conn()?;
        let period = period.initial(&conn, &q_site, q.end.is_some() || q.live.is_some())?;
        let from_ts = period.start();
        let to_ts = period.end - 1;
        let has_js = browser_data_in_hours(&conn, &q_site, from_ts, to_ts)?;
        let is_log_only = !has_js;
        let mut effective_filter = q_filter;
        effective_filter.verified_only = !is_log_only;
        let report = query_calendar_report_with_funnels(
            &conn,
            &q_site,
            from_ts,
            to_ts,
            20,
            &effective_filter,
            &site_goals,
            &toml_funnels,
        )?;
        let history = history(&conn, &report, &effective_filter, period, &site_goals)?;
        let activity_filter = q_explicit_activity.unwrap_or_else(|| {
            if is_log_only {
                "requests".to_string()
            } else {
                "visits".to_string()
            }
        });
        let kind_param = match activity_filter.as_str() {
            "all" => None,
            other => Some(other),
        };
        let offset = (recent_page - 1) * RECENT_PAGE_SIZE;
        let mut recent = recent_in_window(
            &conn,
            &q_site,
            kind_param,
            RECENT_PAGE_SIZE + 1,
            offset,
            from_ts..=to_ts,
            &effective_filter,
        )?;
        let has_next = recent.len() > RECENT_PAGE_SIZE;
        recent.truncate(RECENT_PAGE_SIZE);
        Ok::<_, derecho_core::storage::StorageError>((
            fleet_attention(&nav_state, &conn)?,
            period,
            history,
            report,
            recent,
            has_next,
            is_log_only,
            activity_filter,
        ))
    })
    .await;

    let (
        attention,
        period,
        history,
        report,
        recent_events,
        recent_has_next,
        is_log_only,
        activity_filter,
    ) = match fetched {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(e)) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
        }
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let server_requests = report.overview.server_requests();
    let unverified_requests = report.overview.server_only_views;
    let automated_requests = report.overview.bot_hits;
    let (pv_delta, uv_delta, ai_ref_delta, ai_crawl_delta, req_delta) =
        match history.previous.as_ref().map(|p| &p.overview) {
            Some(prev) => (
                format_delta(report.overview.pageviews, prev.pageviews),
                format_delta(report.overview.unique_visitors, prev.unique_visitors),
                format_delta(report.overview.ai_referral_views, prev.ai_referral_views),
                format_delta(report.overview.ai_crawler_hits, prev.ai_crawler_hits),
                format_delta(server_requests, prev.server_requests()),
            ),
            None => (None, None, None, None, None),
        };

    let (pv_delta, uv_delta, ai_ref_delta) = if history.same_sources {
        (
            pv_delta,
            uv_delta.filter(|_| history.prior_raw),
            ai_ref_delta,
        )
    } else {
        (None, None, None)
    };
    let server_pair = report.readership.has_server
        && history
            .previous
            .as_ref()
            .is_some_and(|p| p.readership.has_server);
    let ai_crawl_delta = ai_crawl_delta.filter(|_| server_pair);
    let req_delta = req_delta.filter(|_| server_pair);
    let has_auth = state.has_dashboard_auth();

    let is_zero_data = !history.established
        && active_filters.is_empty()
        && report.overview.pageviews == 0
        && server_requests == 0
        && report.overview.ai_crawler_hits == 0
        && report.overview.ai_referral_views == 0
        && !report.readership.has_server;
    let tracking_snippet =
        format!("<script defer src=\"/_d.js\" data-site=\"{site_id}\"></script>");

    let tmpl = DashboardTemplate {
        attention,
        period,
        history,

        site_id,
        sites,
        hours,
        is_log_only,
        activity_filter,
        recent_page,
        recent_has_next,
        filter,
        active_filters,
        pv_delta,
        uv_delta,
        ai_ref_delta,
        ai_crawl_delta,
        server_requests,
        unverified_requests,
        automated_requests,
        req_delta,
        has_auth,
        is_zero_data,
        tracking_snippet,
        report,
        recent_events,
        now: Utc::now().timestamp(),
    };

    match tmpl.render() {
        Ok(html) => finish_html_response(&state, &headers, q.token.as_deref(), html),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

fn serve_embedded_asset(path: &str) -> Response {
    match Assets::get(path) {
        Some(file) => {
            let mime = if path.ends_with(".webmanifest") {
                "application/manifest+json".to_string()
            } else {
                mime_guess::from_path(path)
                    .first_or_octet_stream()
                    .as_ref()
                    .to_string()
            };
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime),
                    (header::CACHE_CONTROL, "public, max-age=3600".to_string()),
                ],
                file.data.into_owned(),
            )
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub async fn handle_asset(Path(path): Path<String>) -> Response {
    serve_embedded_asset(&path)
}

pub async fn handle_favicon_ico() -> Response {
    serve_embedded_asset("favicon.ico")
}

pub async fn handle_apple_touch_icon() -> Response {
    serve_embedded_asset("apple-touch-icon.png")
}

pub async fn handle_manifest() -> Response {
    serve_embedded_asset("manifest.webmanifest")
}

#[derive(Debug, Deserialize)]
pub struct SettingsQuery {
    pub site: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug, Clone)]
struct SettingsWebhookView {
    db_id: Option<i64>,
    source: String,
    masked_url: String,
    format_label: String,
    events_csv: String,
    sites_csv: String,
    signing_label: String,
}

#[derive(Debug, Clone)]
struct SettingsGoalView {
    name: String,
    rule: String,
    is_db: bool,
}

#[derive(Debug, Clone)]
struct SettingsSiteView {
    primary_domain: String,
    site_id: String,
    source: String,
    is_db: bool,
    domains_csv: String,
    probe_label: String,
    goals: Vec<SettingsGoalView>,
    first_party_snippet: String,
    hub_snippet: String,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    selected_site: Option<String>,
    has_auth: bool,
    auth_summary: String,
    password_toml_owned: bool,
    hub_version: String,
    mode_label: String,
    agent_token_count: usize,
    retention_days: u32,
    dedup_window_secs: i64,
    trusted_proxies_summary: String,
    geoip_summary: String,
    auto_update_geoip: bool,
    ai_ranges_summary: String,
    db_path: String,
    hub_origin: String,
    webhooks: Vec<SettingsWebhookView>,
    site_items: Vec<SettingsSiteView>,
}

pub(crate) fn mask_webhook_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("webhook");
            let segs: Vec<&str> = u.path().split('/').filter(|s| !s.is_empty()).collect();
            if segs.len() >= 3 && (host == "discord.com" || host.ends_with(".discord.com")) {
                format!("{host}/{}/{}/••••", segs[0], segs[1])
            } else if segs.is_empty() {
                host.to_string()
            } else if segs.len() == 1 {
                format!("{host}/••••")
            } else {
                format!("{host}/{}/••••", segs[0])
            }
        }
        Err(_) => "configured webhook".to_string(),
    }
}

pub async fn handle_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SettingsQuery>,
) -> Response {
    if !authorize_dashboard(&state, &headers, q.token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_html(&state, None)),
        )
            .into_response();
    }

    let hub_origin = infer_origin(&headers);

    let catalog_sites = state.catalog.sites();
    let selected_site = q
        .site
        .filter(|id| catalog_sites.iter().any(|site| site.id == *id))
        .or_else(|| catalog_sites.first().map(|site| site.id.clone()));
    let has_auth = state.has_dashboard_auth();
    let mode_label = match state.config.mode {
        derecho_core::config::Mode::Standalone => "standalone",
        derecho_core::config::Mode::Server => "server",
        derecho_core::config::Mode::Agent => "agent",
    }
    .to_string();

    let trusted_proxies_summary = if state.config.server.trusted_proxies.is_empty() {
        "loopback only".to_string()
    } else {
        state.config.server.trusted_proxies.join(", ")
    };

    let (geo_loaded, has_asn, geo_ver) = state.geo.status();
    let geoip_summary = match (geo_loaded, has_asn) {
        (true, true) => match geo_ver {
            Some(v) => format!("City + ASN active ({v})"),
            None => "City + ASN active".to_string(),
        },
        (true, false) => match geo_ver {
            Some(v) => format!("City active, no ASN ({v})"),
            None => "City active (no ASN)".to_string(),
        },
        (false, _) => "Not configured".to_string(),
    };

    let (ai_feeds, ai_cidrs, _ai_ts) = derecho_core::botip::dynamic_bot_ip_stats();
    let ai_ranges_summary = if ai_feeds > 0 {
        format!("{ai_cidrs} CIDRs ({ai_feeds} live feeds)")
    } else {
        "Compiled fallback ranges".to_string()
    };

    let webhooks = state
        .catalog
        .webhooks()
        .into_iter()
        .map(|wh| {
            let is_discord = wh.url.contains("discord.com/api/webhooks/")
                || wh.url.contains("discordapp.com/api/webhooks/");
            let events_csv = if wh.events.is_empty() {
                "none".to_string()
            } else if wh.events.iter().any(|e| e == "*") {
                "all".to_string()
            } else {
                wh.events.join(", ")
            };
            let sites_csv = if wh.sites.is_empty() {
                "all sites".to_string()
            } else {
                wh.sites.join(", ")
            };
            let signing_label = if is_discord {
                "Discord token".to_string()
            } else if wh.has_secret {
                "HMAC-SHA256".to_string()
            } else {
                "Unsigned".to_string()
            };
            SettingsWebhookView {
                db_id: wh.id,
                source: match wh.source {
                    derecho_core::catalog::ConfigSource::Toml => "toml",
                    derecho_core::catalog::ConfigSource::Db => "db",
                }
                .to_string(),
                masked_url: mask_webhook_url(&wh.url),
                format_label: if is_discord { "Discord" } else { "JSON" }.to_string(),
                events_csv,
                sites_csv,
                signing_label,
            }
        })
        .collect();

    let probes = state
        .script_probes
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();

    let site_items = catalog_sites
        .into_iter()
        .map(|site| {
            let probe_label = match probes.get(&site.id) {
                Some(p) if p.installed && p.matched_site => "d.js detected".to_string(),
                Some(p) if p.installed => "data-site mismatch".to_string(),
                Some(p) if p.error.is_some() => "Check failed".to_string(),
                Some(_) => "d.js not detected".to_string(),
                None => "Not checked".to_string(),
            };
            let goals = site
                .goals
                .iter()
                .map(|g| {
                    let rule = match (&g.event, &g.path) {
                        (Some(ev), _) => format!("event = \"{ev}\""),
                        (None, Some(pp)) => format!("path = \"{pp}\""),
                        (None, None) => "unconfigured".to_string(),
                    };
                    SettingsGoalView {
                        name: g.name.clone(),
                        rule,
                        is_db: g.source == derecho_core::catalog::ConfigSource::Db,
                    }
                })
                .collect();
            let first_party_snippet = format!(
                "<script defer src=\"/_d.js\" data-site=\"{}\"></script>",
                site.id
            );
            let hub_snippet = format!(
                "<script defer src=\"{hub_origin}/d.js\" data-site=\"{}\"></script>",
                site.id
            );
            let is_db = site.source == derecho_core::catalog::ConfigSource::Db;
            SettingsSiteView {
                primary_domain: site.domains.first().cloned().unwrap_or_default(),
                site_id: site.id.clone(),
                source: if is_db { "db" } else { "toml" }.to_string(),
                is_db,
                domains_csv: if site.domains.is_empty() {
                    "—".to_string()
                } else {
                    site.domains.join(", ")
                },
                probe_label,
                goals,
                first_party_snippet,
                hub_snippet,
            }
        })
        .collect();

    let password_toml_owned = state.password_store.is_toml_owned();
    let has_pw = state.password_store.effective_hash().is_some();
    let has_tok = !state.config.server.admin_token.is_empty();
    let auth_summary = match (has_pw, password_toml_owned, has_tok) {
        (true, true, true) => "Password (TOML) + Admin token".to_string(),
        (true, true, false) => "Password (TOML)".to_string(),
        (true, false, true) => "Password (DB) + Admin token".to_string(),
        (true, false, false) => "Password (DB)".to_string(),
        (false, _, true) => "Admin token enabled".to_string(),
        (false, _, false) => "Open (no auth)".to_string(),
    };

    let tmpl = SettingsTemplate {
        selected_site,
        has_auth,
        auth_summary,
        password_toml_owned,
        hub_version: env!("CARGO_PKG_VERSION").to_string(),
        mode_label,
        agent_token_count: state.config.server.agent_tokens.len(),
        retention_days: state.config.server.retention_days,
        dedup_window_secs: state.config.server.dedup_window_secs,
        trusted_proxies_summary,
        geoip_summary,
        auto_update_geoip: state.config.server.auto_update_geoip,
        ai_ranges_summary,
        db_path: state.config.server.db_path.display().to_string(),
        hub_origin,
        webhooks,
        site_items,
    };

    match tmpl.render() {
        Ok(html) => finish_html_response(&state, &headers, q.token.as_deref(), html),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

fn url_encode_param(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

#[derive(Debug, Deserialize)]
pub struct SliceQuery {
    pub end: Option<i64>,
    pub live: Option<bool>,
    pub hours: Option<i64>,
    pub rpage: Option<usize>,
    pub token: Option<String>,
}

struct SliceKpi {
    label: String,
    value: String,
    val_class: String,
    sub: String,
    delta: Option<String>,
    tooltip: String,
}

impl SliceKpi {
    fn unavailable(&mut self, reason: &str) {
        self.value = "—".into();
        self.sub = reason.into();
        self.delta = None;
        self.val_class = "muted".into();
    }
    fn require(mut self, available: bool, reason: &str) -> Self {
        if !available {
            self.unavailable(reason);
        }
        self
    }
}

struct SliceRow {
    previous: Option<i64>,
    label: String,
    extra: String,
    value: String,
    href: Option<String>,
}

struct SliceTable {
    title: String,
    col_label: String,
    col_extra: String,
    col_val: String,
    mono: bool,
    empty_msg: String,
    rows: Vec<SliceRow>,
}

#[derive(Template)]
#[template(path = "slice.html")]
struct SliceTemplate {
    attention: bool,
    chart: String,
    metric: String,
    period: Period,
    site_id: String,
    sites: Vec<String>,
    hours: i64,
    has_auth: bool,
    slice_slug: String,
    slice_title: String,
    kpis: Vec<SliceKpi>,
    chart_heading: String,
    chart_label: String,
    empty_reason: String,
    expired: bool,
    show_recent: bool,
    tables: Vec<SliceTable>,
    recent_events: Vec<RecentEvent>,
    recent_page: usize,
    recent_has_next: bool,
}

impl SliceTemplate {
    fn has_comparison(&self) -> bool {
        self.kpis.iter().any(|k| k.delta.is_some())
    }
    fn url_hours(&self, hours: i64) -> String {
        format!(
            "/sites/{}/{}?hours={hours}&live=false",
            self.site_id, self.slice_slug
        )
    }

    fn url_slice(&self, slug: &str) -> String {
        format!(
            "/sites/{}/{}?hours={}{}",
            self.site_id,
            slug,
            self.hours,
            self.period.suffix()
        )
    }

    fn url_recent_prev(&self) -> String {
        let prev = self.recent_page.saturating_sub(1).max(1);
        format!(
            "/sites/{}/{}?hours={}{}&rpage={prev}#recent",
            self.site_id,
            self.slice_slug,
            self.hours,
            self.period.suffix()
        )
    }

    fn url_recent_next(&self) -> String {
        let next = self.recent_page + 1;
        format!(
            "/sites/{}/{}?hours={}{}&rpage={next}#recent",
            self.site_id,
            self.slice_slug,
            self.hours,
            self.period.suffix()
        )
    }
}

pub async fn handle_slice(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((site_id, slice)): Path<(String, String)>,
    Query(q): Query<SliceQuery>,
) -> Response {
    if !authorize_dashboard(&state, &headers, q.token.as_deref()) {
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_html(&state, None)),
        )
            .into_response();
    }

    if !state.catalog.has_site(&site_id) {
        return (StatusCode::NOT_FOUND, "Unknown site").into_response();
    }

    let slice_slug = match slice.as_str() {
        "pageviews" | "visitors" | "ai-referrals" | "ai-crawlers" | "requests" => slice,
        _ => return (StatusCode::NOT_FOUND, "Unknown slice").into_response(),
    };

    let hours = q.hours.unwrap_or(24).clamp(1, 24 * 365);
    let recent_page = q.rpage.unwrap_or(1).clamp(1, 500);

    let period = Period::new(
        Utc::now().timestamp(),
        hours,
        q.end,
        q.live.unwrap_or(false),
    );

    let site_goals = state
        .catalog
        .site_by_id(&site_id)
        .map(|s| s.goals)
        .unwrap_or_default();

    let store = state.store.clone();
    let q_site = site_id.clone();
    let nav_state = state.clone();
    let q_slug = slice_slug.clone();
    let fetched = tokio::task::spawn_blocking(move || {
        let conn = store.read_conn()?;
        let period = period.initial(&conn, &q_site, q.end.is_some() || q.live.is_some())?;
        let from_ts = period.start();
        let to_ts = period.end - 1;
        let has_js = browser_data_in_hours(&conn, &q_site, from_ts, to_ts)?;
        let is_log_only = !has_js;
        let filter = ReportFilter {
            verified_only: !is_log_only,
            ..Default::default()
        };
        let report =
            query_calendar_report(&conn, &q_site, from_ts, to_ts, 25, &filter, &site_goals)?;
        let history = history(&conn, &report, &filter, period, &site_goals)?;
        let slice_from = report.overview.from_ts;
        let slice_to = report.overview.to_ts;
        let ai_ref_slice = if q_slug == "ai-referrals" && !is_log_only {
            query_ai_referrals_slice(&conn, &q_site, slice_from, slice_to, 25, !is_log_only)?
        } else {
            Default::default()
        };
        let ai_crawl_slice = if q_slug == "ai-crawlers" {
            query_ai_crawlers_slice(&conn, &q_site, slice_from, slice_to, 25)?
        } else {
            Default::default()
        };
        let req_slice = if q_slug == "requests" {
            query_requests_slice(&conn, &q_site, slice_from, slice_to, 25)?
        } else {
            Default::default()
        };

        let kind_param = match q_slug.as_str() {
            "pageviews" | "visitors" => {
                if is_log_only {
                    Some("requests")
                } else {
                    Some("visits")
                }
            }
            "ai-referrals" => Some("ai_referral"),
            "ai-crawlers" => Some("ai_crawler"),
            "requests" => Some("requests_non_ai"),
            _ => None,
        };
        let offset = (recent_page - 1) * SLICE_PAGE_SIZE;
        let mut recent = if q_slug == "ai-referrals" && is_log_only {
            Vec::new()
        } else {
            recent_in_window(
                &conn,
                &q_site,
                kind_param,
                SLICE_PAGE_SIZE + 1,
                offset,
                from_ts..=to_ts,
                &filter,
            )?
        };
        let has_next = recent.len() > SLICE_PAGE_SIZE;
        recent.truncate(SLICE_PAGE_SIZE);

        Ok::<_, derecho_core::storage::StorageError>((
            fleet_attention(&nav_state, &conn)?,
            period,
            history,
            report,
            is_log_only,
            ai_ref_slice,
            ai_crawl_slice,
            req_slice,
            recent,
            has_next,
        ))
    })
    .await;

    let (
        attention,
        period,
        history,
        report,
        is_log_only,
        ai_ref_slice,
        ai_crawl_slice,
        req_slice,
        recent_events,
        recent_has_next,
    ) = match fetched {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let prev = history
        .previous
        .as_ref()
        .filter(|p| match slice_slug.as_str() {
            "ai-crawlers" | "requests" => p.readership.has_server && report.readership.has_server,
            "visitors" => history.same_sources && history.prior_raw,
            _ => history.same_sources,
        })
        .map(|p| &p.overview);
    let expired = !history.raw;
    let sample_note = history::session_note(is_log_only, history.raw, report.sessions.visits);
    let (slice_title, mut kpis, chart_heading, chart_label, mut tables) = match slice_slug.as_str()
    {
        "pageviews" => {
            let verified_pv = report.overview.hybrid_views + report.overview.js_only_views;
            let match_pct = if verified_pv > 0 {
                ((report.overview.hybrid_views as f64 / verified_pv as f64) * 100.0).round() as i64
            } else {
                0
            };
            let kpis = vec![
                SliceKpi {
                    label: "Pageviews".into(),
                    value: if is_log_only {
                        "—".into()
                    } else {
                        report.overview.pageviews.to_string()
                    },
                    val_class: if is_log_only { "muted" } else { "human" }.into(),
                    sub: if is_log_only {
                        "Requires browser data".into()
                    } else {
                        if history.raw && report.sessions.visits > 0 {
                            format!(
                                "{} views per visit",
                                report.sessions.format_pages_per_visit()
                            )
                        } else if !history.raw {
                            "Details expired".into()
                        } else {
                            "—".into()
                        }
                    },
                    delta: if is_log_only {
                        None
                    } else {
                        prev.and_then(|p| format_delta(report.overview.pageviews, p.pageviews))
                    },
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Hybrid".into(),
                    value: report.overview.hybrid_views.to_string(),
                    val_class: String::new(),
                    sub: "Browser script + server logs".into(),
                    delta: None,
                    tooltip: String::new(),
                }
                .require(
                    !is_log_only && report.readership.has_server,
                    "Requires both sources",
                ),
                SliceKpi {
                    label: "Browser only".into(),
                    value: report.overview.js_only_views.to_string(),
                    val_class: String::new(),
                    sub: "JS beacon without server log".into(),
                    delta: None,
                    tooltip: String::new(),
                }
                .require(!is_log_only, "Requires browser data"),
                SliceKpi {
                    label: "Log match rate".into(),
                    value: format!("{match_pct}%"),
                    val_class: String::new(),
                    sub: "Share of browser views matched to logs".into(),
                    delta: None,
                    tooltip: "Hybrid divided by browser-confirmed pageviews".into(),
                }
                .require(
                    verified_pv > 0 && report.readership.has_server,
                    "Requires both sources",
                ),
            ];
            let pages_rows = history
                .pages
                .iter()
                .map(|p| SliceRow {
                    previous: p.previous,
                    label: p.label.clone(),
                    extra: String::new(),
                    value: p.current.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&page={}",
                        site_id,
                        url_encode_param(&p.label)
                    )),
                })
                .collect();
            let ref_rows = history
                .refs
                .iter()
                .map(|r| SliceRow {
                    previous: r.previous,
                    label: r.label.clone(),
                    extra: r.detail.clone(),
                    value: r.current.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&ref={}",
                        site_id,
                        url_encode_param(&r.label)
                    )),
                })
                .collect();
            let camp_rows = history
                .campaigns
                .iter()
                .map(|c| SliceRow {
                    previous: c.previous,
                    label: c.label.clone(),
                    extra: String::new(),
                    value: c.current.to_string(),
                    href: None,
                })
                .collect();
            let goal_rows = report
                .goals
                .iter()
                .map(|g| SliceRow {
                    previous: history.goal(&g.name),
                    label: g.name.clone(),
                    extra: goal_share(
                        g.unique_visitors,
                        report.overview.unique_visitors,
                        g.conversion_rate_pct,
                    ),
                    value: g.conversions.to_string(),
                    href: None,
                })
                .collect();
            let tables = vec![
                SliceTable {
                    title: if is_log_only {
                        "Unverified paths".into()
                    } else {
                        "Top pages".into()
                    },
                    col_label: "Path".into(),
                    col_extra: String::new(),
                    col_val: if is_log_only {
                        "Requests".into()
                    } else {
                        "Views".into()
                    },
                    mono: true,
                    empty_msg: if is_log_only {
                        "No log requests recorded yet.".into()
                    } else {
                        "No browser pageviews recorded yet.".into()
                    },
                    rows: pages_rows,
                },
                SliceTable {
                    title: "Top referrers".into(),
                    col_label: "Referrer".into(),
                    col_extra: "Tag".into(),
                    col_val: if is_log_only { "Hits" } else { "Visits" }.into(),
                    mono: true,
                    empty_msg: "No referrers recorded yet.".into(),
                    rows: ref_rows,
                },
                SliceTable {
                    title: "UTM campaigns".into(),
                    col_label: "Source / Medium / Campaign".into(),
                    col_extra: String::new(),
                    col_val: "Page requests".into(),
                    mono: true,
                    empty_msg: "No UTM campaign traffic in this window.".into(),
                    rows: camp_rows,
                },
                SliceTable {
                    title: "Goals & conversions".into(),
                    col_label: "Goal".into(),
                    col_extra: "Conv. rate".into(),
                    col_val: "Hits".into(),
                    mono: false,
                    empty_msg: "No goals configured for this site.".into(),
                    rows: goal_rows,
                },
            ];
            (
                "Pageviews",
                kpis,
                if is_log_only {
                    if hours <= 168 {
                        "Hourly unverified requests"
                    } else {
                        "Unverified requests over time"
                    }
                } else if hours <= 168 {
                    "Hourly pageviews"
                } else {
                    "Pageviews over time"
                },
                if is_log_only {
                    "Unverified log requests"
                } else {
                    "Pageviews"
                },
                tables,
            )
        }
        "visitors" => {
            let kpis = vec![
                SliceKpi {
                    label: "Visitors".into(),
                    value: fmt_num(report.overview.unique_visitors),
                    val_class: "human".into(),
                    sub: format!("{} active in the last 5 min", report.live_visitors),
                    delta: prev.and_then(|p| {
                        format_delta(report.overview.unique_visitors, p.unique_visitors)
                    }),
                    tooltip: "Distinct browser visitor IDs per site per UTC day.".into(),
                },
                SliceKpi {
                    label: "Visits".into(),
                    value: fmt_num(report.sessions.visits),
                    val_class: String::new(),
                    sub: if report.sessions.visits > 0 {
                        format!(
                            "{} views per visit",
                            report.sessions.format_pages_per_visit()
                        )
                    } else {
                        "—".into()
                    },
                    delta: None,
                    tooltip: "Visits end after 30 minutes of inactivity.".into(),
                }
                .require(history.raw, "Details expired"),
                SliceKpi {
                    label: "Bounce rate".into(),
                    value: format!("{}%", report.sessions.bounce_rate_pct),
                    val_class: String::new(),
                    sub: "Single-page visits".into(),
                    delta: None,
                    tooltip: "Requires at least 10 visits.".into(),
                }
                .require(sample_note.is_empty(), sample_note),
                SliceKpi {
                    label: "Avg. duration".into(),
                    value: report.sessions.format_duration(),
                    val_class: String::new(),
                    sub: "First to last pageview".into(),
                    delta: None,
                    tooltip: DURATION_HELP.into(),
                }
                .require(sample_note.is_empty(), sample_note),
            ];
            let countries = report
                .geo
                .iter()
                .map(|g| SliceRow {
                    previous: None,
                    label: g.country.clone(),
                    extra: String::new(),
                    value: g.hits.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&country={}",
                        site_id,
                        url_encode_param(&g.country)
                    )),
                })
                .collect();
            let cities = report
                .geo_locations
                .iter()
                .map(|g| {
                    let region = if g.region == g.city {
                        ""
                    } else {
                        g.region.as_str()
                    };
                    let lbl = if g.city.is_empty() {
                        if region.is_empty() {
                            g.country.clone()
                        } else {
                            format!("{region}, {}", g.country)
                        }
                    } else if region.is_empty() {
                        format!("{}, {}", g.city, g.country)
                    } else {
                        format!("{}, {region}, {}", g.city, g.country)
                    };
                    let mut href = format!(
                        "/?site={}&hours={hours}&country={}",
                        site_id,
                        url_encode_param(&g.country)
                    );
                    if !g.region.is_empty() {
                        href.push_str(&format!("&region={}", url_encode_param(&g.region)));
                    }
                    if !g.city.is_empty() {
                        href.push_str(&format!("&city={}", url_encode_param(&g.city)));
                    }
                    SliceRow {
                        previous: None,
                        label: lbl,
                        extra: String::new(),
                        value: g.hits.to_string(),
                        href: Some(href),
                    }
                })
                .collect();
            let browsers = report
                .browsers
                .iter()
                .map(|b| SliceRow {
                    previous: None,
                    label: b.name.clone(),
                    extra: String::new(),
                    value: b.hits.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&browser={}",
                        site_id,
                        url_encode_param(&b.name)
                    )),
                })
                .collect();
            let os_devices = report
                .operating_systems
                .iter()
                .map(|o| SliceRow {
                    previous: None,
                    label: o.name.clone(),
                    extra: String::new(),
                    value: o.hits.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&os={}",
                        site_id,
                        url_encode_param(&o.name)
                    )),
                })
                .collect();
            let tables = vec![
                SliceTable {
                    title: "Countries".into(),
                    col_label: "Country".into(),
                    col_extra: String::new(),
                    col_val: if is_log_only { "Requests" } else { "Visits" }.into(),
                    mono: false,
                    empty_msg: "No country data in this window.".into(),
                    rows: countries,
                },
                SliceTable {
                    title: "Cities & regions".into(),
                    col_label: "Location".into(),
                    col_extra: String::new(),
                    col_val: if is_log_only { "Requests" } else { "Visits" }.into(),
                    mono: false,
                    empty_msg: "No city data in this window.".into(),
                    rows: cities,
                },
                SliceTable {
                    title: "Browsers".into(),
                    col_label: "Browser".into(),
                    col_extra: String::new(),
                    col_val: if is_log_only { "Requests" } else { "Visits" }.into(),
                    mono: false,
                    empty_msg: "No browser data in this window.".into(),
                    rows: browsers,
                },
                SliceTable {
                    title: "Operating systems".into(),
                    col_label: "OS".into(),
                    col_extra: String::new(),
                    col_val: if is_log_only { "Requests" } else { "Visits" }.into(),
                    mono: false,
                    empty_msg: "No OS data in this window.".into(),
                    rows: os_devices,
                },
            ];
            (
                "Visitors",
                kpis,
                if hours <= 168 {
                    "Hourly visitors"
                } else {
                    "Visitors over time"
                },
                "Visitors",
                tables,
            )
        }
        "ai-referrals" => {
            let share_pct = if report.overview.pageviews > 0 {
                (report.overview.ai_referral_views as f64 / report.overview.pageviews as f64)
                    * 100.0
            } else {
                0.0
            };
            let top_engine = ai_ref_slice
                .by_engine
                .first()
                .map(|r| r.label.clone())
                .unwrap_or_else(|| "—".into());
            let kpis = vec![
                SliceKpi {
                    label: "AI referrals".into(),
                    value: report.overview.ai_referral_views.to_string(),
                    val_class: "ai".into(),
                    sub: "Pageviews from AI".into(),
                    delta: prev.and_then(|p| {
                        format_delta(report.overview.ai_referral_views, p.ai_referral_views)
                    }),
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "AI-referred visitors".into(),
                    value: ai_ref_slice.unique_visitors.to_string(),
                    val_class: String::new(),
                    sub: "Distinct visitors from AI tools".into(),
                    delta: None,
                    tooltip: String::new(),
                }
                .require(history.raw, "Details expired"),
                SliceKpi {
                    label: "Share of pageviews".into(),
                    value: format!("{share_pct:.1}%"),
                    val_class: String::new(),
                    sub: if is_log_only {
                        "Requires browser data".into()
                    } else {
                        format!(
                            "of {} browser-confirmed pageviews",
                            report.overview.pageviews
                        )
                    },
                    delta: None,
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Top AI engine".into(),
                    value: top_engine,
                    val_class: String::new(),
                    sub: format!("{} active sources", ai_ref_slice.by_engine.len()),
                    delta: None,
                    tooltip: String::new(),
                }
                .require(history.raw, "Details expired"),
            ];
            let engines = ai_ref_slice
                .by_engine
                .iter()
                .map(|r| SliceRow {
                    previous: None,
                    label: r.label.clone(),
                    extra: String::new(),
                    value: r.count.to_string(),
                    href: None,
                })
                .collect();
            let pages = ai_ref_slice
                .top_pages
                .iter()
                .map(|r| SliceRow {
                    previous: None,
                    label: r.label.clone(),
                    extra: String::new(),
                    value: r.count.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&page={}",
                        site_id,
                        url_encode_param(&r.label)
                    )),
                })
                .collect();
            let tables = vec![
                SliceTable {
                    title: "AI referral engines".into(),
                    col_label: "Engine".into(),
                    col_extra: String::new(),
                    col_val: "Views".into(),
                    mono: false,
                    empty_msg: "No AI referrals in this window yet.".into(),
                    rows: engines,
                },
                SliceTable {
                    title: "Top AI-referred pages".into(),
                    col_label: "Path".into(),
                    col_extra: String::new(),
                    col_val: "Views".into(),
                    mono: true,
                    empty_msg: "No AI-referred pages yet.".into(),
                    rows: pages,
                },
            ];
            (
                "AI referrals",
                kpis,
                if hours <= 168 {
                    "Hourly AI referrals"
                } else {
                    "AI referrals over time"
                },
                "AI referrals",
                tables,
            )
        }
        "ai-crawlers" => {
            let verified_hits = report.readership.signed + report.readership.address_verified;
            let spoofed_hits = report.readership.impersonated;
            let total_hits = report.overview.ai_crawler_hits;
            let verified_pct = if total_hits > 0 {
                ((verified_hits as f64 / total_hits as f64) * 100.0).round() as i64
            } else {
                0
            };
            let kpis = vec![
                SliceKpi {
                    label: "AI requests".into(),
                    value: total_hits.to_string(),
                    val_class: "ai".into(),
                    sub: "Assistants + crawlers".into(),
                    delta: prev.and_then(|p| {
                        format_delta(report.overview.ai_crawler_hits, p.ai_crawler_hits)
                    }),
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Signed or IP matched".into(),
                    value: verified_hits.to_string(),
                    val_class: String::new(),
                    sub: if total_hits > 0 {
                        format!("{verified_pct}% of AI requests")
                    } else {
                        "—".into()
                    },
                    delta: None,
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Impersonated".into(),
                    value: spoofed_hits.to_string(),
                    val_class: String::new(),
                    sub: "Excluded from AI requests".into(),
                    delta: None,
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Active AI bots".into(),
                    value: report.readership.active_agents.to_string(),
                    val_class: String::new(),
                    sub: "Assistants and crawlers".into(),
                    delta: None,
                    tooltip: String::new(),
                },
            ];
            let crawlers = report
                .ai_crawlers
                .iter()
                .filter(|c| c.hits > 0)
                .map(|c| {
                    let badge = c.evidence_label().replace("IP Verified", "IP matched");
                    SliceRow {
                        previous: None,
                        label: c.bot_name.clone(),
                        extra: badge,
                        value: c.hits.to_string(),
                        href: None,
                    }
                })
                .collect();
            let paths = ai_crawl_slice
                .top_paths
                .iter()
                .map(|p| SliceRow {
                    previous: None,
                    label: p.label.clone(),
                    extra: String::new(),
                    value: p.count.to_string(),
                    href: Some(format!(
                        "/?site={}&hours={hours}&page={}",
                        url_encode_param(&site_id),
                        url_encode_param(&p.label)
                    )),
                })
                .collect();
            let tables = vec![
                SliceTable {
                    title: "AI requests".into(),
                    col_label: "Bot".into(),
                    col_extra: "Evidence".into(),
                    col_val: "Hits".into(),
                    mono: true,
                    empty_msg: "No AI requests in this window.".into(),
                    rows: crawlers,
                },
                SliceTable {
                    title: "Paths requested by AI".into(),
                    col_label: "Path".into(),
                    col_extra: String::new(),
                    col_val: "Hits".into(),
                    mono: true,
                    empty_msg: "No AI requests in this window.".into(),
                    rows: paths,
                },
            ];
            (
                "AI requests",
                kpis,
                if hours <= 168 {
                    "Hourly AI requests"
                } else {
                    "AI requests over time"
                },
                "AI requests",
                tables,
            )
        }
        _ => {
            let server_requests = report.overview.server_requests();
            let kpis = vec![
                SliceKpi {
                    label: "Other requests".into(),
                    value: server_requests.to_string(),
                    val_class: String::new(),
                    sub: "Unverified requests + bot requests".into(),
                    delta: prev.and_then(|p| format_delta(server_requests, p.server_requests())),
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Unverified browser-like".into(),
                    value: report.overview.server_only_views.to_string(),
                    val_class: String::new(),
                    sub: "No d.js beacon received".into(),
                    delta: None,
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "Bot requests".into(),
                    value: report.overview.bot_hits.to_string(),
                    val_class: String::new(),
                    sub: "Known bots, scanners & datacenters".into(),
                    delta: None,
                    tooltip: String::new(),
                },
                SliceKpi {
                    label: "4xx / 5xx errors".into(),
                    value: format!("{} / {}", req_slice.errors_4xx, req_slice.errors_5xx),
                    val_class: String::new(),
                    sub: "Non-AI log and pixel responses, including errors outside Other requests"
                        .into(),
                    delta: None,
                    tooltip: String::new(),
                }
                .require(history.raw, "Details expired"),
            ];
            let statuses = req_slice
                .status_buckets
                .iter()
                .map(|s| SliceRow {
                    previous: None,
                    label: s.label.clone(),
                    extra: String::new(),
                    value: s.count.to_string(),
                    href: None,
                })
                .collect();
            let bots = req_slice
                .top_bots
                .iter()
                .map(|b| SliceRow {
                    previous: None,
                    label: b.label.clone(),
                    extra: String::new(),
                    value: b.count.to_string(),
                    href: None,
                })
                .collect();
            let paths = req_slice
                .top_paths
                .iter()
                .map(|p| SliceRow {
                    previous: None,
                    label: p.label.clone(),
                    extra: String::new(),
                    value: p.count.to_string(),
                    href: None,
                })
                .collect();
            let tables = vec![
                SliceTable {
                    title: "Top non-AI requested paths".into(),
                    col_label: "Path".into(),
                    col_extra: String::new(),
                    col_val: "Requests".into(),
                    mono: true,
                    empty_msg: "No server-log requests in this window.".into(),
                    rows: paths,
                },
                SliceTable {
                    title: "Bots".into(),
                    col_label: "Bot".into(),
                    col_extra: String::new(),
                    col_val: "Hits".into(),
                    mono: true,
                    empty_msg: "No bot requests in this window.".into(),
                    rows: bots,
                },
                SliceTable {
                    title: "Non-AI log & pixel responses".into(),
                    col_label: "Status".into(),
                    col_extra: String::new(),
                    col_val: "Requests".into(),
                    mono: true,
                    empty_msg: "No status data in this window.".into(),
                    rows: statuses,
                },
            ];
            (
                "Other requests",
                kpis,
                if hours <= 168 {
                    "Hourly other requests"
                } else {
                    "Other requests over time"
                },
                "Other requests",
                tables,
            )
        }
    };

    let no_source = match slice_slug.as_str() {
        "ai-referrals" | "visitors" if is_log_only => Some("Requires browser data"),
        "ai-crawlers" | "requests" if !report.readership.has_server => Some("Requires server data"),
        _ => None,
    };
    if let Some(reason) = no_source {
        for kpi in &mut kpis {
            kpi.unavailable(reason);
        }
    }
    if no_source.is_some() && slice_slug != "visitors" {
        tables.clear();
    }
    if expired && slice_slug == "pageviews" {
        tables.retain(|b| b.col_label != "Goal");
    }
    if expired {
        for block in &mut tables {
            let rollup = (slice_slug == "pageviews"
                && (block.col_label != "Referrer" || is_log_only))
                || (slice_slug == "visitors" && is_log_only)
                || (slice_slug == "ai-crawlers" && block.col_label != "Path");
            if !rollup && block.rows.is_empty() {
                block.empty_msg = "Details expired".into();
            }
        }
    }
    let timeseries_empty = match slice_slug.as_str() {
        "visitors" => is_log_only || !history.raw || report.overview.unique_visitors == 0,
        "ai-crawlers" => report.overview.ai_crawler_hits == 0,
        "ai-referrals" => report.overview.ai_referral_views == 0,
        "requests" => report.overview.server_requests() == 0,
        _ => report.overview.pageviews == 0,
    };
    let metric = match slice_slug.as_str() {
        "ai-crawlers" => "ai",
        "ai-referrals" => "referrals",
        "requests" => "requests",
        "visitors" => "visitors",
        _ => "views",
    }
    .to_owned();
    let tmpl = SliceTemplate {
        attention,
        chart: history.chart,
        period,
        site_id,
        sites: state.catalog.site_ids(),
        hours,
        has_auth: state.has_dashboard_auth(),
        slice_slug,
        slice_title: slice_title.to_string(),
        kpis,
        chart_heading: chart_heading.to_string(),
        chart_label: chart_label.to_string(),
        expired,
        show_recent: no_source.is_none(),
        empty_reason: if let Some(reason) = no_source {
            reason.into()
        } else if expired && metric == "visitors" {
            "Details expired".into()
        } else if timeseries_empty {
            format!(
                "No {} in this period.",
                chart_label.to_lowercase().replace("ai ", "AI ")
            )
        } else {
            String::new()
        },
        metric,
        tables,
        recent_events,
        recent_page,
        recent_has_next,
    };

    match tmpl.render() {
        Ok(html) => finish_html_response(&state, &headers, q.token.as_deref(), html),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

fn goal_share(converted: i64, visitors: i64, rate: f64) -> String {
    let unit = if converted == 1 {
        "visitor"
    } else {
        "visitors"
    };
    if visitors == 0 {
        return format!("{converted} {unit} · —");
    }
    format!("{converted} {unit} · {rate:.1}% of visitors")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_details_follow_the_event_source_and_evidence() {
        #[derive(Template)]
        #[template(path = "events.html")]
        struct Feed {
            recent_events: Vec<RecentEvent>,
        }
        let db = rusqlite::Connection::open_in_memory().unwrap();
        derecho_core::storage::migrations::apply_migrations(&db).unwrap();
        db.execute_batch("
            INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source,ai_referral,city,region,country,bytes) VALUES
              ('example',5,zeroblob(16),'/plans',200,'human','js','ChatGPT','Chicago','IL','US',0),
              ('example',4,zeroblob(16),'/',200,'human','hybrid',NULL,NULL,'Texas','US',0),
              ('example',3,zeroblob(16),'/',200,'bot','server',NULL,NULL,NULL,NULL,14541),
              ('example',2,zeroblob(16),'/',200,'ai_crawler','server',NULL,NULL,NULL,NULL,0),
              ('example',1,zeroblob(16),'/',200,'bot','server',NULL,NULL,NULL,NULL,0);
            UPDATE raw_events SET address_check='out_of_range',signature='invalid' WHERE ts=1;
        ").unwrap();
        let recent_events = recent_in_window(
            &db,
            "example",
            Some("all"),
            20,
            0,
            1..=5,
            &ReportFilter::default(),
        )
        .unwrap();
        let html = Feed { recent_events }.render().unwrap();
        assert_eq!(html.matches("name=\"recent-event\"").count(), 5);
        let details: Vec<_> = html
            .split("<dl>")
            .skip(1)
            .map(|s| s.split_once("</dl>").unwrap().0)
            .collect();
        assert!(details[0].contains("ChatGPT") && details[0].contains("Chicago, IL, US"));
        assert!(!details[0].contains("Direct") && !details[0].contains("HTTP"));
        assert!(!details[0].contains("/plans"));
        assert!(
            details[1].contains("Direct")
                && details[1].contains("<dd>200</dd>")
                && details[1].contains("Texas, US")
        );
        for row in &details[..2] {
            for field in [
                "Traffic",
                "Client",
                "Classified by",
                "IP check",
                "Signature",
                "data-bytes",
            ] {
                assert!(!row.contains(field), "{field}");
            }
        }
        assert!(details[2].contains("Classified by") && details[2].contains("14541"));
        assert!(!details[2].contains("IP check") && !details[2].contains("Signature"));
        assert!(details[3].contains("IP check") && details[3].contains("Signature"));
        assert!(details[4].contains("IP mismatch") && details[4].contains("Invalid"));
        assert!(details.iter().all(|row| row.contains("data-exact")));
    }

    #[test]
    fn dashboard_units_and_verification_denominator() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        derecho_core::storage::migrations::apply_migrations(&db).unwrap();
        db.execute_batch("
            INSERT INTO raw_events(site_id,ts,visitor_hash,path,status,traffic_kind,source,event_name) VALUES
              ('example',3601,zeroblob(16),'/',200,'human','hybrid',NULL),
              ('example',3602,zeroblob(16),'/plans',200,'human','js',NULL),
              ('example',3603,zeroblob(16),'/plans',200,'human','js','click');
            INSERT INTO sessions(site_id,visitor_hash,started_ts,last_ts,entry_path,exit_path,pageviews)
              VALUES('example',zeroblob(16),3601,3602,'/','/plans',2);
            INSERT INTO stats_hourly(site_id,hour_ts,path,pageviews,hybrid_views,js_only_views)
              VALUES('example',3600,'/',1,1,0),('example',3600,'/plans',1,0,1);
            INSERT INTO stats_ai_crawlers_hourly(site_id,hour_ts,bot_name,status_class,signed_hits,impersonated_hits)
              VALUES('example',3600,'GPTBot',200,80,20);
        ").unwrap();
        let filter = ReportFilter {
            verified_only: true,
            ..Default::default()
        };
        let report = query_calendar_report(&db, "example", 3600, 7199, 10, &filter, &[]).unwrap();
        assert_eq!(report.overview.unique_visitors, 1);
        assert_eq!(report.sessions.visits, 1);
        assert_eq!(report.overview.pageviews, 2);
        assert_eq!(report.overview.ai_crawler_hits, 80);
        let period = Period::new(7200, 1, None, false);
        let history = history(&db, &report, &filter, period, &[]).unwrap();
        assert_eq!(history.feed.visits, 3);
        assert_eq!(history.feed.all, 3);
        let events =
            recent_in_window(&db, "example", Some("visits"), 20, 0, 3600..=7199, &filter).unwrap();
        let dashboard = DashboardTemplate {
            report,
            history,
            filter,
            period,
            hours: 1,
            site_id: "example".into(),
            sites: vec!["example".into()],
            attention: false,
            is_log_only: false,
            activity_filter: "visits".into(),
            recent_page: 1,
            recent_has_next: false,
            active_filters: vec![],
            pv_delta: None,
            uv_delta: None,
            ai_ref_delta: None,
            ai_crawl_delta: None,
            server_requests: 0,
            unverified_requests: 0,
            automated_requests: 0,
            req_delta: None,
            has_auth: false,
            is_zero_data: false,
            tracking_snippet: String::new(),
            recent_events: events,
            now: 7200,
        };
        assert_eq!(dashboard.proof_summary(), "100% Signed · 80 AI requests");
        assert_eq!(dashboard.report.readership.impersonated, 20);
        let html = dashboard.render().unwrap();
        for text in [
            "Browser events <b>3",
            "<b>1</b> visit",
            "Insufficient data",
            "Impersonated</span>",
            "kind-dot human",
        ] {
            assert!(html.contains(text), "{text}");
        }
        assert!(!html.contains("0 logs only"));
    }

    #[test]
    fn missing_expired_sparse_and_measured_zero_are_distinct() {
        let mut report = SiteReport::default();
        let mut history = History::default();
        assert_eq!(
            history.duration_note(&report, &true),
            "Requires browser data"
        );
        assert_eq!(history.duration_note(&report, &false), "Details expired");
        history.raw = true;
        report.sessions.visits = 9;
        assert_eq!(history.duration_note(&report, &false), "Insufficient data");
        report.sessions.visits = 10;
        report.sessions.bounces = 10;
        assert!(history.duration_available(&report));
        assert_eq!(report.sessions.format_duration(), "0s");
        assert_eq!(goal_share(1, 10, 10.0), "1 visitor · 10.0% of visitors");
        assert_eq!(goal_share(0, 0, 0.0), "0 visitors · —");
    }

    #[test]
    fn site_contact_uses_worst_heartbeat_and_exempts_edge() {
        let agent = |id: &str, ts, depth| AgentStatus {
            agent_id: id.into(),
            version: String::new(),
            last_seen_ts: ts,
            spool_depth: depth,
            last_delivery_ts: None,
            health: None,
            health_received_ts: None,
            events_total: 0,
        };
        let state = |rows: &[AgentStatus]| contact_summary(rows, 5000);
        assert_eq!(state(&[]), None);
        let mut rows = vec![agent("edge:site", 1, 0), agent("cf-worker:a", 2, 0)];
        assert_eq!(state(&rows), Some((Contact::Edge, 2)));
        rows.push(agent("web", 4999, 0));
        rows.push(agent("web2", 4400, 0));
        assert_eq!(state(&rows), Some((Contact::Reporting, 4400)));
        rows.push(agent("web3", 4900, 2));
        assert_eq!(state(&rows), Some((Contact::Queued, 4900)));
        rows.push(agent("web4", 4399, 0));
        assert_eq!(state(&rows), Some((Contact::Stale, 4399)));
        rows.push(agent("web5", 100, 0));
        assert_eq!(state(&rows), Some((Contact::Offline, 100)));
    }

    #[test]
    fn masks_discord_and_generic_webhook_urls() {
        assert_eq!(
            mask_webhook_url("https://discord.com/api/webhooks/123456789/super_secret_token"),
            "discord.com/api/webhooks/••••"
        );
        assert_eq!(
            mask_webhook_url("https://hooks.example.com/v1/secret-hook-id"),
            "hooks.example.com/v1/••••"
        );
        assert_eq!(
            mask_webhook_url("https://ntfy.sh/my-secret-topic"),
            "ntfy.sh/••••"
        );
    }
}
