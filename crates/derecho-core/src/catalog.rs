use crate::config::{Config, GoalConfig, SiteConfig, WebhookConfig, default_ignore_paths};
use crate::storage::{SqliteStore, StorageError};
use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    Toml,
    Db,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedGoal {
    pub name: String,
    pub event: Option<String>,
    pub path: Option<String>,
    pub source: ConfigSource,
}

impl ManagedGoal {
    pub fn to_goal_config(&self) -> GoalConfig {
        GoalConfig {
            name: self.name.clone(),
            event: self.event.clone(),
            path: self.path.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedSite {
    pub id: String,
    pub domains: Vec<String>,
    pub ignore_paths: Vec<String>,
    pub goals: Vec<ManagedGoal>,
    pub source: ConfigSource,
}

impl ManagedSite {
    pub fn to_site_config(&self) -> SiteConfig {
        SiteConfig {
            id: self.id.clone(),
            domains: self.domains.clone(),
            ignore_paths: self.ignore_paths.clone(),
            goals: self.goals.iter().map(ManagedGoal::to_goal_config).collect(),
            funnels: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedWebhook {
    pub id: Option<i64>,
    pub url: String,
    #[serde(skip_serializing)]
    pub secret: Option<String>,
    pub has_secret: bool,
    pub events: Vec<String>,
    pub sites: Vec<String>,
    pub source: ConfigSource,
}

impl ManagedWebhook {
    pub fn to_webhook_config(&self) -> WebhookConfig {
        WebhookConfig {
            url: self.url.clone(),
            secret: self.secret.clone(),
            events: self.events.clone(),
            sites: self.sites.clone(),
        }
    }
}

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Validation(String),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

#[derive(Debug, Clone)]
struct CatalogSnapshot {
    sites: Vec<ManagedSite>,
    webhooks: Vec<ManagedWebhook>,
}

struct CatalogInner {
    toml_sites: Vec<SiteConfig>,
    toml_webhooks: Vec<WebhookConfig>,
    store: Arc<SqliteStore>,
    write_mu: Mutex<()>,
    state: RwLock<CatalogSnapshot>,
}

/// Thread-safe merged view of read-only `server.toml` entries and SQLite-backed mutable entries.
///
/// Collision semantics:
/// - `server.toml` owns any site ID, domain, `(site_id, goal_name)`, or webhook URL it declares.
/// - DB goals may attach to `server.toml`-owned sites as long as the goal name does not collide.
/// - Mutations validate, persist to SQLite, and swap the in-memory snapshot immediately.
#[derive(Clone)]
pub struct RuntimeCatalog {
    inner: Arc<CatalogInner>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub sites_imported: usize,
    pub goals_imported: usize,
    pub webhooks_imported: usize,
}

fn normalize_domain(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_disallowed_ip(IpAddr::V4(v4)))
        }
    }
}

fn validate_site_id(id: &str) -> Result<String, CatalogError> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(CatalogError::Validation(
            "site id must be 1..=64 characters".to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CatalogError::Validation(
            "site id may only contain ASCII letters, digits, '-' and '_'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_domains(domains: &[String]) -> Result<Vec<String>, CatalogError> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in domains {
        let d = normalize_domain(raw);
        if d.is_empty()
            || d.len() > 253
            || d.contains('/')
            || d.contains(' ')
            || d.contains('@')
            || d.contains('?')
            || d.contains('#')
            || d.contains('[')
            || d.contains(']')
            || d.parse::<IpAddr>().is_ok()
        {
            return Err(CatalogError::Validation(format!("invalid domain '{raw}'")));
        }
        if seen.insert(d.clone()) {
            out.push(d);
        }
    }
    if out.is_empty() {
        return Err(CatalogError::Validation(
            "at least one domain is required".to_string(),
        ));
    }
    Ok(out)
}

fn validate_webhook_url(raw: &str) -> Result<String, CatalogError> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| CatalogError::Validation("webhook url must be a valid URL".to_string()))?;
    match parsed.scheme() {
        "http" | "https" => {}
        _ => {
            return Err(CatalogError::Validation(
                "webhook url must use http:// or https://".to_string(),
            ));
        }
    }
    let Some(host) = parsed.host() else {
        return Err(CatalogError::Validation(
            "webhook url must include a host".to_string(),
        ));
    };
    match host {
        url::Host::Ipv4(v4) if is_disallowed_ip(IpAddr::V4(v4)) => {
            return Err(CatalogError::Validation(
                "webhook url cannot target loopback, link-local, or private IP addresses"
                    .to_string(),
            ));
        }
        url::Host::Ipv6(v6) if is_disallowed_ip(IpAddr::V6(v6)) => {
            return Err(CatalogError::Validation(
                "webhook url cannot target loopback, link-local, or private IP addresses"
                    .to_string(),
            ));
        }
        url::Host::Domain(dom) => {
            let dl = dom.trim_end_matches('.').to_ascii_lowercase();
            if dl.is_empty()
                || dl == "localhost"
                || dl.ends_with(".localhost")
                || dl.ends_with(".local")
                || dl.ends_with(".internal")
            {
                return Err(CatalogError::Validation(
                    "webhook url cannot target localhost or internal hostnames".to_string(),
                ));
            }
        }
        _ => {}
    }
    Ok(trimmed.to_string())
}

fn load_snapshot(
    toml_sites: &[SiteConfig],
    toml_webhooks: &[WebhookConfig],
    store: &SqliteStore,
) -> Result<CatalogSnapshot, CatalogError> {
    let conn = store.read_conn()?;

    // 1. Load DB goals grouped by site_id.
    let mut db_goals_by_site: HashMap<String, Vec<ManagedGoal>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT site_id, name, event, path FROM db_goals ORDER BY site_id ASC, created_ts ASC, name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                ManagedGoal {
                    name: r.get(1)?,
                    event: r.get(2)?,
                    path: r.get(3)?,
                    source: ConfigSource::Db,
                },
            ))
        })?;
        for row in rows.flatten() {
            db_goals_by_site.entry(row.0).or_default().push(row.1);
        }
    }

    // 2. Start with TOML sites (TOML wins on site_id and goal name collisions).
    let mut sites: Vec<ManagedSite> = Vec::new();
    let mut toml_site_ids: HashSet<String> = HashSet::new();
    let mut claimed_domains: HashSet<String> = HashSet::new();

    for s in toml_sites {
        toml_site_ids.insert(s.id.clone());
        for d in &s.domains {
            claimed_domains.insert(normalize_domain(d));
        }
        let mut goals: Vec<ManagedGoal> = s
            .goals
            .iter()
            .map(|g| ManagedGoal {
                name: g.name.clone(),
                event: g.event.clone(),
                path: g.path.clone(),
                source: ConfigSource::Toml,
            })
            .collect();
        let toml_goal_names: HashSet<String> =
            goals.iter().map(|g| g.name.to_ascii_lowercase()).collect();
        if let Some(extra) = db_goals_by_site.remove(&s.id) {
            for g in extra {
                if !toml_goal_names.contains(&g.name.to_ascii_lowercase()) {
                    goals.push(g);
                }
            }
        }
        sites.push(ManagedSite {
            id: s.id.clone(),
            domains: s.domains.clone(),
            ignore_paths: s.ignore_paths.clone(),
            goals,
            source: ConfigSource::Toml,
        });
    }

    // 3. Append DB sites that do not collide with TOML site IDs or domains.
    {
        let mut stmt = conn.prepare(
            "SELECT id, domains_json, ignore_paths_json FROM db_sites ORDER BY created_ts ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows.flatten() {
            let (id, domains_json, ignore_json) = row;
            if toml_site_ids.contains(&id) {
                continue;
            }
            let domains: Vec<String> = serde_json::from_str(&domains_json).unwrap_or_default();
            if domains
                .iter()
                .any(|d| claimed_domains.contains(&normalize_domain(d)))
            {
                continue;
            }
            for d in &domains {
                claimed_domains.insert(normalize_domain(d));
            }
            let ignore_paths: Vec<String> =
                serde_json::from_str(&ignore_json).unwrap_or_else(|_| default_ignore_paths());
            let goals = db_goals_by_site.remove(&id).unwrap_or_default();
            sites.push(ManagedSite {
                id,
                domains,
                ignore_paths,
                goals,
                source: ConfigSource::Db,
            });
        }
    }

    // 4. Merge webhooks (TOML first, then DB webhooks whose URL isn't in TOML).
    let mut webhooks: Vec<ManagedWebhook> = Vec::new();
    let mut toml_wh_urls: HashSet<String> = HashSet::new();
    for wh in toml_webhooks {
        toml_wh_urls.insert(wh.url.clone());
        webhooks.push(ManagedWebhook {
            id: None,
            url: wh.url.clone(),
            has_secret: wh.secret.as_deref().is_some_and(|s| !s.is_empty()),
            secret: wh.secret.clone(),
            events: wh.events.clone(),
            sites: wh.sites.clone(),
            source: ConfigSource::Toml,
        });
    }
    {
        let mut stmt = conn.prepare(
            "SELECT id, url, secret, events_json, sites_json FROM db_webhooks ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        for row in rows.flatten() {
            let (id, url, secret, events_json, sites_json) = row;
            if toml_wh_urls.contains(&url) {
                continue;
            }
            let events: Vec<String> =
                serde_json::from_str(&events_json).unwrap_or_else(|_| vec!["*".to_string()]);
            let sites: Vec<String> = serde_json::from_str(&sites_json).unwrap_or_default();
            webhooks.push(ManagedWebhook {
                id: Some(id),
                url,
                has_secret: secret.as_deref().is_some_and(|s| !s.is_empty()),
                secret,
                events,
                sites,
                source: ConfigSource::Db,
            });
        }
    }

    Ok(CatalogSnapshot { sites, webhooks })
}

impl RuntimeCatalog {
    pub fn load(config: &Config, store: Arc<SqliteStore>) -> Result<Self, CatalogError> {
        let snap = load_snapshot(&config.sites, &config.server.webhooks, &store)?;
        Ok(Self {
            inner: Arc::new(CatalogInner {
                toml_sites: config.sites.clone(),
                toml_webhooks: config.server.webhooks.clone(),
                store,
                write_mu: Mutex::new(()),
                state: RwLock::new(snap),
            }),
        })
    }

    fn reload_locked(&self) -> Result<(), CatalogError> {
        let next = load_snapshot(
            &self.inner.toml_sites,
            &self.inner.toml_webhooks,
            &self.inner.store,
        )?;
        if let Ok(mut guard) = self.inner.state.write() {
            *guard = next;
        }
        Ok(())
    }

    pub fn sites(&self) -> Vec<ManagedSite> {
        self.inner
            .state
            .read()
            .map(|g| g.sites.clone())
            .unwrap_or_default()
    }

    pub fn site_configs(&self) -> Vec<SiteConfig> {
        self.inner
            .state
            .read()
            .map(|g| g.sites.iter().map(ManagedSite::to_site_config).collect())
            .unwrap_or_default()
    }

    pub fn site_ids(&self) -> Vec<String> {
        self.inner
            .state
            .read()
            .map(|g| g.sites.iter().map(|s| s.id.clone()).collect())
            .unwrap_or_default()
    }

    pub fn has_site(&self, id: &str) -> bool {
        self.inner
            .state
            .read()
            .map(|g| g.sites.iter().any(|s| s.id == id))
            .unwrap_or(false)
    }

    /// Keep site deletion from racing a site-scoped configuration write.
    /// The callback must only use the store, never re-enter catalog mutations.
    pub fn with_site_write<T>(
        &self,
        id: &str,
        write: impl FnOnce(&SqliteStore) -> Result<T, CatalogError>,
    ) -> Result<T, CatalogError> {
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.has_site(id) {
            return Err(CatalogError::NotFound(format!(
                "site '{id}' does not exist"
            )));
        }
        write(&self.inner.store)
    }

    pub fn site_by_id(&self, id: &str) -> Option<SiteConfig> {
        self.inner.state.read().ok().and_then(|g| {
            g.sites
                .iter()
                .find(|s| s.id == id)
                .map(ManagedSite::to_site_config)
        })
    }

    pub fn site_for_host(&self, host: &str) -> Option<SiteConfig> {
        let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        self.inner.state.read().ok().and_then(|g| {
            g.sites
                .iter()
                .find(|s| s.domains.iter().any(|d| d.eq_ignore_ascii_case(&host)))
                .map(ManagedSite::to_site_config)
        })
    }

    pub fn webhooks(&self) -> Vec<ManagedWebhook> {
        self.inner
            .state
            .read()
            .map(|g| g.webhooks.clone())
            .unwrap_or_default()
    }

    pub fn webhook_configs(&self) -> Vec<WebhookConfig> {
        self.inner
            .state
            .read()
            .map(|g| {
                g.webhooks
                    .iter()
                    .map(ManagedWebhook::to_webhook_config)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn upsert_site(
        &self,
        id: &str,
        domains: Vec<String>,
        ignore_paths: Option<Vec<String>>,
    ) -> Result<ManagedSite, CatalogError> {
        let id = validate_site_id(id)?;
        let domains = validate_domains(&domains)?;
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if self.inner.toml_sites.iter().any(|s| s.id == id) {
            return Err(CatalogError::Conflict(format!(
                "site '{id}' is managed by server.toml and cannot be modified via API/UI"
            )));
        }

        // Check domain collisions against any other site (TOML or DB) using normalized domains.
        let current = self.sites();
        let existing_ignore_paths = current
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.ignore_paths.clone());
        for site in &current {
            if site.id == id {
                continue;
            }
            for d in &domains {
                if site
                    .domains
                    .iter()
                    .any(|existing| normalize_domain(existing) == *d)
                {
                    return Err(CatalogError::Conflict(format!(
                        "domain '{d}' is already assigned to site '{}'",
                        site.id
                    )));
                }
            }
        }

        let ignore_paths = ignore_paths
            .or(existing_ignore_paths)
            .unwrap_or_else(default_ignore_paths);
        let now = Utc::now().timestamp();
        let domains_json = serde_json::to_string(&domains).unwrap_or_else(|_| "[]".into());
        let ignore_json = serde_json::to_string(&ignore_paths).unwrap_or_else(|_| "[]".into());
        let conn = self.inner.store.open_write_conn()?;
        conn.execute(
            "INSERT INTO db_sites (id, domains_json, ignore_paths_json, created_ts, updated_ts)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(id) DO UPDATE SET
               domains_json = excluded.domains_json,
               ignore_paths_json = excluded.ignore_paths_json,
               updated_ts = excluded.updated_ts",
            params![id, domains_json, ignore_json, now],
        )?;
        self.reload_locked()?;
        self.sites()
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| CatalogError::NotFound(format!("site '{id}' not found after write")))
    }

    pub fn delete_site(&self, id: &str) -> Result<(), CatalogError> {
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.inner.toml_sites.iter().any(|s| s.id == id) {
            return Err(CatalogError::Conflict(format!(
                "site '{id}' is managed by server.toml and cannot be deleted via API/UI"
            )));
        }
        let mut conn = self.inner.store.open_write_conn()?;
        let tx = conn.transaction()?;
        let affected = tx.execute("DELETE FROM db_sites WHERE id = ?1", [id])?;
        if affected == 0 {
            return Err(CatalogError::NotFound(format!("site '{id}' not found")));
        }
        // Funnels are configuration. Timeline annotations stay with historical stats.
        tx.execute("DELETE FROM site_funnels WHERE site_id = ?1", [id])?;
        tx.execute("DELETE FROM db_goals WHERE site_id = ?1", [id])?;
        tx.commit()?;
        self.reload_locked()?;
        Ok(())
    }

    pub fn upsert_goal(
        &self,
        site_id: &str,
        name: &str,
        event: Option<String>,
        path: Option<String>,
    ) -> Result<ManagedGoal, CatalogError> {
        let name = name.trim();
        if name.is_empty() || name.len() > 80 {
            return Err(CatalogError::Validation(
                "goal name must be 1..=80 characters".to_string(),
            ));
        }
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !self.has_site(site_id) {
            return Err(CatalogError::NotFound(format!(
                "site '{site_id}' does not exist"
            )));
        }
        let event = event
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let path = path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        match (&event, &path) {
            (Some(_), Some(_)) | (None, None) => {
                return Err(CatalogError::Validation(
                    "specify exactly one of 'event' or 'path' for a goal".to_string(),
                ));
            }
            (None, Some(p)) if !p.starts_with('/') => {
                return Err(CatalogError::Validation(
                    "goal path must start with '/'".to_string(),
                ));
            }
            _ => {}
        }

        // Reject collision with a TOML-owned goal or a differently-cased DB goal on the same site.
        if let Some(toml_site) = self.inner.toml_sites.iter().find(|s| s.id == site_id)
            && toml_site
                .goals
                .iter()
                .any(|g| g.name.eq_ignore_ascii_case(name))
        {
            return Err(CatalogError::Conflict(format!(
                "goal '{name}' on site '{site_id}' is managed by server.toml"
            )));
        }
        if let Some(site) = self.sites().into_iter().find(|s| s.id == site_id)
            && let Some(dup) = site
                .goals
                .iter()
                .find(|g| g.name != name && g.name.eq_ignore_ascii_case(name))
        {
            return Err(CatalogError::Conflict(format!(
                "goal '{}' already exists on site '{site_id}' (goal names are case-insensitive)",
                dup.name
            )));
        }

        let now = Utc::now().timestamp();
        let conn = self.inner.store.open_write_conn()?;
        conn.execute(
            "INSERT INTO db_goals (site_id, name, event, path, created_ts)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(site_id, name) DO UPDATE SET
               event = excluded.event,
               path = excluded.path",
            params![site_id, name, event, path, now],
        )?;
        self.reload_locked()?;
        Ok(ManagedGoal {
            name: name.to_string(),
            event,
            path,
            source: ConfigSource::Db,
        })
    }

    pub fn delete_goal(&self, site_id: &str, name: &str) -> Result<(), CatalogError> {
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(toml_site) = self.inner.toml_sites.iter().find(|s| s.id == site_id)
            && toml_site
                .goals
                .iter()
                .any(|g| g.name.eq_ignore_ascii_case(name))
        {
            return Err(CatalogError::Conflict(format!(
                "goal '{name}' on site '{site_id}' is managed by server.toml"
            )));
        }
        let conn = self.inner.store.open_write_conn()?;
        let affected = conn.execute(
            "DELETE FROM db_goals WHERE site_id = ?1 AND name = ?2",
            params![site_id, name],
        )?;
        if affected == 0 {
            return Err(CatalogError::NotFound(format!(
                "goal '{name}' not found on site '{site_id}'"
            )));
        }
        self.reload_locked()?;
        Ok(())
    }

    pub fn add_webhook(
        &self,
        url: &str,
        secret: Option<String>,
        events: Vec<String>,
        sites: Vec<String>,
    ) -> Result<ManagedWebhook, CatalogError> {
        let url = validate_webhook_url(url)?;
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.inner.toml_webhooks.iter().any(|w| w.url == url) {
            return Err(CatalogError::Conflict(
                "webhook URL is already configured in server.toml".to_string(),
            ));
        }
        let mut events: Vec<String> = events
            .into_iter()
            .map(|e| e.trim().to_string())
            .filter(|e| !e.is_empty())
            .collect();
        if events.is_empty() {
            events.push("*".to_string());
        }
        for ev in &events {
            if !matches!(
                ev.as_str(),
                "*" | "goal_hit" | "agent_offline" | "agent_recovered" | "5xx_spike"
            ) {
                return Err(CatalogError::Validation(format!(
                    "unknown webhook event '{ev}' (expected '*', 'goal_hit', 'agent_offline', 'agent_recovered', or '5xx_spike')"
                )));
            }
        }
        let sites: Vec<String> = sites
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let secret = secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let now = Utc::now().timestamp();
        let events_json = serde_json::to_string(&events).unwrap_or_else(|_| "[\"*\"]".into());
        let sites_json = serde_json::to_string(&sites).unwrap_or_else(|_| "[]".into());
        let conn = self.inner.store.open_write_conn()?;
        let res = conn.execute(
            "INSERT INTO db_webhooks (url, secret, events_json, sites_json, created_ts)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![url, secret, events_json, sites_json, now],
        );
        if let Err(rusqlite::Error::SqliteFailure(e, _)) = res
            && e.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return Err(CatalogError::Conflict(
                "webhook URL is already configured".to_string(),
            ));
        }
        res?;
        let id = conn.last_insert_rowid();
        self.reload_locked()?;
        Ok(ManagedWebhook {
            id: Some(id),
            url,
            has_secret: secret.is_some(),
            secret,
            events,
            sites,
            source: ConfigSource::Db,
        })
    }

    pub fn delete_webhook(&self, id: i64) -> Result<(), CatalogError> {
        let _guard = self
            .inner
            .write_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let conn = self.inner.store.open_write_conn()?;
        let affected = conn.execute("DELETE FROM db_webhooks WHERE id = ?1", [id])?;
        if affected == 0 {
            return Err(CatalogError::NotFound(format!(
                "database webhook #{id} not found"
            )));
        }
        self.reload_locked()?;
        Ok(())
    }

    /// Copy all TOML sites, goals, and webhooks into SQLite (`INSERT OR IGNORE`) so a user can
    /// remove them from `server.toml` and manage them via `/mcp` or `/settings`.
    pub fn import_from_toml(
        config: &Config,
        store: &SqliteStore,
    ) -> Result<ImportSummary, CatalogError> {
        let now = Utc::now().timestamp();
        let mut conn = store.open_write_conn()?;
        let tx = conn.transaction()?;
        let mut sites_imported = 0;
        let mut goals_imported = 0;
        let mut webhooks_imported = 0;

        for s in &config.sites {
            let domains_json = serde_json::to_string(&s.domains).unwrap_or_else(|_| "[]".into());
            let ignore_json =
                serde_json::to_string(&s.ignore_paths).unwrap_or_else(|_| "[]".into());
            sites_imported += tx.execute(
                "INSERT OR IGNORE INTO db_sites (id, domains_json, ignore_paths_json, created_ts, updated_ts)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![s.id, domains_json, ignore_json, now],
            )?;
            for g in &s.goals {
                goals_imported += tx.execute(
                    "INSERT OR IGNORE INTO db_goals (site_id, name, event, path, created_ts)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![s.id, g.name, g.event, g.path, now],
                )?;
            }
        }

        for wh in &config.server.webhooks {
            let events_json =
                serde_json::to_string(&wh.events).unwrap_or_else(|_| "[\"*\"]".into());
            let sites_json = serde_json::to_string(&wh.sites).unwrap_or_else(|_| "[]".into());
            webhooks_imported += tx.execute(
                "INSERT OR IGNORE INTO db_webhooks (url, secret, events_json, sites_json, created_ts)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![wh.url, wh.secret, events_json, sites_json, now],
            )?;
        }

        tx.commit()?;
        Ok(ImportSummary {
            sites_imported,
            goals_imported,
            webhooks_imported,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::writer::WriterConfig;
    use tempfile::tempdir;

    fn test_store() -> (tempfile::TempDir, Arc<SqliteStore>) {
        let dir = tempdir().unwrap();
        let store = Arc::new(
            SqliteStore::open(WriterConfig {
                db_path: dir.path().join("catalog.db"),
                flush_interval_ms: 50,
                flush_batch_size: 100,
                dedup_window_secs: 10,
                retention_days: 90,
                rollup_retention_days: None,
            })
            .unwrap(),
        );
        (dir, store)
    }

    #[test]
    fn toml_wins_on_site_and_goal_collisions_while_db_goals_attach_to_toml_sites() {
        let (_dir, store) = test_store();
        let cfg = Config {
            sites: vec![SiteConfig {
                id: "alpha".into(),
                domains: vec!["alpha.example.com".into()],
                ignore_paths: default_ignore_paths(),
                goals: vec![GoalConfig {
                    name: "Signup".into(),
                    event: Some("signup".into()),
                    path: None,
                }],
                funnels: vec![],
            }],
            ..Default::default()
        };

        let catalog = RuntimeCatalog::load(&cfg, store.clone()).unwrap();

        // Cannot overwrite or delete TOML site.
        assert!(matches!(
            catalog.upsert_site("alpha", vec!["other.com".into()], None),
            Err(CatalogError::Conflict(_))
        ));
        assert!(matches!(
            catalog.delete_site("alpha"),
            Err(CatalogError::Conflict(_))
        ));

        // Cannot claim a domain already owned by TOML site.
        assert!(matches!(
            catalog.upsert_site("beta", vec!["alpha.example.com".into()], None),
            Err(CatalogError::Conflict(_))
        ));

        // Can create a new DB site and attach a DB goal to the TOML site.
        let beta = catalog
            .upsert_site("beta", vec!["beta.example.com".into()], None)
            .unwrap();
        assert_eq!(beta.source, ConfigSource::Db);
        assert!(catalog.site_for_host("beta.example.com").is_some());

        catalog
            .upsert_goal("alpha", "Pricing", None, Some("/pricing".into()))
            .unwrap();
        let alpha = catalog
            .sites()
            .into_iter()
            .find(|s| s.id == "alpha")
            .unwrap();
        assert_eq!(alpha.goals.len(), 2);
        assert_eq!(alpha.goals[0].source, ConfigSource::Toml);
        assert_eq!(alpha.goals[1].source, ConfigSource::Db);

        // Cannot overwrite or delete TOML goal, but can delete DB goal.
        assert!(matches!(
            catalog.upsert_goal("alpha", "signup", Some("other".into()), None),
            Err(CatalogError::Conflict(_))
        ));
        assert!(matches!(
            catalog.delete_goal("alpha", "Signup"),
            Err(CatalogError::Conflict(_))
        ));
        catalog.delete_goal("alpha", "Pricing").unwrap();

        // Can delete DB site.
        catalog.delete_site("beta").unwrap();
        assert!(!catalog.has_site("beta"));

        // Webhook CRUD + TOML import.
        let wh = catalog
            .add_webhook(
                "https://hooks.example.com/v1/abc",
                Some("sec".into()),
                vec!["goal_hit".into()],
                vec![],
            )
            .unwrap();
        assert_eq!(wh.source, ConfigSource::Db);
        assert_eq!(catalog.webhooks().len(), 1);
        catalog.delete_webhook(wh.id.unwrap()).unwrap();
        assert!(catalog.webhooks().is_empty());

        let summary = RuntimeCatalog::import_from_toml(&cfg, &store).unwrap();
        assert_eq!(summary.sites_imported, 1);
        assert_eq!(summary.goals_imported, 1);

        // Trailing-dot localhost & private IP webhooks are rejected.
        assert!(matches!(
            catalog.add_webhook("http://localhost.:8080/hook", None, vec![], vec![]),
            Err(CatalogError::Validation(_))
        ));
        assert!(matches!(
            catalog.add_webhook("http://169.254.169.254/latest", None, vec![], vec![]),
            Err(CatalogError::Validation(_))
        ));

        // Case-insensitive DB goal duplicate check.
        let gamma = catalog
            .upsert_site("gamma", vec!["gamma.example.com".into()], None)
            .unwrap();
        assert_eq!(gamma.id, "gamma");
        catalog
            .upsert_goal("gamma", "Pricing", None, Some("/pricing".into()))
            .unwrap();
        assert!(matches!(
            catalog.upsert_goal("gamma", "pricing", None, Some("/pricing".into())),
            Err(CatalogError::Conflict(_))
        ));
    }
}
