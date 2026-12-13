use crate::agents::AgentEntry;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid configuration: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Standalone,
    Server,
    Agent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<SiteConfig>,
    #[serde(default)]
    pub agent: AgentConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::Standalone,
            server: ServerConfig::default(),
            sites: default_sites(),
            agent: AgentConfig::default(),
        }
    }
}

fn default_sites() -> Vec<SiteConfig> {
    vec![SiteConfig {
        id: "default".to_string(),
        domains: vec![],
        ignore_paths: default_ignore_paths(),
        goals: vec![],
        funnels: vec![],
    }]
}

pub fn default_ignore_paths() -> Vec<String> {
    vec![
        "/healthz".to_string(),
        "/metrics".to_string(),
        "/favicon.ico".to_string(),
        "/d.js".to_string(),
        "/_d.js".to_string(),
        "/_d".to_string(),
        "/t.gif".to_string(),
        "/api/event".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_db_path")]
    pub db_path: PathBuf,
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    #[serde(default = "default_flush_batch_size")]
    pub flush_batch_size: usize,
    #[serde(default = "default_dedup_window_secs")]
    pub dedup_window_secs: i64,
    #[serde(default)]
    pub admin_token: String,
    /// Optional Argon2id PHC password hash (`derecho hash-password`) for human dashboard sign-in.
    #[serde(default)]
    pub admin_password_hash: String,
    #[serde(default)]
    pub agent_tokens: Vec<String>,
    #[serde(default)]
    pub geoip_db_path: Option<PathBuf>,
    #[serde(default)]
    pub asn_db_path: Option<PathBuf>,
    #[serde(default)]
    pub ignore_ips: Vec<String>,
    #[serde(default)]
    pub ignore_user_agents: Vec<String>,
    /// Optional list of agent IDs expected to report to this hub (flagged if missing in Fleet Health).
    #[serde(default)]
    pub expected_agents: Vec<String>,
    /// Optional outbound HTTP webhooks (`goal_hit`, `agent_offline`, `agent_recovered`, `5xx_spike`, or `*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhooks: Vec<WebhookConfig>,
    /// Optional additional trusted reverse-proxy IPs/CIDRs (loopback is always trusted).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Automatically download & hot-reload monthly DB-IP City/ASN Lite `.mmdb` databases when `geoip_db_path` is set.
    #[serde(default = "default_true")]
    pub auto_update_geoip: bool,
    /// Automatically download & verify the signed agent catalog feed daily on the hub.
    #[serde(default = "default_true")]
    pub auto_update_catalog: bool,
    /// Optional override URL for the signed agent catalog feed (defaults to `https://dl.derecho.dev/catalog.json`).
    #[serde(default)]
    pub catalog_url: Option<String>,
    /// Site-owner custom agent catalog entries layered on top of the active feed/floor catalog.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_agents: Vec<AgentEntry>,
}

fn default_true() -> bool {
    true
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            db_path: default_db_path(),
            retention_days: default_retention_days(),
            flush_interval_ms: default_flush_interval_ms(),
            flush_batch_size: default_flush_batch_size(),
            dedup_window_secs: default_dedup_window_secs(),
            admin_token: String::new(),
            admin_password_hash: String::new(),
            agent_tokens: vec![],
            geoip_db_path: None,
            asn_db_path: None,
            ignore_ips: vec![],
            ignore_user_agents: vec![],
            expected_agents: vec![],
            webhooks: vec![],
            trusted_proxies: vec![],
            auto_update_geoip: true,
            auto_update_catalog: true,
            catalog_url: None,
            custom_agents: vec![],
        }
    }
}

fn default_bind() -> String {
    "127.0.0.1:8090".to_string()
}
fn default_db_path() -> PathBuf {
    PathBuf::from("./derecho.db")
}
fn default_retention_days() -> u32 {
    90
}
fn default_flush_interval_ms() -> u64 {
    1000
}
fn default_flush_batch_size() -> usize {
    500
}
fn default_dedup_window_secs() -> i64 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GoalConfig {
    /// Human-readable label shown on the dashboard (e.g., "Quote Submitted").
    pub name: String,
    /// Optional page path match (exact match, or prefix match when ending with `*`).
    #[serde(default)]
    pub path: Option<String>,
    /// Optional custom event name match (fired via `window.derecho("event_name")`).
    #[serde(default)]
    pub event: Option<String>,
}

impl GoalConfig {
    /// Returns true if an event with `(path, event_name)` satisfies this goal.
    pub fn matches(&self, path: &str, event_name: Option<&str>) -> bool {
        if let Some(ref ev) = self.event {
            return event_name == Some(ev.as_str());
        }
        if let Some(ref p) = self.path {
            if event_name.is_some() {
                return false;
            }
            if let Some(prefix) = p.strip_suffix('*') {
                return path.starts_with(prefix);
            }
            return path == p;
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    /// Destination HTTP(S) URL for JSON webhook POSTs.
    pub url: String,
    /// Subscribed event types: `goal_hit`, `agent_offline`, `agent_recovered`, `5xx_spike`, or `*`.
    #[serde(default = "default_webhook_events")]
    pub events: Vec<String>,
    /// Optional site ID filter (empty = all sites).
    #[serde(default)]
    pub sites: Vec<String>,
    /// Optional shared secret for HMAC-SHA256 signing (`X-Derecho-Signature: sha256=<hex>`).
    #[serde(default)]
    pub secret: Option<String>,
}

fn default_webhook_events() -> Vec<String> {
    vec![
        "goal_hit".to_string(),
        "agent_offline".to_string(),
        "agent_recovered".to_string(),
        "5xx_spike".to_string(),
    ]
}

impl WebhookConfig {
    pub fn subscribes(&self, event_type: &str, site_id: Option<&str>) -> bool {
        let ev_ok = self.events.iter().any(|e| e == "*" || e == event_type);
        if !ev_ok {
            return false;
        }
        if self.sites.is_empty() {
            return true;
        }
        match site_id {
            Some(sid) => self.sites.iter().any(|s| s == sid),
            None => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SiteFunnelStepConfig {
    /// Human-readable label shown for this funnel step (e.g., "Pricing").
    pub label: String,
    /// Optional page path match (exact match, or prefix match when ending with `*`).
    #[serde(default)]
    pub path: Option<String>,
    /// Optional custom event name match (fired via `window.derecho("event_name")`).
    #[serde(default)]
    pub event: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SiteFunnelConfig {
    /// Human-readable funnel name (e.g., "Signup Flow").
    pub name: String,
    /// Ordered steps visitors must complete in sequence within the reporting window.
    #[serde(default)]
    pub steps: Vec<SiteFunnelStepConfig>,
}

impl SiteFunnelConfig {
    /// Convert TOML funnel config into the query engine's `FunnelConfig` format.
    pub fn to_query_config(&self) -> Option<crate::storage::query::FunnelConfig> {
        let steps: Vec<crate::storage::query::FunnelStepConfig> = self
            .steps
            .iter()
            .filter_map(|s| {
                let (kind, target) = if let Some(ref ev) = s.event {
                    ("event".to_string(), ev.trim().to_string())
                } else {
                    let p = s.path.as_deref()?;
                    ("page".to_string(), p.trim().to_string())
                };
                if target.is_empty() {
                    return None;
                }
                let label = if s.label.trim().is_empty() {
                    target.clone()
                } else {
                    s.label.trim().to_string()
                };
                Some(crate::storage::query::FunnelStepConfig {
                    label,
                    kind,
                    target,
                })
            })
            .collect();
        if steps.len() < 2 || self.name.trim().is_empty() {
            return None;
        }
        Some(crate::storage::query::FunnelConfig {
            name: self.name.trim().to_string(),
            steps,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    pub id: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default = "default_ignore_paths")]
    pub ignore_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub goals: Vec<GoalConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub funnels: Vec<SiteFunnelConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    CaddyJson,
    NginxJson,
    NginxCombined,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSourceConfig {
    pub format: LogFormat,
    pub path: PathBuf,
    #[serde(alias = "site_id", default = "default_site_id")]
    pub default_site_id: String,
}

fn default_site_id() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default = "default_agent_id")]
    pub agent_id: String,
    #[serde(default = "default_hub_url")]
    pub hub_url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default = "default_spool_path")]
    pub spool_path: PathBuf,
    #[serde(default = "default_spool_max_mb")]
    pub spool_max_mb: u64,
    /// Advisory size per log in MiB. Defaults to 1024, zero disables it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_warn_mb: Option<u64>,
    /// Seconds without committed progress while complete records wait. Zero disables warnings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_stall_secs: Option<u64>,
    #[serde(default = "default_agent_flush_ms")]
    pub flush_interval_ms: u64,
    #[serde(default = "default_flush_batch_size")]
    pub batch_size: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<LogSourceConfig>,
    #[serde(default)]
    pub geoip_db_path: Option<PathBuf>,
    #[serde(default)]
    pub asn_db_path: Option<PathBuf>,
    #[serde(default)]
    pub ignore_ips: Vec<String>,
    #[serde(default)]
    pub ignore_user_agents: Vec<String>,
    /// Optional local HTTP listener for first-party JS/pixel collection on this box
    /// (e.g. `"127.0.0.1:8091"` or `"unix:/run/derecho/agent.sock"`).
    #[serde(default)]
    pub listen: Option<String>,
    /// Optional additional trusted reverse-proxy IPs/CIDRs for `agent.listen` (loopback & Unix sockets are always trusted).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Automatically download & hot-reload monthly DB-IP City/ASN Lite `.mmdb` databases when `geoip_db_path` is set.
    #[serde(default = "default_true")]
    pub auto_update_geoip: bool,
}

impl AgentConfig {
    pub fn stall_seconds(&self) -> u64 {
        self.log_stall_secs.unwrap_or(300)
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            agent_id: default_agent_id(),
            hub_url: default_hub_url(),
            token: String::new(),
            spool_path: default_spool_path(),
            spool_max_mb: default_spool_max_mb(),
            log_warn_mb: None,
            log_stall_secs: None,
            flush_interval_ms: default_agent_flush_ms(),
            batch_size: default_flush_batch_size(),
            sources: vec![],
            geoip_db_path: None,
            asn_db_path: None,
            ignore_ips: vec![],
            ignore_user_agents: vec![],
            listen: None,
            trusted_proxies: vec![],
            auto_update_geoip: true,
        }
    }
}

fn default_agent_id() -> String {
    "local-agent".to_string()
}
fn default_hub_url() -> String {
    "http://127.0.0.1:8090".to_string()
}
fn default_spool_path() -> PathBuf {
    PathBuf::from("./derecho-spool.db")
}
fn default_spool_max_mb() -> u64 {
    50
}
fn default_agent_flush_ms() -> u64 {
    2000
}

impl Config {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        for site in &self.sites {
            if site.id.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "site id cannot be empty".to_string(),
                ));
            }
            for goal in &site.goals {
                if goal.name.trim().is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "goal name cannot be empty on site '{}'",
                        site.id
                    )));
                }
                let has_path = match &goal.path {
                    Some(p) if p.trim().is_empty() => {
                        return Err(ConfigError::Validation(format!(
                            "goal '{}' on site '{}' has an empty path",
                            goal.name, site.id
                        )));
                    }
                    Some(_) => true,
                    None => false,
                };
                let has_event = match &goal.event {
                    Some(e) if e.trim().is_empty() => {
                        return Err(ConfigError::Validation(format!(
                            "goal '{}' on site '{}' has an empty event",
                            goal.name, site.id
                        )));
                    }
                    Some(_) => true,
                    None => false,
                };
                if has_path == has_event {
                    return Err(ConfigError::Validation(format!(
                        "goal '{}' on site '{}' must set exactly one of path or event",
                        goal.name, site.id
                    )));
                }
            }
            for funnel in &site.funnels {
                if funnel.name.trim().is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "funnel name cannot be empty on site '{}'",
                        site.id
                    )));
                }
                if funnel.steps.len() < 2 {
                    return Err(ConfigError::Validation(format!(
                        "funnel '{}' on site '{}' must have at least 2 steps",
                        funnel.name, site.id
                    )));
                }
                for (idx, step) in funnel.steps.iter().enumerate() {
                    let has_path = match &step.path {
                        Some(p) if p.trim().is_empty() => {
                            return Err(ConfigError::Validation(format!(
                                "funnel '{}' step {} on site '{}' has an empty path",
                                funnel.name,
                                idx + 1,
                                site.id
                            )));
                        }
                        Some(_) => true,
                        None => false,
                    };
                    let has_event = match &step.event {
                        Some(e) if e.trim().is_empty() => {
                            return Err(ConfigError::Validation(format!(
                                "funnel '{}' step {} on site '{}' has an empty event",
                                funnel.name,
                                idx + 1,
                                site.id
                            )));
                        }
                        Some(_) => true,
                        None => false,
                    };
                    if has_path == has_event {
                        return Err(ConfigError::Validation(format!(
                            "funnel '{}' step {} on site '{}' must set exactly one of path or event",
                            funnel.name,
                            idx + 1,
                            site.id
                        )));
                    }
                }
            }
        }
        for wh in &self.server.webhooks {
            let parsed = url::Url::parse(&wh.url).map_err(|e| {
                ConfigError::Validation(format!("invalid webhook url '{}': {e}", wh.url))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(ConfigError::Validation(format!(
                    "webhook url '{}' must be a valid http:// or https:// URL",
                    wh.url
                )));
            }
            for ev in &wh.events {
                if !matches!(
                    ev.as_str(),
                    "*" | "goal_hit" | "agent_offline" | "agent_recovered" | "5xx_spike"
                ) {
                    return Err(ConfigError::Validation(format!(
                        "unknown webhook event '{ev}' in webhook '{}'",
                        wh.url
                    )));
                }
            }
        }
        if !self.server.admin_password_hash.is_empty() {
            crate::auth::validate_password_hash(&self.server.admin_password_hash)
                .map_err(ConfigError::Validation)?;
        }
        if self.server.flush_batch_size == 0 {
            return Err(ConfigError::Validation(
                "server.flush_batch_size must be > 0".to_string(),
            ));
        }
        if self.server.dedup_window_secs < 0 {
            return Err(ConfigError::Validation(
                "server.dedup_window_secs must be >= 0".to_string(),
            ));
        }
        if let Some(ref url) = self.server.catalog_url {
            let parsed = url::Url::parse(url).map_err(|e| {
                ConfigError::Validation(format!("invalid server.catalog_url '{url}': {e}"))
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(ConfigError::Validation(format!(
                    "server.catalog_url '{url}' must be a valid http:// or https:// URL"
                )));
            }
        }
        for agent in &self.server.custom_agents {
            agent.validate().map_err(ConfigError::Validation)?;
        }
        if self.mode == Mode::Agent {
            let max = crate::wire::MAX_BATCH_EVENTS;
            if !(1..=max).contains(&self.agent.batch_size) {
                return Err(ConfigError::Validation(format!(
                    "agent.batch_size must be between 1 and {max}"
                )));
            }
            if self.agent.hub_url.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "agent.hub_url is required in agent mode".to_string(),
                ));
            }
            if self.agent.agent_id.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "agent.agent_id is required in agent mode".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Resolve a request `Host` header (optional port stripped) to a configured `site_id`.
    pub fn site_for_host<'a>(&'a self, host: &str, fallback: &'a str) -> &'a str {
        let clean_host = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim()
            .to_ascii_lowercase();
        for site in &self.sites {
            if site
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&clean_host))
            {
                return &site.id;
            }
        }
        fallback
    }

    pub fn site(&self, site_id: &str) -> Option<&SiteConfig> {
        self.sites.iter().find(|s| s.id == site_id)
    }

    pub fn has_site(&self, site_id: &str) -> bool {
        self.site(site_id).is_some()
    }

    pub fn is_ip_ignored(&self, ip_str: &str) -> bool {
        ip_matches_list(ip_str, &self.agent.ignore_ips)
            || ip_matches_list(ip_str, &self.server.ignore_ips)
    }

    pub fn is_ua_ignored(&self, ua: &str) -> bool {
        ua_matches_list(ua, &self.agent.ignore_user_agents)
            || ua_matches_list(ua, &self.server.ignore_user_agents)
    }
}

fn ip_matches_list(ip_str: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let Ok(ip) = ip_str.trim().parse::<std::net::IpAddr>() else {
        return false;
    };
    let ip = ip.to_canonical();
    for pat in patterns {
        let p = pat.trim();
        if p.is_empty() {
            continue;
        }
        if let Ok(net) = p.parse::<ipnet::IpNet>() {
            if net.contains(&ip) {
                return true;
            }
        } else if let Ok(exact) = p.parse::<std::net::IpAddr>()
            && exact.to_canonical() == ip
        {
            return true;
        }
    }
    false
}

fn ua_matches_list(ua: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let ua_lower = ua.to_ascii_lowercase();
    patterns.iter().any(|p| {
        let needle = p.trim().to_ascii_lowercase();
        !needle.is_empty() && ua_lower.contains(&needle)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = Config::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.mode, Mode::Standalone);
    }

    #[test]
    fn host_routing_strips_port_and_matches_case_insensitively() {
        let mut cfg = Config::default();
        cfg.sites.push(SiteConfig {
            id: "blog".into(),
            domains: vec!["Blog.Example.com".into()],
            ignore_paths: vec![],
            goals: vec![],
            funnels: vec![],
        });
        assert_eq!(cfg.site_for_host("blog.example.com:443", "default"), "blog");
        assert_eq!(cfg.site_for_host("unknown.test", "default"), "default");
    }

    #[test]
    fn funnel_config_validation_and_conversion() {
        let valid_toml = r#"
mode = "standalone"

[[sites]]
id = "app"
  [[sites.funnels]]
  name = "Signup Flow"
    [[sites.funnels.steps]]
    label = "Pricing"
    path = "/pricing"
    [[sites.funnels.steps]]
    label = "Signup"
    event = "signup"
"#;
        let cfg: Config = toml::from_str(valid_toml).unwrap();
        cfg.validate().unwrap();
        let q = cfg.sites[0].funnels[0].to_query_config().unwrap();
        assert_eq!(q.name, "Signup Flow");
        assert_eq!(q.steps.len(), 2);
        assert_eq!(q.steps[0].kind, "page");
        assert_eq!(q.steps[1].kind, "event");

        // Rejects fewer than 2 steps
        let one_step = r#"
mode = "standalone"
[[sites]]
id = "app"
  [[sites.funnels]]
  name = "Too Short"
    [[sites.funnels.steps]]
    label = "Only One"
    path = "/"
"#;
        let bad: Config = toml::from_str(one_step).unwrap();
        assert!(bad.validate().is_err());

        // Rejects step setting both path and event
        let both = r#"
mode = "standalone"
[[sites]]
id = "app"
  [[sites.funnels]]
  name = "Ambiguous"
    [[sites.funnels.steps]]
    label = "Step 1"
    path = "/"
    event = "click"
    [[sites.funnels.steps]]
    label = "Step 2"
    path = "/done"
"#;
        let bad2: Config = toml::from_str(both).unwrap();
        assert!(bad2.validate().is_err());
    }

    #[test]
    fn log_source_accepts_site_id_alias_and_rejects_unknown_fields() {
        let toml_ok = r#"
mode = "agent"

[agent]
hub_url = "https://analytics.example.com"
token = "tok"

[[agent.sources]]
site_id = "derecho"
path = "/var/log/nginx/derecho.log"
format = "nginx_combined"
"#;
        let mut cfg: Config = toml::from_str(toml_ok).unwrap();
        assert_eq!(cfg.agent.sources[0].default_site_id, "derecho");

        for size in [0, 5001] {
            cfg.agent.batch_size = size;
            assert!(cfg.validate().is_err());
        }

        let toml_typo = r#"
mode = "agent"

[[agent.sources]]
siet_id = "derecho"
path = "/var/log/nginx/derecho.log"
format = "nginx_combined"
"#;
        assert!(toml::from_str::<Config>(toml_typo).is_err());
    }

    #[test]
    fn serialized_default_configs_allow_appending_all_struct_tables() {
        for mode in [Mode::Standalone, Mode::Server, Mode::Agent] {
            let mut cfg = Config {
                mode,
                ..Config::default()
            };
            if matches!(mode, Mode::Agent) {
                cfg.sites.clear();
            }
            let base = toml::to_string_pretty(&cfg).unwrap();
            let mut combined = base;
            if matches!(mode, Mode::Agent) {
                combined.push_str(
                    r#"
[[sites]]
id = "mysite"
domains = ["example.com"]
"#,
                );
            }
            combined.push_str(
                r#"
[[sites.goals]]
name = "Signup"
event = "signup"

[[sites.funnels]]
name = "Flow"
  [[sites.funnels.steps]]
  label = "Home"
  path = "/"
  [[sites.funnels.steps]]
  label = "Done"
  event = "signup"

[[server.webhooks]]
url = "https://example.com/hook"
events = ["goal_hit"]

[[server.custom_agents]]
id = "my-bot"
name = "MyBot"
role = "crawler"
ua_tokens = ["mybot/"]

[[agent.sources]]
format = "nginx_combined"
path = "/var/log/nginx/access.log"
default_site_id = "default"
"#,
            );
            let parsed: Config = toml::from_str(&combined).unwrap_or_else(|e| {
                panic!("failed to parse appended TOML for {mode:?}: {e}\n{combined}")
            });
            assert_eq!(parsed.agent.sources.len(), 1);
            assert_eq!(parsed.server.webhooks.len(), 1);
            assert_eq!(parsed.server.custom_agents.len(), 1);
        }
    }

    #[test]
    fn config_example_toml_parses_cleanly() {
        let raw = include_str!("../../../config.example.toml");
        let cfg: Config = toml::from_str(raw).expect("config.example.toml should parse");
        assert!(cfg.validate().is_ok());
    }
}
