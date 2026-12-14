use crate::wire::TrafficKind;
use ipnet::IpNet;
use minisign_verify::{PublicKey as MinisignPublicKey, Signature as MinisignSignature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, RwLock};

const BUILTIN_CATALOG_JSON: &str = include_str!("../data/agent_catalog.json");

/// Dedicated Ed25519 minisign public key (primary, key ID `454714EA3EC897A6`) for verifying
/// signed Derecho agent catalog feeds (`dl.derecho.dev/catalog/latest.json` and Cloud live feed).
pub const CATALOG_MINISIGN_PUBLIC_KEY: &str =
    "RWSml8g+6hRHRbmZXINnCNiiItmOMOeLhWhvvLIEJJqB0S6Uw1L+/T+P";
/// Dedicated backup Ed25519 minisign public key (key ID `B5F4B4D69C5B7864`) for zero-downtime key rotation.
pub const CATALOG_MINISIGN_BACKUP_PUBLIC_KEY: &str =
    "RWRkeFuc1rT0tQAeX64YFqWYr8CXdTMAajYvJDPssFJQr2c6gIxZse/S";
/// Default public feed URL for open-source Derecho hubs (30-day delayed, CC BY 4.0).
pub const DEFAULT_PUBLIC_CATALOG_URL: &str = "https://dl.derecho.dev/catalog/latest.json";
/// Highest catalog `schema_version` supported by this build.
pub const CATALOG_SCHEMA_VERSION: u32 = 1;
/// Reject feeds whose integer `catalog_version` jumps more than 100,000 above the held version.
pub const MAX_CATALOG_VERSION_JUMP: u64 = 100_000;

fn default_feed() -> String {
    "public".to_string()
}

fn default_schema_version() -> u32 {
    CATALOG_SCHEMA_VERSION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    /// Interactive assistant fetching a page live on behalf of a person.
    Assistant,
    /// Builds a live answer / search index.
    Search,
    /// Training or bulk collection crawler.
    #[default]
    Crawler,
    /// Uptime / health monitor.
    Monitor,
    /// Generic bot, HTTP client, social previewer, scanner, or unknown future role.
    #[serde(other)]
    Other,
}

impl AgentRole {
    pub fn is_assistant(self) -> bool {
        matches!(self, Self::Assistant)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assistant => "assistant",
            Self::Search => "search",
            Self::Crawler => "crawler",
            Self::Monitor => "monitor",
            Self::Other => "other",
        }
    }

    pub fn display_label(self) -> &'static str {
        match self {
            Self::Assistant => "Assistant",
            Self::Search => "Search",
            Self::Crawler => "Crawler",
            Self::Monitor => "Monitor",
            Self::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AddressPolicy {
    /// An address outside the published range means impersonation.
    Strict,
    /// An address outside the published range means "cannot verify" (also fallback for future policies).
    #[default]
    #[serde(other)]
    Advisory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub operator: String,
    pub role: AgentRole,
    #[serde(default)]
    pub ua_tokens: Vec<String>,
    #[serde(default)]
    pub signers: Vec<String>,
    #[serde(default)]
    pub address_feed: Option<String>,
    #[serde(default)]
    pub fallback_cidrs: Vec<String>,
    #[serde(default)]
    pub address_policy: AddressPolicy,
    /// Whether this agent counts as an AI agent (`TrafficKind::AiCrawler`) vs generic bot (`TrafficKind::Bot`).
    /// Defaults to `true` for `Assistant | Search | Crawler` and `false` for `Monitor | Other`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<bool>,
    /// Minimum Derecho binary version required to load this entry (e.g. `"0.2.3"`).
    /// Older hubs skip entries whose `min_derecho` is newer than their own version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_derecho: Option<String>,
}

impl AgentEntry {
    pub fn is_ai(&self) -> bool {
        self.ai.unwrap_or(matches!(
            self.role,
            AgentRole::Assistant | AgentRole::Search | AgentRole::Crawler
        ))
    }

    pub fn traffic_kind(&self) -> TrafficKind {
        if self.is_ai() {
            TrafficKind::AiCrawler
        } else {
            TrafficKind::Bot
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("agent entry id must not be empty".to_string());
        }
        if self.name.trim().is_empty() {
            return Err(format!("agent '{}' name must not be empty", self.id));
        }
        if self.ua_tokens.is_empty() && self.signers.is_empty() {
            return Err(format!(
                "agent '{}' must declare at least one ua_token or signer",
                self.id
            ));
        }
        for tok in &self.ua_tokens {
            if tok.trim().is_empty() {
                return Err(format!("agent '{}' has an empty ua_token", self.id));
            }
        }
        for signer in &self.signers {
            if normalize_signer_host(signer).is_none() {
                return Err(format!(
                    "agent '{}' has invalid signer '{}'",
                    self.id, signer
                ));
            }
        }
        if let Some(ref feed_url) = self.address_feed {
            let parsed = url::Url::parse(feed_url).map_err(|e| {
                format!(
                    "agent '{}' has invalid address_feed '{feed_url}': {e}",
                    self.id
                )
            })?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(format!(
                    "agent '{}' address_feed '{feed_url}' must be a valid http:// or https:// URL",
                    self.id
                ));
            }
        }
        for cidr in &self.fallback_cidrs {
            if cidr.trim().parse::<IpNet>().is_err() {
                return Err(format!("agent '{}' has invalid CIDR '{}'", self.id, cidr));
            }
        }
        Ok(())
    }
}

/// Single-file signed catalog envelope published to `catalog/latest.json` and `catalog/v{N}.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEnvelope {
    /// Canonical JSON serialization of `AgentCatalog` (exact bytes covered by `signature`).
    pub payload: String,
    /// Standard minisign signature over `payload.as_bytes()` with trusted comment `derecho catalog ...`.
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCatalog {
    #[serde(default = "default_feed")]
    pub feed: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_version: Option<u64>,
    #[serde(default)]
    pub classification_hash: String,
    #[serde(default, alias = "issued_at", skip_serializing_if = "Option::is_none")]
    pub updated_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribution: Option<String>,
    pub agents: Vec<AgentEntry>,
}

impl AgentCatalog {
    /// Canonical version string: integer `catalog_version` if present, else legacy `version`.
    pub fn effective_version_string(&self) -> String {
        if let Some(n) = self.catalog_version {
            n.to_string()
        } else {
            self.version.clone()
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version == 0 || self.schema_version > CATALOG_SCHEMA_VERSION {
            return Err(format!(
                "unsupported catalog schema_version {} (max supported: {CATALOG_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if self.effective_version_string().trim().is_empty() {
            return Err("agent catalog version must not be empty".to_string());
        }
        if self.agents.is_empty() {
            return Err("agent catalog must contain at least one agent".to_string());
        }
        for entry in &self.agents {
            entry.validate()?;
        }
        Ok(())
    }
}

/// Compute the deterministic `classification_hash` (SHA-256 hex) over classification-affecting
/// fields only: `id`, `role`, `ua_tokens`, `signers`, `address_feed`, `fallback_cidrs`,
/// `address_policy`, and `is_ai()`. Metadata-only edits leave this hash unchanged.
pub fn compute_classification_hash(agents: &[AgentEntry]) -> String {
    let mut rows: Vec<String> = agents
        .iter()
        .map(|a| {
            let mut toks: Vec<String> = a
                .ua_tokens
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .collect();
            toks.sort();
            toks.dedup();
            let mut signers: Vec<String> = a
                .signers
                .iter()
                .filter_map(|s| normalize_signer_host(s))
                .collect();
            signers.sort();
            signers.dedup();
            let mut cidrs: Vec<String> = a
                .fallback_cidrs
                .iter()
                .map(|c| c.trim().to_string())
                .collect();
            cidrs.sort();
            cidrs.dedup();
            format!(
                "{}|{}|{}|{}|{}|{}|{:?}|{}",
                a.id.to_ascii_lowercase(),
                a.role.as_str(),
                toks.join(","),
                signers.join(","),
                a.address_feed.as_deref().unwrap_or(""),
                cidrs.join(","),
                a.address_policy,
                a.is_ai()
            )
        })
        .collect();
    rows.sort();
    let mut hasher = Sha256::new();
    for row in rows {
        hasher.update(row.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn parse_semver_triple(v: &str) -> Option<(u64, u64, u64)> {
    let clean = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let core = clean.split('-').next().unwrap_or(clean);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

fn entry_supported_by_current_derecho(entry: &AgentEntry) -> bool {
    let Some(ref min_ver) = entry.min_derecho else {
        return true;
    };
    let Some(req) = parse_semver_triple(min_ver) else {
        return true;
    };
    let Some(cur) = parse_semver_triple(env!("CARGO_PKG_VERSION")) else {
        return true;
    };
    cur >= req
}

/// Verify a single-file signed `CatalogEnvelope` against one or more minisign public keys
/// (primary + backup), parse its `AgentCatalog`, and validate schema & classification hash.
pub fn verify_catalog_envelope(raw_json: &[u8], pubkeys: &[&str]) -> Result<AgentCatalog, String> {
    let envelope: CatalogEnvelope = serde_json::from_slice(raw_json)
        .map_err(|e| format!("invalid catalog envelope JSON: {e}"))?;
    let sig = MinisignSignature::decode(&envelope.signature)
        .map_err(|e| format!("malformed catalog minisign signature: {e}"))?;
    let trusted_comment = sig.trusted_comment();
    if !trusted_comment.starts_with("derecho catalog ") {
        return Err(format!(
            "unexpected catalog signature trusted comment: {trusted_comment:?}"
        ));
    }

    let mut verified = false;
    for pk_b64 in pubkeys {
        let Ok(pk) = MinisignPublicKey::from_base64(pk_b64) else {
            continue;
        };
        if pk.verify(envelope.payload.as_bytes(), &sig, false).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        return Err("catalog minisign signature verification failed".to_string());
    }

    let mut catalog: AgentCatalog = serde_json::from_str(&envelope.payload)
        .map_err(|e| format!("failed to parse verified catalog payload JSON: {e}"))?;
    if catalog.version.is_empty()
        && let Some(n) = catalog.catalog_version
    {
        catalog.version = n.to_string();
    }
    catalog.validate()?;
    let computed = compute_classification_hash(&catalog.agents);
    if !catalog.classification_hash.is_empty() && catalog.classification_hash != computed {
        return Err(format!(
            "catalog classification_hash mismatch (declared {}, computed {computed})",
            catalog.classification_hash
        ));
    }
    catalog.classification_hash = computed;
    Ok(catalog)
}

#[derive(Debug, Clone)]
struct UaMatcher {
    needle: String,
    id: String,
    name: String,
    kind: TrafficKind,
    role: AgentRole,
    address_policy: AddressPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMatch {
    pub id: String,
    pub name: String,
    pub kind: TrafficKind,
    pub role: AgentRole,
    pub address_policy: AddressPolicy,
}

#[derive(Debug, Clone)]
struct CompiledAgent {
    entry: AgentEntry,
    fallback_nets: Vec<IpNet>,
}

#[derive(Debug, Clone)]
struct CompiledCatalog {
    effective: AgentCatalog,
    ai_matchers: Vec<UaMatcher>,
    bot_matchers: Vec<UaMatcher>,
    by_name_lower: HashMap<String, usize>,
    by_id_lower: HashMap<String, usize>,
    by_signer_host: HashMap<String, Option<usize>>,
    agents: Vec<CompiledAgent>,
}

impl CompiledCatalog {
    fn build(base: &AgentCatalog, overrides: &[AgentEntry]) -> Self {
        let mut merged_entries: Vec<AgentEntry> =
            Vec::with_capacity(base.agents.len() + overrides.len());

        // Custom overrides take precedence: if an override matches an existing id or name,
        // it replaces that entry in place; otherwise it is prepended ahead of the base catalog.
        let mut consumed_overrides = vec![false; overrides.len()];

        // First collect net-new overrides (not matching any base entry).
        let base_ids: HashMap<String, usize> = base
            .agents
            .iter()
            .enumerate()
            .map(|(i, a)| (a.id.to_ascii_lowercase(), i))
            .collect();
        let base_names: HashMap<String, usize> = base
            .agents
            .iter()
            .enumerate()
            .map(|(i, a)| (a.name.to_ascii_lowercase(), i))
            .collect();

        let mut base_replacements: HashMap<usize, AgentEntry> = HashMap::new();
        for (idx, ov) in overrides.iter().enumerate() {
            if let Some(&b_idx) = base_ids
                .get(&ov.id.to_ascii_lowercase())
                .or_else(|| base_names.get(&ov.name.to_ascii_lowercase()))
            {
                base_replacements.insert(b_idx, ov.clone());
                consumed_overrides[idx] = true;
            }
        }

        for (idx, ov) in overrides.iter().enumerate() {
            if !consumed_overrides[idx] && entry_supported_by_current_derecho(ov) {
                merged_entries.push(ov.clone());
            }
        }
        for (b_idx, entry) in base.agents.iter().enumerate() {
            let chosen = base_replacements.get(&b_idx).unwrap_or(entry);
            if entry_supported_by_current_derecho(chosen) {
                merged_entries.push(chosen.clone());
            }
        }

        let base_ver_str = base.effective_version_string();
        let effective_version = if overrides.is_empty() {
            base_ver_str
        } else {
            let hash_hex = short_override_hash(overrides);
            format!("{base_ver_str}+cfg-{hash_hex}")
        };
        let classification_hash = compute_classification_hash(&merged_entries);

        let mut ai_matchers = Vec::new();
        let mut bot_matchers = Vec::new();
        let mut by_name_lower = HashMap::new();
        let mut by_id_lower = HashMap::new();
        let mut by_signer_host = HashMap::new();
        let mut compiled_agents = Vec::with_capacity(merged_entries.len());

        for (idx, entry) in merged_entries.iter().enumerate() {
            let kind = entry.traffic_kind();
            let target_matchers = if entry.is_ai() {
                &mut ai_matchers
            } else {
                &mut bot_matchers
            };
            for tok in &entry.ua_tokens {
                target_matchers.push(UaMatcher {
                    needle: tok.to_ascii_lowercase(),
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    kind,
                    role: entry.role,
                    address_policy: entry.address_policy,
                });
            }

            by_name_lower.insert(entry.name.to_ascii_lowercase(), idx);
            by_id_lower.insert(entry.id.to_ascii_lowercase(), idx);

            for signer in &entry.signers {
                if let Some(host) = normalize_signer_host(signer) {
                    // Shared operator keys cannot identify a specific product.
                    by_signer_host
                        .entry(host)
                        .and_modify(|old| {
                            if *old != Some(idx) {
                                *old = None;
                            }
                        })
                        .or_insert(Some(idx));
                }
            }

            let fallback_nets = entry
                .fallback_cidrs
                .iter()
                .filter_map(|c| c.trim().parse::<IpNet>().ok())
                .collect();

            compiled_agents.push(CompiledAgent {
                entry: entry.clone(),
                fallback_nets,
            });
        }

        // Stable-sort by descending token length so more-specific tokens (e.g. "claude-searchbot"
        // or "gptbot-research") always win over shorter prefixes while preserving override order on ties.
        ai_matchers.sort_by_key(|a| std::cmp::Reverse(a.needle.len()));
        bot_matchers.sort_by_key(|a| std::cmp::Reverse(a.needle.len()));

        Self {
            effective: AgentCatalog {
                feed: base.feed.clone(),
                schema_version: base.schema_version,
                version: effective_version,
                catalog_version: base.catalog_version,
                classification_hash,
                updated_ts: base.updated_ts,
                expires: base.expires,
                license: base.license.clone(),
                attribution: base.attribution.clone(),
                agents: merged_entries,
            },
            ai_matchers,
            bot_matchers,
            by_name_lower,
            by_id_lower,
            by_signer_host,
            agents: compiled_agents,
        }
    }
}

fn short_override_hash(overrides: &[AgentEntry]) -> String {
    let serialized = serde_json::to_vec(overrides).unwrap_or_default();
    let digest = Sha256::digest(&serialized);
    hex::encode(&digest[..4])
}

/// Extract a lowercase hostname from a `Signature-Agent` URL (e.g. `https://chatgpt.com` -> `chatgpt.com`)
/// or accept a bare lowercase hostname.
pub fn normalize_signer_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if trimmed.contains("://") {
        url::Url::parse(trimmed)
            .ok()?
            .host_str()?
            .to_ascii_lowercase()
    } else {
        trimmed.trim_end_matches('/').to_ascii_lowercase()
    };
    if host.is_empty() || host.len() > 64 {
        return None;
    }
    if host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        Some(host)
    } else {
        None
    }
}

struct CatalogState {
    base: AgentCatalog,
    overrides: Vec<AgentEntry>,
    compiled: CompiledCatalog,
}

/// Parse the compiled-in floor catalog (`data/agent_catalog.json`).
pub fn builtin_catalog() -> AgentCatalog {
    serde_json::from_str(BUILTIN_CATALOG_JSON)
        .expect("compiled-in data/agent_catalog.json must be valid JSON")
}

static ACTIVE_CATALOG: LazyLock<RwLock<CatalogState>> = LazyLock::new(|| {
    let base = builtin_catalog();
    let compiled = CompiledCatalog::build(&base, &[]);
    RwLock::new(CatalogState {
        base,
        overrides: Vec::new(),
        compiled,
    })
});

/// Result of a checked catalog swap against the active base catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogSwapResult {
    pub version: String,
    pub updated: bool,
    pub classification_hash_changed: bool,
}

/// Validate version progression (rejects downgrades and >100,000 integer jumps, treats equal
/// base versions as a no-op) and hot-swap the active base catalog if newer.
/// Returns `classification_hash_changed` so callers trigger reclassification ONLY when
/// classification-affecting fields (tokens, roles, signers, feeds, policy) actually changed.
pub fn replace_feed_catalog_checked(catalog: AgentCatalog) -> Result<CatalogSwapResult, String> {
    catalog.validate()?;
    let mut guard = ACTIVE_CATALOG
        .write()
        .map_err(|_| "agent catalog lock poisoned".to_string())?;

    if let (Some(incoming_num), Some(active_num)) =
        (catalog.catalog_version, guard.base.catalog_version)
    {
        if incoming_num == active_num {
            return Ok(CatalogSwapResult {
                version: guard.compiled.effective.version.clone(),
                updated: false,
                classification_hash_changed: false,
            });
        }
        if incoming_num < active_num {
            return Err(format!(
                "refusing agent catalog downgrade from v{active_num} to v{incoming_num}"
            ));
        }
        if incoming_num.saturating_sub(active_num) > MAX_CATALOG_VERSION_JUMP {
            return Err(format!(
                "refusing agent catalog version jump from v{active_num} to v{incoming_num} (exceeds {MAX_CATALOG_VERSION_JUMP})"
            ));
        }
    } else if catalog.catalog_version.is_none() && guard.base.catalog_version.is_none() {
        let active_full = guard.compiled.effective.version.clone();
        let active_base = active_full.split('+').next().unwrap_or(&active_full);
        let incoming_base = catalog
            .version
            .split('+')
            .next()
            .unwrap_or(&catalog.version);
        if incoming_base == active_base {
            return Ok(CatalogSwapResult {
                version: active_full,
                updated: false,
                classification_hash_changed: false,
            });
        }
        if !version_is_newer(incoming_base, active_base) {
            return Err(format!(
                "refusing agent catalog downgrade from {active_base} to {incoming_base}"
            ));
        }
    }

    let prev_hash = guard.compiled.effective.classification_hash.clone();
    let compiled = CompiledCatalog::build(&catalog, &guard.overrides);
    let version = compiled.effective.version.clone();
    let classification_hash_changed = compiled.effective.classification_hash != prev_hash;
    guard.base = catalog;
    guard.compiled = compiled;
    Ok(CatalogSwapResult {
        version,
        updated: true,
        classification_hash_changed,
    })
}

/// Replace the active base catalog (from a verified signed feed or hub sync).
/// Preserves any site-owner config overrides layered on top.
pub fn replace_feed_catalog(catalog: AgentCatalog) -> Result<String, String> {
    catalog.validate()?;
    let mut guard = ACTIVE_CATALOG
        .write()
        .map_err(|_| "agent catalog lock poisoned".to_string())?;
    let compiled = CompiledCatalog::build(&catalog, &guard.overrides);
    let version = compiled.effective.version.clone();
    guard.base = catalog;
    guard.compiled = compiled;
    Ok(version)
}

/// Return the effective `classification_hash` (changes only when tokens/roles/signers/feeds change).
pub fn catalog_classification_hash() -> String {
    match ACTIVE_CATALOG.read() {
        Ok(g) => g.compiled.effective.classification_hash.clone(),
        Err(_) => compute_classification_hash(&builtin_catalog().agents),
    }
}

/// Return `(feed, expires_ts)` for diagnostics (`doctor` / Cloud report badge).
pub fn catalog_feed_and_expiry() -> (String, Option<i64>) {
    match ACTIVE_CATALOG.read() {
        Ok(g) => (
            g.compiled.effective.feed.clone(),
            g.compiled.effective.expires,
        ),
        Err(_) => ("public".to_string(), None),
    }
}

/// Returns `true` if the active catalog has an `expires` timestamp in the past.
/// An expired catalog is still used, but `doctor` warns the operator.
pub fn catalog_is_expired(now_ts: i64) -> bool {
    catalog_feed_and_expiry().1.is_some_and(|exp| now_ts > exp)
}

/// Set site-owner custom agent entries layered on top of the active feed/floor catalog.
pub fn set_config_agents(entries: Vec<AgentEntry>) -> Result<String, String> {
    for entry in &entries {
        entry.validate()?;
    }
    let mut guard = ACTIVE_CATALOG
        .write()
        .map_err(|_| "agent catalog lock poisoned".to_string())?;
    let compiled = CompiledCatalog::build(&guard.base, &entries);
    let version = compiled.effective.version.clone();
    guard.overrides = entries;
    guard.compiled = compiled;
    Ok(version)
}

#[cfg(test)]
pub(crate) static CATALOG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Reset the active catalog to the compiled-in floor with no overrides (primarily for tests).
pub fn reset_to_builtin() {
    if let Ok(mut guard) = ACTIVE_CATALOG.write() {
        let base = builtin_catalog();
        let compiled = CompiledCatalog::build(&base, &[]);
        guard.base = base;
        guard.overrides.clear();
        guard.compiled = compiled;
    }
}

/// Return a snapshot of the effective merged catalog (for `GET /ingest/v1/catalog`).
pub fn current_catalog() -> AgentCatalog {
    match ACTIVE_CATALOG.read() {
        Ok(g) => g.compiled.effective.clone(),
        Err(_) => builtin_catalog(),
    }
}

/// Compare two catalog versions (ignoring any `+cfg-...` local override suffix).
/// Returns `true` if `candidate` is strictly newer than `current` (e.g. `2026-12-08.10 > 2026-12-08.2`).
pub fn version_is_newer(candidate: &str, current: &str) -> bool {
    fn parse_parts(v: &str) -> Vec<Result<u64, &str>> {
        let base = v.split('+').next().unwrap_or(v).trim();
        base.split(['-', '.'])
            .map(|seg| seg.parse::<u64>().map_err(|_| seg))
            .collect()
    }
    let a = parse_parts(candidate);
    let b = parse_parts(current);
    for (pa, pb) in a.iter().zip(b.iter()) {
        let ord = match (pa, pb) {
            (Ok(na), Ok(nb)) => na.cmp(nb),
            (Err(sa), Err(sb)) => sa.cmp(sb),
            (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
            (Err(_), Ok(_)) => std::cmp::Ordering::Less,
        };
        if ord != std::cmp::Ordering::Equal {
            return ord == std::cmp::Ordering::Greater;
        }
    }
    a.len() > b.len()
}

/// Return the effective `catalog_version` string.
pub fn catalog_version() -> String {
    match ACTIVE_CATALOG.read() {
        Ok(g) => g.compiled.effective.version.clone(),
        Err(_) => builtin_catalog().version,
    }
}

/// Return `(catalog_version, agent_count, updated_ts)` for diagnostics (`doctor`/`status`).
pub fn catalog_stats() -> (String, usize, Option<i64>) {
    match ACTIVE_CATALOG.read() {
        Ok(g) => (
            g.compiled.effective.version.clone(),
            g.compiled.effective.agents.len(),
            g.compiled.effective.updated_ts,
        ),
        Err(_) => {
            let b = builtin_catalog();
            (b.version, b.agents.len(), b.updated_ts)
        }
    }
}

/// Match a lowercased User-Agent string against the active catalog.
/// AI agents are checked before generic bots so more-specific AI tokens always win.
pub fn classify_ua(ua_lower: &str) -> Option<(TrafficKind, String, AgentRole)> {
    classify_ua_match(ua_lower).map(|m| (m.kind, m.name, m.role))
}

/// Match a lowercased User-Agent string against the active catalog, returning full metadata.
pub fn classify_ua_match(ua_lower: &str) -> Option<AgentMatch> {
    let guard = ACTIVE_CATALOG.read().ok()?;
    for m in &guard.compiled.ai_matchers {
        if ua_lower.contains(&m.needle) {
            return Some(AgentMatch {
                id: m.id.clone(),
                name: m.name.clone(),
                kind: m.kind,
                role: m.role,
                address_policy: m.address_policy,
            });
        }
    }
    for m in &guard.compiled.bot_matchers {
        if ua_lower.contains(&m.needle) {
            return Some(AgentMatch {
                id: m.id.clone(),
                name: m.name.clone(),
                kind: m.kind,
                role: m.role,
                address_policy: m.address_policy,
            });
        }
    }
    None
}

/// Match extracted `ua_products` tokens (names only) against the active catalog.
/// Used by hub authority at ingest and by reclassification.
pub fn classify_ua_products(products: &[String]) -> Option<AgentMatch> {
    if products.is_empty() {
        return None;
    }
    let lowered: Vec<String> = products.iter().map(|p| p.to_ascii_lowercase()).collect();
    let guard = ACTIVE_CATALOG.read().ok()?;
    for m in &guard.compiled.ai_matchers {
        let exact_only = m.needle.ends_with('/');
        let needle = m.needle.trim_end_matches('/');
        let matched = if exact_only {
            lowered.iter().any(|p| p == needle)
        } else {
            lowered.iter().any(|p| p == needle || p.contains(needle))
        };
        if matched {
            return Some(AgentMatch {
                id: m.id.clone(),
                name: m.name.clone(),
                kind: m.kind,
                role: m.role,
                address_policy: m.address_policy,
            });
        }
    }
    for m in &guard.compiled.bot_matchers {
        let exact_only = m.needle.ends_with('/');
        let needle = m.needle.trim_end_matches('/');
        let matched = if exact_only {
            lowered.iter().any(|p| p == needle)
        } else {
            lowered.iter().any(|p| p == needle || p.contains(needle))
        };
        if matched {
            return Some(AgentMatch {
                id: m.id.clone(),
                name: m.name.clone(),
                kind: m.kind,
                role: m.role,
                address_policy: m.address_policy,
            });
        }
    }
    None
}

/// Look up an agent's role by canonical name or id (case-insensitive).
/// Defaults to `AgentRole::Crawler` for unknown AI agent names so legacy reports remain safe.
pub fn role_for_agent(name_or_id: &str) -> AgentRole {
    let key = name_or_id.to_ascii_lowercase();
    if let Ok(guard) = ACTIVE_CATALOG.read()
        && let Some(&idx) = guard
            .compiled
            .by_name_lower
            .get(&key)
            .or_else(|| guard.compiled.by_id_lower.get(&key))
    {
        return guard.compiled.agents[idx].entry.role;
    }
    AgentRole::Crawler
}

/// Look up a full `AgentEntry` by canonical name or id (case-insensitive).
pub fn lookup_agent(name_or_id: &str) -> Option<AgentEntry> {
    let key = name_or_id.to_ascii_lowercase();
    let guard = ACTIVE_CATALOG.read().ok()?;
    let &idx = guard
        .compiled
        .by_name_lower
        .get(&key)
        .or_else(|| guard.compiled.by_id_lower.get(&key))?;
    Some(guard.compiled.agents[idx].entry.clone())
}

/// Look up an `AgentEntry` by `Signature-Agent` URL or hostname.
pub fn lookup_by_signer(signer: &str) -> Option<AgentEntry> {
    let host = normalize_signer_host(signer)?;
    let guard = ACTIVE_CATALOG.read().ok()?;
    let idx = guard
        .compiled
        .by_signer_host
        .get(&host)
        .copied()
        .flatten()?;
    Some(guard.compiled.agents[idx].entry.clone())
}

/// Take a single catalog snapshot before consulting the IP table.
pub(crate) fn required_address_feeds() -> Option<Vec<String>> {
    let guard = ACTIVE_CATALOG.read().ok()?;
    Some(
        guard
            .compiled
            .agents
            .iter()
            .map(|a| &a.entry)
            .filter(|e| e.address_feed.is_some() && e.address_policy == AddressPolicy::Strict)
            .map(|e| e.name.clone())
            .collect(),
    )
}

/// Return all `(agent_name, feed_url)` pairs declared in the active catalog.
pub fn address_feeds() -> Vec<(String, String)> {
    let Ok(guard) = ACTIVE_CATALOG.read() else {
        return Vec::new();
    };
    guard
        .compiled
        .agents
        .iter()
        .filter_map(|a| {
            a.entry
                .address_feed
                .as_ref()
                .map(|url| (a.entry.name.clone(), url.clone()))
        })
        .collect()
}

/// Return all unique lowercase `Signature-Agent` hostnames declared in the active catalog.
/// Only these hosts are ever contacted for `/.well-known/http-message-signatures-directory`.
pub fn catalog_signer_hosts() -> Vec<String> {
    let Ok(guard) = ACTIVE_CATALOG.read() else {
        return Vec::new();
    };
    let mut hosts: Vec<String> = guard.compiled.by_signer_host.keys().cloned().collect();
    hosts.sort();
    hosts
}

/// Return the configured `AddressPolicy` (`Strict` vs `Advisory`) for `bot_name`.
pub fn address_policy(bot_name: &str) -> AddressPolicy {
    let key = bot_name.to_ascii_lowercase();
    if let Ok(guard) = ACTIVE_CATALOG.read()
        && let Some(&idx) = guard
            .compiled
            .by_name_lower
            .get(&key)
            .or_else(|| guard.compiled.by_id_lower.get(&key))
    {
        return guard.compiled.agents[idx].entry.address_policy;
    }
    AddressPolicy::Advisory
}

/// Check `ip` against the active catalog's compiled-in/fallback CIDRs for `bot_name`.
/// Returns `Some(true)` if in range, `Some(false)` if outside a `Strict` range,
/// or `None` if no range is declared or the agent uses `Advisory` policy and the IP is outside.
pub fn fallback_ip_check(bot_name: &str, ip: IpAddr) -> Option<bool> {
    let key = bot_name.to_ascii_lowercase();
    let guard = ACTIVE_CATALOG.read().ok()?;
    let &idx = guard
        .compiled
        .by_name_lower
        .get(&key)
        .or_else(|| guard.compiled.by_id_lower.get(&key))?;
    let agent = &guard.compiled.agents[idx];
    if agent.fallback_nets.is_empty() {
        return None;
    }
    if agent.fallback_nets.iter().any(|net| net.contains(&ip)) {
        return Some(true);
    }
    match agent.entry.address_policy {
        AddressPolicy::Strict => Some(false),
        AddressPolicy::Advisory => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_catalog_validates_and_has_expected_seed_roles() {
        let cat = builtin_catalog();
        assert!(cat.validate().is_ok());
        assert!(cat.agents.len() >= 80);

        let compiled = CompiledCatalog::build(&cat, &[]);
        let role_of = |name: &str| {
            let idx = compiled.by_name_lower[&name.to_ascii_lowercase()];
            compiled.agents[idx].entry.role
        };

        // Seed data role changes
        assert_eq!(role_of("OAI-SearchBot"), AgentRole::Search);
        assert_eq!(role_of("Meta-ExternalFetcher"), AgentRole::Assistant);
        // Role labels
        assert_eq!(role_of("Claude-SearchBot"), AgentRole::Search);
        assert_eq!(role_of("PerplexityBot"), AgentRole::Search);
        // New declared assistants
        assert_eq!(role_of("Google-Agent"), AgentRole::Assistant);
        assert_eq!(role_of("Claude-Agent"), AgentRole::Assistant);
        // Existing assistants
        assert_eq!(role_of("ChatGPT-User"), AgentRole::Assistant);
        assert_eq!(role_of("Claude-User"), AgentRole::Assistant);
        assert_eq!(role_of("Perplexity-User"), AgentRole::Assistant);
        assert_eq!(role_of("DuckAssistBot"), AgentRole::Assistant);
        assert_eq!(role_of("MistralAI-User"), AgentRole::Assistant);
    }

    #[test]
    fn custom_override_layers_and_bumps_version() {
        let base = builtin_catalog();
        let custom = vec![AgentEntry {
            id: "acme-assistant".to_string(),
            name: "Acme-Assistant".to_string(),
            operator: "Acme".to_string(),
            role: AgentRole::Assistant,
            ua_tokens: vec!["acme-assistant".to_string()],
            signers: vec!["https://acme.example".to_string()],
            address_feed: None,
            fallback_cidrs: vec![],
            address_policy: AddressPolicy::Advisory,
            ai: None,
            min_derecho: None,
        }];
        let compiled = CompiledCatalog::build(&base, &custom);
        assert!(
            compiled
                .effective
                .version
                .starts_with(&base.effective_version_string())
        );
        assert!(compiled.effective.version.contains("+cfg-"));
        assert!(compiled.by_name_lower.contains_key("acme-assistant"));
        assert!(compiled.by_signer_host.contains_key("acme.example"));
    }

    #[test]
    fn normalize_signer_host_handles_urls_and_bare_hosts() {
        assert_eq!(
            normalize_signer_host("https://ChatGPT.com/path"),
            Some("chatgpt.com".to_string())
        );
        assert_eq!(
            normalize_signer_host("chatgpt.com"),
            Some("chatgpt.com".to_string())
        );
        assert_eq!(normalize_signer_host("not a host!"), None);
    }

    #[test]
    fn catalog_minisign_public_keys_parse_and_forward_compat_works() {
        assert!(MinisignPublicKey::from_base64(CATALOG_MINISIGN_PUBLIC_KEY).is_ok());
        assert!(MinisignPublicKey::from_base64(CATALOG_MINISIGN_BACKUP_PUBLIC_KEY).is_ok());

        // Unknown future role & address_policy deserialize via #[serde(other)].
        let future_json = r#"{
            "id": "future-bot",
            "name": "FutureBot",
            "operator": "FutureCo",
            "role": "quantum_agent",
            "ua_tokens": ["futurebot"],
            "address_policy": "future_mode",
            "min_derecho": "99.0.0",
            "unknown_future_field": true
        }"#;
        let entry: AgentEntry = serde_json::from_str(future_json).unwrap();
        assert_eq!(entry.role, AgentRole::Other);
        assert_eq!(entry.address_policy, AddressPolicy::Advisory);
        assert!(!entry_supported_by_current_derecho(&entry));

        // CompiledCatalog skips entries whose min_derecho exceeds current binary version.
        let base = builtin_catalog();
        let compiled = CompiledCatalog::build(&base, &[entry]);
        assert!(!compiled.by_id_lower.contains_key("future-bot"));
    }

    #[test]
    fn classification_hash_ignores_metadata_and_version_bounds_enforce_invariants() {
        let mut cat1 = builtin_catalog();
        let h1 = compute_classification_hash(&cat1.agents);
        cat1.agents[0].operator = "Renamed Operator".into();
        let h2 = compute_classification_hash(&cat1.agents);
        assert_eq!(
            h1, h2,
            "metadata-only edit must not change classification_hash"
        );

        cat1.agents[0].ua_tokens.push("brand-new-token".into());
        let h3 = compute_classification_hash(&cat1.agents);
        assert_ne!(h1, h3, "adding a token must change classification_hash");
    }
}
