use crate::agents::{lookup_by_signer, normalize_signer_host};
use crate::wire::SignatureEvidence;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{LazyLock, RwLock};

/// Clock skew allowance for `created` / `expires` evaluated against `event_ts`.
pub const CLOCK_SKEW_SECS: i64 = 60;
/// Maximum allowed validity window (`expires - created`) for Web Bot Auth signatures.
pub const MAX_VALIDITY_SECS: i64 = 3600;
/// Maximum Ed25519 keys retained per signer host.
pub const MAX_KEYS_PER_SIGNER: usize = 64;

/// A verified Ed25519 public key for a catalog signer host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerKey {
    /// RFC 7638 JWK SHA-256 base64url thumbprint.
    pub thumbprint: String,
    /// Optional explicit JWK `kid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Raw 32-byte Ed25519 public key encoded as base64url (no pad), matching JWK `x`.
    pub x_b64url: String,
}

impl SignerKey {
    pub fn verifying_key(&self) -> Result<VerifyingKey, String> {
        let raw = B64_URL
            .decode(self.x_b64url.trim())
            .map_err(|e| format!("invalid base64url key: {e}"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| "Ed25519 public key must be 32 bytes".to_string())?;
        VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {e}"))
    }

    pub fn matches_keyid(&self, keyid: &str) -> bool {
        self.thumbprint == keyid || self.kid.as_deref() == Some(keyid)
    }
}

/// Persisted/in-memory key set mapping lowercase signer host -> Ed25519 public keys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignerKeySet {
    #[serde(default)]
    pub updated_ts: Option<i64>,
    #[serde(default)]
    pub by_host: HashMap<String, Vec<SignerKey>>,
}

impl SignerKeySet {
    pub fn find_key(&self, signer_host: &str, keyid: &str) -> Option<&SignerKey> {
        let keys = self.by_host.get(signer_host)?;
        keys.iter().find(|k| k.matches_keyid(keyid))
    }

    pub fn has_host_keys(&self, signer_host: &str) -> bool {
        self.by_host
            .get(signer_host)
            .is_some_and(|keys| !keys.is_empty())
    }

    pub fn insert_host_keys(&mut self, signer_host: String, mut keys: Vec<SignerKey>, ts: i64) {
        keys.truncate(MAX_KEYS_PER_SIGNER);
        if !keys.is_empty() {
            self.by_host.insert(signer_host, keys);
            self.updated_ts = Some(ts);
        }
    }

    pub fn clear_host_keys(&mut self, signer_host: &str, ts: i64) -> bool {
        let removed = self
            .by_host
            .remove(signer_host)
            .is_some_and(|k| !k.is_empty());
        if removed {
            self.updated_ts = Some(ts);
        }
        removed
    }
}

static ACTIVE_SIGNER_KEYS: LazyLock<RwLock<SignerKeySet>> =
    LazyLock::new(|| RwLock::new(SignerKeySet::default()));

/// Replace keys for a single signer host in the global cache.
pub fn update_host_signer_keys(signer_host: &str, keys: Vec<SignerKey>, updated_ts: i64) -> usize {
    let Some(host) = normalize_signer_host(signer_host) else {
        return 0;
    };
    let count = keys.len().min(MAX_KEYS_PER_SIGNER);
    if count == 0 {
        return 0;
    }
    if let Ok(mut guard) = ACTIVE_SIGNER_KEYS.write() {
        guard.insert_host_keys(host, keys, updated_ts);
    }
    count
}

/// Revoke/clear all cached keys for a signer host when its directory successfully returns no keys.
/// Returns `true` if previously cached keys were removed.
pub fn clear_host_signer_keys(signer_host: &str, updated_ts: i64) -> bool {
    let Some(host) = normalize_signer_host(signer_host) else {
        return false;
    };
    ACTIVE_SIGNER_KEYS
        .write()
        .map(|mut guard| guard.clear_host_keys(&host, updated_ts))
        .unwrap_or(false)
}

/// Replace the entire global key cache (e.g. from disk cache on startup).
pub fn replace_signer_key_set(set: SignerKeySet) {
    if let Ok(mut guard) = ACTIVE_SIGNER_KEYS.write() {
        *guard = set;
    }
}

/// Snapshot the global key cache (for persistence or verification).
pub fn current_signer_key_set() -> SignerKeySet {
    ACTIVE_SIGNER_KEYS
        .read()
        .map(|g| g.clone())
        .unwrap_or_default()
}

/// Return `(signer_count, total_keys, updated_ts)` for `doctor` / `status`.
pub fn signer_key_cache_stats() -> (usize, usize, Option<i64>) {
    match ACTIVE_SIGNER_KEYS.read() {
        Ok(g) => {
            let signers = g.by_host.len();
            let keys: usize = g.by_host.values().map(Vec::len).sum();
            (signers, keys, g.updated_ts)
        }
        Err(_) => (0, 0, None),
    }
}

/// Compute RFC 7638 JWK SHA-256 base64url thumbprint for an OKP Ed25519 key.
/// Canonical member order: `{"crv":"Ed25519","kty":"OKP","x":"<x>"}`.
pub fn ed25519_jwk_thumbprint(x_b64url: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64url}"}}"#);
    let digest = Sha256::digest(canonical.as_bytes());
    B64_URL.encode(digest)
}

#[derive(Debug, Deserialize)]
struct JwkDirectory {
    #[serde(default)]
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    #[serde(default)]
    kty: String,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    kid: Option<String>,
}

/// Parse an RFC 7517 JWKS / Web Bot Auth `http-message-signatures-directory` payload
/// into validated Ed25519 `SignerKey` entries (capped at `MAX_KEYS_PER_SIGNER`).
pub fn parse_jwk_directory(raw_json: &str) -> Result<Vec<SignerKey>, String> {
    let dir: JwkDirectory =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid JWK directory JSON: {e}"))?;
    let mut keys = Vec::new();
    for entry in dir.keys {
        if keys.len() >= MAX_KEYS_PER_SIGNER {
            break;
        }
        if entry.kty != "OKP" || entry.crv.as_deref() != Some("Ed25519") {
            continue;
        }
        let Some(x) = entry.x.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let key = SignerKey {
            thumbprint: ed25519_jwk_thumbprint(x),
            kid: entry.kid.filter(|k| !k.trim().is_empty()),
            x_b64url: x.to_string(),
        };
        // Validate that the public key bytes actually parse as a valid Ed25519 point.
        if key.verifying_key().is_ok() {
            keys.push(key);
        }
    }
    Ok(keys)
}

/// Never forward query values in signature evidence. If a covered component
/// needs them, leave the target unavailable rather than checking a guessed URI.
pub(crate) fn signature_target(uri: &str, input: &str, redacted: bool) -> Option<String> {
    let path = uri.split('?').next()?;
    if path.is_empty()
        || ((redacted || uri.contains('?'))
            && (input.contains("\"@query\"") || input.contains("\"@target-uri\"")))
    {
        return None;
    }
    Some(path.to_owned())
}

/// Fast collector-side check: does `Signature-Input` contain a `web-bot-auth` tag?
pub fn has_web_bot_auth_tag(sig_input: &str) -> bool {
    sig_input
        .to_ascii_lowercase()
        .contains("tag=\"web-bot-auth\"")
}

/// Result of pure Web Bot Auth signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// Cryptographically verified against a catalog signer's Ed25519 key.
    Verified {
        signer_host: String,
        agent_id: String,
        agent_name: String,
    },
    /// Known catalog signer & key found, but signature/timestamp/component check failed.
    Invalid {
        signer_host: Option<String>,
        reason: &'static str,
    },
    /// Signature could not be verified (unknown signer, missing key, unsupported alg, etc.).
    Unverified {
        signer_host: Option<String>,
        reason: &'static str,
    },
}

/// Pure Web Bot Auth verifier in `derecho-core`.
/// Evaluates multiple signatures independently; the first one verified against a catalog signer wins.
pub fn verify_web_bot_auth(
    evidence: &SignatureEvidence,
    event_ts: i64,
    keys: &SignerKeySet,
) -> VerificationOutcome {
    if evidence.approx_bytes() > SignatureEvidence::MAX_BYTES {
        let signer_host = evidence
            .signature_agent
            .as_deref()
            .and_then(|sa| extract_agent_host(sa, None));
        return VerificationOutcome::Unverified {
            signer_host,
            reason: "over_size_cap",
        };
    }

    let sig_map = parse_signature_dictionary(&evidence.signature);
    let inputs = parse_signature_input_dictionary(&evidence.signature_input);

    let mut fallback_outcome: Option<VerificationOutcome> = None;

    for input in inputs {
        if input.tag.as_deref() != Some("web-bot-auth") {
            continue;
        }

        let signer_host = evidence
            .signature_agent
            .as_deref()
            .and_then(|sa| extract_agent_host(sa, Some(&input.label)));

        let Some(host) = signer_host else {
            fallback_outcome.get_or_insert(VerificationOutcome::Unverified {
                signer_host: None,
                reason: "missing_signer_agent",
            });
            continue;
        };

        // Check algorithm support (Ed25519 only to start).
        if let Some(ref alg) = input.alg
            && !alg.eq_ignore_ascii_case("ed25519")
        {
            fallback_outcome.get_or_insert(VerificationOutcome::Unverified {
                signer_host: Some(host),
                reason: "unsupported_alg",
            });
            continue;
        }

        // Only verify against signers in the active catalog (never fetch unknown signers).
        let Some(agent_entry) = lookup_by_signer(&host) else {
            fallback_outcome.get_or_insert(VerificationOutcome::Unverified {
                signer_host: Some(host),
                reason: "unknown_signer",
            });
            continue;
        };

        let Some(ref keyid) = input.keyid else {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "missing_keyid",
            });
            continue;
        };

        let Some(signer_key) = keys.find_key(&host, keyid) else {
            // A rotated key can precede the next directory refresh.
            let reason = if keys.has_host_keys(&host) {
                "unknown_key"
            } else {
                "keys_not_loaded"
            };
            fallback_outcome.get_or_insert(VerificationOutcome::Unverified {
                signer_host: Some(host),
                reason,
            });
            continue;
        };

        // Web Bot Auth requires `@authority` to be covered to prevent cross-origin replay.
        if !input.components.iter().any(|c| c.name == "@authority") {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "missing_authority_component",
            });
            continue;
        }

        // Web Bot Auth requires a bounded `created`..`expires` validity window.
        let (Some(created), Some(expires)) = (input.created, input.expires) else {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "missing_validity_window",
            });
            continue;
        };
        if created > expires {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "invalid_validity_window",
            });
            continue;
        }
        if expires.saturating_sub(created) > MAX_VALIDITY_SECS {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "validity_window_too_long",
            });
            continue;
        }
        if created > event_ts.saturating_add(CLOCK_SKEW_SECS) {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "created_in_future",
            });
            continue;
        }
        if event_ts > expires.saturating_add(CLOCK_SKEW_SECS) {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "expired",
            });
            continue;
        }

        let Some(sig_bytes) = sig_map.get(&input.label) else {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "missing_signature_bytes",
            });
            continue;
        };

        let sig_base = match build_signature_base(&input, evidence) {
            Ok(base) => base,
            Err(reason) => {
                fallback_outcome.get_or_insert(VerificationOutcome::Unverified {
                    signer_host: Some(host),
                    reason,
                });
                continue;
            }
        };

        let Ok(vk) = signer_key.verifying_key() else {
            fallback_outcome.get_or_insert(VerificationOutcome::Unverified {
                signer_host: Some(host),
                reason: "invalid_cached_key",
            });
            continue;
        };

        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.as_slice().try_into() else {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "bad_signature_length",
            });
            continue;
        };
        let ed_sig = Ed25519Signature::from_bytes(&sig_arr);
        if vk.verify_strict(sig_base.as_bytes(), &ed_sig).is_ok() {
            return VerificationOutcome::Verified {
                signer_host: host,
                agent_id: agent_entry.id,
                agent_name: agent_entry.name,
            };
        } else {
            fallback_outcome = Some(VerificationOutcome::Invalid {
                signer_host: Some(host),
                reason: "signature_mismatch",
            });
        }
    }

    fallback_outcome.unwrap_or(VerificationOutcome::Unverified {
        signer_host: evidence
            .signature_agent
            .as_deref()
            .and_then(|sa| extract_agent_host(sa, None)),
        reason: "no_web_bot_auth_signature",
    })
}

/// Extract a lowercase signer hostname from `Signature-Agent` in either:
/// - RFC 8941 Dictionary form: `sig1="https://chatgpt.com"` (draft-01)
/// - Bare-string form: `"https://chatgpt.com"` or `https://chatgpt.com` (older draft)
pub fn extract_agent_host(header: &str, preferred_label: Option<&str>) -> Option<String> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Bare string form: starts with quote or http(s)://
    if trimmed.starts_with('"') {
        let inner = parse_sf_string(trimmed)?;
        return normalize_signer_host(&inner);
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let url_part = trimmed.split(';').next()?.trim();
        return normalize_signer_host(url_part);
    }

    // Dictionary form: `label="https://..."`
    let members = split_sf_top_level(trimmed, ',');
    let mut first_val: Option<String> = None;
    for member in members {
        let Some((k, v)) = member.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        let val = if v.starts_with('"') {
            parse_sf_string(v)
        } else {
            Some(v.split(';').next().unwrap_or("").trim().to_string())
        };
        if let Some(s) = val
            && let Some(host) = normalize_signer_host(&s)
        {
            if preferred_label == Some(k) {
                return Some(host);
            }
            if preferred_label.is_none() && first_val.is_none() {
                first_val = Some(host);
            }
        }
    }
    first_val
}

fn extract_signature_agent_member_raw(header: &str, key: &str) -> Option<String> {
    for member in split_sf_top_level(header.trim(), ',') {
        let Some((k, v)) = member.split_once('=') else {
            continue;
        };
        if k.trim() == key {
            return Some(v.trim().to_string());
        }
    }
    None
}

#[derive(Debug, Clone)]
struct ParsedSigInput {
    label: String,
    raw_params: String,
    components: Vec<ComponentId>,
    created: Option<i64>,
    expires: Option<i64>,
    keyid: Option<String>,
    alg: Option<String>,
    tag: Option<String>,
}

#[derive(Debug, Clone)]
struct ComponentId {
    /// Raw component identifier including any parameters, e.g. `"@authority"` or `"signature-agent";key="sig1"`.
    raw: String,
    /// Unquoted lowercase component name, e.g. `@authority` or `signature-agent`.
    name: String,
    /// Optional `;key="..."` dictionary member key.
    key_param: Option<String>,
}

fn parse_signature_dictionary(header: &str) -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    for member in split_sf_top_level(header.trim(), ',') {
        let Some((label, rest)) = member.split_once('=') else {
            continue;
        };
        let label = label.trim();
        let rest = rest.trim();
        if let Some(after_first) = rest.strip_prefix(':')
            && let Some(end) = after_first.find(':')
            && let Ok(bytes) = B64_STD.decode(&after_first[..end])
        {
            map.insert(label.to_string(), bytes);
        }
    }
    map
}

fn parse_signature_input_dictionary(header: &str) -> Vec<ParsedSigInput> {
    let mut out = Vec::new();
    for member in split_sf_top_level(header.trim(), ',') {
        let Some((label, rest)) = member.split_once('=') else {
            continue;
        };
        let label = label.trim();
        let rest = rest.trim();
        if !rest.starts_with('(') {
            continue;
        }
        let Some(close_idx) = find_matching_paren(rest) else {
            continue;
        };
        let inner = &rest[1..close_idx];
        let params_str = &rest[close_idx + 1..];

        let components = parse_component_list(inner);
        let mut created = None;
        let mut expires = None;
        let mut keyid = None;
        let mut alg = None;
        let mut tag = None;

        for param in split_sf_top_level(params_str, ';') {
            let p = param.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((pk, pv)) = p.split_once('=') {
                let pk = pk.trim();
                let pv = pv.trim();
                match pk {
                    "created" => created = pv.parse::<i64>().ok(),
                    "expires" => expires = pv.parse::<i64>().ok(),
                    "keyid" => keyid = parse_sf_string(pv),
                    "alg" => alg = parse_sf_string(pv),
                    "tag" => tag = parse_sf_string(pv),
                    _ => {}
                }
            }
        }

        out.push(ParsedSigInput {
            label: label.to_string(),
            raw_params: rest.to_string(),
            components,
            created,
            expires,
            keyid,
            alg,
            tag,
        });
    }
    out
}

fn parse_component_list(inner: &str) -> Vec<ComponentId> {
    let mut comps = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quotes = false;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
            } else if b == b'"' {
                in_quotes = true;
            } else if b.is_ascii_whitespace() {
                break;
            }
            i += 1;
        }
        let raw = inner[start..i].trim();
        if raw.starts_with('"')
            && let Some(name) = parse_sf_string(raw)
        {
            let mut key_param = None;
            if let Some(after_quote) = raw.find("\";") {
                for param in split_sf_top_level(&raw[after_quote + 2..], ';') {
                    if let Some((pk, pv)) = param.split_once('=')
                        && pk.trim() == "key"
                    {
                        key_param = parse_sf_string(pv.trim());
                    }
                }
            }
            comps.push(ComponentId {
                raw: raw.to_string(),
                name: name.to_ascii_lowercase(),
                key_param,
            });
        }
    }
    comps
}

fn build_signature_base(
    input: &ParsedSigInput,
    evidence: &SignatureEvidence,
) -> Result<String, &'static str> {
    let mut base = String::new();
    for comp in &input.components {
        let val = resolve_component(comp, evidence)?;
        base.push_str(&comp.raw);
        base.push_str(": ");
        base.push_str(&val);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(&input.raw_params);
    Ok(base)
}

fn resolve_component(
    comp: &ComponentId,
    evidence: &SignatureEvidence,
) -> Result<String, &'static str> {
    match comp.name.as_str() {
        "@authority" => evidence
            .authority
            .as_deref()
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty())
            .ok_or("missing_authority"),
        "@method" => evidence
            .method
            .as_deref()
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .ok_or("missing_method"),
        "@scheme" => evidence
            .scheme
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .ok_or("missing_scheme"),
        "@path" => {
            let uri = evidence.target_uri.as_deref().ok_or("missing_target_uri")?;
            let path = uri.split('?').next().unwrap_or("/");
            Ok(if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            })
        }
        "@query" => {
            let uri = evidence.target_uri.as_deref().ok_or("missing_target_uri")?;
            match uri.split_once('?') {
                Some((_, q)) => Ok(format!("?{q}")),
                None => Ok("?".to_string()),
            }
        }
        "@target-uri" => {
            let scheme = evidence
                .scheme
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .ok_or("missing_scheme")?;
            let authority = evidence
                .authority
                .as_deref()
                .map(|a| a.trim().to_ascii_lowercase())
                .filter(|a| !a.is_empty())
                .ok_or("missing_authority")?;
            let uri = evidence.target_uri.as_deref().ok_or("missing_target_uri")?;
            Ok(format!("{scheme}://{authority}{uri}"))
        }
        "signature-agent" => {
            let raw = evidence
                .signature_agent
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("missing_signature_agent")?;
            if let Some(ref key) = comp.key_param {
                extract_signature_agent_member_raw(raw, key).ok_or("missing_signature_agent_key")
            } else {
                Ok(raw.to_string())
            }
        }
        _ => Err("unsupported_component"),
    }
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, b) in s.bytes().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b')' {
            return Some(idx);
        }
    }
    None
}

fn split_sf_top_level(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut paren_depth: usize = 0;
    let mut start = 0;
    for (idx, ch) in s.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '(' {
            paren_depth += 1;
        } else if ch == ')' {
            paren_depth = paren_depth.saturating_sub(1);
        } else if ch == sep && paren_depth == 0 {
            parts.push(&s[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    parts.push(&s[start..]);
    parts
}

fn parse_sf_string(s: &str) -> Option<String> {
    let s = s.trim();
    let rest = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in rest.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn make_test_keypair(seed: [u8; 32]) -> (SigningKey, SignerKey) {
        let sk = SigningKey::from_bytes(&seed);
        let vk = sk.verifying_key();
        let x_b64url = B64_URL.encode(vk.to_bytes());
        let thumbprint = ed25519_jwk_thumbprint(&x_b64url);
        let key = SignerKey {
            thumbprint,
            kid: None,
            x_b64url,
        };
        (sk, key)
    }

    fn sign_request(
        sk: &SigningKey,
        keyid: &str,
        label: &str,
        authority: &str,
        sig_agent_header: &str,
        created: i64,
        expires: i64,
    ) -> SignatureEvidence {
        let raw_params = format!(
            r#"("@authority" "signature-agent");created={created};expires={expires};keyid="{keyid}";alg="ed25519";tag="web-bot-auth""#
        );
        let base = format!(
            "\"@authority\": {}\n\"signature-agent\": {}\n\"@signature-params\": {}",
            authority.to_ascii_lowercase(),
            sig_agent_header,
            raw_params
        );
        let sig = sk.sign(base.as_bytes());
        let sig_b64 = B64_STD.encode(sig.to_bytes());
        SignatureEvidence {
            signature: format!("{label}=:{sig_b64}:"),
            signature_input: format!("{label}={raw_params}"),
            signature_agent: Some(sig_agent_header.to_string()),
            authority: Some(authority.to_string()),
            method: Some("GET".to_string()),
            scheme: Some("https".to_string()),
            target_uri: Some("/docs".to_string()),
        }
    }

    #[test]
    fn valid_ed25519_signature_yields_verified_for_dict_and_bare_string_forms() {
        let (sk, key) = make_test_keypair([7u8; 32]);
        let mut key_set = SignerKeySet::default();
        key_set.insert_host_keys("chatgpt.com".into(), vec![key.clone()], 1_765_000_000);

        let now = 1_765_000_000;
        // 1. Dictionary form (draft-01)
        let ev_dict = sign_request(
            &sk,
            &key.thumbprint,
            "sig1",
            "example.com",
            r#"sig1="https://chatgpt.com""#,
            now - 10,
            now + 300,
        );
        assert_eq!(
            verify_web_bot_auth(&ev_dict, now, &key_set),
            VerificationOutcome::Verified {
                signer_host: "chatgpt.com".into(),
                agent_id: "chatgpt-user".into(),
                agent_name: "ChatGPT-User".into(),
            }
        );

        let (_, replacement) = make_test_keypair([8; 32]);
        let mut rotated = SignerKeySet::default();
        rotated.insert_host_keys("chatgpt.com".into(), vec![replacement], now);
        assert!(matches!(
            verify_web_bot_auth(&ev_dict, now, &rotated),
            VerificationOutcome::Unverified {
                reason: "unknown_key",
                ..
            }
        ));

        // 2. Bare-string form (older draft)
        let ev_bare = sign_request(
            &sk,
            &key.thumbprint,
            "sig1",
            "example.com",
            r#""https://chatgpt.com""#,
            now - 10,
            now + 300,
        );
        assert_eq!(
            verify_web_bot_auth(&ev_bare, now, &key_set),
            VerificationOutcome::Verified {
                signer_host: "chatgpt.com".into(),
                agent_id: "chatgpt-user".into(),
                agent_name: "ChatGPT-User".into(),
            }
        );
    }

    #[test]
    fn expired_and_tampered_authority_yield_invalid() {
        let (sk, key) = make_test_keypair([9u8; 32]);
        let mut key_set = SignerKeySet::default();
        key_set.insert_host_keys("chatgpt.com".into(), vec![key.clone()], 1_765_000_000);

        let now = 1_765_000_000;
        // Expired relative to event time (beyond 60s skew)
        let expired = sign_request(
            &sk,
            &key.thumbprint,
            "sig1",
            "example.com",
            r#"sig1="https://chatgpt.com""#,
            now - 600,
            now - 120,
        );
        assert!(matches!(
            verify_web_bot_auth(&expired, now, &key_set),
            VerificationOutcome::Invalid {
                reason: "expired",
                ..
            }
        ));

        // Tampered @authority
        let mut tampered = sign_request(
            &sk,
            &key.thumbprint,
            "sig1",
            "example.com",
            r#"sig1="https://chatgpt.com""#,
            now - 10,
            now + 300,
        );
        tampered.authority = Some("evil.example".to_string());
        assert!(matches!(
            verify_web_bot_auth(&tampered, now, &key_set),
            VerificationOutcome::Invalid {
                reason: "signature_mismatch",
                ..
            }
        ));
    }

    #[test]
    fn unknown_signer_and_unsupported_alg_yield_unverified() {
        let (sk, key) = make_test_keypair([11u8; 32]);
        let key_set = SignerKeySet::default();
        let now = 1_765_000_000;

        let unknown = sign_request(
            &sk,
            &key.thumbprint,
            "sig1",
            "example.com",
            r#"sig1="https://unknown-agent.example""#,
            now - 10,
            now + 300,
        );
        assert_eq!(
            verify_web_bot_auth(&unknown, now, &key_set),
            VerificationOutcome::Unverified {
                signer_host: Some("unknown-agent.example".into()),
                reason: "unknown_signer",
            }
        );

        let mut unsupported = sign_request(
            &sk,
            &key.thumbprint,
            "sig1",
            "example.com",
            r#"sig1="https://chatgpt.com""#,
            now - 10,
            now + 300,
        );
        unsupported.signature_input = unsupported
            .signature_input
            .replace(r#"alg="ed25519""#, r#"alg="rsa-pss-sha512""#);
        assert_eq!(
            verify_web_bot_auth(&unsupported, now, &key_set),
            VerificationOutcome::Unverified {
                signer_host: Some("chatgpt.com".into()),
                reason: "unsupported_alg",
            }
        );
    }

    #[test]
    fn parses_jwk_directory_and_computes_rfc7638_thumbprint() {
        let (_, key) = make_test_keypair([42u8; 32]);
        let jwks = serde_json::json!({
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": key.x_b64url,
                    "kid": "k1"
                },
                {
                    "kty": "RSA",
                    "n": "ignored",
                    "e": "AQAB"
                }
            ]
        })
        .to_string();
        let parsed = parse_jwk_directory(&jwks).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].thumbprint, key.thumbprint);
        assert_eq!(parsed[0].kid.as_deref(), Some("k1"));
    }
}
