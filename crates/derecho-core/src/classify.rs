use crate::agents::{
    AddressPolicy, catalog_version, classify_ua_match, classify_ua_products, lookup_agent,
};
use crate::webbotauth::{VerificationOutcome, current_signer_key_set, verify_web_bot_auth};
use crate::wire::{AddressCheck, ClassificationBasis, IngestEvent, SignatureStatus, TrafficKind};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub traffic_kind: TrafficKind,
    pub agent_id: Option<String>,
    pub bot_name: Option<String>,
    pub ai_referral: Option<String>,
    pub basis: ClassificationBasis,
}

const AI_REFERRAL_DOMAINS: &[(&str, &str)] = &[
    ("chatgpt.com", "ChatGPT"),
    ("chat.openai.com", "ChatGPT"),
    ("perplexity.ai", "Perplexity"),
    ("claude.ai", "Claude"),
    ("gemini.google.com", "Gemini"),
    ("copilot.microsoft.com", "Copilot"),
    ("grok.com", "Grok"),
    ("x.ai", "Grok"),
    ("you.com", "You.com"),
    ("kagi.com", "Kagi"),
    ("phind.com", "Phind"),
];

pub fn classify_request(
    user_agent: &str,
    referrer_host: Option<&str>,
    utm_source: Option<&str>,
) -> Classification {
    let ua_lower = user_agent.to_ascii_lowercase();

    if ua_lower.trim().is_empty() {
        return Classification {
            traffic_kind: TrafficKind::Bot,
            agent_id: None,
            bot_name: Some("Empty-UA".to_string()),
            ai_referral: None,
            basis: ClassificationBasis::Pattern,
        };
    }

    if let Some(m) = classify_ua_match(&ua_lower) {
        return Classification {
            traffic_kind: m.kind,
            agent_id: Some(m.id),
            bot_name: Some(m.name),
            ai_referral: None,
            basis: ClassificationBasis::Declared,
        };
    }

    if ua_lower.contains("bot")
        || ua_lower.contains("spider")
        || ua_lower.contains("crawler")
        || ua_lower.contains("scraper")
        || ua_lower.contains("slurp")
        || ua_lower.contains("monitor")
        || ua_lower.contains("healthcheck")
        || ua_lower.contains("uptime")
    {
        return Classification {
            traffic_kind: TrafficKind::Bot,
            agent_id: None,
            bot_name: Some(extract_client_token(user_agent).unwrap_or_else(|| "GenericBot".into())),
            ai_referral: None,
            basis: ClassificationBasis::Pattern,
        };
    }

    // Require a real browser signature for server-side human classification; non-browser HTTP
    // clients (monitors, CLI tools, custom scripts) default to Bot with their product token.
    if !looks_like_browser(&ua_lower) {
        return Classification {
            traffic_kind: TrafficKind::Bot,
            agent_id: None,
            bot_name: Some(
                extract_client_token(user_agent).unwrap_or_else(|| "UnknownClient".into()),
            ),
            ai_referral: None,
            basis: ClassificationBasis::Pattern,
        };
    }

    let ai_referral = detect_ai_referral(referrer_host, utm_source);
    Classification {
        traffic_kind: TrafficKind::Human,
        agent_id: None,
        bot_name: None,
        ai_referral,
        basis: ClassificationBasis::None,
    }
}

/// Extract privacy-safe product names from `Name/version` tokens anywhere in `user_agent`
/// (including inside comments). Keeps names only: ASCII letters, digits, `.`, `_`, `-`,
/// max 32 chars each, max 12 names, never keeping versions, URLs, comments, or identifiers.
pub fn extract_ua_products(user_agent: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in
        user_agent.split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ','))
    {
        if out.len() >= 12 {
            break;
        }
        let token = raw.trim();
        if token.is_empty() || token.contains("://") {
            continue;
        }
        let Some((name, version)) = token.split_once('/') else {
            continue;
        };
        if name.is_empty()
            || name.len() > 32
            || version.is_empty()
            || !version
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
        {
            continue;
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(name))
        {
            out.push(name.to_string());
        }
    }
    out
}

/// Sanitize an incoming `ua_products` list so untrusted/buggy collectors can never violate
/// the privacy & size invariants (ASCII `[A-Za-z0-9._-]`, max 32 chars each, max 12 names).
pub fn sanitize_ua_products(products: Vec<String>) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in products {
        if out.len() >= 12 {
            break;
        }
        let name = raw.trim();
        if name.is_empty() || name.len() > 32 {
            continue;
        }
        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            continue;
        }
        if !out
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(name))
        {
            out.push(name.to_string());
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Collectors before 0.7 could turn a bundled fallback miss into a strict
/// negative. They sent no feed provenance and we cannot recheck the IP.
pub fn normalize_legacy_address(ev: &mut IngestEvent, version: &str) {
    if !(ev.address_check == Some(AddressCheck::OutOfRange)
        || ev.basis == Some(ClassificationBasis::Impersonated)
        || ev.bot_verified == Some(false))
    {
        return;
    }
    let old = version
        .trim_start_matches('v')
        .strip_prefix("0.")
        .and_then(|v| v.split('.').next()?.parse::<u32>().ok())
        .is_some_and(|minor| minor < 7);
    if !old {
        return;
    }
    ev.bot_verified = None;
    ev.address_check = Some(AddressCheck::NoRange);
    let name = ev.bot_name.as_deref().unwrap_or_default();
    let name = name.strip_prefix("Impersonating ").unwrap_or(name);
    if let Some(agent) = lookup_agent(name) {
        ev.traffic_kind = agent.traffic_kind();
        ev.agent_id = Some(agent.id);
        ev.bot_name = Some(agent.name);
        ev.basis = Some(ClassificationBasis::Declared);
    } else if ev.basis == Some(ClassificationBasis::Impersonated)
        || name != ev.bot_name.as_deref().unwrap_or_default()
    {
        ev.bot_name = Some(name.to_owned());
        ev.basis = Some(ClassificationBasis::Pattern);
        ev.traffic_kind = TrafficKind::Bot;
    }
}

/// Bind evidence to trusted site configuration, never to a domain learned from
/// this request. Call after computing batch identity, before admission.
pub fn bind_signature(ev: &mut IngestEvent, domains: &[String]) {
    ev.signature_reason = None;
    // A collector cannot assert that a signature was checked on the hub.
    if ev.basis == Some(ClassificationBasis::Signed)
        || ev.signature == Some(SignatureStatus::Verified)
    {
        ev.address_check = None;
        ev.basis = Some(ClassificationBasis::UnverifiedSignature);
        ev.signature = Some(SignatureStatus::Unverified);
        ev.bot_verified = None;
        ev.agent_id = None;
        ev.bot_name = None;
        ev.traffic_kind = TrafficKind::Bot;
        ev.catalog_version = None;
    }
    let Some(se) = ev.signature_evidence.as_ref() else {
        return;
    };
    let allowed = se.authority.as_deref().is_some_and(|authority| {
        let host = authority.trim();
        let bare = host
            .rsplit_once(':')
            .filter(|(_, port)| port.parse::<u16>().is_ok())
            .map_or(host, |(name, _)| name);
        domains.iter().any(|d| {
            !d.is_empty() && (host.eq_ignore_ascii_case(d) || bare.eq_ignore_ascii_case(d))
        })
    });
    if !allowed {
        ev.signer = se
            .signature_agent
            .as_deref()
            .and_then(|s| crate::webbotauth::extract_agent_host(s, None));
        ev.signature = Some(SignatureStatus::Unverified);
        ev.signature_reason = Some(
            if domains.is_empty() {
                "authority_unconfigured"
            } else {
                "authority_mismatch"
            }
            .into(),
        );
        ev.signature_evidence = None;
    }
}

/// Apply hub catalog authority to an incoming event at ingest.
/// - Re-evaluates `ua_products` against the hub's active catalog when the event came from a
///   collector with an older (or absent) `catalog_version`, so stale collectors still yield the
///   hub's verdict for newly added tokens (outranking datacenter `Network` and `Human`).
/// - Normalizes legacy events (older agents without `basis`/`agent_id`) onto the ladder.
pub fn apply_hub_authority(ev: &mut IngestEvent) {
    // Enforce evidence field bounds on every event regardless of source.
    if let Some(products) = ev.ua_products.take() {
        ev.ua_products = sanitize_ua_products(products);
    }
    if let Some(ref mut s) = ev.agent_id
        && s.len() > 64
    {
        s.truncate(s.floor_char_boundary(64));
    }
    if let Some(ref mut s) = ev.signer {
        ev.signer = crate::agents::normalize_signer_host(s);
    }
    if let Some(ref mut s) = ev.catalog_version
        && s.len() > 64
    {
        s.truncate(s.floor_char_boundary(64));
    }

    let hub_ver = catalog_version();

    // Always consume and discard ephemeral signature evidence at the hub/Cloud ingest.
    let sig_evidence = ev.signature_evidence.take();
    let mut unverified_sig_host: Option<Option<String>> = None;

    if let Some(se) = sig_evidence {
        let key_set = current_signer_key_set();
        match verify_web_bot_auth(&se, ev.ts, &key_set) {
            VerificationOutcome::Verified {
                signer_host,
                agent_id,
                agent_name,
            } => {
                // Rung 1: verified signature outranks UA and datacenter rules.
                let Some(entry) = lookup_agent(&agent_id) else {
                    ev.traffic_kind = TrafficKind::Bot;
                    ev.signature = Some(SignatureStatus::Unverified);
                    ev.signature_reason = Some("catalog_changed".into());
                    ev.basis = Some(ClassificationBasis::UnverifiedSignature);
                    return;
                };
                if ev.agent_id.as_deref() != Some(agent_id.as_str()) {
                    ev.address_check = None;
                }
                ev.traffic_kind = entry.traffic_kind();
                ev.agent_id = Some(agent_id);
                ev.bot_name = Some(agent_name);
                // bot_verified is the legacy IP flag. A signature is independent.
                ev.bot_verified = (ev.address_check == Some(AddressCheck::InRange)).then_some(true);
                ev.signature_reason = None;
                ev.ai_referral = None;
                ev.basis = Some(ClassificationBasis::Signed);
                ev.signer = Some(signer_host);
                ev.signature = Some(SignatureStatus::Verified);
                ev.catalog_version = Some(hub_ver);
                return;
            }
            VerificationOutcome::Invalid {
                signer_host,
                reason,
            } => {
                ev.signature_reason = Some(reason.into());
                unverified_sig_host = Some(signer_host.clone());
                // Invalid signature attributes nothing; record status and continue from rung 2.
                ev.signer = signer_host;
                ev.signature = Some(SignatureStatus::Invalid);
            }
            VerificationOutcome::Unverified {
                signer_host,
                reason,
            } => {
                ev.signature_reason = Some(reason.into());
                ev.signer = signer_host.clone();
                ev.signature = Some(SignatureStatus::Unverified);
                unverified_sig_host = Some(signer_host);
            }
        }
    } else if matches!(
        ev.signature,
        Some(SignatureStatus::Unverified | SignatureStatus::Invalid)
    ) && ev.basis != Some(ClassificationBasis::Signed)
    {
        // Collector hit the 4 KB cap and pre-marked the signature Unverified.
        unverified_sig_host = Some(ev.signer.clone());
    }

    // Already verified by signature — preserve rung 1.
    if ev.basis == Some(ClassificationBasis::Signed) {
        if ev.catalog_version.is_none() {
            ev.catalog_version = Some(hub_ver);
        }
        return;
    }

    let same_catalog = ev.catalog_version.as_deref() == Some(hub_ver.as_str());
    if same_catalog && ev.basis.is_some() && unverified_sig_host.is_none() {
        return;
    }

    let mut matched_catalog = matches!(
        ev.basis,
        Some(
            ClassificationBasis::AddressVerified
                | ClassificationBasis::Impersonated
                | ClassificationBasis::Declared
        )
    );

    // Re-evaluate `ua_products` against the hub's active catalog when present (rungs 2-4).
    if (!same_catalog || ev.basis.is_none())
        && let Some(ref products) = ev.ua_products
        && let Some(m) = classify_ua_products(products)
    {
        let canonical_existing = ev
            .bot_name
            .as_deref()
            .map(|b| b.strip_prefix("Impersonating ").unwrap_or(b));
        let already_same_agent = ev.agent_id.as_deref() == Some(m.id.as_str())
            || canonical_existing == Some(m.name.as_str());

        if m.kind == TrafficKind::AiCrawler {
            let addr_check = if already_same_agent {
                ev.address_check.unwrap_or(match ev.bot_verified {
                    Some(true) => AddressCheck::InRange,
                    Some(false) => AddressCheck::OutOfRange,
                    None => AddressCheck::NoRange,
                })
            } else {
                // Collector did not yet know this agent, so no IP check was run.
                AddressCheck::NoRange
            };

            ev.agent_id = Some(m.id);
            ev.ai_referral = None;
            ev.address_check = Some(addr_check);

            match addr_check {
                AddressCheck::InRange => {
                    ev.traffic_kind = TrafficKind::AiCrawler;
                    ev.bot_name = Some(m.name);
                    ev.bot_verified = Some(true);
                    ev.basis = Some(ClassificationBasis::AddressVerified);
                }
                AddressCheck::OutOfRange if m.address_policy == AddressPolicy::Strict => {
                    ev.traffic_kind = TrafficKind::Bot;
                    ev.bot_name = Some(format!("Impersonating {}", m.name));
                    ev.bot_verified = Some(false);
                    ev.basis = Some(ClassificationBasis::Impersonated);
                }
                _ => {
                    ev.traffic_kind = TrafficKind::AiCrawler;
                    ev.bot_name = Some(m.name);
                    ev.bot_verified = None;
                    ev.basis = Some(ClassificationBasis::Declared);
                }
            }
        } else {
            ev.traffic_kind = TrafficKind::Bot;
            ev.agent_id = Some(m.id);
            ev.bot_name = Some(m.name);
            ev.bot_verified = None;
            ev.ai_referral = None;
            ev.basis = Some(ClassificationBasis::Declared);
        }
        ev.catalog_version = Some(hub_ver);
        return;
    }

    // Legacy event normalization (older agents without `basis`).
    if ev.basis.is_none() {
        match ev.traffic_kind {
            TrafficKind::Human => {
                ev.basis = Some(ClassificationBasis::None);
            }
            TrafficKind::AiCrawler => {
                let raw_name = ev
                    .bot_name
                    .clone()
                    .unwrap_or_else(|| "UnknownAI".to_string());
                let entry = lookup_agent(&raw_name);
                if ev.agent_id.is_none() {
                    ev.agent_id = entry.as_ref().map(|e| e.id.clone());
                }
                let strict = entry
                    .as_ref()
                    .is_some_and(|e| e.address_policy == AddressPolicy::Strict);
                // Versionless edge products may have no matching ua_products.
                // The explicit check still applies to the named agent.
                let checked = ev.address_check.unwrap_or(match ev.bot_verified {
                    Some(true) => AddressCheck::InRange,
                    Some(false) => AddressCheck::OutOfRange,
                    None => AddressCheck::NoRange,
                });
                match checked {
                    AddressCheck::InRange => {
                        ev.bot_verified = Some(true);
                        ev.address_check = Some(AddressCheck::InRange);
                        ev.basis = Some(ClassificationBasis::AddressVerified);
                    }
                    AddressCheck::OutOfRange if strict || entry.is_none() => {
                        ev.bot_verified = Some(false);
                        ev.address_check = Some(AddressCheck::OutOfRange);
                        ev.traffic_kind = TrafficKind::Bot;
                        ev.bot_name = Some(format!("Impersonating {raw_name}"));
                        ev.basis = Some(ClassificationBasis::Impersonated);
                    }
                    _ => {
                        ev.bot_verified = None;
                        ev.address_check = Some(AddressCheck::NoRange);
                        ev.basis = Some(ClassificationBasis::Declared);
                    }
                }
                matched_catalog = true;
            }
            TrafficKind::Bot => {
                if ev
                    .bot_name
                    .as_deref()
                    .is_some_and(|b| b.starts_with("Datacenter:"))
                {
                    ev.basis = Some(ClassificationBasis::Network);
                } else if ev
                    .bot_name
                    .as_deref()
                    .is_some_and(|b| b.starts_with("Impersonating "))
                {
                    ev.basis = Some(ClassificationBasis::Impersonated);
                    matched_catalog = true;
                } else {
                    ev.basis = Some(ClassificationBasis::Pattern);
                }
            }
        }
    }

    // Rung 5: unverified Web Bot Auth signature (not matched by rungs 2-4) -> Junk, never a person.
    if !matched_catalog && let Some(host_opt) = unverified_sig_host {
        ev.traffic_kind = TrafficKind::Bot;
        ev.agent_id = None;
        ev.ai_referral = None;
        ev.basis = Some(ClassificationBasis::UnverifiedSignature);
        ev.bot_name = Some(match host_opt {
            _ if ev.signature == Some(SignatureStatus::Invalid) => {
                "Failed request signature".into()
            }
            Some(h) if crate::agents::lookup_by_signer(&h).is_some() => {
                format!("Unverified signed agent ({h})")
            }
            Some(h) => format!("Unrecognised signed agent ({h})"),
            None => "Unrecognised signed agent".to_string(),
        });
    }

    ev.catalog_version = Some(hub_ver);
}

fn looks_like_browser(ua_lower: &str) -> bool {
    let trimmed = ua_lower.trim();
    if trimmed.contains('"') {
        return false;
    }
    let has_prefix = trimmed.starts_with("mozilla/") || trimmed.starts_with("opera/");
    let has_engine = trimmed.contains("applewebkit/")
        || trimmed.contains("gecko/")
        || trimmed.contains("trident/")
        || trimmed.contains("presto/")
        || trimmed.contains("chrome/")
        || trimmed.contains("crios/")
        || trimmed.contains("firefox/")
        || trimmed.contains("fxios/")
        || trimmed.contains("safari/")
        || trimmed.contains("edg/");
    has_prefix && has_engine
}

fn extract_client_token(ua: &str) -> Option<String> {
    let token = ua.split_whitespace().next()?.trim();
    if token.is_empty()
        || token == "-"
        || !token
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        || token.to_ascii_lowercase().starts_with("mozilla/")
    {
        return None;
    }
    let truncated: String = token.chars().take(40).collect();
    Some(truncated)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientInfo {
    pub browser: Option<String>,
    pub os: Option<String>,
    pub device: Option<String>,
}

/// Lightweight zero-dependency browser / OS / device parser for human User-Agents.
pub fn parse_client(user_agent: &str) -> ClientInfo {
    let ua = user_agent.to_ascii_lowercase();
    if ua.trim().is_empty() {
        return ClientInfo::default();
    }

    let browser = if ua.contains("edg/") || ua.contains("edga/") || ua.contains("edgios/") {
        Some("Edge")
    } else if ua.contains("opr/") || ua.contains("opera/") {
        Some("Opera")
    } else if ua.contains("samsungbrowser/") {
        Some("Samsung Internet")
    } else if ua.contains("duckduckgo/") {
        Some("DuckDuckGo")
    } else if ua.contains("firefox/") || ua.contains("fxios/") {
        Some("Firefox")
    } else if ua.contains("chrome/") || ua.contains("crios/") {
        Some("Chrome")
    } else if ua.contains("safari/") {
        Some("Safari")
    } else if ua.contains("msie ") || ua.contains("trident/") {
        Some("IE")
    } else {
        None
    };

    let os = if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ipod") {
        Some("iOS")
    } else if ua.contains("android") {
        Some("Android")
    } else if ua.contains("cros ") || ua.contains("; cros") {
        Some("ChromeOS")
    } else if ua.contains("windows") {
        Some("Windows")
    } else if ua.contains("mac os x") || ua.contains("macintosh") {
        Some("macOS")
    } else if ua.contains("linux") {
        Some("Linux")
    } else {
        None
    };

    let device = if ua.contains("ipad")
        || ua.contains("tablet")
        || ua.contains("playbook")
        || ua.contains("silk/")
        || (ua.contains("android") && !ua.contains("mobile"))
    {
        Some("tablet")
    } else if ua.contains("mobile")
        || ua.contains("iphone")
        || ua.contains("ipod")
        || ua.contains("android")
    {
        Some("mobile")
    } else if os.is_some() || browser.is_some() {
        Some("desktop")
    } else {
        None
    };

    ClientInfo {
        browser: browser.map(str::to_string),
        os: os.map(str::to_string),
        device: device.map(str::to_string),
    }
}

const AI_UTM_ALIASES: &[(&str, &str)] = &[
    ("chatgpt", "ChatGPT"),
    ("openai", "ChatGPT"),
    ("perplexity", "Perplexity"),
    ("claude", "Claude"),
    ("anthropic", "Claude"),
    ("gemini", "Gemini"),
    ("copilot", "Copilot"),
    ("grok", "Grok"),
    ("kagi", "Kagi"),
    ("phind", "Phind"),
];

pub fn detect_ai_referral(referrer_host: Option<&str>, utm_source: Option<&str>) -> Option<String> {
    if let Some(host) = referrer_host {
        let host_lower = host.to_ascii_lowercase();
        for (domain, name) in AI_REFERRAL_DOMAINS {
            if host_lower == *domain || host_lower.ends_with(&format!(".{domain}")) {
                return Some((*name).to_string());
            }
        }
    }
    if let Some(utm) = utm_source {
        let utm_lower = utm.trim().to_ascii_lowercase();
        for (domain, name) in AI_REFERRAL_DOMAINS {
            if utm_lower == *domain {
                return Some((*name).to_string());
            }
        }
        for (alias, name) in AI_UTM_ALIASES {
            if utm_lower == *alias {
                return Some((*name).to_string());
            }
        }
    }
    None
}

fn normalize_referrer_host(host: &str) -> String {
    match host {
        "t.co" => "x.com".to_string(),
        "l.facebook.com" | "m.facebook.com" | "lm.facebook.com" | "web.facebook.com" | "fb.com" => {
            "facebook.com".to_string()
        }
        "l.instagram.com" | "m.instagram.com" => "instagram.com".to_string(),
        "old.reddit.com" | "out.reddit.com" | "np.reddit.com" | "amp.reddit.com" => {
            "reddit.com".to_string()
        }
        "lnkd.in" => "linkedin.com".to_string(),
        "l.threads.net" => "threads.net".to_string(),
        "m.youtube.com" | "youtu.be" => "youtube.com".to_string(),
        "gemini.google.com" => "gemini.google.com".to_string(),
        h if h == "google.com" || h.ends_with(".google.com") || is_google_cctld(h) => {
            "google.com".to_string()
        }
        _ => host.to_string(),
    }
}

fn is_google_cctld(host: &str) -> bool {
    let Some(rest) = host.strip_prefix("google.") else {
        return false;
    };
    // Match 2-letter ccTLDs (google.de, google.fr) or google.co.uk / google.com.au.
    (rest.len() == 2 && rest.bytes().all(|b| b.is_ascii_alphabetic()))
        || rest
            .strip_prefix("co.")
            .or_else(|| rest.strip_prefix("com."))
            .is_some_and(|cc| cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// Extract normalized referrer host (lowercase, `www.` stripped, common social/search aliases
/// collapsed), returning `None` for invalid URLs or self-referrals matching `own_domains`.
pub fn extract_referrer_host(raw_referer: &str, own_domains: &[String]) -> Option<String> {
    let trimmed = raw_referer.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let stripped = host.strip_prefix("www.").unwrap_or(&host);
    let normalized = normalize_referrer_host(stripped);
    if own_domains.iter().any(|d| {
        let d_norm = d.to_ascii_lowercase();
        let d_norm = d_norm.strip_prefix("www.").unwrap_or(&d_norm);
        d_norm == stripped || d_norm == normalized
    }) {
        return None;
    }
    Some(normalized)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UtmParams {
    pub source: Option<String>,
    pub medium: Option<String>,
    pub campaign: Option<String>,
}

/// Normalize a request URI into `(clean_path, UtmParams)`.
pub fn normalize_path_and_utm(raw_uri: &str) -> (String, UtmParams) {
    let (path_part, query_part) = match raw_uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_uri, None),
    };

    let mut path = if path_part.is_empty() {
        "/".to_string()
    } else if path_part.starts_with('/') {
        path_part.to_string()
    } else {
        format!("/{path_part}")
    };

    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }

    let mut utm = UtmParams::default();
    if let Some(q) = query_part {
        for pair in q.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            let clean: String = v.chars().take(64).collect();
            if k.eq_ignore_ascii_case("utm_source") {
                utm.source = Some(clean);
            } else if k.eq_ignore_ascii_case("utm_medium") {
                utm.medium = Some(clean);
            } else if k.eq_ignore_ascii_case("utm_campaign") {
                utm.campaign = Some(clean);
            }
        }
    }

    (path, utm)
}

/// Normalize a request URI into `(clean_path, utm_source)`.
pub fn normalize_path(raw_uri: &str) -> (String, Option<String>) {
    let (path, utm) = normalize_path_and_utm(raw_uri);
    (path, utm.source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versionless_edge_claims_preserve_address_verdicts() {
        for (name, check, expected) in [
            (
                "GoogleOther",
                AddressCheck::InRange,
                ClassificationBasis::AddressVerified,
            ),
            (
                "GPTBot",
                AddressCheck::OutOfRange,
                ClassificationBasis::Impersonated,
            ),
            (
                "GPTBot",
                AddressCheck::NoRange,
                ClassificationBasis::Declared,
            ),
        ] {
            let mut ev = IngestEvent {
                traffic_kind: TrafficKind::AiCrawler,
                bot_name: Some(name.into()),
                ua_products: Some(vec!["Mozilla".into()]),
                address_check: Some(check),
                ..Default::default()
            };
            apply_hub_authority(&mut ev);
            assert_eq!(ev.address_check, Some(check));
            assert_eq!(ev.basis, Some(expected));
            assert_eq!(
                ev.traffic_kind == TrafficKind::Bot,
                expected == ClassificationBasis::Impersonated
            );
        }
    }

    #[test]
    fn fallback_misses_from_old_agents_are_not_proof_of_impersonation() {
        let mut ev = IngestEvent {
            traffic_kind: TrafficKind::Bot,
            bot_name: Some("Impersonating GPTBot".into()),
            basis: Some(ClassificationBasis::Impersonated),
            bot_verified: Some(false),
            address_check: Some(AddressCheck::OutOfRange),
            ..Default::default()
        };
        normalize_legacy_address(&mut ev, "0.7.0");
        assert_eq!(ev.basis, Some(ClassificationBasis::Impersonated));
        normalize_legacy_address(&mut ev, "0.6.0");
        assert_eq!(ev.basis, Some(ClassificationBasis::Declared));
        assert_eq!(ev.bot_name.as_deref(), Some("GPTBot"));
        assert_eq!(ev.traffic_kind, TrafficKind::AiCrawler);
        assert_eq!(ev.address_check, Some(AddressCheck::NoRange));
    }

    #[test]
    fn site_authority_and_failed_signatures_never_create_people() {
        for (host, allowed) in [
            ("Example.org:443", true),
            ("other.example.org", false),
            ("example.org.bad", false),
            ("", false),
        ] {
            let mut ev = IngestEvent {
                traffic_kind: TrafficKind::Human,
                signature_evidence: Some(crate::wire::SignatureEvidence {
                    signature: "bad".into(),
                    signature_input: "bad".into(),
                    signature_agent: Some("https://chatgpt.com".into()),
                    authority: Some(host.into()),
                    method: None,
                    scheme: None,
                    target_uri: None,
                }),
                ..Default::default()
            };
            bind_signature(&mut ev, &["example.org".into()]);
            assert_eq!(ev.signature_evidence.is_some(), allowed);
            apply_hub_authority(&mut ev);
            assert_eq!(ev.traffic_kind, TrafficKind::Bot);
            assert_ne!(ev.signature, Some(SignatureStatus::Verified));
            assert!(ev.signature_evidence.is_none());
            if !allowed {
                assert_eq!(ev.signature_reason.as_deref(), Some("authority_mismatch"));
            }
        }
    }

    #[test]
    fn classifies_ai_crawlers() {
        let c = classify_request(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            None,
            None,
        );
        assert_eq!(c.traffic_kind, TrafficKind::AiCrawler);
        assert_eq!(c.bot_name.as_deref(), Some("ClaudeBot"));
    }

    #[test]
    fn classifies_human_with_ai_referral() {
        let c = classify_request(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
            Some("chatgpt.com"),
            None,
        );
        assert_eq!(c.traffic_kind, TrafficKind::Human);
        assert_eq!(c.ai_referral.as_deref(), Some("ChatGPT"));
    }

    #[test]
    fn strips_self_referrals() {
        let own = vec!["www.example.com".to_string()];
        assert_eq!(
            extract_referrer_host("https://example.com/blog", &own),
            None
        );
        assert_eq!(
            extract_referrer_host("https://www.perplexity.ai/search?q=rust", &own).as_deref(),
            Some("perplexity.ai")
        );
    }

    #[test]
    fn normalizes_paths_and_extracts_utm_source() {
        let (path, utm) = normalize_path("/docs/intro/?utm_source=chatgpt.com&ref=1");
        assert_eq!(path, "/docs/intro");
        assert_eq!(utm.as_deref(), Some("chatgpt.com"));
    }

    #[test]
    fn classifies_monitors_and_non_browser_clients_as_bots() {
        let gatus = classify_request("Gatus/1.0", None, None);
        assert_eq!(gatus.traffic_kind, TrafficKind::Bot);
        assert_eq!(gatus.bot_name.as_deref(), Some("Gatus"));

        let custom = classify_request("MyInternalCheck/2.3", None, None);
        assert_eq!(custom.traffic_kind, TrafficKind::Bot);
        assert_eq!(custom.bot_name.as_deref(), Some("MyInternalCheck/2.3"));

        // Quoted or prefix-injected browser UAs are automated/malformed clients, not humans.
        let quoted = classify_request(
            r#""Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36""#,
            None,
            None,
        );
        assert_eq!(quoted.traffic_kind, TrafficKind::Bot);
        assert_eq!(quoted.bot_name.as_deref(), Some("UnknownClient"));

        let trailing_quote = classify_request(
            r#"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36""#,
            None,
            None,
        );
        assert_eq!(trailing_quote.traffic_kind, TrafficKind::Bot);
        assert_eq!(trailing_quote.bot_name.as_deref(), Some("UnknownClient"));

        let prefixed = classify_request(
            "visionheight.com/scan Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0.0.0 Safari/537.36",
            None,
            None,
        );
        assert_eq!(prefixed.traffic_kind, TrafficKind::Bot);
        assert_eq!(prefixed.bot_name.as_deref(), Some("visionheight.com/scan"));

        // Legitimate embedded iOS WebKit and Opera Presto UAs remain human.
        let ios_webview = classify_request(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
            None,
            None,
        );
        assert_eq!(ios_webview.traffic_kind, TrafficKind::Human);

        let opera = classify_request(
            "Opera/9.80 (Windows NT 6.1; WOW64) Presto/2.12.388 Version/12.18",
            None,
            None,
        );
        assert_eq!(opera.traffic_kind, TrafficKind::Human);
    }

    #[test]
    fn parses_browser_os_and_device() {
        let mac = parse_client(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        );
        assert_eq!(mac.browser.as_deref(), Some("Chrome"));
        assert_eq!(mac.os.as_deref(), Some("macOS"));
        assert_eq!(mac.device.as_deref(), Some("desktop"));

        let ios = parse_client(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
        );
        assert_eq!(ios.browser.as_deref(), Some("Safari"));
        assert_eq!(ios.os.as_deref(), Some("iOS"));
        assert_eq!(ios.device.as_deref(), Some("mobile"));

        let edge = parse_client(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        );
        assert_eq!(edge.browser.as_deref(), Some("Edge"));
        assert_eq!(edge.os.as_deref(), Some("Windows"));
        assert_eq!(edge.device.as_deref(), Some("desktop"));
    }

    #[test]
    fn extract_ua_products_strips_versions_comments_urls_and_identifiers() {
        let p1 = extract_ua_products(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 ExampleAgent/1.0 (u:0123456789abcdef)",
        );
        assert_eq!(
            p1,
            vec!["Mozilla", "AppleWebKit", "Chrome", "Safari", "ExampleAgent"]
        );
        for tok in &p1 {
            assert!(!tok.contains('/'));
            assert!(!tok.contains(':'));
            assert!(!tok.contains("0123456789"));
            assert!(!tok.contains("151"));
            assert!(!tok.contains("Linux"));
        }

        let p2 = extract_ua_products(
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.4; +https://openai.com/gptbot)",
        );
        assert_eq!(p2, vec!["Mozilla", "AppleWebKit", "GPTBot"]);

        // Cap at 12 names and 32 chars each.
        let long_name = format!("{}/1.0", "A".repeat(33));
        let many = (0..20)
            .map(|i| format!("Prod{i}/1.0"))
            .collect::<Vec<_>>()
            .join(" ");
        let p3 = extract_ua_products(&format!("{long_name} {many}"));
        assert_eq!(p3.len(), 12);
        assert!(p3.iter().all(|n| n.len() <= 32));
    }

    #[test]
    fn hub_authority_reclassifies_stale_collector_event_and_outranks_datacenter() {
        let _catalog_lock = crate::agents::CATALOG_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        use crate::agents::{
            AddressPolicy, AgentEntry, AgentRole, reset_to_builtin, set_config_agents,
        };

        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                reset_to_builtin();
            }
        }
        let _guard = ResetGuard;
        reset_to_builtin();

        // Simulate a stale collector on an older catalog classifying a datacenter browser agent
        // as Datacenter:AWS before the hub added `FutureAgent`.
        let mut ev = IngestEvent {
            site_id: "s1".into(),
            ts: 1_765_000_000,
            visitor_hash: [9; 16],
            path: "/".into(),
            traffic_kind: TrafficKind::Bot,
            bot_name: Some("Datacenter:AWS".into()),
            basis: Some(ClassificationBasis::Network),
            ua_products: Some(vec![
                "Mozilla".into(),
                "AppleWebKit".into(),
                "Chrome".into(),
                "Safari".into(),
                "FutureAgent".into(),
            ]),
            asn: Some(16509),
            catalog_version: Some("2025-01-01.1".into()),
            ..Default::default()
        };

        set_config_agents(vec![AgentEntry {
            id: "future-agent".into(),
            name: "FutureAgent".into(),
            operator: "Future".into(),
            role: AgentRole::Assistant,
            ua_tokens: vec!["futureagent".into()],
            signers: vec![],
            address_feed: None,
            fallback_cidrs: vec![],
            address_policy: AddressPolicy::Advisory,
            ai: None,
            min_derecho: None,
        }])
        .unwrap();

        apply_hub_authority(&mut ev);
        assert_eq!(ev.traffic_kind, TrafficKind::AiCrawler);
        assert_eq!(ev.agent_id.as_deref(), Some("future-agent"));
        assert_eq!(ev.bot_name.as_deref(), Some("FutureAgent"));
        assert_eq!(ev.basis, Some(ClassificationBasis::Declared));
        assert_eq!(ev.address_check, Some(AddressCheck::NoRange));
    }
}
