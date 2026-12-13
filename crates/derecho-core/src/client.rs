use crate::agents::catalog_version;
use crate::botip::verify_ai_crawler_ip;
use crate::classify::{
    classify_request, extract_referrer_host, extract_ua_products, normalize_path_and_utm,
    parse_client,
};
use crate::config::Config;
use crate::geo::GeoIpResolver;
use crate::hash::compute_visitor_hash;
use crate::webbotauth::{extract_agent_host, has_web_bot_auth_tag};
use crate::wire::{
    AddressCheck, ClassificationBasis, EventSource, IngestEvent, SignatureEvidence,
    SignatureStatus, TrafficKind,
};
use ipnet::IpNet;
use std::net::IpAddr;

/// Returns true if `ip` is loopback or matches any configured `trusted_proxies` IP/CIDR.
pub fn is_trusted_proxy_ip(ip: IpAddr, trusted_proxies: &[String]) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return true;
    }
    for entry in trusted_proxies {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(net) = trimmed.parse::<IpNet>() {
            if net.contains(&ip) {
                return true;
            }
        } else if let Ok(exact) = trimmed.parse::<IpAddr>()
            && exact.to_canonical() == ip
        {
            return true;
        }
    }
    false
}

/// Extract and canonicalize the client IP from reverse-proxy headers.
/// - When `peer_ip` is `None` (Unix domain socket) or matches `is_trusted_proxy_ip`:
///   prefers the rightmost untrusted valid IP in `X-Forwarded-For`, falling back to a parsed
///   `X-Real-IP` only when `X-Forwarded-For` yields none. This prevents client `X-Real-IP`
///   spoofing behind proxies like Caddy that append to XFF without stripping `X-Real-IP`.
/// - When `peer_ip` is untrusted: ignores forwarded headers and returns canonical `peer_ip`.
pub fn extract_client_ip(
    peer_ip: Option<IpAddr>,
    xff: Option<&str>,
    x_real_ip: Option<&str>,
    trusted_proxies: &[String],
) -> Option<String> {
    let trusted = match peer_ip {
        None => true, // Unix domain socket peer is always local proxy
        Some(p) => is_trusted_proxy_ip(p, trusted_proxies),
    };

    if trusted {
        if let Some(xff_raw) = xff {
            for part in xff_raw.rsplit(',') {
                let candidate = part.trim();
                if let Ok(parsed) = candidate.parse::<IpAddr>() {
                    let canon = parsed.to_canonical();
                    if !is_trusted_proxy_ip(canon, trusted_proxies) {
                        return Some(canon.to_string());
                    }
                }
            }
            // All entries were trusted/loopback — fall back to leftmost valid IP if present.
            for part in xff_raw.split(',') {
                if let Ok(parsed) = part.trim().parse::<IpAddr>() {
                    return Some(parsed.to_canonical().to_string());
                }
            }
        }
        if let Some(real_raw) = x_real_ip
            && let Ok(parsed) = real_raw.trim().parse::<IpAddr>()
        {
            return Some(parsed.to_canonical().to_string());
        }
    }

    peer_ip.map(|p| p.to_canonical().to_string())
}

/// Raw hit inputs shared by both server log tailers and client beacons (`/d`, `/_d`, `/p.gif`).
pub struct RawHit<'a> {
    pub site_id: String,
    pub site_domains: &'a [String],
    pub ignore_paths: &'a [String],
    pub ts: i64,
    pub ip: &'a str,
    pub user_agent: &'a str,
    pub raw_path: &'a str,
    pub raw_referer: Option<&'a str>,
    pub status: u16,
    pub bytes: u64,
    pub viewport: Option<String>,
    pub event_name: Option<String>,
    pub source: EventSource,
    /// When `true` (server log tailer), drop human redirects/4xx and machine/probe paths while
    /// preserving human 5xx errors (for `5xx_spike` alerting) and all bot/AI-crawler requests.
    pub apply_log_human_filter: bool,
    /// Optional ephemeral Web Bot Auth signature headers captured from the request/log line.
    pub signature_evidence: Option<SignatureEvidence>,
}

/// Unified event-enrichment pipeline shared by log tailers, local agent beacons, and hub beacons.
pub fn enrich_hit(
    config: &Config,
    geo: Option<&GeoIpResolver>,
    salt: &[u8; 32],
    hit: RawHit<'_>,
) -> Option<IngestEvent> {
    if config.is_ip_ignored(hit.ip) || config.is_ua_ignored(hit.user_agent) {
        return None;
    }

    let (path, utm) = normalize_path_and_utm(hit.raw_path);
    let normalized_event = hit
        .event_name
        .map(|e| e.trim().chars().take(64).collect::<String>())
        .filter(|e| !e.is_empty());
    if normalized_event.is_none() && ignored_page(&path, hit.ignore_paths) {
        return None;
    }

    let referrer_host = hit
        .raw_referer
        .and_then(|r| extract_referrer_host(r, hit.site_domains));
    let mut class = classify_request(
        hit.user_agent,
        referrer_host.as_deref(),
        utm.source.as_deref(),
    );

    if hit.apply_log_human_filter
        && class.traffic_kind == TrafficKind::Human
        && (crate::logparse::is_human_noise_path(&path)
            || (!crate::logparse::is_human_pageview_status(hit.status) && hit.status < 500))
    {
        return None;
    }

    let geo_info = geo.map(|g| g.lookup(hit.ip)).unwrap_or_default();

    // Datacenter/cloud ASN traffic masquerading as a consumer browser is classified as automated
    // (rung 6 — only reached after catalog rungs 1-5).
    if class.traffic_kind == TrafficKind::Human
        && let Some(provider) = geo_info.datacenter_provider
    {
        class.traffic_kind = TrafficKind::Bot;
        class.bot_name = Some(format!("Datacenter:{provider}"));
        class.ai_referral = None;
        class.basis = ClassificationBasis::Network;
    }

    let visitor_hash = compute_visitor_hash(salt, &hit.site_id, hit.ip, hit.user_agent);
    let client_info = if class.traffic_kind == TrafficKind::Human {
        parse_client(hit.user_agent)
    } else {
        Default::default()
    };

    // Rungs 2-4: address check for declared AI agents.
    let mut address_check: Option<AddressCheck> = None;
    let bot_verified = if class.traffic_kind == TrafficKind::AiCrawler {
        let verified = class
            .bot_name
            .as_deref()
            .and_then(|b| verify_ai_crawler_ip(b, hit.ip));
        match verified {
            Some(true) => {
                address_check = Some(AddressCheck::InRange);
                class.basis = ClassificationBasis::AddressVerified;
            }
            Some(false) => {
                // Rung 3: outside a strict published range -> impersonated (Junk).
                address_check = Some(AddressCheck::OutOfRange);
                class.basis = ClassificationBasis::Impersonated;
                class.traffic_kind = TrafficKind::Bot;
                if let Some(name) = class.bot_name.take() {
                    class.bot_name = Some(format!("Impersonating {name}"));
                }
            }
            None => {
                address_check = Some(AddressCheck::NoRange);
                class.basis = ClassificationBasis::Declared;
            }
        }
        verified
    } else {
        None
    };

    let ua_products = {
        let p = extract_ua_products(hit.user_agent);
        if p.is_empty() { None } else { Some(p) }
    };

    let (mut signer, mut signature, mut signature_evidence) = (None, None, None);
    if let Some(se) = hit.signature_evidence
        && has_web_bot_auth_tag(&se.signature_input)
    {
        if se.approx_bytes() > SignatureEvidence::MAX_BYTES {
            signer = se
                .signature_agent
                .as_deref()
                .and_then(|sa| extract_agent_host(sa, None));
            signature = Some(SignatureStatus::Unverified);
        } else {
            signature_evidence = Some(se);
        }
    }

    Some(IngestEvent {
        site_id: hit.site_id,
        ts: hit.ts,
        visitor_hash,
        path,
        status: hit.status,
        bytes: hit.bytes,
        referrer_host,
        traffic_kind: class.traffic_kind,
        bot_name: class.bot_name,
        bot_verified,
        ai_referral: class.ai_referral,
        country: geo_info.country,
        region: geo_info.region,
        city: geo_info.city,
        browser: client_info.browser,
        os: client_info.os,
        device: client_info.device,
        utm_source: utm.source,
        utm_medium: utm.medium,
        utm_campaign: utm.campaign,
        asn: geo_info.asn,
        viewport: hit.viewport.filter(|v| !v.is_empty()),
        source: hit.source,
        event_name: normalized_event,
        agent_id: class.agent_id,
        basis: Some(class.basis),
        signer,
        signature,
        signature_reason: None,
        ua_products,
        address_check,
        catalog_version: Some(catalog_version()),
        signature_evidence,
    })
}

/// Attach Web Bot Auth signature evidence from HTTP headers on beacon/pixel endpoints.
/// Enforces the 4 KB collector cap (marking over-cap payloads `Unverified` and omitting evidence).
#[allow(clippy::too_many_arguments)]
pub fn attach_signature_from_headers(
    ev: &mut IngestEvent,
    sig: Option<&str>,
    sig_input: Option<&str>,
    sig_agent: Option<&str>,
    authority: Option<&str>,
    method: Option<&str>,
    scheme: Option<&str>,
    target_uri: Option<&str>,
) {
    let Some(sig_input_str) = sig_input.map(str::trim).filter(|s| has_web_bot_auth_tag(s)) else {
        return;
    };
    let Some(sig_str) = sig.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let se = SignatureEvidence {
        signature: sig_str.to_string(),
        signature_input: sig_input_str.to_string(),
        signature_agent: sig_agent
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        authority: authority
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        method: method
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        scheme: scheme
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        target_uri: target_uri
            .and_then(|uri| crate::webbotauth::signature_target(uri.trim(), sig_input_str, false)),
    };
    if se.approx_bytes() > SignatureEvidence::MAX_BYTES {
        ev.signer = se
            .signature_agent
            .as_deref()
            .and_then(|sa| extract_agent_host(sa, None));
        ev.signature = Some(SignatureStatus::Unverified);
        ev.signature_evidence = None;
    } else {
        ev.signature_evidence = Some(se);
    }
}

/// Shared pure builder for JS/pixel client beacons used by both the hub and local agent listener.
#[allow(clippy::too_many_arguments)]
pub fn build_client_event(
    config: &Config,
    geo: Option<&GeoIpResolver>,
    salt: &[u8; 32],
    site_id: String,
    site_domains: &[String],
    ignore_paths: &[String],
    ts: i64,
    ip: &str,
    user_agent: &str,
    raw_path: &str,
    raw_referer: Option<&str>,
    viewport: Option<String>,
    event_name: Option<String>,
    source: EventSource,
) -> Option<IngestEvent> {
    enrich_hit(
        config,
        geo,
        salt,
        RawHit {
            site_id,
            site_domains,
            ignore_paths,
            ts,
            ip,
            user_agent,
            raw_path,
            raw_referer,
            status: 200,
            bytes: 0,
            viewport,
            event_name,
            source,
            apply_log_human_filter: false,
            signature_evidence: None,
        },
    )
}

pub fn ignored_page(path: &str, rules: &[String]) -> bool {
    rules.iter().any(|p| {
        p.strip_suffix('*')
            .map_or(path == p, |prefix| path.starts_with(prefix))
    })
}

/// Edge bridges cannot see the site's configuration. Apply the same rule
/// at the hub, including the explicit custom-event exception.
pub fn accepts_batch_event(event: &IngestEvent, rules: &[String]) -> bool {
    // Invalid timestamps cannot safely participate in hour and window arithmetic on replay.
    if chrono::DateTime::from_timestamp(event.ts, 0).is_none() {
        return false;
    }
    event
        .event_name
        .as_deref()
        .is_some_and(|e| !e.trim().is_empty())
        || rules.is_empty()
        || !ignored_page(&normalize_path_and_utm(&event.path).0, rules)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_ignores_normalized_page_but_keeps_named_events() {
        for path in ["/private/", "/private?foo=1"] {
            let mut ev = IngestEvent {
                path: path.into(),
                ..Default::default()
            };
            let rules = vec!["/private".into()];
            assert!(!accepts_batch_event(&ev, &rules));
            ev.event_name = Some("signup".into());
            assert!(accepts_batch_event(&ev, &rules));
        }
    }

    #[test]
    fn prefers_rightmost_untrusted_xff_over_spoofed_x_real_ip() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        // Client spoofed X-Real-IP: 1.2.3.4, while Caddy appended real peer 198.51.100.7 to XFF
        let ip = extract_client_ip(
            Some(peer),
            Some("9.9.9.9, 198.51.100.7"),
            Some("1.2.3.4"),
            &[],
        );
        assert_eq!(ip.as_deref(), Some("198.51.100.7"));
    }

    #[test]
    fn rejects_invalid_x_real_ip_and_ignores_headers_from_untrusted_peer() {
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            extract_client_ip(Some(loopback), None, Some("not-an-ip"), &[]).as_deref(),
            Some("127.0.0.1")
        );
        let public_peer: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(
            extract_client_ip(
                Some(public_peer),
                Some("198.51.100.9"),
                Some("1.2.3.4"),
                &[]
            )
            .as_deref(),
            Some("203.0.113.5")
        );
    }

    #[test]
    fn trusts_configured_proxy_cidr_and_unix_socket() {
        let docker_gw: IpAddr = "172.18.0.1".parse().unwrap();
        assert_eq!(
            extract_client_ip(
                Some(docker_gw),
                Some("198.51.100.42"),
                None,
                &["172.18.0.0/16".into()]
            )
            .as_deref(),
            Some("198.51.100.42")
        );
        // Unix socket (peer_ip = None) trusts proxy headers
        assert_eq!(
            extract_client_ip(None, Some("::ffff:198.51.100.8"), None, &[]).as_deref(),
            Some("198.51.100.8")
        );
    }
}
