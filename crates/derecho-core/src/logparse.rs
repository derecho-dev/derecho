use crate::config::LogFormat;
use crate::webbotauth::has_web_bot_auth_tag;
use crate::wire::SignatureEvidence;
use chrono::DateTime;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLogHit {
    pub ts: i64,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub status: u16,
    pub bytes: u64,
    pub ip: String,
    pub user_agent: String,
    pub referer: Option<String>,
    pub is_non_document_fetch: bool,
    pub signature_evidence: Option<SignatureEvidence>,
}

const STATIC_EXTENSIONS: &[&str] = &[
    ".css", ".js", ".mjs", ".cjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".wav",
    ".ogg", ".wasm",
];

const MACHINE_EXTENSIONS: &[&str] = &[
    ".xml",
    ".json",
    ".txt",
    ".webmanifest",
    ".rss",
    ".atom",
    ".bak",
    ".old",
    ".save",
    ".orig",
    ".swp",
    ".sql",
    ".zip",
    ".tar",
    ".gz",
    ".log",
    ".env",
    ".yml",
    ".yaml",
    ".tfvars",
    ".tfstate",
    ".config",
    ".ini",
    ".conf",
    ".cfg",
    ".toml",
    ".properties",
    ".pem",
    ".key",
    ".crt",
    ".p12",
    ".pfx",
    ".sqlite",
    ".db",
    ".dump",
    ".dist",
    ".inc",
    "~",
];

const NOISE_EXACT_PATHS: &[&str] = &[
    "/robots.txt",
    "/sitemap.xml",
    "/manifest.json",
    "/site.webmanifest",
    "/ads.txt",
    "/security.txt",
    "/wp-login.php",
    "/xmlrpc.php",
    "/wp-json",
    "/telescope",
    "/actuator",
    "/server-status",
    "/server-info",
    "/up",
    "/health",
    "/healthz",
    "/ping",
    "/feed",
    "/rss",
    "/csrf-token",
    "/sanctum/csrf-cookie",
];

const NOISE_PATH_PREFIXES: &[&str] = &[
    "/api/",
    "/.well-known/",
    "/.env",
    "/.git",
    "/wp-admin/",
    "/wp-includes/",
    "/wp-content/",
    "/wp-json/",
    "/phpmyadmin",
    "/livewire/",
    "/telescope/",
    "/actuator/",
    "/_ignition/",
    "/cgi-bin/",
    "/vendor/phpunit/",
    "/userfiles/",
    "/_next/static/",
    "/_next/image",
    "/_next/data/",
];

const NOISE_PATH_SUBSTRINGS: &[&str] = &[
    "/.env",
    "/.git/",
    "/wp-config",
    "/phpinfo",
    "/_environment",
    "/xmlrpc.php",
];

pub fn parse_log_line(format: LogFormat, line: &str) -> Option<ParsedLogHit> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match format {
        LogFormat::CaddyJson => parse_caddy_json(trimmed),
        LogFormat::NginxJson => parse_nginx_json(trimmed),
        LogFormat::NginxCombined => parse_nginx_combined(trimmed),
    }
}

/// Parse Caddy's structured JSON access log line.
pub fn parse_caddy_json(line: &str) -> Option<ParsedLogHit> {
    let v: Value = serde_json::from_str(line).ok()?;
    let req = v.get("request")?;

    let ts = v
        .get("ts")
        .and_then(|t| t.as_f64().map(|f| f as i64).or_else(|| t.as_i64()))?;
    let host = req
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_string();
    let uri = req.get("uri").and_then(Value::as_str)?.to_string();
    let status = v.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
    let bytes = v.get("size").and_then(Value::as_u64).unwrap_or(0);

    let headers = req.get("headers");
    let ip = req
        .get("client_ip")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            req.get("remote_ip")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_default();

    let user_agent = first_header(headers, "User-Agent").unwrap_or_default();
    let referer = first_header(headers, "Referer").filter(|r| !r.is_empty());
    let sec_fetch_dest = first_header(headers, "Sec-Fetch-Dest")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let purpose = first_header(headers, "Sec-Purpose")
        .or_else(|| first_header(headers, "Purpose"))
        .or_else(|| first_header(headers, "X-Purpose"))
        .or_else(|| first_header(headers, "X-Moz"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let is_next_prefetch = first_header(headers, "Next-Router-Prefetch")
        .or_else(|| first_header(headers, "Next-Router-Segment-Prefetch"))
        .is_some_and(|v| !v.trim().is_empty());
    let is_non_document_fetch = (!sec_fetch_dest.is_empty()
        && sec_fetch_dest != "document"
        && sec_fetch_dest != "iframe"
        && sec_fetch_dest != "empty")
        || purpose.contains("prefetch")
        || purpose.contains("prerender")
        || is_next_prefetch;

    let scheme = if req.get("tls").is_some_and(|t| !t.is_null()) {
        "https"
    } else {
        "http"
    };
    let signature_evidence = extract_log_signature_evidence(
        first_header(headers, "Signature"),
        first_header(headers, "Signature-Input"),
        first_header(headers, "Signature-Agent"),
        &host,
        &method,
        scheme,
        &uri,
    );

    Some(ParsedLogHit {
        ts,
        host,
        method,
        uri,
        status,
        bytes,
        ip,
        user_agent,
        referer,
        is_non_document_fetch,
        signature_evidence,
    })
}

/// Parse Nginx JSON access log line (supporting our `derecho snippet nginx` format and common aliases).
pub fn parse_nginx_json(line: &str) -> Option<ParsedLogHit> {
    let v: Value = serde_json::from_str(line).ok()?;

    let ts = v
        .get("ts")
        .or_else(|| v.get("msec"))
        .and_then(|t| {
            t.as_f64()
                .map(|f| f as i64)
                .or_else(|| t.as_i64())
                .or_else(|| {
                    t.as_str()
                        .and_then(|s| s.parse::<f64>().ok())
                        .map(|f| f as i64)
                })
        })
        .or_else(|| {
            v.get("time_iso8601")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.timestamp())
        })?;

    let host = v
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let method = v
        .get("method")
        .or_else(|| v.get("request_method"))
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_string();
    let uri = v
        .get("uri")
        .or_else(|| v.get("request_uri"))
        .and_then(Value::as_str)?
        .to_string();
    let status = v
        .get("status")
        .and_then(|s| {
            s.as_u64()
                .or_else(|| s.as_str().and_then(|st| st.parse::<u64>().ok()))
        })
        .unwrap_or(200) as u16;
    let bytes = v
        .get("bytes")
        .or_else(|| v.get("body_bytes_sent"))
        .and_then(|b| {
            b.as_u64()
                .or_else(|| b.as_str().and_then(|st| st.parse::<u64>().ok()))
        })
        .unwrap_or(0);
    let ip = v
        .get("ip")
        .or_else(|| v.get("remote_addr"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let user_agent = v
        .get("ua")
        .or_else(|| v.get("http_user_agent"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let referer = v
        .get("referer")
        .or_else(|| v.get("http_referer"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|r| !r.is_empty() && *r != "-")
        .map(str::to_string);

    let json_opt_str = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(s) = v
                .get(*k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "-")
            {
                return Some(s.to_string());
            }
        }
        None
    };
    let scheme = json_opt_str(&["scheme"]).unwrap_or_else(|| "https".to_string());
    let mut signature_evidence = extract_log_signature_evidence(
        json_opt_str(&["sig", "http_signature", "signature"]),
        json_opt_str(&["sig_input", "http_signature_input", "signature_input"]),
        json_opt_str(&["sig_agent", "http_signature_agent", "signature_agent"]),
        &host,
        &method,
        &scheme,
        &uri,
    );

    if let Some(se) = &mut signature_evidence
        && v.get("query_redacted").and_then(Value::as_str) == Some("?")
    {
        se.target_uri = crate::webbotauth::signature_target(&uri, &se.signature_input, true);
    }

    Some(ParsedLogHit {
        ts,
        host,
        method,
        uri,
        status,
        bytes,
        ip,
        user_agent,
        referer,
        is_non_document_fetch: false,
        signature_evidence,
    })
}

/// Parse standard Nginx/Apache `combined` access log format:
/// `IP - user [04/Dec/2026:15:20:01 +0000] "GET /path HTTP/2.0" 200 1234 "referer" "user-agent"`
pub fn parse_nginx_combined(line: &str) -> Option<ParsedLogHit> {
    let (ip, rest) = line.split_once(' ')?;
    let (_, after_open) = rest.split_once('[')?;
    let (time_str, after_time) = after_open.split_once("] \"")?;
    let ts = DateTime::parse_from_str(time_str, "%d/%b/%Y:%H:%M:%S %z")
        .ok()?
        .timestamp();

    let (req_line, after_req) = after_time.split_once("\" ")?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts.next()?.to_string();
    let uri = unescape_nginx_combined(req_parts.next()?);

    let (status_bytes, after_sb) = after_req.split_once(" \"")?;
    let mut sb_parts = status_bytes.split_whitespace();
    let status = sb_parts.next()?.parse::<u16>().ok()?;
    let bytes = sb_parts.next()?.parse::<u64>().unwrap_or(0);

    let (raw_ref, after_ref) = after_sb.split_once("\" \"")?;
    let referer = match raw_ref.trim() {
        "" | "-" => None,
        r => Some(unescape_nginx_combined(r)),
    };
    // Nginx default `main` format appends `"$http_x_forwarded_for"` after `"$http_user_agent"`.
    // Slice up to the closing quote of the UA field so trailing fields never corrupt user_agent.
    let raw_ua = after_ref
        .split_once('"')
        .map(|(ua, _)| ua)
        .unwrap_or(after_ref);
    let user_agent = unescape_nginx_combined(raw_ua);

    Some(ParsedLogHit {
        ts,
        host: String::new(),
        method,
        uri,
        status,
        bytes,
        ip: ip.to_string(),
        user_agent,
        referer,
        is_non_document_fetch: false,
        signature_evidence: None,
    })
}

/// Decode Nginx default log escapes (`\xNN`) back into UTF-8 so parsed `combined` fields match
/// raw HTTP headers (and `nginx_json`) for `visitor_hash` parity and UA classification.
fn unescape_nginx_combined(s: &str) -> String {
    if !s.contains("\\x") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'x'
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 2]), hex_nibble(bytes[i + 3]))
        {
            out.push((hi << 4) | lo);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_log_signature_evidence(
    sig: Option<String>,
    sig_input: Option<String>,
    sig_agent: Option<String>,
    host: &str,
    method: &str,
    scheme: &str,
    uri: &str,
) -> Option<SignatureEvidence> {
    let signature_input = sig_input.filter(|s| has_web_bot_auth_tag(s))?;
    let signature = sig.filter(|s| !s.trim().is_empty())?;
    let target_uri = crate::webbotauth::signature_target(uri, &signature_input, false);
    Some(SignatureEvidence {
        signature,
        signature_input,
        signature_agent: sig_agent,
        authority: (!host.is_empty()).then(|| host.to_string()),
        method: (!method.is_empty()).then(|| method.to_string()),
        scheme: (!scheme.is_empty()).then(|| scheme.to_string()),
        target_uri,
    })
}

fn first_header(headers: Option<&Value>, key: &str) -> Option<String> {
    let map = headers?.as_object()?;
    for (k, val) in map {
        if k.eq_ignore_ascii_case(key) {
            if let Some(arr) = val.as_array() {
                return arr.first().and_then(Value::as_str).map(str::to_string);
            }
            if let Some(s) = val.as_str() {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// Returns true if an HTTP status code represents a valid human pageview (`200` or `304`).
/// Redirects (`301`/`302`) and errors (`404`/`403`/`500`) are excluded from human pageviews.
pub fn is_human_pageview_status(status: u16) -> bool {
    status == 200 || status == 304
}

/// Returns true if a path is a machine endpoint, feed, or exploit probe that should never count
/// as a human pageview (while still allowing AI crawlers/bots to record hits to e.g. `/llms.txt`,
/// `/robots.txt`, or `/sitemap.xml`).
pub fn is_human_noise_path(clean_path: &str) -> bool {
    let path_lower = clean_path.to_ascii_lowercase();
    if MACHINE_EXTENSIONS
        .iter()
        .any(|ext| path_lower.ends_with(ext))
    {
        return true;
    }
    NOISE_EXACT_PATHS.contains(&path_lower.as_str())
        || NOISE_PATH_PREFIXES
            .iter()
            .any(|prefix| path_lower.starts_with(prefix))
        || NOISE_PATH_SUBSTRINGS
            .iter()
            .any(|sub| path_lower.contains(sub))
}

/// Reclassify server-only `Human` events targeting machine/scanner probe paths into
/// `TrafficKind::Bot` (`ScannerProbe`) at the hub/Cloud boundary so older remote agents
/// cannot pollute People metrics on catch-all/SPA origins returning HTTP 200.
pub fn reclassify_server_noise_event(ev: &mut crate::wire::IngestEvent) {
    if ev.source == crate::wire::EventSource::Server
        && ev.traffic_kind == crate::wire::TrafficKind::Human
        && ev.event_name.is_none()
        && is_human_noise_path(&ev.path)
    {
        ev.traffic_kind = crate::wire::TrafficKind::Bot;
        ev.bot_name = Some("ScannerProbe".to_string());
        ev.basis = Some(crate::wire::ClassificationBasis::Pattern);
        ev.bot_verified = None;
        ev.ai_referral = None;
        ev.browser = None;
        ev.os = None;
        ev.device = None;
    }
}

/// Filter out non-pageview noise (non-GET methods, static assets, prefetches, ignored paths).
pub fn is_noise_hit(hit: &ParsedLogHit, clean_path: &str, ignore_paths: &[String]) -> bool {
    if !hit.method.eq_ignore_ascii_case("GET") {
        return true;
    }
    if hit.is_non_document_fetch {
        return true;
    }
    let path_lower = clean_path.to_ascii_lowercase();
    if STATIC_EXTENSIONS
        .iter()
        .any(|ext| path_lower.ends_with(ext))
    {
        return true;
    }
    if ignore_paths.iter().any(|p| {
        p == clean_path || (p.ends_with('*') && clean_path.starts_with(p.trim_end_matches('*')))
    }) {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_queries_are_not_verifiable_or_forwarded() {
        for (uri, redacted) in [("/news?secret=value", ""), ("/news", "?")] {
            let line = serde_json::json!({"ts":1733300000,"uri":uri,"query_redacted":redacted,"host":"example.org","ip":"192.0.2.1","status":200,"sig":"a=:AA==","sig_input":r#"a=("@authority" "@query");tag="web-bot-auth""#});
            let ev = parse_nginx_json(&line.to_string())
                .unwrap()
                .signature_evidence
                .unwrap();
            assert!(ev.target_uri.is_none());
        }
        let line = serde_json::json!({"ts":1733300000,"status":200,"request":{"remote_ip":"192.0.2.1","host":"example.org","uri":"/news?secret=value","method":"GET","headers":{"Signature":["a=:AA=="],"Signature-Input":[r#"a=("@authority" "@path");tag="web-bot-auth""#]}}});
        let ev = parse_caddy_json(&line.to_string())
            .unwrap()
            .signature_evidence
            .unwrap();
        assert_eq!(ev.target_uri.as_deref(), Some("/news"));
    }

    #[test]
    fn parses_caddy_json_line() {
        let line = r#"{"ts":1733300000.5,"request":{"remote_ip":"198.51.100.7","method":"GET","host":"example.com","uri":"/blog/rust?utm_source=perplexity","headers":{"User-Agent":["Mozilla/5.0"],"Referer":["https://perplexity.ai/"]}},"status":200,"size":1234}"#;
        let hit = parse_caddy_json(line).unwrap();
        assert_eq!(hit.ts, 1_733_300_000);
        assert_eq!(hit.host, "example.com");
        assert_eq!(hit.ip, "198.51.100.7");
        assert_eq!(hit.uri, "/blog/rust?utm_source=perplexity");
        assert_eq!(hit.referer.as_deref(), Some("https://perplexity.ai/"));
        assert_eq!(hit.bytes, 1234);
    }

    #[test]
    fn parses_nginx_json_line() {
        let line = r#"{"ts":1733300010,"host":"example.com","method":"GET","uri":"/docs","status":200,"bytes":512,"ip":"203.0.113.9","ua":"GPTBot/1.0","referer":"-"}"#;
        let hit = parse_nginx_json(line).unwrap();
        assert_eq!(hit.ts, 1_733_300_010);
        assert_eq!(hit.user_agent, "GPTBot/1.0");
        assert_eq!(hit.referer, None);
    }

    #[test]
    fn parses_nginx_combined_line() {
        let line = r#"203.0.113.5 - - [04/Dec/2026:21:20:01 +0000] "GET /?utm_source=chatgpt HTTP/2.0" 200 4321 "https://chatgpt.com/" "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0""#;
        let hit = parse_nginx_combined(line).unwrap();
        assert_eq!(hit.ip, "203.0.113.5");
        assert_eq!(hit.method, "GET");
        assert_eq!(hit.uri, "/?utm_source=chatgpt");
        assert_eq!(hit.status, 200);
        assert_eq!(hit.bytes, 4321);
        assert_eq!(hit.referer.as_deref(), Some("https://chatgpt.com/"));
        assert!(hit.user_agent.contains("Chrome/131"));
    }

    #[test]
    fn unescapes_nginx_combined_hex_escapes_for_header_parity() {
        let line = r#"204.8.96.162 - - [18/Dec/2026:04:26:58 +0000] "GET /caf\xC3\xA9 HTTP/1.1" 200 9918 "https://example.com/\x22q\x22" "\x22Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/158.0.0.0 Safari/537.36\x22""#;
        let hit = parse_nginx_combined(line).unwrap();
        let raw_ua =
            r#""Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/158.0.0.0 Safari/537.36""#;
        assert_eq!(hit.uri, "/café");
        assert_eq!(hit.referer.as_deref(), Some(r#"https://example.com/"q""#));
        assert_eq!(hit.user_agent, raw_ua);

        // Decoded combined-log UA must hash identically to the raw HTTP beacon User-Agent.
        let salt = [7u8; 32];
        assert_eq!(
            crate::hash::compute_visitor_hash(&salt, "southsidechurch", &hit.ip, &hit.user_agent),
            crate::hash::compute_visitor_hash(&salt, "southsidechurch", "204.8.96.162", raw_ua),
        );

        // Escaped backslashes (`\x5C`) must not double-decode into the following text.
        assert_eq!(unescape_nginx_combined(r"\x5Cx22"), r"\x22");
        // Invalid or truncated escapes pass through unchanged.
        assert_eq!(unescape_nginx_combined(r"foo\xZZbar\x2"), r"foo\xZZbar\x2");
    }

    #[test]
    fn filters_static_assets_and_non_get() {
        let hit = ParsedLogHit {
            ts: 1,
            host: "example.com".into(),
            method: "GET".into(),
            uri: "/assets/app.js".into(),
            status: 200,
            bytes: 10,
            ip: "1.2.3.4".into(),
            user_agent: "Mozilla/5.0".into(),
            referer: None,
            is_non_document_fetch: false,
            signature_evidence: None,
        };
        assert!(is_noise_hit(&hit, "/assets/app.js", &[]));
        assert!(is_human_noise_path("/robots.txt"));
        assert!(is_human_noise_path("/llms.txt"));
        assert!(is_human_noise_path("/wp-login.php"));
        assert!(is_human_noise_path("/wp-config.php.bak"));
        assert!(is_human_noise_path("/phpinfo.php~"));
        assert!(is_human_noise_path("/webroot/index.php/_environment"));
        assert!(is_human_noise_path("/www/.env"));
        assert!(is_human_noise_path("/api/notifications/unread-count"));
        assert!(is_human_noise_path("/.env"));
        assert!(is_human_noise_path("/docker-secrets.env"));
        assert!(is_human_noise_path("/smtp.env"));
        assert!(is_human_noise_path("/s3.yml"));
        assert!(is_human_noise_path("/secrets.yaml"));
        assert!(is_human_noise_path("/web.config"));
        assert!(is_human_noise_path("/terraform.tfvars"));
        assert!(is_human_noise_path("/wp-json"));
        assert!(is_human_noise_path(
            "/wp-json/gravitysmtp/v1/tests/mock-data"
        ));
        assert!(is_human_noise_path("/telescope"));
        assert!(is_human_noise_path("/userfiles/x"));
        assert!(is_human_noise_path("/up"));
        assert!(!is_human_noise_path("/pricing"));
        assert!(!is_human_noise_path("/settings"));
        assert!(!is_human_noise_path("/blog/yaml-guide"));
        assert!(!is_noise_hit(&hit, "/llms.txt", &[]));
        assert!(!is_noise_hit(&hit, "/pricing", &["/healthz".into()]));
        assert!(is_noise_hit(&hit, "/healthz", &["/healthz".into()]));
        assert!(is_human_pageview_status(200));
        assert!(is_human_pageview_status(304));
        assert!(!is_human_pageview_status(301));
        assert!(!is_human_pageview_status(404));

        let next_prefetch = r#"{"ts":1733300000,"request":{"remote_ip":"198.51.100.7","method":"GET","host":"app.example.com","uri":"/pricing?_rsc=abc","headers":{"User-Agent":["Mozilla/5.0"],"Next-Router-Prefetch":["1"],"Rsc":["1"]}},"status":200,"size":500}"#;
        let parsed = parse_caddy_json(next_prefetch).unwrap();
        assert!(parsed.is_non_document_fetch);
        assert!(is_noise_hit(&parsed, "/pricing", &[]));
    }

    #[test]
    fn reclassify_server_noise_event_moves_server_scanner_probes_to_bot() {
        let mut srv = crate::wire::IngestEvent {
            path: "/docker-secrets.env".into(),
            traffic_kind: crate::wire::TrafficKind::Human,
            source: crate::wire::EventSource::Server,
            browser: Some("Chrome".into()),
            ..Default::default()
        };
        reclassify_server_noise_event(&mut srv);
        assert_eq!(srv.traffic_kind, crate::wire::TrafficKind::Bot);
        assert_eq!(srv.bot_name.as_deref(), Some("ScannerProbe"));
        assert!(srv.browser.is_none());

        // Browser JS events and AI crawlers are not reclassified.
        let mut js = crate::wire::IngestEvent {
            path: "/settings".into(),
            traffic_kind: crate::wire::TrafficKind::Human,
            source: crate::wire::EventSource::Js,
            ..Default::default()
        };
        reclassify_server_noise_event(&mut js);
        assert_eq!(js.traffic_kind, crate::wire::TrafficKind::Human);

        let mut ai = crate::wire::IngestEvent {
            path: "/robots.txt".into(),
            traffic_kind: crate::wire::TrafficKind::AiCrawler,
            bot_name: Some("GPTBot".into()),
            source: crate::wire::EventSource::Server,
            ..Default::default()
        };
        reclassify_server_noise_event(&mut ai);
        assert_eq!(ai.traffic_kind, crate::wire::TrafficKind::AiCrawler);
        assert_eq!(ai.bot_name.as_deref(), Some("GPTBot"));
    }
}
