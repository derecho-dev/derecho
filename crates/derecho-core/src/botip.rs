//! A failed refresh must never turn an old prefix list into negative evidence.
use crate::agents::{AddressPolicy, address_policy, fallback_ip_check};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{LazyLock, RwLock};

pub const MAX_AGE_SECS: i64 = 86_400;
pub const MAX_FEED_BYTES: usize = 1024 * 1024;
const MAX_PREFIXES: usize = 8192;

#[derive(Clone, Debug)]
struct Feed {
    nets: Vec<IpNet>,
    fetched: i64,
}

impl Feed {
    fn fresh(&self, now: i64) -> bool {
        self.fetched > 0 && (-60..MAX_AGE_SECS).contains(&now.saturating_sub(self.fetched))
    }

    fn parse(values: &[String], fetched: i64) -> Option<Self> {
        if values.is_empty() || values.len() > MAX_PREFIXES {
            return None;
        }
        let nets = values
            .iter()
            .map(|s| {
                s.trim()
                    .parse::<IpNet>()
                    .ok()
                    .filter(|net| net.prefix_len() > 0)
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self { nets, fetched })
    }

    fn verdict(&self, ip: IpAddr, strict: bool, now: i64) -> Option<bool> {
        if !self.fresh(now) {
            return None;
        }
        if self.nets.iter().any(|net| net.contains(&ip)) {
            Some(true)
        } else if strict {
            Some(false)
        } else {
            None
        }
    }
}

#[derive(Default)]
struct Table(HashMap<String, Feed>);
impl Table {
    fn merge(&mut self, payload: BotIpFeedPayload, now: i64) -> usize {
        let mut count = 0;
        for (name, values) in payload.ranges {
            let Some(ts) = payload.fetched_at.get(&name).copied().or_else(|| {
                payload
                    .fetched_at
                    .is_empty()
                    .then_some(payload.updated_ts)
                    .flatten()
            }) else {
                continue;
            };
            if name.len() > 128 || self.0.get(&name).is_some_and(|old| old.fetched > ts) {
                continue;
            }
            if let Some(feed) = Feed::parse(&values, ts).filter(|f| f.fresh(now)) {
                count += feed.nets.len();
                self.0.insert(name, feed);
            }
        }
        self.0.retain(|_, f| f.fresh(now));
        count
    }
}
static TABLE: LazyLock<RwLock<Table>> = LazyLock::new(|| RwLock::new(Table::default()));

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BotIpFeedPayload {
    /// Old collectors see only the oldest timestamp and fresh ranges.
    pub updated_ts: Option<i64>,
    pub ranges: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub fetched_at: HashMap<String, i64>,
    #[serde(default)]
    pub strict: Vec<String>,
}

/// A partial refresh may still be usable when the remaining strict feeds
/// are fresh in cache. Bundled ranges cannot disprove a crawler claim.
pub fn missing_required_ranges() -> Vec<String> {
    let Some(mut names) = crate::agents::required_address_feeds() else {
        return vec!["catalog unavailable".into()];
    };
    let now = chrono::Utc::now().timestamp();
    if let Ok(table) = TABLE.read() {
        names.retain(|name| !table.0.get(name).is_some_and(|feed| feed.fresh(now)));
    }
    names
}

pub fn has_fresh_ranges() -> bool {
    missing_required_ranges().is_empty()
}

/// Hubs refresh every four hours when complete. Recheck readiness during
/// that interval so an expired feed or a catalog addition wakes the fetcher.
#[derive(Default)]
pub struct HubRefresh {
    retry_secs: u64,
}

impl HubRefresh {
    pub fn next_delay(&mut self) -> std::time::Duration {
        let secs = if has_fresh_ranges() {
            self.retry_secs = 0;
            4 * 3600
        } else {
            self.retry_secs = (self.retry_secs * 2).clamp(2, 300);
            self.retry_secs
        };
        std::time::Duration::from_secs(secs)
    }

    pub fn lost_coverage(&self) -> bool {
        self.retry_secs == 0 && !has_fresh_ranges()
    }
}

pub fn install_payload(payload: BotIpFeedPayload) -> usize {
    TABLE
        .write()
        .map(|mut table| table.merge(payload, chrono::Utc::now().timestamp()))
        .unwrap_or(0)
}

pub fn update_dynamic_bot_ips(ranges: HashMap<String, Vec<String>>, updated_ts: i64) -> usize {
    install_payload(BotIpFeedPayload {
        ranges,
        updated_ts: Some(updated_ts),
        ..Default::default()
    })
}

pub fn export_dynamic_bot_ips() -> BotIpFeedPayload {
    let now = chrono::Utc::now().timestamp();
    let mut out = BotIpFeedPayload::default();
    if let Ok(table) = TABLE.read() {
        for (name, feed) in &table.0 {
            if !feed.fresh(now) {
                continue;
            }
            out.ranges.insert(
                name.clone(),
                feed.nets.iter().map(ToString::to_string).collect(),
            );
            out.fetched_at.insert(name.clone(), feed.fetched);
            if address_policy(name) == AddressPolicy::Strict {
                out.strict.push(name.clone());
            }
        }
    }
    out.updated_ts = out.fetched_at.values().min().copied();
    out.strict.sort();
    out
}

pub fn dynamic_bot_ip_stats() -> (usize, usize, Option<i64>) {
    let out = export_dynamic_bot_ips();
    (
        out.ranges.len(),
        out.ranges.values().map(Vec::len).sum(),
        out.updated_ts,
    )
}

pub fn load_cache(path: &Path) -> std::io::Result<usize> {
    let data = std::fs::read(path)?;
    Ok(install_payload(serde_json::from_slice(&data)?))
}
pub fn save_cache(path: &Path) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("{:016x}.tmp", rand::random::<u64>()));
    let payload = export_dynamic_bot_ips();
    if payload.ranges.is_empty() {
        return Ok(());
    }
    use std::io::Write;
    let mut file = std::fs::File::create_new(&tmp)?;
    file.write_all(&serde_json::to_vec(&payload)?)?;
    drop(file);
    std::fs::rename(tmp, path)
}

/// Refuse the entire provider document if even one prefix is malformed.
pub fn parse_prefixes_json(raw: &str) -> Vec<String> {
    fn parse(raw: &str) -> Option<Vec<String>> {
        if raw.len() > MAX_FEED_BYTES {
            return None;
        }
        let data = serde_json::from_str::<serde_json::Value>(raw).ok()?;
        let mut out = Vec::new();
        for item in data.get("prefixes")?.as_array()? {
            let (s, v4) = match (item.get("ipv4Prefix"), item.get("ipv6Prefix")) {
                (Some(v), None) => (v.as_str()?, true),
                (None, Some(v)) => (v.as_str()?, false),
                _ => return None,
            };
            let net = s.parse::<IpNet>().ok()?;
            if net.prefix_len() == 0 || net.addr().is_ipv4() != v4 || out.len() >= MAX_PREFIXES {
                return None;
            }
            out.push(net.to_string());
        }
        Some(out)
    }
    parse(raw).unwrap_or_default()
}

pub fn verify_ai_crawler_ip(bot_name: &str, ip_str: &str) -> Option<bool> {
    let ip = ip_str.trim().parse::<IpAddr>().ok()?.to_canonical();
    let strict = address_policy(bot_name) == AddressPolicy::Strict;
    if let Ok(table) = TABLE.read()
        && let Some(feed) = table.0.get(bot_name)
    {
        return feed.verdict(ip, strict, chrono::Utc::now().timestamp());
    }
    // A bundled range may corroborate a claim while offline, never disprove it.
    fallback_ip_check(bot_name, ip).filter(|v| *v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_strict_negatives_without_fresh_data() {
        assert_eq!(verify_ai_crawler_ip("GPTBot", "198.51.100.7"), None);
        assert_eq!(
            verify_ai_crawler_ip("ClaudeBot", "160.79.104.12"),
            Some(true)
        );
        let feed = Feed::parse(&["192.0.2.0/24".into()], 100).unwrap();
        let ip = "198.51.100.7".parse().unwrap();
        assert_eq!(feed.verdict(ip, true, 101), Some(false));
        assert_eq!(feed.verdict(ip, false, 101), None);
        assert_eq!(feed.verdict(ip, true, 100 + MAX_AGE_SECS), None);
        assert_eq!(
            feed.verdict("192.0.2.1".parse().unwrap(), true, 101),
            Some(true)
        );
    }
    #[test]
    fn partial_refresh_does_not_erase_or_refresh_failed_provider() {
        let mut table = Table::default();
        let payload = |ts| BotIpFeedPayload {
            updated_ts: Some(ts),
            ranges: HashMap::from([
                ("A".into(), vec!["192.0.2.0/24".into()]),
                ("B".into(), vec!["2001:db8::/32".into()]),
            ]),
            ..Default::default()
        };
        assert_eq!(table.merge(payload(100), 100), 2);
        let mut partial = payload(200);
        partial.ranges.get_mut("A").unwrap().push("invalid".into());
        assert_eq!(table.merge(partial, 200), 1);
        table.merge(payload(50), 201);
        table.merge(BotIpFeedPayload::default(), 202);
        assert_eq!(table.0["A"].fetched, 100);
        assert_eq!(table.0["B"].fetched, 200);
        assert!(
            parse_prefixes_json(r#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{}]}"#).is_empty()
        );
    }
}
