//! Optional agent diagnostics. Only numeric counters, timestamps and fixed
//! states cross the wire. Log numbers refer to one-based configuration order.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Delivery {
    pub last_ack_ts: Option<i64>,
    pub oldest_queued_ts: Option<i64>,
    pub head_event_ts: Option<i64>,
    pub fallback_events_total: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Health {
    pub sampled_ts: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_address_feeds: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_feed_ts: Option<i64>,
    pub pending: u64,
    pub quarantined: u64,
    pub evicted_total: u64,
    pub delivery: Delivery,
    pub sources: Vec<Source>,
    pub omitted_sources: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Source {
    pub number: u32,
    /// Format capability only. Individual JSON records may omit headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_capable: Option<bool>,
    pub large: bool,
    pub stalled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub writer_detached: bool,
    pub unreadable: bool,
    pub sampled: bool,
    pub issue_since_ts: Option<i64>,
}

pub const SOURCE_LIMIT: usize = 64;

#[derive(Deserialize)]
struct Envelope {
    health: Health,
}

/// Ignore missing or unsupported diagnostics without rejecting any events.
/// Only unkeyed empty heartbeats carry health, never pinned retries.
pub fn from_heartbeat(raw: &[u8], batch: &crate::wire::BatchPayload) -> Option<Health> {
    if batch.batch_id.is_some()
        || !batch.events.is_empty()
        || raw.len() > 32 * 1024
        || crate::wire::is_edge_agent(&batch.agent_id, &batch.version)
    {
        return None;
    }
    let health = serde_json::from_slice::<Envelope>(raw).ok()?.health;
    (health.sources.len() <= SOURCE_LIMIT
        && health.sampled_ts > 0
        && health.pending == batch.spool_depth)
        .then_some(health)
}

impl Health {
    pub fn delayed(&self) -> bool {
        self.pending > 0
            && self
                .delivery
                .oldest_queued_ts
                .is_some_and(|t| t > 0 && self.sampled_ts.saturating_sub(t) >= 300)
    }

    pub fn needs_attention(&self) -> bool {
        self.delayed()
            || self.quarantined > 0
            || self
                .sources
                .iter()
                .any(|s| s.large || s.stalled || s.unreadable || s.writer_detached)
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ts) = self
            .delivery
            .oldest_queued_ts
            .filter(|t| self.pending > 0 && *t > 0)
        {
            let age = self.sampled_ts.saturating_sub(ts).max(0);
            parts.push(if self.delayed() {
                format!(
                    "Delivery delayed · oldest queued for {} min. Check hub connectivity",
                    age / 60
                )
            } else {
                format!("Oldest queued for {age}s")
            });
        } else if self.pending > 0 {
            parts.push("Queue age unknown".into());
        }
        if self.quarantined > 0 {
            parts.push(format!(
                "{} quarantined · inspect the spool",
                self.quarantined
            ));
        }
        if self.evicted_total > 0 {
            parts.push(format!(
                "{} evicted since counting began",
                self.evicted_total
            ));
        }
        if self.delivery.fallback_events_total > 0 {
            parts.push(format!(
                "{} events used local salts since counting began · visitor counts may be inflated",
                self.delivery.fallback_events_total
            ));
        }
        for s in &self.sources {
            let mut issues = Vec::new();
            if s.unreadable {
                issues.push("unreadable · check path and permissions");
            }
            if s.writer_detached {
                issues.push(
                    "still writing to rotated log · check worker permissions and reopen logs",
                );
            }
            if s.stalled {
                issues.push("stalled · check checkpoint storage");
            }
            if s.large {
                issues.push("large file · check rotation");
            }
            if !issues.is_empty() {
                let age = s
                    .issue_since_ts
                    .map(|t| format!(" ({}s at sample)", self.sampled_ts.saturating_sub(t).max(0)))
                    .unwrap_or_default();
                parts.push(format!("Log {} · {}{age}", s.number, issues.join(", ")));
            }
        }
        if let Some(count) = self.fresh_address_feeds {
            parts.push(format!("{count} fresh IP feeds"));
        }
        let combined = self
            .sources
            .iter()
            .filter(|s| s.signature_capable == Some(false))
            .count();
        if combined > 0 {
            parts.push(format!(
                "Combined logs without signature headers: {combined}"
            ));
        }
        if self.omitted_sources > 0 {
            parts.push(format!(
                "{} more logs · check local status",
                self.omitted_sources
            ));
        }
        if parts.is_empty() {
            if self.sources.iter().any(|s| !s.sampled) {
                return "Waiting for the first log poll".into();
            }
            return "No issues reported".into();
        }
        parts.join(" · ")
    }
}

/// Interpret the last sample without presenting a stale snapshot as current.
pub fn notice(health: Option<&Health>, received: Option<i64>, now: i64) -> (bool, String) {
    match (health, received) {
        (Some(h), Some(ts)) if now.saturating_sub(ts) > 180 => (
            true,
            format!("Health update overdue · last report: {}", h.summary()),
        ),
        (Some(h), _) => (h.needs_attention(), h.summary()),
        _ => (false, "Health details unavailable".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::BatchPayload;
    #[test]
    fn legacy_and_invalid_queue_times_are_unknown() {
        for ts in [None, Some(0), Some(-1)] {
            let h = Health {
                pending: 1,
                sampled_ts: 500,
                delivery: Delivery {
                    oldest_queued_ts: ts,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(!h.delayed());
            assert_eq!(h.summary(), "Queue age unknown");
        }
    }

    #[test]
    fn bounded_heartbeat_does_not_accept_paths_or_pinned_reports() {
        let mut value = serde_json::json!({"agent_id":"a","version":"test","events":[],"spool_depth":1,
            "health":{"sampled_ts":1000,"pending":1,"quarantined":0,"evicted_total":0,
                "delivery":{"fallback_events_total":0,"head_event_ts":10,"oldest_queued_ts":999},
                "sources":[{"number":1,"sampled":true,"large":false,"stalled":false,"unreadable":false,"path":"secret.log"}],"omitted_sources":0}});
        let mut batch: BatchPayload = serde_json::from_value(value.clone()).unwrap();
        let bytes = serde_json::to_vec(&value).unwrap();
        let h = from_heartbeat(&bytes, &batch).unwrap();
        assert!(!h.delayed());
        assert!(!serde_json::to_string(&h).unwrap().contains("secret"));
        assert!(!h.sources[0].writer_detached);
        assert!(
            !serde_json::to_string(&h)
                .unwrap()
                .contains("writer_detached")
        );
        let mut warning = value.clone();
        warning["health"]["sources"][0]["writer_detached"] = true.into();
        let sample = from_heartbeat(&serde_json::to_vec(&warning).unwrap(), &batch).unwrap();
        assert!(sample.needs_attention());
        assert!(
            sample
                .summary()
                .contains("Log 1 · still writing to rotated log")
        );
        assert!(notice(Some(&h), Some(1000), 1200).0);
        batch.batch_id = Some(3);
        assert!(from_heartbeat(&bytes, &batch).is_none());
        batch.batch_id = None;
        batch.agent_id = "edge:test".into();
        assert!(from_heartbeat(&bytes, &batch).is_none());
        batch.agent_id = "a".into();
        value["health"]["sources"] = serde_json::json!(vec![Source::default(); SOURCE_LIMIT + 1]);
        assert!(from_heartbeat(&serde_json::to_vec(&value).unwrap(), &batch).is_none());
    }
}
