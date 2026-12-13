use crate::wire::{ClassificationBasis, EventSource, IngestEvent, TrafficKind};
use std::collections::{HashMap, VecDeque};

const DEFAULT_MAX_PENDING: usize = 50_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    site_id: String,
    visitor_hash: [u8; 16],
    path: String,
}

#[derive(Debug, Clone)]
struct PendingEntry {
    event: IngestEvent,
    received_at: i64,
    inbox_id: Option<i64>,
}

/// Symmetric sliding-window deduplicator for two-vector ingestion (server-side agent hits
/// + optional browser JS beacons).
///
/// Regardless of whether the browser JS beacon or the batched agent server hit arrives first,
/// matching `(site_id, visitor_hash, path)` human pageviews within `window_secs` merge into
/// a single `EventSource::Hybrid` event and emit immediately.
#[derive(Debug)]
pub struct SlidingDeduplicator {
    window_secs: i64,
    max_pending: usize,
    pending: HashMap<DedupKey, PendingEntry>,
    pub(crate) completed: Vec<i64>,
}

impl SlidingDeduplicator {
    pub fn new(window_secs: i64) -> Self {
        Self::with_capacity_cap(window_secs, DEFAULT_MAX_PENDING)
    }

    pub fn with_capacity_cap(window_secs: i64, max_pending: usize) -> Self {
        Self {
            window_secs: window_secs.max(0),
            max_pending: max_pending.max(1),
            pending: HashMap::new(),
            completed: Vec::new(),
        }
    }

    /// Push a normalized event. Returns `Some(event)` if ready to commit immediately,
    /// or `None` if held in the sliding window awaiting a potential counterpart.
    pub fn push(&mut self, ev: IngestEvent, now_ts: i64) -> Option<IngestEvent> {
        self.push_tracked(ev, now_ts, None)
    }

    // A merged hit consumes both journal rows. A same-source repeat
    // releases only the previous row and keeps the new one pending.
    pub(crate) fn push_tracked(
        &mut self,
        ev: IngestEvent,
        now_ts: i64,
        inbox_id: Option<i64>,
    ) -> Option<IngestEvent> {
        // Browser-like page reads (`Signed`, `UnverifiedSignature`, `Network`, or `None`/Human)
        // enter the sliding window so signing browser agents merge log + beacon hits instead of
        // double-counting. Declared bots (rungs 2-4), pattern bots, custom events, pixel hits,
        // already-hybrid hits, or error/redirect server hits bypass deduplication.
        let merge_eligible = match ev.basis {
            Some(
                ClassificationBasis::Signed
                | ClassificationBasis::UnverifiedSignature
                | ClassificationBasis::Network
                | ClassificationBasis::None,
            ) => true,
            Some(_) => false,
            None => ev.traffic_kind == TrafficKind::Human,
        };
        if self.window_secs == 0
            || !merge_eligible
            || ev.event_name.is_some()
            || ev.status >= 500
            || (matches!(ev.source, EventSource::Server)
                && (ev.status >= 400 || ((300..400).contains(&ev.status) && ev.status != 304)))
            || matches!(ev.source, EventSource::Hybrid | EventSource::Pixel)
        {
            self.completed.extend(inbox_id);
            return Some(ev);
        }

        let key = DedupKey {
            site_id: ev.site_id.clone(),
            visitor_hash: ev.visitor_hash,
            path: ev.path.clone(),
        };

        if let Some(existing) = self.pending.get(&key) {
            let within_event_window = ev.ts.abs_diff(existing.event.ts) <= self.window_secs as u64;
            if existing.event.source != ev.source && within_event_window {
                // Counterpart arrived within event-time window! Merge into Hybrid and emit immediately.
                let existing = self.pending.remove(&key).unwrap();
                self.completed.extend(existing.inbox_id);
                self.completed.extend(inbox_id);
                return Some(merge_events(existing.event, ev));
            }
            // Either same source repeated or stale pending entry: emit older, hold newer.
            let prev = self
                .pending
                .insert(
                    key,
                    PendingEntry {
                        event: ev,
                        received_at: now_ts,
                        inbox_id,
                    },
                )
                .unwrap();
            self.completed.extend(prev.inbox_id);
            return Some(prev.event);
        }

        // Bound pending map memory under high-cardinality public traffic.
        if self.pending.len() >= self.max_pending {
            self.completed.extend(inbox_id);
            return Some(ev);
        }

        self.pending.insert(
            key,
            PendingEntry {
                event: ev,
                received_at: now_ts,
                inbox_id,
            },
        );
        None
    }

    /// Drain all pending events whose window has elapsed as of `now_ts`.
    pub fn drain_expired(&mut self, now_ts: i64) -> Vec<IngestEvent> {
        let mut ready = Vec::new();
        let window = self.window_secs;
        let expired_keys: Vec<DedupKey> = self
            .pending
            .iter()
            .filter(|(_, entry)| now_ts - entry.received_at >= window)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired_keys {
            if let Some(entry) = self.pending.remove(&key) {
                self.completed.extend(entry.inbox_id);
                ready.push(entry.event);
            }
        }
        ready
    }

    /// Drain everything (used on graceful shutdown or explicit flush in tests).
    pub fn drain_all(&mut self) -> Vec<IngestEvent> {
        self.pending
            .drain()
            .map(|(_, entry)| {
                self.completed.extend(entry.inbox_id);
                entry.event
            })
            .collect()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

fn ladder_rank(basis: Option<ClassificationBasis>, kind: TrafficKind) -> u8 {
    match basis {
        Some(ClassificationBasis::Signed) => 1,
        Some(ClassificationBasis::AddressVerified) => 2,
        Some(ClassificationBasis::Impersonated) => 3,
        Some(ClassificationBasis::Declared) => 4,
        Some(ClassificationBasis::UnverifiedSignature) => 5,
        Some(ClassificationBasis::Network) => 6,
        Some(ClassificationBasis::Pattern) => 7,
        Some(ClassificationBasis::None) => 8,
        None => match kind {
            TrafficKind::AiCrawler => 4,
            TrafficKind::Bot => 7,
            TrafficKind::Human => 8,
        },
    }
}

fn merge_events(a: IngestEvent, b: IngestEvent) -> IngestEvent {
    let (srv, js) = match (a.source, b.source) {
        (EventSource::Server, EventSource::Js) => (a, b),
        (EventSource::Js, EventSource::Server) => (b, a),
        _ => (a, b),
    };

    // The merged event takes the verdict from the higher rung of the classification ladder
    // (lower rank number wins: Signed > UnverifiedSignature > Network > None).
    let srv_rank = ladder_rank(srv.basis, srv.traffic_kind);
    let js_rank = ladder_rank(js.basis, js.traffic_kind);
    let srv_wins = srv_rank <= js_rank;

    let (
        traffic_kind,
        agent_id,
        bot_name,
        bot_verified,
        basis,
        signer,
        signature,
        address_check,
        ai_referral,
    ) = if srv_wins {
        (
            srv.traffic_kind,
            srv.agent_id,
            srv.bot_name,
            srv.bot_verified,
            srv.basis.or(Some(ClassificationBasis::None)),
            srv.signer.or(js.signer),
            srv.signature.or(js.signature),
            srv.address_check.or(js.address_check),
            if srv.traffic_kind == TrafficKind::Human {
                srv.ai_referral.or(js.ai_referral)
            } else {
                None
            },
        )
    } else {
        (
            js.traffic_kind,
            js.agent_id,
            js.bot_name,
            js.bot_verified,
            js.basis.or(Some(ClassificationBasis::None)),
            js.signer.or(srv.signer),
            js.signature.or(srv.signature),
            js.address_check.or(srv.address_check),
            if js.traffic_kind == TrafficKind::Human {
                srv.ai_referral.or(js.ai_referral)
            } else {
                None
            },
        )
    };

    IngestEvent {
        site_id: srv.site_id,
        ts: srv.ts.min(js.ts),
        visitor_hash: srv.visitor_hash,
        path: srv.path,
        status: srv.status,
        bytes: srv.bytes,
        referrer_host: srv.referrer_host.or(js.referrer_host),
        traffic_kind,
        bot_name,
        bot_verified,
        ai_referral,
        country: srv.country.or(js.country),
        region: srv.region.or(js.region),
        city: srv.city.or(js.city),
        browser: srv.browser.or(js.browser),
        os: srv.os.or(js.os),
        device: srv.device.or(js.device),
        utm_source: srv.utm_source.or(js.utm_source),
        utm_medium: srv.utm_medium.or(js.utm_medium),
        utm_campaign: srv.utm_campaign.or(js.utm_campaign),
        asn: srv.asn.or(js.asn),
        viewport: js.viewport.or(srv.viewport),
        source: EventSource::Hybrid,
        event_name: None,
        agent_id,
        basis,
        signer,
        signature,
        signature_reason: if signature == Some(crate::wire::SignatureStatus::Verified) {
            None
        } else if srv_wins {
            srv.signature_reason.or(js.signature_reason)
        } else {
            js.signature_reason.or(srv.signature_reason)
        },
        ua_products: srv.ua_products.or(js.ua_products),
        address_check,
        catalog_version: srv.catalog_version.or(js.catalog_version),
        signature_evidence: None,
    }
}

/// SPA-safe burst-scanner detector for unmatched server-only traffic.
///
/// Any `(site_id, visitor_hash)` that has produced a browser-verified (`Js` or `Hybrid`) event
/// within the last `VERIFIED_TTL_SECS` (10 min) is completely exempt so SPA link preloads and
/// prefetches never trigger false positives. Unverified server-only visitors exceeding
/// `BURST_THRESHOLD` (20 HTML hits within 10 seconds of event time) are reclassified as
/// `TrafficKind::Bot` (`BurstScanner`).
pub struct BurstScannerDetector {
    window_secs: i64,
    threshold: usize,
    verified_ttl_secs: i64,
    max_entries: usize,
    verified_humans: HashMap<(String, [u8; 16]), i64>,
    server_bursts: HashMap<(String, [u8; 16]), VecDeque<i64>>,
}

impl Default for BurstScannerDetector {
    fn default() -> Self {
        Self::new(10, 20)
    }
}

impl BurstScannerDetector {
    pub fn new(window_secs: i64, threshold: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            threshold: threshold.max(2),
            verified_ttl_secs: 600,
            max_entries: 16_384,
            verified_humans: HashMap::new(),
            server_bursts: HashMap::new(),
        }
    }

    /// Record browser-verified (`Js` or `Hybrid`) evidence as soon as an event enters the writer,
    /// BEFORE dedup holds or drains events, so SPA exemption never depends on HashMap drain order.
    pub fn record_verified(&mut self, ev: &IngestEvent) {
        if ev.traffic_kind != TrafficKind::Human
            || ev.status >= 500
            || ev.event_name.is_some()
            || !matches!(ev.source, EventSource::Js | EventSource::Hybrid)
        {
            return;
        }
        let key = (ev.site_id.clone(), ev.visitor_hash);
        if self.verified_humans.len() >= self.max_entries
            && !self.verified_humans.contains_key(&key)
        {
            let cutoff = ev.ts - self.verified_ttl_secs;
            self.verified_humans.retain(|_, ts| *ts >= cutoff);
            if self.verified_humans.len() >= self.max_entries {
                // Evict oldest ~25% rather than wiping every active SPA visitor's exemption.
                let mut timestamps: Vec<i64> = self.verified_humans.values().copied().collect();
                timestamps.sort_unstable();
                let evict_before = timestamps[timestamps.len() / 4];
                self.verified_humans.retain(|_, ts| *ts > evict_before);
            }
        }
        self.verified_humans
            .entry(key.clone())
            .and_modify(|ts| *ts = (*ts).max(ev.ts))
            .or_insert(ev.ts);
        self.server_bursts.remove(&key);
    }

    pub fn observe_and_classify(&mut self, ev: &mut IngestEvent) {
        if ev.traffic_kind != TrafficKind::Human || ev.status >= 500 || ev.event_name.is_some() {
            return;
        }
        if matches!(ev.source, EventSource::Js | EventSource::Hybrid) {
            self.record_verified(ev);
            return;
        }
        if ev.source != EventSource::Server {
            return;
        }

        let key = (ev.site_id.clone(), ev.visitor_hash);
        // Proven browser (SPA preload / prefetch safe): never reclassify.
        if let Some(&verified_ts) = self.verified_humans.get(&key) {
            if (ev.ts - verified_ts).abs() <= self.verified_ttl_secs {
                return;
            }
            self.verified_humans.remove(&key);
        }

        if self.server_bursts.len() >= self.max_entries && !self.server_bursts.contains_key(&key) {
            let cutoff = ev.ts - self.window_secs;
            self.server_bursts
                .retain(|_, q| q.back().is_some_and(|&last| last >= cutoff));
            if self.server_bursts.len() >= self.max_entries {
                self.server_bursts.clear();
            }
        }

        let ring = self.server_bursts.entry(key).or_default();
        // Maintain sorted event timestamps so out-of-order arrivals or HashMap drains never
        // falsely accumulate timestamps spaced > window_secs apart.
        let pos = ring.partition_point(|&t| t <= ev.ts);
        ring.insert(pos, ev.ts);
        let max_ts = *ring.back().unwrap_or(&ev.ts);
        let prune_cutoff = max_ts - self.window_secs;
        while ring.front().is_some_and(|&front| front < prune_cutoff) {
            ring.pop_front();
        }
        while ring.len() > self.threshold + 1 {
            ring.pop_front();
        }

        let hits_in_window = ring
            .iter()
            .filter(|&&t| (ev.ts - t).abs() <= self.window_secs)
            .count();
        if hits_in_window >= self.threshold {
            ev.traffic_kind = TrafficKind::Bot;
            ev.bot_name = Some("BurstScanner".to_string());
            ev.ai_referral = None;
            ev.basis = Some(ClassificationBasis::Pattern);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event(source: EventSource, ts: i64) -> IngestEvent {
        IngestEvent {
            site_id: "default".into(),
            ts,
            visitor_hash: [7u8; 16],
            path: "/pricing".into(),
            status: 200,
            bytes: if source == EventSource::Server {
                2048
            } else {
                0
            },
            referrer_host: None,
            traffic_kind: TrafficKind::Human,
            bot_name: None,
            bot_verified: None,
            ai_referral: None,
            country: None,
            region: None,
            city: None,
            browser: None,
            os: None,
            device: None,
            utm_source: None,
            utm_medium: None,
            utm_campaign: None,
            asn: None,
            viewport: if source == EventSource::Js {
                Some("1440x900".into())
            } else {
                None
            },
            source,
            event_name: None,
            ..Default::default()
        }
    }

    #[test]
    fn merges_js_first_then_server_into_hybrid() {
        let mut dedup = SlidingDeduplicator::new(10);
        assert!(
            dedup
                .push(sample_event(EventSource::Js, 100), 100)
                .is_none()
        );
        let merged = dedup
            .push(sample_event(EventSource::Server, 100), 102)
            .expect("should merge immediately");
        assert_eq!(merged.source, EventSource::Hybrid);
        assert_eq!(merged.bytes, 2048);
        assert_eq!(merged.viewport.as_deref(), Some("1440x900"));
        assert_eq!(dedup.pending_len(), 0);
    }

    #[test]
    fn does_not_merge_stale_pending_entry_past_window() {
        let mut dedup = SlidingDeduplicator::new(10);
        assert!(
            dedup
                .push(sample_event(EventSource::Server, 100), 100)
                .is_none()
        );
        // Opposite source arrives 25s later (past 10s window): should emit stale Server, hold Js.
        let emitted = dedup
            .push(sample_event(EventSource::Js, 125), 125)
            .expect("should emit stale server event");
        assert_eq!(emitted.source, EventSource::Server);
        assert_eq!(dedup.pending_len(), 1);
    }

    #[test]
    fn drains_unmatched_server_hit_after_window() {
        let mut dedup = SlidingDeduplicator::new(10);
        assert!(
            dedup
                .push(sample_event(EventSource::Server, 100), 100)
                .is_none()
        );
        assert!(dedup.drain_expired(105).is_empty());
        let drained = dedup.drain_expired(110);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].source, EventSource::Server);
    }

    #[test]
    fn ai_crawlers_bypass_dedup_window() {
        let mut dedup = SlidingDeduplicator::new(10);
        let mut ev = sample_event(EventSource::Server, 100);
        ev.traffic_kind = TrafficKind::AiCrawler;
        ev.bot_name = Some("GPTBot".into());
        let out = dedup
            .push(ev, 100)
            .expect("crawler should emit immediately");
        assert_eq!(out.bot_name.as_deref(), Some("GPTBot"));
    }

    #[test]
    fn delayed_server_hit_does_not_merge_with_fresh_js_beacon() {
        let mut dedup = SlidingDeduplicator::new(10);
        // Delayed server hit from 1 hour ago arrives right next to a live JS beacon.
        assert!(
            dedup
                .push(sample_event(EventSource::Server, 100), 3700)
                .is_none()
        );
        let emitted = dedup
            .push(sample_event(EventSource::Js, 3700), 3701)
            .expect("delayed server hit should be emitted separately, not merged");
        assert_eq!(emitted.source, EventSource::Server);
        assert_eq!(emitted.ts, 100);
        assert_eq!(dedup.pending_len(), 1);
    }

    #[test]
    fn burst_scanner_reclassifies_rapid_unverified_server_hits() {
        let mut detector = BurstScannerDetector::new(10, 20);
        let mut bots = 0;
        for i in 0..25 {
            let mut ev = sample_event(EventSource::Server, 1_000 + (i / 5));
            detector.observe_and_classify(&mut ev);
            if ev.traffic_kind == TrafficKind::Bot {
                assert_eq!(ev.bot_name.as_deref(), Some("BurstScanner"));
                bots += 1;
            }
        }
        assert_eq!(bots, 6); // hits #20..#25
    }

    #[test]
    fn burst_scanner_exempts_js_verified_spa_visitors() {
        let mut detector = BurstScannerDetector::new(10, 20);
        // Browser proves itself via JS beacon first (normal SPA load).
        let mut js = sample_event(EventSource::Hybrid, 1_000);
        detector.observe_and_classify(&mut js);
        assert_eq!(js.traffic_kind, TrafficKind::Human);

        // Aggressive SPA link prefetching fires 25 server-only hits in 2 seconds: all stay Human.
        for i in 0..25 {
            let mut ev = sample_event(EventSource::Server, 1_001 + (i / 15));
            detector.observe_and_classify(&mut ev);
            assert_eq!(ev.traffic_kind, TrafficKind::Human);
        }
    }

    #[test]
    fn burst_scanner_does_not_flag_slow_browsing() {
        let mut detector = BurstScannerDetector::new(10, 20);
        for i in 0..25 {
            let mut ev = sample_event(EventSource::Server, 1_000 + i * 2);
            detector.observe_and_classify(&mut ev);
            assert_eq!(ev.traffic_kind, TrafficKind::Human);
        }
    }

    #[test]
    fn burst_scanner_handles_out_of_order_descending_timestamps() {
        let mut detector = BurstScannerDetector::new(10, 20);
        // 25 events spaced 20s apart arriving in reverse timestamp order must never flag as burst.
        for i in 0..25 {
            let mut ev = sample_event(EventSource::Server, 2_000 - i * 20);
            detector.observe_and_classify(&mut ev);
            assert_eq!(ev.traffic_kind, TrafficKind::Human);
        }
    }
}
