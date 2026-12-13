//! Only failed commits with complete records establish a sustained stall.
//! Shipping backoff, idle logs, and partial lines do not start the clock.
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(super) struct Stalls(HashMap<String, Blocked>);

struct Blocked {
    since: Instant,
    warned: bool,
}

#[derive(Debug, PartialEq)]
enum Change {
    Started,
    Stalled,
    Cleared,
}

impl Stalls {
    pub(super) fn active(&self, path: &str) -> bool {
        self.0.get(path).is_some_and(|b| b.warned)
    }

    fn observe(&mut self, path: &str, blocked: bool, seconds: u64, now: Instant) -> Option<Change> {
        if !blocked || seconds == 0 {
            return self
                .0
                .remove(path)
                .filter(|b| b.warned)
                .map(|_| Change::Cleared);
        }
        let Some(entry) = self.0.get_mut(path) else {
            self.0.insert(
                path.to_owned(),
                Blocked {
                    since: now,
                    warned: false,
                },
            );
            return Some(Change::Started);
        };
        if !entry.warned && now.duration_since(entry.since) >= Duration::from_secs(seconds) {
            entry.warned = true;
            return Some(Change::Stalled);
        }
        None
    }

    pub(super) fn committed(&mut self, path: &str) {
        if self.0.remove(path).is_some_and(|b| b.warned) {
            tracing::info!(path, "collection resumed; a checkpoint was saved");
        }
    }

    pub(super) fn failed(
        &mut self,
        path: &str,
        records: usize,
        seconds: u64,
        error: impl std::fmt::Display,
    ) {
        match self.observe(path, records > 0, seconds, Instant::now()) {
            Some(Change::Stalled) => tracing::warn!(path,seconds,%error,
                "collection stalled; complete records are waiting and checkpoints cannot be saved. Check storage and permissions"),
            Some(Change::Cleared) => tracing::warn!(path,%error,
                "no complete records remain in this poll; checkpoint writes still failing"),
            Some(Change::Started) => {
                tracing::warn!(path,%error,"checkpoint write failed; holding cursor")
            }
            None if seconds == 0 || records == 0 => {
                tracing::warn!(path,%error,"checkpoint write failed; holding cursor")
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_continuous_blockage_warns_once_per_source() {
        let mut stalls = Stalls::default();
        let t = Instant::now();
        let later = t + Duration::from_secs(300);
        assert_eq!(stalls.observe("a", true, 300, t), Some(Change::Started));
        assert_eq!(
            stalls.observe("a", true, 300, later - Duration::from_secs(1)),
            None
        );
        assert_eq!(stalls.observe("b", false, 300, later), None);
        assert_eq!(stalls.observe("a", true, 300, later), Some(Change::Stalled));
        assert_eq!(stalls.observe("a", true, 300, later), None);
        assert_eq!(
            stalls.observe("a", false, 300, later),
            Some(Change::Cleared)
        );
        assert_eq!(stalls.observe("a", false, 300, later), None);
        assert_eq!(stalls.observe("a", true, 0, later), None);
        assert_eq!(stalls.observe("a", true, 300, later), Some(Change::Started));
    }
}
