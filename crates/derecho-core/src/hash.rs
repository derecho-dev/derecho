use crate::storage::SqliteStore;
use chrono::{DateTime, Datelike, NaiveDate, TimeZone, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Convert a UTC unix timestamp into `YYYYMMDD` integer.
pub fn utc_day(ts: i64) -> i32 {
    let dt = DateTime::<Utc>::from_timestamp(ts, 0).unwrap_or_else(Utc::now);
    dt.year() * 10_000 + (dt.month() as i32) * 100 + (dt.day() as i32)
}

/// Return the previous UTC day as `YYYYMMDD` (handling month/year boundaries).
pub fn prev_utc_day(day: i32) -> i32 {
    let year = day / 10_000;
    let month = ((day / 100) % 100) as u32;
    let d = (day % 100) as u32;
    NaiveDate::from_ymd_opt(year, month, d)
        .and_then(|nd| nd.pred_opt())
        .map(|prev| prev.year() * 10_000 + (prev.month() as i32) * 100 + (prev.day() as i32))
        .unwrap_or(day - 1)
}
/// Return the next UTC day as `YYYYMMDD` (handling month/year boundaries).
pub fn next_utc_day(day: i32) -> i32 {
    let year = day / 10_000;
    let month = ((day / 100) % 100) as u32;
    let d = (day % 100) as u32;
    NaiveDate::from_ymd_opt(year, month, d)
        .and_then(|nd| nd.succ_opt())
        .map(|next| next.year() * 10_000 + (next.month() as i32) * 100 + (next.day() as i32))
        .unwrap_or(day + 1)
}

pub fn day_expiry_ts(day: i32) -> i64 {
    let year = day / 10_000;
    let month = ((day / 100) % 100) as u32;
    let d = (day % 100) as u32;
    let date = NaiveDate::from_ymd_opt(year, month, d)
        .and_then(|nd| nd.succ_opt())
        .and_then(|next| next.and_hms_opt(0, 0, 0));
    match date {
        Some(ndt) => Utc.from_utc_datetime(&ndt).timestamp(),
        None => Utc::now().timestamp() + 86_400,
    }
}

/// Compute a 16-byte cookieless visitor hash from an ephemeral daily salt, site_id, IP, and UA.
/// Parses and canonicalizes `ip` (`IpAddr::to_canonical()`) when valid so equivalent IPv6/IPv4-mapped
/// spellings always produce identical hashes across server logs and JS beacons.
pub fn compute_visitor_hash(
    salt: &[u8; 32],
    site_id: &str,
    ip: &str,
    user_agent: &str,
) -> [u8; 16] {
    let canonical = ip
        .trim()
        .parse::<std::net::IpAddr>()
        .map(|a| a.to_canonical().to_string());
    let ip_bytes = canonical.as_deref().unwrap_or(ip.trim()).as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update([0u8]);
    hasher.update(site_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(ip_bytes);
    hasher.update([0u8]);
    hasher.update(user_agent.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

const SALT_KV_PREFIX: &str = "salt:";

fn salt_kv_key(site_id: &str, day: i32) -> String {
    format!("{SALT_KV_PREFIX}{site_id}:{day}")
}

#[derive(Clone, Copy)]
struct SaltEntry {
    value: [u8; 32],
    local: bool,
}

/// Ephemeral daily salt store. Optionally persists *only* today's and yesterday's salts in
/// SQLite `kv_settings` (purging anything older) so mid-day hub restarts and late yesterday log
/// lines preserve consistent visitor hashes without storing long-term salts.
#[derive(Default)]
pub struct DailySaltStore {
    salts: RwLock<HashMap<(String, i32), SaltEntry>>,
    store: Option<Arc<SqliteStore>>,
}

impl std::fmt::Debug for DailySaltStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DailySaltStore")
            .field("persisted", &self.store.is_some())
            .finish()
    }
}

impl DailySaltStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a salt store backed by `kv_settings`, restoring any salts from today or yesterday
    /// and purging expired older salts immediately.
    pub fn with_store(store: Arc<SqliteStore>) -> Self {
        let mut initial = HashMap::new();
        let min_day = prev_utc_day(utc_day(Utc::now().timestamp()));
        if let Ok(rows) = store.list_kv_prefix(SALT_KV_PREFIX) {
            for (k, v) in rows {
                let parsed = k
                    .strip_prefix(SALT_KV_PREFIX)
                    .and_then(|rest| rest.rsplit_once(':'))
                    .and_then(|(sid, d_str)| d_str.parse::<i32>().ok().map(|d| (sid, d)));
                match parsed {
                    Some((sid, day)) if day >= min_day => {
                        if let Ok(bytes) = hex::decode(v.trim())
                            && bytes.len() == 32
                        {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            initial.insert(
                                (sid.to_string(), day),
                                SaltEntry {
                                    value: arr,
                                    local: true,
                                },
                            );
                        }
                    }
                    _ => {
                        let _ = store.delete_kv_setting(&k);
                    }
                }
            }
        }
        Self {
            salts: RwLock::new(initial),
            store: Some(store),
        }
    }

    /// Get or generate the ephemeral 32-byte salt for `(site_id, day)`.
    /// Also purges salts strictly older than `day - 1` (keeping yesterday briefly for late batches).
    pub fn get_or_create(&self, site_id: &str, day: i32) -> [u8; 32] {
        self.get_with_origin(site_id, day).0
    }

    /// The origin travels with the salt under the same lock, including cache hits.
    pub fn get_with_origin(&self, site_id: &str, day: i32) -> ([u8; 32], bool) {
        {
            let guard = self.salts.read().expect("salt lock poisoned");
            if let Some(salt) = guard.get(&(site_id.to_string(), day)) {
                return (salt.value, salt.local);
            }
        }

        let mut guard = self.salts.write().expect("salt lock poisoned");
        let min_day = prev_utc_day(day);
        let expired: Vec<(String, i32)> = guard
            .keys()
            .filter(|(_, d)| *d < min_day)
            .cloned()
            .collect();
        for k in &expired {
            guard.remove(k);
        }

        let mut created = None;
        let salt = *guard.entry((site_id.to_string(), day)).or_insert_with(|| {
            let mut s = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut s);
            created = Some(s);
            SaltEntry {
                value: s,
                local: true,
            }
        });
        drop(guard);

        if let Some(ref store) = self.store {
            let wall_min_day = prev_utc_day(utc_day(Utc::now().timestamp()));
            if let Some(s) = created
                && day >= wall_min_day
            {
                let _ = store.set_kv_setting(&salt_kv_key(site_id, day), &hex::encode(s));
            }
            for (sid, d) in expired {
                let _ = store.delete_kv_setting(&salt_kv_key(&sid, d));
            }
        }
        (salt.value, salt.local)
    }

    /// Explicitly insert a salt fetched from a remote hub (used by `derecho agent`).
    pub fn insert(&self, site_id: &str, day: i32, salt: [u8; 32]) {
        let mut guard = self.salts.write().expect("salt lock poisoned");
        let min_day = prev_utc_day(day);
        guard.retain(|(_, d), _| *d >= min_day);
        guard.insert(
            (site_id.to_string(), day),
            SaltEntry {
                value: salt,
                local: false,
            },
        );
    }

    pub fn get(&self, site_id: &str, day: i32) -> Option<[u8; 32]> {
        self.cached_with_origin(site_id, day).map(|v| v.0)
    }

    pub fn cached_with_origin(&self, site_id: &str, day: i32) -> Option<([u8; 32], bool)> {
        let guard = self.salts.read().expect("salt lock poisoned");
        guard
            .get(&(site_id.to_string(), day))
            .map(|s| (s.value, s.local))
    }
}

/// RFC 2104 HMAC-SHA256 hex digest using `sha2::Sha256` (zero extra dependencies).
pub fn hmac_sha256_hex(secret: &str, message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key = [0u8; BLOCK_SIZE];
    let secret_bytes = secret.as_bytes();
    if secret_bytes.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(secret_bytes);
        key[..hashed.len()].copy_from_slice(&hashed);
    } else {
        key[..secret_bytes.len()].copy_from_slice(secret_bytes);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_inputs_same_hash_different_salt_different_hash() {
        let store = DailySaltStore::new();
        let s1 = store.get_or_create("site-a", 20261204);
        let s1_again = store.get_or_create("site-a", 20261204);
        assert_eq!(s1, s1_again);

        let s2 = store.get_or_create("site-a", 20261205);
        assert_ne!(s1, s2);

        let h1 = compute_visitor_hash(&s1, "site-a", "203.0.113.5", "Mozilla/5.0");
        let h2 = compute_visitor_hash(&s2, "site-a", "203.0.113.5", "Mozilla/5.0");
        assert_ne!(h1, h2);
    }

    #[test]
    fn old_salts_are_purged_on_rotation() {
        let store = DailySaltStore::new();
        store.get_or_create("site-a", 20261201);
        store.get_or_create("site-a", 20261204);
        assert!(store.get("site-a", 20261201).is_none());
        assert!(store.get("site-a", 20261204).is_some());
    }
}
