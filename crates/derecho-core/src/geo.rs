use maxminddb::geoip2;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoError {
    #[error("failed to snapshot GeoIP database: {0}")]
    Snapshot(#[from] io::Error),
    #[error("failed to open GeoIP database: {0}")]
    Open(#[from] maxminddb::MaxMindDbError),
}

/// Resolved geographic and network metadata for a public IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// Uppercase 2-letter ISO country code (e.g., `"US"`).
    pub country: Option<String>,
    /// Subdivision / state / region (e.g., `"TX"` or `"Texas"`).
    pub region: Option<String>,
    /// City name in English (e.g., `"Tyler"`).
    pub city: Option<String>,
    /// Autonomous System Number when an ASN `.mmdb` is loaded.
    pub asn: Option<u32>,
    /// Known cloud/hosting provider name if `asn` belongs to a major datacenter.
    pub datacenter_provider: Option<&'static str>,
}

/// Well-known cloud / hosting / VPS datacenter ASNs that almost never originate real consumer
/// browser traffic (used to filter headless scrapers and cloud bots).
pub fn datacenter_provider_for_asn(asn: u32) -> Option<&'static str> {
    match asn {
        16509 | 14618 | 8987 => Some("AWS"),
        15169 | 396982 => Some("GoogleCloud"),
        8075 | 8068 | 8069 => Some("Azure"),
        14061 => Some("DigitalOcean"),
        24940 => Some("Hetzner"),
        16276 => Some("OVH"),
        63949 => Some("Linode"),
        20473 => Some("Vultr"),
        31898 => Some("OracleCloud"),
        132203 | 45090 => Some("TencentCloud"),
        45102 | 37963 => Some("AlibabaCloud"),
        12876 => Some("Scaleway"),
        51167 => Some("Contabo"),
        9009 => Some("M247"),
        40509 => Some("Fly.io"),
        212238 => Some("Datacamp"),
        60068 => Some("Datacamp"),
        _ => None,
    }
}

type Database = maxminddb::Reader<memmap2::Mmap>;

fn private_map(path: &Path) -> io::Result<memmap2::Mmap> {
    let source = std::fs::File::open(path)?;
    let len = source.metadata()?.len();
    // Read a fixed extent even if an external updater is appending to the file.
    // Prefer the database filesystem so tmpfs need not hold the entire database.
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut private = tempfile::tempfile_in(dir).or_else(|_| tempfile::tempfile())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if private.metadata()?.nlink() != 0 {
            return Err(io::Error::other("GeoIP snapshot still linked"));
        }
    }
    if io::copy(&mut source.take(len), &mut private)? != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated GeoIP database",
        ));
    }
    // SAFETY: Only the unnamed snapshot is mapped. Its sole writable handle
    // stays here and is dropped before decoding. Rewriting the configured
    // file cannot mutate the mapped bytes.
    let map = unsafe { memmap2::Mmap::map(&private)? };
    drop(private);
    Ok(map)
}

fn snapshot(path: &Path) -> Result<Database, GeoError> {
    Ok(maxminddb::Reader::from_source(private_map(path)?)?)
}

/// Offline MaxMind/DB-IP resolver backed by private, demand-paged snapshots.
pub struct GeoIpResolver {
    reader: Database,
    asn_reader: Option<Database>,
}

impl GeoIpResolver {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, GeoError> {
        Self::open_with_asn(path, None)
    }

    pub fn open_with_asn(
        geo_path: impl AsRef<Path>,
        asn_path: Option<&Path>,
    ) -> Result<Self, GeoError> {
        let reader = snapshot(geo_path.as_ref())?;
        let asn_reader = match asn_path {
            Some(p) => match snapshot(p) {
                Ok(r) => Some(r),
                Err(e) => {
                    tracing::warn!(error = %e, path = %p.display(), "failed to load optional ASN database; continuing with GeoIP only");
                    None
                }
            },
            None => None,
        };
        Ok(Self { reader, asn_reader })
    }

    /// Returns true if the optional ASN `.mmdb` database is loaded.
    pub fn has_asn(&self) -> bool {
        self.asn_reader.is_some()
    }

    /// Resolve an IP string to country, region, city, and optional ASN / datacenter classification.
    /// Returns empty `GeoInfo` for invalid, loopback, or private IPs, or if not found.
    pub fn lookup(&self, ip_str: &str) -> GeoInfo {
        let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
            return GeoInfo::default();
        };
        if is_non_public(ip) {
            return GeoInfo::default();
        }
        let mut info = GeoInfo::default();
        if let Ok(result) = self.reader.lookup(ip)
            && let Ok(Some(city)) = result.decode::<geoip2::City<'_>>()
        {
            info.country = city.country.iso_code.map(str::to_ascii_uppercase);
            info.region = city
                .subdivisions
                .first()
                .and_then(|sub| sub.iso_code.or(sub.names.english))
                .map(str::to_owned);
            info.city = city.city.names.english.map(str::to_owned);
        }
        if let Some(ref asn_reader) = self.asn_reader
            && let Ok(result) = asn_reader.lookup(ip)
            && let Ok(Some(asn_rec)) = result.decode::<geoip2::Asn<'_>>()
            && let Some(num) = asn_rec.autonomous_system_number
        {
            info.asn = Some(num);
            info.datacenter_provider = datacenter_provider_for_asn(num);
        }
        info
    }

    /// Resolve an IP string to an uppercase 2-letter ISO country code (e.g., `"US"`).
    pub fn lookup_country(&self, ip_str: &str) -> Option<String> {
        self.lookup(ip_str).country
    }
}

type GeoIpSlot = (Option<Arc<GeoIpResolver>>, Option<String>);

/// Hot-swappable holder for `GeoIpResolver` + optional DB-IP version tag (e.g., `"2026-12"`).
/// Allows background GeoIP/ASN refreshes to atomically swap the mmap reader with zero downtime.
#[derive(Clone, Default)]
pub struct GeoIpHolder {
    inner: Arc<RwLock<GeoIpSlot>>,
}

impl GeoIpHolder {
    pub fn new(resolver: Option<GeoIpResolver>, version_tag: Option<String>) -> Self {
        Self {
            inner: Arc::new(RwLock::new((resolver.map(Arc::new), version_tag))),
        }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    pub fn load(&self) -> Option<Arc<GeoIpResolver>> {
        self.inner.read().ok().and_then(|g| g.0.clone())
    }

    pub fn swap(&self, resolver: GeoIpResolver, version_tag: Option<String>) {
        if let Ok(mut g) = self.inner.write() {
            *g = (Some(Arc::new(resolver)), version_tag);
        }
    }

    pub fn status(&self) -> (bool, bool, Option<String>) {
        match self.inner.read() {
            Ok(g) => match g.0.as_deref() {
                Some(r) => (true, r.has_asn(), g.1.clone()),
                None => (false, false, g.1.clone()),
            },
            Err(_) => (false, false, None),
        }
    }
}

fn is_non_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            let is_link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local() || is_link_local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_snapshot_survives_source_truncation_and_removal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("city.mmdb");
        std::fs::write(&path, b"original").unwrap();
        let first = private_map(&path).unwrap();
        std::fs::write(&path, b"next").unwrap();
        let second = private_map(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(&first[..], b"original");
        assert_eq!(&second[..], b"next");
    }

    #[test]
    fn private_and_loopback_ips_are_filtered() {
        assert!(is_non_public("127.0.0.1".parse().unwrap()));
        assert!(is_non_public("10.0.0.5".parse().unwrap()));
        assert!(is_non_public("192.168.1.1".parse().unwrap()));
        assert!(is_non_public("::1".parse().unwrap()));
        assert!(!is_non_public("8.8.8.8".parse().unwrap()));
        assert!(!is_non_public("203.0.113.5".parse().unwrap()));
    }
}
