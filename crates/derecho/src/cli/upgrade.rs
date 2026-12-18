use anyhow::{Context, Result, bail};
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

/// Baked-in ed25519 minisign public key (key ID `F6E578FE387075FC`) for verifying official
/// `derecho` release artifacts.
pub const MINISIGN_PUBLIC_KEY: &str = "RWT8dXA4/njl9tHs0BOVi3HDSI5IJFrBwfCBg0quA3GS5VR5T6JPi5h5";
pub const DEFAULT_DL_BASE: &str = "https://dl.derecho.dev";
pub const DEFAULT_GH_REPO: &str = "derecho-dev/derecho";
const MAX_BINARY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ReleaseManifest {
    latest: String,
    #[serde(default)]
    stable: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
}

#[derive(Debug, Serialize)]
pub struct UpgradeReport {
    pub current_version: String,
    pub target_version: String,
    pub artifact: String,
    pub source_url: String,
    pub updated: bool,
    pub check_only: bool,
    pub binary_path: String,
}

#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    pub version: Option<String>,
    pub source: String,
    pub base_url: Option<String>,
    pub check: bool,
    pub force: bool,
    pub json: bool,
}

fn platform_artifact_for(os: &str, arch: &str) -> Result<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("derecho-linux-x86_64-musl"),
        (os, arch) => bail!(
            "unsupported platform {os}/{arch} (prebuilt binaries: linux/x86_64; build from source with `cargo install --git https://github.com/derecho-dev/derecho derecho`)"
        ),
    }
}

pub fn platform_artifact() -> Result<&'static str> {
    platform_artifact_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn validate_tag(tag: &str) -> Result<()> {
    if tag.is_empty()
        || tag.len() > 64
        || tag.contains("..")
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid release version tag: {tag:?}");
    }
    Ok(())
}

fn normalize_version(v: &str) -> &str {
    v.trim().strip_prefix('v').unwrap_or(v.trim())
}

/// Parse `major.minor.patch` (ignoring any `-prerelease` suffix for numeric ordering).
fn parse_semver_core(v: &str) -> Option<(u64, u64, u64, bool)> {
    let clean = normalize_version(v);
    let (core, is_pre) = match clean.split_once('-') {
        Some((c, _)) => (c, true),
        None => (clean, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, is_pre))
}

fn is_downgrade(current: &str, target: &str) -> bool {
    let Some((cmaj, cmin, cpat, cpre)) = parse_semver_core(current) else {
        return false;
    };
    let Some((tmaj, tmin, tpat, tpre)) = parse_semver_core(target) else {
        return false;
    };
    // Same numeric triple: prerelease < stable.
    (tmaj, tmin, tpat, !tpre) < (cmaj, cmin, cpat, !cpre)
}

fn parse_expected_sha256(sha_text: &str) -> Result<String> {
    let token = sha_text
        .split_whitespace()
        .next()
        .context("empty .sha256 checksum file")?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("malformed SHA-256 digest in .sha256 file");
    }
    Ok(token.to_ascii_lowercase())
}

pub fn verify_sha256(bytes: &[u8], sha_text: &str) -> Result<()> {
    let expected = parse_expected_sha256(sha_text)?;
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != expected {
        bail!("SHA-256 mismatch: expected {expected}, got {actual}");
    }
    Ok(())
}

pub fn verify_minisign(
    bytes: &[u8],
    sig_text: &str,
    pubkey_b64: &str,
    expected_tag: &str,
    expected_artifact: &str,
) -> Result<()> {
    let pk = PublicKey::from_base64(pubkey_b64)
        .map_err(|e| anyhow::anyhow!("invalid baked-in minisign public key: {e}"))?;
    let sig = Signature::decode(sig_text)
        .map_err(|e| anyhow::anyhow!("invalid .minisig signature file: {e}"))?;
    pk.verify(bytes, &sig, false)
        .map_err(|e| anyhow::anyhow!("minisign signature verification failed: {e}"))?;

    let expected_comment = format!("derecho {expected_tag} {expected_artifact}");
    let actual_comment = sig.trusted_comment();
    if actual_comment != expected_comment {
        bail!(
            "minisign trusted comment mismatch: expected {expected_comment:?}, got {actual_comment:?}"
        );
    }
    Ok(())
}

/// Verify a minisign signature for an official agent catalog feed.
/// Enforces domain separation via a `derecho catalog ` trusted comment prefix so release
/// binary signatures cannot be replayed as catalog signatures.
pub fn verify_minisign_catalog(bytes: &[u8], sig_text: &str, pubkey_b64: &str) -> Result<()> {
    let pk = PublicKey::from_base64(pubkey_b64)
        .map_err(|e| anyhow::anyhow!("invalid minisign public key: {e}"))?;
    let sig = Signature::decode(sig_text)
        .map_err(|e| anyhow::anyhow!("invalid .minisig signature file: {e}"))?;
    pk.verify(bytes, &sig, false)
        .map_err(|e| anyhow::anyhow!("minisign signature verification failed: {e}"))?;

    let actual_comment = sig.trusted_comment();
    if !actual_comment.starts_with("derecho catalog ") {
        bail!(
            "minisign trusted comment mismatch: expected 'derecho catalog ...', got {actual_comment:?}"
        );
    }
    Ok(())
}

pub async fn run_upgrade(opts: UpgradeOptions) -> Result<()> {
    let artifact = platform_artifact()?;
    let current = env!("CARGO_PKG_VERSION").to_string();
    let exe_path = std::env::current_exe().context("locate current executable path")?;
    let exe_path = std::fs::canonicalize(&exe_path).unwrap_or(exe_path);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .user_agent(format!("derecho/{current}"))
        .build()?;

    let base_host = opts
        .base_url
        .as_deref()
        .unwrap_or(DEFAULT_DL_BASE)
        .trim_end_matches('/');

    let (target_version, download_base) = if opts.source == "github" {
        let tag = match opts.version.as_deref() {
            Some(v) => {
                validate_tag(v)?;
                v.to_string()
            }
            None => {
                let api_url =
                    format!("https://api.github.com/repos/{DEFAULT_GH_REPO}/releases/latest");
                let rel: GithubLatestRelease = client
                    .get(&api_url)
                    .header("Accept", "application/vnd.github+json")
                    .send()
                    .await
                    .with_context(|| format!("fetch {api_url}"))?
                    .error_for_status()
                    .with_context(|| format!("fetch {api_url}"))?
                    .json()
                    .await
                    .context("parse GitHub latest release JSON")?;
                validate_tag(&rel.tag_name)?;
                rel.tag_name
            }
        };
        (
            tag.clone(),
            format!("https://github.com/{DEFAULT_GH_REPO}/releases/download/{tag}"),
        )
    } else if let Some(v) = opts.version.as_deref() {
        validate_tag(v)?;
        (v.to_string(), format!("{base_host}/{v}"))
    } else {
        let manifest_url = format!("{base_host}/manifest.json");
        let manifest: ReleaseManifest = client
            .get(&manifest_url)
            .send()
            .await
            .with_context(|| format!("fetch {manifest_url}"))?
            .error_for_status()
            .with_context(|| format!("fetch {manifest_url}"))?
            .json()
            .await
            .context("parse manifest.json")?;
        let tag = manifest.stable.unwrap_or(manifest.latest);
        validate_tag(&tag)?;
        (tag.clone(), format!("{base_host}/{tag}"))
    };

    let already_current = normalize_version(&target_version) == normalize_version(&current);
    let downgrade = is_downgrade(&current, &target_version);

    if downgrade && !opts.force {
        if opts.check {
            let report = UpgradeReport {
                current_version: current.clone(),
                target_version: target_version.clone(),
                artifact: artifact.to_string(),
                source_url: download_base,
                updated: false,
                check_only: true,
                binary_path: exe_path.display().to_string(),
            };
            if opts.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("derecho {current} is newer than {target_version} (no upgrade needed).");
            }
            return Ok(());
        }
        bail!(
            "refusing to downgrade derecho from {current} to {target_version} (pass --force to override)"
        );
    }

    if opts.check || (already_current && !opts.force) {
        let report = UpgradeReport {
            current_version: current.clone(),
            target_version: target_version.clone(),
            artifact: artifact.to_string(),
            source_url: download_base,
            updated: false,
            check_only: opts.check,
            binary_path: exe_path.display().to_string(),
        };
        if opts.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if already_current {
            println!("derecho {current} is already up to date ({target_version}).");
        } else {
            println!(
                "Update available: derecho {current} -> {target_version} ({artifact}). Run `derecho upgrade` to install."
            );
        }
        return Ok(());
    }

    let bin_url = format!("{download_base}/{artifact}");
    let sha_url = format!("{bin_url}.sha256");
    let sig_url = format!("{bin_url}.minisig");

    if !opts.json {
        eprintln!("Downloading {artifact} ({target_version}) from {download_base}...");
    }

    let bin_resp = client
        .get(&bin_url)
        .send()
        .await
        .with_context(|| format!("download {bin_url}"))?
        .error_for_status()
        .with_context(|| format!("download {bin_url}"))?;
    if let Some(len) = bin_resp.content_length()
        && len as usize > MAX_BINARY_BYTES
    {
        bail!("refusing to download binary larger than {MAX_BINARY_BYTES} bytes ({len} bytes)");
    }
    let bin_bytes = bin_resp.bytes().await.context("read binary body")?;
    if bin_bytes.len() > MAX_BINARY_BYTES {
        bail!("downloaded binary exceeds {MAX_BINARY_BYTES} bytes");
    }

    let sha_text = client
        .get(&sha_url)
        .send()
        .await
        .with_context(|| format!("download {sha_url}"))?
        .error_for_status()
        .with_context(|| format!("download {sha_url}"))?
        .text()
        .await
        .context("read .sha256")?;
    let sig_text = client
        .get(&sig_url)
        .send()
        .await
        .with_context(|| format!("download {sig_url}"))?
        .error_for_status()
        .with_context(|| format!("download {sig_url}"))?
        .text()
        .await
        .context("read .minisig")?;

    verify_sha256(&bin_bytes, &sha_text)?;
    verify_minisign(
        &bin_bytes,
        &sig_text,
        MINISIGN_PUBLIC_KEY,
        &target_version,
        artifact,
    )?;

    let parent_dir = exe_path
        .parent()
        .context("current executable has no parent directory")?;
    let nonce: u64 = rand::random();
    let tmp_path: PathBuf = parent_dir.join(format!(
        ".derecho.upgrade.{}.{nonce:016x}.tmp",
        std::process::id()
    ));

    struct TempGuard(PathBuf);
    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _guard = TempGuard(tmp_path.clone());

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o755);
    }
    let mut tmp_file = open_opts.open(&tmp_path).with_context(|| {
        format!(
            "create staged binary at {} (re-run with sudo if installed under /usr/local/bin)",
            tmp_path.display()
        )
    })?;
    tmp_file
        .write_all(&bin_bytes)
        .and_then(|_| tmp_file.sync_all())
        .with_context(|| format!("write staged binary to {}", tmp_path.display()))?;
    drop(tmp_file);

    // Sanity-check that the downloaded binary executes cleanly on this host.
    let probe = Command::new(&tmp_path)
        .arg("--version")
        .output()
        .with_context(|| format!("execute staged binary {}", tmp_path.display()))?;
    if !probe.status.success() {
        bail!(
            "staged binary failed --version check (exit {:?}): {}",
            probe.status.code(),
            String::from_utf8_lossy(&probe.stderr)
        );
    }

    std::fs::rename(&tmp_path, &exe_path).with_context(|| {
        format!(
            "atomically replace {} (re-run with sudo if installed under /usr/local/bin)",
            exe_path.display()
        )
    })?;

    let installed_version = String::from_utf8_lossy(&probe.stdout).trim().to_string();
    let report = UpgradeReport {
        current_version: current,
        target_version: target_version.clone(),
        artifact: artifact.to_string(),
        source_url: download_base,
        updated: true,
        check_only: false,
        binary_path: exe_path.display().to_string(),
    };
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Upgraded {} -> {} ({installed_version})",
            exe_path.display(),
            target_version
        );
        println!(
            "If running as a service, restart it (e.g. `sudo systemctl restart derecho-server`)."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_release_tags_and_detects_downgrades() {
        assert!(validate_tag("v0.2.0").is_ok());
        assert!(validate_tag("v0.2.0-rc.1").is_ok());
        assert!(validate_tag("").is_err());
        assert!(validate_tag("../etc/passwd").is_err());
        assert!(validate_tag("v0.2.0/evil").is_err());
        assert_eq!(normalize_version("v0.2.0"), "0.2.0");
        assert!(is_downgrade("0.2.0", "v0.1.9"));
        assert!(is_downgrade("0.2.0", "v0.2.0-rc.1"));
        assert!(!is_downgrade("0.2.0", "v0.2.0"));
        assert!(!is_downgrade("0.2.0", "v0.2.1"));
        assert!(!is_downgrade("0.2.0-rc.1", "v0.2.0"));
    }

    #[test]
    fn verifies_sha256_and_rejects_mismatch() {
        let payload = b"hello derecho";
        let digest = hex::encode(Sha256::digest(payload));
        let line = format!("{digest}  derecho-linux-x86_64-musl\n");
        assert!(verify_sha256(payload, &line).is_ok());
        assert!(verify_sha256(b"tampered", &line).is_err());
        assert!(verify_sha256(payload, "not-a-hex-digest").is_err());
    }

    #[test]
    fn baked_in_minisign_public_key_parses() {
        assert!(PublicKey::from_base64(MINISIGN_PUBLIC_KEY).is_ok());
    }

    #[test]
    fn platform_artifact_supports_linux_x86_64_only() {
        assert_eq!(
            platform_artifact_for("linux", "x86_64").unwrap(),
            "derecho-linux-x86_64-musl"
        );
        for (os, arch) in [("macos", "aarch64"), ("linux", "aarch64")] {
            let err = platform_artifact_for(os, arch).unwrap_err().to_string();
            assert!(err.contains("cargo install"), "unexpected err: {err}");
        }
    }

    #[tokio::test]
    async fn upgrade_mock_server_blocks_downgrade_and_tampered_downloads() {
        use axum::Router;
        use axum::routing::get;

        let Ok(artifact) = platform_artifact() else {
            return;
        };
        let fake_bin = b"not-a-real-binary-payload".to_vec();
        let good_sha = format!("{}  {artifact}\n", hex::encode(Sha256::digest(&fake_bin)));
        let bad_sig = "untrusted comment: fake\nRWT8dXA4/njl9tHs0BOVi3HDSI5IJFrBwfCBg0quA3GS5VR5T6JPi5h5\ntrusted comment: derecho v9.9.9 wrong\nAAAA\n";

        let bin_for_route = fake_bin.clone();
        let sha_for_route = good_sha.clone();
        let app = Router::new()
            .route(
                "/manifest.json",
                get(|| async {
                    r#"{"latest":"v0.0.1","stable":"v0.0.1","updated":"2026-12-06T00:00:00Z"}"#
                }),
            )
            .route(
                &format!("/v9.9.9/{artifact}"),
                get(move || {
                    let b = bin_for_route.clone();
                    async move { b }
                }),
            )
            .route(
                &format!("/v9.9.9/{artifact}.sha256"),
                get(move || {
                    let s = sha_for_route.clone();
                    async move { s }
                }),
            )
            .route(
                &format!("/v9.9.9/{artifact}.minisig"),
                get(move || async move { bad_sig }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Downgrade from 0.2.0 -> v0.0.1 is refused without --force.
        let err = run_upgrade(UpgradeOptions {
            version: None,
            source: "r2".into(),
            base_url: Some(base.clone()),
            check: false,
            force: false,
            json: true,
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("refusing to downgrade"),
            "unexpected err: {err}"
        );

        // 2. --check against older manifest succeeds without modifying anything.
        run_upgrade(UpgradeOptions {
            version: None,
            source: "r2".into(),
            base_url: Some(base.clone()),
            check: true,
            force: false,
            json: true,
        })
        .await
        .unwrap();

        // 3. Valid SHA-256 but invalid/forged minisign signature is rejected before touching disk.
        let err = run_upgrade(UpgradeOptions {
            version: Some("v9.9.9".into()),
            source: "r2".into(),
            base_url: Some(base),
            check: false,
            force: false,
            json: true,
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("minisign"),
            "expected minisign failure, got: {err}"
        );

        srv.abort();
    }
}
