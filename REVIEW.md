# Code Review Guide — `derecho` (OSS + `derecho-core`)

## What failure looks like
- **Metric drift between OSS and Cloud:** `derecho-core::storage::query::query_site_report_auto` is the single source of truth. Rollup tables (`stats_hourly`, `sessions`, `stats_geo_hourly`) must stay consistent with `raw_events` filtering (`verified_only`, `3xx`/`4xx`/`5xx` exclusions).
- **Schema / migration breakage:** SQLite migrations in `crates/derecho-core/src/storage/migrations.rs` must be idempotent (`CREATE TABLE/INDEX IF NOT EXISTS`) and safe on existing production tenant DBs (`org_*.db`) and live WAL databases.
- **Privacy / PII leaks:** Never store raw client IPs. Visitor hashes must use rotating daily salts (`hash.rs`).
- **Ingest / proxy spoofing:** `client.rs` must only trust `X-Forwarded-For` / `X-Real-IP` / `CF-Connecting-IP` from configured `TRUSTED_PROXIES`.
- **Collector script & edge parity:** `crates/derecho/assets/d.js` and `packages/edge/src/core.js` (`FALLBACK_D_JS`) must stay in parity with `derecho-cloud/assets/d.js`, remain `< 2 KB` raw (`~1.1 KB` gzip), and never throw or block page loads. `packages/edge/src/core.js` must match Rust `classify.rs` and `hash.rs` normalization (trailing slashes, raw UTM values, `www.`-stripped referrers, RFC 5952 IPv6 canonicalization) and retry transient `429`/`5xx` upstream delivery failures with error telemetry.
- **Batch retry idempotency:** `crates/derecho/src/server/ingest.rs` (`handle_batch`) must deduplicate retried `(agent_id, batch_id)` submissions so lost HTTP responses never double-count events or duplicate webhooks.
- **Single source of install docs:** `derecho.dev/docs/` is the sole hand-maintained source of install guides. Do not add setup walkthroughs or mirrored doc trees to `README.md`. Config struct `Vec<Struct>` fields must keep `skip_serializing_if = "Vec::is_empty"`, and `snippet` must never silently fall back to `Mode::default()` when `--config` is missing.

## Risk tiers
- **High:**
  - `crates/derecho-core/src/storage/migrations.rs`
  - `crates/derecho-core/src/storage/writer.rs`
  - `crates/derecho-core/src/auth.rs`, `client.rs`, `hash.rs`
  - `crates/derecho/assets/d.js`, `packages/edge/src/core.js`
  - `crates/derecho/src/server/ingest.rs`, `crates/derecho/src/server/mcp.rs`
  - `.gitea/workflows/`
- **Normal:** `crates/derecho-core/src/storage/query.rs`, `classify.rs`, `dedup.rs`, CLI/hub handlers.
- **Low:** Docs, tests, comments.

## Required checks
```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
