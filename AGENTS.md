# derecho

Lightweight, single-binary Rust web analytics platform (`agent` / `server` / `standalone`) with embedded SQLite (WAL), two-vector hybrid ingestion (server-side logs + optional `<1 KB` JS beacon with sliding-window deduplication), and first-class AI crawler vs. AI human referral analytics.

## Workspace Layout
- `crates/derecho-core`: Pure, deterministic domain logic (config, wire types, ephemeral daily-salt visitor hashing, bot/AI classification, Nginx/Caddy JSON log parsing & noise filtering, sliding-window deduplicator, SQLite WAL storage + single-writer batching + queries). Zero network/HTTP server dependencies.
- `crates/derecho`: Single binary CLI and daemon (`standalone`, `server`, `agent`, `init`, `doctor`, `status`, `query`, `snippet`, `test-hit`, `upgrade`), Axum HTTP server, agent log tailer/bounded spool/zstd shipper, embedded `Askama` + `uPlot` dashboard via `rust-embed`.

## Checks
Run all of these before calling any code change done:
```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## CI & Pushes
- **Watch CI after every push:** Whenever you push to a branch with GitHub Actions CI, do not consider the task done until the triggered run finishes green (`gh run list -L 5` / `gh run watch <id> --exit-status`).
- **Respond to failures immediately:** If CI fails, inspect the failing logs (`gh run view <id> --log-failed`), fix the root cause, re-run local checks, push the fix, and watch the new CI run until it passes.
- **Never ship or tag on red/pending CI:** Wait for CI to pass before tagging a release or handing off work as complete.

## Key Invariants
- **Single-writer SQLite:** All writes go through the dedicated background writer thread in `derecho-core::storage::writer` in batched transactions. Dashboard/API reads use the read-only WAL pool.
- **No raw IPs persisted:** Visitor identity is `SHA-256(daily_salt || site_id || ip || user_agent)` truncated to 16 bytes. Daily salts rotate every UTC day; only today's and yesterday's salts are persisted short-term in `kv_settings` (surviving mid-day restarts) and purged automatically after rotation.
- **Bounded resources:** Bounded `mpsc` channels on server, bounded local SQLite spool on agent (drops oldest on overflow), max body limits on public ingest endpoints.
- **Agent-native CLI:** `doctor`, `status`, and `query` support `--json` with deterministic exit codes.

## Sibling Surfaces (Check Before Calling a Change Done)
Derecho spans three repos; keep shared invariants in sync without bloating the OSS binary:
- `derecho` (this repo): OSS binary (`agent`/`server`/`standalone`), `derecho-core`, embedded vanilla HTML/JS UI.
- `../derecho-cloud`: Hosted control plane (Laravel-Rust + Inertia/React). Depends on `derecho-core`. If you change wire types, queries, `d.js`, or chart/data-shaping semantics here, check `derecho-cloud` (`SiteReport.tsx`, `SiteSlice.tsx`, `analytics/engine.rs`).
- `../derecho.dev`: Marketing site, docs, `llms.txt`, and Cloudflare Worker edge bridge (`worker/index.js`). If you change CLI flags, measurements, `/ingest/v1/*`, `visitor_hash`, or `classify.rs` (AI crawlers/bots/referrals), check `derecho.dev` docs, `llms.txt`, and `worker/index.js`.
- **Single source of install docs:** `derecho.dev/docs/` is the sole hand-maintained source of install instructions. Never duplicate setup guides or mirror the doc sidebar in `README.md`, and never re-add `docs/AGENT_INSTALL.md`. Any CLI flag, snippet, or config schema change must pass `docs-check`.
- **Parity rule:** Pure data-correctness fixes belong in `derecho-core` (~0 KB binary cost). UI polish is intentionally divergent (OSS stays lightweight; Cloud gets richer UX).
