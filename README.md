<p align="center">
  <img src="docs/assets/logo.svg" alt="derecho logo" width="56" height="56" />
</p>

<h1 align="center">derecho/</h1>

<p align="center">
  <strong>See who's really reading your site.</strong><br />
  Separate real visitors from AI assistants, crawlers, and scrapers — using your server logs and a tiny first-party script.
</p>

<p align="center">
  <a href="https://derecho.dev">Website</a> ·
  <a href="https://derecho.dev/docs">Docs</a> ·
  <a href="https://app.derecho.dev/register">Cloud (Private Beta)</a> ·
  <a href="https://discord.gg/YXCxhnuVNZ">Discord</a> ·
  <a href="https://github.com/derecho-dev/derecho/releases">Releases</a>
</p>

<br />

<p align="center">
  <img src="docs/assets/dashboard-site.png" alt="derecho site dashboard" width="100%" />
</p>

<br />

Script-only trackers can't see crawlers or AI assistants that never run JavaScript. Raw log parsers count every scraper as a visitor. **derecho** reads your server logs alongside an optional 1.1 KB first-party script — so you get clean human metrics and verified AI traffic in one place, with zero cookies and no extra server.

## Highlights

- **Humans, AI, and noise — separated.** Pageviews, visitors, sessions, goals, and funnels stay clean while AI assistants, crawlers, and scrapers are counted separately.
- **Every AI hit shows its basis.** Signed (Web Bot Auth), IP-verified (official provider ranges), or declared — and fakes are flagged as impersonated.
- **No cookies, no consent banner.** Ephemeral daily visitor hashes rotate daily (UTC); in first-party agent or edge mode, raw IPs never leave your origin.
- **One ~8 MB binary.** Embedded SQLite, built-in location lookup that updates monthly, and no external database — runs right beside Nginx or Caddy on the box you already have.
- **Runs anywhere.** Standalone on one VPS, hub-and-spoke across many servers, or serverless at the edge on Cloudflare, Vercel, and Netlify.
- **Built for coding agents.** Point Claude Code, Codex, or Cursor at [`derecho.dev/llms.txt`](https://derecho.dev/llms.txt) to install, verify, and manage sites over MCP. The [MCP tools](https://derecho.dev/docs/mcp-tools) also manage goals, ordered funnels, and timeline annotations. Goals and funnels defined in `server.toml` are read-only over MCP.

## Quick start

Install the static binary (Linux `x86_64`; on macOS or Linux `arm64`, build from source with `cargo install --git https://github.com/derecho-dev/derecho derecho`):

```bash
curl -fsSL https://dl.derecho.dev/install.sh | sh
derecho init --mode standalone
derecho standalone
```

Or hand this prompt to your coding agent:

> Read `https://derecho.dev/llms.txt` and install derecho in standalone mode for `example.com`.

## Documentation

Full guides, quickstarts (Derecho Cloud, single server, hub and agents, and edge middleware), MCP tool reference, and configuration docs live at **[derecho.dev/docs](https://derecho.dev/docs)**.

## Derecho Cloud

Don't want to manage a box? **[Derecho Cloud](https://app.derecho.dev/register)** (Private Beta) hosts it for you — with no server to manage and the live agent catalog (30 days ahead of the public feed).

## Development

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## License

Licensed under [AGPL-3.0-only](LICENSE). Self-hosted is free and open source.
