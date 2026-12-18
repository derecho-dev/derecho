use derecho_core::config::{Config, Mode};
use std::path::Path;

const DEFAULT_AGENT_ADDR: &str = "127.0.0.1:8091";

pub fn print_snippet(target: &str, config_path: &Path) -> anyhow::Result<()> {
    let out = render_snippet(target, config_path)?;
    println!("{out}");
    Ok(())
}

fn resolve_proxy_addr(config_path: &Path) -> anyhow::Result<(String, bool)> {
    if !config_path.exists() {
        return Ok((DEFAULT_AGENT_ADDR.to_string(), true));
    }
    let cfg = Config::from_file(config_path)?;
    let (raw, used_default) = match cfg.mode {
        Mode::Standalone | Mode::Server => (cfg.server.bind, false),
        Mode::Agent => match cfg.agent.listen {
            Some(addr) => (addr, false),
            None => (DEFAULT_AGENT_ADDR.to_string(), true),
        },
    };
    let normalized = if let Some(port) = raw.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = raw.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else {
        raw
    };
    Ok((normalized, used_default))
}

fn escape_systemd_arg(arg: &str) -> String {
    let escaped = arg.replace('%', "%%");
    let needs_quote = escaped
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | ';'));
    if !needs_quote {
        return escaped;
    }
    let inner = escaped
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "$$");
    format!("\"{inner}\"")
}

fn format_nginx_upstream(addr: &str) -> String {
    if let Some(sock) = addr.strip_prefix("unix:") {
        format!("http://unix:{sock}:")
    } else {
        format!("http://{addr}")
    }
}

fn format_caddy_upstream(addr: &str) -> String {
    if let Some(sock) = addr.strip_prefix("unix:") {
        format!("unix/{sock}")
    } else {
        addr.to_string()
    }
}

fn render_systemd_unit(description: &str, config_display: &str, subcmd: &str, mem: &str) -> String {
    let service_name = if subcmd == "agent" {
        "derecho-agent.service"
    } else {
        "derecho-server.service"
    };
    format!(
        r#"# /etc/systemd/system/{service_name}
[Unit]
Description={description}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
StateDirectory=derecho
StateDirectoryMode=0700
UMask=0077
WorkingDirectory=/var/lib/derecho
ExecStart=/usr/local/bin/derecho --config {config_display} {subcmd}
Restart=on-failure
RestartSec=3
MemoryMax={mem}
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target"#
    )
}

pub fn render_snippet(target: &str, config_path: &Path) -> anyhow::Result<String> {
    match target.to_ascii_lowercase().as_str() {
        "nginx" => Ok(r#"# Nginx workers need search (x) on every parent directory after rotation.
# Check: sudo -u <worker> test -x /var/log/nginx
# Verify writes after nginx -s reopen and the next scheduled rotation.
# Option A (built-in combined format — zero root nginx.conf changes, works on Forge):
access_log /var/log/nginx/site-access.log combined;

# Option B (structured JSON format — add inside http { ... } in /etc/nginx/nginx.conf; captures Web Bot Auth signature headers):
log_format derecho_json escape=json
  '{"ts":$msec,"host":"$host","scheme":"$scheme","method":"$request_method","uri":"$request_uri","status":$status,"bytes":$body_bytes_sent,"ip":"$remote_addr","ua":"$http_user_agent","referer":"$http_referer","sig":"$http_signature","sig_input":"$http_signature_input","sig_agent":"$http_signature_agent"}';
# Inside server { ... }:
access_log /var/log/nginx/derecho-access.json derecho_json;

# Then add to derecho.toml under [[agent.sources]]:
# [[agent.sources]]
# format = "nginx_combined" # or "nginx_json"
# path = "/var/log/nginx/site-access.log"
# default_site_id = "default""#
            .to_string()),
        "caddy" => Ok(r#"# Add inside your site block in /etc/caddy/Caddyfile (includes built-in rotation):
log {
    output file /var/log/caddy/access.log {
        roll_size 50mb
        roll_keep 2
    }
    format json
}

# Then add to derecho.toml under [[agent.sources]]:
# [[agent.sources]]
# format = "caddy_json"
# path = "/var/log/caddy/access.log"
# default_site_id = "default""#
            .to_string()),
        "nginx-proxy" => {
            let (addr, used_default) = resolve_proxy_addr(config_path)?;
            let upstream = format_nginx_upstream(&addr);
            let note = if used_default {
                "# Requires `listen = \"127.0.0.1:8091\"` under [agent] (or pass --config <path> to match your bind/listen address)."
            } else {
                "# Pass --config <path> to match your configured bind/listen address."
            };
            Ok(format!(
                r#"# First-party /_d.js & /_d proxy to a local derecho agent (or standalone).
{note}
# WARNING: Never proxy /_d across the internet to a remote hub (its proxy will strip X-Forwarded-For).
location = /_d.js {{
    proxy_pass {upstream};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
}}

location = /_d {{
    proxy_pass {upstream};
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
}}"#
            ))
        }
        "caddy-proxy" => {
            let (addr, used_default) = resolve_proxy_addr(config_path)?;
            let upstream = format_caddy_upstream(&addr);
            let note = if used_default {
                "# Requires `listen = \"127.0.0.1:8091\"` under [agent]. Add inside your site block in /etc/caddy/Caddyfile:"
            } else {
                "# Add inside your site block in /etc/caddy/Caddyfile:"
            };
            Ok(format!(
                r#"# First-party /_d.js & /_d proxy to a local derecho agent (or standalone).
{note}
handle /_d.js {{
    reverse_proxy {upstream}
}}

handle /_d {{
    reverse_proxy {upstream}
}}"#
            ))
        }
        "logrotate" => Ok(r#"# Forge example for /etc/logrotate.d/derecho. Avoid overlapping rules.
# Adjust the path and su user/group together. The rotation user needs
# read/write access to each active log and write/search access to its directory.
# copytruncate keeps the inode but can lose writes between copy and truncate.
# Prefer rename and reopen when the web server supports it.
# Nginx workers need search (x) on every parent directory and write access
# to the replacement log. Test nginx -s reopen and verify new writes reach
# the active file. A reload can hide worker permission failures.
# Dry run: sudo logrotate -d /etc/logrotate.d/derecho
/home/forge/.derecho/*-access.log {
    su forge forge
    weekly
    rotate 2
    compress
    missingok
    notifempty
    copytruncate
}"#
            .to_string()),
        "systemd" => {
            if !config_path.exists() {
                anyhow::bail!(
                    "config file '{}' not found; pass --config <path> for `snippet systemd` (or use systemd-standalone, systemd-server, or systemd-agent)",
                    config_path.display()
                );
            }
            let cfg = Config::from_file(config_path)?;
            let abs = std::fs::canonicalize(config_path)?;
            let abs_str = escape_systemd_arg(&abs.to_string_lossy());
            let (desc, subcmd, mem) = match cfg.mode {
                Mode::Standalone => ("derecho analytics (standalone)", "standalone", "128M"),
                Mode::Server => ("derecho analytics hub", "server", "128M"),
                Mode::Agent => ("derecho edge log & beacon agent", "agent", "64M"),
            };
            Ok(render_systemd_unit(desc, &abs_str, subcmd, mem))
        }
        "systemd-standalone" => Ok(render_systemd_unit(
            "derecho analytics (standalone)",
            "/etc/derecho/server.toml",
            "standalone",
            "128M",
        )),
        "systemd-server" => Ok(render_systemd_unit(
            "derecho analytics hub",
            "/etc/derecho/server.toml",
            "server",
            "128M",
        )),
        "systemd-agent" => Ok(render_systemd_unit(
            "derecho edge log & beacon agent",
            "/etc/derecho/agent.toml",
            "agent",
            "64M",
        )),
        "script" => Ok(r#"<!-- Option 1: First-party (recommended, avoids third-party blocklists; pair with nginx-proxy, caddy-proxy, or @derecho/edge) -->
<script defer src="/_d.js" data-site="default"></script>

<!-- Option 2: Hub-hosted (zero proxy changes; replace host & data-site) -->
<script defer src="https://analytics.example.com/d.js" data-site="default"></script>"#
            .to_string()),
        "cloudflare-worker" => Ok(r#"// worker/index.js (Cloudflare Worker with Static Assets)
// wrangler.jsonc: set main = "worker/index.js", assets.binding = "ASSETS",
// assets.run_worker_first = ["/", "/docs/*", "/llms.txt", "/_d.js", "/_d"],
// vars = { DERECHO_HUB_URL, DERECHO_SITE_ID }, and secret DERECHO_AGENT_TOKEN.
import { createCloudflareWorkerHandler } from "@derecho/edge/cloudflare-worker";

export default createCloudflareWorkerHandler();"#
            .to_string()),
        "cloudflare-pages" => Ok(r#"// functions/_middleware.js (Cloudflare Pages)
// Set DERECHO_HUB_URL, DERECHO_SITE_ID, and secret DERECHO_AGENT_TOKEN in Pages Settings.
import { createCloudflarePagesMiddleware } from "@derecho/edge/cloudflare-pages";

export const onRequest = createCloudflarePagesMiddleware();"#
            .to_string()),
        "vercel-middleware" => Ok(r#"// middleware.ts (Vercel Edge Middleware — Next.js, Astro, SvelteKit, static)
// Set DERECHO_HUB_URL, DERECHO_SITE_ID, and DERECHO_AGENT_TOKEN in Vercel env vars.
import { waitUntil } from "@vercel/functions";
import { createVercelMiddleware } from "@derecho/edge/vercel";

export default createVercelMiddleware({ waitUntil });

export const config = {
  matcher: ["/", "/((?!_next/static|_next/image|favicon\\.ico|.*\\.(?:css|js|svg|png|jpe?g|webp|woff2?)$).*)"],
};"#
            .to_string()),
        "netlify-edge" => Ok(r#"// netlify/edge-functions/derecho.ts (Netlify Edge Functions)
// Set DERECHO_HUB_URL, DERECHO_SITE_ID, and DERECHO_AGENT_TOKEN in Netlify env vars.
import { createNetlifyEdgeHandler } from "@derecho/edge/netlify";

export default createNetlifyEdgeHandler();

export const config = {
  path: "/*",
  excludedPath: ["/*.css", "/*.js", "/*.svg", "/*.png", "/*.jpg", "/*.webp", "/*.woff2", "/favicon.ico"],
};"#
            .to_string()),
        other => anyhow::bail!(
            "unknown snippet target '{other}' (expected: nginx, nginx-proxy, caddy, caddy-proxy, logrotate, systemd, systemd-standalone, systemd-server, systemd-agent, script, cloudflare-worker, cloudflare-pages, vercel-middleware, netlify-edge)"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn forge_rotation_runs_as_the_log_owner() {
        let rule = render_snippet("logrotate", Path::new("unused")).unwrap();
        assert!(rule.contains("/home/forge/.derecho/*-access.log {\n    su forge forge\n"));
        assert!(rule.contains("copytruncate"));
        assert!(rule.contains("read/write access"));
    }

    fn write_tmp_cfg(name: &str, cfg: &Config) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "derecho-snippet-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        fs::write(&path, toml::to_string_pretty(cfg).unwrap()).unwrap();
        path
    }

    #[test]
    fn missing_config_keeps_8091_and_errors_for_systemd() {
        let missing = Path::new("/tmp/derecho-definitely-missing-config.toml");
        let nginx = render_snippet("nginx-proxy", missing).unwrap();
        assert!(nginx.contains("proxy_pass http://127.0.0.1:8091;"));
        let caddy = render_snippet("caddy-proxy", missing).unwrap();
        assert!(caddy.contains("reverse_proxy 127.0.0.1:8091"));
        assert!(render_snippet("systemd", missing).is_err());
    }

    #[test]
    fn standalone_config_uses_8090_and_standalone_unit() {
        let cfg = Config {
            mode: Mode::Standalone,
            ..Config::default()
        };
        let path = write_tmp_cfg("standalone", &cfg);
        let nginx = render_snippet("nginx-proxy", &path).unwrap();
        assert!(nginx.contains("proxy_pass http://127.0.0.1:8090;"));
        let caddy = render_snippet("caddy-proxy", &path).unwrap();
        assert!(caddy.contains("reverse_proxy 127.0.0.1:8090"));
        let unit = render_snippet("systemd", &path).unwrap();
        let abs = fs::canonicalize(&path).unwrap();
        assert!(unit.contains(&format!(
            "ExecStart=/usr/local/bin/derecho --config {} standalone",
            abs.display()
        )));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn agent_config_handles_none_and_unix_socket_listen() {
        let cfg_none = Config {
            mode: Mode::Agent,
            ..Config::default()
        };
        let path_none = write_tmp_cfg("agent-none", &cfg_none);
        assert!(
            render_snippet("nginx-proxy", &path_none)
                .unwrap()
                .contains("proxy_pass http://127.0.0.1:8091;")
        );
        let unit = render_snippet("systemd", &path_none).unwrap();
        assert!(unit.contains(" agent\n"));
        let _ = fs::remove_dir_all(path_none.parent().unwrap());

        let mut cfg_unix = Config {
            mode: Mode::Agent,
            ..Config::default()
        };
        cfg_unix.agent.listen = Some("unix:/run/derecho/agent.sock".to_string());
        let path_unix = write_tmp_cfg("agent-unix", &cfg_unix);
        assert!(
            render_snippet("nginx-proxy", &path_unix)
                .unwrap()
                .contains("proxy_pass http://unix:/run/derecho/agent.sock:;")
        );
        assert!(
            render_snippet("caddy-proxy", &path_unix)
                .unwrap()
                .contains("reverse_proxy unix//run/derecho/agent.sock")
        );
        let _ = fs::remove_dir_all(path_unix.parent().unwrap());
    }

    #[test]
    fn server_config_uses_server_bind_and_server_unit() {
        let cfg = Config {
            mode: Mode::Server,
            ..Config::default()
        };
        let path = write_tmp_cfg("server", &cfg);
        assert!(
            render_snippet("nginx-proxy", &path)
                .unwrap()
                .contains("proxy_pass http://127.0.0.1:8090;")
        );
        let unit = render_snippet("systemd", &path).unwrap();
        assert!(unit.contains(" server\n"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn wildcard_bind_normalizes_to_loopback_and_spaces_are_quoted_in_systemd() {
        let mut cfg = Config {
            mode: Mode::Standalone,
            ..Config::default()
        };
        cfg.server.bind = "0.0.0.0:8090".to_string();
        let dir = std::env::temp_dir().join(format!("derecho snippet test {}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("config.toml");
        fs::write(&path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

        let nginx = render_snippet("nginx-proxy", &path).unwrap();
        assert!(nginx.contains("proxy_pass http://127.0.0.1:8090;"));
        let unit = render_snippet("systemd", &path).unwrap();
        let abs = fs::canonicalize(&path).unwrap();
        assert!(unit.contains(&format!(
            "ExecStart=/usr/local/bin/derecho --config \"{}\" standalone",
            abs.display()
        )));
        let _ = fs::remove_dir_all(&dir);
    }
}
