use crate::server::AppState;
use crate::server::api::authorize_admin;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use derecho_core::catalog::CatalogError;
use derecho_core::storage::query::{
    FunnelConfig, FunnelStepConfig, ReportFilter, merge_funnel_configs, query_agents,
    query_fleet_summary, query_goals, query_recent_events_filtered, query_site_report_filtered,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
struct RpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .into_response()
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    }))
    .into_response()
}

fn toml_funnels(state: &AppState, site: &str) -> Vec<FunnelConfig> {
    state
        .config
        .sites
        .iter()
        .find(|s| s.id == site)
        .into_iter()
        .flat_map(|s| &s.funnels)
        .filter_map(|f| f.to_query_config())
        .collect()
}

fn required_text<'a>(args: &'a Value, key: &str) -> Result<&'a str, CatalogError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CatalogError::Validation(format!("expected non-empty string '{key}'")))
}

fn optional_text<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, CatalogError> {
    args.get(key)
        .map(|v| {
            v.as_str()
                .map(str::trim)
                .ok_or_else(|| CatalogError::Validation(format!("expected string '{key}'")))
        })
        .transpose()
        .map(|v| v.filter(|s| !s.is_empty()))
}

fn integer(args: &Value, key: &str, default: Option<i64>) -> Result<i64, CatalogError> {
    match args.get(key) {
        Some(v) => v.as_i64(),
        None => default,
    }
    .ok_or_else(|| CatalogError::Validation(format!("expected integer '{key}'")))
}

fn funnel_steps(args: &Value) -> Result<Vec<FunnelStepConfig>, CatalogError> {
    let steps = args
        .get("steps")
        .and_then(Value::as_array)
        .filter(|v| (2..=5).contains(&v.len()))
        .ok_or_else(|| CatalogError::Validation("expected 2 to 5 funnel steps".into()))?;
    steps
        .iter()
        .map(|step| {
            let kind = required_text(step, "kind")?;
            if !matches!(kind, "page" | "event") {
                return Err(CatalogError::Validation(
                    "step kind must be page or event".into(),
                ));
            }
            let target = required_text(step, "target")?;
            Ok(FunnelStepConfig {
                label: optional_text(step, "label")?.unwrap_or(target).into(),
                kind: kind.into(),
                target: target.into(),
            })
        })
        .collect()
}

// Run on the blocking pool. Resolve goals from the merged catalog just like get_report.
fn site_tool(state: &AppState, tool: &str, args: &Value) -> Result<Value, CatalogError> {
    let site = required_text(args, "site")?;
    if !state.catalog.has_site(site) {
        return Err(CatalogError::NotFound(format!(
            "site '{site}' does not exist"
        )));
    }
    let now = Utc::now().timestamp();
    match tool {
        "list_goals" => {
            let managed = state
                .catalog
                .sites()
                .into_iter()
                .find(|s| s.id == site)
                .ok_or_else(|| CatalogError::NotFound(format!("site '{site}' does not exist")))?;
            Ok(json!({"site": site, "goals": managed.goals}))
        }
        "list_funnels" => {
            let toml = toml_funnels(state, site);
            let funnels = merge_funnel_configs(&toml, state.store.list_site_funnels(site)?);
            Ok(json!({"site":site, "funnels":funnels}))
        }
        "upsert_funnel" | "delete_funnel" => {
            let name = required_text(args, "name")?;
            if toml_funnels(state, site)
                .iter()
                .any(|f| f.name.eq_ignore_ascii_case(name))
            {
                return Err(CatalogError::Conflict(format!(
                    "funnel '{name}' is managed by server.toml"
                )));
            }
            if tool == "delete_funnel" {
                if !state.catalog.with_site_write(site, |store| {
                    store.delete_site_funnel(site, name).map_err(Into::into)
                })? {
                    return Err(CatalogError::NotFound(format!("funnel '{name}' not found")));
                }
                return Ok(json!({"site":site,"deleted_funnel":name}));
            }
            let steps = funnel_steps(args)?;
            state.catalog.with_site_write(site, |store| {
                if store
                    .list_site_funnels(site)?
                    .iter()
                    .any(|f| f.name != name && f.name.eq_ignore_ascii_case(name))
                {
                    return Err(CatalogError::Conflict(format!(
                        "funnel '{name}' already exists with different capitalization"
                    )));
                }
                store.upsert_site_funnel(site, name, &steps)?;
                Ok(())
            })?;
            Ok(json!({"site":site,"name":name,"steps":steps}))
        }
        "list_annotations" => {
            let hours = integer(args, "hours", Some(720))?.clamp(1, 24 * 365);
            let annotations = state
                .store
                .list_annotations(site, now - hours * 3600, now)?;
            Ok(json!({"site":site,"hours":hours,"annotations":annotations}))
        }
        "annotate_site" => {
            let label = required_text(args, "label")?;
            if label.chars().count() > 120 {
                return Err(CatalogError::Validation(
                    "label exceeds 120 characters".into(),
                ));
            }
            let kind = if args.get("kind").is_some() {
                required_text(args, "kind")?
            } else {
                "deploy"
            };
            if !matches!(kind, "deploy" | "post" | "campaign" | "note") {
                return Err(CatalogError::Validation(
                    "kind must be deploy, post, campaign or note".into(),
                ));
            }
            let note = optional_text(args, "note")?;
            if note.is_some_and(|n| n.chars().count() > 300) {
                return Err(CatalogError::Validation(
                    "note exceeds 300 characters".into(),
                ));
            }
            let ts = integer(args, "ts", Some(now))?;
            let id = state.catalog.with_site_write(site, |store| {
                store
                    .add_annotation(site, ts, label, kind, note)
                    .map_err(Into::into)
            })?;
            Ok(json!({"id":id,"site":site,"ts":ts,"label":label,"kind":kind,"note":note}))
        }
        "delete_annotation" => {
            let id = integer(args, "id", None)?;
            if !state.catalog.with_site_write(site, |store| {
                store.delete_annotation(site, id).map_err(Into::into)
            })? {
                return Err(CatalogError::NotFound(format!("annotation {id} not found")));
            }
            Ok(json!({"deleted":id}))
        }
        _ => unreachable!(),
    }
}

pub async fn handle_mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Enforce admin auth BEFORE parsing JSON to avoid unauthenticated CPU/body work.
    if !authorize_admin(&state, &headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let raw_val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return rpc_err(Value::Null, -32700, format!("parse error: {e}")),
    };

    let req: RpcRequest = match serde_json::from_value::<RpcRequest>(raw_val.clone()) {
        Ok(r) if r.jsonrpc == "2.0" => r,
        _ => {
            let id = raw_val.get("id").cloned().unwrap_or(Value::Null);
            return rpc_err(id, -32600, "invalid JSON-RPC 2.0 request");
        }
    };

    let Some(id) = req.id else {
        // JSON-RPC notification (e.g., notifications/initialized).
        return StatusCode::ACCEPTED.into_response();
    };

    match req.method.as_str() {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "derecho",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        ),
        "tools/list" => rpc_ok(
            id,
            json!({
                "tools": [
                    {
                        "name": "list_sites",
                        "description": "List configured sites with traffic summary (pageviews, uniques, AI referrals, AI crawlers).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "hours": { "type": "integer", "default": 24 }
                            }
                        }
                    },
                    {
                        "name": "get_report",
                        "description": "Get full analytics report for a site: overview, period deltas, live visitors, sessions/bounce, hourly timeseries, top pages, top referrers, AI crawlers, locations (city/region/country), browsers/OS/devices, UTM campaigns, goals, funnels, and agents. Supports optional drill-down filters. Funnels count unique daily human visitors (server, JS, and hybrid) who hit each step in chronological order; direct landings on later steps do not count.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "site": { "type": "string", "description": "Site ID (defaults to first configured site)" },
                                "hours": { "type": "integer", "default": 24 },
                                "limit": { "type": "integer", "default": 20 },
                                "page": { "type": "string", "description": "Filter by page path (e.g. /pricing)" },
                                "referrer": { "type": "string", "description": "Filter by referrer host (or '(direct)')" },
                                "country": { "type": "string", "description": "Filter by 2-letter ISO country code (e.g. US)" },
                                "region": { "type": "string", "description": "Filter by state or region (e.g. TX or Texas)" },
                                "city": { "type": "string", "description": "Filter by city name (e.g. Tyler)" },
                                "browser": { "type": "string", "description": "Filter by browser (e.g. Chrome)" },
                                "os": { "type": "string", "description": "Filter by OS (e.g. macOS)" },
                                "device": { "type": "string", "description": "Filter by device (desktop, mobile, tablet)" },
                                "verified_only": { "type": "boolean", "default": false, "description": "Only include browser-script-verified (hybrid/js) traffic" }
                            }
                        }
                    },
                    {
                        "name": "get_recent_hits",
                        "description": "Get most recent raw events for a site (defaults to human traffic; pass kind='bots' or kind='all' to include bots/AI crawlers).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "site": { "type": "string" },
                                "kind": { "type": "string", "enum": ["human", "bots", "all"], "default": "human" },
                                "limit": { "type": "integer", "default": 50 }
                            }
                        }
                    },
                    {
                        "name": "get_agents",
                        "description": "List fleet agents, contact and last accepted delivery times, queue and event totals. Optional health is the latest agent sample, including numbered logs and lifetime loss and fallback counts. Check health_received_ts before interpreting it.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    },
                    {
                        "name": "upsert_site",
                        "description": "Create or update a SQLite-managed site (fails with conflict if site ID or domain is owned by server.toml).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["id", "domains"],
                            "properties": {
                                "id": { "type": "string", "description": "Site ID (ASCII letters, digits, '-', '_')" },
                                "domains": { "type": "array", "items": { "type": "string" }, "description": "One or more domains (e.g. ['example.com'])" }
                            }
                        }
                    },
                    {
                        "name": "delete_site",
                        "description": "Delete a SQLite-managed site, goals and funnels. Keeps historical stats and annotations. Rejects server.toml-owned sites.",
                        "inputSchema": {
                            "type": "object",
                            "required": ["id"],
                            "properties": {
                                "id": { "type": "string" }
                            }
                        }
                    },
                    {
                        "name": "upsert_goal",
                        "description": "Create or update a conversion goal on any site (TOML or DB site). Specify exactly one of 'event' or 'path'.",
                        "inputSchema": {
                            "type": "object",
                            "required": ["site", "name"],
                            "properties": {
                                "site": { "type": "string" },
                                "name": { "type": "string" },
                                "event": { "type": "string", "description": "Custom JS event name (e.g. 'signup')" },
                                "path": { "type": "string", "description": "Exact page path starting with '/', or trailing '*' prefix wildcard (e.g. '/pricing' or '/blog/*')" }
                            }
                        }
                    },
                    {
                        "name": "delete_goal",
                        "description": "Delete a SQLite-managed goal from a site (rejects server.toml-owned goals).",
                        "inputSchema": {
                            "type": "object",
                            "required": ["site", "name"],
                            "properties": {
                                "site": { "type": "string" },
                                "name": { "type": "string" }
                            }
                        }
                    },
                    {
                        "name": "list_goals",
                        "description": "List effective goals from server.toml and SQLite, with ownership.",
                        "inputSchema": {"type":"object", "required":["site"], "properties":{"site":{"type":"string"}}}
                    },
                    {
                        "name": "list_funnels",
                        "description": "List ordered funnels from server.toml and SQLite.",
                        "inputSchema": {"type":"object", "required":["site"], "properties":{"site":{"type":"string"}}}
                    },
                    {
                        "name": "upsert_funnel",
                        "description": "Create or replace a SQLite funnel. Step labels default to targets. server.toml funnels are read-only.",
                        "inputSchema": {
                            "type": "object", "required": ["site", "name", "steps"],
                            "properties": {
                                "site": {"type":"string"}, "name": {"type":"string"},
                                "steps": {
                                    "type": "array", "minItems": 2, "maxItems": 5,
                                    "items": {
                                        "type": "object", "required": ["kind", "target"],
                                        "properties": {
                                            "label": {"type":"string"},
                                            "kind": {"type":"string", "enum":["page","event"]},
                                            "target": {"type":"string", "minLength":1}
                                        }
                                    }
                                }
                            }
                        }
                    },
                    {
                        "name": "delete_funnel",
                        "description": "Delete a SQLite-managed funnel by name.",
                        "inputSchema": {"type":"object", "required":["site","name"],
                            "properties":{"site":{"type":"string"}, "name":{"type":"string"}}}
                    },
                    {
                        "name": "list_annotations",
                        "description": "List timeline annotations through now. Hours are clamped to 1–8760.",
                        "inputSchema": {"type":"object", "required":["site"],
                            "properties":{"site":{"type":"string"}, "hours":{"type":"integer","default":720}}}
                    },
                    {
                        "name": "annotate_site",
                        "description": "Add a timeline annotation. Unix timestamp defaults to now.",
                        "inputSchema": {
                            "type": "object", "required": ["site","label"],
                            "properties": {
                                "site": {"type":"string"},
                                "label": {"type":"string", "minLength":1, "maxLength":120},
                                "kind": {"type":"string", "enum":["deploy","post","campaign","note"], "default":"deploy"},
                                "note": {"type":"string", "maxLength":300},
                                "ts": {"type":"integer", "description":"Unix seconds"}
                            }
                        }
                    },
                    {
                        "name": "delete_annotation",
                        "description": "Delete a timeline annotation by site and numeric ID.",
                        "inputSchema": {"type":"object", "required":["site","id"],
                            "properties":{"site":{"type":"string"}, "id":{"type":"integer"}}}
                    },
                    {
                        "name": "list_webhooks",
                        "description": "List all configured webhooks (TOML and DB) with numeric IDs (for delete_webhook), masked URLs, subscribed events, and site filters.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    },
                    {
                        "name": "add_webhook",
                        "description": "Add a SQLite-managed webhook (Discord URLs auto-format as rich embeds) and hot-reload workers immediately.",
                        "inputSchema": {
                            "type": "object",
                            "required": ["url"],
                            "properties": {
                                "url": { "type": "string" },
                                "secret": { "type": "string", "description": "Optional HMAC-SHA256 signing secret" },
                                "events": { "type": "array", "items": { "type": "string" }, "description": "Defaults to ['*']" },
                                "sites": { "type": "array", "items": { "type": "string" }, "description": "Empty = all sites" }
                            }
                        }
                    },
                    {
                        "name": "delete_webhook",
                        "description": "Delete a SQLite-managed webhook by numeric ID and hot-reload workers immediately.",
                        "inputSchema": {
                            "type": "object",
                            "required": ["id"],
                            "properties": {
                                "id": { "type": "integer" }
                            }
                        }
                    },
                    {
                        "name": "test_webhooks",
                        "description": "Send a synchronous test event to all configured webhooks and return delivery status codes.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    },
                    {
                        "name": "probe_sites",
                        "description": "Fetch every configured site's homepage right now and verify whether d.js / _d.js is installed with a matching data-site.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {}
                        }
                    },
                    {
                        "name": "create_password_link",
                        "description": "Mint a single-use, time-limited browser URL (default 120s) so the operator can set or reset their dashboard password without sharing plaintext with the agent. Rejected if admin_password_hash is set in server.toml.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "ttl_secs": { "type": "integer", "description": "Link lifetime in seconds (30-600, default 120)." }
                            }
                        }
                    }
                ]
            }),
        ),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            // Async action tools (network I/O) handled directly before spawn_blocking.
            match name.as_str() {
                "test_webhooks" => {
                    return match crate::server::webhooks::run_webhook_test(&state.webhooks).await {
                        Ok(outcomes) => rpc_ok(
                            id,
                            json!({
                                "content": [{
                                    "type": "text",
                                    "text": serde_json::to_string_pretty(&outcomes).unwrap_or_default()
                                }]
                            }),
                        ),
                        Err(e) => rpc_err(id, -32603, e),
                    };
                }
                "probe_sites" => {
                    let results =
                        crate::server::probe::probe_all_sites(&state.catalog, &state.script_probes)
                            .await;
                    return rpc_ok(
                        id,
                        json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&results).unwrap_or_default()
                            }]
                        }),
                    );
                }
                "upsert_site" => {
                    let site_id = args
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let domains: Vec<String> = args
                        .get("domains")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let catalog = state.catalog.clone();
                    return match tokio::task::spawn_blocking(move || {
                        catalog.upsert_site(&site_id, domains, None)
                    })
                    .await
                    {
                        Ok(Ok(site)) => rpc_ok(
                            id,
                            json!({ "content": [{ "type": "text", "text": serde_json::to_string_pretty(&site).unwrap_or_default() }] }),
                        ),
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                "delete_site" => {
                    let site_id = args
                        .get("id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let catalog = state.catalog.clone();
                    let sid_out = site_id.clone();
                    return match tokio::task::spawn_blocking(move || catalog.delete_site(&site_id))
                        .await
                    {
                        Ok(Ok(())) => rpc_ok(
                            id,
                            json!({ "content": [{ "type": "text", "text": json!({ "deleted": sid_out }).to_string() }] }),
                        ),
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                "list_goals" | "list_funnels" | "upsert_funnel" | "delete_funnel"
                | "list_annotations" | "annotate_site" | "delete_annotation" => {
                    return match tokio::task::spawn_blocking(move || {
                        site_tool(&state, &name, &args)
                    })
                    .await
                    {
                        Ok(Ok(value)) => rpc_ok(
                            id,
                            json!({"content":[{"type":"text","text":value.to_string()}]}),
                        ),
                        Ok(Err(e @ (CatalogError::Storage(_) | CatalogError::Sqlite(_)))) => {
                            rpc_err(id, -32603, e.to_string())
                        }
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                "upsert_goal" => {
                    let site_id = args
                        .get("site")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let goal_name = args
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let event = args
                        .get("event")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let path = args.get("path").and_then(Value::as_str).map(str::to_string);
                    let catalog = state.catalog.clone();
                    return match tokio::task::spawn_blocking(move || {
                        catalog.upsert_goal(&site_id, &goal_name, event, path)
                    })
                    .await
                    {
                        Ok(Ok(goal)) => rpc_ok(
                            id,
                            json!({ "content": [{ "type": "text", "text": serde_json::to_string_pretty(&goal).unwrap_or_default() }] }),
                        ),
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                "delete_goal" => {
                    let site_id = args
                        .get("site")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let goal_name = args
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let catalog = state.catalog.clone();
                    let sid_out = site_id.clone();
                    let gname_out = goal_name.clone();
                    return match tokio::task::spawn_blocking(move || {
                        catalog.delete_goal(&site_id, &goal_name)
                    })
                    .await
                    {
                        Ok(Ok(())) => rpc_ok(
                            id,
                            json!({ "content": [{ "type": "text", "text": json!({ "deleted_goal": gname_out, "site": sid_out }).to_string() }] }),
                        ),
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                "add_webhook" => {
                    let url = args
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let secret = args
                        .get("secret")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let events: Vec<String> = args
                        .get("events")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let sites: Vec<String> = args
                        .get("sites")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let catalog = state.catalog.clone();
                    let webhooks = state.webhooks.clone();
                    return match tokio::task::spawn_blocking(move || {
                        let res = catalog.add_webhook(&url, secret, events, sites);
                        if res.is_ok() {
                            webhooks.reload_from_catalog(&catalog);
                        }
                        res
                    })
                    .await
                    {
                        Ok(Ok(wh)) => rpc_ok(
                            id,
                            json!({ "content": [{ "type": "text", "text": serde_json::to_string_pretty(&wh).unwrap_or_default() }] }),
                        ),
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                "list_webhooks" => {
                    let list: Vec<Value> = state
                        .catalog
                        .webhooks()
                        .into_iter()
                        .map(|w| {
                            json!({
                                "id": w.id,
                                "masked_url": crate::server::ui::mask_webhook_url(&w.url),
                                "source": w.source,
                                "events": w.events,
                                "sites": w.sites,
                                "has_secret": w.secret.as_ref().is_some_and(|s| !s.is_empty()),
                            })
                        })
                        .collect();
                    return rpc_ok(
                        id,
                        json!({
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&list).unwrap_or_default()
                            }]
                        }),
                    );
                }
                "create_password_link" => {
                    let ttl_secs = args
                        .get("ttl_secs")
                        .and_then(Value::as_u64)
                        .unwrap_or(120)
                        .clamp(30, 600);
                    return match state
                        .password_store
                        .create_setup_code(std::time::Duration::from_secs(ttl_secs))
                    {
                        Ok(code) => {
                            let origin = crate::server::ui::infer_origin(&headers);
                            let url = format!("{origin}/setup-password?code={code}");
                            rpc_ok(
                                id,
                                json!({
                                    "content": [{
                                        "type": "text",
                                        "text": serde_json::to_string_pretty(&json!({
                                            "url": url,
                                            "expires_in_secs": ttl_secs,
                                            "single_use": true
                                        })).unwrap_or_default()
                                    }]
                                }),
                            )
                        }
                        Err(msg) => rpc_err(id, -32602, msg),
                    };
                }
                "delete_webhook" => {
                    let Some(wh_id) = args.get("id").and_then(Value::as_i64) else {
                        return rpc_err(id, -32602, "missing integer 'id'");
                    };
                    let catalog = state.catalog.clone();
                    let webhooks = state.webhooks.clone();
                    return match tokio::task::spawn_blocking(move || {
                        let res = catalog.delete_webhook(wh_id);
                        if res.is_ok() {
                            webhooks.reload_from_catalog(&catalog);
                        }
                        res
                    })
                    .await
                    {
                        Ok(Ok(())) => rpc_ok(
                            id,
                            json!({ "content": [{ "type": "text", "text": json!({ "deleted_webhook": wh_id }).to_string() }] }),
                        ),
                        Ok(Err(e)) => rpc_err(id, -32602, e.to_string()),
                        Err(e) => rpc_err(id, -32603, e.to_string()),
                    };
                }
                _ => {}
            }

            if !matches!(
                name.as_str(),
                "list_sites" | "get_report" | "get_recent_hits" | "get_agents"
            ) {
                return rpc_err(id, -32602, format!("unknown tool '{name}'"));
            }

            let site_ids = state.catalog.site_ids();
            let default_site = site_ids
                .first()
                .cloned()
                .unwrap_or_else(|| "default".to_string());
            let catalog = state.catalog.clone();
            let store = state.store.clone();

            let res = tokio::task::spawn_blocking(move || -> anyhow::Result<Value> {
                let conn = store.read_conn()?;
                let to_ts = Utc::now().timestamp();
                match name.as_str() {
                    "list_sites" => {
                        let hours = args
                            .get("hours")
                            .and_then(Value::as_i64)
                            .unwrap_or(24)
                            .clamp(1, 24 * 365);
                        let summary =
                            query_fleet_summary(&conn, &site_ids, to_ts - hours * 3600, to_ts)?;
                        Ok(serde_json::to_value(summary)?)
                    }
                    "get_report" => {
                        let site = args
                            .get("site")
                            .and_then(Value::as_str)
                            .unwrap_or(&default_site);
                        let hours = args
                            .get("hours")
                            .and_then(Value::as_i64)
                            .unwrap_or(24)
                            .clamp(1, 24 * 365);
                        let limit = args
                            .get("limit")
                            .and_then(Value::as_u64)
                            .unwrap_or(20)
                            .clamp(1, 200) as usize;
                        let opt_str = |k: &str| {
                            args.get(k)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        };
                        let filter = ReportFilter {
                            page: opt_str("page"),
                            referrer: opt_str("referrer"),
                            country: opt_str("country"),
                            region: opt_str("region"),
                            city: opt_str("city"),
                            browser: opt_str("browser"),
                            os: opt_str("os"),
                            device: opt_str("device"),
                            utm_source: opt_str("utm_source"),
                            utm_campaign: opt_str("utm_campaign"),
                            verified_only: args
                                .get("verified_only")
                                .and_then(Value::as_bool)
                                .unwrap_or(false),
                        };
                        let mut report = query_site_report_filtered(
                            &conn,
                            site,
                            to_ts - hours * 3600,
                            to_ts,
                            limit,
                            &filter,
                        )?;
                        if let Some(sc) = catalog.site_by_id(site)
                            && !sc.goals.is_empty()
                        {
                            report.goals = query_goals(
                                &conn,
                                site,
                                &sc.goals,
                                report.overview.from_ts,
                                report.overview.to_ts,
                                &filter,
                                report.overview.unique_visitors,
                            )?;
                        }
                        let toml_funnels = toml_funnels(&state, site);
                        let db_funnels =
                            derecho_core::storage::query::query_site_funnels_config(&conn, site)?;
                        let funnel_configs = merge_funnel_configs(&toml_funnels, db_funnels);
                        if !funnel_configs.is_empty() {
                            report.funnels = derecho_core::storage::query::query_funnels(
                                &conn,
                                site,
                                &funnel_configs,
                                report.overview.from_ts,
                                report.overview.to_ts,
                                &filter,
                            )?;
                        }
                        Ok(serde_json::to_value(report)?)
                    }
                    "get_recent_hits" => {
                        let site = args
                            .get("site")
                            .and_then(Value::as_str)
                            .unwrap_or(&default_site);
                        let limit = args
                            .get("limit")
                            .and_then(Value::as_u64)
                            .unwrap_or(50)
                            .clamp(1, 500) as usize;
                        let kind = match args.get("kind").and_then(Value::as_str) {
                            Some("all") => None,
                            Some("bots") => Some("bots"),
                            Some("bot") => Some("bot"),
                            Some("ai_crawler") => Some("ai_crawler"),
                            _ => Some("human"),
                        };
                        let recent = query_recent_events_filtered(&conn, site, kind, limit)?;
                        Ok(serde_json::to_value(recent)?)
                    }
                    "get_agents" => {
                        let agents = query_agents(&conn)?;
                        Ok(serde_json::to_value(agents)?)
                    }
                    _ => unreachable!(),
                }
            })
            .await;

            match res {
                Ok(Ok(val)) => rpc_ok(
                    id,
                    json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                        }]
                    }),
                ),
                Ok(Err(e)) => rpc_err(id, -32603, e.to_string()),
                Err(e) => rpc_err(id, -32603, e.to_string()),
            }
        }
        other => rpc_err(id, -32601, format!("method not found: {other}")),
    }
}
