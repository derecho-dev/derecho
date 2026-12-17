// Run from either checkout. The Cloud CI job already checks out core.
import { readFileSync } from "node:fs";

// With no arguments, check OSS against the local sibling checkout.
const args = process.argv.slice(2);
const [target, sourcePath, htmlPath] = args.length ? args : [
  "self-hosted",
  new URL("../crates/derecho/src/server/mcp.rs", import.meta.url),
  new URL("../../derecho.dev/docs/mcp-tools.html", import.meta.url),
];
if (!["cloud", "self-hosted"].includes(target) || !htmlPath) {
  throw new Error("Usage: check-mcp-docs.mjs cloud|self-hosted handler.rs mcp-tools.html");
}
const source = readFileSync(sourcePath, "utf8").split('"tools/list" =>')[1]?.split('"tools/call" =>')[0];
if (!source) throw new Error("Missing tools/list handler");
const tools = [...source.matchAll(/"name"\s*:\s*"([a-z_0-9]+)"/g)].map(m => m[1]);
if (!tools.length) throw new Error("No MCP tools discovered");
if (new Set(tools).size !== tools.length) throw new Error("Duplicate MCP tool name");
const html = readFileSync(htmlPath, "utf8");
const rows = [...html.matchAll(/<tr>\s*<td>\s*<code[^>]*>([a-z_0-9]+)<\/code>(.*?)<\/td>/gs)];
const excluded = target === "cloud" ? "is-self-hosted" : "is-cloud";
const documented = new Set(rows.filter(m => !m[2].includes(excluded)).map(m => m[1]));
const missing = tools.filter(tool => !documented.has(tool));
if (missing.length) throw new Error("Undocumented " + target + " tools: " + missing.join(", "));
const stale = [...documented].filter(tool => !tools.includes(tool));
if (stale.length) throw new Error("Unknown " + target + " tools in docs: " + stale.join(", "));
const count = html.match(/Self-hosted has (\d+)\./);
if (target === "self-hosted" && !count) {
  throw new Error("Missing self-hosted tool count in the MCP reference");
}
if (target === "self-hosted" && Number(count[1]) !== tools.length) {
  throw new Error("Stale self-hosted tool count: " + count[1]);
}
console.log("Verified", tools.length, target, "MCP tools.");
