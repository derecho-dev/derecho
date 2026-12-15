// Run from either checkout. The Cloud CI job already checks out core.
import { readFileSync } from "node:fs";

const [target, sourcePath, htmlPath] = process.argv.slice(2);
if (!["cloud", "self-hosted"].includes(target) || !htmlPath) {
  throw new Error("Usage: check-mcp-docs.mjs cloud|self-hosted handler.rs mcp-tools.html");
}
const source = readFileSync(sourcePath, "utf8").split('"tools/list" =>')[1]?.split('"tools/call" =>')[0];
if (!source) throw new Error("Missing tools/list handler");
const tools = [...source.matchAll(/"name"\s*:\s*"([a-z_0-9]+)"/g)].map(m => m[1]);
if (!tools.length) throw new Error("No MCP tools discovered");
const rows = [...readFileSync(htmlPath, "utf8").matchAll(/<tr>\s*<td>\s*<code[^>]*>([a-z_0-9]+)<\/code>(.*?)<\/td>/gs)];
const excluded = target === "cloud" ? "is-self-hosted" : "is-cloud";
const documented = new Set(rows.filter(m => !m[2].includes(excluded)).map(m => m[1]));
const missing = tools.filter(tool => !documented.has(tool));
if (missing.length) throw new Error("Undocumented " + target + " tools: " + missing.join(", "));
console.log("Verified", tools.length, target, "MCP tools.");
