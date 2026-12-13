import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { createCloudflareWorkerHandler } from "../src/cloudflare-worker.js";
import { createVercelMiddleware } from "../src/vercel.js";
import { createNetlifyEdgeHandler } from "../src/netlify.js";
import { utcDay } from "../src/core.js";

// Exercise the deployed copies when the sibling repos are available. The
// marketing site's generated Markdown bundle is unrelated to telemetry.
const handlers = new Map([["edge", createCloudflareWorkerHandler()]]);
const worker = new URL("../../../../derecho.dev/worker/index.js", import.meta.url);
const vendor = new URL("../../../../volundr.co/vendor/derecho/core.mjs", import.meta.url);
if (existsSync(worker)) {
  const src = readFileSync(worker, "utf8").replace(
    'import { DOCS_MD } from "./docs-md.generated.js";', "const DOCS_MD = {};"
  );
  handlers.set("derecho.dev", (await import("data:text/javascript;base64," + Buffer.from(src).toString("base64"))).default);
}
if (existsSync(vendor)) {
  const { createEdgeBridge } = await import(vendor);
  handlers.set("volundr.co", {
    async fetch(request, env, ctx) {
      const bridge = createEdgeBridge({
        hubUrl: env.DERECHO_HUB_URL, token: env.DERECHO_AGENT_TOKEN,
        siteId: env.DERECHO_SITE_ID, botIpMode: env.DERECHO_BOT_IP_MODE,
      });
      const meta = { ip: request.headers.get("CF-Connecting-IP"), waitUntil: ctx.waitUntil };
      if (request.method === "POST") return bridge.handleBeaconPost(request, meta);
      const res = await env.ASSETS.fetch(request);
      bridge.trackEdgeResponse(request, res, meta);
      return res;
    },
  });
}

let now = 1800000000;
Date.now = () => now * 1000;
const ranges = ["192.0.2.128/25", "2001:db8:1:2:8000::/65", "203.0.113.5/32", "2001:db8::1/128"];
const payload = (values = ranges, ts = now, strict = ["GPTBot"]) => ({
  ranges: { GPTBot: values }, fetched_at: { GPTBot: ts }, strict,
});
let feed, calls, batches, observations;
console.info = (...args) => observations.push(args);
globalThis.fetch = async (url, init) => {
  if (url.endsWith("/bot-ips")) {
    calls.push({ url, init });
    return typeof feed === "function" ? feed() : Response.json(feed);
  }
  if (url.includes("/salt?")) return Response.json({ day: utcDay(now), salt_hex: "ab".repeat(32) });
  batches.push(JSON.parse(init.body));
  return new Response(null, { status: 202 });
};

let sequence = 0;
function reset(data = payload()) {
  feed = data;
  calls = [];
  batches = [];
  observations = [];
  return "https://hub-" + (++sequence) + ".invalid";
}

for (const [name, handler] of handlers) {
  let hub = reset();
  async function visit(ip, expected, { ua = "GPTBot/1.2", mode = "on", beacon = false, bot = "GPTBot" } = {}) {
    const headers = {
      "User-Agent": ua, Origin: "https://derecho.dev",
      "X-Forwarded-For": "192.0.2.199", "X-Real-IP": "192.0.2.199",
    };
    if (ip) headers["CF-Connecting-IP"] = ip;
    const request = new Request("https://derecho.dev/" + (beacon ? "_d" : "pricing"), {
      headers, ...(beacon && { method: "POST", body: JSON.stringify({ p: "/pricing", bot_name: "GPTBot", address_check: "in_range" }) }),
    });
    const pending = [];
    const asset = new Response("asset");
    const response = await handler.fetch(request, {
      DERECHO_HUB_URL: hub, DERECHO_AGENT_TOKEN: "test", DERECHO_SITE_ID: "test",
      DERECHO_BOT_IP_MODE: mode, ASSETS: { fetch: async () => asset },
    }, { waitUntil: p => pending.push(p) });
    if (beacon) assert.equal(response.status, 202);
    else assert.equal(response, asset);
    await Promise.all(pending);
    const batch = batches.pop();
    assert.ok(batch, name + " must still ship");
    if (ip) assert.ok(!JSON.stringify(batch).includes(ip), name + " leaked an IP");
    const [event] = batch.events;
    assert.equal(event.address_check, expected, [name, ua, ip, expected].join(" "));
    assert.equal(event.bot_name, bot ?? undefined);
    assert.ok(!("basis" in event));
  }

  for (const ip of ["", "192.0.2.129, 10.0.0.1", "192.0.2.256", "192.0.2.01", "1::2::3",
    "1:2:3:4:5:6:7:8::", "::ffff:192.0.2.001", "[2001:db8::1]", "fe80::1%lo"]) {
    await visit(ip, undefined);
  }
  await visit("192.0.2.129", undefined, { mode: "off" });
  await visit("192.0.2.129", undefined, { ua: "FakeGPTBot/1.0" });
  await visit("192.0.2.129", undefined, { ua: "Mozilla/5.0 Chrome/132.0", bot: null, beacon: true });
  assert.equal(calls.length, 0);
  await visit("192.0.2.128", "in_range", { ua: "Mozilla/5.0 (compatible; gPtBoT/1.1; +https://example.com)" });
  await visit("192.0.2.127", "out_of_range", { ua: "Mozilla/5.0 (compatible; GPTBot)" });
  await visit("192.0.2.255", "in_range");
  await visit("192.0.2.127", "out_of_range");
  await visit("::ffff:192.0.2.128", "in_range", { beacon: true });
  await visit("0:0:0:0:0:FFFF:c000:027f", "out_of_range");
  await visit("::ffff:c000:0280", "in_range");
  await visit("2001:DB8:1:2:8000::", "in_range");
  await visit("2001:db8:1:2:ffff:ffff:ffff:ffff", "in_range");
  await visit("2001:db8:1:2:7fff:ffff:ffff:ffff", "out_of_range");
  await visit("2001:db8::1", "in_range");
  await visit("2001:db8::2", "out_of_range");
  await visit("203.0.113.5", "in_range");
  await visit("203.0.113.4", "out_of_range", { beacon: true });
  await visit("203.0.113.4", undefined, { mode: "observe" });
  assert.deepEqual(observations, [["[derecho-edge] bot IP", { bot_name: "GPTBot", address_check: "out_of_range" }]]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, hub + "/ingest/v1/bot-ips");
  assert.equal(calls[0].init.method, "GET");
  assert.equal(calls[0].init.redirect, "error");
  assert.deepEqual(calls[0].init.headers, { Authorization: "Bearer test" });

  hub = reset(payload(ranges, now - 86399));
  await visit("192.0.2.1", "out_of_range");
  now++;
  await visit("192.0.2.1", undefined);
  assert.equal(calls.length, 1);
  now += 300;
  feed = payload(["192.0.2.0/25"]);
  await visit("192.0.2.129", "out_of_range");
  assert.equal(calls.length, 2);

  hub = reset({ ranges: { GoogleOther: ranges }, fetched_at: { GoogleOther: now }, strict: [] });
  const google = { ua: "Mozilla/5.0 (compatible; GoogleOther)", bot: "GoogleOther" };
  await visit("192.0.2.129", "in_range", google);
  await visit("192.0.2.127", "no_range", google);
  await visit("192.0.2.127", undefined);
  for (const invalid of [
    payload([]), payload(["0.0.0.0/0"]), payload([...ranges, "invalid"]), payload(["2001:db8::/129"]),
    payload(ranges, now + 1), payload(ranges, now - 86400), payload(ranges, String(now)),
    { ...payload(), fetched_at: {}, updated_ts: now }, { ...payload(), strict: "GPTBot" },
    payload(Array(8193).fill("192.0.2.0/24")), payload(ranges, now, ["GPTBot", null]),
    () => Response.json(payload(), { status: 206 }),
    () => new Response(null, { status: 503 }), () => new Response("{"),
    () => new Response(JSON.stringify(payload()) + " ".repeat(1024 * 1024)),
    () => { throw Error("offline"); },
  ]) {
    hub = reset(invalid);
    await visit("192.0.2.1", undefined);
    await visit("192.0.2.129", undefined);
    assert.equal(calls.length, 1);
  }
  console.log(name + " bot IP checks passed");
}

// Slow checks run after the asset returns. Concurrent hits share one
// bounded fetch and still ship when even a non-cooperative fetch stalls.
{
  const hub = reset(() => new Promise(() => {}));
  const tasks = [];
  const asset = new Response("asset");
  const handler = handlers.get("edge");
  for (let i = 0; i < 3; i++) {
    const request = new Request("https://example.com/", {
      headers: { "User-Agent": "GPTBot/1.0", "CF-Connecting-IP": "192.0.2.129" },
    });
    assert.equal(await handler.fetch(request, {
      DERECHO_HUB_URL: hub, DERECHO_AGENT_TOKEN: "test", ASSETS: { fetch: () => asset },
    }, { waitUntil: job => tasks.push(job) }), asset);
    assert.equal(batches.length, 0);
  }
  await Promise.all(tasks);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.signal.aborted, true);
  assert.equal(batches.length, 3);
  assert.ok(batches.every(batch => !("address_check" in batch.events[0])));
}

// Forwarded headers from an arbitrary proxy are never acceptable evidence.
for (const platform of ["vercel", "netlify"]) {
  const options = { hubUrl: reset(), token: "test" };
  const jobs = [];
  const req = new Request("https://example.com/", { headers: {
    "User-Agent": "GPTBot/1.0", "x-forwarded-for": "192.0.2.129",
    "x-real-ip": "192.0.2.129", "x-nf-client-connection-ip": "192.0.2.129",
  } });
  const ctx = { next: () => new Response("ok"), waitUntil: job => jobs.push(job) };
  await (platform === "vercel" ? createVercelMiddleware : createNetlifyEdgeHandler)(options)(req, ctx);
  await Promise.all(jobs);
  assert.equal(calls.length, 0);
  assert.equal(batches.pop().events[0].address_check, undefined);
}
