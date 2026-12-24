import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  AI_CRAWLERS,
  EDGE_VERSION,
  KNOWN_BOTS,
  AI_REFERRAL_DOMAINS,
  canonicalizeIp,
  classifyRequest,
  computeVisitorHash,
  createEdgeBridge,
  extractUaProducts,
  normalizePath,
  parseUtms,
  utcDay,
} from "../src/core.js";
import { createCloudflareWorkerHandler } from "../src/cloudflare-worker.js";
import { createCloudflarePagesMiddleware } from "../src/cloudflare-pages.js";
import { createVercelMiddleware } from "../src/vercel.js";
import { createNetlifyEdgeHandler } from "../src/netlify.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const classifyRsPath = path.resolve(__dirname, "../../../crates/derecho-core/src/classify.rs");
const classifyRs = fs.readFileSync(classifyRsPath, "utf8");
const catalogJsonPath = path.resolve(__dirname, "../../../crates/derecho-core/data/agent_catalog.json");
const catalog = JSON.parse(fs.readFileSync(catalogJsonPath, "utf8"));

function parseRustPairs(src, constName) {
  const re = new RegExp(`const ${constName}:[^=]+=\\s*&\\[([\\s\\S]*?)\\];`);
  const m = src.match(re);
  assert.ok(m, `Could not find ${constName} in classify.rs`);
  const pairs = [];
  for (const row of m[1].matchAll(/\("([^"]+)",\s*"([^"]+)"\)/g)) {
    pairs.push([row[1], row[2]]);
  }
  return pairs;
}

function catalogPairs(isAi) {
  const pairs = [];
  for (const agent of catalog.agents) {
    const entryIsAi =
      agent.ai !== undefined
        ? agent.ai
        : agent.role === "assistant" || agent.role === "search" || agent.role === "crawler";
    if (entryIsAi !== isAi) continue;
    for (const tok of agent.ua_tokens || []) {
      pairs.push([tok.toLowerCase(), agent.name]);
    }
  }
  return pairs;
}

// 1. Exact classifier table parity against derecho-core agent catalog & classify.rs
const edgePkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));
assert.equal(EDGE_VERSION, edgePkg.version, "EDGE_VERSION drifted from packages/edge/package.json");
assert.deepEqual(AI_CRAWLERS, catalogPairs(true), "AI_CRAWLERS drifted from derecho-core agent_catalog.json");
assert.deepEqual(KNOWN_BOTS, catalogPairs(false), "KNOWN_BOTS drifted from derecho-core agent_catalog.json");
assert.deepEqual(
  AI_REFERRAL_DOMAINS,
  parseRustPairs(classifyRs, "AI_REFERRAL_DOMAINS"),
  "AI_REFERRAL_DOMAINS drifted from derecho-core"
);

// 2. Bit-for-bit visitor_hash parity
const saltHex = "d7254279b1e6ac64c1b9f13fefdbfbdffbf864c2d1fa92f8b618cf00f199692f";
const saltBytes = Uint8Array.from(Buffer.from(saltHex, "hex"));
const expectedHash = crypto
  .createHash("sha256")
  .update(saltBytes)
  .update(Buffer.from([0]))
  .update("mysite")
  .update(Buffer.from([0]))
  .update("198.51.100.7")
  .update(Buffer.from([0]))
  .update("Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0")
  .digest("hex")
  .slice(0, 32);

assert.equal(
  await computeVisitorHash(saltBytes, "mysite", "198.51.100.7", "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0"),
  expectedHash
);
assert.equal(
  await computeVisitorHash(saltBytes, "mysite", "::ffff:198.51.100.7", "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0"),
  expectedHash
);

// 2b. extractUaProducts parity (no versions, comments, URLs, or identifiers)
assert.deepEqual(
  extractUaProducts(
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36 ExampleAgent/1.0 (u:0123456789abcdef)"
  ),
  ["Mozilla", "AppleWebKit", "Chrome", "Safari", "ExampleAgent"]
);
assert.deepEqual(
  extractUaProducts(
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.4; +https://openai.com/gptbot)"
  ),
  ["Mozilla", "AppleWebKit", "GPTBot"]
);

// 2c. Malformed/quoted and prefix-injected browser UAs classify as bots
assert.deepEqual(
  classifyRequest(
    '"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"'
  ),
  { traffic_kind: "bot", bot_name: "UnknownClient" }
);
assert.deepEqual(
  classifyRequest(
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36"'
  ),
  { traffic_kind: "bot", bot_name: "UnknownClient" }
);
assert.deepEqual(
  classifyRequest(
    "visionheight.com/scan Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/126.0.0.0 Safari/537.36"
  ),
  { traffic_kind: "bot", bot_name: "visionheight.com/scan" }
);
assert.equal(
  classifyRequest(
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"
  ).traffic_kind,
  "human"
);
assert.equal(
  classifyRequest("Opera/9.80 (Windows NT 6.1; WOW64) Presto/2.12.388 Version/12.18").traffic_kind,
  "human"
);

// 2d. d.js parity & navigator.webdriver suppression
const dJsPath = path.resolve(__dirname, "../../../crates/derecho/assets/d.js");
const dJsSource = fs.readFileSync(dJsPath, "utf8").trim();
const edgeCoreSrc = fs.readFileSync(path.resolve(__dirname, "../src/core.js"), "utf8");
const fallbackMatch = edgeCoreSrc.match(/const FALLBACK_D_JS =\s*'((?:\\'|[^'])*)';/);
assert.ok(fallbackMatch, "Could not find FALLBACK_D_JS in packages/edge/src/core.js");
const fallbackDJs = fallbackMatch[1].replace(/\\\\/g, "\\").replace(/\\'/g, "'");
assert.equal(fallbackDJs, dJsSource, "FALLBACK_D_JS drifted from crates/derecho/assets/d.js");

function runBeaconScript(webdriver) {
  const calls = [];
  const win = {};
  const sandbox = {
    window: win,
    document: {
      currentScript: { dataset: { site: "mysite" }, src: "https://example.com/_d.js" },
      referrer: "https://chatgpt.com/",
      documentElement: { scrollHeight: 1000 },
      addEventListener() {},
    },
    location: { hostname: "example.com", pathname: "/pricing", search: "", href: "https://example.com/pricing" },
    history: {},
    screen: { width: 1440, height: 900 },
    navigator: { webdriver },
    localStorage: { getItem: () => null },
    addEventListener() {},
    fetch: (url, init) => {
      calls.push({ url, body: JSON.parse(init.body) });
      return Promise.resolve({ ok: true });
    },
  };
  vm.runInNewContext(dJsSource, sandbox);
  return { calls, derecho: win.derecho };
}

const automated = runBeaconScript(true);
assert.equal(automated.calls.length, 0, "d.js must not beacon when navigator.webdriver is true");
assert.equal(typeof automated.derecho, "function", "window.derecho must remain a callable no-op");
automated.derecho("signup");
assert.equal(automated.calls.length, 0, "window.derecho custom events must stay no-op under webdriver");

const human = runBeaconScript(false);
assert.equal(human.calls.length, 1, "d.js must beacon for normal browsers");
assert.equal(human.calls[0].url, "https://example.com/_d");
assert.deepEqual(human.calls[0].body, {
  s: "mysite",
  p: "/pricing",
  r: "https://chatgpt.com/",
  w: "1440x900",
});

// 3. Test all 4 adapters (Cloudflare Worker, Cloudflare Pages, Vercel, Netlify)
const shipped = [];
globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (u.includes("/ingest/v1/salt")) {
    return new Response(
      JSON.stringify({ site_id: "mysite", day: utcDay(Date.now()/1000), salt_hex: saltHex, expires_at: 9999999999 }),
      { status: 200 }
    );
  }
  if (u.includes("/ingest/v1/batch")) {
    shipped.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ accepted: 1, dropped: 0 }), { status: 200 });
  }
  if (u.endsWith("/d.js")) return new Response("/* d.js */", { status: 200 });
  throw new Error("unexpected fetch: " + u);
};

const waits = [];
const waitUntil = (p) => waits.push(p);

// 3a. Cloudflare Worker: origin/site pinning + hybrid hash parity
const cfWorker = createCloudflareWorkerHandler({ selfHosts: ["example.com"] });
const cfEnv = {
  DERECHO_HUB_URL: "https://in.derecho.dev",
  DERECHO_AGENT_TOKEN: "tok",
  DERECHO_SITE_ID: "mysite",
  ASSETS: { fetch: async () => new Response("<html>ok</html>", { status: 200 }) },
};
const forged = await cfWorker.fetch(
  new Request("https://example.com/_d", {
    method: "POST",
    headers: { Origin: "https://example.com" },
    body: JSON.stringify({ s: "foreign-site", p: "/" }),
  }),
  cfEnv,
  { waitUntil }
);
assert.equal(forged.status, 403);

const foreignOrigin = await cfWorker.fetch(
  new Request("https://example.com/_d", {
    method: "POST",
    headers: { Origin: "https://evil.test" },
    body: JSON.stringify({ s: "mysite", p: "/" }),
  }),
  cfEnv,
  { waitUntil }
);
assert.equal(foreignOrigin.status, 403);

const cfPageReq = new Request("https://example.com/pricing", {
  headers: {
    "CF-Connecting-IP": "198.51.100.7",
    "User-Agent": "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0",
    Referer: "https://chatgpt.com/",
  },
});
cfPageReq.cf = { country: "US", regionCode: "TX", city: "Tyler", asn: 7018 };
await cfWorker.fetch(cfPageReq, cfEnv, { waitUntil });

const cfBeaconReq = new Request("https://example.com/_d", {
  method: "POST",
  headers: {
    Origin: "https://example.com",
    "CF-Connecting-IP": "198.51.100.7",
    "User-Agent": "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0",
  },
  body: JSON.stringify({ s: "mysite", p: "/pricing", r: "https://chatgpt.com/", w: "1440x900" }),
});
cfBeaconReq.cf = { country: "US", regionCode: "TX", city: "Tyler", asn: 7018 };
const cfBeaconRes = await cfWorker.fetch(cfBeaconReq, cfEnv, { waitUntil });
assert.equal(cfBeaconRes.status, 202);

// 3b. Cloudflare Pages
const cfPages = createCloudflarePagesMiddleware({ selfHosts: ["example.com"] });
await cfPages({
  request: new Request("https://example.com/llms.txt", {
    headers: { "CF-Connecting-IP": "20.171.207.1", "User-Agent": "GPTBot/1.2" },
  }),
  env: cfEnv,
  next: async () => new Response("llms", { status: 200 }),
  waitUntil,
});

// 3c. Vercel Edge Middleware
const vercelMw = createVercelMiddleware({
  hubUrl: "https://in.derecho.dev",
  token: "tok",
  siteId: "mysite",
  selfHosts: ["example.com"],
});
const vRes = await vercelMw(
  new Request("https://example.com/docs", {
    headers: {
      "x-forwarded-for": "198.51.100.7, 10.0.0.1",
      "x-vercel-ip-country": "US",
      "x-vercel-ip-city": "San%20Francisco",
      "User-Agent": "Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0",
    },
  }),
  { waitUntil }
);
assert.equal(vRes.headers.get("x-middleware-next"), "1");

// 3d. Netlify Edge Functions
const netlifyFn = createNetlifyEdgeHandler({
  hubUrl: "https://in.derecho.dev",
  token: "tok",
  siteId: "mysite",
  selfHosts: ["example.com"],
});
await netlifyFn(
  new Request("https://example.com/about", {
    headers: { "User-Agent": "ClaudeBot/1.0" },
  }),
  {
    ip: "160.79.104.10",
    geo: { country: { code: "US" }, subdivision: { code: "CA" }, city: "San Francisco" },
    next: async () => new Response("about", { status: 200 }),
    waitUntil,
  }
);

await Promise.all(waits);
assert.equal(shipped.length, 5, `expected 5 shipped batches, got ${shipped.length}`);
assert.equal(shipped[0].events[0].visitor_hash, shipped[1].events[0].visitor_hash, "CF hybrid hash parity");
assert.equal(shipped[0].agent_id, "cf-worker:mysite");
assert.equal(shipped[2].events[0].bot_name, "GPTBot");
assert.equal(shipped[3].agent_id, "vercel-edge:mysite");
assert.equal(shipped[3].events[0].city, "San Francisco");
assert.equal(shipped[4].agent_id, "netlify-edge:mysite");
assert.equal(shipped[4].events[0].bot_name, "ClaudeBot");

// 4. Shared normalization parity with Rust derecho-core (#7, #8)
assert.equal(normalizePath("/pricing/"), "/pricing");
assert.equal(normalizePath("/"), "/");
assert.equal(normalizePath("/index.html"), "/index.html");
assert.equal(normalizePath("/docs/index.html"), "/docs/index.html");
assert.equal(parseUtms("?utm_campaign=hello%20world&utm_source=NewsLetter").utm_campaign, "hello%20world");
assert.equal(canonicalizeIp("2001:0db8:0000:0000:0000:0000:0000:0001"), "2001:db8::1");
assert.equal(canonicalizeIp("2001:DB8::1"), "2001:db8::1");
assert.equal(canonicalizeIp("::ffff:192.0.2.128"), "192.0.2.128");
const saltTest = new Uint8Array(32).fill(7);
assert.equal(
  await computeVisitorHash(saltTest, "s", "2001:0db8:0000:0000:0000:0000:0000:0001", "UA"),
  await computeVisitorHash(saltTest, "s", "2001:db8::1", "UA"),
  "expanded and compressed IPv6 must produce identical visitor_hash"
);

// Referrer www. stripping parity & delivery retry/error telemetry (#8)
const refWaits = [];
const prevFetch = globalThis.fetch;
const refShipped = [];
let failAttempts = 0;
const retryBatchIds = [];
const deliveryErrors = [];
globalThis.fetch = async (url, init) => {
  if (String(url).includes("/ingest/v1/salt")) {
    return new Response(JSON.stringify({ day: utcDay(Date.now()/1000), salt_hex: "07".repeat(32) }), { status: 200 });
  }
  const body = JSON.parse(init.body);
  if (body.events[0].path === "/retry-test") {
    retryBatchIds.push(body.batch_id);
    failAttempts++;
    if (failAttempts <= 2) return new Response("rate limited", { status: 429 });
  }
  if (body.events[0].path === "/hard-fail") {
    return new Response("payment required", { status: 402 });
  }
  refShipped.push(body);
  return new Response(JSON.stringify({ accepted: 1, dropped: 0 }), { status: 200 });
};
const bridge = createEdgeBridge({
  hubUrl: "https://in.derecho.dev",
  token: "tok",
  siteId: "mysite",
  selfHosts: ["example.com"],
  retryBaseMs: 0,
  maxRetries: 2,
  onDeliveryError: (err) => deliveryErrors.push(err),
});
await bridge.handleBeaconPost(
  new Request("https://example.com/_d", {
    method: "POST",
    headers: { Origin: "https://example.com", "CF-Connecting-IP": "198.51.100.1", "User-Agent": "Chrome/131.0" },
    body: JSON.stringify({ s: "mysite", p: "/pricing/?utm_campaign=hello%20world", r: "https://t.co/abc" }),
  }),
  { waitUntil: (p) => refWaits.push(p) }
);
await bridge.handleBeaconPost(
  new Request("https://example.com/_d", {
    method: "POST",
    headers: { Origin: "https://example.com", "CF-Connecting-IP": "198.51.100.1", "User-Agent": "Chrome/131.0" },
    body: JSON.stringify({ s: "mysite", p: "/retry-test" }),
  }),
  { waitUntil: (p) => refWaits.push(p) }
);
await bridge.handleBeaconPost(
  new Request("https://example.com/_d", {
    method: "POST",
    headers: { Origin: "https://example.com", "CF-Connecting-IP": "198.51.100.1", "User-Agent": "Chrome/131.0" },
    body: JSON.stringify({ s: "mysite", p: "/hard-fail" }),
  }),
  { waitUntil: (p) => refWaits.push(p) }
);
await Promise.all(refWaits);
globalThis.fetch = prevFetch;

assert.equal(refShipped[0].events[0].path, "/pricing");
assert.equal(refShipped[0].events[0].utm_campaign, "hello%20world");
assert.equal(refShipped[0].events[0].referrer_host, "x.com");
assert.equal(failAttempts, 3, "429 should retry up to 2 times and succeed on 3rd attempt");
assert.equal(retryBatchIds.length, 3);
assert.ok(Number.isSafeInteger(retryBatchIds[0]) && retryBatchIds[0] > 0, "stable positive batch_id assigned");
assert.equal(retryBatchIds[0], retryBatchIds[1], "retry 1 reuses identical batch_id");
assert.equal(retryBatchIds[1], retryBatchIds[2], "retry 2 reuses identical batch_id");
assert.equal(refShipped.length, 2, "normal + retried event delivered; 402 hard-fail not delivered");
assert.equal(deliveryErrors.length, 1, "402 non-retryable failure reported to onDeliveryError");
assert.equal(deliveryErrors[0].status, 402);

// A cold cache must retry the prerequisite salt request before shipping.
for (const status of [429, 503, 403, 200]) {
  let attempts = 0;
  let delivered = 0;
  const errors = [];
  const cold = createEdgeBridge({
    hubUrl: "https://hub.example", siteId: "cold-" + status, token: "test", retryBaseMs: 0,
    onDeliveryError: info => errors.push(info),
  });
  globalThis.fetch = async url => {
    if (url.includes("/salt?")) {
      if (++attempts === 1) {
        if (status === 200) return Response.json({day: 19990101, salt_hex: "07".repeat(32)});
        return new Response(null, { status });
      }
      return Response.json({ day: utcDay(Date.now()/1000), salt_hex: "07".repeat(32) });
    }
    delivered++;
    return Response.json({ accepted: 1 });
  };
  const jobs = [];
  cold.trackEdgeResponse(new Request("https://example.com/"), new Response("ok"), {
    ip: "192.0.2.1", waitUntil: job => jobs.push(job),
  });
  await Promise.all(jobs);
  globalThis.fetch = prevFetch;
  assert.equal(attempts, status === 403 ? 1 : 2);
  assert.equal(delivered, status === 403 ? 0 : 1);
  assert.deepEqual(errors.map(e => [e.stage, e.status, e.attempts]), status === 403 ? [["salt",403,1]] : []);
}

// Optional metadata and delivery failures cannot change the origin response.
for (const platform of ["worker", "pages", "vercel", "netlify"]) {
  const failures = [];
  const jobs = [];
  const response = new Response("origin", {status: 201});
  const next = async () => response;
  const request = new Request("https://example.com/docs", {
    headers: { "x-vercel-ip-city": "100%", "x-real-ip": "192.0.2.1", "CF-Connecting-IP": "192.0.2.1" },
  });
  const ctx = {request, next, ip: "192.0.2.1", waitUntil: job => jobs.push(job)};
  const options = {
    next, hubUrl: "https://test.invalid", token: "test", siteId: platform,
    maxRetries: 0, retryBaseMs: 0, onDeliveryError: async e => { failures.push(e); throw new Error("telemetry unavailable"); },
  };
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response(null, {status: 503});
  };
  try {
    const result = await ({
      worker: () => createCloudflareWorkerHandler(options).fetch(request, {ASSETS: {fetch: next}}, ctx),
      pages: () => createCloudflarePagesMiddleware(options)(ctx),
      vercel: () => createVercelMiddleware(options)(request, ctx),
      netlify: () => createNetlifyEdgeHandler(options)(request, ctx),
    })[platform]();
    assert.equal(result, response);
    await Promise.all(jobs);
    assert.equal(calls, 1, platform);
    assert.equal(failures[0].status, 503, platform);
  } finally {
    globalThis.fetch = prevFetch;
  }
}

console.log(
  `ALL @derecho/edge PARITY TESTS PASSED (${AI_CRAWLERS.length} AI crawlers, ${KNOWN_BOTS.length} bots, ${AI_REFERRAL_DOMAINS.length} AI referrals, 4 platform adapters, normalization & retry verified).`
);
