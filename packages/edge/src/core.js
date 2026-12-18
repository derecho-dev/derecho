/**
 * @derecho/edge — Zero-dependency Web-Standards edge telemetry core.
 *
 * Parity source of truth:
 * - Visitor hash: crates/derecho-core/src/hash.rs (compute_visitor_hash)
 * - Classifier:   crates/derecho-core/src/classify.rs (AI_CRAWLERS, KNOWN_BOTS, AI_REFERRAL_DOMAINS)
 */

export const EDGE_VERSION = "0.1.0";

const FALLBACK_D_JS =
  '(()=>{const d=document,l=location,h=history,s=d.currentScript,ds=s&&s.dataset||{},site=ds.site||"default",ep=ds.ep||(s&&s.src?s.src.replace(/\\.js([?#].*)?$/,""):"");window.derecho=()=>{};if(!ep||navigator.webdriver||/^(localhost|127\\.0\\.0\\.1|\\[::1\\])$/.test(l.hostname))return;try{if(localStorage.getItem("derecho_ignore")==="true")return}catch(_){}const ob="outbound"in ds,dl="downloads"in ds,sc="scroll"in ds;let last="",first=1,ms=0,ls=0;function send(ev,ovp){const p=ovp||(l.pathname+l.search);if(!ev&&p===last)return;if(!ev){flushScroll();last=p;ms=0;ls=0}const r=first?(d.referrer||""):"";if(!ev)first=0;const body=JSON.stringify({s:site,p,r,w:screen.width+"x"+screen.height,e:ev||undefined});fetch(ep,{method:"POST",body,headers:{"content-type":"text/plain"},keepalive:true,credentials:"omit"}).catch(()=>{})}function flushScroll(){const b=ms>=90?100:ms>=75?75:ms>=50?50:ms>=25?25:0;if(!sc||b<=ls||!last)return;ls=b;send("scroll:"+b,last)}const ps=h.pushState;if(ps){h.pushState=function(){ps.apply(this,arguments);send()}}addEventListener("popstate",()=>send());if(ob||dl){d.addEventListener("click",e=>{const a=e.target&&e.target.closest&&e.target.closest("a[href]");if(!a)return;try{const u=new URL(a.href,l.href);if(!/^https?:$/.test(u.protocol))return;const m=dl&&u.pathname.match(/\\.([a-z0-9]{2,5})$/i);if(dl&&(a.hasAttribute("download")||(m&&/^(pdf|zip|dmg|pkg|exe|msi|tar|gz|tgz|csv|xlsx?|docx?|pptx?|mp3|mp4|epub)$/i.test(m[1])))){send("download:"+(m?m[1].toLowerCase():"file"))}else if(ob&&u.hostname&&u.hostname!==l.hostname){send("outbound:"+u.hostname.replace(/^www\\./,""))}}catch(_){}},true)}if(sc){addEventListener("scroll",()=>{const sh=d.documentElement.scrollHeight;if(sh>innerHeight*1.15){const pct=Math.round(((scrollY+innerHeight)/sh)*100);if(pct>ms)ms=pct}},{passive:true});d.addEventListener("visibilitychange",()=>{if(d.visibilityState==="hidden")flushScroll()});addEventListener("pagehide",flushScroll)}window.derecho=send;send()})();';

export const STATIC_EXT_RE =
  /\.(?:css|js|mjs|map|svg|png|jpe?g|webp|gif|ico|avif|woff2?|ttf|eot|otf|mp4|webm|ogg|mp3|pdf|zip|gz|tar|wasm)$/i;

export const AI_CRAWLERS = [
  ["oai-searchbot", "OAI-SearchBot"],
  ["chatgpt-user", "ChatGPT-User"],
  ["gptbot", "GPTBot"],
  ["claude-searchbot", "Claude-SearchBot"],
  ["claude-user", "Claude-User"],
  ["claude-agent", "Claude-Agent"],
  ["claudebot", "ClaudeBot"],
  ["claude-web", "Claude-Web"],
  ["anthropic-ai", "anthropic-ai"],
  ["perplexity-user", "Perplexity-User"],
  ["perplexitybot", "PerplexityBot"],
  ["google-agent", "Google-Agent"],
  ["google-extended", "Google-Extended"],
  ["googleother", "GoogleOther"],
  ["applebot-extended", "Applebot-Extended"],
  ["meta-externalagent", "Meta-ExternalAgent"],
  ["meta-externalfetcher", "Meta-ExternalFetcher"],
  ["bytespider", "Bytespider"],
  ["ccbot", "CCBot"],
  ["amazonbot", "Amazonbot"],
  ["cohere-ai", "cohere-ai"],
  ["diffbot", "Diffbot"],
  ["youbot", "YouBot"],
  ["duckassistbot", "DuckAssistBot"],
  ["mistralai-user", "MistralAI-User"],
];

export const KNOWN_BOTS = [
  ["googlebot", "Googlebot"],
  ["bingbot", "Bingbot"],
  ["duckduckbot", "DuckDuckBot"],
  ["applebot", "Applebot"],
  ["yandexbot", "YandexBot"],
  ["baiduspider", "Baiduspider"],
  ["ahrefsbot", "AhrefsBot"],
  ["semrushbot", "SemrushBot"],
  ["mj12bot", "MJ12bot"],
  ["gatus/", "Gatus"],
  ["uptime-kuma", "Uptime-Kuma"],
  ["uptimerobot", "UptimeRobot"],
  ["betterstack", "BetterStack"],
  ["ohdear", "OhDear"],
  ["statuscake", "StatusCake"],
  ["checkly", "Checkly"],
  ["site24x7", "Site24x7"],
  ["datadog", "Datadog"],
  ["blackbox exporter", "BlackboxExporter"],
  ["kube-probe", "kube-probe"],
  ["hetrixtools", "HetrixTools"],
  ["freshping", "Freshping"],
  ["pingdom", "Pingdom"],
  ["facebookexternalhit", "FacebookBot"],
  ["twitterbot", "Twitterbot"],
  ["linkedinbot", "LinkedInBot"],
  ["slackbot", "Slackbot"],
  ["discordbot", "Discordbot"],
  ["whatsapp/", "WhatsApp"],
  ["telegrambot", "TelegramBot"],
  ["headlesschrome", "HeadlessChrome"],
  ["playwright", "Playwright"],
  ["puppeteer", "Puppeteer"],
  ["phantomjs", "PhantomJS"],
  ["selenium", "Selenium"],
  ["curl/", "curl"],
  ["wget/", "wget"],
  ["httpie/", "HTTPie"],
  ["python-requests", "python-requests"],
  ["python-urllib", "python-urllib"],
  ["aiohttp/", "aiohttp"],
  ["httpx/", "httpx"],
  ["scrapy/", "Scrapy"],
  ["go-http-client", "Go-http-client"],
  ["node-fetch", "node-fetch"],
  ["undici", "undici"],
  ["axios/", "axios"],
  ["okhttp/", "okhttp"],
  ["reqwest/", "reqwest"],
  ["guzzlehttp", "GuzzleHttp"],
  ["faraday", "Faraday"],
  ["libwww-perl", "libwww-perl"],
  ["java/", "Java"],
  ["zgrab", "ZGrab"],
  ["censys", "Censys"],
  ["shodan", "Shodan"],
  ["masscan", "Masscan"],
  ["nuclei", "Nuclei"],
  ["nmap", "Nmap"],
];

export const AI_REFERRAL_DOMAINS = [
  ["chatgpt.com", "ChatGPT"],
  ["chat.openai.com", "ChatGPT"],
  ["perplexity.ai", "Perplexity"],
  ["claude.ai", "Claude"],
  ["gemini.google.com", "Gemini"],
  ["copilot.microsoft.com", "Copilot"],
  ["grok.com", "Grok"],
  ["x.ai", "Grok"],
  ["you.com", "You.com"],
  ["kagi.com", "Kagi"],
  ["phind.com", "Phind"],
];

const AI_UTM_ALIASES = new Map([
  ["chatgpt", "ChatGPT"],
  ["openai", "ChatGPT"],
  ["perplexity", "Perplexity"],
  ["claude", "Claude"],
  ["anthropic", "Claude"],
  ["gemini", "Gemini"],
  ["copilot", "Copilot"],
  ["grok", "Grok"],
  ["kagi", "Kagi"],
  ["phind", "Phind"],
]);

const textEncoder = new TextEncoder();
const saltCache = new Map();

export function utcDay(tsSec) {
  const d = new Date(tsSec * 1000);
  return d.getUTCFullYear() * 10000 + (d.getUTCMonth() + 1) * 100 + d.getUTCDate();
}

function hexToBytes(hex) {
  const clean = (hex || "").trim();
  if (clean.length % 2 !== 0) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const b = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(b)) return null;
    out[i] = b;
  }
  return out;
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function ipv6Groups(s, strict) {
  const v4Match = s.match(/^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4Match) {
    if (strict && v4Match.slice(2).some(x => /^0\d/.test(x))) return null;
    const octets = [v4Match[2], v4Match[3], v4Match[4], v4Match[5]].map(Number);
    if (octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    s = `${v4Match[1]}${hi}:${lo}`;
  }

  const parts = s.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const missing = parts.length === 2 ? 8 - (left.length + right.length) : 0;
  if (parts.length === 1 && left.length !== 8) return null;
  if (parts.length === 2 && missing < (strict ? 1 : 0)) return null;

  const rawGroups = [...left, ...Array(missing).fill("0"), ...right];
  if (rawGroups.length !== 8) return null;
  const groups = [];
  for (const g of rawGroups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

function formatIpv6Rfc5952(ip) {
  let s = ip.toLowerCase();
  // Strip optional brackets or zone ID
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) s = s.slice(0, zoneIdx);

  const groups = ipv6Groups(s, false);
  if (!groups) return ip;

  // IPv4-mapped IPv6 (::ffff:a.b.c.d) -> canonical IPv4 string, matching Rust canonicalize_ip
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    return `${groups[6] >> 8}.${groups[6] & 0xff}.${groups[7] >> 8}.${groups[7] & 0xff}`;
  }

  // RFC 5952: compress the longest run of >= 2 consecutive zero groups (first wins ties)
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const head = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const tail = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${head}::${tail}`;
}

export function canonicalizeIp(ip) {
  const trimmed = (ip || "").trim();
  if (!trimmed) return "";
  if (trimmed.includes(":")) return formatIpv6Rfc5952(trimmed);
  return trimmed;
}

export async function computeVisitorHash(saltBytes, siteId, ip, userAgent) {
  const siteBytes = textEncoder.encode(siteId);
  const ipBytes = textEncoder.encode(canonicalizeIp(ip));
  const uaBytes = textEncoder.encode(userAgent || "");

  const buf = new Uint8Array(
    saltBytes.length + 1 + siteBytes.length + 1 + ipBytes.length + 1 + uaBytes.length
  );
  let o = 0;
  buf.set(saltBytes, o);
  o += saltBytes.length;
  buf[o++] = 0;
  buf.set(siteBytes, o);
  o += siteBytes.length;
  buf[o++] = 0;
  buf.set(ipBytes, o);
  o += ipBytes.length;
  buf[o++] = 0;
  buf.set(uaBytes, o);

  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
  return bytesToHex(digest.subarray(0, 16));
}

// Keep this block in sync with @derecho/edge. Only a platform-supplied
// address and a catalog UA product can provide evidence for a named bot.
const botIpCache = new Map();
const botProducts = new Map([...AI_CRAWLERS, ...KNOWN_BOTS].map(([token, name]) =>
  [name, token.replace(/\/$/, "")]));

function parseAddress(raw) {
  if (typeof raw !== "string" || raw.length > 45) return null;
  if (!raw.includes(":")) {
    const octets = raw.split(".");
    if (octets.length !== 4 || octets.some(x => !/^(0|[1-9]\d{0,2})$/.test(x) || Number(x) > 255)) return null;
    return { bits: 32, value: BigInt(octets.reduce((n, x) => n * 256 + Number(x), 0)) };
  }
  const groups = ipv6Groups(raw.toLowerCase(), true);
  if (!groups) return null;
  const value = groups.reduce((n, x) => (n << 16n) | BigInt(x), 0n);
  return { bits: 128, value };
}

function parsePrefix(raw) {
  if (typeof raw !== "string" || raw.length > 49) return null;
  const parts = raw.split("/");
  if (parts.length !== 2 || !/^[1-9]\d{0,2}$/.test(parts[1])) return null;
  const addr = parseAddress(parts[0]);
  if (!addr || Number(parts[1]) > addr.bits) return null;
  const shift = BigInt(addr.bits - Number(parts[1]));
  return { bits: addr.bits, shift, network: addr.value >> shift };
}

async function fetchBotIps(hubUrl, token, signal) {
  const res = await fetch(hubUrl.replace(/\/+$/, "") + "/ingest/v1/bot-ips", {
    method: "GET", headers: { Authorization: `Bearer ${token}` }, redirect: "error", signal,
  });
  // Bound decoded bytes even for compressed or chunked responses. Never
  // interpret a partial response or a truncated list as a complete feed.
  if (res.status !== 200 || !res.body) return null;
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let size = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 1024 * 1024) return null;
    text += decoder.decode(value, { stream: true });
  }
  const data = JSON.parse(text + decoder.decode());
  if (!data?.ranges || !data.fetched_at || !Array.isArray(data.strict) ||
      !data.strict.every(name => typeof name === "string")) return null;
  const strict = new Set(data.strict);
  const feeds = new Map();
  for (const name of botProducts.keys()) {
    const values = data.ranges[name];
    const fetched = data.fetched_at[name];
    if (!Number.isSafeInteger(fetched) || fetched <= 0 ||
        !Array.isArray(values) || !values.length || values.length > 8192) continue;
    feeds.set(name, { fetched, values, strict: strict.has(name) });
  }
  return feeds;
}

async function botIpFeeds(hubUrl, token) {
  const key = JSON.stringify([hubUrl, token]);
  const current = botIpCache.get(key);
  if (current && Date.now() < current.until) return current.pending;
  botIpCache.delete(key);
  if (botIpCache.size >= 4) botIpCache.delete(botIpCache.keys().next().value);
  // Share an in-flight request across bridges. Back off for a minute on
  // failure and refresh a populated table after five minutes.
  const entry = { until: Date.now() + 60000 };
  const controller = new AbortController();
  let timer;
  entry.pending = Promise.race([
    fetchBotIps(hubUrl, token, controller.signal),
    new Promise(resolve => { timer = setTimeout(() => resolve(null), 1500); }),
  ]).then(feeds => {
    if (feeds?.size) entry.until = Date.now() + 300000;
    return feeds;
  }).catch(() => null).finally(() => {
    clearTimeout(timer);
    controller.abort();
  });
  botIpCache.set(key, entry);
  return entry.pending;
}

// "on" sends evidence, "observe" only logs the name and result, "off"
// skips lookup. A missing check is distinct from an advisory miss.
async function checkBotIp(hubUrl, token, mode = "observe", name, ua, ip) {
  if (mode !== "on" && mode !== "observe") return;
  const product = botProducts.get(name);
  if (!product || !ua.toLowerCase().split(/[\s();,]+/).some(t => t.split("/", 1)[0] === product)) return;
  let addr = parseAddress(ip);
  if (!addr) return;
  // Rust IpAddr::to_canonical maps both dotted and hex ::ffff: addresses.
  if (addr.bits === 128 && (addr.value >> 32n) === 0xffffn) {
    addr = { bits: 32, value: addr.value & 0xffffffffn };
  }
  const feeds = await botIpFeeds(hubUrl, token).catch(() => null);
  const feed = feeds?.get(name);
  if (!feed) return;
  const age = Math.floor(Date.now() / 1000) - feed.fetched;
  if (age < 0 || age >= 86400) return;
  // Parse only the requested product. Reject the entire list if any CIDR
  // is invalid, even when an earlier prefix already matched.
  feed.nets ??= feed.values.map(parsePrefix);
  if (feed.nets.includes(null)) return;
  const match = feed.nets.some(net =>
    net.bits === addr.bits && (addr.value >> net.shift) === net.network);
  const verdict = match ? "in_range" : feed.strict ? "out_of_range" : "no_range";
  if (mode === "observe") {
    console.info("[derecho-edge] bot IP", { bot_name: name, address_check: verdict });
    return;
  }
  return verdict;
}

async function getDailySalt(hubUrl, token, siteId, day, { maxRetries = 2, retryBaseMs = 150, onDeliveryError } = {}) {
  const key = `${hubUrl}:${siteId}:${day}`;
  const cached = saltCache.get(key);
  if (cached) return cached;

  const url = `${hubUrl.replace(/\/+$/, "")}/ingest/v1/salt?site_id=${encodeURIComponent(siteId)}`;
  let data;
  let status = 0;
  let error = null;
  let attempts = 0;
  while (attempts <= maxRetries) {
    attempts++;
    try {
      const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
      status = res.status;
      error = null;
      if (res.ok) {
        const payload = await res.json();
        if (!/^[0-9a-f]{64}$/i.test(payload?.salt_hex)) throw new Error("Invalid daily salt");
        if (payload.day !== day && !(payload.next_day === day && /^[0-9a-f]{64}$/i.test(payload.next_salt_hex))) {
          throw new Error("Salt unavailable for event day");
        }
        data = payload;
        break;
      }
      if (status !== 429 && status < 500) break;
    } catch (err) {
      status = 0;
      error = err;
    }
    if (attempts <= maxRetries && retryBaseMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, retryBaseMs * attempts));
    }
  }
  if (!data) {
    const info = { stage: "salt", status, attempts, error };
    if (onDeliveryError) {
      try { await onDeliveryError(info); } catch {}
    }
    else console.error("[derecho-edge] salt fetch failed", info);
    return null;
  }

  if (saltCache.size > 32) saltCache.clear();
  if (data.day && data.salt_hex) {
    const bytes = hexToBytes(data.salt_hex);
    if (bytes && bytes.length === 32) saltCache.set(`${hubUrl}:${siteId}:${data.day}`, bytes);
  }
  if (data.next_day && data.next_salt_hex) {
    const nextBytes = hexToBytes(data.next_salt_hex);
    if (nextBytes && nextBytes.length === 32) {
      saltCache.set(`${hubUrl}:${siteId}:${data.next_day}`, nextBytes);
    }
  }
  return saltCache.get(key) || null;
}

function stripWww(h) {
  return h.toLowerCase().replace(/^www\./, "");
}

function isGoogleCctld(host) {
  if (!host.startsWith("google.")) return false;
  const rest = host.slice("google.".length);
  if (rest.length === 2 && /^[a-z]{2}$/.test(rest)) return true;
  if (rest.startsWith("co.") && rest.length === 5 && /^[a-z]{2}$/.test(rest.slice(3))) return true;
  if (rest.startsWith("com.") && rest.length === 6 && /^[a-z]{2}$/.test(rest.slice(4))) return true;
  return false;
}

function normalizeReferrerHost(host) {
  switch (host) {
    case "t.co":
      return "x.com";
    case "l.facebook.com":
    case "m.facebook.com":
    case "lm.facebook.com":
    case "web.facebook.com":
    case "fb.com":
      return "facebook.com";
    case "l.instagram.com":
    case "m.instagram.com":
      return "instagram.com";
    case "old.reddit.com":
    case "out.reddit.com":
    case "np.reddit.com":
    case "amp.reddit.com":
      return "reddit.com";
    case "lnkd.in":
      return "linkedin.com";
    case "l.threads.net":
      return "threads.net";
    case "m.youtube.com":
    case "youtu.be":
      return "youtube.com";
    case "gemini.google.com":
      return "gemini.google.com";
    default:
      if (host === "google.com" || host.endsWith(".google.com") || isGoogleCctld(host)) {
        return "google.com";
      }
      return host;
  }
}

function extractReferrerHost(referrer, selfHosts) {
  if (!referrer) return undefined;
  try {
    const stripped = stripWww(new URL(referrer).hostname);
    if (!stripped) return undefined;
    const normalized = normalizeReferrerHost(stripped);
    if (selfHosts.has(stripped) || selfHosts.has(normalized)) return undefined;
    return normalized;
  } catch {
    return undefined;
  }
}

function detectAiReferral(referrerHost, utmSource) {
  if (referrerHost) {
    const h = referrerHost.toLowerCase();
    for (const [domain, name] of AI_REFERRAL_DOMAINS) {
      if (h === domain || h.endsWith(`.${domain}`)) return name;
    }
  }
  if (utmSource) {
    const u = utmSource.trim().toLowerCase();
    for (const [domain, name] of AI_REFERRAL_DOMAINS) {
      if (u === domain) return name;
    }
    if (AI_UTM_ALIASES.has(u)) return AI_UTM_ALIASES.get(u);
  }
  return undefined;
}

function looksLikeBrowser(uaLower) {
  const trimmed = uaLower.trim();
  if (trimmed.includes('"')) return false;
  const hasPrefix = trimmed.startsWith("mozilla/") || trimmed.startsWith("opera/");
  const hasEngine =
    trimmed.includes("applewebkit/") ||
    trimmed.includes("gecko/") ||
    trimmed.includes("trident/") ||
    trimmed.includes("presto/") ||
    trimmed.includes("chrome/") ||
    trimmed.includes("crios/") ||
    trimmed.includes("firefox/") ||
    trimmed.includes("fxios/") ||
    trimmed.includes("safari/") ||
    trimmed.includes("edg/");
  return hasPrefix && hasEngine;
}

function extractClientToken(ua) {
  const token = (ua || "").trim().split(/\s+/)[0];
  if (
    !token ||
    token === "-" ||
    !/^[A-Za-z0-9]/.test(token) ||
    token.toLowerCase().startsWith("mozilla/")
  ) {
    return undefined;
  }
  return token.slice(0, 40);
}

export function classifyRequest(userAgent, referrerHost, utmSource) {
  const uaLower = (userAgent || "").toLowerCase();
  if (!uaLower.trim()) return { traffic_kind: "bot", bot_name: "Empty-UA" };
  for (const [needle, canonical] of AI_CRAWLERS) {
    if (uaLower.includes(needle)) return { traffic_kind: "ai_crawler", bot_name: canonical };
  }
  for (const [needle, canonical] of KNOWN_BOTS) {
    if (uaLower.includes(needle)) return { traffic_kind: "bot", bot_name: canonical };
  }
  if (
    uaLower.includes("bot") ||
    uaLower.includes("spider") ||
    uaLower.includes("crawler") ||
    uaLower.includes("scraper") ||
    uaLower.includes("slurp") ||
    uaLower.includes("monitor") ||
    uaLower.includes("healthcheck") ||
    uaLower.includes("uptime")
  ) {
    return { traffic_kind: "bot", bot_name: extractClientToken(userAgent) || "GenericBot" };
  }
  if (!looksLikeBrowser(uaLower)) {
    return { traffic_kind: "bot", bot_name: extractClientToken(userAgent) || "UnknownClient" };
  }
  return { traffic_kind: "human", ai_referral: detectAiReferral(referrerHost, utmSource) };
}

export function parseClient(userAgent) {
  const ua = (userAgent || "").toLowerCase();
  if (!ua.trim()) return {};

  let browser;
  if (ua.includes("edg/") || ua.includes("edga/") || ua.includes("edgios/")) browser = "Edge";
  else if (ua.includes("opr/") || ua.includes("opera/")) browser = "Opera";
  else if (ua.includes("samsungbrowser/")) browser = "Samsung Internet";
  else if (ua.includes("duckduckgo/")) browser = "DuckDuckGo";
  else if (ua.includes("firefox/") || ua.includes("fxios/")) browser = "Firefox";
  else if (ua.includes("chrome/") || ua.includes("crios/")) browser = "Chrome";
  else if (ua.includes("safari/")) browser = "Safari";
  else if (ua.includes("msie ") || ua.includes("trident/")) browser = "IE";

  let os;
  if (ua.includes("iphone") || ua.includes("ipad") || ua.includes("ipod")) os = "iOS";
  else if (ua.includes("android")) os = "Android";
  else if (ua.includes("cros ") || ua.includes("; cros")) os = "ChromeOS";
  else if (ua.includes("windows")) os = "Windows";
  else if (ua.includes("mac os x") || ua.includes("macintosh")) os = "macOS";
  else if (ua.includes("linux")) os = "Linux";

  let device;
  if (
    ua.includes("ipad") ||
    ua.includes("tablet") ||
    ua.includes("playbook") ||
    ua.includes("silk/") ||
    (ua.includes("android") && !ua.includes("mobile"))
  ) {
    device = "tablet";
  } else if (
    ua.includes("mobile") ||
    ua.includes("iphone") ||
    ua.includes("ipod") ||
    ua.includes("android")
  ) {
    device = "mobile";
  } else if (os || browser) {
    device = "desktop";
  }

  return { browser, os, device };
}

export function normalizePath(rawPath) {
  if (!rawPath) return "/";
  const idx = rawPath.indexOf("?");
  let p = idx >= 0 ? rawPath.slice(0, idx) : rawPath;
  if (!p.startsWith("/")) p = `/${p}`;
  while (p.length > 1 && p.endsWith("/")) {
    p = p.slice(0, -1);
  }
  return p.slice(0, 2048);
}

export function parseUtms(search) {
  if (!search) return {};
  const q = search.startsWith("?") ? search.slice(1) : search;
  const out = {};
  for (const pair of q.split("&")) {
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const k = pair.slice(0, eq).toLowerCase();
    const v = pair.slice(eq + 1).trim();
    if (!v) continue;
    const clean = v.slice(0, 64);
    if (k === "utm_source") out.utm_source = clean;
    else if (k === "utm_medium") out.utm_medium = clean;
    else if (k === "utm_campaign") out.utm_campaign = clean;
  }
  return out;
}

export function extractUaProducts(ua) {
  if (!ua) return [];
  const out = [];
  const seen = new Set();
  for (const raw of ua.split(/[\s();,]+/)) {
    if (out.length >= 12) break;
    const token = raw.trim();
    if (!token || token.includes("://")) continue;
    const slash = token.indexOf("/");
    if (slash <= 0 || slash === token.length - 1) continue;
    const name = token.slice(0, slash);
    const version = token.slice(slash + 1);
    if (name.length > 32 || !/^[A-Za-z0-9._-]+$/.test(name) || !/^[A-Za-z0-9]/.test(version)) {
      continue;
    }
    const lower = name.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      out.push(name);
    }
  }
  return out;
}

export function extractSignatureEvidence(request) {
  const sigInput = request.headers.get("Signature-Input")?.trim();
  if (!sigInput || !sigInput.toLowerCase().includes('tag="web-bot-auth"')) return {};
  const sig = request.headers.get("Signature")?.trim();
  if (!sig) return {};
  const sigAgent = request.headers.get("Signature-Agent")?.trim() || undefined;
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return {};
  }
  const ev = {
    signature: sig,
    signature_input: sigInput,
    signature_agent: sigAgent,
    authority: url.host || undefined,
    method: request.method || undefined,
    scheme: url.protocol ? url.protocol.replace(/:$/, "") : undefined,
    target_uri: request.url.includes("?") && /"@(query|target-uri)"/.test(sigInput)
      ? undefined : url.pathname || undefined,
  };
  const approxBytes =
    ev.signature.length +
    ev.signature_input.length +
    (ev.signature_agent?.length || 0) +
    (ev.authority?.length || 0) +
    (ev.method?.length || 0) +
    (ev.scheme?.length || 0) +
    (ev.target_uri?.length || 0);
  if (approxBytes > 4096) {
    return { signature: "unverified" };
  }
  return { signature_evidence: ev };
}

export function shouldTrackEdgePath(method, pathname) {
  if (method !== "GET" && method !== "HEAD") return false;
  if (pathname.startsWith("/.well-known/") || pathname === "/_d.js" || pathname === "/_d") {
    return false;
  }
  return !STATIC_EXT_RE.test(pathname);
}

/**
 * Create a reusable Web-Standards edge bridge for any platform adapter.
 */
export function createEdgeBridge(opts) {
  const hubUrl = (opts.hubUrl || "").replace(/\/+$/, "");
  const token = opts.token || "";
  const botIpMode = opts.botIpMode ?? globalThis.process?.env?.DERECHO_BOT_IP_MODE ?? "observe";
  const siteId = opts.siteId || "default";
  const platform = opts.platform || "edge";
  const agentId = opts.agentId || `${platform}:${siteId}`;
  const version = opts.version || `${platform}-${EDGE_VERSION}`;
  const selfHosts = new Set((opts.selfHosts || []).map(stripWww));

  const maxRetries = Number.isInteger(opts.maxRetries) ? Math.max(0, Math.min(opts.maxRetries, 3)) : 2;
  const retryBaseMs = Number.isInteger(opts.retryBaseMs) ? Math.max(0, opts.retryBaseMs) : 150;
  const onDeliveryError = typeof opts.onDeliveryError === "function" ? opts.onDeliveryError : null;

  function nextBatchId() {
    const arr = new Uint32Array(2);
    crypto.getRandomValues(arr);
    // Positive 53-bit integer safe in JSON / JS Number and Rust u64 (1..=2^53-1).
    const hi = arr[0] & 0x001fffff;
    const id = hi * 0x100000000 + arr[1];
    return id > 0 ? id : 1;
  }

  async function shipEvent(event) {
    if (!hubUrl || !token) return false;
    const batchId = nextBatchId();
    const body = JSON.stringify({
      agent_id: agentId,
      version,
      spool_depth: 0,
      batch_id: batchId,
      events: [event],
    });
    let lastStatus = 0;
    let lastError = null;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      try {
        const res = await fetch(`${hubUrl}/ingest/v1/batch`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body,
        });
        if (res.ok) return true;
        lastStatus = res.status;
        // Retry only transient upstream failures (429 rate-limit, 5xx backpressure).
        const retryable = res.status === 429 || res.status >= 500;
        if (!retryable || attempt === maxRetries) break;
      } catch (err) {
        lastError = err;
        if (attempt === maxRetries) break;
      }
      const delayMs = retryBaseMs * (attempt + 1);
      if (delayMs > 0) {
        await new Promise((r) => setTimeout(r, delayMs));
      }
    }
    const info = { status: lastStatus, attempts: maxRetries + 1, error: lastError };
    if (onDeliveryError) {
      try {
        await onDeliveryError(info);
      } catch {}
    } else if (typeof console !== "undefined" && typeof console.error === "function") {
      console.error("[derecho-edge] failed to deliver event", info);
    }
    return false;
  }

  function isAllowedOrigin(request, requestUrl) {
    const origin = request.headers.get("Origin");
    if (!origin) return false;
    try {
      const originHost = stripWww(new URL(origin.trim()).hostname);
      if (selfHosts.size > 0) return selfHosts.has(originHost);
      return originHost === stripWww(requestUrl.hostname);
    } catch {
      return false;
    }
  }

  async function handleBeaconScript(fetchInit) {
    if (hubUrl) {
      try {
        const upstream = await fetch(`${hubUrl}/d.js`, fetchInit);
        if (upstream.ok) {
          return new Response(await upstream.text(), {
            status: 200,
            headers: {
              "Content-Type": "application/javascript; charset=utf-8",
              "Cache-Control": "public, max-age=3600",
            },
          });
        }
      } catch {
        // Fall through to inline copy
      }
    }
    return new Response(FALLBACK_D_JS, {
      status: 200,
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      },
    });
  }

  async function handleBeaconPost(request, meta) {
    const requestUrl = new URL(request.url);
    if (!isAllowedOrigin(request, requestUrl)) {
      return new Response(null, { status: 403 });
    }

    let rawText = "";
    try {
      rawText = await request.text();
    } catch {
      return new Response(null, { status: 400 });
    }
    if (!rawText || rawText.length > 8192) return new Response(null, { status: 400 });

    let data;
    try {
      data = JSON.parse(rawText);
    } catch {
      return new Response(null, { status: 400 });
    }

    // Pin strictly to configured siteId; reject cross-site injection attempts.
    if (typeof data.s === "string" && data.s.trim() && data.s.trim() !== siteId) {
      return new Response(null, { status: 403 });
    }

    if (hubUrl && token) {
      const ip = meta.ip || "";
      const ua = request.headers.get("User-Agent") || "";
      const rawP = typeof data.p === "string" ? data.p : "/";
      const qIdx = rawP.indexOf("?");
      const search = qIdx >= 0 ? rawP.slice(qIdx) : "";
      const path = normalizePath(rawP);
      const effectiveSelf = selfHosts.size > 0 ? selfHosts : new Set([stripWww(requestUrl.hostname)]);
      const referrerHost = extractReferrerHost(typeof data.r === "string" ? data.r : "", effectiveSelf);
      const { utm_source, utm_medium, utm_campaign } = parseUtms(search);
      const viewport = typeof data.w === "string" && data.w.length <= 32 ? data.w : undefined;
      const eventName =
        typeof data.e === "string" && data.e.trim() ? data.e.trim().slice(0, 256) : undefined;
      const ts = Math.floor(Date.now() / 1000);

      const job = (async () => {
        try {
          const salt = await getDailySalt(hubUrl, token, siteId, utcDay(ts), { maxRetries, retryBaseMs, onDeliveryError });
          if (!salt) return;
          const visitor_hash = await computeVisitorHash(salt, siteId, ip, ua);
          const cls = classifyRequest(ua, referrerHost, utm_source);
          const client = cls.traffic_kind === "human" ? parseClient(ua) : {};
          await shipEvent({
            site_id: siteId,
            ts,
            visitor_hash,
            path,
            status: 200,
            bytes: 0,
            referrer_host: referrerHost,
            traffic_kind: cls.traffic_kind,
            bot_name: cls.bot_name,
            address_check: await checkBotIp(hubUrl, token, botIpMode, cls.bot_name, ua, ip),
            ai_referral: cls.ai_referral,
            country: meta.country,
            region: meta.region,
            city: meta.city,
            asn: meta.asn,
            ...client,
            utm_source,
            utm_medium,
            utm_campaign,
            viewport,
            source: "js",
            event_name: eventName,
            ua_products: (() => {
              const p = extractUaProducts(ua);
              return p.length ? p : undefined;
            })(),
            ...extractSignatureEvidence(request),
          });
        } catch {
          // Never fail visitor responses due to analytics delivery
        }
      })();

      if (meta.waitUntil) meta.waitUntil(job);
    }

    return new Response(null, { status: 202, headers: { "Cache-Control": "no-store" } });
  }

  function trackEdgeResponse(request, response, meta) {
    if (!hubUrl || !token) return;
    const url = new URL(request.url);
    if (!shouldTrackEdgePath(request.method, url.pathname)) return;

    const ip = meta.ip || "";
    const ua = request.headers.get("User-Agent") || "";
    const effectiveSelf = selfHosts.size > 0 ? selfHosts : new Set([stripWww(url.hostname)]);
    const referrerHost = extractReferrerHost(request.headers.get("Referer") || "", effectiveSelf);
    const { utm_source, utm_medium, utm_campaign } = parseUtms(url.search);
    const path = normalizePath(url.pathname);
    const status = response?.status || 200;
    const bytes = Number(response?.headers?.get("Content-Length") || 0) || 0;
    const ts = Math.floor(Date.now() / 1000);

    const job = (async () => {
      try {
        const salt = await getDailySalt(hubUrl, token, siteId, utcDay(ts), { maxRetries, retryBaseMs, onDeliveryError });
        if (!salt) return;
        const visitor_hash = await computeVisitorHash(salt, siteId, ip, ua);
        const cls = classifyRequest(ua, referrerHost, utm_source);
        const client = cls.traffic_kind === "human" ? parseClient(ua) : {};
        await shipEvent({
          site_id: siteId,
          ts,
          visitor_hash,
          path,
          status,
          bytes,
          referrer_host: referrerHost,
          traffic_kind: cls.traffic_kind,
          bot_name: cls.bot_name,
          address_check: await checkBotIp(hubUrl, token, botIpMode, cls.bot_name, ua, ip),
          ai_referral: cls.ai_referral,
          country: meta.country,
          region: meta.region,
          city: meta.city,
          asn: meta.asn,
          ...client,
          utm_source,
          utm_medium,
          utm_campaign,
          source: "server",
          ua_products: (() => {
            const p = extractUaProducts(ua);
            return p.length ? p : undefined;
          })(),
          ...extractSignatureEvidence(request),
        });
      } catch {
        // Never fail visitor responses due to analytics delivery
      }
    })();

    if (meta.waitUntil) meta.waitUntil(job);
  }

  return {
    handleBeaconScript,
    handleBeaconPost,
    trackEdgeResponse,
  };
}
