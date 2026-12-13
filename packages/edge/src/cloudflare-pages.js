import { createEdgeBridge } from "./core.js";

/**
 * Cloudflare Pages `functions/_middleware.js` handler (`onRequest`).
 */
export function createCloudflarePagesMiddleware(options = {}) {
  return async function onRequest(context) {
    const { request, env, next } = context;
    const cf = request.cf || {};
    const meta = {
      ip: request.headers.get("CF-Connecting-IP") || "",
      country: typeof cf.country === "string" && cf.country.length === 2 ? cf.country : undefined,
      region: typeof cf.regionCode === "string" && cf.regionCode ? cf.regionCode : undefined,
      city: typeof cf.city === "string" && cf.city ? cf.city : undefined,
      asn: typeof cf.asn === "number" && cf.asn > 0 ? cf.asn : undefined,
      waitUntil: context?.waitUntil ? (p) => context.waitUntil(p) : undefined,
    };

    const bridge = createEdgeBridge({
      hubUrl: options.hubUrl || env?.DERECHO_HUB_URL,
      token: options.token || env?.DERECHO_AGENT_TOKEN,
      siteId: options.siteId || env?.DERECHO_SITE_ID || "default",
      botIpMode: options.botIpMode ?? env?.DERECHO_BOT_IP_MODE,
      selfHosts: options.selfHosts,
      maxRetries: options.maxRetries,
      retryBaseMs: options.retryBaseMs,
      onDeliveryError: options.onDeliveryError,
      platform: "cf-worker",
    });

    const url = new URL(request.url);
    if (url.pathname === "/_d.js" && (request.method === "GET" || request.method === "HEAD")) {
      return bridge.handleBeaconScript({ cf: { cacheTtl: 3600, cacheEverything: true } });
    }
    if (url.pathname === "/_d" && request.method === "POST") {
      return bridge.handleBeaconPost(request, meta);
    }

    const response = await next();
    bridge.trackEdgeResponse(request, response, meta);
    return response;
  };
}
