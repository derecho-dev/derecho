import { createEdgeBridge } from "./core.js";

/**
 * Netlify Edge Functions (`netlify/edge-functions/derecho.ts`).
 */
export function createNetlifyEdgeHandler(options = {}) {
  return async function handler(request, context) {
    const envGet = (k) =>
      typeof Netlify !== "undefined" && Netlify?.env?.get
        ? Netlify.env.get(k)
        : typeof Deno !== "undefined" && Deno?.env?.get
          ? Deno.env.get(k)
          : undefined;

    const bridge = createEdgeBridge({
      hubUrl: options.hubUrl || envGet("DERECHO_HUB_URL"),
      token: options.token || envGet("DERECHO_AGENT_TOKEN"),
      siteId: options.siteId || envGet("DERECHO_SITE_ID") || "default",
      botIpMode: options.botIpMode ?? envGet("DERECHO_BOT_IP_MODE"),
      selfHosts: options.selfHosts,
      maxRetries: options.maxRetries,
      retryBaseMs: options.retryBaseMs,
      onDeliveryError: options.onDeliveryError,
      platform: "netlify-edge",
    });

    const geo = context?.geo || {};
    const meta = {
      ip: context?.ip || "",
      country: geo.country?.code && geo.country.code.length === 2 ? geo.country.code : undefined,
      region: geo.subdivision?.code || undefined,
      city: geo.city || undefined,
      waitUntil: context?.waitUntil ? (p) => context.waitUntil(p) : undefined,
    };

    const url = new URL(request.url);
    if (url.pathname === "/_d.js" && (request.method === "GET" || request.method === "HEAD")) {
      return bridge.handleBeaconScript();
    }
    if (url.pathname === "/_d" && request.method === "POST") {
      return bridge.handleBeaconPost(request, meta);
    }

    const response = await context.next();
    bridge.trackEdgeResponse(request, response, meta);
    return response;
  };
}
