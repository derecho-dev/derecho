import { createEdgeBridge } from "./core.js";

/**
 * Vercel Edge Middleware (`middleware.ts` / `middleware.js`).
 * Works with Next.js (`NextResponse.next()`), Astro, SvelteKit, and framework-free Vercel Edge.
 */
export function createVercelMiddleware(options = {}) {
  return async function middleware(request, event) {
    const env = typeof process !== "undefined" ? process.env : {};
    const bridge = createEdgeBridge({
      hubUrl: options.hubUrl || env.DERECHO_HUB_URL,
      token: options.token || env.DERECHO_AGENT_TOKEN,
      siteId: options.siteId || env.DERECHO_SITE_ID || "default",
      botIpMode: options.botIpMode ?? env.DERECHO_BOT_IP_MODE,
      selfHosts: options.selfHosts,
      maxRetries: options.maxRetries,
      retryBaseMs: options.retryBaseMs,
      onDeliveryError: options.onDeliveryError,
      platform: "vercel-edge",
    });

    const country = request.headers.get("x-vercel-ip-country") || undefined;
    const region = request.headers.get("x-vercel-ip-country-region") || undefined;
    const rawCity = request.headers.get("x-vercel-ip-city");
    let city;
    if (rawCity) {
      try {
        city = decodeURIComponent(rawCity);
      } catch {
        // Bad optional location metadata must never interrupt the site.
      }
    }
    const waitUntil =
      options.waitUntil || (event && typeof event.waitUntil === "function" ? (p) => event.waitUntil(p) : undefined);

    const meta = {
      // Never select a client-controlled hop from a proxy chain.
      ip: request.ip || request.headers.get("x-vercel-forwarded-for") || "",
      country: country && country.length === 2 ? country : undefined,
      region: region || undefined,
      city: city || undefined,
      waitUntil,
    };

    const url = new URL(request.url);
    if (url.pathname === "/_d.js" && (request.method === "GET" || request.method === "HEAD")) {
      return bridge.handleBeaconScript();
    }
    if (url.pathname === "/_d" && request.method === "POST") {
      return bridge.handleBeaconPost(request, meta);
    }

    const response = options.next ? await options.next(request) : new Response(null, { headers: { "x-middleware-next": "1" } });
    bridge.trackEdgeResponse(request, response, meta);
    return response;
  };
}
