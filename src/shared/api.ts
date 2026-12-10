// Helpers for the Pages Functions (kept outside functions/ so they are not routed).

export interface ApiEnv {
  DB: D1Database;
}

export type ApiContext = EventContext<ApiEnv, string, Record<string, unknown>>;

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};

export function json(data: unknown, init: { status?: number; maxAge?: number } = {}): Response {
  const maxAge = init.maxAge ?? 60;
  return new Response(JSON.stringify(data), {
    status: init.status ?? 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": init.status && init.status >= 400 ? "no-store" : `public, max-age=${maxAge}, s-maxage=${maxAge * 2}, stale-while-revalidate=${maxAge * 5}`,
      "access-control-allow-origin": "*",
      ...SECURITY_HEADERS,
    },
  });
}

export function errorJson(status: number, message: string): Response {
  return json({ error: message }, { status });
}

/**
 * Edge cache wrapper (Cache API). Cuts D1 reads for popular views; responses are
 * keyed by full URL. No-op where the Cache API is unavailable.
 */
export async function cached(ctx: ApiContext, handler: () => Promise<Response>): Promise<Response> {
  const req = ctx.request;
  let cache: Cache | undefined;
  try {
    cache = (globalThis as unknown as { caches?: CacheStorage & { default?: Cache } }).caches?.default;
  } catch {
    cache = undefined;
  }
  if (cache) {
    try {
      const hit = await cache.match(req);
      if (hit) return hit;
    } catch {
      /* ignore cache errors */
    }
  }
  let res: Response;
  try {
    res = await handler();
  } catch (e) {
    console.error(`api error ${new URL(req.url).pathname}: ${(e as Error).message}`);
    return errorJson(500, "internal error");
  }
  if (cache && res.status === 200) {
    try {
      ctx.waitUntil(cache.put(req, res.clone()));
    } catch {
      /* ignore */
    }
  }
  return res;
}
