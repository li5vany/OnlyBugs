// GET /api/sources -- per-source health (last success, last error, item counts, next run).
import { cached, json, type ApiContext } from "../../src/shared/api";
import { SOURCE_BY_ID } from "../../src/shared/sources";

interface Row {
  id: string;
  name: string;
  kind: string;
  grp: string;
  url: string;
  enabled: number;
  interval_min: number;
  next_run_at: string | null;
  last_run_at: string | null;
  last_success_at: string | null;
  last_error: string | null;
  last_error_at: string | null;
  last_status: number | null;
  last_item_count: number;
  last_bytes: number;
  last_duration_ms: number | null;
  last_note: string | null;
  total_items: number;
  consecutive_failures: number;
}

export const onRequestGet = (ctx: ApiContext) =>
  cached(ctx, async () => {
    const db = ctx.env.DB;
    const [src, counts] = await db.batch<Record<string, unknown>>([
      db.prepare(
        `SELECT id, name, kind, grp, url, enabled, interval_min, next_run_at, last_run_at, last_success_at, last_error,
                last_error_at, last_status, last_item_count, last_bytes, last_duration_ms, last_note, total_items, consecutive_failures
         FROM sources ORDER BY grp, name`,
      ),
      db.prepare(`SELECT v AS id, COUNT(*) AS c FROM item_tags WHERE k = 'source' GROUP BY v`),
    ]);
    const stored = new Map(((counts.results ?? []) as unknown as { id: string; c: number }[]).map((r) => [r.id, r.c]));
    const now = Date.now();
    const sources = ((src.results ?? []) as unknown as Row[]).map((r) => {
      const def = SOURCE_BY_ID.get(r.id);
      let health: "ok" | "failing" | "stale" | "pending" | "disabled";
      if (!r.enabled) health = "disabled";
      else if (!r.last_run_at) health = "pending";
      else if (r.consecutive_failures > 0) health = "failing";
      else if (r.last_success_at && now - Date.parse(r.last_success_at) > Math.max(6 * 60, r.interval_min * 4) * 60_000) health = "stale";
      else health = "ok";
      return {
        id: r.id,
        name: r.name,
        kind: r.kind,
        group: r.grp,
        url: r.url,
        enabled: !!r.enabled,
        intervalMin: r.interval_min,
        health,
        nextRunAt: r.next_run_at,
        lastRunAt: r.last_run_at,
        lastSuccessAt: r.last_success_at,
        lastError: r.last_error,
        lastErrorAt: r.last_error_at,
        lastStatus: r.last_status,
        lastItemCount: r.last_item_count,
        lastBytes: r.last_bytes,
        lastDurationMs: r.last_duration_ms,
        lastNote: r.last_note,
        totalItems: r.total_items,
        storedItems: stored.get(r.id) ?? 0,
        consecutiveFailures: r.consecutive_failures,
        quality: def?.quality ?? null,
      };
    });
    const count = (h: string) => sources.filter((s) => s.health === h).length;
    const summary = { total: sources.length, ok: count("ok"), failing: count("failing"), stale: count("stale"), pending: count("pending") };
    return json({ summary, sources }, { maxAge: 60 });
  });
