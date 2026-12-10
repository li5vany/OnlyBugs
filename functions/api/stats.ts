// GET /api/stats -- header numbers: last 24h volume, critical, exploited, KEV, last ingestion run.
// Item counts are precomputed hourly by the Worker (meta 'stats'); source health is read live (~90 rows).
import { cached, json, type ApiContext } from "../../src/shared/api";
import { statsStatement } from "../../src/shared/facets";

export const onRequestGet = (ctx: ApiContext) =>
  cached(ctx, async () => {
    const db = ctx.env.DB;
    const [meta, src] = await db.batch<Record<string, unknown>>([
      db.prepare("SELECT v FROM meta WHERE k = 'stats'"),
      db.prepare("SELECT MAX(last_run_at) AS lastRunAt, SUM(enabled = 1 AND consecutive_failures > 0) AS failingSources FROM sources"),
    ]);
    let counts: Record<string, unknown> | null = null;
    const raw = (meta.results?.[0] as { v?: string } | undefined)?.v;
    if (raw) {
      try {
        counts = JSON.parse(raw) as Record<string, unknown>;
      } catch {
        counts = null;
      }
    }
    if (!counts) counts = (await statsStatement(db).first<Record<string, unknown>>()) ?? {};
    return json({ ...counts, ...(src.results?.[0] ?? {}) }, { maxAge: 60 });
  });
