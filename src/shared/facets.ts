// Facet + header-stat queries, shared by the Pages API (filtered views) and the
// ingestion Worker (hourly precompute of the unfiltered view into `meta`, so the
// default landing page costs one indexed row read instead of nine table scans).

import { buildWhere, FACET_DIMS, TAG_DIMS, type Filters } from "./query";

const LIMITS: Record<string, number> = { tech: 60, vendor: 40, source: 100, family: 30, eco: 20, weak: 30 };

export interface FacetsPayload {
  facets: Record<string, { v: string; c: number }[]>;
  flags: Record<string, number>;
  computedAt?: string;
}

export function isEmptyFilters(f: Filters): boolean {
  return (
    !f.tier.length &&
    !f.category.length &&
    TAG_DIMS.every((d) => !f.tags[d]?.length) &&
    f.exploited === undefined &&
    f.ransomware === undefined &&
    f.hasExploit === undefined &&
    f.patch === undefined &&
    !f.q &&
    !f.since &&
    !f.until &&
    f.minEpss === undefined &&
    f.minCvss === undefined
  );
}

export function facetStatements(db: D1Database, f: Filters): D1PreparedStatement[] {
  const stmts: D1PreparedStatement[] = [];
  for (const d of FACET_DIMS) {
    const w = buildWhere(f, d);
    if (d === "tier" || d === "category") {
      stmts.push(db.prepare(`SELECT i.${d} AS v, COUNT(*) AS c FROM items i ${w.sql} GROUP BY i.${d} ORDER BY c DESC`).bind(...w.params));
    } else if (!w.sql) {
      // No other filter: count straight from the (k, v, item_id) index, no join.
      stmts.push(db.prepare(`SELECT v, COUNT(*) AS c FROM item_tags WHERE k = ?1 GROUP BY v ORDER BY c DESC LIMIT ?2`).bind(d, LIMITS[d] ?? 30));
    } else {
      const n = w.params.length;
      stmts.push(
        db
          .prepare(
            `SELECT t.v AS v, COUNT(*) AS c FROM item_tags t JOIN items i ON i.id = t.item_id ${w.sql} AND t.k = ?${n + 1}
             GROUP BY t.v ORDER BY c DESC LIMIT ?${n + 2}`,
          )
          .bind(...w.params, d, LIMITS[d] ?? 30),
      );
    }
  }
  const all = buildWhere(f);
  stmts.push(
    db
      .prepare(
        `SELECT COUNT(*) AS total, COALESCE(SUM(i.exploited), 0) AS exploited, COALESCE(SUM(i.ransomware), 0) AS ransomware,
                COALESCE(SUM(i.has_exploit), 0) AS has_exploit, COALESCE(SUM(i.patch_available = 1), 0) AS patch
         FROM items i ${all.sql}`,
      )
      .bind(...all.params),
  );
  return stmts;
}

export function assembleFacets(res: D1Result<Record<string, unknown>>[]): FacetsPayload {
  const facets: Record<string, { v: string; c: number }[]> = {};
  FACET_DIMS.forEach((d, i) => (facets[d === "eco" ? "ecosystem" : d] = (res[i].results ?? []) as unknown as { v: string; c: number }[]));
  const flags = (res[FACET_DIMS.length].results?.[0] ?? {}) as Record<string, number>;
  return { facets, flags };
}

export async function computeFacets(db: D1Database, f: Filters): Promise<FacetsPayload> {
  return assembleFacets(await db.batch<Record<string, unknown>>(facetStatements(db, f)));
}

/** Header numbers (precomputed hourly by the Worker; live fallback in the API). */
export function statsStatement(db: D1Database, nowMs = Date.now()): D1PreparedStatement {
  const d1 = new Date(nowMs - 86400_000).toISOString();
  const d7 = new Date(nowMs - 7 * 86400_000).toISOString();
  return db
    .prepare(
      `SELECT
         (SELECT COUNT(*) FROM items) AS total,
         (SELECT COUNT(*) FROM items WHERE published_at >= ?1) AS last24h,
         (SELECT COUNT(*) FROM items WHERE published_at >= ?1 AND tier = 'critical') AS critical24h,
         (SELECT COUNT(*) FROM items WHERE published_at >= ?2 AND tier = 'critical') AS critical7d,
         (SELECT COUNT(*) FROM items WHERE exploited = 1 AND (published_at >= ?2 OR kev_date_added >= ?3)) AS exploited7d,
         (SELECT COUNT(*) FROM items WHERE kev_date_added IS NOT NULL) AS kev,
         (SELECT COUNT(*) FROM items WHERE category = 'outage' AND published_at >= ?1) AS outages24h`,
    )
    .bind(d1, d7, d7.slice(0, 10));
}
