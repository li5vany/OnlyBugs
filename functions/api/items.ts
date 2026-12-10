// GET /api/items -- filtered, sorted, paginated list.
// Filters: tier, category, tech, family, vendor, ecosystem, source, weak, cve (lists, comma-separated),
// exploited, ransomware, has_exploit, patch (0/1), q (full-text), since/until (ISO or 24h/7d),
// min_epss, min_cvss. sort = newest|updated|severity|epss|cvss. page (1..100), limit (1..100).
import { cached, json, type ApiContext } from "../../src/shared/api";
import { buildWhere, orderBy, parseListQuery } from "../../src/shared/query";
import { rowToApi, type ItemRow } from "../../src/shared/rows";

// Counting is capped and only done for page 1: it reads up to COUNT_CAP rows per request.
const COUNT_CAP = 1000;

export const onRequestGet = (ctx: ApiContext) =>
  cached(ctx, async () => {
    const url = new URL(ctx.request.url);
    const { filters, sort, page, limit } = parseListQuery(url.searchParams);
    const w = buildWhere(filters);
    const n = w.params.length;
    const db = ctx.env.DB;
    const sql = `SELECT i.* FROM items i ${w.sql} ${orderBy(sort)} LIMIT ?${n + 1} OFFSET ?${n + 2}`;
    const countSql = `SELECT COUNT(*) AS c FROM (SELECT 1 FROM items i ${w.sql} LIMIT ${COUNT_CAP})`;
    const stmts = [db.prepare(sql).bind(...w.params, limit + 1, (page - 1) * limit)];
    if (page === 1) stmts.push(db.prepare(countSql).bind(...w.params));
    const [rows, count] = await db.batch<Record<string, unknown>>(stmts);
    const list = (rows.results ?? []) as unknown as ItemRow[];
    const hasMore = list.length > limit;
    const total = count ? Number((count.results?.[0] as { c?: number } | undefined)?.c ?? 0) : null;
    return json({
      items: list.slice(0, limit).map(rowToApi),
      page,
      limit,
      sort,
      total,
      totalCapped: total != null && total >= COUNT_CAP,
      hasMore,
      nextPage: hasMore && page < 100 ? page + 1 : null,
    });
  });
