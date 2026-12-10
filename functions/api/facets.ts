// GET /api/facets -- counts per tier/category/tech/family/vendor/ecosystem/source/weakness for the
// current filter. Each dimension ignores its own filter (standard faceted-search behaviour).
// The unfiltered view (the landing page) is precomputed hourly by the ingestion Worker into `meta`.
import { cached, json, type ApiContext } from "../../src/shared/api";
import { computeFacets, isEmptyFilters, type FacetsPayload } from "../../src/shared/facets";
import { parseFilters } from "../../src/shared/query";

export const onRequestGet = (ctx: ApiContext) =>
  cached(ctx, async () => {
    const url = new URL(ctx.request.url);
    const f = parseFilters(url.searchParams);
    const db = ctx.env.DB;
    if (isEmptyFilters(f)) {
      const row = await db.prepare("SELECT v FROM meta WHERE k = 'facets_all'").first<{ v: string }>();
      if (row?.v) {
        try {
          return json({ ...(JSON.parse(row.v) as FacetsPayload), precomputed: true }, { maxAge: 300 });
        } catch {
          /* fall through to a live computation */
        }
      }
    }
    return json(await computeFacets(db, f), { maxAge: 120 });
  });
