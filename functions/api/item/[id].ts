// GET /api/item/:id -- detail by numeric id or by CVE id (e.g. /api/item/CVE-2026-12345).
import { cached, errorJson, json, type ApiContext } from "../../../src/shared/api";
import { rowToApi, type ItemRow } from "../../../src/shared/rows";

export const onRequestGet = (ctx: ApiContext) =>
  cached(ctx, async () => {
    const raw = String(ctx.params.id ?? "").slice(0, 200);
    const db = ctx.env.DB;
    let row: ItemRow | null = null;
    if (/^\d{1,12}$/.test(raw)) {
      row = await db.prepare("SELECT * FROM items WHERE id = ?1").bind(Number(raw)).first<ItemRow>();
    } else if (/^CVE-\d{4}-\d{4,7}$/i.test(raw)) {
      const cve = raw.toUpperCase();
      row =
        (await db.prepare("SELECT * FROM items WHERE uid = ?1").bind(cve).first<ItemRow>()) ??
        (await db
          .prepare("SELECT i.* FROM items i JOIN item_tags t ON t.item_id = i.id WHERE t.k = 'cve' AND t.v = ?1 ORDER BY i.tier_rank DESC LIMIT 1")
          .bind(cve)
          .first<ItemRow>());
    } else {
      return errorJson(400, "id must be numeric or a CVE id");
    }
    if (!row) return errorJson(404, "not found");
    const item = rowToApi(row);
    // Other items mentioning the same CVEs (bulletins, news, multi-CVE advisories).
    let related: ReturnType<typeof rowToApi>[] = [];
    if (item.cveIds.length) {
      const { results } = await db
        .prepare(
          `SELECT i.* FROM items i WHERE i.id != ?2 AND i.id IN (
             SELECT item_id FROM item_tags WHERE k = 'cve' AND v IN (SELECT value FROM json_each(?1)))
           ORDER BY i.published_at DESC LIMIT 20`,
        )
        .bind(JSON.stringify(item.cveIds.slice(0, 20)), row.id)
        .all<ItemRow>();
      related = results.map(rowToApi);
    }
    return json({ item, related }, { maxAge: 120 });
  });
