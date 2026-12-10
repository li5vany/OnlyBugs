// GET /feed.xml -- RSS 2.0 of the newest items matching the same filters as /api/items.
// Lets users subscribe to a filtered view (e.g. /feed.xml?tier=critical&tech=fortinet) before email exists.
import { cached, type ApiContext } from "../src/shared/api";
import { buildWhere, filtersToSearch, parseFilters } from "../src/shared/query";
import { rowToApi, type ItemRow } from "../src/shared/rows";

const esc = (s: string) =>
  s
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

export const onRequestGet = (ctx: ApiContext) =>
  cached(ctx, async () => {
    const url = new URL(ctx.request.url);
    const f = parseFilters(url.searchParams);
    const w = buildWhere(f);
    const { results } = await ctx.env.DB.prepare(`SELECT i.* FROM items i ${w.sql} ORDER BY i.published_at DESC, i.id DESC LIMIT 50`)
      .bind(...w.params)
      .all<ItemRow>();
    const qs = filtersToSearch(f).toString();
    const site = `${url.origin}/${qs ? "?" + qs : ""}`;
    const items = results.map(rowToApi).map((it) => {
      const flags = [it.exploited ? "EXPLOITED" : "", it.ransomware ? "RANSOMWARE" : ""].filter(Boolean).join(" ");
      const meta = [
        `[${it.tier.toUpperCase()}]`,
        flags,
        it.cvssScore != null ? `CVSS ${it.cvssScore}` : "",
        it.epss != null ? `EPSS ${(it.epss * 100).toFixed(1)}%` : "",
        it.vendor ?? "",
      ]
        .filter(Boolean)
        .join(" · ");
      const link = it.url || `${url.origin}/?id=${it.id}`;
      return `<item>
<title>${esc(`[${it.tier.toUpperCase()}] ${it.title}`)}</title>
<link>${esc(link)}</link>
<guid isPermaLink="false">onlybugs-${it.id}-${esc(it.updatedAt)}</guid>
<pubDate>${new Date(it.publishedAt).toUTCString()}</pubDate>
<description>${esc(`${meta}\n\n${it.summary}`)}</description>
${[it.category, ...it.technologies].map((c) => `<category>${esc(c)}</category>`).join("")}
</item>`;
    });
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
<channel>
<title>${esc(`OnlyBugs${qs ? " (filtered)" : ""}`)}</title>
<link>${esc(site)}</link>
<atom:link href="${esc(url.toString())}" rel="self" type="application/rss+xml"/>
<description>Vulnerabilities, exploits, threats and outages aggregated by OnlyBugs</description>
<lastBuildDate>${new Date().toUTCString()}</lastBuildDate>
${items.join("\n")}
</channel>
</rss>`;
    return new Response(xml, {
      headers: {
        "content-type": "application/rss+xml; charset=utf-8",
        "cache-control": "public, max-age=300, s-maxage=600",
        "x-content-type-options": "nosniff",
      },
    });
  });
