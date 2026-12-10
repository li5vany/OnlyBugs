// Query-string -> parameterized SQL for the read API (Pages Functions).
// Every user value is bound as a parameter; lists go through json_each(?) so a
// filter costs one bound parameter regardless of its length (D1 max is 100).

import { CATEGORIES, TIERS } from "./types";

export type TagDim = "tech" | "family" | "vendor" | "eco" | "source" | "weak" | "cve";
export type Dim = "tier" | "category" | TagDim;

export const TAG_DIMS: TagDim[] = ["tech", "family", "vendor", "eco", "source", "weak", "cve"];
export const FACET_DIMS: Dim[] = ["tier", "category", "tech", "family", "vendor", "eco", "source", "weak"];

export interface Filters {
  tier: string[];
  category: string[];
  tags: Partial<Record<TagDim, string[]>>;
  exploited?: boolean;
  ransomware?: boolean;
  hasExploit?: boolean;
  patch?: boolean;
  q?: string;
  since?: string;
  until?: string;
  minEpss?: number;
  minCvss?: number;
}

export type Sort = "newest" | "updated" | "severity" | "epss" | "cvss";

export interface ListQuery {
  filters: Filters;
  sort: Sort;
  page: number;
  limit: number;
}

const MAX_LIST = 25;
export const MAX_LIMIT = 100;
export const MAX_PAGE = 100;

function list(sp: URLSearchParams, key: string, max = MAX_LIST): string[] {
  const vals = sp.getAll(key).flatMap((v) => v.split(","));
  return [...new Set(vals.map((v) => v.trim()).filter((v) => v && v.length <= 120))].slice(0, max);
}

function flag(sp: URLSearchParams, key: string): boolean | undefined {
  const v = sp.get(key);
  if (v == null || v === "") return undefined;
  if (/^(1|true|yes)$/i.test(v)) return true;
  if (/^(0|false|no)$/i.test(v)) return false;
  return undefined;
}

function num(sp: URLSearchParams, key: string, min: number, max: number): number | undefined {
  const v = sp.get(key);
  if (v == null || v === "") return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : undefined;
}

/** "24h", "7d", "2w", or an ISO date -> ISO timestamp. */
export function parseTime(v: string | null, now = Date.now()): string | undefined {
  if (!v) return undefined;
  const rel = /^(\d{1,4})\s*([hdwm])$/i.exec(v.trim());
  if (rel) {
    const n = Number(rel[1]);
    const unit = rel[2].toLowerCase();
    const ms = unit === "h" ? 3600_000 : unit === "d" ? 86400_000 : unit === "w" ? 7 * 86400_000 : 30 * 86400_000;
    return new Date(now - n * ms).toISOString();
  }
  const t = Date.parse(v);
  return Number.isNaN(t) ? undefined : new Date(t).toISOString();
}

export function parseFilters(sp: URLSearchParams): Filters {
  const tags: Partial<Record<TagDim, string[]>> = {};
  for (const d of TAG_DIMS) {
    const vals = list(sp, d === "eco" ? "ecosystem" : d).concat(d === "eco" ? list(sp, "eco") : []);
    if (vals.length) tags[d] = d === "cve" ? vals.map((v) => v.toUpperCase()) : d === "eco" ? vals.map((v) => v.toLowerCase()) : vals;
  }
  const q = (sp.get("q") ?? "").trim().slice(0, 200);
  return {
    tier: list(sp, "tier").filter((t) => (TIERS as readonly string[]).includes(t)),
    category: list(sp, "category").filter((c) => (CATEGORIES as readonly string[]).includes(c)),
    tags,
    exploited: flag(sp, "exploited"),
    ransomware: flag(sp, "ransomware"),
    hasExploit: flag(sp, "has_exploit"),
    patch: flag(sp, "patch"),
    q: q || undefined,
    since: parseTime(sp.get("since")),
    until: parseTime(sp.get("until")),
    minEpss: num(sp, "min_epss", 0, 1),
    minCvss: num(sp, "min_cvss", 0, 10),
  };
}

export function parseListQuery(sp: URLSearchParams): ListQuery {
  const s = sp.get("sort");
  const sort: Sort = s === "severity" || s === "epss" || s === "cvss" || s === "updated" ? s : "newest";
  const page = Math.floor(num(sp, "page", 1, MAX_PAGE) ?? 1);
  const limit = Math.floor(num(sp, "limit", 1, MAX_LIMIT) ?? 30);
  return { filters: parseFilters(sp), sort, page, limit };
}

/** Build an FTS5 MATCH expression from free text: each word becomes a quoted prefix term (implicit AND). */
export function ftsQuery(q: string): string | null {
  const toks = q.match(/[\p{L}\p{N}][\p{L}\p{N}._-]*/gu) ?? [];
  const terms = toks.slice(0, 8).map((t) => `"${t.replace(/"/g, "")}"*`);
  return terms.length ? terms.join(" ") : null;
}

export interface SqlPart {
  sql: string;
  params: unknown[];
}

/** WHERE clause (over alias `i`) for the given filters, optionally ignoring one dimension (for facet counts). */
export function buildWhere(f: Filters, exclude?: Dim): SqlPart {
  const where: string[] = [];
  const params: unknown[] = [];
  const p = (v: unknown) => {
    params.push(v);
    return `?${params.length}`;
  };
  if (f.tier.length && exclude !== "tier") where.push(`i.tier IN (SELECT value FROM json_each(${p(JSON.stringify(f.tier))}))`);
  if (f.category.length && exclude !== "category") where.push(`i.category IN (SELECT value FROM json_each(${p(JSON.stringify(f.category))}))`);
  for (const d of TAG_DIMS) {
    const vals = f.tags[d];
    if (!vals?.length || exclude === d) continue;
    where.push(`i.id IN (SELECT item_id FROM item_tags WHERE k = ${p(d)} AND v IN (SELECT value FROM json_each(${p(JSON.stringify(vals))})))`);
  }
  if (f.exploited !== undefined) where.push(`i.exploited = ${p(f.exploited ? 1 : 0)}`);
  if (f.ransomware !== undefined) where.push(`i.ransomware = ${p(f.ransomware ? 1 : 0)}`);
  if (f.hasExploit !== undefined) where.push(`i.has_exploit = ${p(f.hasExploit ? 1 : 0)}`);
  if (f.patch !== undefined) where.push(`i.patch_available = ${p(f.patch ? 1 : 0)}`);
  if (f.since) where.push(`i.published_at >= ${p(f.since)}`);
  if (f.until) where.push(`i.published_at <= ${p(f.until)}`);
  if (f.minEpss !== undefined) where.push(`i.epss >= ${p(f.minEpss)}`);
  if (f.minCvss !== undefined) where.push(`i.cvss_score >= ${p(f.minCvss)}`);
  if (f.q) {
    const fts = ftsQuery(f.q);
    const cves = f.q.match(/CVE-\d{4}-\d{4,7}/gi);
    if (cves && cves.length === 1 && f.q.trim().length === cves[0].length) {
      // Exact CVE lookup: use the tag index (faster + exact).
      where.push(`i.id IN (SELECT item_id FROM item_tags WHERE k = 'cve' AND v = ${p(cves[0].toUpperCase())})`);
    } else if (fts) {
      where.push(`i.id IN (SELECT rowid FROM items_fts WHERE items_fts MATCH ${p(fts)})`);
    }
  }
  return { sql: where.length ? `WHERE ${where.join(" AND ")}` : "", params };
}

export function orderBy(sort: Sort): string {
  switch (sort) {
    case "updated":
      return "ORDER BY i.updated_at DESC, i.id DESC";
    case "severity":
      return "ORDER BY i.tier_rank DESC, i.exploited DESC, COALESCE(i.cvss_score, 0) DESC, i.published_at DESC, i.id DESC";
    case "epss":
      return "ORDER BY i.epss IS NULL, i.epss DESC, i.published_at DESC, i.id DESC";
    case "cvss":
      return "ORDER BY i.cvss_score IS NULL, i.cvss_score DESC, i.published_at DESC, i.id DESC";
    default:
      return "ORDER BY i.published_at DESC, i.id DESC";
  }
}

/** Canonical query string for links (e.g. RSS self link / next page). */
export function filtersToSearch(f: Filters): URLSearchParams {
  const sp = new URLSearchParams();
  if (f.tier.length) sp.set("tier", f.tier.join(","));
  if (f.category.length) sp.set("category", f.category.join(","));
  for (const d of TAG_DIMS) if (f.tags[d]?.length) sp.set(d === "eco" ? "ecosystem" : d, f.tags[d]!.join(","));
  if (f.exploited !== undefined) sp.set("exploited", f.exploited ? "1" : "0");
  if (f.ransomware !== undefined) sp.set("ransomware", f.ransomware ? "1" : "0");
  if (f.q) sp.set("q", f.q);
  return sp;
}
