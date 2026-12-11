// Daily critical digest: window, query and ordering, shared by the /digest.xml Pages Function and tests.
//
// Window: items whose critical_at (migration 0003: the first time the item was critical in OnlyBugs,
// set by the upsert in src/worker/store.ts and never changed afterwards) lies in [D-1 16:00Z, D 16:00Z).
// Consecutive windows tile exactly, and critical_at is OnlyBugs' own clock, so an item appears in exactly
// one window: never missed because a feed published it late, never repeated because a feed edited it.
import { SOURCE_BY_ID } from "./sources";
import { TECH_BY_ID, canonicalVendor } from "./taxonomy";
import { TIER_RANK } from "./types";

export const DIGEST_MAX_ITEMS = 100;
/** primaryTech of items with no technology, vendor or product; always sorted last. */
export const UNCLASSIFIED_TECH = "Sin clasificar";
/** Hour (UTC) at which each digest window ends: 16:00Z = 12:00 AST. */
export const WINDOW_END_HOUR_UTC = 16;
const DAY_MS = 86_400_000;

export interface DigestItem {
  uid: string;
  title: string;
  url: string;
  cveIds: string[];
  cvssScore: number | null;
  epss: number | null;
  exploited: boolean;
  ransomware: boolean;
  vendor: string | null;
  products: string[];
  /** Human labels of the affected technologies (deduped, unknown ids dropped). */
  technologies: string[];
  /** First technology label; else canonical vendor (+ first product); else "Sin clasificar". */
  primaryTech: string;
  source: string;
  /** critical_at, or first_seen_at for critical rows written before migration 0003. */
  criticalAt: string;
}

export interface DigestWindow {
  /** UTC date (YYYY-MM-DD) of the window end. */
  date: string;
  startIso: string;
  endIso: string;
}

interface DigestRow {
  uid: string;
  title: string;
  url: string;
  cve_ids: string;
  cvss_score: number | null;
  epss: number | null;
  exploited: number;
  ransomware: number;
  vendor: string | null;
  products: string;
  technologies: string;
  primary_source: string;
  critical_at: string;
  total: number;
}

function windowEndingAt(endMs: number): DigestWindow {
  return {
    date: new Date(endMs).toISOString().slice(0, 10),
    startIso: new Date(endMs - DAY_MS).toISOString(),
    endIso: new Date(endMs).toISOString(),
  };
}

/** The most recent completed window: ends today 16:00Z if now >= 16:00Z, else yesterday 16:00Z. */
export function latestCompletedWindow(now: number | Date = Date.now()): DigestWindow {
  const t = new Date(now);
  let end = Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), t.getUTCDate(), WINDOW_END_HOUR_UTC);
  if (t.getTime() < end) end -= DAY_MS;
  return windowEndingAt(end);
}

/** Window ending at 16:00Z on the given YYYY-MM-DD; null if the string is not a real calendar date. */
export function windowForDate(date: string): DigestWindow | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const end = Date.UTC(y, mo - 1, d, WINDOW_END_HOUR_UTC);
  if (new Date(end).toISOString().slice(0, 10) !== date) return null;
  return windowEndingAt(end);
}

// COALESCE(critical_at, first_seen_at) covers critical rows written by a Worker version older than
// migration 0003 (deploy window between the migration and the new code).
const ITEMS_SQL = `SELECT uid, title, url, cve_ids, cvss_score, epss, exploited, ransomware, vendor, products, technologies, primary_source,
       COALESCE(critical_at, first_seen_at) AS critical_at, COUNT(*) OVER () AS total
  FROM items
 WHERE tier_rank = ?3 AND tier = 'critical'
   AND COALESCE(critical_at, first_seen_at) >= ?1 AND COALESCE(critical_at, first_seen_at) < ?2
 ORDER BY exploited DESC, cvss_score IS NULL, cvss_score DESC, epss DESC, uid
 LIMIT ?4`;

function jsonArr(s: string | null | undefined): string[] {
  if (!s) return [];
  try {
    const v = JSON.parse(s);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** Tech ids -> human labels, deduped, unknown ids dropped. */
export function techLabels(ids: string[]): string[] {
  const out: string[] = [];
  for (const id of ids) {
    const label = TECH_BY_ID.get(id)?.label;
    if (label && !out.includes(label)) out.push(label);
  }
  return out;
}

/** First tech label; else canonical vendor (+ first product); else "Sin clasificar". */
export function derivePrimaryTech(technologies: string[], vendor: string | null, products: string[]): string {
  if (technologies.length) return technologies[0];
  const v = canonicalVendor(vendor);
  if (!v) return UNCLASSIFIED_TECH;
  return products[0] ? `${v} ${products[0]}` : v;
}

/** Grouped by primaryTech (case-insensitive, "Sin clasificar" last); within a group: exploited, CVSS (nulls last), EPSS, uid. */
export function sortDigestItems(items: DigestItem[]): DigestItem[] {
  const unclassified = (i: DigestItem) => Number(i.primaryTech === UNCLASSIFIED_TECH);
  return [...items].sort(
    (a, b) =>
      unclassified(a) - unclassified(b) ||
      a.primaryTech.localeCompare(b.primaryTech, undefined, { sensitivity: "base" }) ||
      Number(b.exploited) - Number(a.exploited) ||
      (b.cvssScore ?? -1) - (a.cvssScore ?? -1) ||
      (b.epss ?? -1) - (a.epss ?? -1) ||
      (a.uid < b.uid ? -1 : a.uid > b.uid ? 1 : 0),
  );
}

export async function loadDigestItems(db: D1Database, w: DigestWindow, limit = DIGEST_MAX_ITEMS): Promise<{ items: DigestItem[]; total: number }> {
  const { results } = await db.prepare(ITEMS_SQL).bind(w.startIso, w.endIso, TIER_RANK.critical, limit).all<DigestRow>();
  const rows = results ?? [];
  const items: DigestItem[] = rows.map((r) => {
    const technologies = techLabels(jsonArr(r.technologies));
    const products = jsonArr(r.products);
    return {
    uid: r.uid,
    title: r.title,
    url: r.url,
    cveIds: jsonArr(r.cve_ids),
    cvssScore: r.cvss_score,
    epss: r.epss,
    exploited: r.exploited === 1,
    ransomware: r.ransomware === 1,
    vendor: r.vendor,
    products,
    technologies,
    primaryTech: derivePrimaryTech(technologies, r.vendor, products),
    source: SOURCE_BY_ID.get(r.primary_source)?.name ?? r.primary_source,
    criticalAt: r.critical_at,
    };
  });
  return { items: sortDigestItems(items), total: rows.length ? Math.max(Number(rows[0].total) || 0, rows.length) : 0 };
}

// ---------------------------------------------------------------- RSS rendering

/** XML-escape and strip characters that are invalid in XML 1.0 (same approach as functions/feed.xml.ts). */
export const xmlEsc = (s: string): string =>
  s
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f￾￿]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

/** Only absolute http(s) URLs are linked. */
export function safeHttpUrl(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const p = new URL(u.trim());
    return p.protocol === "http:" || p.protocol === "https:" ? p.href : null;
  } catch {
    return null;
  }
}

function describe(it: DigestItem): string {
  const parts: string[] = [];
  if (it.cveIds.length) parts.push(it.cveIds.slice(0, 5).join(", ") + (it.cveIds.length > 5 ? ` +${it.cveIds.length - 5}` : ""));
  if (it.cvssScore != null) parts.push(`CVSS ${it.cvssScore.toFixed(1)}`);
  if (it.epss != null) parts.push(`EPSS ${(it.epss * 100).toFixed(1)}%`);
  const who = [it.vendor, it.products.slice(0, 3).join(", ")].filter(Boolean).join(" / ");
  if (who) parts.push(who);
  if (it.source) parts.push(`source: ${it.source}`);
  return parts.join(" | ");
}

function pubDate(iso: string): string {
  const d = new Date(iso);
  return (Number.isNaN(d.getTime()) ? new Date(0) : d).toUTCString();
}

export function renderDigestRss(items: DigestItem[], w: DigestWindow, origin: string, selfUrl: string): string {
  const site = origin.replace(/\/+$/, "");
  const rows = items.map((it) => {
    const badges = `${it.exploited ? "[EXPLOITED] " : ""}${it.ransomware ? "[RANSOMWARE] " : ""}`;
    const link = safeHttpUrl(it.url) ?? `${site}/?id=${encodeURIComponent(it.uid)}`;
    const categories = (it.technologies.length ? it.technologies : [it.primaryTech]).map((t) => `<category>${xmlEsc(t)}</category>`).join("\n");
    return `<item>
<title>${xmlEsc(`${badges}${it.title.replace(/\s+/g, " ").trim()}`)}</title>
<link>${xmlEsc(link)}</link>
<guid isPermaLink="false">${xmlEsc(it.uid)}</guid>
<pubDate>${pubDate(it.criticalAt)}</pubDate>
${categories}
<description>${xmlEsc(`${it.primaryTech} | ${describe(it)}`)}</description>
</item>`;
  });
  const fmt = (iso: string) => `${iso.slice(0, 16).replace("T", " ")} UTC`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
<channel>
<title>${xmlEsc(`OnlyBugs daily critical digest — ${w.date}`)}</title>
<link>${xmlEsc(`${site}/?tier=critical`)}</link>
<atom:link href="${xmlEsc(selfUrl)}" rel="self" type="application/rss+xml"/>
<description>${xmlEsc(`Critical vulnerabilities that entered OnlyBugs or became critical from ${fmt(w.startIso)} to ${fmt(w.endIso)} (exclusive).`)}</description>
<lastBuildDate>${new Date().toUTCString()}</lastBuildDate>
${rows.join("\n")}
</channel>
</rss>`;
}
