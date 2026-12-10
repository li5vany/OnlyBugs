// Mapping between D1 rows and domain objects (shared by Worker and API).

import type { ClassifiedItem } from "./classify";
import { ECOSYSTEM_LABELS, TECH_BY_ID } from "./taxonomy";
import type { ApiItem, Category, Link, Tier } from "./types";
import { TIER_RANK } from "./types";

export interface ItemRow {
  id: number;
  uid: string;
  title: string;
  summary: string;
  url: string;
  category: string;
  tier: string;
  tier_rank: number;
  base_rank: number;
  exploited: number;
  ransomware: number;
  has_exploit: number;
  patch_available: number | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  cvss_version: string | null;
  cvss_quality: number;
  epss: number | null;
  epss_percentile: number | null;
  epss_updated_at: string | null;
  vendor: string | null;
  products: string;
  ecosystem: string | null;
  packages: string;
  technologies: string;
  families: string;
  cwes: string;
  weaknesses: string;
  cve_ids: string;
  sources: string;
  links: string;
  primary_source: string;
  primary_quality: number;
  kev_date_added: string | null;
  kev_due_date: string | null;
  search_text: string;
  published_at: string;
  updated_at: string;
  first_seen_at: string;
  last_seen_at: string;
}

function arr<T = string>(s: string | null | undefined): T[] {
  if (!s) return [];
  try {
    const v = JSON.parse(s);
    return Array.isArray(v) ? (v as T[]) : [];
  } catch {
    return [];
  }
}

const bool = (n: number | null | undefined) => n === 1;
const nbool = (n: number | null | undefined) => (n == null ? null : n === 1);

export function rowToItem(r: ItemRow): ClassifiedItem {
  return {
    uid: r.uid,
    title: r.title,
    summary: r.summary,
    url: r.url,
    category: r.category as Category,
    tier: r.tier as Tier,
    baseRank: r.base_rank,
    exploited: bool(r.exploited),
    ransomware: bool(r.ransomware),
    hasExploit: bool(r.has_exploit),
    patchAvailable: nbool(r.patch_available),
    cvssScore: r.cvss_score,
    cvssVector: r.cvss_vector,
    cvssVersion: r.cvss_version,
    cvssQuality: r.cvss_quality,
    epss: r.epss,
    epssPercentile: r.epss_percentile,
    vendor: r.vendor,
    products: arr(r.products),
    ecosystem: r.ecosystem,
    packages: arr(r.packages),
    technologies: arr(r.technologies),
    families: arr(r.families),
    cwes: arr(r.cwes),
    weaknesses: arr(r.weaknesses),
    cveIds: arr(r.cve_ids),
    sources: arr(r.sources),
    links: arr<Link>(r.links),
    primarySource: r.primary_source,
    primaryQuality: r.primary_quality,
    kevDateAdded: r.kev_date_added,
    kevDueDate: r.kev_due_date,
    publishedAt: r.published_at,
    updatedAt: r.updated_at,
  };
}

export function rowToApi(r: ItemRow): ApiItem {
  const it = rowToItem(r);
  const { baseRank: _b, cvssQuality: _c, primaryQuality: _p, ...rest } = it;
  return { ...rest, id: r.id, epssUpdatedAt: r.epss_updated_at, firstSeenAt: r.first_seen_at };
}

/** Text indexed by FTS besides title/summary. */
export function searchText(it: ClassifiedItem): string {
  const techLabels = it.technologies.map((t) => TECH_BY_ID.get(t)?.label ?? t);
  return [
    it.cveIds.join(" "),
    it.vendor ?? "",
    it.products.join(" "),
    it.packages.join(" "),
    techLabels.join(" "),
    it.ecosystem ? ECOSYSTEM_LABELS[it.ecosystem] ?? it.ecosystem : "",
  ]
    .join(" ")
    .slice(0, 2000);
}

/** Tag pairs stored in item_tags. */
export function itemTags(it: ClassifiedItem): [string, string][] {
  const out: [string, string][] = [];
  for (const t of it.technologies) out.push(["tech", t]);
  for (const f of it.families) out.push(["family", f]);
  if (it.vendor) out.push(["vendor", it.vendor]);
  if (it.ecosystem) out.push(["eco", it.ecosystem]);
  for (const s of it.sources) out.push(["source", s]);
  for (const c of it.cveIds.slice(0, 50)) out.push(["cve", c]);
  for (const w of it.weaknesses) out.push(["weak", w]);
  return out;
}

export const ITEM_COLUMNS = [
  "uid",
  "title",
  "summary",
  "url",
  "category",
  "tier",
  "tier_rank",
  "base_rank",
  "exploited",
  "ransomware",
  "has_exploit",
  "patch_available",
  "cvss_score",
  "cvss_vector",
  "cvss_version",
  "cvss_quality",
  "epss",
  "epss_percentile",
  "vendor",
  "products",
  "ecosystem",
  "packages",
  "technologies",
  "families",
  "cwes",
  "weaknesses",
  "cve_ids",
  "sources",
  "links",
  "primary_source",
  "primary_quality",
  "kev_date_added",
  "kev_due_date",
  "search_text",
  "published_at",
  "updated_at",
] as const;

export function itemParams(it: ClassifiedItem): (string | number | null)[] {
  const b = (x: boolean) => (x ? 1 : 0);
  return [
    it.uid,
    it.title,
    it.summary,
    it.url,
    it.category,
    it.tier,
    TIER_RANK[it.tier],
    it.baseRank,
    b(it.exploited),
    b(it.ransomware),
    b(it.hasExploit),
    it.patchAvailable == null ? null : b(it.patchAvailable),
    it.cvssScore,
    it.cvssVector,
    it.cvssVersion,
    it.cvssQuality,
    it.epss,
    it.epssPercentile,
    it.vendor,
    JSON.stringify(it.products),
    it.ecosystem,
    JSON.stringify(it.packages),
    JSON.stringify(it.technologies),
    JSON.stringify(it.families),
    JSON.stringify(it.cwes),
    JSON.stringify(it.weaknesses),
    JSON.stringify(it.cveIds),
    JSON.stringify(it.sources),
    JSON.stringify(it.links),
    it.primarySource,
    it.primaryQuality,
    it.kevDateAdded,
    it.kevDueDate,
    searchText(it),
    it.publishedAt,
    it.updatedAt,
  ];
}
