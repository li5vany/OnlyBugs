// Shared domain types used by the ingestion Worker and the Pages Functions API.

export const TIERS = ["critical", "high", "medium", "low", "info"] as const;
export type Tier = (typeof TIERS)[number];

/** Numeric rank used for sorting and max() merging. critical = 5 ... info = 1. */
export const TIER_RANK: Record<Tier, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
export const RANK_TIER: Record<number, Tier> = { 5: "critical", 4: "high", 3: "medium", 2: "low", 1: "info" };

export const CATEGORIES = [
  "vulnerability",
  "advisory",
  "exploit",
  "threat",
  "breach",
  "outage",
  "bug",
  "news",
] as const;
export type Category = (typeof CATEGORIES)[number];

export interface Link {
  source: string;
  url: string;
  title?: string;
}

/**
 * What an adapter produces from a raw source record, before classification.
 * Adapters fill in whatever structured data the source offers; the classifier
 * derives the rest (tier, flags, technologies, weaknesses...).
 */
export interface RawItem {
  source: string; // source id (sources.ts)
  guid: string; // stable id inside the source
  title: string;
  summary?: string; // plain text (adapters strip HTML)
  url?: string;
  published?: string; // ISO 8601
  updated?: string; // ISO 8601
  categoryHint?: Category;
  cveIds?: string[];
  cvss?: { score: number; vector?: string; version?: string } | null;
  severity?: string | null; // vendor/GHSA severity word ("Critical", "moderate", "Important"...)
  vendor?: string | null;
  products?: string[];
  cpes?: string[]; // "vendor:product" pairs from CPE 2.3 strings
  ecosystem?: string | null; // GHSA ecosystem (npm, pip, maven...)
  packages?: string[];
  cwes?: string[]; // "CWE-79"
  exploited?: boolean;
  ransomware?: boolean;
  hasExploit?: boolean;
  patchAvailable?: boolean | null;
  kevDateAdded?: string | null;
  kevDueDate?: string | null;
  tags?: string[]; // feed <category> values etc., used for keyword matching only
}

/** A fully classified item, ready to be merged/upserted. */
export interface Item {
  uid: string; // canonical dedupe key: CVE id, or "u:<normalized url>" / "g:<source>:<guid>"
  title: string;
  summary: string;
  url: string;
  category: Category;
  tier: Tier;
  exploited: boolean;
  ransomware: boolean;
  hasExploit: boolean;
  patchAvailable: boolean | null;
  cvssScore: number | null;
  cvssVector: string | null;
  cvssVersion: string | null;
  epss: number | null;
  epssPercentile: number | null;
  vendor: string | null;
  products: string[];
  ecosystem: string | null;
  packages: string[];
  technologies: string[]; // taxonomy ids
  families: string[]; // taxonomy family ids
  cwes: string[];
  weaknesses: string[]; // coarse weakness classes
  cveIds: string[];
  sources: string[];
  links: Link[];
  primarySource: string;
  primaryQuality: number;
  kevDateAdded: string | null;
  kevDueDate: string | null;
  publishedAt: string;
  updatedAt: string;
}

/** Shape returned by the API for list/detail views. */
export interface ApiItem extends Omit<Item, "primaryQuality"> {
  id: number;
  epssUpdatedAt: string | null;
  firstSeenAt: string;
}

export type SourceKind = "kev" | "nvd" | "ghsa" | "rss" | "redhat" | "ransomware_live" | "epss";

export interface SourceDef {
  id: string;
  name: string;
  kind: SourceKind;
  url: string;
  /** Group shown in the UI ("structured", "vendor", "exploit", "intel", "news", "status"). */
  group: "structured" | "vendor" | "exploit" | "intel" | "news" | "status";
  /** Default category for items from this source (classifier may override for news). */
  category: Category;
  /** 0-100. Higher-quality sources win field conflicts during merge. */
  quality: number;
  /** Minimum minutes between fetches. */
  intervalMin: number;
  /** Optional vendor attributed to all items (e.g. "Microsoft" for MSRC). */
  vendor?: string;
  /** Technologies attributed to all items (taxonomy ids). */
  techs?: string[];
  /** Read at most this many bytes of the body (newest-first feeds). 0/undefined = default cap. */
  maxBytes?: number;
  /** Parse at most this many entries. */
  maxItems?: number;
  /** Items from this source are fixes (distro/vendor patches): patch_available = true. */
  impliesPatch?: boolean;
  /** Merge into a CVE row only when the CVE id appears in the title (news-like sources). */
  cveInTitleOnly?: boolean;
  enabled?: boolean;
  /** Extra request headers. */
  headers?: Record<string, string>;
  /** Free-form note shown in README / sources API. */
  note?: string;
}
