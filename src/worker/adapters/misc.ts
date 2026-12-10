import { toIso, truncate } from "../../shared/text";
import type { RawItem } from "../../shared/types";
import { conditionalFetch, quickHash } from "../fetcher";
import { selectNew } from "./select";
import type { Adapter, AdapterResult } from "./types";

// ---------------------------------------------------------------- Red Hat Security Data API

interface RedHatCve {
  CVE: string;
  severity?: string;
  public_date?: string;
  bugzilla_description?: string;
  cvss3_score?: string | null;
  cvss3_scoring_vector?: string | null;
  cvss_score?: number | null;
  CWE?: string | null;
  affected_packages?: string[];
  advisories?: string[];
}

export function redhatToRaw(r: RedHatCve, sourceId: string): RawItem {
  // "geos: geos: Denial of Service via ..." -> "geos: Denial of Service via ..."
  let title = (r.bugzilla_description ?? r.CVE).trim();
  const m = /^([^:]{1,60}): \1: /.exec(title);
  if (m) title = title.slice(m[1].length + 2);
  const score = r.cvss3_score ? Number.parseFloat(r.cvss3_score) : r.cvss_score ?? null;
  const pkgs = (r.affected_packages ?? []).map((p) => p.split(/-\d/)[0]).filter(Boolean);
  return {
    source: sourceId,
    guid: r.CVE,
    title: `${r.CVE}: ${truncate(title, 160)}`,
    summary: title,
    url: `https://access.redhat.com/security/cve/${r.CVE}`,
    published: toIso(r.public_date) ?? undefined,
    cveIds: [r.CVE],
    cvss: score && Number.isFinite(score) ? { score, vector: r.cvss3_scoring_vector ?? undefined, version: "3.1" } : null,
    severity: r.severity ?? null,
    cwes: (r.CWE ?? "").match(/CWE-\d+/g) ?? [],
    packages: [...new Set(pkgs)].slice(0, 10),
    products: [...new Set(pkgs)].slice(0, 10),
    patchAvailable: r.advisories && r.advisories.length ? true : null,
  };
}

interface RedHatCursor {
  /** YYYY-MM-DD passed as `after` (date-granular, results newest-first). */
  after: string;
  /** Next page to fetch within this `after` window. */
  page: number;
  /** Newest public_date seen in this window. */
  max?: string;
  /** Page size fixed when the window started: page numbers are only meaningful with a constant
   *  page size, so a changed per-run limit must not change it mid-window (it would skip or repeat rows). */
  perPage?: number;
}

function parseRedHatCursor(c: string | null): RedHatCursor | null {
  if (!c) return null;
  if (c.startsWith("{")) {
    try {
      return JSON.parse(c) as RedHatCursor;
    } catch {
      return null;
    }
  }
  return { after: c.slice(0, 10), page: 1 }; // legacy ISO cursor
}

/**
 * Pages through `?after=<date>&per_page=N&page=P` (newest-first). A full page means
 * there is more: the next run fetches page P+1 of the same window. When a short page
 * ends the window, the next window starts one day before the newest date seen (the
 * filter is date-granular). Bootstrap takes only the first page.
 */
export const redhatAdapter: Adapter = async ({ src, state, now, limit, bootstrap }) => {
  const prev = parseRedHatCursor(state.cursor);
  const win: RedHatCursor = prev ?? { after: new Date(now.getTime() - 2 * 86400_000).toISOString().slice(0, 10), page: 1 };
  // Reuse the window's page size while paging (page > 1); choose a new one only when a window starts.
  const perPage = win.page > 1 && win.perPage ? win.perPage : Math.max(1, Math.min(limit, 100));
  const u = new URL(src.url);
  u.searchParams.set("after", win.after);
  u.searchParams.set("per_page", String(perPage));
  u.searchParams.set("page", String(win.page));
  const res = await conditionalFetch(u.toString(), { maxBytes: 0, accept: "application/json" });
  const list = JSON.parse(res.text) as RedHatCve[];
  if (!Array.isArray(list)) throw new Error("Red Hat: unexpected response");
  let max = win.max ?? "";
  for (const r of list) {
    const d = r.public_date ? toIso(r.public_date) : null;
    if (d && d > max) max = d > now.toISOString() ? now.toISOString() : d;
  }
  const items = list.map((r) => redhatToRaw(r, src.id));
  const full = list.length >= perPage && !bootstrap;
  const next: RedHatCursor = full
    ? { after: win.after, page: win.page + 1, max: max || undefined, perPage }
    : { after: max ? new Date(Date.parse(max) - 86400_000).toISOString().slice(0, 10) : win.after, page: 1 };
  return {
    items,
    status: res.status,
    bytes: res.bytes,
    cursor: JSON.stringify(next),
    again: full,
    note: `after=${win.after} page ${win.page}: ${list.length}${full ? " (full, continuing)" : ""}`,
  };
};

// ---------------------------------------------------------------- ransomware.live

interface RansomVictim {
  victim?: string;
  group?: string;
  attackdate?: string;
  discovered?: string;
  country?: string;
  activity?: string;
  description?: string;
  domain?: string;
  url?: string;
}

export function victimToRaw(v: RansomVictim, sourceId: string): RawItem | null {
  if (!v.victim || !v.group) return null;
  const sector = v.activity && v.activity !== "Not Found" && v.activity !== "Other" ? ` (${v.activity})` : "";
  const country = v.country ? `, ${v.country}` : "";
  return {
    source: sourceId,
    guid: `${v.group}:${v.victim}`,
    title: `Ransomware: ${v.victim}${sector}${country} claimed by ${v.group}`,
    summary: truncate((v.description ?? "").trim(), 400),
    url: v.url,
    published: toIso(v.discovered ?? v.attackdate) ?? undefined,
    categoryHint: "breach",
    ransomware: true,
    tags: [v.group, v.activity ?? ""],
  };
}

/**
 * The endpoint returns a sliding window of the ~100 most recent victims (no paging).
 * Entries newer than the cursor are processed oldest-first; when the per-run limit cuts
 * them, the run continues on the next invocation (validators/hash are not stored).
 */
export const ransomwareLiveAdapter: Adapter = async ({ src, state, limit, bootstrap, now }) => {
  const res = await conditionalFetch(src.url, { etag: state.etag, lastModified: state.last_modified, maxBytes: 0, accept: "application/json" });
  if (res.notModified) return { items: [], status: 304, bytes: 0, notModified: true };
  const hash = quickHash(res.text);
  if (hash === state.content_hash) return { items: [], status: res.status, bytes: res.bytes, unchanged: true, contentHash: hash };
  const list = JSON.parse(res.text) as RansomVictim[];
  if (!Array.isArray(list)) throw new Error("ransomware.live: unexpected response");
  const max = Math.min(limit, src.maxItems ?? 40);
  const sel = selectNew(list, (v) => toIso(v.discovered ?? v.attackdate ?? null), state.cursor, max, {
    bootstrap: !!bootstrap,
    nowIso: now.toISOString(),
  });
  const items = sel.selected.map((v) => victimToRaw(v, src.id)).filter((r): r is NonNullable<typeof r> => !!r);
  const out: AdapterResult = { items, status: res.status, bytes: res.bytes, cursor: sel.cursor };
  if (sel.cut) {
    out.again = true;
    out.clearValidators = true;
    out.note = "limit reached, continuing next run";
  } else {
    out.etag = res.etag;
    out.lastModified = res.lastModified;
    out.contentHash = hash;
  }
  return out;
};
