import { cpePair } from "../../shared/classify";
import { toIso, truncate } from "../../shared/text";
import type { RawItem } from "../../shared/types";
import { intEnv } from "../env";
import { conditionalFetch } from "../fetcher";
import type { Adapter } from "./types";

// Minimal typing of the NVD CVE API 2.0 response.
interface CvssData {
  version?: string;
  vectorString?: string;
  baseScore?: number;
  baseSeverity?: string;
}
interface CvssMetric {
  source?: string;
  type?: "Primary" | "Secondary";
  cvssData?: CvssData;
  baseSeverity?: string; // v2 puts it here
}
export interface NvdCve {
  id: string;
  published?: string;
  lastModified?: string;
  vulnStatus?: string;
  descriptions?: { lang: string; value: string }[];
  metrics?: Record<string, CvssMetric[] | undefined>;
  weaknesses?: { description?: { lang: string; value: string }[] }[];
  configurations?: { nodes?: { cpeMatch?: { vulnerable?: boolean; criteria?: string }[] }[] }[];
  references?: { url: string; tags?: string[] }[];
  cisaExploitAdd?: string;
  cisaActionDue?: string;
  cisaVulnerabilityName?: string;
  affected?: { affectedData?: { vendor?: string; product?: string }[] }[];
}

const ORDER = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"];

export function bestCvss(metrics: NvdCve["metrics"]): { score: number; vector?: string; version?: string; severity?: string } | null {
  if (!metrics) return null;
  for (const k of ORDER) {
    const list = metrics[k];
    if (!list?.length) continue;
    const m = list.find((x) => x.type === "Primary") ?? list[0];
    const d = m.cvssData;
    if (d?.baseScore != null) return { score: d.baseScore, vector: d.vectorString, version: d.version, severity: d.baseSeverity ?? m.baseSeverity };
  }
  return null;
}

export function nvdToRaw(c: NvdCve, sourceId: string): RawItem | null {
  if (c.vulnStatus === "Rejected") return null;
  const desc = c.descriptions?.find((d) => d.lang === "en")?.value ?? c.descriptions?.[0]?.value ?? "";
  if (/^\*\*\s*REJECT/i.test(desc)) return null;
  const cvss = bestCvss(c.metrics);
  const cpes = new Set<string>();
  for (const cfg of c.configurations ?? [])
    for (const n of cfg.nodes ?? [])
      for (const m of n.cpeMatch ?? []) {
        if (m.vulnerable === false || !m.criteria) continue;
        const p = cpePair(m.criteria);
        if (p) cpes.add(p);
      }
  const products = new Set<string>();
  let vendor: string | null = null;
  for (const a of c.affected ?? [])
    for (const d of a.affectedData ?? []) {
      if (d.product && d.product !== "n/a") products.add(d.product);
      if (!vendor && d.vendor && d.vendor !== "n/a") vendor = d.vendor;
    }
  for (const p of cpes) {
    const [v, prod] = p.split(":");
    if (!vendor) vendor = v;
    if (prod && products.size < 10) products.add(prod.replace(/_/g, " "));
  }
  const cwes: string[] = [];
  for (const w of c.weaknesses ?? []) for (const d of w.description ?? []) if (/^CWE-\d+$/.test(d.value)) cwes.push(d.value);
  const refs = c.references ?? [];
  const hasExploit = refs.some((r) => r.tags?.includes("Exploit"));
  const patch = refs.some((r) => r.tags?.includes("Patch")) || null;
  const firstSentence = desc.split(/(?<=\.)\s/)[0] ?? desc;
  return {
    source: sourceId,
    guid: c.id,
    title: `${c.id}: ${truncate(c.cisaVulnerabilityName || firstSentence, 150)}`,
    summary: desc,
    url: `https://nvd.nist.gov/vuln/detail/${c.id}`,
    published: toIso(c.published) ?? undefined,
    updated: toIso(c.lastModified) ?? undefined,
    cveIds: [c.id],
    cvss: cvss ? { score: cvss.score, vector: cvss.vector, version: cvss.version } : null,
    severity: cvss?.severity ?? null,
    vendor,
    products: [...products],
    cpes: [...cpes].slice(0, 30),
    cwes,
    exploited: !!c.cisaExploitAdd,
    kevDateAdded: c.cisaExploitAdd ?? null,
    kevDueDate: c.cisaActionDue ?? null,
    hasExploit,
    patchAvailable: patch,
  };
}

function nvdDate(d: Date): string {
  // NVD wants e.g. 2026-11-20T00:00:00.000 (UTC, no zone) or with offset; use explicit Z-less UTC.
  return d.toISOString().replace("Z", "");
}

interface NvdWindow {
  start: string; // window start (ISO)
  end?: string; // window end while paging
  index: number;
}

/** Two independent windows: newly *published* CVEs, and recently *modified* ones (later CVSS/CPE/KEV data). */
interface NvdCursor {
  pub: NvdWindow;
  mod?: NvdWindow;
  /** Which window the next non-paging run uses. */
  turn?: "pub" | "mod";
}

function parseNvdCursor(c: string | null): NvdCursor | null {
  if (!c) return null;
  try {
    const j = JSON.parse(c) as NvdCursor & NvdWindow;
    if (j.pub) return j;
    if (j.start) return { pub: { start: j.start, end: j.end, index: j.index ?? 0 } }; // legacy single-window cursor
  } catch {
    /* ignore */
  }
  return null;
}

/**
 * One API request per invocation (NVD allows 5 requests / 30 s without a key).
 * Alternates between the *published* window (new CVEs) and the *lastModified* window
 * (CVEs re-analysed later: CVSS, CPE, KEV fields). Each window keeps its own paging
 * state and runs strictly alternate. When a window is exhausted the next one starts 2 h before its end (NVD lag).
 * Results from the modified window are update-only: they refresh CVE rows we already
 * have instead of importing thousands of re-analysed old CVEs.
 */
export const nvdAdapter: Adapter = async ({ src, env, state, now, limit }) => {
  const perPage = Math.min(limit, intEnv(env.NVD_RESULTS_PER_PAGE, 25, 1, 2000));
  const cur = parseNvdCursor(state.cursor) ?? { pub: { start: new Date(now.getTime() - 2 * 86400_000).toISOString(), index: 0 } };
  if (!cur.mod) cur.mod = { start: new Date(now.getTime() - 86400_000).toISOString(), index: 0 };
  const mode: "pub" | "mod" = cur.turn ?? "pub";
  const w = cur[mode]!;

  const maxWindowMs = 110 * 86400_000; // API limit is 120 days
  let start = new Date(w.start);
  if (now.getTime() - start.getTime() > maxWindowMs) start = new Date(now.getTime() - maxWindowMs);
  const end = w.end ? new Date(w.end) : now;
  const index = w.index ?? 0;

  const u = new URL(src.url);
  u.searchParams.set(mode === "pub" ? "pubStartDate" : "lastModStartDate", nvdDate(start));
  u.searchParams.set(mode === "pub" ? "pubEndDate" : "lastModEndDate", nvdDate(end));
  u.searchParams.set("resultsPerPage", String(perPage));
  u.searchParams.set("startIndex", String(index));
  const headers: Record<string, string> = {};
  if (env.NVD_API_KEY) headers.apiKey = env.NVD_API_KEY;

  const res = await conditionalFetch(u.toString(), { maxBytes: 0, headers, accept: "application/json", timeoutMs: 30_000 });
  const data = JSON.parse(res.text) as { totalResults?: number; vulnerabilities?: { cve: NvdCve }[] };
  const vulns = data.vulnerabilities ?? [];
  const items: RawItem[] = [];
  for (const v of vulns) {
    const r = nvdToRaw(v.cve, src.id);
    if (r) items.push(r);
  }
  const total = data.totalResults ?? 0;
  const nextIndex = index + vulns.length;
  const paging = nextIndex < total && vulns.length > 0;
  cur[mode] = paging
    ? { start: start.toISOString(), end: end.toISOString(), index: nextIndex }
    : { start: new Date(end.getTime() - 2 * 3600_000).toISOString(), index: 0 };
  cur.turn = mode === "pub" ? "mod" : "pub"; // strict alternation: a long backlog in one window never starves the other
  return {
    items,
    status: res.status,
    bytes: res.bytes,
    cursor: JSON.stringify(cur),
    again: paging || !!cur[mode === "pub" ? "mod" : "pub"]?.end, // either window still has pages
    updateOnly: mode === "mod",
    note: `${mode} window ${start.toISOString().slice(0, 16)}..${end.toISOString().slice(0, 16)} ${nextIndex}/${total}`,
  };
};
