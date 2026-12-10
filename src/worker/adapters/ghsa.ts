import { htmlToText, toIso, truncate } from "../../shared/text";
import type { RawItem } from "../../shared/types";
import { conditionalFetch, quickHash } from "../fetcher";
import type { Adapter, AdapterResult } from "./types";

export interface Ghsa {
  ghsa_id: string;
  cve_id: string | null;
  html_url: string;
  summary: string;
  description?: string | null;
  type: string; // reviewed | malware | unreviewed
  severity?: string | null;
  published_at?: string;
  updated_at?: string;
  withdrawn_at?: string | null;
  identifiers?: { type: string; value: string }[];
  vulnerabilities?: { package?: { ecosystem?: string; name?: string }; first_patched_version?: string | null; vulnerable_version_range?: string | null }[];
  cvss_severities?: { cvss_v3?: { vector_string: string | null; score: number | null }; cvss_v4?: { vector_string: string | null; score: number | null } };
  cvss?: { vector_string: string | null; score: number | null };
  cwes?: { cwe_id: string; name?: string }[];
  epss?: { percentage?: number; percentile?: number } | null;
}

/** Light markdown cleanup: GHSA descriptions are markdown. */
function mdToText(md: string): string {
  return htmlToText(
    md
      .replace(/```[\s\S]*?```/g, " ")
      .replace(/`([^`]*)`/g, "$1")
      .replace(/!\[[^\]]*\]\([^)]*\)/g, "")
      .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
      .replace(/^#{1,6}\s*/gm, "")
      .replace(/[*_]{1,3}([^*_]+)[*_]{1,3}/g, "$1"),
  );
}

export function ghsaToRaw(a: Ghsa, sourceId: string): RawItem | null {
  if (a.withdrawn_at) return null;
  const v4 = a.cvss_severities?.cvss_v4;
  const v3 = a.cvss_severities?.cvss_v3;
  const cvss =
    v4?.score && v4.score > 0
      ? { score: v4.score, vector: v4.vector_string ?? undefined, version: "4.0" }
      : v3?.score && v3.score > 0
        ? { score: v3.score, vector: v3.vector_string ?? undefined, version: "3.1" }
        : a.cvss?.score && a.cvss.score > 0
          ? { score: a.cvss.score, vector: a.cvss.vector_string ?? undefined, version: undefined }
          : null;
  const pkgs = (a.vulnerabilities ?? []).map((v) => v.package?.name).filter((x): x is string => !!x);
  const ecosystem = a.vulnerabilities?.find((v) => v.package?.ecosystem)?.package?.ecosystem ?? null;
  const vulns = a.vulnerabilities ?? [];
  const patched = vulns.some((v) => !!v.first_patched_version);
  const malware = a.type === "malware";
  const cves = [a.cve_id, ...(a.identifiers ?? []).filter((i) => i.type === "CVE").map((i) => i.value)].filter((x): x is string => !!x);
  const desc = a.description ? truncate(mdToText(a.description), 1200) : "";
  return {
    source: sourceId,
    guid: a.ghsa_id,
    title: malware ? `Malicious package: ${pkgs.slice(0, 3).join(", ") || a.summary}` : a.summary,
    summary: malware && !desc ? a.summary : desc,
    url: a.html_url,
    published: toIso(a.published_at) ?? undefined,
    updated: toIso(a.updated_at) ?? undefined,
    categoryHint: malware ? "threat" : undefined,
    cveIds: [...new Set(cves)],
    cvss,
    // GitHub rates every malicious package "critical"; most are obscure typosquats, so let the
    // classifier rank them (supply_chain threat -> medium) instead of flooding the critical tier.
    severity: malware ? null : a.severity && a.severity !== "unknown" ? a.severity : null,
    ecosystem: ecosystem ? ecosystem.toLowerCase() : null,
    packages: pkgs,
    products: pkgs.slice(0, 10),
    cwes: (a.cwes ?? []).map((c) => c.cwe_id),
    patchAvailable: malware ? null : vulns.length ? patched : null,
    tags: malware ? ["malicious package", "supply chain"] : [],
  };
}

/**
 * Incremental GHSA paging: after the first run the API is queried oldest-first
 * (`sort=updated&direction=asc&updated=>=cursor`, one page of `limit` per run), so
 * bursts of more than one page of updates are paged through on following runs
 * instead of being lost. Bootstrap (no cursor) takes only the newest page.
 */
export const ghsaAdapter: Adapter = async ({ src, env, state, limit, now }) => {
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
  if (env.GITHUB_TOKEN) headers.Authorization = `Bearer ${env.GITHUB_TOKEN}`;
  const nowIso = now.toISOString();
  const cursor = state.cursor ? toIso(state.cursor) : null;
  const perPage = Math.max(1, Math.min(100, limit));
  const u = new URL(src.url);
  u.searchParams.set("sort", "updated");
  u.searchParams.set("per_page", String(perPage));
  if (cursor) {
    u.searchParams.set("direction", "asc");
    u.searchParams.set("updated", `>=${cursor.replace(/\.\d{3}Z$/, "Z")}`);
  } else {
    u.searchParams.set("direction", "desc");
  }
  // The ETag is only meaningful for an identical URL (same cursor); GitHub answers 304 without using quota.
  const res = await conditionalFetch(u.toString(), { etag: state.etag, maxBytes: 0, headers, accept: "application/vnd.github+json" });
  if (res.notModified) return { items: [], status: 304, bytes: 0, notModified: true };
  const hash = quickHash(res.text);
  if (hash === state.content_hash) return { items: [], status: res.status, bytes: res.bytes, unchanged: true, etag: res.etag, contentHash: hash };
  const list = JSON.parse(res.text) as Ghsa[];
  if (!Array.isArray(list)) throw new Error("GHSA: unexpected response");
  const upd = (a: Ghsa) => toIso(a.updated_at ?? a.published_at ?? null);
  let maxUpd = cursor;
  const items: RawItem[] = [];
  for (const a of list) {
    const t = upd(a);
    if (cursor && t && t < cursor) continue; // the API filter is inclusive (>=); equal timestamps are re-merged idempotently
    if (t && (!maxUpd || t > maxUpd)) maxUpd = t > nowIso ? nowIso : t;
    const r = ghsaToRaw(a, src.id);
    if (r) items.push(r);
  }
  const full = list.length >= perPage && !!cursor;
  // A full page whose entries all share the cursor timestamp would loop forever: step 1 s past it.
  if (full && maxUpd === cursor && cursor) maxUpd = new Date(Date.parse(cursor) + 1000).toISOString();
  const remaining = res.headers.get("x-ratelimit-remaining");
  const out: AdapterResult = {
    items,
    status: res.status,
    bytes: res.bytes,
    cursor: maxUpd,
    note: [full ? "full page, continuing next run" : "", remaining ? `rate-limit remaining ${remaining}` : ""].filter(Boolean).join("; ") || undefined,
  };
  if (full) {
    out.again = true;
    out.clearValidators = true;
  } else {
    out.etag = res.etag;
    out.contentHash = hash;
  }
  return out;
};
