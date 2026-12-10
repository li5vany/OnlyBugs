import type { RawItem } from "../../shared/types";
import { intEnv } from "../env";
import { conditionalFetch, quickHash } from "../fetcher";
import type { Adapter } from "./types";

interface KevEntry {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
  notes?: string;
  cwes?: string[];
}

interface KevCursor {
  /** Watermark "dateAdded|cveID" of the last processed entry (entries are processed oldest-first). */
  wm: string;
  /** Backlog pending: next run must not send conditional headers. */
  more?: boolean;
}

/**
 * Parse the KEV catalog, tolerating a truncated body. The catalog lists
 * entries newest-first, so a capped read yields the most recent N entries:
 * cut at the last complete entry and close the JSON array.
 */
export function parseKev(text: string, truncated: boolean): KevEntry[] {
  if (!truncated) {
    const j = JSON.parse(text) as { vulnerabilities?: KevEntry[] };
    return j.vulnerabilities ?? [];
  }
  const arrStart = text.indexOf('"vulnerabilities"');
  if (arrStart === -1) return [];
  // Find the start of the last (possibly incomplete) entry and cut there.
  const re = /\{\s*"cveID"/g;
  let lastStart = -1;
  let m: RegExpExecArray | null;
  re.lastIndex = arrStart;
  while ((m = re.exec(text))) lastStart = m.index;
  if (lastStart === -1) return [];
  let head = text.slice(0, lastStart).trimEnd();
  if (head.endsWith(",")) head = head.slice(0, -1);
  try {
    const j = JSON.parse(head + "]}") as { vulnerabilities?: KevEntry[] };
    return j.vulnerabilities ?? [];
  } catch {
    return [];
  }
}

export function kevToRaw(v: KevEntry, sourceId: string): RawItem {
  const ransomware = (v.knownRansomwareCampaignUse ?? "").toLowerCase() === "known";
  const summary = [v.shortDescription, v.requiredAction ? `Required action: ${v.requiredAction}` : "", v.dueDate ? `CISA due date: ${v.dueDate}` : ""]
    .filter(Boolean)
    .join("\n");
  return {
    source: sourceId,
    guid: v.cveID,
    title: v.vulnerabilityName || `${v.cveID} (${v.vendorProject ?? ""} ${v.product ?? ""})`,
    summary,
    url: `https://www.cve.org/CVERecord?id=${v.cveID}`,
    published: v.dateAdded ? `${v.dateAdded}T00:00:00.000Z` : undefined,
    updated: v.dateAdded ? `${v.dateAdded}T00:00:00.000Z` : undefined,
    cveIds: [v.cveID],
    vendor: v.vendorProject ?? null,
    products: v.product ? [v.product] : [],
    cwes: v.cwes ?? [],
    exploited: true,
    ransomware,
    kevDateAdded: v.dateAdded ?? null,
    kevDueDate: v.dueDate ?? null,
    tags: [v.vendorProject ?? "", v.product ?? ""],
  };
}

export const kevAdapter: Adapter = async ({ src, env, state, limit }) => {
  const cursor: KevCursor | null = state.cursor ? safeJson<KevCursor>(state.cursor) : null;
  const maxBytes = intEnv(env.KEV_MAX_BYTES, src.maxBytes ?? 150_000);
  const res = await conditionalFetch(src.url, {
    etag: cursor?.more ? null : state.etag,
    lastModified: cursor?.more ? null : state.last_modified,
    maxBytes,
    accept: "application/json",
  });
  if (res.notModified) return { items: [], status: 304, bytes: 0, notModified: true };
  const hash = quickHash(res.text.slice(0, 20_000));
  if (!cursor?.more && hash === state.content_hash) {
    return { items: [], status: res.status, bytes: res.bytes, unchanged: true, etag: res.etag, lastModified: res.lastModified, contentHash: hash };
  }

  const entries = parseKev(res.text, res.truncated);
  if (!entries.length) throw new Error("KEV: no entries parsed");
  const key = (e: KevEntry) => `${e.dateAdded ?? ""}|${e.cveID}`;
  const pending = entries.filter((e) => !cursor || key(e) > cursor.wm).sort((a, b) => (key(a) < key(b) ? -1 : 1));
  const batch = pending.slice(0, limit);
  const more = pending.length > batch.length;
  const wm = batch.length ? key(batch[batch.length - 1]) : cursor?.wm ?? "";
  return {
    items: batch.map((e) => kevToRaw(e, src.id)),
    status: res.status,
    bytes: res.bytes,
    etag: res.etag,
    lastModified: res.lastModified,
    contentHash: hash,
    cursor: JSON.stringify({ wm, more } satisfies KevCursor),
    again: more,
    note: `${entries.length} entries read${res.truncated ? " (capped)" : ""}, ${pending.length} pending`,
  };
};

function safeJson<T>(s: string): T | null {
  try {
    return JSON.parse(s) as T;
  } catch {
    return null;
  }
}
