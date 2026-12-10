import type { RawItem } from "../../shared/types";
import { parseFeed, type FeedEntry } from "../feed";
import { conditionalFetch, quickHash } from "../fetcher";
import { selectNew } from "./select";
import type { Adapter, AdapterResult } from "./types";

/** Generic RSS/Atom adapter (vendor advisories, news, exploits, status pages). */
export const rssAdapter: Adapter = async ({ src, state, limit, bootstrap, now }) => {
  const res = await conditionalFetch(src.url, {
    etag: state.etag,
    lastModified: state.last_modified,
    maxBytes: src.maxBytes,
    headers: src.headers,
  });
  if (res.notModified) return { items: [], status: 304, bytes: 0, notModified: true };

  const hash = quickHash(res.text);
  if (hash === state.content_hash) {
    return { items: [], status: res.status, bytes: res.bytes, unchanged: true, etag: res.etag, lastModified: res.lastModified, contentHash: hash };
  }

  const feed = parseFeed(res.text, src.maxItems ?? 40, state.cursor);
  if (feed.format === "unknown") throw new Error("Response is not an RSS/Atom feed");
  const sel = entriesToRaw(src.id, feed.entries, state.cursor, limit, { bootstrap: !!bootstrap, nowIso: now.toISOString() });
  const out: AdapterResult = {
    items: sel.items,
    status: res.status,
    bytes: res.bytes,
    cursor: sel.cursor,
    note: res.truncated ? `read first ${res.bytes} bytes` : undefined,
  };
  if (sel.cut) {
    // More new entries than this run may take: page through them, refetching unconditionally.
    out.again = true;
    out.clearValidators = true;
    out.note = `${sel.items.length} of ${sel.newCount} new entries (limit), continuing next run`;
  } else {
    out.etag = res.etag;
    out.lastModified = res.lastModified;
    out.contentHash = hash;
  }
  return out;
};

export interface EntrySelection {
  items: RawItem[];
  cursor: string | null;
  cut: boolean;
  newCount: number;
}

/**
 * Select entries newer than the cursor (entries without dates are always kept; dedupe handles them).
 * Normal runs return the OLDEST `limit` new entries and report `cut`; bootstrap runs return the newest.
 */
export function entriesToRaw(
  sourceId: string,
  entries: FeedEntry[],
  cursor: string | null,
  limit: number,
  opts: { bootstrap?: boolean; nowIso?: string } = {},
): EntrySelection {
  const usable = entries.filter((e) => e.title || e.link);
  const ts = (e: FeedEntry) => e.updated ?? e.published;
  const newCount = usable.filter((e) => !cursor || !ts(e) || ts(e)! > cursor).length;
  const sel = selectNew(usable, ts, cursor, limit, { bootstrap: opts.bootstrap, nowIso: opts.nowIso ?? new Date().toISOString() });
  return {
    items: sel.selected.map((e) => ({
      source: sourceId,
      guid: e.guid || e.link || e.title,
      title: e.title,
      summary: e.summary,
      url: e.link,
      published: e.published ?? undefined,
      updated: e.updated ?? undefined,
      tags: e.categories,
    })),
    cursor: sel.cursor,
    cut: sel.cut,
    newCount,
  };
}
