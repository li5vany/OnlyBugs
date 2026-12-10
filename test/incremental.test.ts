// Cursor / limit behaviour of the incremental adapters (network mocked) and D1 batch chunking.
import { afterEach, describe, expect, it, vi } from "vitest";
import { SOURCE_BY_ID } from "../src/shared/sources";
import { toIso } from "../src/shared/text";
import { ghsaAdapter } from "../src/worker/adapters/ghsa";
import { ransomwareLiveAdapter } from "../src/worker/adapters/misc";
import { rssAdapter } from "../src/worker/adapters/rss";
import type { AdapterContext, SourceState } from "../src/worker/adapters/types";
import type { Env } from "../src/worker/env";
import { chunkGroups } from "../src/worker/store";

const NOW = new Date("2026-11-26T12:00:00.000Z");

const state = (id: string, o: Partial<SourceState> = {}): SourceState => ({
  id,
  etag: null,
  last_modified: null,
  content_hash: null,
  cursor: null,
  next_run_at: null,
  last_run_at: null,
  last_success_at: null,
  consecutive_failures: 0,
  total_items: 0,
  enabled: 1,
  ...o,
});

const ctx = (id: string, st: SourceState, limit: number, bootstrap = false): AdapterContext => ({
  src: SOURCE_BY_ID.get(id)!,
  env: {} as Env,
  state: st,
  now: NOW,
  limit,
  bootstrap,
});

/** Mock fetch returning `body` with an ETag; records requested URLs. */
function mockFetch(body: string, etag = '"v1"') {
  const urls: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      urls.push(String(input));
      return new Response(body, { status: 200, headers: { etag, "content-type": "application/json" } });
    }),
  );
  return urls;
}

afterEach(() => vi.unstubAllGlobals());

describe("rss adapter", () => {
  const feed = (n: number) =>
    `<rss><channel><title>x</title>${Array.from({ length: n }, (_, i) => `<item><title>e${i}</title><link>https://x.example/${i}</link><pubDate>${new Date(Date.UTC(2026, 10, 25, 20 - i)).toUTCString()}</pubDate></item>`).join("")}</channel></rss>`;

  it("returns validators only when nothing was cut", async () => {
    mockFetch(feed(10));
    const st = state("exploit-db", { cursor: "2026-11-25T00:00:00.000Z", etag: '"old"', content_hash: "h" });
    const cut = await rssAdapter(ctx("exploit-db", st, 4));
    expect(cut.items.map((i) => i.title)).toEqual(["e9", "e8", "e7", "e6"]); // oldest first
    expect(cut.again).toBe(true);
    expect(cut.clearValidators).toBe(true);
    expect(cut.etag).toBeUndefined();
    expect(cut.contentHash).toBeUndefined();
    expect(cut.cursor).toBe("2026-11-25T14:00:00.000Z");

    mockFetch(feed(10));
    const rest = await rssAdapter(ctx("exploit-db", state("exploit-db", { cursor: cut.cursor }), 100));
    expect(rest.items.map((i) => i.title)).toEqual(["e5", "e4", "e3", "e2", "e1", "e0"]);
    expect(rest.again).toBeFalsy();
    expect(rest.clearValidators).toBeFalsy();
    expect(rest.etag).toBe('"v1"');
    expect(rest.contentHash).toBeTruthy();
  });
});

describe("ghsa adapter", () => {
  const adv = (i: number, updated: string) => ({
    ghsa_id: `GHSA-${i}`,
    cve_id: null,
    html_url: `https://github.com/advisories/GHSA-${i}`,
    summary: `adv ${i}`,
    type: "reviewed",
    severity: "high",
    published_at: updated,
    updated_at: updated,
    vulnerabilities: [],
  });

  it("bootstrap fetches newest-first and stores validators", async () => {
    const urls = mockFetch(JSON.stringify([adv(1, "2026-11-26T10:00:00Z"), adv(2, "2026-11-26T09:00:00Z")]));
    const r = await ghsaAdapter(ctx("ghsa", state("ghsa"), 20, true));
    expect(urls[0]).toContain("direction=desc");
    expect(r.items).toHaveLength(2);
    expect(r.cursor).toBe("2026-11-26T10:00:00.000Z");
    expect(r.etag).toBe('"v1"');
    expect(r.again).toBeFalsy();
  });

  it("pages oldest-first from the cursor; a full page means more (no validators, again)", async () => {
    const page = [adv(1, "2026-11-26T08:00:00Z"), adv(2, "2026-11-26T08:30:00Z"), adv(3, "2026-11-26T09:00:00Z")];
    const urls = mockFetch(JSON.stringify(page));
    const r = await ghsaAdapter(ctx("ghsa", state("ghsa", { cursor: "2026-11-26T07:00:00.000Z", etag: '"x"' }), 3));
    const u = new URL(urls[0]);
    expect(u.searchParams.get("direction")).toBe("asc");
    expect(u.searchParams.get("updated")).toBe(">=2026-11-26T07:00:00Z");
    expect(u.searchParams.get("per_page")).toBe("3");
    expect(r.items).toHaveLength(3);
    expect(r.again).toBe(true);
    expect(r.clearValidators).toBe(true);
    expect(r.etag).toBeUndefined();
    expect(r.cursor).toBe("2026-11-26T09:00:00.000Z");
  });

  it("a short page ends the burst and stores validators", async () => {
    mockFetch(JSON.stringify([adv(4, "2026-11-26T09:00:00Z"), adv(5, "2026-11-26T11:00:00Z")]));
    const r = await ghsaAdapter(ctx("ghsa", state("ghsa", { cursor: "2026-11-26T09:00:00.000Z" }), 3));
    expect(r.items.map((i) => i.guid)).toEqual(["GHSA-4", "GHSA-5"]); // equal-timestamp entry re-merged idempotently
    expect(r.again).toBeFalsy();
    expect(r.etag).toBe('"v1"');
    expect(r.cursor).toBe("2026-11-26T11:00:00.000Z");
  });

  it("steps past a full page that shares the cursor timestamp (no infinite loop)", async () => {
    mockFetch(JSON.stringify([adv(1, "2026-11-26T09:00:00Z"), adv(2, "2026-11-26T09:00:00Z")]));
    const r = await ghsaAdapter(ctx("ghsa", state("ghsa", { cursor: "2026-11-26T09:00:00.000Z" }), 2));
    expect(r.cursor).toBe("2026-11-26T09:00:01.000Z");
    expect(r.again).toBe(true);
  });
});

describe("ransomware.live adapter", () => {
  const victims = Array.from({ length: 8 }, (_, i) => ({
    victim: `v${i}`,
    group: "g",
    discovered: `2026-11-26T0${8 - i}:00:00.000000+00:00`, // v0 newest (08:00) ... v7 oldest (01:00)
  }));

  it("processes the oldest new victims first when the limit cuts, without validators", async () => {
    mockFetch(JSON.stringify(victims));
    const r = await ransomwareLiveAdapter(ctx("ransomware-live", state("ransomware-live", { cursor: "2026-11-26T02:30:00.000Z" }), 3));
    expect(r.items.map((i) => i.guid)).toEqual(["g:v5", "g:v4", "g:v3"]);
    expect(r.again).toBe(true);
    expect(r.clearValidators).toBe(true);
    expect(r.etag).toBeUndefined();
    expect(r.cursor).toBe("2026-11-26T05:00:00.000Z");

    mockFetch(JSON.stringify(victims));
    const r2 = await ransomwareLiveAdapter(ctx("ransomware-live", state("ransomware-live", { cursor: r.cursor }), 10));
    expect(r2.items.map((i) => i.guid)).toEqual(["g:v2", "g:v1", "g:v0"]);
    expect(r2.again).toBeFalsy();
    expect(r2.etag).toBe('"v1"');
  });
});

describe("D1 batch chunking", () => {
  it("never splits a group across batches", () => {
    const groups = [
      ["a1", "a2", "a3"],
      ["b1", "b2"],
      ["c1", "c2", "c3"],
      ["d1"],
    ];
    const chunks = chunkGroups(groups, 5);
    expect(chunks).toEqual([["a1", "a2", "a3", "b1", "b2"], ["c1", "c2", "c3", "d1"]]);
    for (const g of groups) expect(chunks.filter((c) => c.includes(g[0]))[0]).toEqual(expect.arrayContaining(g));
  });

  it("puts an oversized group in a chunk of its own and skips empty groups", () => {
    expect(chunkGroups([["x"], [], ["y1", "y2", "y3", "y4"], ["z"]], 3)).toEqual([["x"], ["y1", "y2", "y3", "y4"], ["z"]]);
  });
});

describe("dates", () => {
  it("returns a stable null for absurd dates instead of 'now'", () => {
    expect(toIso("2099-01-01T00:00:00Z")).toBeNull();
    expect(toIso("1970-01-01T00:00:00Z")).toBeNull();
    const soon = new Date(Date.now() + 3600_000).toISOString();
    expect(toIso(soon)).toBe(soon);
  });
});
