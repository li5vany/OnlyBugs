// Regression tests for the second review round: undated paging loop, Red Hat page size,
// EPSS resilience, partial-commit retries, NVD query parameters.
import { afterEach, describe, expect, it, vi } from "vitest";
import { SOURCE_BY_ID } from "../src/shared/sources";
import { redhatAdapter } from "../src/worker/adapters/misc";
import { nvdAdapter } from "../src/worker/adapters/nvd";
import { selectNew } from "../src/worker/adapters/select";
import type { AdapterContext, SourceState } from "../src/worker/adapters/types";
import type { Env } from "../src/worker/env";
import { enrichEpss, selectEpssCandidates, writeWithRetry } from "../src/worker/pipeline";
import type { TaggedGroup } from "../src/worker/store";

const NOW = new Date("2026-11-26T12:00:00.000Z");
const NOW_ISO = NOW.toISOString();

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
const ctx = (id: string, st: SourceState, limit: number, env: Partial<Env> = {}): AdapterContext => ({
  src: SOURCE_BY_ID.get(id)!,
  env: env as Env,
  state: st,
  now: NOW,
  limit,
});

afterEach(() => vi.unstubAllGlobals());

// ---------------------------------------------------------------- 1. undated entries never page
describe("selectNew with undated entries", () => {
  type E = { id: string; ts: string | null };
  const ts = (e: E) => e.ts;
  const undated = (n: number): E[] => Array.from({ length: n }, (_, i) => ({ id: `u${i}`, ts: null }));

  it("more undated entries than the limit, cursor set: no paging, cursor unchanged", () => {
    const cursor = "2026-11-25T00:00:00.000Z";
    const r = selectNew(undated(15), ts, cursor, 10, { nowIso: NOW_ISO });
    expect(r.cut).toBe(false);
    expect(r.cursor).toBe(cursor);
    expect(r.selected).toHaveLength(10);
    // a second run sees the same thing: stable, no loop
    const r2 = selectNew(undated(15), ts, r.cursor, 10, { nowIso: NOW_ISO });
    expect(r2.cut).toBe(false);
    expect(r2.cursor).toBe(cursor);
  });

  it("dated entries fit: all dated plus as many undated as fit, cut=false", () => {
    const items: E[] = [...undated(5), { id: "d1", ts: "2026-11-26T01:00:00.000Z" }, { id: "d2", ts: "2026-11-26T02:00:00.000Z" }];
    const r = selectNew(items, ts, "2026-11-25T00:00:00.000Z", 4, { nowIso: NOW_ISO });
    expect(r.selected.map((e) => e.id)).toEqual(["d1", "d2", "u0", "u1"]);
    expect(r.cut).toBe(false);
    expect(r.cursor).toBe("2026-11-26T02:00:00.000Z");
  });

  it("more dated entries than the limit: only dated, oldest first, cut=true", () => {
    const dated: E[] = Array.from({ length: 5 }, (_, i) => ({ id: `d${i}`, ts: `2026-11-26T0${i + 1}:00:00.000Z` }));
    const r = selectNew([...undated(3), ...dated], ts, "2026-11-25T00:00:00.000Z", 3, { nowIso: NOW_ISO });
    expect(r.selected.map((e) => e.id)).toEqual(["d0", "d1", "d2"]);
    expect(r.cut).toBe(true);
    expect(r.cursor).toBe("2026-11-26T03:00:00.000Z");
  });

  it("cannot advance past now (near-future dates): no endless paging", () => {
    const fut: E[] = Array.from({ length: 5 }, (_, i) => ({ id: `f${i}`, ts: `2026-11-27T0${i + 1}:00:00.000Z` }));
    const r = selectNew(fut, ts, NOW_ISO, 2, { nowIso: NOW_ISO });
    expect(r.cut).toBe(false);
    expect(r.cursor).toBe(NOW_ISO);
  });
});

// ---------------------------------------------------------------- 2. Red Hat page size pinned per window
describe("Red Hat paging", () => {
  const page = (n: number, offset: number) =>
    Array.from({ length: n }, (_, i) => ({ CVE: `CVE-2026-${10000 + offset + i}`, public_date: "2026-11-25T10:00:00Z", bugzilla_description: "x: y" }));

  it("keeps the window's page size when the per-run limit changes between pages", async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const u = new URL(String(input));
        urls.push(u.toString());
        const per = Number(u.searchParams.get("per_page"));
        const p = Number(u.searchParams.get("page"));
        return new Response(JSON.stringify(page(per, (p - 1) * per)), { status: 200 });
      }),
    );
    const r1 = await redhatAdapter(ctx("redhat", state("redhat", { cursor: JSON.stringify({ after: "2026-11-24", page: 1 }) }), 20));
    expect(r1.again).toBe(true);
    expect(JSON.parse(r1.cursor!)).toMatchObject({ after: "2026-11-24", page: 2, perPage: 20 });
    // limit shrinks to 10 on the next run: page 2 must still be read with per_page=20 (rows 20-39)
    const r2 = await redhatAdapter(ctx("redhat", state("redhat", { cursor: r1.cursor }), 10));
    const u2 = new URL(urls[1]);
    expect(u2.searchParams.get("per_page")).toBe("20");
    expect(u2.searchParams.get("page")).toBe("2");
    expect(r2.items[0].guid).toBe("CVE-2026-10020");
    expect(JSON.parse(r2.cursor!)).toMatchObject({ page: 3, perPage: 20 });
  });

  it("a new window picks a fresh page size", async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        urls.push(String(input));
        return new Response(JSON.stringify(page(3, 0)), { status: 200 });
      }),
    );
    const r = await redhatAdapter(ctx("redhat", state("redhat", { cursor: JSON.stringify({ after: "2026-11-24", page: 1, perPage: 50 }) }), 10));
    expect(new URL(urls[0]).searchParams.get("per_page")).toBe("10");
    expect(r.again).toBe(false);
    expect(JSON.parse(r.cursor!).page).toBe(1);
  });
});

// ---------------------------------------------------------------- fake D1 for pipeline helpers
interface FakeStmt {
  sql: string;
  params: unknown[];
  bind: (...p: unknown[]) => FakeStmt;
  first: () => Promise<unknown>;
  run: () => Promise<unknown>;
  all: () => Promise<{ results: unknown[] }>;
}
function fakeDb(opts: { batch?: (stmts: FakeStmt[]) => unknown; first?: (s: FakeStmt) => unknown } = {}) {
  const ran: FakeStmt[] = [];
  const batches: FakeStmt[][] = [];
  const mk = (sql: string): FakeStmt => {
    const s: FakeStmt = {
      sql,
      params: [],
      bind: (...p) => {
        s.params = p;
        return s;
      },
      first: async () => (opts.first ? opts.first(s) : null),
      run: async () => {
        ran.push(s);
        return { success: true };
      },
      all: async () => ({ results: [] }),
    };
    return s;
  };
  const db = {
    prepare: (sql: string) => mk(sql),
    batch: async (stmts: FakeStmt[]) => {
      batches.push(stmts);
      return opts.batch ? opts.batch(stmts) : stmts.map(() => ({ results: [] }));
    },
  };
  return { db: db as unknown as D1Database, ran, batches };
}

// ---------------------------------------------------------------- 3. EPSS resilience
describe("EPSS candidate selection", () => {
  it("falls back to unhinted queries when the partial indexes are missing", async () => {
    let n = 0;
    const { db, batches } = fakeDb({
      batch: (stmts) => {
        n++;
        if (stmts.some((s) => s.sql.includes("INDEXED BY"))) throw new Error("D1_ERROR: no such index: idx_items_epss_new: SQLITE_ERROR");
        return [{ results: [{ uid: "CVE-2026-1" }] }, { results: [{ uid: "CVE-2026-1" }, { uid: "CVE-2026-2" }] }, { results: [] }];
      },
    });
    const cves = await selectEpssCandidates(db, NOW, 100);
    expect(n).toBe(2);
    expect(batches[1].every((s) => !s.sql.includes("INDEXED BY"))).toBe(true);
    expect(cves).toEqual(["CVE-2026-1", "CVE-2026-2"]);
  });

  it("records a candidate-query failure on the first-epss source with backoff", async () => {
    const { db, ran } = fakeDb({
      first: () => ({ next_run_at: null, consecutive_failures: 2 }),
      batch: () => {
        throw new Error("D1_ERROR: disk I/O error");
      },
    });
    await expect(enrichEpss({ DB: db } as Env, NOW)).rejects.toThrow("disk I/O");
    const fail = ran.find((s) => s.sql.includes("consecutive_failures = consecutive_failures + 1"));
    expect(fail).toBeTruthy();
    expect(fail!.params[0]).toBe("first-epss");
    // failures=3 -> 20 min * 2^3 = 160 min backoff
    expect(fail!.params[1]).toBe(new Date(NOW.getTime() + 160 * 60_000).toISOString());
  });
});

// ---------------------------------------------------------------- 4. partial commits are not re-applied
describe("writeWithRetry", () => {
  it("retries only groups whose chunk failed, per source, and reports persistent failures", async () => {
    const s = (name: string) => ({ sql: name }) as unknown as D1PreparedStatement;
    // 3 groups of 60 statements -> chunks: [A1], [B1], [B2] (max 100 per chunk)
    const big = (name: string) => Array.from({ length: 60 }, (_, i) => s(`${name}#${i}`));
    const groups: TaggedGroup[] = [
      { tag: "a", stmts: [...big("A1")] },
      { tag: "b", stmts: [...big("B1")] },
      { tag: "b", stmts: [...big("BAD")] },
    ];
    const committed: string[] = [];
    const db = {
      batch: async (stmts: { sql: string }[]) => {
        if (stmts.some((x) => x.sql.startsWith("BAD"))) throw new Error("boom");
        committed.push(...new Set(stmts.map((x) => x.sql.split("#")[0])));
        return [];
      },
    } as unknown as D1Database;
    const failedTags: string[] = [];
    await writeWithRetry(db, groups, (tag) => {
      failedTags.push(tag);
      return s("FAILURE-" + tag);
    });
    // A1 and B1 committed exactly once (no double total_items), BAD retried then reported
    expect(committed.filter((c) => c === "A1")).toHaveLength(1);
    expect(committed.filter((c) => c === "B1")).toHaveLength(1);
    expect(failedTags).toEqual(["b"]);
    expect(committed).toContain("FAILURE-b");
  });
});

// ---------------------------------------------------------------- 5. NVD query parameters
describe("NVD request", () => {
  it("does not send noRejected (rejected CVEs are filtered in nvdToRaw)", async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        urls.push(String(input));
        return new Response(JSON.stringify({ totalResults: 0, vulnerabilities: [] }), { status: 200 });
      }),
    );
    const cur = JSON.stringify({ pub: { start: "2026-11-25T00:00:00.000Z", index: 0 }, mod: { start: "2026-11-25T00:00:00.000Z", index: 0 }, turn: "mod" });
    await nvdAdapter(ctx("nvd", state("nvd", { cursor: cur }), 25));
    await nvdAdapter(ctx("nvd", state("nvd", { cursor: cur.replace('"turn":"mod"', '"turn":"pub"') }), 25));
    expect(urls[0]).toContain("lastModStartDate");
    expect(urls[1]).toContain("pubStartDate");
    for (const u of urls) expect(u).not.toContain("noRejected");
  });
});
