// Daily email digest: claim-before-send (once per day), Resend failure semantics, rendering/escaping and
// cron dispatch. D1 is faked in memory; an extra block re-runs the key paths against real SQLite
// (node:sqlite, when the Node version has it) to check the actual SQL.
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ClassifiedItem } from "../src/shared/classify";
import { RESEND_TIMEOUT_MS, RESEND_URL, digestWindow, loadDigestItems, renderDigest, runDigest, type DigestItem } from "../src/worker/digest";
import type { Env } from "../src/worker/env";
import worker from "../src/worker/index";
import { runIngestion } from "../src/worker/pipeline";
import { upsertStmts } from "../src/worker/store";

vi.mock("../src/worker/pipeline", () => ({ runIngestion: vi.fn(async () => ({})) }));

const KEY = "xkeysib-SECRETSECRETSECRET";
const SCHED = Date.UTC(2026, 11, 10, 16, 0, 3); // 2026-12-10 16:00:03Z = 12:00 AST
const DAY_KEY = "digest:2026-12-10";

// ---------------------------------------------------------------- fake D1

interface Row {
  uid: string;
  title: string;
  url: string;
  tier: string;
  cve_ids: string;
  cvss_score: number | null;
  epss: number | null;
  exploited: number;
  ransomware: number;
  vendor: string | null;
  products: string;
  primary_source: string;
  critical_at: string | null;
  first_seen_at: string;
}

function row(o: Partial<Row> = {}): Row {
  return {
    uid: "CVE-2026-0001",
    title: "Remote code execution in Foo",
    url: "https://example.com/a",
    tier: "critical",
    cve_ids: '["CVE-2026-0001"]',
    cvss_score: 9.8,
    epss: 0.4567,
    exploited: 0,
    ransomware: 0,
    vendor: "Acme",
    products: '["Foo"]',
    primary_source: "nvd",
    critical_at: "2026-12-10T09:00:00.000Z",
    first_seen_at: "2026-12-01T00:00:00.000Z",
    ...o,
  };
}

/** In-memory D1 covering exactly the statements digest.ts issues. Every call yields, so concurrent runs interleave. */
function fakeD1(rows: Row[] = []) {
  const meta = new Map<string, string>();
  const sqls: string[] = [];
  const yieldNow = () => Promise.resolve();
  const prepare = (sql: string) => {
    let p: unknown[] = [];
    const stmt = {
      bind: (...args: unknown[]) => {
        p = args;
        return stmt;
      },
      first: async () => {
        sqls.push(sql);
        await yieldNow();
        if (/SELECT v FROM meta/.test(sql)) return meta.has(p[0] as string) ? { v: meta.get(p[0] as string) } : null;
        throw new Error(`unexpected first(): ${sql}`);
      },
      all: async () => {
        sqls.push(sql);
        await yieldNow();
        if (!/FROM items/.test(sql)) throw new Error(`unexpected all(): ${sql}`);
        const [start, end, , limit] = p as [string, string, number, number];
        const hit = rows.filter((r) => {
          const t = r.critical_at ?? r.first_seen_at;
          return r.tier === "critical" && t >= start && t < end;
        });
        return { results: hit.slice(0, limit).map((r) => ({ ...r, total: hit.length })) };
      },
      run: async () => {
        sqls.push(sql);
        await yieldNow();
        const [k, v] = p as [string, string];
        if (/INSERT INTO meta .* ON CONFLICT\(k\) DO NOTHING/s.test(sql)) {
          if (meta.has(k)) return { success: true, meta: { changes: 0 } };
          meta.set(k, v);
          return { success: true, meta: { changes: 1 } };
        }
        if (/UPDATE meta SET v/.test(sql)) {
          if (!meta.has(k)) return { success: true, meta: { changes: 0 } };
          meta.set(k, v);
          return { success: true, meta: { changes: 1 } };
        }
        throw new Error(`unexpected run(): ${sql}`);
      },
    };
    return stmt;
  };
  return { db: { prepare } as unknown as D1Database, meta, sqls };
}

const status = (meta: Map<string, string>, k = DAY_KEY) => (meta.has(k) ? JSON.parse(meta.get(k)!) : undefined);

function env(db: D1Database, o: Partial<Env> = {}): Env {
  return {
    DB: db,
    RESEND_API_KEY: KEY,
    DIGEST_TO: "g1-team7@ntsprint.com",
    DIGEST_FROM: "onboarding@resend.dev",
    DIGEST_FROM_NAME: "OnlyBugs",
    SITE_URL: "https://site.example/",
    ...o,
  } as Env;
}

type FetchImpl = (u: string, i?: RequestInit) => Promise<Response>;
function mockFetch(impl: FetchImpl = async () => new Response('{"id":"re_123"}', { status: 200 })) {
  const f = vi.fn(impl);
  vi.stubGlobal("fetch", f);
  return f;
}
const sentBody = (f: ReturnType<typeof mockFetch>, n = 0) => JSON.parse(f.mock.calls[n][1]!.body as string);

let logs: string[] = [];
beforeEach(() => {
  logs = [];
  for (const level of ["log", "warn", "error", "info"] as const) {
    vi.spyOn(console, level).mockImplementation((...a: unknown[]) => {
      logs.push(a.map(String).join(" "));
    });
  }
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------- behaviour

describe("digest window", () => {
  it("is the 24 h ending at 16:00Z of the scheduled UTC date; consecutive days tile", () => {
    expect(digestWindow(SCHED)).toEqual({ date: "2026-12-10", startIso: "2026-12-09T16:00:00.000Z", endIso: "2026-12-10T16:00:00.000Z" });
    const next = digestWindow(SCHED + 86_400_000);
    expect(next.startIso).toBe("2026-12-10T16:00:00.000Z");
  });
});

describe("runDigest", () => {
  it("without RESEND_API_KEY: no claim, no query, no send", async () => {
    const f = mockFetch();
    for (const k of [undefined, "", "   "]) {
      const { db, meta, sqls } = fakeD1([row()]);
      const r = await runDigest(env(db, { RESEND_API_KEY: k }), SCHED);
      expect(r.status).toBe("skipped-no-key");
      expect(sqls).toEqual([]);
      expect(meta.size).toBe(0);
    }
    expect(f).not.toHaveBeenCalled();
  });

  it("without valid recipients/sender: no claim, no send", async () => {
    const f = mockFetch();
    const { db, meta } = fakeD1([row()]);
    expect((await runDigest(env(db, { DIGEST_TO: " , not-an-email" }), SCHED)).status).toBe("skipped-config");
    expect((await runDigest(env(db, { DIGEST_FROM: "" }), SCHED)).status).toBe("skipped-config");
    expect(meta.size).toBe(0);
    expect(f).not.toHaveBeenCalled();
  });

  it("no criticals in the window: no email, day recorded as empty", async () => {
    const f = mockFetch();
    const { db, meta } = fakeD1([
      row({ tier: "high", uid: "h" }),
      row({ uid: "old", critical_at: "2026-12-09T15:59:59.999Z" }), // yesterday's window
      row({ uid: "late", critical_at: "2026-12-10T16:00:00.000Z" }), // tomorrow's window
    ]);
    const r = await runDigest(env(db), SCHED);
    expect(r).toMatchObject({ status: "empty", count: 0 });
    expect(f).not.toHaveBeenCalled();
    expect(status(meta)).toMatchObject({ status: "empty", count: 0 });
    // and it stays done for the day
    expect((await runDigest(env(db), SCHED + 60_000)).status).toBe("already-claimed");
    expect(f).not.toHaveBeenCalled();
  });

  it("sends once with the Resend payload, then records sent", async () => {
    const f = mockFetch();
    const { db, meta } = fakeD1([row(), row({ uid: "CVE-2026-0002", title: "Second", critical_at: null, first_seen_at: "2026-12-10T01:00:00.000Z" })]);
    const r = await runDigest(env(db, { DIGEST_TO: "a@x.com, b@y.org ,a@x.com" }), SCHED);
    expect(r).toMatchObject({ status: "sent", count: 2, date: "2026-12-10" });
    expect(f).toHaveBeenCalledTimes(1);
    const [url, init] = f.mock.calls[0];
    expect(url).toBe(RESEND_URL);
    expect(init!.method).toBe("POST");
    expect((init!.headers as Record<string, string>).authorization).toBe(`Bearer ${KEY}`);
    expect(init!.signal).toBeInstanceOf(AbortSignal);
    const b = sentBody(f);
    expect(b.from).toBe("OnlyBugs <onboarding@resend.dev>");
    expect(b.to).toEqual(["a@x.com", "b@y.org"]);
    expect(b.subject).toBe("OnlyBugs: 2 critical vulnerabilities — 2026-12-10");
    expect(b.html).toContain("Remote code execution in Foo");
    expect(b.text).toContain("Second");
    expect(status(meta)).toMatchObject({ status: "sent", count: 2, id: "re_123" });
    expect(logs.join("\n")).not.toContain("SECRETSECRET");
  });

  it("From header: default sender, sanitized display name", async () => {
    const f = mockFetch();
    const { db } = fakeD1([row()]);
    await runDigest(env(db, { DIGEST_FROM: undefined, DIGEST_FROM_NAME: 'Evil <x@y.z>"\r\nBcc: a@b.c' }), SCHED);
    expect(sentBody(f).from).toBe("Evil x@y.zBcc: a@b.c <onboarding@resend.dev>");
  });

  it("a second invocation the same day does not send", async () => {
    const f = mockFetch();
    const { db } = fakeD1([row()]);
    expect((await runDigest(env(db), SCHED)).status).toBe("sent");
    expect((await runDigest(env(db), SCHED + 5 * 60_000)).status).toBe("already-claimed");
    expect((await runDigest(env(db), Date.UTC(2026, 11, 10, 23, 59))).status).toBe("already-claimed");
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("concurrent invocations: exactly one claim wins and one email is sent", async () => {
    const f = mockFetch();
    const { db, sqls } = fakeD1([row()]);
    const results = await Promise.all(Array.from({ length: 5 }, () => runDigest(env(db), SCHED)));
    expect(f).toHaveBeenCalledTimes(1);
    expect(results.filter((r) => r.status === "sent")).toHaveLength(1);
    expect(results.filter((r) => r.status === "already-claimed")).toHaveLength(4);
    // They really raced on the claim (all passed the cheap pre-check).
    expect(sqls.filter((s) => s.startsWith("INSERT INTO meta"))).toHaveLength(5);
  });

  it("Resend 4xx: definite rejection, records failed with the status, keeps the claim, never re-sends; key never logged", async () => {
    for (const code of [400, 401, 403, 429]) {
      const f = mockFetch(async () => new Response(`{"code":"unauthorized","message":"Key ${KEY} not found"}`, { status: code }));
      const { db, meta } = fakeD1([row()]);
      const r = await runDigest(env(db), SCHED);
      expect(r).toMatchObject({ status: "failed", httpStatus: code, count: 1 });
      expect(status(meta)).toMatchObject({ status: "failed", http: code, count: 1 });
      expect((await runDigest(env(db), SCHED + 10 * 60_000)).status).toBe("already-claimed");
      expect(f).toHaveBeenCalledTimes(1);
      vi.unstubAllGlobals();
    }
    const all = logs.join("\n");
    expect(all).toContain("digest.failed");
    expect(all).toContain("[redacted]");
    expect(all).not.toContain("SECRETSECRET");
  });

  it("Resend 5xx: may have been accepted, so records failed-unknown with the status; keeps the claim, never re-sends", async () => {
    for (const code of [500, 502, 503]) {
      const f = mockFetch(async () => new Response(`{"message":"internal error ${KEY}"}`, { status: code }));
      const { db, meta } = fakeD1([row()]);
      const r = await runDigest(env(db), SCHED);
      expect(r).toMatchObject({ status: "failed-unknown", httpStatus: code, count: 1 });
      expect(status(meta)).toMatchObject({ status: "failed-unknown", reason: "http-5xx", http: code, count: 1 });
      expect((await runDigest(env(db), SCHED + 10 * 60_000)).status).toBe("already-claimed");
      expect(f).toHaveBeenCalledTimes(1);
      vi.unstubAllGlobals();
    }
    const all = logs.join("\n");
    expect(all).toContain("digest.failed_unknown");
    expect(all).not.toContain("SECRETSECRET");
  });

  it("timeout (15 s abort): records failed-unknown, keeps the claim, no re-send", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(SCHED);
    const f = mockFetch(
      (_u, init) =>
        new Promise<Response>((_res, rej) => {
          init!.signal!.addEventListener("abort", () => rej(new DOMException(`aborted ${KEY}`, "AbortError")));
        }),
    );
    const { db, meta } = fakeD1([row()]);
    const p = runDigest(env(db), SCHED);
    await vi.advanceTimersByTimeAsync(RESEND_TIMEOUT_MS - 1);
    expect(meta.get(DAY_KEY)).toContain('"sending"');
    await vi.advanceTimersByTimeAsync(1);
    expect(await p).toMatchObject({ status: "failed-unknown", count: 1 });
    expect(status(meta)).toMatchObject({ status: "failed-unknown", reason: "timeout" });
    expect((await runDigest(env(db), SCHED + 60_000)).status).toBe("already-claimed");
    expect(f).toHaveBeenCalledTimes(1);
    expect(logs.join("\n")).not.toContain("SECRETSECRET");
  });

  it("network error: records failed-unknown and never surfaces the error text", async () => {
    mockFetch(async () => {
      throw new TypeError(`fetch failed for api-key ${KEY}`);
    });
    const { db, meta } = fakeD1([row()]);
    expect((await runDigest(env(db), SCHED)).status).toBe("failed-unknown");
    expect(status(meta)).toMatchObject({ status: "failed-unknown", reason: "network" });
    expect(logs.join("\n")).not.toContain("SECRETSECRET");
  });
});

// ---------------------------------------------------------------- rendering

function item(o: Partial<DigestItem> = {}): DigestItem {
  return {
    uid: "CVE-2026-0001",
    title: "Remote code execution in Foo",
    url: "https://example.com/a",
    cveIds: ["CVE-2026-0001"],
    cvssScore: 9.8,
    epss: 0.4567,
    exploited: false,
    ransomware: false,
    vendor: "Acme",
    products: ["Foo"],
    source: "NVD",
    ...o,
  };
}
const W = digestWindow(SCHED);

describe("renderDigest", () => {
  it("escapes all feed text in HTML", () => {
    const { html, text } = renderDigest(
      [item({ title: `<script>alert("x")</script> & 'q'`, vendor: "<b>Evil</b>", products: ['"><img src=x onerror=1>'], cveIds: ["<i>CVE</i>"], source: "<s>src" })],
      1,
      W,
      { SITE_URL: "https://site.example" },
    );
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;q&#39;");
    expect(html).not.toContain("<b>Evil");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<i>CVE");
    expect(html).not.toContain("<s>src");
    expect(text).toContain(`<script>alert("x")</script>`); // plain text is not HTML
  });

  it("links only http(s) URLs", () => {
    const { html, text } = renderDigest(
      [item({ uid: "a", title: "JS", url: "javascript:alert(1)" }), item({ uid: "b", title: "DATA", url: "data:text/html,x" }), item({ uid: "c", title: "OK", url: "https://ok.example/p?a=1&b=2" })],
      3,
      W,
      {},
    );
    expect(html).not.toContain("javascript:");
    expect(html).not.toContain("data:text");
    expect(text).not.toContain("javascript:");
    expect(html).toContain("<strong>JS</strong>");
    expect(html).toContain('href="https://ok.example/p?a=1&amp;b=2"');
  });

  it("shows CVEs, CVSS, EPSS %, badges, vendor/product and source", () => {
    const { html, text } = renderDigest([item({ exploited: true, ransomware: true })], 1, W, {});
    expect(html).toContain("CVE-2026-0001 | CVSS 9.8 | EPSS 45.7%");
    expect(html).toContain("EXPLOITED");
    expect(html).toContain("RANSOMWARE");
    expect(html).toContain("Acme / Foo | source: NVD");
    expect(text).toContain("1. [EXPLOITED] [RANSOMWARE] Remote code execution in Foo");
    expect(text).toContain("   https://example.com/a");
  });

  it("caps at 50 with an '… and K more' line linking to the critical view", () => {
    const many = Array.from({ length: 50 }, (_, i) => item({ uid: `u${i}`, title: `T${i}` }));
    const { html, text, subject } = renderDigest(many, 57, W, { SITE_URL: "https://site.example/" });
    expect(subject).toBe("OnlyBugs: 57 critical vulnerabilities — 2026-12-10");
    expect(html).toContain("… and 7 more.");
    expect(html).toContain('href="https://site.example/?tier=critical"');
    expect(text).toContain("… and 7 more: https://site.example/?tier=critical");
    expect(text).toContain("50. T49");
    expect(text).not.toContain("51. ");
  });

  it("singular subject", () => {
    expect(renderDigest([item()], 1, W, {}).subject).toBe("OnlyBugs: 1 critical vulnerability — 2026-12-10");
  });
});

describe("ordering", () => {
  it("exploited first, then CVSS descending (nulls last)", async () => {
    const { db } = fakeD1([
      row({ uid: "a", cvss_score: 9.0 }),
      row({ uid: "b", cvss_score: null }),
      row({ uid: "c", cvss_score: 7.5, exploited: 1 }),
      row({ uid: "d", cvss_score: 10 }),
      row({ uid: "e", cvss_score: 9.9, exploited: 1 }),
    ]);
    const { items, total } = await loadDigestItems(db, W);
    expect(total).toBe(5);
    expect(items.map((i) => i.uid)).toEqual(["e", "c", "d", "a", "b"]);
  });
});

// ---------------------------------------------------------------- cron dispatch

describe("scheduled dispatch", () => {
  function ctx() {
    const waits: Promise<unknown>[] = [];
    return { c: { waitUntil: (p: Promise<unknown>) => waits.push(p), passThroughOnException() {} } as unknown as ExecutionContext, waits };
  }
  const ctl = (cron: string) => ({ cron, scheduledTime: SCHED, noRetry() {} }) as ScheduledController;

  it("digest cron runs only the digest", async () => {
    const f = mockFetch();
    const { db, meta } = fakeD1([row()]);
    const { c, waits } = ctx();
    await worker.scheduled(ctl("0 16 * * *"), env(db), c);
    await Promise.all(waits);
    expect(runIngestion).not.toHaveBeenCalled();
    expect(f).toHaveBeenCalledTimes(1);
    expect(status(meta)).toMatchObject({ status: "sent" });
  });

  it("digest cron without a key skips cleanly", async () => {
    const { db, sqls } = fakeD1([row()]);
    const { c, waits } = ctx();
    await worker.scheduled(ctl("0 16 * * *"), env(db, { RESEND_API_KEY: undefined }), c);
    await Promise.all(waits);
    expect(sqls).toEqual([]);
    expect(runIngestion).not.toHaveBeenCalled();
  });

  it("*/10 cron runs only ingestion", async () => {
    const f = mockFetch();
    const { db, sqls } = fakeD1([row()]);
    const { c, waits } = ctx();
    await worker.scheduled(ctl("*/10 * * * *"), env(db), c);
    await Promise.all(waits);
    expect(runIngestion).toHaveBeenCalledTimes(1);
    expect(f).not.toHaveBeenCalled();
    expect(sqls).toEqual([]);
    vi.mocked(runIngestion).mockClear();
  });
});

// ---------------------------------------------------------------- real SQL (node:sqlite)

type SqliteDb = { exec(sql: string): void; prepare(sql: string): { run(...p: unknown[]): { changes: number | bigint }; all(...p: unknown[]): unknown[]; get(...p: unknown[]): unknown } };
let sqlite: { DatabaseSync: new (p: string) => SqliteDb } | null = null;
try {
  const name = "node:sqlite";
  sqlite = await import(/* @vite-ignore */ name);
} catch {
  sqlite = null;
}

/** Minimal D1 adapter over node:sqlite. node:sqlite cannot bind numbered ?N parameters positionally, so they are
 * rewritten to anonymous "?" with the values expanded in order of appearance. */
function positional(sql: string, p: unknown[]): [string, unknown[]] {
  const out: unknown[] = [];
  const text = sql.replace(/\?(\d+)/g, (_m, n: string) => {
    out.push(p[Number(n) - 1]);
    return "?";
  });
  return [text, /\?\d/.test(sql) ? out : p];
}

function sqliteD1(): { d1: D1Database; raw: SqliteDb } {
  const raw = new sqlite!.DatabaseSync(":memory:");
  for (const f of ["0001_init.sql", "0002_perf.sql", "0003_digest.sql"]) raw.exec(readFileSync(`migrations/${f}`, "utf8"));
  const prepare = (sql: string) => {
    let p: unknown[] = [];
    const s = {
      bind: (...a: unknown[]) => ((p = a), s),
      run: async () => {
        const [q, v] = positional(sql, p);
        return { success: true, meta: { changes: Number(raw.prepare(q).run(...v).changes) } };
      },
      all: async () => {
        const [q, v] = positional(sql, p);
        return { results: raw.prepare(q).all(...v) };
      },
      first: async () => {
        const [q, v] = positional(sql, p);
        return raw.prepare(q).get(...v) ?? null;
      },
    };
    return s;
  };
  const d1 = { prepare, batch: async (stmts: { run: () => Promise<unknown> }[]) => Promise.all(stmts.map((s) => s.run())) };
  return { d1: d1 as unknown as D1Database, raw };
}

function classified(o: Partial<ClassifiedItem> = {}): ClassifiedItem {
  return {
    uid: "CVE-2026-1000",
    title: "Item",
    summary: "",
    url: "https://example.com/x",
    category: "vulnerability",
    tier: "high",
    baseRank: 4,
    exploited: false,
    ransomware: false,
    hasExploit: false,
    patchAvailable: null,
    cvssScore: 8.1,
    cvssVector: null,
    cvssVersion: null,
    cvssQuality: 0,
    epss: null,
    epssPercentile: null,
    vendor: "Acme",
    products: ["Foo"],
    ecosystem: null,
    packages: [],
    technologies: [],
    families: [],
    cwes: [],
    weaknesses: [],
    cveIds: ["CVE-2026-1000"],
    sources: ["nvd"],
    links: [],
    primarySource: "nvd",
    primaryQuality: 0,
    kevDateAdded: null,
    kevDueDate: null,
    publishedAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...o,
  } as ClassifiedItem;
}

describe.skipIf(!sqlite)("real SQL (node:sqlite)", () => {
  const upsert = async (d1: D1Database, it: ClassifiedItem, existed: boolean, now: string) => {
    for (const s of upsertStmts(d1, it, existed, now)) await s.run();
  };
  const criticalAt = (raw: SqliteDb, uid: string) => (raw.prepare("SELECT critical_at FROM items WHERE uid = ?").get(uid) as { critical_at: string | null }).critical_at;

  it("critical_at: set on insert-as-critical or on escalation, never moved afterwards", async () => {
    const { d1, raw } = sqliteD1();
    await upsert(d1, classified({ uid: "A" }), false, "2026-12-08T10:00:00.000Z");
    expect(criticalAt(raw, "A")).toBeNull();
    await upsert(d1, classified({ uid: "A", tier: "critical" }), true, "2026-12-10T10:00:00.000Z");
    expect(criticalAt(raw, "A")).toBe("2026-12-10T10:00:00.000Z");
    await upsert(d1, classified({ uid: "A", tier: "critical", title: "edited" }), true, "2026-12-11T10:00:00.000Z");
    expect(criticalAt(raw, "A")).toBe("2026-12-10T10:00:00.000Z");
    await upsert(d1, classified({ uid: "A", tier: "high" }), true, "2026-12-12T10:00:00.000Z");
    await upsert(d1, classified({ uid: "A", tier: "critical" }), true, "2026-12-13T10:00:00.000Z");
    expect(criticalAt(raw, "A")).toBe("2026-12-10T10:00:00.000Z");
    await upsert(d1, classified({ uid: "B", tier: "critical" }), false, "2026-12-10T11:00:00.000Z");
    expect(criticalAt(raw, "B")).toBe("2026-12-10T11:00:00.000Z");
  });

  it("deploy gap: a critical row with NULL critical_at (old Worker) keeps first_seen_at, so it is not re-sent later", async () => {
    const { d1, raw } = sqliteD1();
    // Row as written by the pre-0003 Worker after the migration ran: critical, critical_at NULL.
    raw.exec(`INSERT INTO items (uid, title, category, tier, tier_rank, primary_source, published_at, updated_at, first_seen_at, last_seen_at)
              VALUES ('G', 't', 'vulnerability', 'critical', 5, 'nvd', 'p', 'u', '2026-12-10T10:00:00.000Z', '2026-12-10T10:00:00.000Z')`);
    // The digest of 2026-12-10 dates it by first_seen_at (query fallback) ...
    expect((await loadDigestItems(d1, W)).items.map((i) => i.uid)).toEqual(["G"]);
    // ... and the next new-code upsert must keep that date instead of "now".
    await upsert(d1, classified({ uid: "G", tier: "critical", title: "edited" }), true, "2026-12-11T09:00:00.000Z");
    expect(criticalAt(raw, "G")).toBe("2026-12-10T10:00:00.000Z");
    expect((await loadDigestItems(d1, digestWindow(SCHED + 86_400_000))).total).toBe(0);
    // A non-critical row with NULL critical_at still gets the escalation time.
    raw.exec(`INSERT INTO items (uid, title, category, tier, tier_rank, primary_source, published_at, updated_at, first_seen_at, last_seen_at)
              VALUES ('H2', 't', 'vulnerability', 'high', 4, 'nvd', 'p', 'u', '2026-12-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z')`);
    await upsert(d1, classified({ uid: "H2", tier: "critical" }), true, "2026-12-11T09:00:00.000Z");
    expect(criticalAt(raw, "H2")).toBe("2026-12-11T09:00:00.000Z");
  });

  it("migration backfills critical_at from first_seen_at", () => {
    const raw = new sqlite!.DatabaseSync(":memory:");
    for (const f of ["0001_init.sql", "0002_perf.sql"]) raw.exec(readFileSync(`migrations/${f}`, "utf8"));
    raw.exec(`INSERT INTO items (uid, title, category, tier, tier_rank, primary_source, published_at, updated_at, first_seen_at, last_seen_at)
              VALUES ('C', 't', 'vulnerability', 'critical', 5, 'nvd', 'p', 'u', '2026-12-01T00:00:00.000Z', 'l'),
                     ('H', 't', 'vulnerability', 'high', 4, 'nvd', 'p', 'u', '2026-12-01T00:00:00.000Z', 'l')`);
    raw.exec(readFileSync("migrations/0003_digest.sql", "utf8"));
    expect(criticalAt(raw, "C")).toBe("2026-12-01T00:00:00.000Z");
    expect(criticalAt(raw, "H")).toBeNull();
  });

  it("window query, ordering, total and once-per-day claim on real SQLite", async () => {
    const f = mockFetch();
    const { d1, raw } = sqliteD1();
    await upsert(d1, classified({ uid: "in1", tier: "critical", cvssScore: 9.1 }), false, "2026-12-09T16:00:00.000Z");
    await upsert(d1, classified({ uid: "in2", tier: "critical", cvssScore: 7.0, exploited: true }), false, "2026-12-10T15:59:59.999Z");
    await upsert(d1, classified({ uid: "in3", tier: "critical", cvssScore: null }), false, "2026-12-10T12:00:00.000Z");
    await upsert(d1, classified({ uid: "yday", tier: "critical" }), false, "2026-12-09T15:59:59.999Z");
    await upsert(d1, classified({ uid: "tmrw", tier: "critical" }), false, "2026-12-10T16:00:00.000Z");
    await upsert(d1, classified({ uid: "high", tier: "high" }), false, "2026-12-10T12:00:00.000Z");
    // Escalated today, first seen long ago.
    await upsert(d1, classified({ uid: "esc" }), false, "2026-11-01T00:00:00.000Z");
    await upsert(d1, classified({ uid: "esc", tier: "critical", cvssScore: 9.5 }), true, "2026-12-10T08:00:00.000Z");

    const { items, total } = await loadDigestItems(d1, W, 3);
    expect(total).toBe(4);
    expect(items.map((i) => i.uid)).toEqual(["in2", "esc", "in1"]);

    const e = env(d1);
    const results = await Promise.all([runDigest(e, SCHED), runDigest(e, SCHED), runDigest(e, SCHED)]);
    expect(results.filter((r) => r.status === "sent")).toHaveLength(1);
    expect(f).toHaveBeenCalledTimes(1);
    expect(sentBody(f).subject).toBe("OnlyBugs: 4 critical vulnerabilities — 2026-12-10");
    const v = JSON.parse((raw.prepare("SELECT v FROM meta WHERE k = ?").get(DAY_KEY) as { v: string }).v);
    expect(v).toMatchObject({ status: "sent", count: 4 });
  });
});
