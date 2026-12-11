// Daily critical digest feed (/digest.xml): window computation, selection/ordering, RSS rendering and escaping,
// the Pages Function handler. D1 is faked in memory; an extra block re-runs the key paths against real SQLite
// (node:sqlite, when the Node version has it) to check the actual SQL and the critical_at logic.
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { onRequestGet } from "../functions/digest.xml";
import type { ClassifiedItem } from "../src/shared/classify";
import { derivePrimaryTech, latestCompletedWindow, loadDigestItems, renderDigestRss, safeHttpUrl, sortDigestItems, techLabels, windowForDate, type DigestItem } from "../src/shared/digest";
import { upsertStmts } from "../src/worker/store";

const SCHED = Date.UTC(2026, 11, 10, 16, 0, 3); // 2026-12-10 16:00:03Z = 12:00 AST
const W = latestCompletedWindow(SCHED);

afterEach(() => {
  vi.useRealTimers();
});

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
  technologies: string;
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
    technologies: "[]",
    primary_source: "nvd",
    critical_at: "2026-12-10T09:00:00.000Z",
    first_seen_at: "2026-12-01T00:00:00.000Z",
    ...o,
  };
}

/** In-memory D1 covering exactly the items query: filters by window, orders like the SQL, applies the limit. */
function fakeD1(rows: Row[] = []) {
  const prepare = (sql: string) => {
    let p: unknown[] = [];
    const stmt = {
      bind: (...args: unknown[]) => ((p = args), stmt),
      all: async () => {
        if (!/FROM items/.test(sql)) throw new Error(`unexpected all(): ${sql}`);
        const [start, end, , limit] = p as [string, string, number, number];
        const hit = rows
          .filter((r) => {
            const t = r.critical_at ?? r.first_seen_at;
            return r.tier === "critical" && t >= start && t < end;
          })
          .sort(
            (a, b) =>
              b.exploited - a.exploited ||
              (b.cvss_score ?? -1) - (a.cvss_score ?? -1) ||
              (b.epss ?? -1) - (a.epss ?? -1) ||
              (a.uid < b.uid ? -1 : 1),
          );
        return { results: hit.slice(0, limit).map((r) => ({ ...r, critical_at: r.critical_at ?? r.first_seen_at, total: hit.length })) };
      },
    };
    return stmt;
  };
  return { prepare } as unknown as D1Database;
}

const ctxFor = (db: D1Database, qs = "") =>
  ({ request: new Request(`https://onlybugs-d5g.pages.dev/digest.xml${qs}`), env: { DB: db } }) as unknown as Parameters<typeof onRequestGet>[0];

// ---------------------------------------------------------------- window

describe("digest window", () => {
  it("before 16:00Z: the window ended yesterday 16:00Z", () => {
    expect(latestCompletedWindow(Date.UTC(2026, 11, 10, 15, 59, 59, 999))).toEqual({
      date: "2026-12-09",
      startIso: "2026-12-08T16:00:00.000Z",
      endIso: "2026-12-09T16:00:00.000Z",
    });
    expect(latestCompletedWindow(Date.UTC(2026, 11, 10, 0, 0, 0)).endIso).toBe("2026-12-09T16:00:00.000Z");
  });

  it("at/after 16:00Z: the window ends today 16:00Z; consecutive windows tile", () => {
    expect(latestCompletedWindow(Date.UTC(2026, 11, 10, 16, 0, 0))).toEqual({
      date: "2026-12-10",
      startIso: "2026-12-09T16:00:00.000Z",
      endIso: "2026-12-10T16:00:00.000Z",
    });
    expect(latestCompletedWindow(Date.UTC(2026, 11, 10, 23, 59)).endIso).toBe("2026-12-10T16:00:00.000Z");
    expect(latestCompletedWindow(SCHED + 86_400_000).startIso).toBe(W.endIso);
  });

  it("crosses month and year boundaries", () => {
    expect(latestCompletedWindow(Date.UTC(2027, 0, 1, 3)).endIso).toBe("2026-12-31T16:00:00.000Z");
    expect(windowForDate("2027-03-01")!.startIso).toBe("2027-02-28T16:00:00.000Z");
  });

  it("?date selects the window ending at 16:00Z that day", () => {
    expect(windowForDate("2026-12-10")).toEqual(W);
  });

  it("windowForDate validates strictly", () => {
    for (const bad of ["", "2026-12-1", "2026-2-10", "2026-02-30", "2026-13-01", "2026-12-10T00:00:00Z", " 2026-12-10", "2026-12-10 ", "20261210", "abcd-ef-gh", "2026-00-10", "2026-12-00", "2026-12-10\n"]) {
      expect(windowForDate(bad), JSON.stringify(bad)).toBeNull();
    }
    expect(windowForDate("2028-02-29")).not.toBeNull();
    expect(windowForDate("2027-02-29")).toBeNull();
  });
});

// ---------------------------------------------------------------- selection + ordering

describe("selection and ordering", () => {
  it("only critical items in [start, end), exploited first, then CVSS desc (nulls last), then EPSS", async () => {
    const db = fakeD1([
      row({ uid: "a", cvss_score: 9.0 }),
      row({ uid: "b", cvss_score: null }),
      row({ uid: "c", cvss_score: 7.5, exploited: 1 }),
      row({ uid: "d", cvss_score: 10 }),
      row({ uid: "e", cvss_score: 9.9, exploited: 1 }),
      row({ uid: "f", cvss_score: 9.0, epss: 0.9 }),
      row({ uid: "h", tier: "high" }),
      row({ uid: "old", critical_at: "2026-12-09T15:59:59.999Z" }),
      row({ uid: "late", critical_at: "2026-12-10T16:00:00.000Z" }),
      row({ uid: "start", critical_at: "2026-12-09T16:00:00.000Z", cvss_score: 1 }),
    ]);
    const { items, total } = await loadDigestItems(db, W);
    expect(total).toBe(7);
    expect(items.map((i) => i.uid)).toEqual(["e", "c", "d", "f", "a", "start", "b"]);
  });

  it("caps at 100 items", async () => {
    const db = fakeD1(Array.from({ length: 130 }, (_, i) => row({ uid: `u${String(i).padStart(3, "0")}` })));
    const res = await onRequestGet(ctxFor(db, "?date=2026-12-10"));
    const xml = await res.text();
    expect(xml.match(/<item>/g)).toHaveLength(100);
  });
});

// ---------------------------------------------------------------- RSS rendering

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
    technologies: [],
    primaryTech: "Acme Foo",
    source: "NVD",
    criticalAt: "2026-12-10T09:00:00.000Z",
    ...o,
  };
}
const render = (items: DigestItem[]) => renderDigestRss(items, W, "https://site.example/", "https://site.example/digest.xml");

describe("renderDigestRss", () => {
  it("renders the item fields", () => {
    const xml = render([item({ exploited: true, ransomware: true })]);
    expect(xml).toContain("<title>[EXPLOITED] [RANSOMWARE] Remote code execution in Foo</title>");
    expect(xml).toContain("<link>https://example.com/a</link>");
    expect(xml).toContain('<guid isPermaLink="false">CVE-2026-0001</guid>');
    expect(xml).toContain("<pubDate>Thu, 10 Dec 2026 09:00:00 GMT</pubDate>");
    expect(xml).toContain("<description>Acme Foo | CVE-2026-0001 | CVSS 9.8 | EPSS 45.7% | Acme / Foo | source: NVD</description>");
    expect(xml).toContain("<title>OnlyBugs daily critical digest \u2014 2026-12-10</title>");
    expect(xml).toContain("2026-12-09 16:00 UTC to 2026-12-10 16:00 UTC");
  });

  it("no badges when not flagged", () => {
    expect(render([item()])).toContain("<title>Remote code execution in Foo</title>");
  });

  it("escapes <script> and & everywhere and strips invalid XML characters", () => {
    const xml = render([
      item({ title: `<script>alert("x")</script> & co\u0001\u0008`, vendor: "<b>Evil</b>", products: ["a&b"], cveIds: ["<i>CVE</i>"], source: "<s>src", uid: "u&<1>", url: "https://ok.example/p?a=1&b=2" }),
    ]);
    expect(xml).not.toContain("<script>");
    expect(xml).not.toContain("<b>Evil");
    expect(xml).not.toContain("<i>CVE");
    expect(xml).not.toContain("<s>src");
    expect(xml).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; co");
    expect(xml).toContain("a&amp;b");
    expect(xml).toContain('<guid isPermaLink="false">u&amp;&lt;1&gt;</guid>');
    expect(xml).toContain("<link>https://ok.example/p?a=1&amp;b=2</link>");
    expect(xml).not.toMatch(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/);
  });

  it("never uses non-http(s) links; falls back to the OnlyBugs item page", () => {
    const xml = render([
      item({ uid: "a", url: "javascript:alert(1)" }),
      item({ uid: "b", url: "data:text/html,x" }),
      item({ uid: "c", url: "" }),
      item({ uid: "d", url: "https://ok.example/p" }),
    ]);
    expect(xml).not.toContain("javascript:");
    expect(xml).not.toContain("data:text");
    expect(xml).toContain("<link>https://site.example/?id=a</link>");
    expect(xml).toContain("<link>https://site.example/?id=b</link>");
    expect(xml).toContain("<link>https://site.example/?id=c</link>");
    expect(xml).toContain("<link>https://ok.example/p</link>");
    expect(safeHttpUrl("ftp://x")).toBeNull();
  });

  it("an empty window gives a valid feed with zero items", () => {
    const xml = render([]);
    expect(xml).toContain('<rss version="2.0"');
    expect(xml).toContain("</channel>");
    expect(xml).not.toContain("<item>");
  });
});

describe("technology grouping", () => {
  it("maps tech ids to labels: deduped, unknown ids dropped", () => {
    expect(techLabels(["siem", "nope", "email", "siem"])).toEqual(["SIEM / security tools", "Email servers & clients"]);
    expect(techLabels(["nope"])).toEqual([]);
  });

  it("primaryTech fallback chain: tech label, vendor + first product, vendor, Sin clasificar", () => {
    expect(derivePrimaryTech(["VoIP / UC"], "Acme", ["Foo"])).toBe("VoIP / UC");
    expect(derivePrimaryTech([], "f5", ["BIG-IP APM"])).toBe("F5 BIG-IP APM");
    expect(derivePrimaryTech([], "f5", [])).toBe("F5");
    expect(derivePrimaryTech([], null, ["Foo"])).toBe("Sin clasificar");
    expect(derivePrimaryTech([], "  ", [])).toBe("Sin clasificar");
  });

  it("loadDigestItems decodes technologies and primaryTech", async () => {
    const db = fakeD1([
      row({ uid: "t", technologies: '["email","nope","voip"]' }),
      row({ uid: "v", technologies: "[]", vendor: "f5", products: '["BIG-IP APM"]' }),
      row({ uid: "n", technologies: "not json", vendor: null, products: "[]" }),
    ]);
    const { items } = await loadDigestItems(db, W);
    const by = Object.fromEntries(items.map((i) => [i.uid, i]));
    expect(by.t.technologies).toEqual(["Email servers & clients", "VoIP / UC"]);
    expect(by.t.primaryTech).toBe("Email servers & clients");
    expect(by.v.technologies).toEqual([]);
    expect(by.v.primaryTech).toBe("F5 BIG-IP APM");
    expect(by.n.primaryTech).toBe("Sin clasificar");
  });

  it("groups by primaryTech (case-insensitive), Sin clasificar last, priority order within a group", () => {
    const mk = (uid: string, primaryTech: string, o: Partial<DigestItem> = {}) => item({ uid, primaryTech, ...o });
    const sorted = sortDigestItems([
      mk("u1", "Sin clasificar", { exploited: true, cvssScore: 10 }),
      mk("z1", "Zimbra"),
      mk("b-low", "beta", { cvssScore: 5 }),
      mk("b-null", "beta", { cvssScore: null }),
      mk("b-hi", "Beta", { cvssScore: 9 }),
      mk("b-exp", "beta", { cvssScore: 1, exploited: true }),
      mk("a1", "Alpha"),
      mk("b-epss", "beta", { cvssScore: 5, epss: 0.9 }),
    ]);
    expect(sorted.map((i) => i.uid)).toEqual(["a1", "b-exp", "b-hi", "b-epss", "b-low", "b-null", "z1", "u1"]);
  });

  it("the SQL cap is kept before grouping, and the feed comes out grouped", async () => {
    const db = fakeD1([
      row({ uid: "z", technologies: '["voip"]', cvss_score: 9.0 }),
      row({ uid: "a", technologies: '["email"]', cvss_score: 9.5 }),
      row({ uid: "n", technologies: "[]", vendor: null, products: "[]", cvss_score: 9.9 }),
      row({ uid: "dropped", technologies: '["email"]', cvss_score: 1 }),
    ]);
    const { items } = await loadDigestItems(db, W, 3);
    expect(items.map((i) => i.uid)).toEqual(["a", "z", "n"]);
  });

  it("renders one <category> per technology, or primaryTech when none, escaped; description prefixed", () => {
    const xml = render([
      item({ uid: "m", technologies: ["A & B", "<C>"], primaryTech: "A & B" }),
      item({ uid: "s", technologies: [], primaryTech: "Sin clasificar", vendor: null, products: [] }),
    ]);
    expect(xml).toContain("<category>A &amp; B</category>\n<category>&lt;C&gt;</category>");
    expect(xml).not.toContain("<category><C>");
    expect(xml).toContain("<description>A &amp; B | CVE-2026-0001");
    expect(xml.match(/<category>/g)).toHaveLength(3);
    expect(xml).toContain("<category>Sin clasificar</category>");
    expect(xml).toContain("<description>Sin clasificar | CVE-2026-0001");
  });
});

// ---------------------------------------------------------------- handler

describe("GET /digest.xml", () => {
  it("serves the latest completed window with RSS headers (before 16:00Z)", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(Date.UTC(2026, 11, 10, 15, 0));
    const db = fakeD1([row({ uid: "today", critical_at: "2026-12-10T09:00:00.000Z" }), row({ uid: "yday", critical_at: "2026-12-09T09:00:00.000Z" })]);
    const res = await onRequestGet(ctxFor(db));
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/rss+xml; charset=utf-8");
    expect(res.headers.get("cache-control")).toBe("public, max-age=300");
    const xml = await res.text();
    expect(xml).toContain("digest \u2014 2026-12-09");
    expect(xml).toContain("yday");
    expect(xml).not.toContain("today");
  });

  it("after 16:00Z the window is the one that ended today", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(Date.UTC(2026, 11, 10, 16, 5));
    const db = fakeD1([row({ uid: "today", critical_at: "2026-12-10T09:00:00.000Z" }), row({ uid: "yday", critical_at: "2026-12-09T09:00:00.000Z" })]);
    const xml = await (await onRequestGet(ctxFor(db))).text();
    expect(xml).toContain("digest \u2014 2026-12-10");
    expect(xml).toContain("today");
    expect(xml).not.toContain("yday");
  });

  it("?date selects an explicit window", async () => {
    const db = fakeD1([row({ uid: "today", critical_at: "2026-12-10T09:00:00.000Z" }), row({ uid: "yday", critical_at: "2026-12-09T09:00:00.000Z" })]);
    const xml = await (await onRequestGet(ctxFor(db, "?date=2026-12-09"))).text();
    expect(xml).toContain("digest \u2014 2026-12-09");
    expect(xml).toContain("yday");
    expect(xml).not.toContain("today");
  });

  it("empty window: 200 with a valid feed and no items", async () => {
    const res = await onRequestGet(ctxFor(fakeD1([]), "?date=2020-01-01"));
    expect(res.status).toBe(200);
    const xml = await res.text();
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
    expect(xml).not.toContain("<item>");
  });

  it("bad ?date gives 400", async () => {
    for (const q of ["?date=nope", "?date=2026-02-30", "?date=", "?date=2026-12-10T00:00", "?date=2026-1-1"]) {
      const res = await onRequestGet(ctxFor(fakeD1([]), q));
      expect(res.status, q).toBe(400);
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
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

  it("deploy gap: a critical row with NULL critical_at (old Worker) keeps first_seen_at, so it is not repeated later", async () => {
    const { d1, raw } = sqliteD1();
    // Row as written by the pre-0003 Worker after the migration ran: critical, critical_at NULL.
    raw.exec(`INSERT INTO items (uid, title, category, tier, tier_rank, primary_source, published_at, updated_at, first_seen_at, last_seen_at)
              VALUES ('G', 't', 'vulnerability', 'critical', 5, 'nvd', 'p', 'u', '2026-12-10T10:00:00.000Z', '2026-12-10T10:00:00.000Z')`);
    // The digest of 2026-12-10 dates it by first_seen_at (query fallback) ...
    expect((await loadDigestItems(d1, W)).items.map((i) => i.uid)).toEqual(["G"]);
    // ... and the next new-code upsert must keep that date instead of "now".
    await upsert(d1, classified({ uid: "G", tier: "critical", title: "edited" }), true, "2026-12-11T09:00:00.000Z");
    expect(criticalAt(raw, "G")).toBe("2026-12-10T10:00:00.000Z");
    expect((await loadDigestItems(d1, latestCompletedWindow(SCHED + 86_400_000))).total).toBe(0);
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

  it("window query, ordering and total on real SQLite", async () => {
    const { d1 } = sqliteD1();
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
  });
});
