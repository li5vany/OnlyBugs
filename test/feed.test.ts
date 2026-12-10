import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { entriesToRaw } from "../src/worker/adapters/rss";
import { parseFeed } from "../src/worker/feed";
import { decodeEntities, extractCves, htmlToText, normalizeUrl, toIso } from "../src/shared/text";

const fx = (name: string) => readFileSync(join(__dirname, "fixtures", name), "utf8");

describe("parseFeed: RSS 2.0", () => {
  const feed = parseFeed(fx("rss2.xml"));

  it("detects format and channel title", () => {
    expect(feed.format).toBe("rss");
    expect(feed.title).toBe("Example Vendor PSIRT");
    expect(feed.entries).toHaveLength(3);
  });

  it("handles CDATA titles, encoded HTML descriptions and strips scripts/tags", () => {
    const e = feed.entries[0];
    expect(e.title).toBe("FortiOS SSL-VPN heap overflow (CVE-2026-11111) & more");
    expect(e.summary).toContain("exploited in the wild");
    expect(e.summary).not.toContain("<");
    expect(e.summary).not.toContain("alert(1)");
    expect(e.guid).toBe("FG-IR-26-001");
    expect(e.categories).toEqual(["Critical", "FortiOS"]);
    expect(e.published).toBe("2026-11-24T16:00:00.000Z");
  });

  it("handles attributes on <item>, dc:date and content:encoded", () => {
    const e = feed.entries[1];
    expect(e.title).toBe("Cisco IOS XE Web UI Privilege Escalation");
    expect(e.published).toBe("2026-11-20T10:00:00.000Z");
    expect(e.summary).toBe("Security Impact Rating: High. Fixed in version 17.9.5.");
  });

  it("decodes named and numeric entities", () => {
    expect(feed.entries[2].title).toBe("Item & entity ’test’");
    // guid falls back to link
    expect(feed.entries[2].guid).toBe("https://psirt.example.com/advisories/3");
  });

  it("stops early after 3 consecutive entries older than the cursor", () => {
    const items = Array.from({ length: 10 }, (_, i) => `<item><title>n${i}</title><link>https://x/${i}</link><pubDate>${new Date(Date.UTC(2026, 10, 20 - i)).toUTCString()}</pubDate></item>`).join("");
    const xml = `<rss><channel><title>x</title>${items}</channel></rss>`;
    // cursor = Nov 18 -> n0,n1 new; n2 (=cursor), n3, n4 old -> stop after n4
    const feed = parseFeed(xml, 100, "2026-11-18T00:00:00.000Z");
    expect(feed.entries.map((e) => e.title)).toEqual(["n0", "n1", "n2", "n3", "n4"]);
    expect(entriesToRaw("s", feed.entries, "2026-11-18T00:00:00.000Z", 100).items.map((r) => r.title)).toEqual(["n1", "n0"]);
  });

  it("respects maxItems", () => {
    expect(parseFeed(fx("rss2.xml"), 1).entries).toHaveLength(1);
  });
});

describe("parseFeed: Atom", () => {
  const feed = parseFeed(fx("atom.xml"));

  it("parses entries and ignores a truncated trailing entry", () => {
    expect(feed.format).toBe("atom");
    expect(feed.title).toBe("Example Status - Incident History");
    expect(feed.entries).toHaveLength(2);
  });

  it("prefers rel=alternate links and falls back to the first href", () => {
    expect(feed.entries[0].link).toBe("https://status.example.com/incidents/abc");
    expect(feed.entries[1].link).toBe("https://status.example.com/incidents/def");
  });

  it("extracts text from html content, html titles and term categories", () => {
    expect(feed.entries[0].summary).toBe("Resolved - API requests were failing for all customers.");
    expect(feed.entries[1].title).toBe("Elevated error rates & latency");
    expect(feed.entries[1].summary).toBe("We are investigating increased latency.");
    expect(feed.entries[1].categories).toEqual(["api"]);
    expect(feed.entries[0].updated).toBe("2026-11-26T01:58:51.000Z");
    expect(feed.entries[0].guid).toBe("tag:status.example.com,2005:Incident/1");
  });
});

describe("parseFeed: RSS 1.0 (RDF) and junk", () => {
  it("parses RDF items", () => {
    const feed = parseFeed(fx("rdf.xml"));
    expect(feed.format).toBe("rss");
    expect(feed.entries).toHaveLength(1);
    expect(feed.entries[0].published).toBe("2026-11-22T00:00:00.000Z");
  });

  it("returns unknown for non-feeds", () => {
    expect(parseFeed("<!doctype html><html><body>nope</body></html>").format).toBe("unknown");
  });
});

describe("entriesToRaw cursor filtering", () => {
  it("keeps only entries newer than the cursor", () => {
    const feed = parseFeed(fx("atom.xml"));
    const raw = entriesToRaw("status-x", feed.entries, "2026-11-25T23:00:00.000Z", 100);
    expect(raw.items.map((r) => r.guid)).toEqual(["tag:status.example.com,2005:Incident/1"]);
    expect(raw.cut).toBe(false);
    expect(entriesToRaw("status-x", feed.entries, null, 100).items).toHaveLength(2);
  });

  const many = () => {
    const items = Array.from({ length: 10 }, (_, i) => `<item><title>n${i}</title><link>https://x/${i}</link><pubDate>${new Date(Date.UTC(2026, 10, 20, 10 - i)).toUTCString()}</pubDate></item>`).join("");
    return parseFeed(`<rss><channel><title>x</title>${items}</channel></rss>`).entries; // n0 newest (10:00) ... n9 oldest (01:00)
  };
  const NOW = "2026-11-26T00:00:00.000Z";

  it("normal runs take the OLDEST new entries when the limit cuts, and advance the cursor only over them", () => {
    const cursor = "2026-11-20T02:30:00.000Z"; // n0..n7 are new (03:00..10:00)
    const r1 = entriesToRaw("s", many(), cursor, 3, { nowIso: NOW });
    expect(r1.items.map((i) => i.title)).toEqual(["n7", "n6", "n5"]);
    expect(r1.cut).toBe(true);
    expect(r1.newCount).toBe(8);
    expect(r1.cursor).toBe("2026-11-20T05:00:00.000Z");
    // next run continues where it stopped; nothing is skipped
    const r2 = entriesToRaw("s", many(), r1.cursor, 3, { nowIso: NOW });
    expect(r2.items.map((i) => i.title)).toEqual(["n4", "n3", "n2"]);
    const r3 = entriesToRaw("s", many(), r2.cursor, 3, { nowIso: NOW });
    expect(r3.items.map((i) => i.title)).toEqual(["n1", "n0"]);
    expect(r3.cut).toBe(false);
    expect(r3.cursor).toBe("2026-11-20T10:00:00.000Z");
  });

  it("bootstrap runs take only the newest entries", () => {
    const r = entriesToRaw("s", many(), null, 3, { bootstrap: true, nowIso: NOW });
    expect(r.items.map((i) => i.title)).toEqual(["n0", "n1", "n2"]);
    expect(r.cut).toBe(false);
    expect(r.cursor).toBe("2026-11-20T10:00:00.000Z");
  });

  it("never moves the cursor past now", () => {
    const r = entriesToRaw("s", many(), "2026-11-20T00:00:00.000Z", 100, { nowIso: "2026-11-20T06:00:00.000Z" });
    expect(r.cursor).toBe("2026-11-20T06:00:00.000Z");
  });
});

describe("text helpers", () => {
  it("decodeEntities leaves unknown entities alone", () => {
    expect(decodeEntities("a &amp; b &bogus; &#x41;")).toBe("a & b &bogus; A");
  });
  it("htmlToText converts block tags to newlines", () => {
    expect(htmlToText("<p>one</p><p>two<br/>three</p>")).toBe("one\ntwo\nthree");
  });
  it("extractCves dedupes and upper-cases", () => {
    expect(extractCves("cve-2026-1234 and CVE-2026-1234, CVE-2025-99999", "CVE-2024-0001")).toEqual(["CVE-2026-1234", "CVE-2025-99999", "CVE-2024-0001"]);
  });
  it("normalizeUrl strips tracking params, www, fragments and trailing slashes", () => {
    expect(normalizeUrl("https://www.Example.com/a/b/?utm_source=x&b=2&a=1#frag")).toBe("example.com/a/b?a=1&b=2");
    expect(normalizeUrl("javascript:alert(1)")).toBeNull();
  });
  it("toIso treats zone-less ISO as UTC and parses RFC 822", () => {
    expect(toIso("2026-11-20T00:17:26.170")).toBe("2026-11-20T00:17:26.170Z");
    expect(toIso("Wed, 25 Nov 2026 21:27:50 +0000")).toBe("2026-11-25T21:27:50.000Z");
    expect(toIso("garbage")).toBeNull();
  });
});
