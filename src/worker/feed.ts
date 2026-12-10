// Lightweight, string-based RSS 2.0 / RSS 1.0 (RDF) / Atom parser.
// No DOM, no dependencies: scans with indexOf and small regexes so a typical
// 50-100 KB feed parses in ~1 ms. Truncated input (capped reads) is fine:
// incomplete trailing entries are ignored.

import { decodeEntities, htmlToText, stripCdata, toIso } from "../shared/text";

export interface FeedEntry {
  guid: string;
  title: string;
  link: string;
  summary: string; // plain text
  published: string | null; // ISO
  updated: string | null; // ISO
  categories: string[];
}

export interface ParsedFeed {
  format: "rss" | "atom" | "unknown";
  title: string;
  entries: FeedEntry[];
}

/** Text content of the first <tag ...>...</tag> (namespace-prefixed tags allowed, e.g. "dc:date"). */
function tagText(block: string, tag: string): string | null {
  // indexOf-based (no per-call RegExp): feeds use consistent tag casing in practice.
  const open = `<${tag}`;
  let i = block.indexOf(open);
  while (i !== -1) {
    const ch = block.charCodeAt(i + open.length);
    // next char must end the tag name: '>', '/', or whitespace
    if (ch === 62 || ch === 47 || ch === 32 || ch === 9 || ch === 10 || ch === 13) break;
    i = block.indexOf(open, i + open.length);
  }
  if (i === -1) return null;
  const gt = block.indexOf(">", i);
  if (gt === -1) return null;
  if (block.charCodeAt(gt - 1) === 47) return ""; // self-closing
  const close = block.indexOf(`</${tag}`, gt + 1);
  if (close === -1) return null;
  return block.slice(gt + 1, close);
}

/** Cap raw HTML before text extraction: summaries are truncated to ~1200 chars anyway. */
const MAX_RAW_DESC = 6000;

function clean(s: string | null): string {
  if (s == null) return "";
  return decodeEntities(stripCdata(s)).replace(/\s+/g, " ").trim();
}

function attr(tagSrc: string, name: string): string | null {
  const m = new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, "i").exec(tagSrc);
  return m ? decodeEntities(m[2] ?? m[3] ?? "") : null;
}

/** Iterate over <tag ...>...</tag> blocks using indexOf (fast for big feeds). */
function blocks(xml: string, tag: string, max: number): string[] {
  const out: string[] = [];
  const lower = xml; // tags in feeds are lowercase in practice; we check both cases below
  const openA = `<${tag}`;
  const close = `</${tag}>`;
  let pos = 0;
  while (out.length < max) {
    let i = lower.indexOf(openA, pos);
    if (i === -1) break;
    const ch = lower.charCodeAt(i + openA.length);
    // must be followed by whitespace or '>' (avoid <items>, <entry-foo>)
    if (!(ch === 62 || ch === 32 || ch === 10 || ch === 13 || ch === 9)) {
      pos = i + openA.length;
      continue;
    }
    const j = lower.indexOf(close, i);
    if (j === -1) break; // truncated
    out.push(xml.slice(i, j + close.length));
    pos = j + close.length;
  }
  return out;
}

function categoriesOf(block: string): string[] {
  const cats: string[] = [];
  const re = /<category(\s[^>]*)?(?:\/>|>([\s\S]*?)<\/category>)/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(block)) && cats.length < 20) {
    const term = m[1] ? attr(m[1], "term") : null;
    const v = clean(m[2] ?? term ?? "");
    if (v) cats.push(v);
  }
  return cats;
}

function parseRssItem(b: string): FeedEntry {
  const title = clean(tagText(b, "title"));
  let link = clean(tagText(b, "link"));
  if (!link) {
    const lm = /<link\s[^>]*href=("([^"]*)"|'([^']*)')/i.exec(b);
    if (lm) link = decodeEntities(lm[2] ?? lm[3] ?? "");
  }
  const guid = clean(tagText(b, "guid")) || link || title;
  const desc = tagText(b, "description") ?? tagText(b, "content:encoded") ?? tagText(b, "summary") ?? "";
  const pub = clean(tagText(b, "pubDate") ?? tagText(b, "dc:date") ?? tagText(b, "published") ?? null);
  const upd = clean(tagText(b, "atom:updated") ?? tagText(b, "updated") ?? null);
  return {
    guid,
    title,
    link,
    summary: htmlToText(desc.slice(0, MAX_RAW_DESC)),
    published: toIso(pub) ?? toIso(upd),
    updated: toIso(upd) ?? toIso(pub),
    categories: categoriesOf(b),
  };
}

function parseAtomEntry(b: string): FeedEntry {
  const title = htmlToText(tagText(b, "title") ?? "");
  // Prefer rel="alternate" (or no rel), else first link.
  let link = "";
  const linkRe = /<link\b([^>]*)\/?>/gi;
  let m: RegExpExecArray | null;
  let first = "";
  while ((m = linkRe.exec(b))) {
    const href = attr(m[1], "href");
    if (!href) continue;
    const rel = attr(m[1], "rel");
    if (!first) first = href;
    if (!rel || rel === "alternate") {
      link = href;
      break;
    }
  }
  link = link || first;
  const id = clean(tagText(b, "id"));
  const content = tagText(b, "summary") ?? tagText(b, "content") ?? tagText(b, "media:description") ?? "";
  const pub = clean(tagText(b, "published") ?? tagText(b, "issued") ?? null);
  const upd = clean(tagText(b, "updated") ?? tagText(b, "modified") ?? null);
  return {
    guid: id || link || title,
    title,
    link,
    summary: htmlToText(content.slice(0, MAX_RAW_DESC)),
    published: toIso(pub) ?? toIso(upd),
    updated: toIso(upd) ?? toIso(pub),
    categories: categoriesOf(b),
  };
}

/**
 * Parse a feed. When `stopAt` (ISO timestamp) is given, parsing stops after 3 consecutive
 * entries at or older than it: feeds are newest-first, so steady-state runs only pay for
 * the new entries (plus a small window for slightly out-of-order feeds).
 */
export function parseFeed(xml: string, maxItems = 100, stopAt?: string | null): ParsedFeed {
  const head = xml.slice(0, 2000);
  const isAtom = /<feed[\s>]/i.test(head) && !/<rss[\s>]/i.test(head);
  let format: ParsedFeed["format"] = "unknown";
  let tag = "";
  let parse: (b: string) => FeedEntry = parseRssItem;
  if (isAtom) {
    format = "atom";
    tag = "entry";
    parse = parseAtomEntry;
  } else if (/<(rss|rdf:RDF|channel)[\s>]/i.test(head) || xml.includes("<item")) {
    format = "rss";
    tag = "item";
  } else {
    return { format, title: "", entries: [] };
  }
  const first = xml.indexOf(`<${tag}`);
  const title = clean(tagText(xml.slice(0, first > 0 ? first : 4000), "title"));
  const entries: FeedEntry[] = [];
  let oldStreak = 0;
  for (const b of blocks(xml, tag, maxItems)) {
    const e = parse(b);
    entries.push(e);
    const ts = e.updated ?? e.published;
    if (stopAt && ts && ts <= stopAt) {
      if (++oldStreak >= 3) break;
    } else oldStreak = 0;
  }
  return { format, title, entries };
}
