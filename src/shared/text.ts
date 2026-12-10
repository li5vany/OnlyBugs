// Small, dependency-free text helpers (fast enough for the Workers free-plan CPU budget).

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  ndash: "–",
  mdash: "—",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  hellip: "…",
  copy: "©",
  reg: "®",
  trade: "™",
  laquo: "«",
  raquo: "»",
  bull: "•",
  middot: "·",
};

export function decodeEntities(s: string): string {
  if (s.indexOf("&") === -1) return s;
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (m, e: string) => {
    if (e[0] === "#") {
      const code = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      if (!Number.isFinite(code) || code < 0 || code > 0x10ffff) return m;
      try {
        return String.fromCodePoint(code);
      } catch {
        return m;
      }
    }
    const v = NAMED_ENTITIES[e.toLowerCase()];
    return v ?? m;
  });
}

/** Remove CDATA wrappers. */
export function stripCdata(s: string): string {
  if (s.indexOf("<![CDATA[") === -1) return s;
  return s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1");
}

/**
 * Convert an HTML/XML fragment (possibly entity-encoded HTML, as in many RSS
 * descriptions) into plain text. Output is NOT safe for innerHTML; the
 * frontend always renders with textContent.
 */
export function htmlToText(s: string | null | undefined): string {
  if (!s) return "";
  // XML layer first: entity-escaped HTML (&lt;p&gt;, &amp;amp;) becomes real markup so it can be stripped,
  // then the HTML layer is decoded below.
  let t = decodeEntities(stripCdata(s));
  t = t
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|h[1-6]|tr)>/gi, "\n")
    .replace(/<[^>]+>/g, " ");
  t = decodeEntities(t);
  return t
    .replace(/[ \t\f\v ]+/g, " ")
    .replace(/\s*\n\s*/g, "\n")
    .replace(/\n{2,}/g, "\n")
    .trim();
}

export function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  const cut = s.slice(0, max);
  const sp = cut.lastIndexOf(" ");
  return (sp > max * 0.7 ? cut.slice(0, sp) : cut).trimEnd() + "…";
}

const CVE_RE = /\bCVE-(\d{4})-(\d{4,7})\b/gi;

/** Unique, upper-cased CVE ids in order of appearance. */
export function extractCves(...texts: (string | null | undefined)[]): string[] {
  const seen = new Set<string>();
  for (const t of texts) {
    if (!t) continue;
    CVE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = CVE_RE.exec(t))) seen.add(`CVE-${m[1]}-${m[2]}`);
  }
  return [...seen];
}

const TRACKING_PARAMS = /^(utm_[a-z]+|vs_[a-z]+|fbclid|gclid|mc_cid|mc_eid|ref|source|rss|feed)$/i;

/** Normalized URL used as a dedupe key: lowercase host, no scheme/www/fragment/tracking params/trailing slash. */
export function normalizeUrl(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const url = new URL(u.trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    const params = [...url.searchParams.entries()].filter(([k]) => !TRACKING_PARAMS.test(k));
    params.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const qs = params.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
    const host = url.hostname.toLowerCase().replace(/^www\./, "");
    const path = url.pathname.replace(/\/+$/, "") || "/";
    return `${host}${path}${qs ? "?" + qs : ""}`;
  } catch {
    return null;
  }
}

/** Only allow http(s) links to reach the database / UI. */
export function safeUrl(u: string | null | undefined): string {
  if (!u) return "";
  const t = u.trim();
  return /^https?:\/\//i.test(t) ? t : "";
}

/** Parse many date formats (RFC 822, ISO 8601, "2026-11-20T00:17:26.170" without zone = UTC). */
export function toIso(d: string | null | undefined): string | null {
  if (!d) return null;
  let s = d.trim();
  if (!s) return null;
  // ISO without timezone (NVD) -> treat as UTC.
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(s)) s += "Z";
  else if (/^\d{4}-\d{2}-\d{2}$/.test(s)) s += "T00:00:00Z";
  const t = Date.parse(s);
  if (Number.isNaN(t)) return null;
  // Reject absurd dates (bad feeds) with a stable null rather than "now" (which would change on every
  // run and force a rewrite). Near-future dates (scheduled maintenance) are kept as-is; cursors are
  // separately capped at "now" (adapters/select.ts) so they never run ahead of the clock.
  if (t < Date.UTC(1995, 0, 1) || t > Date.now() + 2 * 86400_000) return null;
  return new Date(t).toISOString();
}

/** Tokenize for taxonomy matching: lowercase words keeping inner . + # - _ (node.js, c++, pan-os). */
const TOKEN_RE = /[\p{L}\p{N}][\p{L}\p{N}.+#\-_/]*[\p{L}\p{N}+#]|[\p{L}\p{N}]/gu;

/** Tokenize for taxonomy matching: lowercase words keeping inner . + # - _ / (node.js, c++, pan-os). */
export function tokenize(text: string): string[] {
  return text.toLowerCase().match(TOKEN_RE) ?? [];
}

export function uniq<T>(arr: Iterable<T>): T[] {
  return [...new Set(arr)];
}
