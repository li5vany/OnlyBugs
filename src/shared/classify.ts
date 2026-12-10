// Classifier: turns a RawItem (adapter output) into a classified Item.
// Pure functions only, shared by the Worker (ingestion) and tests.

import { SOURCE_BY_ID } from "./sources";
import { ECOSYSTEM_TECHS, TECHS, TECH_BY_ID, canonicalVendor } from "./taxonomy";
import { extractCves, normalizeUrl, safeUrl, tokenize, truncate, uniq } from "./text";
import {
  RANK_TIER,
  TIER_RANK,
  type Category,
  type Item,
  type Link,
  type RawItem,
  type SourceDef,
  type Tier,
} from "./types";

// ---------------------------------------------------------------------------
// Technology matching (word n-gram lookup, O(tokens))
// ---------------------------------------------------------------------------

/** Labels that are too ambiguous to be used as an alias on their own. */
const AMBIGUOUS_LABELS = new Set(["go", "express", "spring", "ruby", "edge", "office", "zoom", "slack", "rust", "llm"]);

interface AliasIndex {
  map: Map<string, string[]>;
  /** For each first token of an alias: the longest alias length (in tokens) starting with it. */
  starts: Map<string, number>;
  cpeVendor: Map<string, string[]>;
}

let INDEX: AliasIndex | null = null;

function aliasIndex(): AliasIndex {
  if (INDEX) return INDEX;
  const map = new Map<string, string[]>();
  const cpeVendor = new Map<string, string[]>();
  const starts = new Map<string, number>();
  const add = (alias: string, id: string) => {
    const toks = tokenize(alias);
    const key = toks.join(" ");
    if (!key) return;
    starts.set(toks[0], Math.max(starts.get(toks[0]) ?? 0, Math.min(toks.length, 4)));
    const arr = map.get(key);
    if (arr) {
      if (!arr.includes(id)) arr.push(id);
    } else map.set(key, [id]);
  };
  for (const t of TECHS) {
    const label = t.label.toLowerCase();
    if (!AMBIGUOUS_LABELS.has(label) && !label.includes("/") && !label.includes("(")) add(label, t.id);
    for (const a of t.aliases) add(a, t.id);
    for (const v of t.cpeVendors ?? []) {
      const arr = cpeVendor.get(v) ?? [];
      arr.push(t.id);
      cpeVendor.set(v, arr);
    }
  }
  INDEX = { map, starts, cpeVendor };
  return INDEX;
}

/** Match taxonomy technologies in free text (whole-word, multi-word aliases supported). */
export function matchTechs(text: string): string[] {
  const { map, starts } = aliasIndex();
  const toks = tokenize(text);
  const found = new Set<string>();
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    // Only build n-grams when some alias starts with this token (keeps this O(tokens)).
    const maxN = starts.get(tok);
    if (maxN) {
      let gram = tok;
      for (let n = 0; n < maxN && i + n < toks.length; n++) {
        if (n > 0) gram += " " + toks[i + n];
        const hit = map.get(gram);
        if (hit) for (const id of hit) found.add(id);
      }
    }
    // Sub-tokens of hyphen/slash compounds ("chrome-based", "windows/linux").
    if (tok.length > 3 && (tok.includes("-") || tok.includes("/"))) {
      for (const sub of tok.split(/[-/]+/)) {
        const hit = sub && map.get(sub);
        if (hit) for (const id of hit) found.add(id);
      }
    }
  }
  return [...found];
}

/** Map "vendor:product" CPE pairs to technologies. */
export function techsFromCpes(cpes: string[]): string[] {
  const { cpeVendor } = aliasIndex();
  const out = new Set<string>();
  const texts: string[] = [];
  for (const c of cpes) {
    const [vendor, product] = c.split(":");
    if (!vendor) continue;
    for (const id of cpeVendor.get(vendor) ?? []) out.add(id);
    texts.push(`${vendor.replace(/_/g, " ")} ${(product ?? "").replace(/_/g, " ")}`);
  }
  if (texts.length) for (const id of matchTechs(texts.join(" ; "))) out.add(id);
  return [...out];
}

/** Parse "cpe:2.3:a:vendor:product:..." into "vendor:product". */
export function cpePair(cpe: string): string | null {
  const p = cpe.split(":");
  if (p.length < 5 || p[0] !== "cpe") return null;
  const vendor = p[3];
  const product = p[4];
  if (!vendor || vendor === "*") return null;
  return `${vendor}:${product === "*" ? "" : product}`;
}

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

export function cvssToTier(score: number | null | undefined): Tier | null {
  if (score == null || !Number.isFinite(score) || score <= 0) return score === 0 ? "info" : null;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

/** Vendor / GHSA / Red Hat / MSRC severity words. */
export function severityWordToTier(word: string | null | undefined): Tier | null {
  if (!word) return null;
  const w = word.toLowerCase().trim();
  if (/^(critical|crit|urgent)/.test(w)) return "critical";
  if (/^(high|important|severe)/.test(w)) return "high";
  if (/^(medium|moderate)/.test(w)) return "medium";
  if (/^low/.test(w)) return "low";
  if (/^(none|informational|info|unknown)/.test(w)) return "info";
  return null;
}

/** Look for an explicit severity statement in advisory text ("Severity: High", "Security Impact Rating: Critical"). */
export function severityFromText(text: string): Tier | null {
  const m =
    /(?:severity(?: rating| level)?|impact rating|security impact rating|max(?:imum)? severity|cvss severity|risk(?: level)?|threat level)\s*[:=\-]?\s*(critical|high|important|medium|moderate|low)\b/i.exec(
      text,
    ) || /\b(critical|high|important|medium|moderate|low)[\s-]+(?:severity|risk|impact)\b/i.exec(text);
  return m ? severityWordToTier(m[1]) : null;
}

export function outageTier(text: string): Tier {
  const t = text.toLowerCase();
  if (/\b(scheduled|planned) maintenance\b|\bmaintenance window\b|\bmaintenance\b/.test(t) && !/\boutage\b/.test(t)) return "info";
  if (/\b(major|full|complete|global|widespread) (outage|disruption)|\boutage\b|\bis down\b|\bunavailable\b|\bunable to (access|log ?in|sign ?in|connect)|\bservice disruption\b|\bnot loading\b|\bdegraded availability\b/.test(t))
    return "high";
  if (/\bdegrad|\belevated (error|latency|failure)|\bincreased (error|latency|failure)|\bpartial\b|\bintermittent|\bdelay|\bslow|\bfailures?\b|\berrors?\b|\bissues?\b/.test(t))
    return "medium";
  return "low";
}

// ---------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------

const EXPLOITED_RE =
  /\b(exploited (in|by|to|as|for|via) (attacks?|the wild|hackers|attackers|threat actors|ransomware)|(flaws?|bugs?|vulnerabilit(y|ies)|zero-days?) (actively )?exploited|exploited (flaws?|bugs?)|(hackers|attackers|threat actors|ransomware (gangs?|operators?)|apts?) (are |now |have been )?(actively )?(exploit(ing|ed|s)?|abus(e|ing|ed))\b|actively[- ]exploited|exploited in the wild|in[- ]the[- ]wild exploitation|exploitation in the wild|under active (attack|exploitation)|actively (attacked|targeted)|active exploitation|known exploited|zero[- ]days?|0[- ]?days?|being exploited|exploited as a zero[- ]day|exploited vulnerabilit(y|ies)|mass[- ]exploit(ed|ation)|exploitation detected|limited,? targeted attacks?|may have been exploited|is aware (of reports )?that an exploit)/i;
const EXPLOITED_NEG_RE =
  /\b(no (known |evidence of |reports of )?(active )?exploitation|not (aware of any|been) (exploited|exploitation)|is not being exploited|not known to be exploited|exploitation (is )?(less|more) likely|zero day initiative|zdi-\d)/i;

export function detectExploited(text: string): boolean {
  const m = EXPLOITED_RE.exec(text);
  if (!m) return false;
  // Look at the sentence around the match for negations.
  const start = Math.max(0, m.index - 120);
  const window = text.slice(start, m.index + m[0].length + 60);
  return !EXPLOITED_NEG_RE.test(window);
}

export function detectRansomware(text: string): boolean {
  return /\bransomware\b/i.test(text);
}

export function detectHasExploit(text: string): boolean {
  return /\b(proof[- ]of[- ]concept|poc (exploit|code|released|available)|public(ly available)? exploit|exploit code|exploit (has been |was )?(released|published)|metasploit module|weaponi[sz]ed|working exploit)/i.test(
    text,
  );
}

export function detectPatch(text: string): boolean | null {
  if (/\b(no (patch|fix|update)( is)? (currently )?available|unpatched|remains unpatched|without a patch|no fix (yet|available))\b/i.test(text)) return false;
  if (
    /\b(patch(es)? (is |are )?(now )?(available|released)|has (been )?(patched|fixed)|fixed in (version )?v?\d|update to (version )?v?\d|upgrade to (version )?v?\d|security update(s)? (is |are )?(available|released)|has released (security )?(updates|patches|fixes)|released (security )?(updates|patches|fixes)|patched versions?|first patched|hotfix)/i.test(
      text,
    )
  )
    return true;
  return null;
}

// ---------------------------------------------------------------------------
// Weakness classes
// ---------------------------------------------------------------------------

export const WEAKNESS_CLASSES: Record<string, string> = {
  rce: "Remote code execution",
  injection: "Injection",
  xss: "Cross-site scripting",
  auth_bypass: "Auth bypass / access control",
  privesc: "Privilege escalation",
  info_disclosure: "Information disclosure",
  dos: "Denial of service",
  memory_corruption: "Memory corruption",
  ssrf: "SSRF",
  path_traversal: "Path traversal",
  deserialization: "Deserialization",
  csrf: "CSRF",
  supply_chain: "Supply chain / malicious package",
  crypto: "Crypto / certificate",
  file_upload: "Unrestricted upload",
  xxe: "XXE",
  open_redirect: "Open redirect",
  race: "Race condition",
};

const CWE_CLASS: Record<string, string> = {};
const addCwes = (cls: string, ids: number[]) => ids.forEach((n) => (CWE_CLASS[`CWE-${n}`] = cls));
addCwes("rce", [94, 95, 96, 97, 1336]);
addCwes("injection", [74, 77, 78, 88, 89, 90, 91, 93, 113, 116, 117, 564, 643, 652, 917, 943, 1236]);
addCwes("xss", [79, 80, 83, 87]);
addCwes("auth_bypass", [284, 285, 287, 288, 289, 290, 294, 302, 303, 304, 305, 306, 307, 425, 521, 522, 639, 640, 798, 862, 863, 1390, 1391]);
addCwes("privesc", [250, 266, 267, 268, 269, 270, 271, 272, 274, 276, 732]);
addCwes("info_disclosure", [200, 201, 203, 208, 209, 215, 312, 319, 359, 497, 532, 538, 548, 552, 668, 922]);
addCwes("dos", [400, 401, 404, 674, 770, 772, 834, 835, 1050, 1333, 405, 407, 409]);
addCwes("memory_corruption", [119, 120, 121, 122, 123, 124, 125, 126, 127, 131, 134, 190, 191, 415, 416, 476, 680, 763, 787, 788, 805, 822, 823, 824, 825, 843, 908, 909]);
addCwes("ssrf", [918]);
addCwes("path_traversal", [22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 59, 61, 73]);
addCwes("deserialization", [502]);
addCwes("csrf", [352]);
addCwes("crypto", [295, 296, 297, 310, 320, 326, 327, 328, 330, 331, 338, 347, 757, 916]);
addCwes("file_upload", [434]);
addCwes("xxe", [611, 776, 827]);
addCwes("open_redirect", [601]);
addCwes("race", [362, 364, 366, 367]);
addCwes("supply_chain", [506, 507, 829, 1357]);

const WEAKNESS_KEYWORDS: [string, RegExp][] = [
  ["rce", /\b(remote code execution|arbitrary code execution|execute arbitrary (code|commands)|code execution|\brce\b|command execution)/i],
  ["injection", /\b(sql injection|sqli|command injection|os command injection|code injection|template injection|ssti|ldap injection|crlf injection|header injection|argument injection|prompt injection)/i],
  ["xss", /\b(cross[- ]site scripting|xss)\b/i],
  ["auth_bypass", /\b(authentication bypass|auth bypass|bypass (authentication|authorization|access)|missing authorization|improper (access control|authorization|authentication)|unauthenticated access|broken access control|hard[- ]coded (credentials|password)|idor|insecure direct object)/i],
  ["privesc", /\b(privilege escalation|elevation of privilege|escalate privileges|local privilege|gain (root|system|admin) privileges|lpe\b)/i],
  ["info_disclosure", /\b(information disclosure|information exposure|sensitive information|data exposure|data leak|memory leak|exposes? (sensitive|credentials|secrets))/i],
  ["dos", /\b(denial[- ]of[- ]service|\bdos\b|ddos|resource exhaustion|infinite loop|crash(es)?|uncontrolled recursion|redos)\b/i],
  ["memory_corruption", /\b(buffer overflow|heap overflow|stack overflow|use[- ]after[- ]free|out[- ]of[- ]bounds (read|write)|memory corruption|type confusion|double free|null pointer dereference|integer overflow|heap[- ]based|stack[- ]based)/i],
  ["ssrf", /\b(server[- ]side request forgery|ssrf)\b/i],
  ["path_traversal", /\b(path traversal|directory traversal|\.\.\/|arbitrary file (read|write|deletion)|local file inclusion|\blfi\b)/i],
  ["deserialization", /\b(deserialization|deserialisation|unsafe (unmarshal|pickle)|object injection)/i],
  ["csrf", /\b(cross[- ]site request forgery|csrf)\b/i],
  ["supply_chain", /\b(malicious (package|packages|npm|pypi|extension|version|code was|update)|supply[- ]chain (attack|compromise)|typosquat|compromised (package|maintainer|account|dependency)|backdoored|embedded malicious code|dependency confusion)/i],
  ["crypto", /\b(certificate validation|weak (encryption|cipher|crypto)|cryptographic|signature (verification|bypass)|tls (bypass|downgrade))/i],
  ["file_upload", /\b(unrestricted (file )?upload|arbitrary file upload|malicious file upload)/i],
  ["xxe", /\b(xml external entit(y|ies)|xxe)\b/i],
  ["open_redirect", /\bopen redirect/i],
  ["race", /\b(race condition|toctou|time-of-check)/i],
];

export function weaknessesFrom(cwes: string[], text: string): string[] {
  const out = new Set<string>();
  for (const c of cwes) {
    const cls = CWE_CLASS[c.toUpperCase()];
    if (cls) out.add(cls);
  }
  for (const [cls, re] of WEAKNESS_KEYWORDS) if (re.test(text)) out.add(cls);
  // command injection is both injection and RCE
  if (out.has("injection") && /\b(os )?command injection/i.test(text)) out.add("rce");
  if (cwes.some((c) => c === "CWE-77" || c === "CWE-78")) out.add("rce");
  return [...out];
}

// ---------------------------------------------------------------------------
// Category
// ---------------------------------------------------------------------------

const BREACH_RE = /\b(data breach|breach(ed|es)?|leak(ed|s)? (data|records|database)|stolen data|data (theft|stolen)|exposed (data|records|database)|hacked|hackers? (stole|accessed)|extortion|cyber ?attack|cyber incident|security incident|victims?)\b/i;
const THREAT_RE = /\b(ransomware|malware|botnet|trojan|backdoor|info-?stealer|stealer|\brat\b|apt ?\d+|phishing|threat actors?|hacking group|loader|wiper|spyware|cryptominer|worm|campaign|espionage|state-sponsored|c2|command-and-control|lazarus|scattered spider)\b/i;
const VULN_RE = /\b(vulnerabilit(y|ies)|flaw|zero[- ]day|0-day|security (update|patch|fix|bulletin|advisory)|patch(es|ed)?|cve-\d{4}-\d+|exploit(ed|ation)?|rce|bug)\b/i;
const SECURITY_RE = /\b(security|vulnerab|cve-\d|exploit|patch|advisory|fixes? (for )?(a )?(critical|high))/i;

export function categorize(src: SourceDef, raw: RawItem, text: string): Category {
  if (raw.categoryHint) return raw.categoryHint;
  const base = src.category;
  if (base === "news") {
    const title = raw.title;
    if (/\bCVE-\d{4}-\d{4,}/i.test(title)) return "vulnerability";
    if (BREACH_RE.test(title)) return "breach";
    if (THREAT_RE.test(title)) return "threat";
    if (VULN_RE.test(title)) return "vulnerability";
    if (BREACH_RE.test(text)) return "breach";
    if (THREAT_RE.test(text)) return "threat";
    return "news";
  }
  if ((base === "advisory" || base === "bug") && src.group !== "structured") {
    return SECURITY_RE.test(text) ? "advisory" : "bug";
  }
  return base;
}

// ---------------------------------------------------------------------------
// Tier
// ---------------------------------------------------------------------------

/** Base rank before exploitation bumps. */
export function baseRank(opts: {
  category: Category;
  cvss: number | null;
  severity: string | null | undefined;
  text: string;
  title: string;
  weaknesses: string[];
}): number {
  const { category, cvss, severity, text, title, weaknesses } = opts;
  const cvssT = cvssToTier(cvss);
  const sevT = severityWordToTier(severity);
  let rank = Math.max(cvssT ? TIER_RANK[cvssT] : 0, sevT ? TIER_RANK[sevT] : 0);
  if (rank) return rank;
  switch (category) {
    case "outage":
      return TIER_RANK[outageTier(text)];
    case "vulnerability":
    case "advisory":
    case "exploit": {
      const t = severityFromText(text);
      if (t) return TIER_RANK[t];
      if (/\bcritical\b/i.test(title)) return TIER_RANK.high;
      if (weaknesses.includes("rce") || weaknesses.includes("auth_bypass") || weaknesses.includes("supply_chain")) return TIER_RANK.high;
      if (category === "exploit") return /^\[remote\]|\bremote\b/i.test(title) ? TIER_RANK.high : TIER_RANK.medium;
      return TIER_RANK.medium;
    }
    case "bug":
      return TIER_RANK.low;
    case "threat":
    case "breach":
      // Named breaches in the news start at medium; bulk victim lists (ransomware leak sites) at low.
      rank = /\b(breach(ed)?|hacked|stolen|leak(ed)?|compromised)\b/i.test(title) && !/^Ransomware: /.test(title) ? TIER_RANK.medium : TIER_RANK.low;
      if (/\b(critical|massive|millions|major)\b/i.test(title) || weaknesses.includes("rce")) rank = TIER_RANK.medium;
      if (weaknesses.includes("supply_chain")) rank = Math.max(rank, TIER_RANK.medium);
      return rank;
    default: // news
      return /\b(critical|emergency|urgent)\b/i.test(title) ? TIER_RANK.low : TIER_RANK.info;
  }
}

/** Apply exploitation / ransomware bumps. */
export function finalTier(
  rank: number,
  f: { exploited: boolean; ransomware: boolean; category: Category; cvss: number | null; trusted?: boolean },
): Tier {
  let r = Math.max(1, Math.min(5, rank || 1));
  const vulnish = f.category === "vulnerability" || f.category === "advisory" || f.category === "exploit";
  const trusted = f.trusted !== false;
  if (f.exploited) {
    r = Math.max(r + 1, TIER_RANK.high);
    // Exploited + critical-ish CVSS or no score at all -> critical, but only when an authoritative
    // source backs the record: a news headline saying "zero-day" caps at high.
    if (vulnish && trusted && (f.cvss == null || f.cvss >= 7)) r = TIER_RANK.critical;
  }
  if (f.ransomware && f.exploited && vulnish && trusted) r = TIER_RANK.critical;
  if (!trusted && f.cvss == null) r = Math.min(r, TIER_RANK.high);
  return RANK_TIER[Math.min(5, r)];
}

/** Records backed by at least one structured / vendor / exploit-DB source may reach "critical" on heuristics. */
export function isTrusted(sources: string[]): boolean {
  return sources.some((id) => {
    const g = SOURCE_BY_ID.get(id)?.group;
    return g === "structured" || g === "vendor" || g === "exploit";
  });
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

export interface ClassifiedItem extends Item {
  baseRank: number;
  cvssQuality: number;
  /** Source gave no date (timestamps are "now"): never let it move stored dates. Not persisted. */
  undated?: boolean;
}

const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

export function computeUid(src: SourceDef, raw: RawItem, cves: string[]): string {
  const titleCves = extractCves(raw.title);
  const structured = src.kind !== "rss" && src.kind !== "ransomware_live";
  if (structured) {
    if (cves.length === 1 && CVE_ID.test(cves[0])) return cves[0];
  } else if (src.cveInTitleOnly) {
    if (titleCves.length === 1) return titleCves[0];
  } else if (src.category === "advisory" || src.category === "vulnerability" || src.category === "exploit") {
    if (titleCves.length === 1) return titleCves[0];
    if (titleCves.length === 0 && cves.length === 1) return cves[0];
  }
  const nu = normalizeUrl(raw.url);
  if (nu && !structured) return `u:${nu}`;
  return `g:${src.id}:${raw.guid}`;
}

export function classify(raw: RawItem, src: SourceDef): ClassifiedItem {
  const title = truncate((raw.title || "").trim() || "(untitled)", 300);
  const summary = truncate((raw.summary || "").trim(), 1200);
  const tagsText = (raw.tags ?? []).join(" ; ");
  const text = `${title}\n${summary}\n${tagsText}`;

  const cveIds = uniq([...(raw.cveIds ?? []).map((c) => c.toUpperCase()), ...extractCves(title, summary)]);
  const category = categorize(src, raw, text);

  // Technologies
  const techs = new Set<string>(src.techs ?? []);
  for (const id of matchTechs(`${title} ; ${tagsText} ; ${(raw.products ?? []).join(" ; ")} ; ${raw.vendor ?? ""}`)) techs.add(id);
  // Summary matches only for structured / vendor sources (news summaries are too noisy).
  if (src.group !== "news" && src.group !== "intel") for (const id of matchTechs(summary.slice(0, 600))) techs.add(id);
  if (raw.cpes?.length) for (const id of techsFromCpes(raw.cpes)) techs.add(id);
  const eco = raw.ecosystem ? raw.ecosystem.toLowerCase() : null;
  if (eco) for (const id of ECOSYSTEM_TECHS[eco] ?? []) techs.add(id);
  if (raw.packages?.length) for (const id of matchTechs(raw.packages.join(" ; ").replace(/[@/]/g, " "))) techs.add(id);
  const technologies = [...techs].filter((t) => TECH_BY_ID.has(t));
  const families = uniq(technologies.map((t) => TECH_BY_ID.get(t)!.family));

  // Vendor: explicit > source > CPE vendor > first tech with a vendor.
  let vendor = canonicalVendor(raw.vendor) ?? canonicalVendor(src.vendor);
  if (!vendor && raw.cpes?.length) vendor = canonicalVendor(raw.cpes[0].split(":")[0]);
  if (!vendor) {
    for (const t of technologies) {
      const v = TECH_BY_ID.get(t)!.vendor;
      if (v) {
        vendor = v;
        break;
      }
    }
  }

  const cwes = uniq((raw.cwes ?? []).map((c) => c.toUpperCase()).filter((c) => /^CWE-\d+$/.test(c)));
  const weaknesses = weaknessesFrom(cwes, text);
  if (eco && raw.categoryHint === "threat") weaknesses.push("supply_chain");

  const exploited = !!raw.exploited || (category !== "outage" && detectExploited(text));
  const ransomware = !!raw.ransomware || (category !== "outage" && detectRansomware(text));
  const hasExploit = !!raw.hasExploit || category === "exploit" || detectHasExploit(text);
  let patchAvailable: boolean | null = raw.patchAvailable ?? null;
  if (patchAvailable == null) patchAvailable = src.impliesPatch ? true : detectPatch(text);

  const cvssScore = raw.cvss && Number.isFinite(raw.cvss.score) && raw.cvss.score > 0 ? Math.round(raw.cvss.score * 10) / 10 : null;
  const rank = baseRank({ category, cvss: cvssScore, severity: raw.severity, text, title, weaknesses: uniq(weaknesses) });
  const tier = finalTier(rank, { exploited, ransomware, category, cvss: cvssScore, trusted: isTrusted([src.id]) });

  const url = safeUrl(raw.url);
  const now = new Date().toISOString();
  const publishedAt = raw.published ?? raw.updated ?? now;
  const updatedAt = raw.updated ?? publishedAt;
  const links: Link[] = url ? [{ source: src.id, url, title: title.slice(0, 200) }] : [];

  return {
    uid: computeUid(src, raw, cveIds),
    title,
    summary,
    url,
    category,
    tier,
    baseRank: rank,
    exploited,
    ransomware,
    hasExploit,
    patchAvailable,
    cvssScore,
    cvssVector: cvssScore != null ? raw.cvss?.vector ?? null : null,
    cvssVersion: cvssScore != null ? raw.cvss?.version ?? null : null,
    cvssQuality: cvssScore != null ? src.quality : 0,
    epss: null,
    epssPercentile: null,
    vendor,
    products: uniq((raw.products ?? []).filter(Boolean)).slice(0, 20),
    ecosystem: eco,
    packages: uniq((raw.packages ?? []).filter(Boolean)).slice(0, 20),
    technologies,
    families,
    cwes,
    weaknesses: uniq(weaknesses),
    cveIds: cveIds.slice(0, 50),
    sources: [src.id],
    links,
    primarySource: src.id,
    primaryQuality: titleQuality(src, raw),
    kevDateAdded: raw.kevDateAdded ?? null,
    kevDueDate: raw.kevDueDate ?? null,
    publishedAt,
    updatedAt,
    undated: !raw.published && !raw.updated,
  };
}

/** NVD has no real titles (we synthesize one), so its title quality is low even though its data quality is high. */
function titleQuality(src: SourceDef, _raw: RawItem): number {
  if (src.kind === "nvd") return 40;
  if (src.kind === "redhat") return 45;
  return src.quality;
}

// ---------------------------------------------------------------------------
// Merge (dedupe)
// ---------------------------------------------------------------------------

function unionArr<T>(a: T[], b: T[], max = 50): T[] {
  return uniq([...a, ...b]).slice(0, max);
}

/**
 * Merge two records with the same uid. Keeps the best title/summary (highest
 * title quality), best CVSS (highest source quality), max severity, ORed flags,
 * unions of tags/sources/links, earliest published and latest updated.
 */
export function mergeItems(a: ClassifiedItem, b: ClassifiedItem): ClassifiedItem {
  // Ties (e.g. the same source re-fetched) go to the more recently updated record.
  const bWins = b.primaryQuality > a.primaryQuality || (b.primaryQuality === a.primaryQuality && b.updatedAt >= a.updatedAt);
  const w = bWins ? b : a;
  const l = bWins ? a : b;

  const useB = b.cvssScore != null && (a.cvssScore == null || b.cvssQuality >= a.cvssQuality);
  const cv = useB ? b : a;

  let category = w.category;
  const cats = new Set([a.category, b.category]);
  if (cats.has("vulnerability") && (cats.has("exploit") || cats.has("advisory") || cats.has("news"))) category = "vulnerability";

  const exploited = a.exploited || b.exploited;
  const ransomware = a.ransomware || b.ransomware;
  const patchAvailable = a.patchAvailable === true || b.patchAvailable === true ? true : a.patchAvailable === false || b.patchAvailable === false ? false : null;

  // Base rank: when a CVSS score is known, it anchors the rank (plus vendor severity of either side).
  const rank = Math.max(a.baseRank, b.baseRank);
  const maxTier = finalTier(rank, { exploited, ransomware, category, cvss: cv.cvssScore, trusted: isTrusted([...a.sources, ...b.sources]) });

  const links: Link[] = [];
  const seen = new Set<string>();
  for (const lk of [...a.links, ...b.links]) {
    if (!lk.url || seen.has(lk.url)) continue;
    seen.add(lk.url);
    links.push(lk);
  }

  return {
    uid: a.uid,
    title: w.title,
    summary: w.summary || l.summary,
    url: w.url || l.url,
    category,
    tier: maxTier,
    baseRank: rank,
    exploited,
    ransomware,
    hasExploit: a.hasExploit || b.hasExploit,
    patchAvailable,
    cvssScore: cv.cvssScore,
    cvssVector: cv.cvssVector,
    cvssVersion: cv.cvssVersion,
    cvssQuality: cv.cvssQuality,
    epss: b.epss ?? a.epss,
    epssPercentile: b.epssPercentile ?? a.epssPercentile,
    vendor: w.vendor ?? l.vendor,
    products: unionArr(w.products, l.products, 20),
    ecosystem: w.ecosystem ?? l.ecosystem,
    packages: unionArr(w.packages, l.packages, 20),
    technologies: unionArr(a.technologies, b.technologies, 30),
    families: unionArr(a.families, b.families, 20),
    cwes: unionArr(a.cwes, b.cwes, 20),
    weaknesses: unionArr(a.weaknesses, b.weaknesses, 20),
    cveIds: unionArr(a.cveIds, b.cveIds, 50),
    sources: unionArr(a.sources, b.sources, 30),
    links: links.slice(0, 30),
    primarySource: w.primarySource,
    primaryQuality: w.primaryQuality,
    kevDateAdded: a.kevDateAdded ?? b.kevDateAdded,
    kevDueDate: a.kevDueDate ?? b.kevDueDate,
    publishedAt: b.undated ? a.publishedAt : a.undated ? b.publishedAt : a.publishedAt < b.publishedAt ? a.publishedAt : b.publishedAt,
    updatedAt: b.undated ? a.updatedAt : a.undated ? b.updatedAt : a.updatedAt > b.updatedAt ? a.updatedAt : b.updatedAt,
    undated: !!(a.undated && b.undated),
  };
}

const COMPARE_KEYS: (keyof ClassifiedItem)[] = [
  "title", "summary", "url", "category", "tier", "baseRank", "exploited", "ransomware", "hasExploit", "patchAvailable",
  "cvssScore", "cvssVector", "cvssVersion", "cvssQuality", "vendor", "products", "ecosystem", "packages", "technologies",
  "families", "cwes", "weaknesses", "cveIds", "sources", "links", "primarySource", "primaryQuality", "kevDateAdded",
  "kevDueDate", "publishedAt", "updatedAt",
];

/** True when a merge produced no change, so the DB write can be skipped. */
export function isSameItem(a: ClassifiedItem, b: ClassifiedItem): boolean {
  for (const k of COMPARE_KEYS) if (JSON.stringify(a[k]) !== JSON.stringify(b[k])) return false;
  return true;
}
