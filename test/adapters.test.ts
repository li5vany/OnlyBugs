import { describe, expect, it } from "vitest";
import { ghsaToRaw, type Ghsa } from "../src/worker/adapters/ghsa";
import { kevToRaw, parseKev } from "../src/worker/adapters/kev";
import { redhatToRaw } from "../src/worker/adapters/misc";
import { bestCvss, nvdToRaw, type NvdCve } from "../src/worker/adapters/nvd";
import { buildWhere, ftsQuery, parseFilters, parseTime } from "../src/shared/query";
import { quickHash } from "../src/worker/fetcher";

const kevDoc = {
  title: "CISA Catalog of Known Exploited Vulnerabilities",
  count: 3,
  vulnerabilities: [
    { cveID: "CVE-2026-3", vendorProject: "Acme", product: "Gateway", vulnerabilityName: "Acme Gateway RCE", dateAdded: "2026-11-25", shortDescription: "x", knownRansomwareCampaignUse: "Known", dueDate: "2026-12-16", cwes: ["CWE-78"] },
    { cveID: "CVE-2026-2", vendorProject: "Beta", product: "CMS", vulnerabilityName: "Beta CMS SQLi", dateAdded: "2026-11-24", knownRansomwareCampaignUse: "Unknown", cwes: [] },
    { cveID: "CVE-2026-1", vendorProject: "Gamma", product: "OS", vulnerabilityName: "Gamma OS EoP", dateAdded: "2026-11-20", knownRansomwareCampaignUse: "Unknown", cwes: [] },
  ],
};

describe("KEV", () => {
  it("parses a complete document", () => {
    expect(parseKev(JSON.stringify(kevDoc), false)).toHaveLength(3);
  });

  it("recovers complete entries from a truncated (capped) body", () => {
    const full = JSON.stringify(kevDoc, null, 2);
    const cut = full.slice(0, full.indexOf('"CVE-2026-1"') + 5); // cut inside the 3rd entry
    const entries = parseKev(cut, true);
    expect(entries.map((e) => e.cveID)).toEqual(["CVE-2026-3", "CVE-2026-2"]);
  });

  it("maps KEV entries to exploited raw items", () => {
    const r = kevToRaw(kevDoc.vulnerabilities[0], "cisa-kev");
    expect(r.exploited).toBe(true);
    expect(r.ransomware).toBe(true);
    expect(r.kevDateAdded).toBe("2026-11-25");
    expect(r.cveIds).toEqual(["CVE-2026-3"]);
    expect(r.vendor).toBe("Acme");
    expect(kevToRaw(kevDoc.vulnerabilities[1], "cisa-kev").ransomware).toBe(false);
  });
});

describe("NVD", () => {
  const cve: NvdCve = {
    id: "CVE-2026-100",
    published: "2026-11-20T00:17:26.170",
    lastModified: "2026-11-23T16:06:05.540",
    vulnStatus: "Analyzed",
    descriptions: [{ lang: "en", value: "A SQL injection in Acme Portal allows remote attackers to read data. More text here." }],
    metrics: {
      cvssMetricV31: [
        { type: "Secondary", cvssData: { version: "3.1", baseScore: 6.1, vectorString: "CVSS:3.1/sec" } },
        { type: "Primary", cvssData: { version: "3.1", baseScore: 9.8, vectorString: "CVSS:3.1/AV:N", baseSeverity: "CRITICAL" } },
      ],
      cvssMetricV2: [{ cvssData: { version: "2.0", baseScore: 7.5 } }],
    },
    weaknesses: [{ description: [{ lang: "en", value: "CWE-89" }, { lang: "en", value: "NVD-CWE-Other" }] }],
    configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:acme:portal:*:*:*:*:*:*:*:*" }] }] }],
    references: [{ url: "https://x", tags: ["Exploit", "Third Party Advisory"] }],
    cisaExploitAdd: "2026-11-22",
  };

  it("picks the newest CVSS version, Primary first", () => {
    expect(bestCvss(cve.metrics)?.score).toBe(9.8);
  });

  it("maps CVE records", () => {
    const r = nvdToRaw(cve, "nvd")!;
    expect(r.title).toBe("CVE-2026-100: A SQL injection in Acme Portal allows remote attackers to read data.");
    expect(r.published).toBe("2026-11-20T00:17:26.170Z");
    expect(r.cpes).toEqual(["acme:portal"]);
    expect(r.cwes).toEqual(["CWE-89"]);
    expect(r.exploited).toBe(true);
    expect(r.hasExploit).toBe(true);
    expect(r.vendor).toBe("acme");
  });

  it("skips rejected CVEs", () => {
    expect(nvdToRaw({ ...cve, vulnStatus: "Rejected" }, "nvd")).toBeNull();
  });
});

describe("GHSA", () => {
  const adv: Ghsa = {
    ghsa_id: "GHSA-aaaa-bbbb-cccc",
    cve_id: "CVE-2026-200",
    html_url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
    summary: "Path traversal in foo",
    description: "## Impact\n`foo` allows [path traversal](https://x).",
    type: "reviewed",
    severity: "high",
    published_at: "2026-11-25T22:54:30Z",
    updated_at: "2026-11-25T22:54:30Z",
    vulnerabilities: [{ package: { ecosystem: "composer", name: "acme/foo" }, first_patched_version: "4.3.1" }],
    cvss_severities: { cvss_v3: { vector_string: "CVSS:3.1/AV:N", score: 7.6 }, cvss_v4: { vector_string: null, score: 0 } },
    cwes: [{ cwe_id: "CWE-23" }],
  };

  it("maps reviewed advisories", () => {
    const r = ghsaToRaw(adv, "ghsa")!;
    expect(r.cvss?.score).toBe(7.6);
    expect(r.ecosystem).toBe("composer");
    expect(r.patchAvailable).toBe(true);
    expect(r.summary).toBe("Impact\nfoo allows path traversal.");
    expect(r.cveIds).toEqual(["CVE-2026-200"]);
  });

  it("maps malware advisories to threats without vendor severity", () => {
    const r = ghsaToRaw({ ...adv, type: "malware", cve_id: null, severity: "critical", vulnerabilities: [{ package: { ecosystem: "npm", name: "evil-pkg" } }] }, "ghsa-malware")!;
    expect(r.categoryHint).toBe("threat");
    expect(r.severity).toBeNull();
    expect(r.title).toBe("Malicious package: evil-pkg");
  });

  it("skips withdrawn advisories", () => {
    expect(ghsaToRaw({ ...adv, withdrawn_at: "2026-11-26T00:00:00Z" }, "ghsa")).toBeNull();
  });
});

describe("Red Hat", () => {
  it("dedupes the repeated component prefix", () => {
    const r = redhatToRaw({ CVE: "CVE-2026-300", severity: "moderate", bugzilla_description: "geos: geos: Denial of Service", cvss3_score: "5.5", CWE: "CWE-835" }, "redhat");
    expect(r.title).toBe("CVE-2026-300: geos: Denial of Service");
    expect(r.cvss?.score).toBe(5.5);
    expect(r.cwes).toEqual(["CWE-835"]);
  });
});

describe("API query builder", () => {
  it("binds every user value as a parameter", () => {
    const f = parseFilters(new URLSearchParams("tier=critical,bogus&tech=windows&q=x'); DROP TABLE items;--&exploited=1&cve=cve-2026-1"));
    expect(f.tier).toEqual(["critical"]);
    const w = buildWhere(f);
    expect(w.sql).not.toContain("DROP");
    expect(w.sql).not.toContain("windows");
    expect(w.params).toContain(JSON.stringify(["windows"]));
    expect(w.params).toContain(JSON.stringify(["CVE-2026-1"]));
  });

  it("excludes a dimension for facet counts", () => {
    const f = parseFilters(new URLSearchParams("tier=high&category=outage"));
    expect(buildWhere(f, "tier").sql).not.toContain("i.tier IN");
    expect(buildWhere(f, "tier").sql).toContain("i.category IN");
  });

  it("builds safe FTS expressions", () => {
    expect(ftsQuery('fortinet "ssl vpn" OR NEAR(')).toBe('"fortinet"* "ssl"* "vpn"* "OR"* "NEAR"*');
    expect(ftsQuery("  ")).toBeNull();
  });

  it("parses relative times", () => {
    const now = Date.parse("2026-11-26T00:00:00Z");
    expect(parseTime("24h", now)).toBe("2026-11-25T00:00:00.000Z");
    expect(parseTime("7d", now)).toBe("2026-11-19T00:00:00.000Z");
    expect(parseTime("nope", now)).toBeUndefined();
  });
});

describe("quickHash", () => {
  it("is stable and sensitive", () => {
    expect(quickHash("abc")).toBe(quickHash("abc"));
    expect(quickHash("abc")).not.toBe(quickHash("abd"));
  });
});
