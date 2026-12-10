import { describe, expect, it } from "vitest";
import {
  classify,
  cpePair,
  cvssToTier,
  detectExploited,
  detectHasExploit,
  detectPatch,
  isSameItem,
  matchTechs,
  mergeItems,
  outageTier,
  severityFromText,
  severityWordToTier,
  techsFromCpes,
  weaknessesFrom,
} from "../src/shared/classify";
import { SOURCE_BY_ID } from "../src/shared/sources";
import { canonicalVendor } from "../src/shared/taxonomy";
import type { RawItem } from "../src/shared/types";

const src = (id: string) => {
  const s = SOURCE_BY_ID.get(id);
  if (!s) throw new Error(`unknown source ${id}`);
  return s;
};
const raw = (o: Partial<RawItem> & { source: string }): RawItem => ({ guid: "g1", title: "t", ...o });

describe("tiers", () => {
  it("maps CVSS scores", () => {
    expect(cvssToTier(9.8)).toBe("critical");
    expect(cvssToTier(9.0)).toBe("critical");
    expect(cvssToTier(8.9)).toBe("high");
    expect(cvssToTier(7.0)).toBe("high");
    expect(cvssToTier(5.3)).toBe("medium");
    expect(cvssToTier(3.1)).toBe("low");
    expect(cvssToTier(0)).toBe("info");
    expect(cvssToTier(null)).toBeNull();
  });

  it("maps vendor / GHSA severity words", () => {
    expect(severityWordToTier("Critical")).toBe("critical");
    expect(severityWordToTier("Important")).toBe("high");
    expect(severityWordToTier("moderate")).toBe("medium");
    expect(severityWordToTier("LOW")).toBe("low");
    expect(severityWordToTier("weird")).toBeNull();
  });

  it("finds severity statements in advisory text", () => {
    expect(severityFromText("Security Impact Rating: Critical")).toBe("critical");
    expect(severityFromText("This is a high severity issue")).toBe("high");
    expect(severityFromText("nothing here")).toBeNull();
  });

  it("classifies outages by wording", () => {
    expect(outageTier("Major outage: API unavailable")).toBe("high");
    expect(outageTier("Elevated error rates for Actions")).toBe("medium");
    expect(outageTier("Scheduled maintenance for database")).toBe("info");
  });

  it("uses CVSS from NVD", () => {
    const it1 = classify(raw({ source: "nvd", guid: "CVE-2026-10001", title: "CVE-2026-10001: x", cveIds: ["CVE-2026-10001"], cvss: { score: 9.8, version: "3.1" } }), src("nvd"));
    expect(it1.tier).toBe("critical");
    expect(it1.uid).toBe("CVE-2026-10001");
  });

  it("uses GHSA severity when no CVSS", () => {
    const it1 = classify(raw({ source: "ghsa", title: "XSS in foo", severity: "moderate", ecosystem: "npm", packages: ["foo"] }), src("ghsa"));
    expect(it1.tier).toBe("medium");
    expect(it1.uid).toBe("g:ghsa:g1");
  });

  it("bumps KEV (exploited, no CVSS) to critical", () => {
    const it1 = classify(
      raw({ source: "cisa-kev", guid: "CVE-2026-5", title: "Acme Gateway Remote Code Execution Vulnerability", cveIds: ["CVE-2026-5"], exploited: true, vendor: "Acme" }),
      src("cisa-kev"),
    );
    expect(it1.exploited).toBe(true);
    expect(it1.tier).toBe("critical");
  });

  it("bumps exploited medium-CVSS vulns only to high", () => {
    const it1 = classify(raw({ source: "nvd", title: "CVE-2026-6: x", cveIds: ["CVE-2026-6"], cvss: { score: 5.3 }, exploited: true }), src("nvd"));
    expect(it1.tier).toBe("high");
  });

  it("caps news-only exploitation claims at high", () => {
    const it1 = classify(raw({ source: "bleepingcomputer", title: "Hackers exploit zero-day in Acme VPN", url: "https://news.example/a" }), src("bleepingcomputer"));
    expect(it1.exploited).toBe(true);
    expect(it1.category).toBe("vulnerability");
    expect(it1.tier).toBe("high");
  });

  it("ranks plain news as info", () => {
    const it1 = classify(raw({ source: "thehackernews", title: "Webinar: building a security culture", url: "https://news.example/b" }), src("thehackernews"));
    expect(it1.category).toBe("news");
    expect(it1.tier).toBe("info");
  });
});

describe("flags", () => {
  it("detects exploitation wording", () => {
    expect(detectExploited("Microsoft is aware of limited, targeted attacks")).toBe(true);
    expect(detectExploited("This flaw has been actively exploited since May")).toBe(true);
    expect(detectExploited("Fortinet flaw exploited in attacks")).toBe(true);
    expect(detectExploited("Attackers are exploiting a Citrix bug")).toBe(true);
    expect(detectExploited("Google fixes Chrome zero-day")).toBe(true);
  });

  it("respects negations and false friends", () => {
    expect(detectExploited("There is no evidence of active exploitation at this time.")).toBe(false);
    expect(detectExploited("Reported via the Zero Day Initiative (ZDI-26-001)")).toBe(false);
    expect(detectExploited("Exploitation More Likely")).toBe(false);
    expect(detectExploited("A buffer overflow in libfoo")).toBe(false);
  });

  it("detects public exploits and patches", () => {
    expect(detectHasExploit("A proof-of-concept exploit has been published")).toBe(true);
    expect(detectHasExploit("Nothing to see")).toBe(false);
    expect(detectPatch("Fixed in version 2.3.1")).toBe(true);
    expect(detectPatch("The vulnerability remains unpatched")).toBe(false);
    expect(detectPatch("Investigating")).toBeNull();
  });

  it("sets ransomware from KEV and keywords", () => {
    const k = classify(raw({ source: "cisa-kev", title: "X", cveIds: ["CVE-2026-7"], exploited: true, ransomware: true }), src("cisa-kev"));
    expect(k.ransomware).toBe(true);
    expect(k.tier).toBe("critical");
    const n = classify(raw({ source: "bleepingcomputer", title: "New ransomware strain targets ESXi", url: "https://n.example/c" }), src("bleepingcomputer"));
    expect(n.ransomware).toBe(true);
    expect(n.category).toBe("threat");
    expect(n.technologies).toContain("vmware");
  });

  it("marks Exploit-DB entries as has_exploit", () => {
    const e = classify(raw({ source: "exploit-db", title: "[remote] Acme 1.0 - Remote Code Execution (RCE)", url: "https://www.exploit-db.com/exploits/1" }), src("exploit-db"));
    expect(e.category).toBe("exploit");
    expect(e.hasExploit).toBe(true);
    expect(e.weaknesses).toContain("rce");
    expect(e.tier).toBe("high");
  });

  it("marks distro advisories as patched", () => {
    const u = classify(raw({ source: "ubuntu-usn", title: "USN-1-1: OpenSSL vulnerabilities", url: "https://ubuntu.com/security/notices/USN-1-1", summary: "Several security issues were fixed in OpenSSL." }), src("ubuntu-usn"));
    expect(u.patchAvailable).toBe(true);
    expect(u.technologies).toEqual(expect.arrayContaining(["linux", "openssl"]));
  });
});

describe("technology tagging", () => {
  it("matches single and multi-word aliases on word boundaries", () => {
    expect(matchTechs("Fortinet FortiOS SSL-VPN heap overflow")).toContain("fortinet");
    expect(matchTechs("Palo Alto Networks PAN-OS GlobalProtect")).toContain("paloalto");
    expect(matchTechs("Vulnerability in Node.js http module")).toContain("nodejs");
    expect(matchTechs("Chrome-based browsers affected")).toContain("chrome");
    expect(matchTechs("Microsoft Exchange Server")).toEqual(expect.arrayContaining(["exchange"]));
    expect(matchTechs("Kubernetes kubelet bug")).toContain("kubernetes");
  });

  it("does not match ambiguous words or substrings", () => {
    expect(matchTechs("Users should go to the settings page")).not.toContain("golang");
    expect(matchTechs("express concerns about the office")).toEqual([]);
    expect(matchTechs("ciscoesque nginxed")).toEqual([]);
  });

  it("maps CPE vendor/product pairs", () => {
    expect(cpePair("cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*")).toBe("microsoft:windows_server_2022");
    expect(techsFromCpes(["microsoft:windows_server_2022"])).toContain("windows");
    expect(techsFromCpes(["fortinet:fortimanager"])).toContain("fortinet");
    expect(techsFromCpes(["apache:tomcat"])).toEqual(expect.arrayContaining(["tomcat", "apache_misc"]));
  });

  it("maps GHSA ecosystems and packages", () => {
    const g = classify(raw({ source: "ghsa", title: "Prototype pollution in lodash", ecosystem: "npm", packages: ["lodash"], severity: "high" }), src("ghsa"));
    expect(g.technologies).toEqual(expect.arrayContaining(["npm", "nodejs"]));
    expect(g.families).toEqual(expect.arrayContaining(["ecosystem", "language"]));
    expect(g.ecosystem).toBe("npm");
  });

  it("derives vendor from source, KEV vendorProject or CPE", () => {
    expect(classify(raw({ source: "msrc", title: "CVE-2026-9 Windows Kernel EoP", url: "https://msrc.example/9" }), src("msrc")).vendor).toBe("Microsoft");
    expect(classify(raw({ source: "nvd", title: "CVE-2026-10: x", cveIds: ["CVE-2026-10"], cpes: ["paloaltonetworks:pan-os"] }), src("nvd")).vendor).toBe("Palo Alto Networks");
    expect(canonicalVendor("acme_corp")).toBe("Acme Corp");
  });
});

describe("weakness classes", () => {
  it("maps CWEs", () => {
    expect(weaknessesFrom(["CWE-79"], "")).toEqual(["xss"]);
    expect(weaknessesFrom(["CWE-78"], "")).toEqual(expect.arrayContaining(["injection", "rce"]));
    expect(weaknessesFrom(["CWE-416"], "")).toEqual(["memory_corruption"]);
  });
  it("maps keywords", () => {
    expect(weaknessesFrom([], "SQL injection in login form")).toContain("injection");
    expect(weaknessesFrom([], "Server-Side Request Forgery (SSRF)")).toContain("ssrf");
    expect(weaknessesFrom([], "malicious package published to npm")).toContain("supply_chain");
  });
});

describe("categories for news", () => {
  const n = (title: string) => classify(raw({ source: "securityweek", title, url: `https://n.example/${encodeURIComponent(title)}` }), src("securityweek"));
  it("detects breach / threat / vulnerability / news", () => {
    expect(n("Retail giant discloses data breach affecting 2M customers").category).toBe("breach");
    expect(n("Retail giant discloses data breach affecting 2M customers").tier).toBe("medium");
    expect(n("New botnet hijacks routers").category).toBe("threat");
    expect(n("Critical flaw found in Acme router").category).toBe("vulnerability");
    expect(n("Company raises $50M Series B").category).toBe("news");
  });
});

describe("dedupe keys", () => {
  it("news with one CVE in the title merges into the CVE row", () => {
    expect(n1("Hackers exploit CVE-2026-1234 in Acme").uid).toBe("CVE-2026-1234");
  });
  it("news mentioning a CVE only in the body stays separate", () => {
    const it1 = classify(raw({ source: "bleepingcomputer", title: "Acme fixes bugs", summary: "CVE-2026-1234 was fixed", url: "https://www.n.example/x?utm_source=rss" }), src("bleepingcomputer"));
    expect(it1.uid).toBe("u:n.example/x");
    expect(it1.cveIds).toEqual(["CVE-2026-1234"]);
  });
  it("multi-CVE bulletins are keyed by URL", () => {
    const it1 = classify(raw({ source: "debian-dsa", title: "DSA-1 openssl", summary: "CVE-2026-1 CVE-2026-2", url: "https://www.debian.org/security/2026/dsa-1" }), src("debian-dsa"));
    expect(it1.uid).toBe("u:debian.org/security/2026/dsa-1");
  });
  function n1(title: string) {
    return classify(raw({ source: "bleepingcomputer", title, url: "https://n.example/z" }), src("bleepingcomputer"));
  }
});

describe("mergeItems", () => {
  const nvd = classify(
    raw({
      source: "nvd",
      guid: "CVE-2026-42000",
      title: "CVE-2026-42000: The foo component in Acme Gateway allows ...",
      summary: "The foo component allows remote attackers to run code.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2026-42000",
      cveIds: ["CVE-2026-42000"],
      cvss: { score: 5.3, vector: "CVSS:3.1/AV:N", version: "3.1" },
      cwes: ["CWE-94"],
      published: "2026-11-01T00:00:00.000Z",
      updated: "2026-11-02T00:00:00.000Z",
    }),
    src("nvd"),
  );
  const kev = classify(
    raw({
      source: "cisa-kev",
      guid: "CVE-2026-42000",
      title: "Acme Gateway Code Injection Vulnerability",
      summary: "Acme Gateway contains a code injection vulnerability.",
      url: "https://www.cve.org/CVERecord?id=CVE-2026-42000",
      cveIds: ["CVE-2026-42000"],
      exploited: true,
      ransomware: true,
      vendor: "Acme",
      kevDateAdded: "2026-11-20",
      published: "2026-11-20T00:00:00.000Z",
      updated: "2026-11-20T00:00:00.000Z",
    }),
    src("cisa-kev"),
  );

  it("keeps one canonical row per CVE with best fields", () => {
    expect(nvd.uid).toBe(kev.uid);
    const m = mergeItems(nvd, kev);
    expect(m.title).toBe("Acme Gateway Code Injection Vulnerability"); // KEV title beats NVD synthesized title
    expect(m.cvssScore).toBe(5.3); // only NVD has CVSS
    expect(m.exploited).toBe(true);
    expect(m.ransomware).toBe(true);
    expect(m.kevDateAdded).toBe("2026-11-20");
    expect(m.sources.sort()).toEqual(["cisa-kev", "nvd"]);
    expect(m.links).toHaveLength(2);
    expect(m.publishedAt).toBe("2026-11-01T00:00:00.000Z");
    expect(m.updatedAt).toBe("2026-11-20T00:00:00.000Z");
    expect(m.cwes).toEqual(["CWE-94"]);
    expect(m.tier).toBe("critical"); // exploited + ransomware, trusted sources
  });

  it("is order independent for key fields and keeps max severity", () => {
    const a = mergeItems(nvd, kev);
    const b = mergeItems(kev, nvd);
    expect(b.title).toBe(a.title);
    expect(b.tier).toBe(a.tier);
    expect(b.cvssScore).toBe(a.cvssScore);
  });

  it("prefers CVSS from the higher-quality source", () => {
    const ghsa = classify(raw({ source: "ghsa", guid: "GHSA-x", title: "Acme code injection", cveIds: ["CVE-2026-42000"], cvss: { score: 9.1, version: "4.0" } }), src("ghsa"));
    expect(ghsa.uid).toBe("CVE-2026-42000");
    expect(mergeItems(nvd, ghsa).cvssScore).toBe(5.3); // NVD quality 90 > GHSA 85
    expect(mergeItems(nvd, ghsa).title).toBe("Acme code injection"); // GHSA title beats synthesized NVD title
  });

  it("detects no-op merges", () => {
    const m = mergeItems(nvd, kev);
    expect(isSameItem(m, mergeItems(m, kev))).toBe(true);
    expect(isSameItem(m, nvd)).toBe(false);
  });
});
