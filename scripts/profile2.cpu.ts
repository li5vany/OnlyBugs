// Micro-profile of classifier stages on a realistic 1.2 KB advisory text.
import { it } from "vitest";
import { categorize, detectExploited, detectHasExploit, detectPatch, matchTechs, severityFromText, weaknessesFrom } from "../src/shared/classify";
import { SOURCE_BY_ID } from "../src/shared/sources";
import { extractCves, truncate } from "../src/shared/text";

const text = (
  "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability. A vulnerability in the web UI feature of Cisco IOS XE Software could allow an unauthenticated, remote attacker to create an account on an affected system with privilege level 15 access. The attacker can then use that account to gain control of the affected system. This vulnerability is due to insufficient input validation. Cisco is aware of active exploitation of this vulnerability. Security Impact Rating: Critical. CVE-2026-20198. Cisco has released software updates that address this vulnerability. There are no workarounds. " +
  "Customers are advised to upgrade to an appropriate fixed software release. "
).repeat(2);

function bench(name: string, fn: () => unknown, n = 2000) {
  for (let i = 0; i < 200; i++) fn();
  const t0 = performance.now();
  for (let i = 0; i < n; i++) fn();
  console.log(`${name}: ${(((performance.now() - t0) / n) * 1000).toFixed(1)} µs`);
}

it("profiles classifier stages", () => {
  const src = SOURCE_BY_ID.get("cisco-psirt")!;
  bench("matchTechs", () => matchTechs(text));
  bench("detectExploited", () => detectExploited(text));
  bench("detectHasExploit", () => detectHasExploit(text));
  bench("detectPatch", () => detectPatch(text));
  bench("weaknessesFrom", () => weaknessesFrom(["CWE-20"], text));
  bench("severityFromText", () => severityFromText(text));
  bench("categorize", () => categorize(src, { source: "x", guid: "g", title: "Cisco IOS XE" }, text));
  bench("extractCves", () => extractCves(text));
  bench("truncate", () => truncate(text, 1200));
});

it("profiles full classify", async () => {
  const { classify, techsFromCpes, isTrusted } = await import("../src/shared/classify");
  const { normalizeUrl } = await import("../src/shared/text");
  const src = SOURCE_BY_ID.get("cisco-psirt")!;
  const raw = { source: "cisco-psirt", guid: "g", title: "Cisco IOS XE Software Web UI Privilege Escalation Vulnerability", summary: text.slice(0, 1200), url: "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x?vs_f=a", published: "2026-11-20T00:00:00.000Z", tags: ["Cisco Security Advisory"] };
  bench("classify", () => classify(raw, src));
  bench("normalizeUrl", () => normalizeUrl(raw.url));
  bench("isTrusted", () => isTrusted(["cisco-psirt"]));
  bench("techsFromCpes", () => techsFromCpes(["microsoft:windows_10"]));
  bench("date", () => new Date().toISOString());
});
