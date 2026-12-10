// Source registry. Adding a source = adding one entry here.
// Every URL below was verified to respond with a parseable feed on 2026-11-26
// (see README "Sources" for the list of dropped candidates and why).
//
// intervalMin: minimum minutes between fetches (the scheduler rotates through
// due sources, BATCH_SIZE per cron invocation).
// maxBytes: read at most this many bytes of the body. Most feeds are newest-first,
// so a capped read keeps CPU/memory low for multi-MB feeds (MSRC, Chrome, Siemens...).

import type { SourceDef } from "./types";

// Keep it plain: Oracle's CDN rejects UAs containing a "(comment)" or the word "aggregator".
const UA = "OnlyBugs/0.1 feed-reader";
export const USER_AGENT = UA;

type RssOpts = Partial<SourceDef> & Pick<SourceDef, "group" | "category">;
const rss = (id: string, name: string, url: string, o: RssOpts): SourceDef => ({
  id,
  name,
  url,
  kind: "rss",
  quality: o.group === "vendor" ? 80 : o.group === "exploit" ? 60 : o.group === "status" ? 70 : o.group === "intel" ? 55 : 40,
  intervalMin: o.group === "status" ? 60 : o.group === "vendor" ? 120 : 90,
  maxItems: 40,
  ...o,
});

const vendor = (id: string, name: string, url: string, o: Partial<SourceDef> = {}) =>
  rss(id, name, url, { group: "vendor", category: "advisory", ...o });
const news = (id: string, name: string, url: string, o: Partial<SourceDef> = {}) =>
  rss(id, name, url, { group: "news", category: "news", cveInTitleOnly: true, maxItems: 30, ...o });
const intel = (id: string, name: string, url: string, o: Partial<SourceDef> = {}) =>
  rss(id, name, url, { group: "intel", category: "news", cveInTitleOnly: true, maxItems: 25, intervalMin: 180, ...o });
const status = (id: string, name: string, url: string, techs: string[], o: Partial<SourceDef> = {}) =>
  rss(id, name, url, { group: "status", category: "outage", techs, maxItems: 15, ...o });

export const SOURCES: SourceDef[] = [
  // ---------------------------------------------------------------- structured
  {
    id: "cisa-kev",
    name: "CISA Known Exploited Vulnerabilities",
    kind: "kev",
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    group: "structured",
    category: "vulnerability",
    quality: 95,
    intervalMin: 360,
    // ~1.9 MB. Newest entries come first, so by default only the first ~150 KB
    // (~80 newest KEV entries) are read on the free plan. Set KEV_MAX_BYTES=0 for the full catalog.
    maxBytes: 150_000,
  },
  {
    id: "nvd",
    name: "NVD CVE API 2.0",
    kind: "nvd",
    url: "https://services.nvd.nist.gov/rest/json/cves/2.0",
    group: "structured",
    category: "vulnerability",
    quality: 90,
    intervalMin: 30,
  },
  {
    id: "ghsa",
    name: "GitHub Security Advisories (reviewed)",
    kind: "ghsa",
    url: "https://api.github.com/advisories?type=reviewed",
    group: "structured",
    category: "vulnerability",
    quality: 85,
    intervalMin: 30,
  },
  {
    id: "ghsa-malware",
    name: "GitHub Advisories (malware)",
    kind: "ghsa",
    url: "https://api.github.com/advisories?type=malware",
    group: "structured",
    category: "threat",
    quality: 80,
    intervalMin: 120,
  },
  {
    // Enrichment stage, not a feed: adds exploit probability to CVE rows (see pipeline.ts).
    id: "first-epss",
    name: "FIRST EPSS (enrichment)",
    kind: "epss",
    url: "https://api.first.org/data/v1/epss",
    group: "structured",
    category: "vulnerability",
    quality: 0,
    intervalMin: 20,
  },
  {
    id: "redhat",
    name: "Red Hat Security Data API",
    kind: "redhat",
    url: "https://access.redhat.com/hydra/rest/securitydata/cve.json",
    group: "structured",
    category: "vulnerability",
    quality: 75,
    intervalMin: 120,
    vendor: "Red Hat",
    techs: ["linux"],
  },
  {
    id: "ransomware-live",
    name: "ransomware.live (recent victims)",
    kind: "ransomware_live",
    url: "https://api.ransomware.live/v2/recentvictims",
    group: "intel",
    category: "breach",
    quality: 30,
    intervalMin: 240,
    maxItems: 40,
  },

  // ---------------------------------------------------------------- vendor PSIRT / advisories
  vendor("msrc", "Microsoft MSRC Update Guide", "https://api.msrc.microsoft.com/update-guide/rss", {
    vendor: "Microsoft",
    maxBytes: 250_000,
    maxItems: 60,
    category: "vulnerability",
    impliesPatch: true,
  }),
  vendor("cisco-psirt", "Cisco PSIRT", "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", {
    vendor: "Cisco",
    techs: ["cisco"],
  }),
  vendor("fortinet-psirt", "Fortinet PSIRT (FortiGuard)", "https://filestore.fortinet.com/fortiguard/rss/ir.xml", { vendor: "Fortinet", techs: ["fortinet"] }),
  vendor("paloalto-psirt", "Palo Alto Networks Security Advisories", "https://security.paloaltonetworks.com/rss.xml", {
    vendor: "Palo Alto Networks",
    techs: ["paloalto"],
  }),
  vendor("ubuntu-usn", "Ubuntu Security Notices", "https://ubuntu.com/security/notices/rss.xml", { vendor: "Canonical", techs: ["linux"], impliesPatch: true }),
  vendor("debian-dsa", "Debian Security Advisories", "https://www.debian.org/security/dsa-long", { vendor: "Debian", techs: ["linux"], impliesPatch: true }),
  vendor("arch-asa", "Arch Linux Security Advisories", "https://security.archlinux.org/advisory/feed.atom", { vendor: "Arch Linux", techs: ["linux"], impliesPatch: true, intervalMin: 240 }),
  vendor("gentoo-glsa", "Gentoo GLSA", "https://security.gentoo.org/glsa/feed.rss", { vendor: "Gentoo", techs: ["linux"], impliesPatch: true, intervalMin: 240 }),
  vendor("chrome-releases", "Chrome Releases", "https://chromereleases.googleblog.com/feeds/posts/default", {
    vendor: "Google",
    techs: ["chrome"],
    maxBytes: 200_000,
    maxItems: 20,
  }),
  vendor("certcc", "CERT/CC Vulnerability Notes", "https://www.kb.cert.org/vuls/atomfeed", { quality: 75, maxBytes: 200_000 }),
  vendor("ivanti", "Ivanti Security Advisories", "https://www.ivanti.com/blog/topics/security-advisory/rss", { vendor: "Ivanti", techs: ["ivanti"], intervalMin: 240 }),
  vendor("oracle", "Oracle Security Alerts", "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml", {
    vendor: "Oracle",
    techs: ["oracle_apps"],
    intervalMin: 360,
  }),
  vendor("gitlab", "GitLab Security Releases", "https://about.gitlab.com/security-releases.xml", {
    vendor: "GitLab",
    techs: ["gitlab"],
    maxBytes: 150_000,
    maxItems: 15,
    impliesPatch: true,
    intervalMin: 240,
  }),
  vendor("jenkins", "Jenkins Security Advisories", "https://www.jenkins.io/security/advisories/rss.xml", { vendor: "Jenkins", techs: ["jenkins"], intervalMin: 240 }),
  vendor("wpscan", "WPScan (WordPress)", "https://wpscan.com/feed/", { techs: ["wordpress"], maxBytes: 200_000, quality: 65 }),
  vendor("k8s-cve", "Kubernetes Official CVE Feed", "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/feed.xml", {
    vendor: "Kubernetes",
    techs: ["kubernetes"],
    category: "vulnerability",
    intervalMin: 240,
  }),
  vendor("docker", "Docker Security Announcements", "https://docs.docker.com/security/security-announcements/index.xml", {
    vendor: "Docker",
    techs: ["docker"],
    intervalMin: 360,
  }),
  vendor("nodejs", "Node.js Vulnerability Reports", "https://nodejs.org/en/feed/vulnerability.xml", { techs: ["nodejs"], intervalMin: 360 }),
  vendor("rustsec", "RustSec Advisory Database", "https://rustsec.org/feed.xml", { techs: ["crates", "rust"], maxBytes: 150_000, quality: 70 }),
  vendor("grafana", "Grafana Security", "https://grafana.com/tags/security/index.xml", { vendor: "Grafana Labs", techs: ["grafana"], intervalMin: 360 }),
  vendor("hashicorp", "HashiCorp Security", "https://discuss.hashicorp.com/c/security/52.rss", { vendor: "HashiCorp", techs: ["hashicorp"], intervalMin: 360 }),
  vendor("elastic", "Elastic Security Announcements", "https://discuss.elastic.co/c/announcements/security-announcements/31.rss", {
    vendor: "Elastic",
    techs: ["elasticsearch"],
    intervalMin: 360,
  }),
  vendor("gke-bulletins", "Google Cloud / GKE Security Bulletins", "https://cloud.google.com/feeds/kubernetes-engine-security-bulletins.xml", {
    vendor: "Google",
    techs: ["gcp", "kubernetes"],
    intervalMin: 360,
  }),
  vendor("aws-bulletins", "AWS Security Bulletins", "https://aws.amazon.com/security/security-bulletins/rss/feed/", { vendor: "Amazon", techs: ["aws"], intervalMin: 240 }),
  vendor("siemens", "Siemens ProductCERT", "https://cert-portal.siemens.com/productcert/rss/advisories.atom", {
    vendor: "Siemens",
    techs: ["ics"],
    maxBytes: 200_000,
    maxItems: 25,
    intervalMin: 360,
  }),
  vendor("drupal", "Drupal Security Advisories", "https://www.drupal.org/security/rss.xml", { techs: ["drupal"], maxBytes: 200_000, intervalMin: 360 }),
  vendor("joomla", "Joomla Security Centre", "https://developer.joomla.org/security-centre.feed?type=rss", { techs: ["joomla"], intervalMin: 360 }),
  vendor("php", "PHP Releases", "https://www.php.net/releases/feed.php", { techs: ["php"], category: "bug", intervalMin: 360 }),
  vendor("zdi", "Zero Day Initiative (published)", "https://www.zerodayinitiative.com/rss/published/", { quality: 70, category: "vulnerability", maxItems: 40 }),
  vendor("mozilla-sec", "Mozilla Security Blog", "https://blog.mozilla.org/security/feed/", { vendor: "Mozilla", techs: ["firefox"], quality: 60, intervalMin: 360 }),

  // ---------------------------------------------------------------- exploits
  rss("exploit-db", "Exploit-DB", "https://www.exploit-db.com/rss.xml", { group: "exploit", category: "exploit", maxItems: 40 }),
  rss("full-disclosure", "Full Disclosure (seclists)", "https://seclists.org/rss/fulldisclosure.rss", {
    group: "exploit",
    category: "vulnerability",
    quality: 50,
    cveInTitleOnly: true,
  }),
  rss("oss-security", "oss-security (seclists)", "https://seclists.org/rss/oss-sec.rss", {
    group: "exploit",
    category: "vulnerability",
    quality: 50,
    cveInTitleOnly: true,
  }),

  // ---------------------------------------------------------------- threat intel / research
  intel("sans-isc", "SANS Internet Storm Center", "https://isc.sans.edu/rssfeed_full.xml", { intervalMin: 120 }),
  intel("project-zero", "Google Project Zero", "https://googleprojectzero.blogspot.com/feeds/posts/default", { maxBytes: 150_000, maxItems: 10, intervalMin: 720 }),
  intel("talos", "Cisco Talos Intelligence", "https://blog.talosintelligence.com/rss/", { maxBytes: 200_000, maxItems: 15 }),
  intel("unit42", "Palo Alto Unit 42", "https://unit42.paloaltonetworks.com/feed/"),
  intel("ms-security-blog", "Microsoft Security Blog", "https://www.microsoft.com/en-us/security/blog/feed/", { maxBytes: 200_000 }),
  intel("rapid7", "Rapid7 Blog", "https://www.rapid7.com/blog/rss/", { maxBytes: 200_000 }),
  intel("checkpoint-research", "Check Point Research", "https://research.checkpoint.com/feed/", { maxBytes: 200_000 }),
  intel("malwarebytes", "Malwarebytes Labs", "https://www.malwarebytes.com/blog/feed/index.xml", { maxBytes: 200_000 }),
  intel("ncsc-uk", "NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml"),
  intel("cloudflare-blog-sec", "Cloudflare Blog (security)", "https://blog.cloudflare.com/tag/security/rss/", { maxBytes: 200_000, intervalMin: 360 }),
  intel("redhat-blog", "Red Hat Security Blog", "https://www.redhat.com/en/rss/blog/channel/security", { intervalMin: 360 }),
  intel("pypi-blog", "PyPI Blog", "https://blog.pypi.org/feed_rss_created.xml", { techs: ["pypi"], maxBytes: 150_000, intervalMin: 720 }),
  intel("schneier", "Schneier on Security", "https://www.schneier.com/feed/atom/", { intervalMin: 360 }),

  // ---------------------------------------------------------------- news
  news("bleepingcomputer", "BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
  news("thehackernews", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
  news("securityweek", "SecurityWeek", "https://www.securityweek.com/feed/"),
  news("krebs", "Krebs on Security", "https://krebsonsecurity.com/feed/", { maxBytes: 150_000, intervalMin: 360 }),
  news("darkreading", "Dark Reading", "https://www.darkreading.com/rss.xml"),
  news("therecord", "The Record", "https://therecord.media/feed"),
  news("securityaffairs", "Security Affairs", "https://securityaffairs.com/feed", { maxBytes: 200_000 }),
  news("hackread", "Hackread", "https://www.hackread.com/feed/"),
  news("gbhackers", "GBHackers", "https://gbhackers.com/feed/"),
  news("helpnetsecurity", "Help Net Security", "https://www.helpnetsecurity.com/feed/"),
  news("theregister-sec", "The Register (security)", "https://www.theregister.com/security/headlines.atom", { maxBytes: 200_000 }),
  news("cyberscoop", "CyberScoop", "https://cyberscoop.com/feed/"),

  // ---------------------------------------------------------------- status pages (outages / errors)
  status("status-github", "GitHub Status", "https://www.githubstatus.com/history.atom", ["github"], { vendor: "GitHub", intervalMin: 30 }),
  status("status-cloudflare", "Cloudflare Status", "https://www.cloudflarestatus.com/history.atom", ["cloudflare"], { vendor: "Cloudflare", intervalMin: 30 }),
  status("status-aws", "AWS Health (all services)", "https://status.aws.amazon.com/rss/all.rss", ["aws"], { vendor: "Amazon", intervalMin: 30 }),
  status("status-azure", "Azure Status", "https://azure.status.microsoft/en-us/status/feed/", ["azure"], { vendor: "Microsoft", intervalMin: 30 }),
  status("status-gcp", "Google Cloud Status", "https://status.cloud.google.com/en/feed.atom", ["gcp"], { vendor: "Google", intervalMin: 30 }),
  status("status-atlassian", "Atlassian Status", "https://status.atlassian.com/history.atom", ["atlassian"], { vendor: "Atlassian" }),
  status("status-bitbucket", "Bitbucket Status", "https://bitbucket.status.atlassian.com/history.atom", ["atlassian"], { vendor: "Atlassian" }),
  status("status-slack", "Slack Status", "https://slack-status.com/feed/atom", ["slack"], { vendor: "Salesforce" }),
  status("status-openai", "OpenAI Status", "https://status.openai.com/history.atom", ["llm"], { vendor: "OpenAI" }),
  status("status-anthropic", "Anthropic Status", "https://status.anthropic.com/history.atom", ["llm"], { vendor: "Anthropic" }),
  status("status-npm", "npm Status", "https://status.npmjs.org/history.atom", ["npm"], { vendor: "GitHub" }),
  status("status-gitlab", "GitLab Status", "https://status.gitlab.com/pages/5b36dc6502d06804c08349f7/rss", ["gitlab"], { vendor: "GitLab" }),
  status("status-docker", "Docker Status", "https://www.dockerstatus.com/history.atom", ["docker"], { vendor: "Docker", intervalMin: 120 }),
  status("status-digitalocean", "DigitalOcean Status", "https://status.digitalocean.com/history.atom", ["digitalocean"], { vendor: "DigitalOcean" }),
  status("status-linode", "Akamai / Linode Status", "https://status.linode.com/history.atom", ["akamai"], { vendor: "Akamai", intervalMin: 120 }),
  status("status-vercel", "Vercel Status", "https://www.vercel-status.com/history.atom", ["vercel"], { vendor: "Vercel" }),
  status("status-netlify", "Netlify Status", "https://www.netlifystatus.com/history.atom", ["netlify"], { vendor: "Netlify", intervalMin: 120 }),
  status("status-heroku", "Heroku Status", "https://status.heroku.com/feed", ["heroku"], { vendor: "Salesforce", intervalMin: 120 }),
  status("status-supabase", "Supabase Status", "https://status.supabase.com/history.atom", ["supabase"], { vendor: "Supabase", intervalMin: 120 }),
  status("status-discord", "Discord Status", "https://discordstatus.com/history.atom", ["discord"], { vendor: "Discord", intervalMin: 120 }),
  status("status-zoom", "Zoom Status", "https://status.zoom.us/history.atom", ["zoom"], { vendor: "Zoom", intervalMin: 120 }),
  status("status-twilio", "Twilio Status", "https://status.twilio.com/history.atom", ["twilio"], { vendor: "Twilio", intervalMin: 120 }),
  status("status-datadog", "Datadog Status", "https://status.datadoghq.com/history.atom", ["datadog"], { vendor: "Datadog", intervalMin: 120 }),
  status("status-dropbox", "Dropbox Status", "https://status.dropbox.com/history.atom", ["dropbox"], { vendor: "Dropbox", intervalMin: 120 }),
  status("status-reddit", "Reddit Status", "https://www.redditstatus.com/history.atom", ["reddit"], { vendor: "Reddit", intervalMin: 120 }),
];

export const SOURCE_BY_ID: Map<string, SourceDef> = new Map(SOURCES.map((s) => [s.id, s]));
