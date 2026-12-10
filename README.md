# OnlyBugs

One-stop aggregator of **vulnerabilities, exploits, threats, breaches, bugs and outages** from across the
internet, classified by **severity tier** and **technology**, running entirely on Cloudflare's free tier:

- an **ingestion Worker** (cron) pulls ~88 sources (NVD, CISA KEV, GitHub Advisories, EPSS, vendor PSIRTs,
  distro advisories, exploit databases, threat-intel blogs, security news and cloud/SaaS status pages),
  normalizes, classifies, dedupes and upserts into **D1**;
- a **Cloudflare Pages** site (static `public/` + **Pages Functions** in `functions/`) serves a filterable
  UI, a JSON API and filtered RSS feeds from the same D1 database.

```mermaid
flowchart LR
  subgraph Sources
    S1[NVD API 2.0]
    S2[CISA KEV JSON]
    S3[GitHub Advisories]
    S4[Vendor PSIRT / distro RSS]
    S5[Exploit-DB, seclists]
    S6[News & intel RSS]
    S7[Status pages Atom/RSS]
    S8[FIRST EPSS API]
  end
  subgraph W["Ingestion Worker (cron */10)"]
    P1[pick due sources<br/>sources.next_run_at] --> P2[conditional fetch<br/>ETag / If-Modified-Since<br/>capped body reads]
    P2 --> P3[adapters: RSS/Atom, KEV,<br/>NVD, GHSA, Red Hat...]
    P3 --> P4[classify<br/>tier, flags, category,<br/>tech, vendor, CWE class]
    P4 --> P5[dedupe + merge<br/>one row per CVE]
    P5 --> P6[(D1)]
    P5 --> P7["notify() hook<br/>(Slack)"]
    P6 --> P8[EPSS enrichment]
    P6 --> P9[retention prune]
  end
  Sources --> P2
  S8 --> P8
  subgraph Pages["Cloudflare Pages"]
    UI[public/ index.html + app.js]
    API["functions/api/*<br/>items, facets, sources,<br/>item/:id, stats, meta"]
    RSS[functions/feed.xml]
  end
  P6 --> API
  P6 --> RSS
  UI --> API
```

## Repository layout

```
migrations/0001_init.sql      D1 schema: sources, items, item_tags, items_fts (FTS5), meta
migrations/0002_perf.sql      partial indexes for bounded EPSS candidate selection
migrations/0003_digest.sql    items.critical_at (first time an item was critical) for the daily digest
src/shared/                   code shared by Worker and Pages Functions
  types.ts                    domain types (tiers, categories, RawItem, Item, SourceDef)
  sources.ts                  the source registry (adding a source = one entry)
  taxonomy.ts                 technology taxonomy (families, techs, aliases, CPE vendors, ecosystems)
  classify.ts                 classifier + dedupe/merge (pure functions, unit-tested)
  text.ts                     entity decoding, HTML->text, CVE extraction, URL normalization, tokenizer
  rows.ts                     D1 row <-> domain mapping, tag rows, FTS text
  query.ts                    query-string -> parameterized SQL (filters, sort, FTS)
  api.ts                      JSON/caching helpers for Pages Functions
src/worker/                   ingestion Worker
  index.ts                    scheduled() entry: dispatches on cron (ingestion / daily digest)
  pipeline.ts                 rotation, budgets, merge, upsert, EPSS, prune
  fetcher.ts                  conditional fetch, capped streaming reads, change hash
  feed.ts                     string-based RSS 2.0 / RSS 1.0 / Atom parser
  adapters/                   rss, kev, nvd, ghsa, misc (Red Hat, ransomware.live)
  store.ts                    D1 statements (batched)
  notify.ts                   notification hook (Slack)
  digest.ts                   daily email digest of critical items (Resend), once per day
worker/wrangler.toml          Worker config (cron, vars, D1 binding)
wrangler.toml                 Pages config (pages_build_output_dir, D1 binding)
functions/api/*.ts            Pages Functions: /api/items, /api/facets, /api/sources, /api/item/:id, /api/stats, /api/meta
functions/feed.xml.ts         /feed.xml (RSS of any filtered view)
public/                       index.html, app.js, styles.css (vanilla, no build step)
test/                         Vitest: classifier, merge, parsers (fixtures), adapters, query builder
scripts/*.cpu.ts              CPU benchmark against the real sources (npm run bench:cpu)
```

## Classification

Every item gets:

| Field | How |
|---|---|
| **tier** `critical/high/medium/low/info` | Highest of CVSS (v4.0 > v3.1 > v3.0 > v2, NVD *Primary* preferred) and vendor/GHSA/Red Hat severity words. Without a score: explicit severity statements in advisory text ("Security Impact Rating: Critical"), weakness heuristics (RCE / auth bypass / supply chain -> high), outage wording (major outage / unavailable -> high, degraded / elevated errors -> medium, maintenance -> info), news defaults to info. **Bumps:** exploited -> at least *high*, and *critical* when the CVSS is >= 7 or unknown and a trusted source (structured / vendor / exploit DB) backs the record; exploited + ransomware -> critical. News-only claims cap at *high*. |
| **flags** | `exploited` (KEV, NVD `cisaExploitAdd`, or text such as "actively exploited", "zero-day", "exploited in attacks", "limited, targeted attacks", with negation handling: "no evidence of exploitation", "Zero Day Initiative"); `ransomware` (KEV `knownRansomwareCampaignUse = Known`, keywords, ransomware.live); `has_exploit` (Exploit-DB, NVD reference tag *Exploit*, "proof-of-concept", "Metasploit module"...); `patch_available` (GHSA `first_patched_version`, NVD *Patch* refs, distro advisories, "fixed in version", "unpatched" -> false). |
| **category** | `vulnerability, advisory, exploit, threat, breach, outage, bug, news`. Defaults per source; news is re-categorized from the title (breach > threat > vulnerability > news); vendor feeds without security wording become `bug` (release issues). |
| **technologies / families** | 177 technologies in 24 families (`src/shared/taxonomy.ts`): OS, cloud, SaaS, network/edge, browsers, databases, web servers, containers/K8s, CI/CD & dev tools, observability, CMS, package ecosystems, languages, frameworks/libraries, AI/ML, identity/SSO, virtualization, mobile, IoT/ICS, hardware/firmware, enterprise apps, storage/backup/MFT, security products, email/UC. Matched from NVD CPE vendor/product, GHSA ecosystem/package, KEV vendorProject/product, and whole-word / multi-word alias matching on title + tags (+ summary for non-news sources). Ambiguous words ("go", "express", "office", "teams", "signal"...) are deliberately not aliases. |
| **vendor / products / ecosystem / packages** | KEV vendorProject, NVD `affected` + CPE, source default (MSRC -> Microsoft), GHSA ecosystem + package names; vendors are canonicalized ("paloaltonetworks" -> "Palo Alto Networks"). |
| **cwes + weakness class** | CWE ids from NVD/GHSA/KEV/Red Hat mapped to coarse classes (rce, injection, xss, auth_bypass, privesc, info_disclosure, dos, memory_corruption, ssrf, path_traversal, deserialization, csrf, supply_chain, crypto, file_upload, xxe, open_redirect, race) plus keyword detection. |
| **cve_ids, cvss score/vector/version, epss + percentile, source(s), links, published/updated** | from the sources; EPSS from FIRST in batches of 100 CVEs. |

**Dedupe.** The canonical key (`uid`) is the CVE id whenever an item is about exactly one CVE (structured
sources; vendor advisories with one CVE; news only when the CVE is in the *title*). Otherwise the key is the
normalized URL (no scheme / `www` / tracking params / fragment) or `source:guid`. When several sources hit the
same key the rows are **merged**: best title (KEV/GHSA/vendor beat NVD's synthesized one), best CVSS (highest
source quality), max severity, ORed flags, unions of technologies / CWEs / CVEs / sources / links, earliest
published and latest updated. Multi-CVE items (USN, DSA, monthly bulletins) keep their own row and are linked
to every CVE through the `item_tags` index ("Related items" in the detail view). Unchanged merges are skipped,
so re-fetches cost no D1 writes.

**Retention.** Once a day items older than `RETENTION_DAYS` (120) with tier low/info that are not exploited and
not in KEV are pruned; KEV/exploited rows are kept forever.

## API (Pages Functions)

All SQL is parameterized; lists are bound as one JSON parameter through `json_each(?)` (D1 allows 100 bound
parameters per statement). Responses carry `Cache-Control` and go through the Cache API. Note: the Cache API
(`caches.default`) is a no-op on `*.pages.dev`; edge caching of API responses needs a **custom domain** on the
Pages project. Without one, the D1 savings come from the precomputed aggregates and the bounded queries described under "Free-tier design".

| Endpoint | Description |
|---|---|
| `GET /api/items` | Filters: `tier`, `category`, `tech`, `family`, `vendor`, `ecosystem`, `source`, `weak`, `cve` (comma lists), `exploited`, `ransomware`, `has_exploit`, `patch` (0/1), `q` (FTS5 over title / summary / CVE / vendor / products), `since` / `until` (ISO or `24h`, `7d`, `2w`, `3m`), `min_epss`, `min_cvss`. `sort` = `newest` (default), `updated`, `severity`, `epss`, `cvss`. `page` (1-100), `limit` (1-100). `total` is capped at 1,000 (`totalCapped`) and only computed for page 1. |
| `GET /api/facets` | (Unfiltered view served from the hourly precompute.) Counts per tier / category / tech / family / vendor / ecosystem / source / weakness for the current filter (each dimension ignores its own filter), plus flag totals. |
| `GET /api/sources` | Per-source health: last success, last error, consecutive failures, items in last run, stored items, next run, notes. |
| `GET /api/item/:id` | Detail by numeric id or CVE id, with related items sharing CVEs. |
| `GET /api/stats` | Header numbers (24 h volume, critical, exploited 7 d, KEV, outages, last run). |
| `GET /api/meta` | Labels for UI (taxonomy, weakness classes, sources). |
| `GET /feed.xml` | RSS 2.0 of the newest 50 items for any filter, e.g. `/feed.xml?tier=critical,high&tech=fortinet`. |

## Frontend

`public/` is plain HTML/CSS/JS (no build). Header stats, search, tier chips, exploited / ransomware / PoC
toggles, time window and sort, facet sidebar with counts (drawer on phones), cards with tier colour, badges,
CVSS/EPSS, tech/weakness tags (click to filter), vendor, CVEs, sources and time-ago, detail dialog with all
fields, links and related items, and a source-health dialog. All filters live in the query string, so any view
is shareable, and the RSS button always points at the current filter. Light/dark follows the OS with a manual
toggle. Feed content is untrusted: the UI never uses `innerHTML`; everything goes through `textContent` and
only `http(s)` links are rendered.

## Free-tier design

Workers Free gives ~10 ms CPU per invocation and 50 subrequests; D1 Free limits queries per invocation and
rows read/written per day. The pipeline is built around that:

- **Rotation**: each source has `interval_min` and `next_run_at` in D1; a cron run (every 10 min) takes at most
  `BATCH_SIZE` due sources, oldest first. Paging sources (NVD, KEV backlog) reschedule themselves after 1 min.
- **CPU proxy budgets**: Workers cannot measure CPU time from inside (timers only move on I/O), so sources are
  processed sequentially while `PARSE_BUDGET_BYTES` (600 KB) and `ITEM_BUDGET` (60 classified items) last; the
  rest are deferred untouched to the next run (never marked as failed), so an invocation does not blow the CPU
  limit and lose its progress.
- **Conditional requests** (ETag / If-Modified-Since stored per source), plus a payload hash to skip unchanged
  bodies when servers ignore validators.
- **Capped streaming reads**: newest-first feeds are read only up to `maxBytes` (MSRC 3.3 MB -> 250 KB,
  Chrome 1.2 MB -> 200 KB, KEV 1.9 MB -> 150 KB) and the download is cancelled.
- **Incremental parsing**: per-source cursors; feed parsing stops after 3 consecutive entries older than the
  cursor, so steady-state runs pay only for new entries. First runs (no cursor) take only the newest
  `FIRST_RUN_MAX_ITEMS` (history before the first run is skipped on purpose).
- **No silent loss when a limit cuts**: after the first run, adapters (RSS/Atom, GHSA, ransomware.live) take the
  **oldest** new entries up to the per-run limit, advance the cursor only over what they returned, do **not**
  store ETag / Last-Modified / payload hash (so the next run refetches unconditionally) and reschedule after
  1 minute. GHSA is queried oldest-first from the cursor (`sort=updated&direction=asc&updated=>=cursor`, one
  page per run); Red Hat pages with `page=N` inside an `after=<date>` window; NVD and KEV page with their own
  cursors. Cursors never move past "now", and absurd dates become a stable `null` instead of "now".
- **NVD**: alternates between the *published* window (new CVEs) and the *lastModified* window (CVSS / CPE / KEV
  data added later). Modified-window results are update-only: they refresh CVE rows already stored instead of
  importing thousands of re-analysed old CVEs.
- **Batched D1 writes** (`db.batch`, <= 100 statements per call) packed on item boundaries (an upsert and its
  tag rewrite always commit in the same atomic batch) and grouped per source: if a batch fails the run retries
  source by source, so one bad source is marked failed (with backoff) and the others still land. json_each for
  IN lists, skipped no-op merges.
- **Bounded reads**: EPSS candidates come from three partial-index range scans with LIMIT (never-scored newest
  first, empty scores after 1 day, stale scores after 3 days); the unfiltered facets and header stats are
  precomputed hourly (`AGGREGATE_EVERY_MIN`) into `meta`, so the landing page reads one row; facet counts
  without other filters read only the `item_tags (k, v)` index; `/api/items` counts at most 1,000 rows and
  only on page 1.
- **Subrequests**: <= `BATCH_SIZE` fetches (+1 retry on 502/503/504) + 1 EPSS call per run.

Measured with `npm run bench:cpu` (network stubbed, Node 24 / V8, real payloads, 2026-11-26): steady state
averages **~0.9 ms CPU per source** with 2 new entries (status pages 0.5-1.1 ms, large vendor feeds 1.5-2.5 ms);
first runs average ~2.3 ms per source (max ~9 ms, re-measured 2026-11-26 after the paging fixes), a KEV page of 60 entries ~9 ms, an NVD page of 25 CVEs ~2.4 ms. Defaults (`BATCH_SIZE=8` with the
budgets above) therefore target roughly 5-10 ms per invocation; occasional overruns are possible on the free
plan (bursty sources, first deployment). If the dashboard shows **"Exceeded CPU Limit"** errors, either lower
`BATCH_SIZE` / `PARSE_BUDGET_BYTES` / `ITEM_BUDGET`, or move to **Workers Paid ($5/month)**, which allows
30 s+ CPU per invocation; then raise the knobs (e.g. `BATCH_SIZE=25`, `PARSE_BUDGET_BYTES=4000000`,
`ITEM_BUDGET=600`, `NVD_RESULTS_PER_PAGE=200`, `KEV_MAX_BYTES=0` for the full KEV catalog).

All knobs are `[vars]` in `worker/wrangler.toml`: `BATCH_SIZE`, `PARSE_BUDGET_BYTES`, `ITEM_BUDGET`,
`FIRST_RUN_MAX_ITEMS`, `MAX_ITEMS_PER_RUN`, `NVD_RESULTS_PER_PAGE`, `KEV_MAX_BYTES`, `EPSS_BATCH`,
`RETENTION_DAYS`, `AGGREGATE_EVERY_MIN`, plus debugging helpers `ONLY_SOURCES`, `DISABLE_SOURCES`, `FORCE_ALL_DUE`.

## Sources

88 feeds + the EPSS enrichment stage, all defined in `src/shared/sources.ts` (adding a source = one entry:
`id`, `name`, `kind`, `url`, `group`, default `category`, `quality`, `intervalMin`, optional `vendor`, `techs`,
`maxBytes`, `maxItems`, `impliesPatch`, `cveInTitleOnly`). Every URL was checked with curl on 2026-11-26 and
then ingested end-to-end through the local Worker; "items" is what the first local runs stored (first runs take
at most 20 entries per feed by design; NVD/KEV were still paging).

**Structured / APIs**

| id | Source | Items (e2e) |
|---|---|---|
| `cisa-kev` | CISA KEV JSON (capped newest ~150 KB = 82 entries; `KEV_MAX_BYTES=0` for all ~1,800) | 83 |
| `nvd` | NVD CVE API 2.0, alternating published / lastModified windows, paged (optional `NVD_API_KEY`) | 180 (paging 185/1247; one 30 s timeout seen) |
| `ghsa` | GitHub Security Advisories `type=reviewed` (optional `GITHUB_TOKEN`) | 20 (intermittent 504s from GitHub, retried) |
| `ghsa-malware` | GitHub Advisories `type=malware` (malicious packages) | 15 |
| `first-epss` | FIRST EPSS API, enrichment of CVE rows (100 per call) | 469 CVEs scored |
| `redhat` | Red Hat Security Data API (CVE JSON) | 20 |
| `ransomware-live` | ransomware.live recent victims | 20 |

**Vendor PSIRT / advisories**

| id | Source | Items |
|---|---|---|
| `msrc` | Microsoft MSRC Update Guide RSS (3.3 MB, capped 250 KB) | 20 |
| `cisco-psirt` | Cisco PSIRT | 20 |
| `fortinet-psirt` | Fortinet PSIRT (FortiGuard IR) | 20 |
| `paloalto-psirt` | Palo Alto Networks advisories | 20 |
| `ubuntu-usn` | Ubuntu Security Notices | 10 |
| `debian-dsa` | Debian DSA (long) | 20 |
| `arch-asa` | Arch Linux ASA | 15 |
| `gentoo-glsa` | Gentoo GLSA | 15 |
| `chrome-releases` | Chrome Releases (1.2 MB, capped) | 10 |
| `certcc` | CERT/CC Vulnerability Notes | 15 |
| `ivanti` | Ivanti security advisories | 19 |
| `oracle` | Oracle Security Alerts (CPU) | 20 (needs a plain UA, see notes) |
| `gitlab` | GitLab security releases (1.8 MB, capped) | 6 |
| `jenkins` | Jenkins security advisories | 20 |
| `wpscan` | WPScan (WordPress) | 9 |
| `k8s-cve` | Kubernetes official CVE feed | 20 |
| `docker` | Docker security announcements | 10 |
| `nodejs` | Node.js vulnerability reports | 20 |
| `rustsec` | RustSec advisory DB | 20 |
| `grafana` | Grafana security | 10 |
| `hashicorp` | HashiCorp security (Discourse) | 10 |
| `elastic` | Elastic security announcements | 20 |
| `gke-bulletins` | Google Cloud / GKE security bulletins | 17 |
| `aws-bulletins` | AWS security bulletins | 20 |
| `siemens` | Siemens ProductCERT (2.2 MB, capped) | 13 |
| `drupal` | Drupal security advisories | 20 |
| `joomla` | Joomla security centre | 20 |
| `php` | PHP releases | 5 |
| `zdi` | Zero Day Initiative published advisories | 20 |
| `mozilla-sec` | Mozilla Security Blog | 10 |

**Exploits**: `exploit-db` Exploit-DB (20), `full-disclosure` seclists Full Disclosure (10), `oss-security` seclists oss-security (15).

**Threat intel / research**: `sans-isc` (10), `project-zero` (4), `talos` (5), `unit42` (15), `ms-security-blog` (5),
`rapid7` (10), `checkpoint-research` (6), `malwarebytes` (18), `ncsc-uk` (20), `cloudflare-blog-sec` (10),
`redhat-blog` (10), `pypi-blog` (13), `schneier` (10).

**News**: `bleepingcomputer` (15), `thehackernews` (20), `securityweek` (10), `krebs` (10), `darkreading` (10),
`therecord` (5), `securityaffairs` (10), `hackread` (10), `gbhackers` (10), `helpnetsecurity` (10),
`theregister-sec` (15), `cyberscoop` (10).

**Status pages (outages / errors)**: GitHub (15), Cloudflare (15), AWS Health (15 fetched / 1 kept as distinct),
Azure (0: feed is empty when there are no incidents), Google Cloud (1), Atlassian (10), Bitbucket (15),
Slack (15), OpenAI (15), Anthropic (15), npm (15), GitLab (10), Docker (6), DigitalOcean (15),
Akamai/Linode (14), Vercel (15), Netlify (15), Heroku (15), Supabase (15), Discord (15), Zoom (15),
Twilio (15), Datadog (15), Dropbox (15), Reddit (15).

**Dropped candidates (and why)**

| Candidate | Reason |
|---|---|
| CISA advisories / ICS advisories / news RSS (`cisa.gov/cybersecurity-advisories/*.xml`) | 403 Access Denied (Akamai bot protection) for non-browser clients. CISA content still arrives via KEV + NVD + CERT/CC. |
| Wordfence blog feed | Each item embeds the full article (4 MB for 10 items): a capped 300 KB read contains zero complete items. WPScan covers WordPress instead. |
| Mozilla advisories feed (`/security/advisories/feed/`) | 404. Replaced by the Mozilla Security Blog; Firefox CVEs arrive via NVD. |
| Android security bulletins feed | 404 (no public feed anymore). Android CVEs arrive via NVD. |
| Apple security releases | No RSS (HTML page only). Apple CVEs arrive via NVD / KEV. |
| Atlassian security RSS | 404. Atlassian status + NVD/KEV cover it. |
| Citrix, VMware/Broadcom, SonicWall, Juniper, F5, SAP | JavaScript portals, no machine-readable feed (HTML / 404 / redirects). Covered through NVD CPE + KEV + news. |
| Red Hat CSAF index | HTML directory listing; replaced by the Red Hat Security Data JSON API (+ Red Hat security blog). |
| MSRC blog RSS | Returns HTML. |
| Packet Storm RSS | Timed out (25 s) on every attempt. |
| Go announce (Google Groups feed) | 404 (Groups feeds retired). Go vulns arrive via GHSA (`go` ecosystem). |
| SUSE update RSS | 404. |
| Stripe status, Fastly status, Shopify status | No public Atom feed at the probed URLs (404 / 403). |
| Kubernetes blog (`kubernetes.io/feed.xml`) | 1.1 MB of blog posts; replaced by the official K8s CVE feed. |
| Google Cloud security bulletins (`gcp-security-bulletins.xml`) | 404; the GKE bulletins feed works and covers GCP-wide bulletins. |
| AlmaLinux errata JSON | 34 MB, too large for the free plan. |

## Local development

Requirements: Node 20+ (tested with Node 24 / npm 11), no Cloudflare account needed.

```bash
npm install
cp .dev.vars.example .dev.vars          # optional: NVD_API_KEY, GITHUB_TOKEN
npm run db:migrate:local                # creates .wrangler/state (shared by Worker and Pages)

# terminal 1: ingestion Worker with a manual cron trigger
npm run dev:worker
curl "http://127.0.0.1:8787/__scheduled?cron=*/10+*+*+*+*"      # run one ingestion pass (repeat)
#   tip: add --var FORCE_ALL_DUE:1 to rotate through every source quickly instead of waiting for intervals

# terminal 2: Pages site + API against the same local D1
npm run dev:pages                        # http://127.0.0.1:8788
curl "http://127.0.0.1:8788/api/items?tier=critical&exploited=1"
curl "http://127.0.0.1:8788/api/facets"
curl "http://127.0.0.1:8788/api/sources"

npm test             # Vitest
npm run typecheck    # tsc --noEmit
npm run bench:cpu    # optional: CPU cost per source against live feeds
```

Both dev servers use `--persist-to .wrangler/state`; the local D1 file is keyed by `database_id`, which is the
same in both configs, so the site reads exactly what the Worker wrote.

## Deploy

```bash
npx wrangler login
npx wrangler d1 create onlybugs
# copy the printed database_id into BOTH wrangler.toml (Pages) and worker/wrangler.toml (Worker)
npm run db:migrate:remote                  # optional: deploy:worker also applies pending migrations (0001, 0002, ...)
npm run deploy:worker                      # applies pending D1 migrations remotely, then deploys the cron Worker (onlybugs-ingest)
npx wrangler pages project create onlybugs --production-branch main
npm run deploy:pages                       # uploads public/ + functions/ with the D1 binding from wrangler.toml
# optional secrets for the Worker:
npx wrangler secret put NVD_API_KEY -c worker/wrangler.toml
npx wrangler secret put GITHUB_TOKEN -c worker/wrangler.toml
```

Always deploy the Worker through `npm run deploy:worker` (or run `db:migrate:remote` first): the EPSS stage
uses partial indexes from `migrations/0002_perf.sql`. If they are missing it logs a warning and falls back to
unhinted queries, and any EPSS database error is recorded on the `first-epss` source with backoff.

The first cron runs bootstrap each source with its newest entries; NVD pages through the last 2 days and KEV
through its newest ~80 entries over the following runs. Check progress at `/api/sources` or the **Sources**
button in the UI.

### Automatic deploys (GitHub Actions)

`.github/workflows/deploy.yml` runs the typecheck and tests on every push and pull request. On pushes to
`main` it then applies D1 migrations, deploys the Worker and deploys the Pages site. It needs two repository
secrets (Settings → Secrets and variables → Actions); without them the deploy job is skipped with a warning:

- `CLOUDFLARE_ACCOUNT_ID`: shown by `npx wrangler whoami` or in the Cloudflare dashboard sidebar.
- `CLOUDFLARE_API_TOKEN`: create at dash.cloudflare.com → My Profile → API Tokens → Create Token → Custom
  token, scoped to your account, with **Account → Workers Scripts: Edit**, **Account → D1: Edit** and
  **Account → Cloudflare Pages: Edit**.

Worker secrets such as `GITHUB_TOKEN` and `NVD_API_KEY` stay in Cloudflare (`wrangler secret put`) and are
not needed by the workflow.

## Slack notifications

New critical vulnerabilities (and existing items that escalate to critical) are posted to Slack as one
message per cron run. Incoming Webhooks are free.

1. Create a Slack app at api.slack.com/apps, then Incoming Webhooks, Add New Webhook to Workspace, and
   choose the channel.
2. Store the webhook URL as a Worker secret (it is never logged):
   `npx wrangler secret put SLACK_WEBHOOK_URL -c worker/wrangler.toml`

Without the secret, nothing is sent. Optional vars (`worker/wrangler.toml` `[vars]`):

- `SLACK_MAX_ITEMS`: items listed per message (default 10); the rest become an "...and K more" link.
- `SITE_URL`: site used for that link (default `https://onlybugs-d5g.pages.dev`).

A Slack failure is logged and never fails ingestion.

## Daily email digest

Once a day at **16:00 UTC (12:00 AST)** the Worker emails the critical vulnerabilities of the last 24 hours to
`DIGEST_TO`, through the Resend email API (free plan: 3,000 emails/month, 100/day). If there are none, nothing
is sent.

**What is included:** items with tier `critical` whose `critical_at` falls in the 24 h window
`[previous day 16:00Z, today 16:00Z)`. `critical_at` (migration `0003_digest.sql`) is the first time the item
was critical *in OnlyBugs*: its `first_seen_at` if it arrived as critical, or the time of the ingestion run
that escalated it. It is OnlyBugs' own clock and never changes once set, and the daily windows tile exactly,
so every item appears in exactly one digest: none is missed because a feed published it late
(`published_at`) and none repeats because a feed edited it (`updated_at`). Items that are no longer critical
at send time are left out. Exploited items come first, then by CVSS descending; the email lists up to 50 and
adds an "… and K more" link to `SITE_URL/?tier=critical`.

### Setup (Resend free plan)

1. Sign up at https://resend.com with `lisvany.alonso@ntsprint.com` (the `DIGEST_TO` address) and confirm the email from that inbox. To reach the team, add an Outlook rule that forwards "OnlyBugs:" mails to `g1-team7@ntsprint.com` (Microsoft 365 groups usually reject external senders but accept internal forwards).
2. **API Keys → Create API Key** with **Sending access**, then store it as a Worker secret (it is never logged):

   ```bash
   npx wrangler secret put RESEND_API_KEY -c worker/wrangler.toml
   ```

Free plan: 3,000 emails/month and 100/day.

**Limitation:** without a verified domain, Resend only lets you send from `onboarding@resend.dev` and only
to the account's own address (`lisvany.alonso@ntsprint.com`), which is why those are the defaults. To send to
other recipients or from an `@ntsprint.com` address, IT must verify the domain in Resend (**Domains → Add
Domain**, then add the DNS records Resend shows), after which `DIGEST_FROM` / `DIGEST_TO` can be changed.

Without the secret the digest cron logs `digest.skip` and does nothing (the day is not marked as done).
Vars in `worker/wrangler.toml` `[vars]`:

- `DIGEST_TO`: recipients, comma-separated (`lisvany.alonso@ntsprint.com`).
- `DIGEST_FROM` / `DIGEST_FROM_NAME`: sender address (default `onboarding@resend.dev`) and display name (default `OnlyBugs`).
- `SITE_URL`: used for the links in the email.

The schedule is the `"0 16 * * *"` entry in `[triggers] crons`. That trigger runs **only** the digest; the
`"*/10 * * * *"` trigger runs ingestion as before.

### At most one email per day

Before sending, the run claims the key `digest:YYYY-MM-DD` (UTC date of the run, which at 16:00Z is also the
AST date) in the `meta` table with a single `INSERT … ON CONFLICT DO NOTHING`; only the invocation whose
insert created the row may send, so duplicate or concurrent cron invocations cannot send twice. The row then
records the outcome as JSON:

| status | meaning |
| --- | --- |
| `empty` | no critical items in the window; nothing sent |
| `sent` | Resend accepted the email (its `id` is stored) (`count` = items) |
| `failed` | Resend rejected the request with a 4xx (`http`), so nothing was sent |
| `failed-unknown` | Resend answered 5xx (`http`), or a timeout (15 s) or network error: the email may or may not have gone out |
| `sending` | claimed, outcome not recorded (the run died mid-way) |

The claim is **never released** and nothing retries automatically, so no failure can lead to a second email.
A failed day is skipped (errors are logged as `digest.failed` / `digest.failed_unknown`, without the API
key); the next day's digest covers only its own window, and the items remain on the site. Check a day with:

```bash
npx wrangler d1 execute onlybugs --remote -c worker/wrangler.toml --command "SELECT k, v FROM meta WHERE k LIKE 'digest:%' ORDER BY k DESC LIMIT 7"
```

### Testing the digest locally

There is no HTTP endpoint for the digest. Trigger it through the local scheduled-event route of
`wrangler dev --test-scheduled` (this only exists in local dev):

```bash
npm run db:migrate:local
npm run dev:worker
curl "http://127.0.0.1:8787/__scheduled?cron=0+16+*+*+*"
```

With no `RESEND_API_KEY` in `.dev.vars` it only logs `digest.skip`, which is the safe default.

**Careful with a real key.** Local dev uses the local D1 in `.wrangler/state`, so its once-per-day claim is
separate from production's and does **not** protect the team list. A local run with a real `RESEND_API_KEY`
sends to `DIGEST_TO`, which defaults to the team address from `worker/wrangler.toml`; that would be a second
email to the team that day. Before putting a key in `.dev.vars`, override the recipient there too
(`DIGEST_TO=you@example.com`, as in `.dev.vars.example`). A second trigger on the same UTC day logs
`digest.already_done`. To repeat it locally, delete the local claim:
`npx wrangler d1 execute onlybugs --local --persist-to .wrangler/state -c worker/wrangler.toml --command "DELETE FROM meta WHERE k LIKE 'digest:%'"`.

### Deliverability

Until the domain is verified in Resend, the email comes from `onboarding@resend.dev` and may land in spam. To
send from `ntsprint.com` with proper authentication, verify the domain in Resend (DNS records, including
DKIM and SPF, shown there).

## Future: email notifications

Not built in v1, but the seams are in place:

- `src/worker/notify.ts` exposes `notify(env, { created, escalated })`, called once per run after the upsert
  with **new** critical/exploited items and existing items that **escalated** (became exploited / critical).
  It posts to Slack today and is isolated so failures never affect ingestion. (The team-wide daily digest
  above is separate: `src/worker/digest.ts`.)
- Planned tables (migration `0002_subscriptions.sql`):
  - `subscriptions(id, email, filter_json, min_tier, mode 'instant'|'daily', confirmed_at, unsub_token, created_at, last_sent_at)` where `filter_json` uses exactly the `/api/items` query parameters, so the same `parseFilters()` / `buildWhere()` code evaluates them;
  - `notifications(subscription_id, item_id, sent_at, PRIMARY KEY(subscription_id, item_id))` for idempotency.
- Flow: `notify()` matches items against subscriptions in memory and enqueues messages on **Cloudflare Queues**;
  a consumer Worker sends via an email provider (or Cloudflare Email Routing / MailChannels-style API) and
  records deliveries; a daily cron builds digests from `first_seen_at`. Double opt-in + one-click unsubscribe
  endpoints live in Pages Functions.
- Until then, users can subscribe to any filtered view through `/feed.xml?...`.
