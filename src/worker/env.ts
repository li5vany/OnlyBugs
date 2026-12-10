export interface Env {
  DB: D1Database;
  /** Sources processed per cron invocation (default 8). Lower it if CPU limits are hit on the free plan. */
  BATCH_SIZE?: string;
  /** Max items taken from one source per invocation (default 150); backlogged sources page on later runs. */
  MAX_ITEMS_PER_RUN?: string;
  /** NVD page size per invocation (default 25). */
  NVD_RESULTS_PER_PAGE?: string;
  /** Bytes read from the CISA KEV JSON (default 150000; "0" = whole file, recommended only on Workers Paid). */
  KEV_MAX_BYTES?: string;
  /** CVEs enriched with EPSS per invocation (default 100, max 100). */
  EPSS_BATCH?: string;
  /** Low/info, non-exploited items older than this many days are pruned (default 60). */
  RETENTION_DAYS?: string;
  /** CPU proxy budget: max response bytes parsed per invocation (default 600000). Remaining due sources are deferred. */
  PARSE_BUDGET_BYTES?: string;
  /** CPU proxy budget: max items classified per invocation (default 60). */
  ITEM_BUDGET?: string;
  /** Items taken from a feed on its very first run (default 20). */
  FIRST_RUN_MAX_ITEMS?: string;
  /** Minutes between precomputes of the unfiltered facets / header stats (default 60). */
  AGGREGATE_EVERY_MIN?: string;
  /** Comma-separated source ids to run exclusively (debugging). */
  ONLY_SOURCES?: string;
  /** Comma-separated source ids to disable. */
  DISABLE_SOURCES?: string;
  /** "1" = ignore next_run_at and treat every source as due (local testing). */
  FORCE_ALL_DUE?: string;
  /** Max items listed in one Slack notification (default 10); the rest are summarised as "...and K more". */
  SLACK_MAX_ITEMS?: string;
  /** Public site URL used for the "more" links in Slack messages and the email digest (default https://onlybugs-d5g.pages.dev). */
  SITE_URL?: string;
  // Secrets (optional)
  NVD_API_KEY?: string;
  GITHUB_TOKEN?: string;
  /** Slack Incoming Webhook URL. Unset/empty = Slack notifications disabled. Never log it. */
  SLACK_WEBHOOK_URL?: string;
  /** Resend API key for the daily email digest. Unset/empty = digest disabled (the day is not claimed). Never log it. */
  RESEND_API_KEY?: string;
  /** Digest recipients, comma-separated. */
  DIGEST_TO?: string;
  /** Digest sender address (default onboarding@resend.dev; other addresses need a domain verified in Resend). */
  DIGEST_FROM?: string;
  /** Digest sender display name (default "OnlyBugs"). */
  DIGEST_FROM_NAME?: string;
}

export function intEnv(v: string | undefined, def: number, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (v == null || v.trim() === "") return def;
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n)) return def;
  return Math.max(min, Math.min(max, n));
}
