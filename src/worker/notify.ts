// Notification hook.
//
// Called once per ingestion run, after the upsert, with the items that are
// *new* and high-priority, plus existing items that *escalated* (e.g. became
// exploited / KEV). Implemented: Slack (Incoming Webhook, one POST per run, only
// critical items). Future work: email, which plugs in here:
//
//   1. load matching rows from a `subscriptions` table (email, filter JSON
//      using the same query params as /api/items, min tier, digest|instant,
//      confirmed_at, unsubscribe token),
//   2. match items against each subscription's filter in memory,
//   3. enqueue messages (Cloudflare Queues -> consumer Worker sending through
//      an email provider or Cloudflare Email Routing), recording delivery in a
//      `notifications` table for idempotency.
//
// Keeping it as a single function boundary means ingestion never blocks on
// delivery, and failures here must never fail the run.

import type { ClassifiedItem } from "../shared/classify";
import { intEnv, type Env } from "./env";

export interface NotifyBatch {
  created: ClassifiedItem[];
  escalated: ClassifiedItem[];
}

export function isNotifiable(it: ClassifiedItem): boolean {
  return it.tier === "critical" || it.exploited;
}

const DEFAULT_SITE_URL = "https://onlybugs-d5g.pages.dev";
const SLACK_TIMEOUT_MS = 10_000;
const MAX_TITLE = 150;
const MAX_SECTION_TEXT = 3000;

/** Escape Slack mrkdwn control characters; prevents injected links, mentions and <!channel>. */
export function slackEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function clip(s: string, max: number): string {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/** Only http(s) URLs may be linked; "|" and ">" are percent-encoded so they cannot break the <url|text> syntax. */
function safeUrl(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const p = new URL(u);
    if (p.protocol !== "http:" && p.protocol !== "https:") return null;
    return p.href.replace(/[|<>\s]/g, (c) => encodeURIComponent(c));
  } catch {
    return null;
  }
}

function itemText(it: ClassifiedItem): string {
  const title = slackEscape(clip(it.title, MAX_TITLE));
  const url = safeUrl(it.url);
  const lines = [url ? `*<${url}|${title}>*` : `*${title}*`];

  const meta: string[] = [];
  if (it.cveIds.length) meta.push(slackEscape(it.cveIds.slice(0, 5).join(", ")) + (it.cveIds.length > 5 ? ` +${it.cveIds.length - 5}` : ""));
  if (it.cvssScore != null) meta.push(`CVSS ${it.cvssScore.toFixed(1)}`);
  if (it.epss != null) meta.push(`EPSS ${(it.epss * 100).toFixed(1)}%`);
  if (it.exploited) meta.push(":fire: Actively exploited");
  if (it.ransomware) meta.push(":skull: Ransomware");
  if (meta.length) lines.push(meta.join(" | "));

  const who = [it.vendor, it.products.slice(0, 3).join(", ")].filter(Boolean).join(" / ");
  const src = it.primarySource ? `source: ${it.primarySource}` : "";
  const tail = [who, src].filter(Boolean).join(" | ");
  if (tail) lines.push(slackEscape(tail));
  return clip2(lines.join("\n"));
}

function clip2(s: string): string {
  return s.length > MAX_SECTION_TEXT ? `${s.slice(0, MAX_SECTION_TEXT - 1)}…` : s;
}

export function buildSlackPayload(items: ClassifiedItem[], env: Pick<Env, "SLACK_MAX_ITEMS" | "SITE_URL">) {
  // Header + up to `cap` sections + optional context: stays far below Slack's 50 block limit.
  const cap = intEnv(env.SLACK_MAX_ITEMS, 10, 1, 45);
  const n = items.length;
  const title = `🚨 ${n} new critical ${n === 1 ? "vulnerability" : "vulnerabilities"}`;
  const shown = items.slice(0, cap);
  const blocks: unknown[] = [{ type: "header", text: { type: "plain_text", text: title, emoji: true } }];
  for (const it of shown) blocks.push({ type: "section", text: { type: "mrkdwn", text: itemText(it) } });
  const more = n - shown.length;
  if (more > 0) {
    const site = (safeUrl(env.SITE_URL?.trim() || DEFAULT_SITE_URL) ?? DEFAULT_SITE_URL).replace(/\/+$/, "");
    blocks.push({
      type: "context",
      elements: [{ type: "mrkdwn", text: `…and ${more} more. <${site}/?tier=critical|View all critical on OnlyBugs>` }],
    });
  }
  const text = `${title}: ${shown.map((i) => slackEscape(clip(i.title, 80))).join("; ")}${more > 0 ? ` (+${more} more)` : ""}`;
  return { text: clip2(text), blocks };
}

export async function notify(env: Env, batch: NotifyBatch): Promise<void> {
  if (!batch.created.length && !batch.escalated.length) return;
  console.log(
    JSON.stringify({
      event: "notify",
      created: batch.created.length,
      escalated: batch.escalated.length,
      sample: [...batch.created, ...batch.escalated].slice(0, 3).map((i) => `${i.tier} ${i.uid}`),
    }),
  );

  const hook = env.SLACK_WEBHOOK_URL?.trim();
  if (!hook) return;

  const seen = new Set<string>();
  const items: ClassifiedItem[] = [];
  for (const it of [...batch.created, ...batch.escalated]) {
    if (it.tier !== "critical" || seen.has(it.uid)) continue;
    seen.add(it.uid);
    items.push(it);
  }
  if (!items.length) return;

  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), SLACK_TIMEOUT_MS);
  try {
    const res = await fetch(hook, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(buildSlackPayload(items, env)),
      signal: ac.signal,
    });
    if (!res.ok) throw new Error(`Slack webhook responded with HTTP ${res.status}`);
  } catch (e) {
    if (ac.signal.aborted) throw new Error(`Slack webhook timed out after ${SLACK_TIMEOUT_MS} ms`);
    if (e instanceof Error && e.message.startsWith("Slack webhook")) throw e;
    throw new Error("Slack webhook request failed");
  } finally {
    clearTimeout(timer);
  }
}
