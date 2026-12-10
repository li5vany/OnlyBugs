// Daily email digest of critical vulnerabilities, sent through Resend's email API.
//
// Triggered only by the DIGEST_CRON trigger (see src/worker/index.ts and worker/wrangler.toml).
//
// Window: items whose critical_at (migration 0003: the first time the item was critical in OnlyBugs,
// set by the upsert in store.ts and never changed afterwards) lies in [D-1 16:00Z, D 16:00Z), where D is
// the UTC date of the scheduled time. Consecutive windows tile exactly, and critical_at is OnlyBugs' own
// clock, so an item is never missed because a feed published it late and never repeated because a feed
// edited it later (published_at / updated_at come from the feeds and have both problems).
//
// Once per day: the date key `digest:YYYY-MM-DD` (UTC date; at 16:00Z that is also the AST date) is
// claimed in `meta` with a single INSERT .. ON CONFLICT DO NOTHING *before* sending; only the invocation
// whose insert changed a row may send. The claim is never released: a failed day is recorded as
// `failed` (Resend answered 4xx, so nothing was sent) or `failed-unknown` (5xx, timeout or network error:
// the email may have gone out) and logged loudly, but never retried automatically. The ingestion
// cron never calls this module.

import { SOURCE_BY_ID } from "../shared/sources";
import { TIER_RANK } from "../shared/types";
import type { Env } from "./env";

export const DIGEST_CRON = "0 16 * * *";
export const RESEND_URL = "https://api.resend.com/emails";
export const RESEND_TIMEOUT_MS = 15_000;
export const DIGEST_MAX_ITEMS = 50;
/** Hour (UTC) at which each digest window ends: 16:00Z = 12:00 AST. */
const WINDOW_END_HOUR_UTC = 16;
const DEFAULT_SITE_URL = "https://onlybugs-d5g.pages.dev";
const DEFAULT_FROM_NAME = "OnlyBugs";
const DEFAULT_FROM = "onboarding@resend.dev";
const MAX_TITLE = 200;

export type DigestStatus =
  | "skipped-no-key"
  | "skipped-config"
  | "already-claimed"
  | "empty"
  | "sent"
  | "failed"
  | "failed-unknown";

export interface DigestResult {
  status: DigestStatus;
  date?: string;
  count?: number;
  httpStatus?: number;
}

export interface DigestItem {
  uid: string;
  title: string;
  url: string;
  cveIds: string[];
  cvssScore: number | null;
  epss: number | null;
  exploited: boolean;
  ransomware: boolean;
  vendor: string | null;
  products: string[];
  source: string;
}

export interface DigestWindow {
  date: string;
  startIso: string;
  endIso: string;
}

interface DigestRow {
  uid: string;
  title: string;
  url: string;
  cve_ids: string;
  cvss_score: number | null;
  epss: number | null;
  exploited: number;
  ransomware: number;
  vendor: string | null;
  products: string;
  primary_source: string;
  total: number;
}

// ---------------------------------------------------------------- window + query

export function digestWindow(scheduled: number | Date): DigestWindow {
  const t = new Date(scheduled);
  const end = Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), t.getUTCDate(), WINDOW_END_HOUR_UTC);
  return {
    date: t.toISOString().slice(0, 10),
    startIso: new Date(end - 86_400_000).toISOString(),
    endIso: new Date(end).toISOString(),
  };
}

export const digestKey = (date: string) => `digest:${date}`;

// COALESCE(critical_at, first_seen_at) covers critical rows written by a Worker version older than
// migration 0003 (deploy window between the migration and the new code).
const ITEMS_SQL = `SELECT uid, title, url, cve_ids, cvss_score, epss, exploited, ransomware, vendor, products, primary_source,
       COUNT(*) OVER () AS total
  FROM items
 WHERE tier_rank = ?3 AND tier = 'critical'
   AND COALESCE(critical_at, first_seen_at) >= ?1 AND COALESCE(critical_at, first_seen_at) < ?2
 ORDER BY exploited DESC, cvss_score IS NULL, cvss_score DESC, epss DESC, uid
 LIMIT ?4`;

function jsonArr(s: string | null | undefined): string[] {
  if (!s) return [];
  try {
    const v = JSON.parse(s);
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

export function sortDigestItems(items: DigestItem[]): DigestItem[] {
  return [...items].sort(
    (a, b) =>
      Number(b.exploited) - Number(a.exploited) ||
      (b.cvssScore ?? -1) - (a.cvssScore ?? -1) ||
      (b.epss ?? -1) - (a.epss ?? -1) ||
      (a.uid < b.uid ? -1 : a.uid > b.uid ? 1 : 0),
  );
}

export async function loadDigestItems(db: D1Database, w: DigestWindow, limit = DIGEST_MAX_ITEMS): Promise<{ items: DigestItem[]; total: number }> {
  const { results } = await db.prepare(ITEMS_SQL).bind(w.startIso, w.endIso, TIER_RANK.critical, limit).all<DigestRow>();
  const rows = results ?? [];
  const items = rows.map((r) => ({
    uid: r.uid,
    title: r.title,
    url: r.url,
    cveIds: jsonArr(r.cve_ids),
    cvssScore: r.cvss_score,
    epss: r.epss,
    exploited: r.exploited === 1,
    ransomware: r.ransomware === 1,
    vendor: r.vendor,
    products: jsonArr(r.products),
    source: SOURCE_BY_ID.get(r.primary_source)?.name ?? r.primary_source,
  }));
  return { items: sortDigestItems(items), total: rows.length ? Math.max(Number(rows[0].total) || 0, rows.length) : 0 };
}

// ---------------------------------------------------------------- rendering

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

function clip(s: string, max: number): string {
  const t = s.replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, max - 1)}…` : t;
}

/** Only absolute http(s) URLs are linked. */
export function safeHttpUrl(u: string | null | undefined): string | null {
  if (!u) return null;
  try {
    const p = new URL(u.trim());
    return p.protocol === "http:" || p.protocol === "https:" ? p.href : null;
  } catch {
    return null;
  }
}

function siteUrl(env: Pick<Env, "SITE_URL">): string {
  return (safeHttpUrl(env.SITE_URL?.trim() || DEFAULT_SITE_URL) ?? DEFAULT_SITE_URL).replace(/\/+$/, "");
}

const plural = (n: number) => `${n} critical ${n === 1 ? "vulnerability" : "vulnerabilities"}`;
const fmtWindow = (w: DigestWindow) => `${w.startIso.slice(0, 16).replace("T", " ")} to ${w.endIso.slice(0, 16).replace("T", " ")} UTC`;

function metaParts(it: DigestItem): string[] {
  const parts: string[] = [];
  if (it.cveIds.length) parts.push(it.cveIds.slice(0, 5).join(", ") + (it.cveIds.length > 5 ? ` +${it.cveIds.length - 5}` : ""));
  if (it.cvssScore != null) parts.push(`CVSS ${it.cvssScore.toFixed(1)}`);
  if (it.epss != null) parts.push(`EPSS ${(it.epss * 100).toFixed(1)}%`);
  return parts;
}

function whoParts(it: DigestItem): string[] {
  const who = [it.vendor, it.products.slice(0, 3).join(", ")].filter(Boolean).join(" / ");
  return [who, it.source ? `source: ${it.source}` : ""].filter(Boolean);
}

const FONT = "font-family:Arial,Helvetica,sans-serif;";
const badge = (text: string, bg: string) =>
  `<span style="display:inline-block;${FONT}font-size:11px;font-weight:bold;color:#ffffff;background:${bg};padding:2px 6px;border-radius:3px;margin-right:4px">${text}</span>`;

export interface DigestEmail {
  subject: string;
  html: string;
  text: string;
}

export function renderDigest(items: DigestItem[], total: number, w: DigestWindow, env: Pick<Env, "SITE_URL">): DigestEmail {
  const site = siteUrl(env);
  const allUrl = `${site}/?tier=critical`;
  const shown = items.slice(0, DIGEST_MAX_ITEMS);
  const more = Math.max(0, total - shown.length);
  const subject = `OnlyBugs: ${plural(total)} — ${w.date}`;
  const intro = `${plural(total)} entered OnlyBugs or became critical from ${fmtWindow(w)}.`;

  // ---- HTML (inline styles, table layout, every feed string escaped)
  const rows = shown.map((it) => {
    const title = escapeHtml(clip(it.title, MAX_TITLE));
    const href = safeHttpUrl(it.url);
    const head = href
      ? `<a href="${escapeHtml(href)}" style="color:#1d4ed8;font-weight:bold;text-decoration:none">${title}</a>`
      : `<strong>${title}</strong>`;
    const badges = (it.exploited ? badge("EXPLOITED", "#b91c1c") : "") + (it.ransomware ? badge("RANSOMWARE", "#6d28d9") : "");
    const meta = metaParts(it);
    const who = whoParts(it);
    return (
      `<tr><td style="padding:10px 12px;border-bottom:1px solid #e5e7eb;${FONT}font-size:14px;color:#111827">` +
      head +
      (badges ? `<div style="margin-top:4px">${badges}</div>` : "") +
      (meta.length ? `<div style="margin-top:4px;font-size:13px;color:#374151">${escapeHtml(meta.join(" | "))}</div>` : "") +
      (who.length ? `<div style="margin-top:2px;font-size:12px;color:#6b7280">${escapeHtml(clip(who.join(" | "), 300))}</div>` : "") +
      `</td></tr>`
    );
  });
  const allLink = `<a href="${escapeHtml(allUrl)}" style="color:#1d4ed8">`;
  const html =
    `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${escapeHtml(subject)}</title></head>` +
    `<body style="margin:0;padding:0;background:#f3f4f6">` +
    `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#f3f4f6"><tr><td align="center" style="padding:16px">` +
    `<table role="presentation" width="640" cellpadding="0" cellspacing="0" border="0" style="max-width:640px;width:100%;background:#ffffff;border:1px solid #e5e7eb">` +
    `<tr><td style="padding:16px 12px;background:#111827;${FONT}font-size:18px;font-weight:bold;color:#ffffff">OnlyBugs daily digest — ${escapeHtml(w.date)}</td></tr>` +
    `<tr><td style="padding:12px;${FONT}font-size:14px;color:#374151">${escapeHtml(intro)} Exploited items first, then by CVSS.</td></tr>` +
    rows.join("") +
    (more > 0 ? `<tr><td style="padding:12px;${FONT}font-size:14px;color:#111827">… and ${more} more. ${allLink}View all critical on OnlyBugs</a></td></tr>` : "") +
    `<tr><td style="padding:12px;${FONT}font-size:12px;color:#6b7280">${allLink}${escapeHtml(allUrl)}</a><br>Sent once a day by OnlyBugs.</td></tr>` +
    `</table></td></tr></table></body></html>`;

  // ---- Plain text
  const lines = [`OnlyBugs daily digest — ${w.date}`, intro, ""];
  shown.forEach((it, i) => {
    const flags = `${it.exploited ? "[EXPLOITED] " : ""}${it.ransomware ? "[RANSOMWARE] " : ""}`;
    lines.push(`${i + 1}. ${flags}${clip(it.title, MAX_TITLE)}`);
    const meta = metaParts(it);
    if (meta.length) lines.push(`   ${meta.join(" | ")}`);
    const who = whoParts(it);
    if (who.length) lines.push(`   ${clip(who.join(" | "), 300)}`);
    const href = safeHttpUrl(it.url);
    if (href) lines.push(`   ${href}`);
    lines.push("");
  });
  if (more > 0) lines.push(`… and ${more} more: ${allUrl}`);
  else lines.push(`All critical: ${allUrl}`);
  return { subject, html, text: lines.join("\n") };
}

// ---------------------------------------------------------------- config

const EMAIL_RE = /^[^\s@<>,;"'()]+@[^\s@<>,;"'()]+\.[^\s@<>,;"'()]+$/;

export function parseRecipients(v: string | undefined): string[] {
  const out: string[] = [];
  for (const raw of (v ?? "").split(",")) {
    const e = raw.trim();
    if (EMAIL_RE.test(e) && !out.includes(e)) out.push(e);
  }
  return out;
}

// ---------------------------------------------------------------- Resend

/** Display name for the From header: no angle brackets, quotes or line breaks (header injection). */
export function sanitizeFromName(name: string | undefined): string {
  return (name ?? "").replace(/[<>"\r\n]/g, "").replace(/\s+/g, " ").trim() || DEFAULT_FROM_NAME;
}

type SendOutcome =
  | { ok: true; id?: string }
  | { ok: false; definite: true; httpStatus: number; detail: string }
  | { ok: false; definite: false; reason: "timeout" | "network" | "http-5xx"; httpStatus?: number; detail?: string };

async function sendResend(apiKey: string, payload: unknown): Promise<SendOutcome> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), RESEND_TIMEOUT_MS);
  try {
    const res = await fetch(RESEND_URL, {
      method: "POST",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(payload),
      signal: ac.signal,
    });
    if (res.ok) {
      let id: string | undefined;
      try {
        const j = (await res.json()) as { id?: unknown };
        if (typeof j?.id === "string") id = j.id;
      } catch {
        /* accepted but body unreadable: still sent */
      }
      return { ok: true, id };
    }
    let detail = "";
    try {
      detail = (await res.text()).slice(0, 300).split(apiKey).join("[redacted]");
    } catch {
      /* body unreadable: status is enough */
    }
    // Only a 4xx is a definite rejection. A 5xx may come back after Resend already accepted the message.
    if (res.status >= 400 && res.status < 500) return { ok: false, definite: true, httpStatus: res.status, detail };
    return { ok: false, definite: false, reason: "http-5xx", httpStatus: res.status, detail };
  } catch {
    // Never surface the underlying error: it could carry request details.
    return { ok: false, definite: false, reason: ac.signal.aborted ? "timeout" : "network" };
  } finally {
    clearTimeout(timer);
  }
}

// ---------------------------------------------------------------- run

function log(level: "log" | "warn" | "error", data: Record<string, unknown>) {
  console[level](JSON.stringify(data));
}

async function setStatus(db: D1Database, key: string, v: Record<string, unknown>): Promise<void> {
  try {
    await db.prepare("UPDATE meta SET v = ?2 WHERE k = ?1").bind(key, JSON.stringify(v)).run();
  } catch (e) {
    // The claim row still exists, so nothing can re-send; only the recorded status is stale.
    log("error", { event: "digest.status_write_failed", key, status: v.status, error: (e as Error).message });
  }
}

/** Atomic claim: true only for the single invocation whose insert created the row. */
async function claim(db: D1Database, key: string, v: Record<string, unknown>): Promise<boolean> {
  const r = await db.prepare("INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO NOTHING").bind(key, JSON.stringify(v)).run();
  return (r.meta?.changes ?? 0) === 1;
}

export async function runDigest(env: Env, scheduled: number | Date = Date.now()): Promise<DigestResult> {
  const apiKey = env.RESEND_API_KEY?.trim();
  if (!apiKey) {
    log("log", { event: "digest.skip", reason: "RESEND_API_KEY not set" });
    return { status: "skipped-no-key" };
  }
  const to = parseRecipients(env.DIGEST_TO);
  const from = parseRecipients(env.DIGEST_FROM ?? DEFAULT_FROM)[0];
  if (!to.length || !from) {
    log("warn", { event: "digest.skip", reason: "DIGEST_TO / DIGEST_FROM missing or invalid" });
    return { status: "skipped-config" };
  }

  const w = digestWindow(scheduled);
  const key = digestKey(w.date);
  const db = env.DB;

  // Cheap early exit; the atomic claim below is what actually guarantees once per day.
  const prior = await db.prepare("SELECT v FROM meta WHERE k = ?1").bind(key).first<{ v: string }>();
  if (prior) {
    log("log", { event: "digest.already_done", key });
    return { status: "already-claimed", date: w.date };
  }

  const { items, total } = await loadDigestItems(db, w);
  const at = new Date().toISOString();

  if (!total) {
    if (!(await claim(db, key, { status: "empty", count: 0, at, window: [w.startIso, w.endIso] }))) {
      return { status: "already-claimed", date: w.date };
    }
    log("log", { event: "digest.empty", key });
    return { status: "empty", date: w.date, count: 0 };
  }

  if (!(await claim(db, key, { status: "sending", count: total, at, window: [w.startIso, w.endIso] }))) {
    log("log", { event: "digest.already_done", key });
    return { status: "already-claimed", date: w.date };
  }

  const email = renderDigest(items, total, w, env);
  const out = await sendResend(apiKey, {
    from: `${sanitizeFromName(env.DIGEST_FROM_NAME)} <${from}>`,
    to,
    subject: email.subject,
    html: email.html,
    text: email.text,
  });
  const done = new Date().toISOString();

  if (out.ok) {
    await setStatus(db, key, { status: "sent", count: total, ...(out.id ? { id: out.id } : {}), at: done });
    log("log", { event: "digest.sent", key, count: total, recipients: to.length });
    return { status: "sent", date: w.date, count: total };
  }
  if (out.definite) {
    // Resend rejected the request (4xx), so nothing was sent. The claim is kept on purpose so that no automatic
    // re-send can ever happen; the day is skipped (see README "Daily email digest").
    await setStatus(db, key, { status: "failed", count: total, http: out.httpStatus, at: done });
    log("error", { event: "digest.failed", key, count: total, httpStatus: out.httpStatus, detail: out.detail });
    return { status: "failed", date: w.date, count: total, httpStatus: out.httpStatus };
  }
  await setStatus(db, key, { status: "failed-unknown", count: total, reason: out.reason, ...(out.httpStatus ? { http: out.httpStatus } : {}), at: done });
  log("error", {
    event: "digest.failed_unknown",
    key,
    count: total,
    reason: out.reason,
    httpStatus: out.httpStatus,
    detail: out.detail,
    note: "email may or may not have been delivered; not retried",
  });
  return { status: "failed-unknown", date: w.date, count: total, httpStatus: out.httpStatus };
}
