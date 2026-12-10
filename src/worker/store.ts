// D1 persistence for the ingestion Worker. All SQL is parameterized.
// D1 limits to keep in mind: max 100 bound parameters per statement, and a
// limited number of queries per invocation on the free plan -> we group
// statements into db.batch() calls.

import type { ClassifiedItem } from "../shared/classify";
import { ITEM_COLUMNS, itemParams, itemTags, rowToItem, type ItemRow } from "../shared/rows";
import type { SourceDef } from "../shared/types";
import type { SourceState } from "./adapters/types";

const IN_CHUNK = 90;
const BATCH_CHUNK = 100;

/**
 * Pack statement groups into chunks of at most `max` statements without ever splitting a
 * group (an item upsert and its tag rewrite must commit together: each db.batch() is atomic).
 * A group larger than `max` becomes its own chunk.
 */
export function chunkGroups<T>(groups: T[][], max = BATCH_CHUNK): T[][] {
  const chunks: T[][] = [];
  let cur: T[] = [];
  for (const g of groups) {
    if (!g.length) continue;
    if (cur.length && cur.length + g.length > max) {
      chunks.push(cur);
      cur = [];
    }
    cur.push(...g);
  }
  if (cur.length) chunks.push(cur);
  return chunks;
}

/** A statement group attributed to an owner (source id). */
export interface TaggedGroup {
  tag: string;
  stmts: D1PreparedStatement[];
}

/** Like chunkGroups, but keeps the groups (and their tags) of each chunk. */
export function chunkTagged(groups: TaggedGroup[], max = BATCH_CHUNK): TaggedGroup[][] {
  const chunks: TaggedGroup[][] = [];
  let cur: TaggedGroup[] = [];
  let size = 0;
  for (const g of groups) {
    if (!g.stmts.length) continue;
    if (cur.length && size + g.stmts.length > max) {
      chunks.push(cur);
      cur = [];
      size = 0;
    }
    cur.push(g);
    size += g.stmts.length;
  }
  if (cur.length) chunks.push(cur);
  return chunks;
}

/**
 * Run tagged groups chunk by chunk. A failing chunk does not stop the others; the result
 * lists exactly the groups that did NOT commit (each db.batch() is atomic), so callers retry
 * only those and never re-apply already committed statements (e.g. a source's total_items += n).
 */
export async function runTaggedGroups(
  db: D1Database,
  groups: TaggedGroup[],
  max = BATCH_CHUNK,
): Promise<{ calls: number; failed: TaggedGroup[]; errors: string[] }> {
  const failed: TaggedGroup[] = [];
  const errors: string[] = [];
  let calls = 0;
  for (const chunk of chunkTagged(groups, max)) {
    calls++;
    try {
      await db.batch(chunk.flatMap((g) => g.stmts));
    } catch (e) {
      failed.push(...chunk);
      errors.push((e as Error).message);
    }
  }
  return { calls, failed, errors };
}

/** Run statements (single statements or atomic groups) in as few db.batch() calls as possible. */
export async function runBatches(db: D1Database, items: (D1PreparedStatement | D1PreparedStatement[])[]): Promise<number> {
  const groups = items.map((x) => (Array.isArray(x) ? x : [x]));
  let calls = 0;
  for (const chunk of chunkGroups(groups)) {
    await db.batch(chunk);
    calls++;
  }
  return calls;
}

// ---------------------------------------------------------------- meta

export async function getMeta(db: D1Database, keys: string[]): Promise<Record<string, string>> {
  if (!keys.length) return {};
  const ph = keys.map(() => "?").join(",");
  const { results } = await db.prepare(`SELECT k, v FROM meta WHERE k IN (${ph})`).bind(...keys).all<{ k: string; v: string }>();
  return Object.fromEntries(results.map((r) => [r.k, r.v]));
}

export function setMetaStmt(db: D1Database, k: string, v: string): D1PreparedStatement {
  return db.prepare("INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v").bind(k, v);
}

// ---------------------------------------------------------------- sources

export function sourcesConfigHash(defs: SourceDef[]): string {
  const s = JSON.stringify(defs.map((d) => [d.id, d.name, d.kind, d.group, d.url, d.intervalMin, d.enabled !== false]));
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (Math.imul(31, h) + s.charCodeAt(i)) | 0;
  return `${defs.length}:${h >>> 0}`;
}

/** Upsert source definitions into the `sources` table (only when the config changed). */
export function syncSourcesStmts(db: D1Database, defs: SourceDef[]): D1PreparedStatement[] {
  const stmts = defs.map((d) =>
    db
      .prepare(
        `INSERT INTO sources (id, name, kind, grp, url, enabled, interval_min) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
           name = excluded.name, kind = excluded.kind, grp = excluded.grp, enabled = excluded.enabled,
           interval_min = excluded.interval_min,
           etag = CASE WHEN sources.url = excluded.url THEN sources.etag ELSE NULL END,
           last_modified = CASE WHEN sources.url = excluded.url THEN sources.last_modified ELSE NULL END,
           content_hash = CASE WHEN sources.url = excluded.url THEN sources.content_hash ELSE NULL END,
           url = excluded.url`,
      )
      .bind(d.id, d.name, d.kind, d.group, d.url, d.enabled === false ? 0 : 1, d.intervalMin),
  );
  // Disable rows that are no longer configured (keeps their history for the health page).
  const ids = defs.map((d) => d.id);
  stmts.push(db.prepare(`UPDATE sources SET enabled = 0 WHERE id NOT IN (SELECT value FROM json_each(?1))`).bind(JSON.stringify(ids)));
  return stmts;
}

export async function loadDueSources(db: D1Database, nowIso: string, limit: number, force: boolean): Promise<SourceState[]> {
  const sql = force
    ? `SELECT * FROM sources WHERE enabled = 1 AND kind != 'epss' ORDER BY next_run_at IS NOT NULL, next_run_at LIMIT ?1`
    : `SELECT * FROM sources WHERE enabled = 1 AND kind != 'epss' AND (next_run_at IS NULL OR next_run_at <= ?2)
       ORDER BY next_run_at IS NOT NULL, next_run_at LIMIT ?1`;
  const stmt = force ? db.prepare(sql).bind(limit) : db.prepare(sql).bind(limit, nowIso);
  const { results } = await stmt.all<SourceState>();
  return results;
}

export interface SourceRunOutcome {
  id: string;
  ok: boolean;
  status: number;
  items: number;
  bytes: number;
  durationMs: number;
  error?: string;
  note?: string;
  etag?: string | null;
  lastModified?: string | null;
  contentHash?: string | null;
  cursor?: string | null;
  /** Reset etag / last_modified / content_hash (next fetch must be unconditional). */
  clearValidators?: boolean;
  nextRunAt: string;
}

export function sourceOutcomeStmt(db: D1Database, o: SourceRunOutcome, nowIso: string): D1PreparedStatement {
  if (o.ok) {
    return db
      .prepare(
        `UPDATE sources SET
           etag = CASE WHEN ?13 = 1 THEN NULL ELSE COALESCE(?2, etag) END,
           last_modified = CASE WHEN ?13 = 1 THEN NULL ELSE COALESCE(?3, last_modified) END,
           content_hash = CASE WHEN ?13 = 1 THEN NULL ELSE COALESCE(?4, content_hash) END,
           cursor = COALESCE(?5, cursor),
           next_run_at = ?6, last_run_at = ?7, last_success_at = ?7, last_status = ?8,
           last_item_count = ?9, last_bytes = ?10, last_duration_ms = ?11, last_note = ?12,
           total_items = total_items + ?9, consecutive_failures = 0
         WHERE id = ?1`,
      )
      .bind(o.id, o.etag ?? null, o.lastModified ?? null, o.contentHash ?? null, o.cursor ?? null, o.nextRunAt, nowIso, o.status, o.items, o.bytes, o.durationMs, o.note ?? null, o.clearValidators ? 1 : 0);
  }
  return db
    .prepare(
      `UPDATE sources SET next_run_at = ?2, last_run_at = ?3, last_error = ?4, last_error_at = ?3, last_status = ?5,
         last_duration_ms = ?6, last_item_count = 0, consecutive_failures = consecutive_failures + 1
       WHERE id = ?1`,
    )
    .bind(o.id, o.nextRunAt, nowIso, (o.error ?? "error").slice(0, 500), o.status, o.durationMs);
}

// ---------------------------------------------------------------- items

export async function loadExisting(db: D1Database, uids: string[]): Promise<Map<string, { id: number; item: ClassifiedItem }>> {
  const out = new Map<string, { id: number; item: ClassifiedItem }>();
  if (!uids.length) return out;
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < uids.length; i += IN_CHUNK) {
    const chunk = uids.slice(i, i + IN_CHUNK);
    // json_each keeps it to a single bound parameter regardless of chunk size.
    stmts.push(db.prepare(`SELECT * FROM items WHERE uid IN (SELECT value FROM json_each(?1))`).bind(JSON.stringify(chunk)));
  }
  const results = await db.batch<ItemRow>(stmts);
  for (const r of results) for (const row of r.results ?? []) out.set(row.uid, { id: row.id, item: rowToItem(row) });
  return out;
}

const UPSERT_SQL = (() => {
  const cols = [...ITEM_COLUMNS, "first_seen_at", "last_seen_at", "critical_at"];
  const ph = ITEM_COLUMNS.map((_, i) => `?${i + 1}`);
  const nowPh = `?${ITEM_COLUMNS.length + 1}`;
  const tierPh = `?${ITEM_COLUMNS.indexOf("tier") + 1}`;
  // critical_at (migration 0003, used by the daily digest): the first time the item was critical in
  // OnlyBugs. Set on insert when the item arrives as critical, or on the update that escalates it;
  // never overwritten afterwards, so every item lands in exactly one digest window. A row that is already
  // critical with critical_at NULL (written by a pre-0003 Worker during the deploy gap) keeps the date the
  // digest query already gave it (first_seen_at), so it is not moved into a later window and re-sent.
  const updates = ITEM_COLUMNS.filter((c) => c !== "uid")
    .map((c) => `${c} = excluded.${c}`)
    .concat(["last_seen_at = excluded.last_seen_at", "critical_at = COALESCE(items.critical_at, CASE WHEN items.tier = 'critical' THEN items.first_seen_at END, excluded.critical_at)"]);
  return `INSERT INTO items (${cols.join(", ")})
          VALUES (${ph.join(", ")}, ${nowPh}, ${nowPh}, CASE WHEN ${tierPh} = 'critical' THEN ${nowPh} END)
          ON CONFLICT(uid) DO UPDATE SET ${updates.join(", ")}`;
})();

export function upsertStmts(db: D1Database, it: ClassifiedItem, existed: boolean, nowIso: string): D1PreparedStatement[] {
  const stmts = [db.prepare(UPSERT_SQL).bind(...itemParams(it), nowIso)];
  if (existed) stmts.push(db.prepare(`DELETE FROM item_tags WHERE item_id = (SELECT id FROM items WHERE uid = ?1)`).bind(it.uid));
  stmts.push(
    db
      .prepare(
        `INSERT OR IGNORE INTO item_tags (item_id, k, v)
         SELECT i.id, json_extract(j.value, '$[0]'), json_extract(j.value, '$[1]')
         FROM items i, json_each(?2) j WHERE i.uid = ?1`,
      )
      .bind(it.uid, JSON.stringify(itemTags(it))),
  );
  return stmts;
}

/** Prune old low-value items. KEV / exploited items are kept forever. */
export function pruneStmts(db: D1Database, cutoffIso: string): D1PreparedStatement[] {
  const victims = `SELECT id FROM items
           WHERE published_at < ?1 AND tier_rank <= 2 AND exploited = 0 AND kev_date_added IS NULL
           ORDER BY published_at LIMIT 2000`;
  // Tags first (explicit, so pruning does not depend on FK cascade being enabled), then items.
  return [
    db.prepare(`DELETE FROM item_tags WHERE item_id IN (${victims})`).bind(cutoffIso),
    db.prepare(`DELETE FROM items WHERE id IN (${victims})`).bind(cutoffIso),
  ];
}
