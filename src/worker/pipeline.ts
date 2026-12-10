// Ingestion pipeline: pick due sources -> fetch (conditional) -> normalize ->
// classify -> in-run dedupe -> merge with existing rows -> batched upsert ->
// notify hook -> EPSS enrichment -> retention prune.
//
// Designed for the Workers free plan: one cron invocation processes at most
// BATCH_SIZE sources (each = 1 subrequest), issues a handful of D1 batch calls
// and keeps parsing cheap. Failures of one source never break the run.

import { computeFacets, statsStatement } from "../shared/facets";
import { parseFilters } from "../shared/query";
import { classify, isSameItem, mergeItems, type ClassifiedItem } from "../shared/classify";
import { SOURCES, SOURCE_BY_ID } from "../shared/sources";
import type { SourceDef } from "../shared/types";
import { ghsaAdapter } from "./adapters/ghsa";
import { kevAdapter } from "./adapters/kev";
import { ransomwareLiveAdapter, redhatAdapter } from "./adapters/misc";
import { nvdAdapter } from "./adapters/nvd";
import { rssAdapter } from "./adapters/rss";
import type { Adapter, AdapterResult, SourceState } from "./adapters/types";
import { intEnv, type Env } from "./env";
import { conditionalFetch, HttpError } from "./fetcher";
import { isNotifiable, notify } from "./notify";
import {
  getMeta,
  loadDueSources,
  loadExisting,
  pruneStmts,
  runBatches,
  runTaggedGroups,
  type TaggedGroup,
  setMetaStmt,
  sourceOutcomeStmt,
  sourcesConfigHash,
  syncSourcesStmts,
  upsertStmts,
  type SourceRunOutcome,
} from "./store";

const ADAPTERS: Record<string, Adapter | undefined> = {
  rss: rssAdapter,
  kev: kevAdapter,
  nvd: nvdAdapter,
  ghsa: ghsaAdapter,
  redhat: redhatAdapter,
  ransomware_live: ransomwareLiveAdapter,
};

export interface RunSummary {
  startedAt: string;
  sources: { id: string; ok: boolean; status: number; items: number; bytes: number; ms: number; note?: string; error?: string }[];
  raw: number;
  classified: number;
  written: number;
  unchanged: number;
  created: number;
  epss?: { requested: number; updated: number; error?: string };
  pruned?: boolean;
  deferred?: number;
  skippedUpdateOnly?: number;
  aggregated?: boolean;
  d1Calls: number;
  ms: number;
}

const csv = (s: string | undefined) =>
  new Set(
    (s ?? "")
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean),
  );

function backoffMinutes(def: SourceDef, failures: number): number {
  // interval * 2^failures, capped at 24 h
  return Math.min(def.intervalMin * 2 ** Math.min(failures, 6), 24 * 60);
}

export async function runIngestion(env: Env, now = new Date()): Promise<RunSummary> {
  const t0 = Date.now();
  const nowIso = now.toISOString();
  const db = env.DB;
  const batchSize = intEnv(env.BATCH_SIZE, 8, 1, 40);
  const maxItems = intEnv(env.MAX_ITEMS_PER_RUN, 150, 10, 2000);
  const summary: RunSummary = { startedAt: nowIso, sources: [], raw: 0, classified: 0, written: 0, unchanged: 0, created: 0, d1Calls: 0, ms: 0 };

  // 1. Sync the source registry into D1 when the config changed.
  const meta = await getMeta(db, ["sources_hash", "last_prune_at", "last_aggregate_at"]);
  summary.d1Calls++;
  const hash = sourcesConfigHash(SOURCES);
  if (meta.sources_hash !== hash) {
    summary.d1Calls += await runBatches(db, [...syncSourcesStmts(db, SOURCES), setMetaStmt(db, "sources_hash", hash)]);
  }

  // 2. Pick due sources.
  const only = csv(env.ONLY_SOURCES);
  const disabled = csv(env.DISABLE_SOURCES);
  const candidates = await loadDueSources(db, nowIso, batchSize * 3, env.FORCE_ALL_DUE === "1");
  summary.d1Calls++;
  const due = candidates
    .filter((s) => SOURCE_BY_ID.has(s.id) && !disabled.has(s.id) && (!only.size || only.has(s.id)))
    .slice(0, batchSize);

  // 3. Fetch + normalize sequentially under a CPU proxy budget. Workers cannot measure CPU time
  // (timers only advance on I/O), so bytes parsed and items classified stand in for it. Sources
  // that do not fit are deferred untouched to the next invocation (not counted as failures), so
  // a run never blows the free-plan CPU limit and loses all its progress.
  const byteBudget = intEnv(env.PARSE_BUDGET_BYTES, 600_000, 50_000);
  const itemBudget = intEnv(env.ITEM_BUDGET, 60, 10);
  const firstRunMax = intEnv(env.FIRST_RUN_MAX_ITEMS, 20, 1);
  const outcomes: SourceRunOutcome[] = [];
  const classified: ClassifiedItem[] = [];
  type Res = { def: SourceDef; state: SourceState; ms: number; r?: AdapterResult; err?: Error };
  const results: Res[] = [];
  let bytesUsed = 0;
  let itemsUsed = 0;
  for (const state of due) {
    const def = SOURCE_BY_ID.get(state.id)!;
    if (results.length > 0 && (bytesUsed >= byteBudget || itemsUsed >= itemBudget)) {
      summary.deferred = (summary.deferred ?? 0) + 1;
      continue;
    }
    const adapter = ADAPTERS[def.kind];
    // Bootstrap: a feed's first run only takes its newest entries (history is not worth the CPU).
    // Paging sources (KEV/NVD) bring their own cursors and page through backlog over several runs.
    const paging = def.kind === "kev" || def.kind === "nvd";
    const bootstrap = !state.cursor && !paging;
    const remaining = Math.max(10, itemBudget - itemsUsed);
    const limit = Math.min(maxItems, remaining, bootstrap ? firstRunMax : maxItems);
    const s0 = Date.now();
    try {
      if (!adapter) throw new Error(`no adapter for kind ${def.kind}`);
      const r = await adapter({ src: def, env, state, now, limit, bootstrap });
      bytesUsed += r.unchanged || r.notModified ? Math.min(r.bytes, 20_000) : r.bytes;
      itemsUsed += r.items.length;
      results.push({ def, state, r, ms: Date.now() - s0 });
    } catch (e) {
      results.push({ def, state, err: e as Error, ms: Date.now() - s0 });
    }
  }

  const failNext = (def: SourceDef, state: SourceState) =>
    new Date(now.getTime() + backoffMinutes(def, (state.consecutive_failures ?? 0) + 1) * 60_000).toISOString();

  /** uid -> source that first produced it in this run (for per-source write groups). */
  const ownerOf = new Map<string, string>();
  /** uids that only update-only results produced (NVD modified window). */
  const updateOnly = new Set<string>();
  const createdBy = new Set<string>();
  for (const res of results) {
    const { def, state, ms } = res;
    if (res.err) {
      const err = res.err;
      const status = err instanceof HttpError ? err.status : 0;
      outcomes.push({
        id: def.id,
        ok: false,
        status,
        items: 0,
        bytes: 0,
        durationMs: ms,
        error: `${err.name === "TimeoutError" ? "timeout" : err.message}`.slice(0, 500),
        nextRunAt: failNext(def, state),
      });
      summary.sources.push({ id: def.id, ok: false, status, items: 0, bytes: 0, ms, error: err.message.slice(0, 200) });
      continue;
    }
    const r = res.r!;
    let count = 0;
    for (const raw of r.items) {
      try {
        const it = classify(raw, def);
        classified.push(it);
        if (!ownerOf.has(it.uid)) ownerOf.set(it.uid, def.id);
        if (r.updateOnly) updateOnly.add(it.uid);
        else createdBy.add(it.uid);
        count++;
      } catch (e) {
        console.warn(`classify failed for ${def.id}: ${(e as Error).message}`);
      }
    }
    summary.raw += r.items.length;
    const nextMin = r.again ? 1 : def.intervalMin;
    outcomes.push({
      id: def.id,
      ok: true,
      status: r.status,
      items: count,
      bytes: r.bytes,
      durationMs: ms,
      note: r.notModified ? "304 not modified" : r.unchanged ? "unchanged payload" : r.note,
      etag: r.etag,
      lastModified: r.lastModified,
      contentHash: r.contentHash,
      cursor: r.cursor,
      clearValidators: r.clearValidators,
      nextRunAt: new Date(now.getTime() + nextMin * 60_000).toISOString(),
    });
    summary.sources.push({ id: def.id, ok: true, status: r.status, items: count, bytes: r.bytes, ms, note: r.note });
  }

  // 4. In-run dedupe (same CVE from several sources in this batch).
  const byUid = new Map<string, ClassifiedItem>();
  for (const it of classified) {
    const prev = byUid.get(it.uid);
    byUid.set(it.uid, prev ? mergeItems(prev, it) : it);
  }
  const incoming = [...byUid.values()];
  summary.classified = incoming.length;

  // 5. Merge with existing rows, skip unchanged, upsert. Statements are grouped per item (upsert +
  // tag rewrite stay in one D1 batch) and per owning source (so one bad source cannot fail the others).
  const created: ClassifiedItem[] = [];
  const escalated: ClassifiedItem[] = [];
  const groupsBySource = new Map<string, D1PreparedStatement[][]>();
  if (incoming.length) {
    const existing = await loadExisting(
      db,
      incoming.map((i) => i.uid),
    );
    summary.d1Calls++;
    for (const it of incoming) {
      const ex = existing.get(it.uid);
      if (!ex && updateOnly.has(it.uid) && !createdBy.has(it.uid)) {
        summary.skippedUpdateOnly = (summary.skippedUpdateOnly ?? 0) + 1;
        continue;
      }
      const merged = ex ? mergeItems(ex.item, it) : it;
      if (ex && isSameItem(ex.item, merged)) {
        summary.unchanged++;
        continue;
      }
      if (!ex) {
        created.push(merged);
        summary.created++;
      } else if ((merged.exploited && !ex.item.exploited) || (merged.tier === "critical" && ex.item.tier !== "critical")) {
        escalated.push(merged);
      }
      const owner = ownerOf.get(it.uid) ?? "_";
      const list = groupsBySource.get(owner) ?? [];
      list.push(upsertStmts(db, merged, !!ex, nowIso));
      groupsBySource.set(owner, list);
      summary.written++;
    }
  }
  // Source state updates go in the same batches as that source's items (outcome last).
  const outcomeById = new Map(outcomes.map((o) => [o.id, o]));
  const tagged: TaggedGroup[] = [];
  for (const o of outcomes) {
    for (const g of groupsBySource.get(o.id) ?? []) tagged.push({ tag: o.id, stmts: g });
    tagged.push({ tag: o.id, stmts: [sourceOutcomeStmt(db, o, nowIso)] });
  }
  for (const [owner, groups] of groupsBySource) if (!outcomeById.has(owner)) for (const g of groups) tagged.push({ tag: owner, stmts: g });
  summary.d1Calls += await writeWithRetry(db, tagged, (tag, err) => {
    // Still failing after a per-source retry: record the failure with backoff. The failure
    // statement does not touch total_items, so nothing is double counted if this source's
    // success outcome happened to commit in an earlier chunk.
    const o = outcomeById.get(tag);
    const st = due.find((s) => s.id === tag);
    const def = SOURCE_BY_ID.get(tag);
    if (!o || !def) return null;
    return sourceOutcomeStmt(db, { ...o, ok: false, error: `db: ${err}`, nextRunAt: st ? failNext(def, st) : o.nextRunAt }, nowIso);
  });

  // 6. Notification hook (no-op in v1, never fatal).
  try {
    await notify(env, { created: created.filter(isNotifiable), escalated });
  } catch (e) {
    console.warn(`notify failed: ${(e as Error).message}`);
  }

  // 7. EPSS enrichment (1 subrequest).
  try {
    summary.epss = await enrichEpss(env, now);
    summary.d1Calls += summary.epss.requested ? 3 : 1;
  } catch (e) {
    summary.epss = { requested: 0, updated: 0, error: (e as Error).message };
  }

  // 8. Retention (once a day).
  const lastPrune = meta.last_prune_at ? Date.parse(meta.last_prune_at) : 0;
  if (now.getTime() - lastPrune > 23 * 3600_000) {
    const days = intEnv(env.RETENTION_DAYS, 120, 7, 3650);
    const cutoff = new Date(now.getTime() - days * 86400_000).toISOString();
    summary.d1Calls += await runBatches(db, [...pruneStmts(db, cutoff), setMetaStmt(db, "last_prune_at", nowIso)]);
    summary.pruned = true;
  }

  // 9. Precompute the unfiltered facets + header stats (hourly) so the landing page reads one meta row.
  const lastAgg = meta.last_aggregate_at ? Date.parse(meta.last_aggregate_at) : 0;
  if (now.getTime() - lastAgg > intEnv(env.AGGREGATE_EVERY_MIN, 60, 5) * 60_000) {
    try {
      const facets = await computeFacets(db, parseFilters(new URLSearchParams()));
      const stats = await statsStatement(db, now.getTime()).first<Record<string, unknown>>();
      summary.d1Calls += 2;
      summary.d1Calls += await runBatches(db, [
        setMetaStmt(db, "facets_all", JSON.stringify({ ...facets, computedAt: nowIso })),
        setMetaStmt(db, "stats", JSON.stringify({ ...(stats ?? {}), computedAt: nowIso })),
        setMetaStmt(db, "last_aggregate_at", nowIso),
      ]);
      summary.aggregated = true;
    } catch (e) {
      console.warn(`aggregate failed: ${(e as Error).message}`);
    }
  }

  summary.ms = Date.now() - t0;
  console.log(JSON.stringify({ event: "ingest.run", ...summary }));
  return summary;
}

// ---------------------------------------------------------------- EPSS

interface EpssResp {
  data?: { cve: string; epss: string; percentile: string; date?: string }[];
}

export async function enrichEpss(env: Env, now: Date): Promise<{ requested: number; updated: number; error?: string }> {
  const db = env.DB;
  const def = SOURCE_BY_ID.get("first-epss")!;
  const nowIso = now.toISOString();
  const state = await db.prepare(`SELECT next_run_at, consecutive_failures FROM sources WHERE id = 'first-epss'`).first<{ next_run_at: string | null; consecutive_failures: number }>();
  if (state?.next_run_at && state.next_run_at > nowIso && env.FORCE_ALL_DUE !== "1") return { requested: 0, updated: 0 };
  const n = intEnv(env.EPSS_BATCH, 100, 1, 100);
  const s0 = Date.now();
  try {
    // Candidate selection is inside the try: any DB error (e.g. migration 0002 missing) is
    // recorded on the first-epss source with backoff instead of escaping unrecorded.
    const cves = await selectEpssCandidates(db, now, n);
    if (!cves.length) return { requested: 0, updated: 0 };
    const res = await conditionalFetch(`${def.url}?cve=${cves.join(",")}&limit=${cves.length}`, { maxBytes: 0, accept: "application/json" });
    const data = (JSON.parse(res.text) as EpssResp).data ?? [];
    const got = new Map(data.map((d) => [d.cve.toUpperCase(), d]));
    const stmts: D1PreparedStatement[] = cves.map((cve) => {
      const d = got.get(cve);
      return d
        ? db.prepare(`UPDATE items SET epss = ?2, epss_percentile = ?3, epss_updated_at = ?4 WHERE uid = ?1`).bind(cve, Number(d.epss), Number(d.percentile), nowIso)
        : db.prepare(`UPDATE items SET epss_updated_at = ?2 WHERE uid = ?1`).bind(cve, nowIso);
    });
    stmts.push(
      sourceOutcomeStmt(
        db,
        {
          id: def.id,
          ok: true,
          status: res.status,
          items: got.size,
          bytes: res.bytes,
          durationMs: Date.now() - s0,
          note: `${got.size}/${cves.length} CVEs scored`,
          nextRunAt: new Date(now.getTime() + (cves.length >= n ? 1 : def.intervalMin) * 60_000).toISOString(),
        },
        nowIso,
      ),
    );
    await runBatches(db, stmts);
    return { requested: cves.length, updated: got.size };
  } catch (e) {
    const failures = (state?.consecutive_failures ?? 0) + 1;
    await sourceOutcomeStmt(
      db,
      {
        id: def.id,
        ok: false,
        status: e instanceof HttpError ? e.status : 0,
        items: 0,
        bytes: 0,
        durationMs: Date.now() - s0,
        error: (e as Error).message,
        nextRunAt: new Date(now.getTime() + backoffMinutes(def, failures) * 60_000).toISOString(),
      },
      nowIso,
    ).run();
    throw e;
  }
}

/**
 * Three bounded index-range reads (partial indexes from migration 0002), most urgent first:
 * never scored (newest first), scored-empty retries after 1 day, stale scores after 3 days.
 * Each reads at most n rows; no full scan or temp sort. If the partial indexes are missing
 * (migration 0002 not applied) the queries are retried without INDEXED BY, so EPSS keeps
 * working (less efficiently) and the run log says why.
 */
export async function selectEpssCandidates(db: D1Database, now: Date, n: number): Promise<string[]> {
  let res: D1Result<{ uid: string }>[];
  try {
    res = await db.batch<{ uid: string }>(epssCandidateStmts(db, now, n, true));
  } catch (e) {
    if (!/no such index/i.test((e as Error).message)) throw e;
    console.warn("EPSS partial indexes missing (apply migrations/0002_perf.sql); falling back to unhinted queries");
    res = await db.batch<{ uid: string }>(epssCandidateStmts(db, now, n, false));
  }
  return [...new Set(res.flatMap((r) => (r.results ?? []).map((x) => x.uid)))].slice(0, n);
}

/** EPSS candidate queries; each uses its own partial index (see migrations/0002_perf.sql). */
export function epssCandidateStmts(db: D1Database, now: Date, n: number, indexed = true): D1PreparedStatement[] {
  const day = 86400_000;
  const hint = (name: string) => (indexed ? `INDEXED BY ${name}` : "");
  return [
    db
      .prepare(
        `SELECT uid FROM items ${hint("idx_items_epss_new")}
         WHERE epss_updated_at IS NULL AND uid >= 'CVE-' AND uid < 'CVE.'
         ORDER BY published_at DESC LIMIT ?1`,
      )
      .bind(n),
    db
      .prepare(
        `SELECT uid FROM items ${hint("idx_items_epss_retry")}
         WHERE epss IS NULL AND uid >= 'CVE-' AND uid < 'CVE.' AND epss_updated_at < ?1
         ORDER BY epss_updated_at LIMIT ?2`,
      )
      .bind(new Date(now.getTime() - day).toISOString(), n),
    db
      .prepare(
        `SELECT uid FROM items ${hint("idx_items_epss_stale")}
         WHERE uid >= 'CVE-' AND uid < 'CVE.' AND epss_updated_at < ?1
         ORDER BY epss_updated_at LIMIT ?2`,
      )
      .bind(new Date(now.getTime() - 3 * day).toISOString(), n),
  ];
}

/**
 * Write tagged statement groups. Chunks that fail are retried once per tag (source), using
 * only the groups that did not commit; tags still failing get `onFail`'s statement written.
 * Returns the number of db.batch() calls made.
 */
export async function writeWithRetry(
  db: D1Database,
  groups: TaggedGroup[],
  onFail: (tag: string, error: string) => D1PreparedStatement | null,
): Promise<number> {
  const first = await runTaggedGroups(db, groups);
  let calls = first.calls;
  if (!first.failed.length) return calls;
  console.error(`batched upsert failed (${first.failed.length} groups), retrying per source: ${first.errors[0]}`);
  const byTag = new Map<string, TaggedGroup[]>();
  for (const g of first.failed) byTag.set(g.tag, [...(byTag.get(g.tag) ?? []), g]);
  for (const [tag, list] of byTag) {
    const retry = await runTaggedGroups(db, list);
    calls += retry.calls;
    if (retry.failed.length) {
      const stmt = onFail(tag, retry.errors[0] ?? "error");
      if (stmt) {
        try {
          await db.batch([stmt]);
          calls++;
        } catch {
          /* nothing more we can do; next run retries */
        }
      }
    }
  }
  return calls;
}
