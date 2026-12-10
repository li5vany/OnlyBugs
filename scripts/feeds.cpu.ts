// CPU benchmark: `npm run bench:cpu`
// Downloads every configured source once, then replays the bodies through the
// real adapters + classifier with the network stubbed out, measuring the CPU
// time spent per source. Workers bill CPU (not wall) time, so this approximates
// the per-invocation budget used by a batch (V8 in Node ~ V8 in workerd).
import { it } from "vitest";
import { classify } from "../src/shared/classify";
import { SOURCES } from "../src/shared/sources";
import { ghsaAdapter } from "../src/worker/adapters/ghsa";
import { kevAdapter } from "../src/worker/adapters/kev";
import { ransomwareLiveAdapter, redhatAdapter } from "../src/worker/adapters/misc";
import { nvdAdapter } from "../src/worker/adapters/nvd";
import { rssAdapter } from "../src/worker/adapters/rss";
import type { Adapter, SourceState } from "../src/worker/adapters/types";
import type { Env } from "../src/worker/env";

const ADAPTERS: Record<string, Adapter> = { rss: rssAdapter, kev: kevAdapter, nvd: nvdAdapter, ghsa: ghsaAdapter, redhat: redhatAdapter, ransomware_live: ransomwareLiveAdapter };

const emptyState = (id: string): SourceState => ({
  id,
  etag: null,
  last_modified: null,
  content_hash: null,
  cursor: null,
  next_run_at: null,
  last_run_at: null,
  last_success_at: null,
  consecutive_failures: 0,
  total_items: 0,
  enabled: 1,
});

it("measures CPU per source", async () => {
  const realFetch = globalThis.fetch;
  const env = { NVD_RESULTS_PER_PAGE: "25", KEV_MAX_BYTES: "150000" } as unknown as Env;
  const rows: { id: string; items: number; bytes: number; cpuMs: number; steadyItems?: number; steadyMs?: number; err?: string }[] = [];
  for (const src of SOURCES) {
    const adapter = ADAPTERS[src.kind];
    if (!adapter) continue;
    // 1) record
    const bodies = new Map<string, { status: number; body: ArrayBuffer; headers: [string, string][] }>();
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await realFetch(input, init);
      const body = await res.arrayBuffer();
      bodies.set(String(input), { status: res.status, body, headers: [...res.headers.entries()] });
      return new Response(body, { status: res.status, headers: res.headers });
    }) as typeof fetch;
    const ctx = { src, env, state: emptyState(src.id), now: new Date(), limit: src.kind === "kev" || src.kind === "nvd" ? 60 : 20 }; // same page sizes the pipeline uses on a first run
    try {
      await adapter(ctx);
    } catch (e) {
      rows.push({ id: src.id, items: 0, bytes: 0, cpuMs: 0, err: (e as Error).message.slice(0, 60) });
      continue;
    }
    // 2) replay with network stubbed; measure CPU of read + parse + classify
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      // URL may differ by page size (limit) between runs; fall back to the recorded body.
      const b = bodies.get(String(input)) ?? [...bodies.values()][0];
      // Stream in 64 KB chunks like a real network body, so capped reads stop early.
      const buf = new Uint8Array(b.body);
      let off = 0;
      const stream = new ReadableStream<Uint8Array>({
        pull(ctrl) {
          if (off >= buf.length) return ctrl.close();
          ctrl.enqueue(buf.slice(off, off + 65536));
          off += 65536;
        },
      });
      return new Response(stream, { status: b.status, headers: b.headers });
    }) as typeof fetch;
    const measure = async (state: SourceState, limit: number) => {
      let best = Infinity;
      let items = 0;
      let bytes = 0;
      for (let i = 0; i < 5; i++) {
        // Network is stubbed and JS is single-threaded, so wall time here ~= CPU time.
        const t0 = performance.now();
        const r = await adapter({ ...ctx, state: { ...state }, limit });
        const out = r.items.map((x) => classify(x, src));
        best = Math.min(best, performance.now() - t0);
        items = out.length;
        bytes = r.bytes;
      }
      return { best: Math.round(best * 100) / 100, items, bytes };
    };
    // First run, as the pipeline does it: feeds capped at FIRST_RUN_MAX_ITEMS (20), paging sources at ITEM_BUDGET (60).
    const paging = src.kind === "kev" || src.kind === "nvd";
    const first = await measure(emptyState(src.id), paging ? 60 : 20);
    // Steady state: cursor set so that only ~2 entries are new (typical 10-60 min later).
    let steady = first;
    if (!paging) {
      const r0 = await adapter({ ...ctx, state: emptyState(src.id), limit: 150 });
      const ts = r0.items.map((x) => x.updated ?? x.published ?? "").filter(Boolean).sort().reverse();
      if (ts.length > 2) steady = await measure({ ...emptyState(src.id), cursor: ts[2] }, 60); // ITEM_BUDGET
    }
    rows.push({ id: src.id, items: first.items, bytes: first.bytes, cpuMs: first.best, steadyItems: steady.items, steadyMs: steady.best });
  }
  globalThis.fetch = realFetch;
  rows.sort((a, b) => b.cpuMs - a.cpuMs);
  console.table(rows);
  const ok = rows.filter((r) => !r.err);
  const sum = (k: "cpuMs" | "steadyMs") => ok.reduce((s, r) => s + (r[k] ?? 0), 0);
  console.log(`sources: ${ok.length}; first-run CPU total ${sum("cpuMs").toFixed(1)} ms (mean ${(sum("cpuMs") / ok.length).toFixed(2)}); steady-state total ${sum("steadyMs").toFixed(1)} ms (mean ${(sum("steadyMs") / ok.length).toFixed(2)} ms/source)`);
});
