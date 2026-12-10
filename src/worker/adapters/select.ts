// Cursor/limit selection shared by the incremental adapters.
//
// Rules (so nothing is silently lost when a per-run limit cuts the new entries):
// - normal runs take the OLDEST `limit` new entries, advance the cursor only over
//   what was returned, and report `cut` so the caller reschedules soon and does NOT
//   store HTTP validators / payload hash (the next run must refetch unconditionally);
// - bootstrap runs (no cursor yet) intentionally take only the NEWEST `limit`
//   entries: history before the first run is not worth the CPU on the free plan;
// - cursors never move past "now" (feeds with future timestamps would otherwise
//   push the cursor ahead and hide later entries).

export interface Selection<T> {
  selected: T[];
  cut: boolean;
  cursor: string | null;
}

export function selectNew<T>(
  items: T[],
  tsOf: (t: T) => string | null | undefined,
  cursor: string | null,
  limit: number,
  opts: { bootstrap?: boolean; nowIso: string },
): Selection<T> {
  const nowIso = opts.nowIso;
  const fresh = items.filter((it) => {
    const ts = tsOf(it);
    return !cursor || !ts || ts > cursor;
  });
  const dated = fresh.filter((it) => !!tsOf(it));
  const undated = fresh.filter((it) => !tsOf(it));
  const cap = (ts: string) => (ts > nowIso ? nowIso : ts);
  const maxTs = (list: T[], start: string | null) => {
    let c = start;
    for (const it of list) {
      const ts = tsOf(it);
      if (ts) {
        const v = cap(ts);
        if (!c || v > c) c = v;
      }
    }
    return c;
  };

  if (opts.bootstrap || !cursor) {
    dated.sort((a, b) => (tsOf(a)! < tsOf(b)! ? 1 : -1)); // newest first
    const selected = [...dated, ...undated].slice(0, limit);
    return { selected, cut: false, cursor: maxTs(selected, cursor) };
  }

  dated.sort((a, b) => (tsOf(a)! < tsOf(b)! ? -1 : 1)); // oldest first
  // Paging is decided by DATED entries only. Undated entries (no date, or dates rejected by
  // toIso) can never move a cursor, so letting them trigger `cut` would loop forever; they
  // are returned best-effort when room is left and dedupe makes re-seeing them free.
  if (dated.length <= limit) {
    const selected = [...dated, ...undated.slice(0, limit - dated.length)];
    return { selected, cut: false, cursor: maxTs(dated, cursor) };
  }

  const selected = dated.slice(0, limit);
  // Do not split a group of entries sharing the boundary timestamp: advance the cursor
  // only up to the last selected timestamp strictly below the first unselected one.
  const boundary = tsOf(dated[limit])!;
  let next = cursor;
  for (const it of selected) {
    const ts = tsOf(it)!;
    if (ts < boundary) {
      const v = cap(ts);
      if (!next || v > next) next = v;
    }
  }
  if (next === cursor) next = cap(boundary); // a whole page shares one timestamp: accept and move on
  // If the cursor still cannot advance (remaining entries are dated in the near future and the
  // cursor is already capped at "now"), do not page: paging would refetch forever without progress.
  if (!next || (cursor && next <= cursor)) return { selected, cut: false, cursor };
  return { selected, cut: true, cursor: next };
}
