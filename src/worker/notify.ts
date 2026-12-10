// Notification hook (v1: no-op).
//
// Called once per ingestion run, after the upsert, with the items that are
// *new* and high-priority, plus existing items that *escalated* (e.g. became
// exploited / KEV). The future email feature plugs in here:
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
import type { Env } from "./env";

export interface NotifyBatch {
  created: ClassifiedItem[];
  escalated: ClassifiedItem[];
}

export function isNotifiable(it: ClassifiedItem): boolean {
  return it.tier === "critical" || it.exploited;
}

export async function notify(_env: Env, batch: NotifyBatch): Promise<void> {
  if (!batch.created.length && !batch.escalated.length) return;
  // v1: log only. Replace with queue producer when email subscriptions ship.
  console.log(
    JSON.stringify({
      event: "notify.noop",
      created: batch.created.length,
      escalated: batch.escalated.length,
      sample: [...batch.created, ...batch.escalated].slice(0, 3).map((i) => `${i.tier} ${i.uid}`),
    }),
  );
}
