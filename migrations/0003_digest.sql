-- Daily digest feed (functions/digest.xml.ts, src/shared/digest.ts).
--
-- critical_at = when the item FIRST became critical in OnlyBugs (OnlyBugs' own clock, not the feed's):
--   * new item ingested as critical      -> its first_seen_at;
--   * existing item escalated to critical -> the time of the run that escalated it.
-- It is written by the upsert in src/worker/store.ts and never changes afterwards (COALESCE), so each
-- item falls into exactly one daily digest window even if its tier later flaps.
ALTER TABLE items ADD COLUMN critical_at TEXT;

-- Backfill: existing critical items count as critical since they were first seen.
UPDATE items SET critical_at = first_seen_at WHERE tier = 'critical' AND critical_at IS NULL;
