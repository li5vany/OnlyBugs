-- Bounded EPSS candidate selection (see epssCandidateStmts in src/worker/pipeline.ts).
-- The uid range (instead of LIKE 'CVE-%') keeps the predicates deterministic and
-- identical between index definitions and queries, so SQLite can use the partial indexes.
DROP INDEX IF EXISTS idx_items_epss_due;

-- Never scored yet, newest first.
CREATE INDEX IF NOT EXISTS idx_items_epss_new ON items (published_at)
  WHERE epss_updated_at IS NULL AND uid >= 'CVE-' AND uid < 'CVE.';

-- Scored but EPSS had no data yet: retry daily.
CREATE INDEX IF NOT EXISTS idx_items_epss_retry ON items (epss_updated_at)
  WHERE epss IS NULL AND uid >= 'CVE-' AND uid < 'CVE.';

-- Stale scores: oldest refresh first.
CREATE INDEX IF NOT EXISTS idx_items_epss_stale ON items (epss_updated_at)
  WHERE uid >= 'CVE-' AND uid < 'CVE.';
