-- OnlyBugs schema v1 (Cloudflare D1 / SQLite)

-- Per-source health + incremental-fetch state (one row per entry in src/shared/sources.ts).
CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  grp TEXT NOT NULL,
  url TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  interval_min INTEGER NOT NULL DEFAULT 60,
  etag TEXT,
  last_modified TEXT,
  content_hash TEXT,
  cursor TEXT,
  next_run_at TEXT,
  last_run_at TEXT,
  last_success_at TEXT,
  last_error TEXT,
  last_error_at TEXT,
  last_status INTEGER,
  last_item_count INTEGER NOT NULL DEFAULT 0,
  last_bytes INTEGER NOT NULL DEFAULT 0,
  last_duration_ms INTEGER,
  last_note TEXT,
  total_items INTEGER NOT NULL DEFAULT 0,
  consecutive_failures INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sources_next ON sources (enabled, next_run_at);

-- One canonical row per CVE (uid = 'CVE-YYYY-NNNN') or per URL/guid for non-CVE items.
CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  uid TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL,
  tier TEXT NOT NULL,
  tier_rank INTEGER NOT NULL,
  base_rank INTEGER NOT NULL DEFAULT 1,
  exploited INTEGER NOT NULL DEFAULT 0,
  ransomware INTEGER NOT NULL DEFAULT 0,
  has_exploit INTEGER NOT NULL DEFAULT 0,
  patch_available INTEGER,            -- NULL = unknown
  cvss_score REAL,
  cvss_vector TEXT,
  cvss_version TEXT,
  cvss_quality INTEGER NOT NULL DEFAULT 0,
  epss REAL,
  epss_percentile REAL,
  epss_updated_at TEXT,
  vendor TEXT,
  products TEXT NOT NULL DEFAULT '[]',      -- JSON arrays below
  ecosystem TEXT,
  packages TEXT NOT NULL DEFAULT '[]',
  technologies TEXT NOT NULL DEFAULT '[]',
  families TEXT NOT NULL DEFAULT '[]',
  cwes TEXT NOT NULL DEFAULT '[]',
  weaknesses TEXT NOT NULL DEFAULT '[]',
  cve_ids TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  links TEXT NOT NULL DEFAULT '[]',
  primary_source TEXT NOT NULL,
  primary_quality INTEGER NOT NULL DEFAULT 0,
  kev_date_added TEXT,
  kev_due_date TEXT,
  search_text TEXT NOT NULL DEFAULT '',
  published_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_items_published ON items (published_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_items_updated ON items (updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_tier ON items (tier_rank, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_category ON items (category, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_exploited ON items (exploited, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_epss ON items (epss DESC);
CREATE INDEX IF NOT EXISTS idx_items_first_seen ON items (first_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_epss_due ON items (epss_updated_at) WHERE uid LIKE 'CVE-%';

-- Multi-valued facets (k = tech | family | vendor | eco | source | cve | weak), indexable for filters/facets.
CREATE TABLE IF NOT EXISTS item_tags (
  item_id INTEGER NOT NULL REFERENCES items (id) ON DELETE CASCADE,
  k TEXT NOT NULL,
  v TEXT NOT NULL,
  PRIMARY KEY (item_id, k, v)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_tags_kv ON item_tags (k, v, item_id);

-- Full-text search over title / summary / CVE ids / vendor / products (external content).
CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5 (
  title, summary, search_text,
  content = 'items', content_rowid = 'id',
  tokenize = 'unicode61 remove_diacritics 2'
);
CREATE TRIGGER IF NOT EXISTS items_ai AFTER INSERT ON items BEGIN
  INSERT INTO items_fts (rowid, title, summary, search_text) VALUES (new.id, new.title, new.summary, new.search_text);
END;
CREATE TRIGGER IF NOT EXISTS items_ad AFTER DELETE ON items BEGIN
  INSERT INTO items_fts (items_fts, rowid, title, summary, search_text) VALUES ('delete', old.id, old.title, old.summary, old.search_text);
END;
CREATE TRIGGER IF NOT EXISTS items_au AFTER UPDATE OF title, summary, search_text ON items BEGIN
  INSERT INTO items_fts (items_fts, rowid, title, summary, search_text) VALUES ('delete', old.id, old.title, old.summary, old.search_text);
  INSERT INTO items_fts (rowid, title, summary, search_text) VALUES (new.id, new.title, new.summary, new.search_text);
END;

-- Small key/value store (config hash, last prune, ...).
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT
);
