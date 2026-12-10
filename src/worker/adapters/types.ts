import type { RawItem, SourceDef } from "../../shared/types";
import type { Env } from "../env";

/** Persisted per-source state (row of the `sources` table). */
export interface SourceState {
  id: string;
  etag: string | null;
  last_modified: string | null;
  content_hash: string | null;
  cursor: string | null;
  next_run_at: string | null;
  last_run_at: string | null;
  last_success_at: string | null;
  consecutive_failures: number;
  total_items: number;
  enabled: number;
}

export interface AdapterContext {
  src: SourceDef;
  env: Env;
  state: SourceState;
  now: Date;
  /** Max raw items this adapter should return in this run. */
  limit: number;
  /** First run of this source (no cursor): take only the newest entries, no backlog. */
  bootstrap?: boolean;
}

export interface AdapterResult {
  items: RawItem[];
  status: number; // HTTP status (304 = not modified, 0 = skipped)
  bytes: number;
  notModified?: boolean;
  unchanged?: boolean; // payload hash identical to last run
  etag?: string | null;
  lastModified?: string | null;
  contentHash?: string | null;
  cursor?: string | null;
  /** More data is pending (paging / backlog): reschedule soon. */
  again?: boolean;
  /** Forget stored ETag / Last-Modified / payload hash so the next run refetches unconditionally
   *  (set whenever a limit cut the new entries; validators would otherwise hide the rest). */
  clearValidators?: boolean;
  /** Items only refresh rows that already exist (never create new ones). */
  updateOnly?: boolean;
  note?: string;
}

export type Adapter = (ctx: AdapterContext) => Promise<AdapterResult>;
