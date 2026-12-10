// HTTP helpers: conditional requests (ETag / If-Modified-Since), capped body
// reads (stop downloading once maxBytes is reached) and cheap change detection.

import { USER_AGENT } from "../shared/sources";

export interface FetchOpts {
  etag?: string | null;
  lastModified?: string | null;
  /** 0 = unlimited. */
  maxBytes?: number;
  headers?: Record<string, string>;
  timeoutMs?: number;
  accept?: string;
}

export interface FetchResult {
  status: number;
  notModified: boolean;
  text: string;
  truncated: boolean;
  bytes: number;
  etag: string | null;
  lastModified: string | null;
  headers: Headers;
}

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export const DEFAULT_MAX_BYTES = 400_000;

export async function conditionalFetch(url: string, opts: FetchOpts = {}): Promise<FetchResult> {
  const headers: Record<string, string> = {
    "User-Agent": USER_AGENT,
    Accept: opts.accept ?? "application/rss+xml, application/atom+xml, application/xml, text/xml, application/json;q=0.9, */*;q=0.5",
    ...(opts.headers ?? {}),
  };
  if (opts.etag) headers["If-None-Match"] = opts.etag;
  if (opts.lastModified) headers["If-Modified-Since"] = opts.lastModified;

  const doFetch = () =>
    fetch(url, {
      headers,
      redirect: "follow",
      signal: AbortSignal.timeout(opts.timeoutMs ?? 20_000),
    });
  let res = await doFetch();
  // One immediate retry on transient gateway errors (costs one extra subrequest at most).
  if (res.status === 502 || res.status === 503 || res.status === 504) {
    await res.body?.cancel();
    res = await doFetch();
  }
  const etag = res.headers.get("etag");
  const lastModified = res.headers.get("last-modified");
  if (res.status === 304) {
    await res.body?.cancel();
    return { status: 304, notModified: true, text: "", truncated: false, bytes: 0, etag: etag ?? opts.etag ?? null, lastModified: lastModified ?? opts.lastModified ?? null, headers: res.headers };
  }
  if (!res.ok) {
    let snippet = "";
    try {
      snippet = (await readCapped(res, 300)).text.replace(/\s+/g, " ").slice(0, 160);
    } catch {
      /* ignore */
    }
    throw new HttpError(res.status, `HTTP ${res.status} ${res.statusText}${snippet ? ": " + snippet : ""}`);
  }
  const maxBytes = opts.maxBytes === 0 ? 0 : opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const { text, truncated, bytes } = await readCapped(res, maxBytes);
  return { status: res.status, notModified: false, text, truncated, bytes, etag, lastModified, headers: res.headers };
}

/** Read up to maxBytes of a response body (0 = all), cancelling the rest of the download. */
export async function readCapped(res: Response, maxBytes: number): Promise<{ text: string; truncated: boolean; bytes: number }> {
  if (!res.body) return { text: "", truncated: false, bytes: 0 };
  if (!maxBytes) {
    const text = await res.text();
    return { text, truncated: false, bytes: text.length };
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let text = "";
  let bytes = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    text += decoder.decode(value, { stream: true });
    if (bytes >= maxBytes) {
      truncated = true;
      try {
        await reader.cancel();
      } catch {
        /* ignore */
      }
      break;
    }
  }
  if (!truncated) text += decoder.decode();
  return { text, truncated, bytes };
}

/** Fast non-cryptographic 53-bit hash (cyrb53) for change detection of payloads. */
export function quickHash(s: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}
