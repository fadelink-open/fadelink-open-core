/**
 * Bounds on what a verifier reads from an enrolled — but untrusted — origin.
 *
 * Without them, a hostile or broken server can make the verifier buffer an unbounded
 * body or wait forever (audit finding 3): a memory and availability problem, and, once
 * navigations to an origin are serialised, one hung fetch would stall them all. Every
 * limit FAILS CLOSED: over the cap or past the deadline, nothing is accepted.
 *
 * The caps are generous for real sites and documented here so they can be tuned:
 *   - a checkpoint carries at most 100 signature lines (note.ts MAX_SIGNATURES); a hybrid
 *     cosignature line is ~4.6 KB, so ~0.5 MB worst case → 1 MiB;
 *   - the entries list grows with the log (audit finding 4); past 32 MiB the verifier
 *     refuses with its own reason instead of hanging (`log_too_large`). A RETURNING
 *     verifier reads only the entry bundles since its last check (SPEC §10b): each is at
 *     most 256 leaves (a leaf that parses is under 2.2 KB, so < 0.6 MB) → 1 MiB, and at
 *     most 32 of them (8,192 new entries) per check, the same 32 MiB in all; further
 *     behind than that, it reads the whole list as on first contact.
 *   - a page or a file the browser is loading is read whole before any of it is passed
 *     on, so a response that stops, or trickles, would hold the page with no end. Two
 *     deadlines bound it: nothing more for 30 s (in Chromium, which hands the body over in
 *     reads, less than one 64 KiB read), or not complete within 5 minutes (a
 *     16 MiB page or a 64 MiB file still arrives at under 0.5 Mbit/s or 1.8 Mbit/s).
 *     This is about failing clearly, not integrity: a server can always stall its own
 *     page, and nothing it sends is passed on unread either way.
 */
import { concatBytes } from './encoding';

const MiB = 1024 * 1024;

export const VERIFY_LIMITS = {
  fetchTimeoutMs: 15_000,
  manifestBytes: 8 * MiB,
  checkpointBytes: 1 * MiB,
  entriesBytes: 32 * MiB,
  entryBundleBytes: 1 * MiB,
  maxEntryBundles: 32,
  documentBytes: 16 * MiB,
  resourceBytes: 64 * MiB,
  responseIdleMs: 30_000,
  responseTotalMs: 300_000,
} as const;

/** Accumulates chunks up to a byte budget; once over, it drops everything and stays over. */
export class ByteBudget {
  private chunks: Uint8Array[] = [];
  private n = 0;
  private over = false;
  constructor(readonly maxBytes: number) {}

  /** Add a chunk. Returns false (and discards all buffered data) the moment the budget is exceeded. */
  push(chunk: Uint8Array): boolean {
    if (this.over) return false;
    if (this.n + chunk.length > this.maxBytes) {
      this.over = true;
      this.chunks = [];
      this.n = 0;
      return false;
    }
    this.chunks.push(chunk);
    this.n += chunk.length;
    return true;
  }

  get overflowed(): boolean {
    return this.over;
  }

  get size(): number {
    return this.n;
  }

  bytes(): Uint8Array {
    if (this.over) throw new Error('ByteBudget: over budget, nothing kept');
    return concatBytes(...this.chunks);
  }
}

export type CappedFetchErrorKind = 'timeout' | 'too_large' | 'status' | 'network';

export class CappedFetchError extends Error {
  constructor(
    readonly kind: CappedFetchErrorKind,
    message: string,
  ) {
    super(message);
    this.name = 'CappedFetchError';
  }
}

const pathOf = (url: string): string => {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
};

/**
 * Fetch a body with a hard byte cap and a deadline that covers the WHOLE read (headers
 * and body). Streams the body and stops — aborting the request — as soon as it would
 * exceed `maxBytes`; a declared Content-Length over the cap is refused before reading.
 */
export async function fetchCapped(
  url: string,
  opts: { maxBytes: number; timeoutMs: number; init?: RequestInit; fetchImpl?: typeof fetch },
): Promise<Uint8Array> {
  const ac = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ac.abort();
  }, opts.timeoutMs);
  const fail = (e: unknown): CappedFetchError =>
    e instanceof CappedFetchError
      ? e
      : timedOut
        ? new CappedFetchError('timeout', `${pathOf(url)}: no complete answer within ${opts.timeoutMs} ms`)
        : new CappedFetchError('network', `${pathOf(url)}: ${(e as Error)?.message ?? String(e)}`);
  try {
    let res: Response;
    try {
      res = await (opts.fetchImpl ?? fetch)(url, { ...opts.init, signal: ac.signal });
    } catch (e) {
      throw fail(e);
    }
    if (!res.ok) throw new CappedFetchError('status', `${pathOf(url)}: ${res.status}`);
    const declared = Number(res.headers.get('content-length') ?? '');
    if (Number.isFinite(declared) && declared > opts.maxBytes) {
      ac.abort();
      throw new CappedFetchError('too_large', `${pathOf(url)}: ${declared} bytes is over the ${opts.maxBytes}-byte limit`);
    }
    const budget = new ByteBudget(opts.maxBytes);
    if (!res.body) {
      const buf = new Uint8Array(await res.arrayBuffer());
      if (!budget.push(buf)) throw new CappedFetchError('too_large', `${pathOf(url)}: over the ${opts.maxBytes}-byte limit`);
      return budget.bytes();
    }
    const reader = res.body.getReader();
    for (;;) {
      let r: ReadableStreamReadResult<Uint8Array>;
      try {
        r = await reader.read();
      } catch (e) {
        throw fail(e);
      }
      if (r.done) break;
      if (!budget.push(r.value)) {
        ac.abort();
        reader.cancel().catch(() => {});
        throw new CappedFetchError('too_large', `${pathOf(url)}: over the ${opts.maxBytes}-byte limit`);
      }
    }
    return budget.bytes();
  } catch (e) {
    throw fail(e);
  } finally {
    clearTimeout(timer);
  }
}
