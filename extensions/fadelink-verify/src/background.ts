/**
 * FadeLink Verify — the background page. See PROTOCOL.md.
 *
 * A web app's server sends the code that holds the keys, so a server that is
 * compromised, seized or compelled could send a different client to one person
 * and nobody would know. For each FadeLink site this browser is enrolled in, this
 * page makes sure the code that arrives is a release the site's public log
 * vouches for, and blocks anything else:
 *
 *   - the page's Integrity-Policy-WAICT-v1 header names the release's manifest;
 *     the manifest, the log's checkpoint (signed, cosigned by witnesses) and its
 *     entries are fetched and judged by the shared policy evaluator
 *     (waict/policy.ts), against what this browser saw before — on first contact the
 *     whole entry list, afterwards only the entry bundles appended since (SPEC §10b);
 *   - every script, worker and stylesheet from the site is read as it arrives
 *     (webRequest.filterResponseData — Firefox only) and passed on only if its
 *     SHA-256 is the manifest's; anything else is withheld;
 *   - the page's inline scripts and styles must be ones the manifest allows, and
 *     a Content-Security-Policy allowing exactly those is written into the page
 *     straight after its doctype — so whatever the server's own header says, no
 *     other inline code, eval or other origin's script can run;
 *   - the site's service workers are purged and their scripts refused: what a
 *     worker serves never passes through this filter (measured in Firefox 157 for
 *     /sw.js); refusal at ANY path, via the Service-Worker request header, is
 *     exercised in Firefox 140.7 ESR by tests/browser/ (with a negative control).
 *
 * Once a site is enrolled there is no downgrade: a page without the header, a
 * log that went backwards or forked, a manifest nobody logged — each is blocked.
 */
import {
  advanceAnchor,
  ByteBudget,
  KeyedQueue,
  CappedFetchError,
  classifyInline,
  classifyStyle,
  bundlesFor,
  checkCheckpoint,
  documentVerdict,
  evaluateFull,
  evaluateIncremental,
  viewProblem,
  MAX_COSIGNATURE_AGE_SECONDS,
  MIN_WITNESSES,
  parseRoleKey,
  parseVerifierKey,
  servedPathOf,
  verifyPolicy,
  VERIFY_LIMITS,
  fetchCapped,
  witnessPolicyProblem,
  type LogState,
  type LogView,
  type Trust,
  type ViewDecision,
  type WaictManifest,
} from '../../../packages/core/src/waict/index';
import { afterDoctype, inlineElements } from '../../../packages/core/src/waict/html';
import { DEFAULT_SITES } from './sites';
import { isServiceWorkerScript, logBundleUrl, logUrl, manifestUrl } from '../../../packages/core/src/waict/wellknown';

// Firefox's WebExtension API, untyped here to keep the extension free of
// dependencies; every use below is checked by the end-to-end suite.
declare const browser: any;

export interface SiteProfile {
  origin: string;
  logKeys: string[];
  witnessKeys: string[];
  minWitnesses?: number;
  maxCosignatureAgeSeconds?: number;
  /**
   * Where this site serves its transparency log, relative to its origin.
   * Optional; defaults to DEFAULT_LOG_PATH. The verifier is origin- AND
   * path-generic: no site and no path is built in.
   */
  logPath?: string;
}
interface SiteRecord extends SiteProfile {
  /** The last tree accepted: a view (frontier + this site's leaves) since v0.15, a bare `{size, root}` before. */
  state: LogView | LogState | null;
}

type Status = 'checking' | 'verified' | 'tampered';
interface TabStatus {
  origin: string;
  status: Status;
  release?: string;
  commit?: string;
  logSize?: number;
  witnesses?: string[];
  reason?: string;
  detail?: string;
  blocked: string[];
  manifest?: WaictManifest;
  checkedAt: number;
}

const sites = new Map<string, SiteRecord>();
const tabs = new Map<number, TabStatus>();
const pendingHeader = new Map<string, string | null>();
const accepted = new Map<string, WaictManifest[]>(); // origin → manifests accepted lately (a rolling deploy serves two)
const evidenceLog: Record<string, unknown>[] = [];
const CODE_TYPES = new Set(['script', 'stylesheet', 'object', 'sub_frame', 'xslt', 'other']);

const now = () => Math.floor(Date.now() / 1000);
const originOf = (url: string): string | null => {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin : null;
  } catch {
    return null;
  }
};
const fromExtension = (d: { originUrl?: string; documentUrl?: string }) =>
  (d.originUrl ?? '').startsWith('moz-extension:') || (d.documentUrl ?? '').startsWith('moz-extension:');

function record(entry: Record<string, unknown>): void {
  evidenceLog.push({ at: new Date().toISOString(), ...entry });
  if (evidenceLog.length > 200) evidenceLog.shift();
}

function trustFor(site: SiteRecord): Trust {
  return {
    origin: site.origin,
    logs: site.logKeys.map(parseVerifierKey),
    witnesses: site.witnessKeys.map(parseVerifierKey),
    minWitnesses: site.minWitnesses ?? MIN_WITNESSES,
    maxCosignatureAgeSeconds: site.maxCosignatureAgeSeconds ?? MAX_COSIGNATURE_AGE_SECONDS,
  };
}

/**
 * Saves run ONE AT A TIME, and each writes the sites as they are when it RUNS (not when it
 * was asked for): checks for different origins commit concurrently, and a slow earlier
 * write must never land over a later one carrying another origin's newer anchor. A failed
 * save rejects for its caller and does not block the saves after it.
 */
let saveChain: Promise<void> = Promise.resolve();
function saveSites(): Promise<void> {
  const run = saveChain.then(() => browser.storage.local.set({ sites: [...sites.values()] }) as Promise<void>);
  saveChain = run.catch(() => {});
  return run;
}

async function loadSites(): Promise<void> {
  let stored: SiteRecord[] = [];
  try {
    stored = ((await browser.storage.local.get('sites')).sites ?? []) as SiteRecord[];
  } catch (err) {
    record({ event: 'load_failed', err: String(err) }); // the built-in sites still load
  }
  for (const p of [...DEFAULT_SITES, ...stored]) {
    const prev = sites.get(p.origin);
    sites.set(p.origin, { ...p, state: (p as SiteRecord).state ?? prev?.state ?? null });
  }
}

/** A worker's responses never pass this filter: unregister the site's, and empty its caches. */
async function purgeWorkers(origin: string): Promise<void> {
  try {
    await browser.browsingData.remove({ hostnames: [new URL(origin).hostname] }, { serviceWorkers: true, cache: true });
  } catch (err) {
    record({ origin, event: 'purge_failed', err: String(err) });
  }
}

function setBadge(tabId: number, status: Status): void {
  const [text, color] = status === 'verified' ? ['✓', '#15803d'] : status === 'tampered' ? ['!', '#b91c1c'] : ['…', '#6b7280'];
  browser.browserAction.setBadgeText({ tabId, text }).catch(() => {});
  browser.browserAction.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

/** A tab whose page loaded but sent a file that was withheld: its next load shows why. */
const showOnReload = new Map<number, { reason: string; detail: string }>();

/**
 * Record a block. A page refused as a whole is replaced, there and then, by the
 * notice (onDocument returns it). A file withheld from a page that already loaded
 * leaves that page broken, so the tab is reloaded and the reload shows the notice
 * — the tab stays at the site's address, which is where the person looks.
 */
function block(tabId: number, origin: string, reason: string, detail: string, url?: string): void {
  const t = tabs.get(tabId) ?? { origin, status: 'tampered' as Status, blocked: [], checkedAt: Date.now() };
  t.status = 'tampered';
  t.reason ??= reason;
  t.detail ??= detail;
  if (url) t.blocked.push(url);
  tabs.set(tabId, t);
  setBadge(tabId, 'tampered');
  record({ origin, event: 'blocked', reason, detail, url });
  if (url && tabId >= 0 && !showOnReload.has(tabId)) {
    showOnReload.set(tabId, { reason, detail });
    browser.tabs.reload(tabId).catch(() => {});
  }
}

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
/** What a blocked tab shows instead of the site: our own page, which runs nothing. */
function notice(origin: string, reason: string, detail: string): Uint8Array {
  if (reason === 'withdrawn') {
    // A verified withdrawal (SPEC §10 step 8): not an attack, but still no release to check
    // the page against, so nothing runs. Turning checking off is the person's own act.
    return encoder.encode(
      `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
        `<title>Withdrawn from verification</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}h1{color:#92400e}</style>` +
        `<main data-fadelink-verify-blocked="withdrawn"><h1>This site withdrew from verification</h1>` +
        `<p>${escapeHtml(origin)} has publicly withdrawn: its newest entry in its transparency log, signed and recently cosigned, says it no longer offers releases to check. So there is nothing to check this page against, and nothing it sent was run.</p>` +
        `<p><strong>withdrawn</strong>: ${escapeHtml(detail)}</p>` +
        `<p>To use the site without checks, open FadeLink Verify from the toolbar and choose <em>Stop checking this site</em>. Only do that if you expected the site to withdraw.</p></main>`,
    );
  }
  return encoder.encode(
    `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
      `<title>Blocked by FadeLink Verify</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}h1{color:#b91c1c}</style>` +
      `<main data-fadelink-verify-blocked="${escapeHtml(reason)}"><h1>FadeLink Verify blocked this page</h1>` +
      `<p>${escapeHtml(origin)} sent code that is not a release its public log vouches for. Nothing it sent was run.</p>` +
      `<p><strong>${escapeHtml(reason)}</strong>: ${escapeHtml(detail)}</p>` +
      `<p>Do not enter anything into this site until it is explained. Its operator, or anyone you trust, can verify what it serves against its public transparency log.</p></main>`,
  );
}

/** One check at a time per origin, from reading the log anchor to committing it. */
const originChecks = new KeyedQueue();

/** A refusal raised while judging, carrying its own reason (e.g. `log_too_large`). */
class Refusal extends Error {
  constructor(
    readonly reason: string,
    readonly detail: string,
  ) {
    super(detail);
  }
}

/** Read an untrusted body with a byte cap and a deadline (core `fetchCapped`). */
const fetchRaw = (url: string, maxBytes: number): Promise<Uint8Array> =>
  fetchCapped(url, {
    maxBytes,
    timeoutMs: VERIFY_LIMITS.fetchTimeoutMs,
    init: { cache: 'no-store', credentials: 'omit', redirect: 'error' },
  });

/** The same, as strict UTF-8 text. */
const fetchBounded = async (url: string, maxBytes: number): Promise<string> => decoder.decode(await fetchRaw(url, maxBytes));

/** Run the tasks, at most `limit` at a time; results in task order. */
async function limited<T>(tasks: (() => Promise<T>)[], limit: number): Promise<T[]> {
  const out: T[] = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const i = next++;
      out[i] = await tasks[i]!();
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
  return out;
}

/**
 * Judge a release: the manifest the page names (already origin-checked), against the log.
 * The checkpoint is checked first (steps 0–2): its size says which entries are new. A
 * browser that has checked this site before reads only the entry bundles appended since
 * (SPEC §10b — the same decision, from its remembered view); on first contact, after a
 * v0.14 anchor, when further behind than `maxEntryBundles`, or when the log answers a
 * bundle with an HTTP error (a log written before v0.15 serves none), it reads the whole
 * list. That fallback IS §10, so it weakens nothing: a hostile server could already make
 * a first-time visitor read the whole list. A malformed bundle is still `log_mismatch`.
 */
async function judge(site: SiteRecord, manifestHref: string): Promise<ViewDecision> {
  const trust = trustFor(site);
  const at = now();
  const [body, checkpoint] = await Promise.all([
    fetchBounded(manifestHref, VERIFY_LIMITS.manifestBytes),
    fetchBounded(logUrl(site.origin, site.logPath, 'checkpoint'), VERIFY_LIMITS.checkpointBytes),
  ]);
  const manifest = body.split('\n')[0] ?? '';
  const cp = checkCheckpoint(trust, checkpoint, at);
  if (!cp.ok) return cp;
  if (site.state && viewProblem(site.state, site.origin) === null) {
    const view = site.state as LogView;
    const wanted = cp.size > view.size ? bundlesFor(view.size, cp.size) : [];
    if (wanted.length <= VERIFY_LIMITS.maxEntryBundles) {
      let bundles: Uint8Array[] | null = null;
      try {
        bundles = await limited(
          wanted.map((b) => () => fetchRaw(logBundleUrl(site.origin, site.logPath, b.path), VERIFY_LIMITS.entryBundleBytes)),
          6,
        );
      } catch (err) {
        if (!(err instanceof CappedFetchError && err.kind === 'status')) throw err;
        record({ origin: site.origin, event: 'bundles_unavailable', detail: err.message });
      }
      if (bundles) {
        record({ origin: site.origin, event: 'log_read', from: view.size, to: cp.size, bundles: wanted.length });
        return evaluateIncremental(trust, { manifest, checkpoint, bundles }, view, at);
      }
    }
  }
  const entriesText = await fetchBounded(logUrl(site.origin, site.logPath, 'entries'), VERIFY_LIMITS.entriesBytes).catch((e: unknown) => {
    // The whole list (first contact, or far behind): past the cap, say so.
    throw e instanceof CappedFetchError && e.kind === 'too_large'
      ? new Refusal('log_too_large', `the transparency log is over the ${VERIFY_LIMITS.entriesBytes}-byte limit this verifier reads on first contact`)
      : e;
  });
  record({ origin: site.origin, event: 'log_read', whole: true, to: cp.size });
  return evaluateFull(trust, { manifest, checkpoint, entries: JSON.parse(entriesText) as string[] }, site.state, at);
}

const decoder = new TextDecoder('utf-8', { fatal: true });
const encoder = new TextEncoder();

type Policed = { ok: true; html: string; at: number; scripts: string[]; styles: string[] } | { ok: false; reason: string; detail: string };

/**
 * The inline code of a document the release lists: each inline <script>/<style> must be
 * one the release contains, and their hashes become the CSP this verifier injects. Shared
 * by top-level pages and same-origin frames (a frame's CSP is NOT inherited from its parent).
 */
function policeDocument(bytes: Uint8Array, manifest: WaictManifest): Policed {
  let html: string;
  try {
    html = decoder.decode(bytes);
  } catch {
    return { ok: false, reason: 'bad_document', detail: 'the document is not valid UTF-8' };
  }
  const at = afterDoctype(html);
  if (at < 0) return { ok: false, reason: 'bad_document', detail: 'the document does not start with <!DOCTYPE html>' };
  const scripts: string[] = [];
  const styles: string[] = [];
  for (const el of inlineElements(html)) {
    if (el.kind === 'script' && (el.external || el.inert)) continue;
    const v = el.kind === 'script' ? classifyInline(el.body, manifest) : classifyStyle(el.body, manifest);
    if (!v.ok) {
      return { ok: false, reason: el.kind === 'script' ? 'inline_script' : 'inline_style', detail: `an inline ${el.kind} the release does not contain: ${el.body.slice(0, 80)}` };
    }
    (el.kind === 'script' ? scripts : styles).push(v.cspHash);
  }
  return { ok: true, html, at, scripts, styles };
}

/** The document with the verifier's CSP written in straight after its doctype. */
const withPolicy = (p: Extract<Policed, { ok: true }>): Uint8Array =>
  encoder.encode(p.html.slice(0, p.at) + `<meta http-equiv="Content-Security-Policy" content="${verifyPolicy(p.scripts, p.styles)}">` + p.html.slice(p.at));

async function onDocument(d: any, bytes: Uint8Array): Promise<Uint8Array> {
  const origin = originOf(d.url)!;
  const siteAtStart = sites.get(origin)!;
  const tabId: number = d.tabId;
  const header = pendingHeader.get(d.requestId) ?? null;
  pendingHeader.delete(d.requestId);
  const shown = showOnReload.get(tabId);
  if (shown) {
    showOnReload.delete(tabId);
    return notice(origin, shown.reason, shown.detail);
  }
  tabs.set(tabId, { origin, status: 'checking', blocked: [], checkedAt: Date.now() });
  setBadge(tabId, 'checking');
  const refuse = (reason: string, detail: string) => {
    block(tabId, origin, reason, detail);
    return notice(origin, reason, detail);
  };
  const manifestPath = header ? /manifest="([^"]+)"/.exec(header)?.[1] : undefined;
  if (!manifestPath) {
    return refuse('no_policy', 'the page came without an integrity policy (Integrity-Policy-WAICT-v1)');
  }
  // The header is the server's word: its manifest URL must stay on this origin
  // (same rule as the log path) before anything is fetched.
  let manifestHref: string;
  try {
    manifestHref = manifestUrl(origin, manifestPath);
  } catch (err) {
    return refuse('bad_manifest_url', (err as Error).message);
  }
  // Per-origin critical section (audit finding 2): from reading the log anchor (judge →
  // evaluate) through committing it and the accept list. Each check then runs against the
  // latest committed anchor, so evaluate()'s prefix check makes consistency transitive;
  // advanceAnchor never lets the stored anchor go backwards or fork.
  return originChecks.run(origin, async () => {
    const site = sites.get(origin) ?? siteAtStart;
    let decision;
    try {
      decision = await judge(site, manifestHref);
    } catch (err) {
      if (err instanceof Refusal) return refuse(err.reason, err.detail);
      return refuse('unreachable', `the release's manifest or log could not be read: ${(err as Error).message}`);
    }
    if (!decision.ok) {
      return refuse(decision.reason, decision.detail);
    }
    // The document itself must be the release's (WAICT `mode-document`, an active
    // category). Judged on the RAW bytes as received — before decoding, before the CSP is
    // injected, and before this page can advance the log anchor or put its manifest on
    // the subresource accept list below.
    const dv = documentVerdict(bytes, new URL(d.url).pathname, decision.manifest);
    if (!dv.ok) {
      return refuse(dv.reason, dv.reason === 'no_manifest_match' ? 'the page is not the document the release lists' : 'this page is not part of the release');
    }
    const policed = policeDocument(bytes, decision.manifest);
    if (!policed.ok) return refuse(policed.reason, policed.detail);
    const step = advanceAnchor(site.state, decision.state);
    if (!step.ok) return refuse(step.reason, step.detail);
    // The accepted tree (never smaller, never an equal-size fork — just checked), with what
    // checking the next one incrementally needs; an old `{size, root}` anchor becomes a view.
    site.state = decision.view;
    // Durable BEFORE the page is released: a verified page whose anchor was never stored
    // would let a restart forget it, re-opening rollback to an older log.
    try {
      await saveSites();
    } catch (err) {
      return refuse('storage_failed', `the log anchor could not be saved: ${(err as Error).message}`);
    }
    const list = [decision.manifest, ...(accepted.get(origin) ?? []).filter((m) => m !== decision.manifest)].slice(0, 2);
    accepted.set(origin, list);
    tabs.set(tabId, {
      origin,
      status: 'verified',
      release: decision.leaf.release,
      commit: decision.leaf.commit,
      logSize: decision.state.size,
      witnesses: decision.witnesses,
      blocked: [],
      manifest: decision.manifest,
      checkedAt: Date.now(),
    });
    setBadge(tabId, 'verified');
    record({ origin, event: 'verified', release: decision.leaf.release, leaf: decision.leafIndex, size: decision.state.size });
    return withPolicy(policed);
  });
}

/** Is this response one the release lists, byte for byte? null = not judged (not code, not listed). */
function judgeResource(d: any, hash: string): { verdict: 'ok' | 'mismatch' | 'unlisted' | null; manifest?: WaictManifest } {
  const origin = originOf(d.url)!;
  const path = servedPathOf(new URL(d.url).pathname);
  const notListed = { verdict: CODE_TYPES.has(d.type) ? ('unlisted' as const) : null };
  if (path === null) return notListed;
  const tab = tabs.get(d.tabId);
  const manifests = tab?.manifest ? [tab.manifest] : accepted.get(origin) ?? [];
  const listing = manifests.filter((m) => typeof m.url_hashes[path] === 'string');
  if (!listing.length) return notListed;
  const match = listing.find((m) => m.url_hashes[path] === hash);
  return match ? { verdict: 'ok', manifest: match } : { verdict: 'mismatch' };
}

async function sha256b64u(bytes: Uint8Array): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource));
  let s = '';
  for (const b of h) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Request types that run code or carry a document. */
const CROSS_ORIGIN_REFUSED = new Set(['script', 'sub_frame', 'object', 'xslt']);

/**
 * The enrolled origin this request is made FROM, if it is loading code from a different
 * origin: the page, frame or worker that asked (`originUrl`/`documentUrl`) or any frame
 * above it (`frameAncestors`). Checked on the request itself, not on a tab record, so a
 * frame nested inside a same-origin frame, or a worker's importScripts, is caught too.
 */
function enrolledInitiator(d: any, target: string | null): string | null {
  const from = [d.originUrl, d.documentUrl, ...((d.frameAncestors ?? []) as { url?: string }[]).map((a) => a.url)];
  for (const u of from) {
    const o = typeof u === 'string' ? originOf(u) : null;
    if (o && o !== target && sites.has(o)) return o;
  }
  return null;
}

function onBeforeRequest(d: any): object {
  if (fromExtension(d)) return {};
  const origin = originOf(d.url);
  // Code from ANOTHER origin, asked for by an enrolled page, frame or worker, runs code no
  // log vouches for (and a path-only manifest cannot list it): refused, at any depth. The
  // injected CSP says the same for the page; this also covers nested frames and workers.
  if (CROSS_ORIGIN_REFUSED.has(d.type)) {
    const from = enrolledInitiator(d, origin);
    if (from) {
      record({ origin: from, event: 'cross_origin_refused', type: d.type, url: d.url });
      return { cancel: true };
    }
  }
  if (!origin || !sites.has(origin)) return {};
  const path = new URL(d.url).pathname;
  if (path === '/sw.js') {
    record({ origin, event: 'worker_refused', url: d.url });
    return { cancel: true };
  }
  // Passive content not in the manifest (images, fonts, API calls, media) is not code.
  if (d.type !== 'main_frame' && !CODE_TYPES.has(d.type) && !path.startsWith('/_next/static/')) return {};
  let filter: any;
  try {
    filter = browser.webRequest.filterResponseData(d.requestId);
  } catch (err) {
    // A response this cannot read must not reach the page unread.
    record({ origin, event: 'unfilterable', type: d.type, url: d.url, err: String(err) });
    return d.type === 'main_frame' || CODE_TYPES.has(d.type) ? { cancel: true } : {};
  }
  // Buffer to verify before releasing — but never without bound (audit finding 3).
  const budget = new ByteBudget(d.type === 'main_frame' ? VERIFY_LIMITS.documentBytes : VERIFY_LIMITS.resourceBytes);
  let tooLarge = false;
  filter.ondata = (e: { data: ArrayBuffer }) => {
    if (tooLarge || budget.push(new Uint8Array(e.data))) return;
    // Over budget: fail closed at once — stop buffering, pass none of it through.
    tooLarge = true;
    const detail = `${d.type === 'main_frame' ? 'the page' : path} is over the ${budget.maxBytes}-byte limit a verifier will read`;
    try {
      if (d.type === 'main_frame') {
        block(d.tabId, origin, 'too_large', detail);
        filter.write(notice(origin, 'too_large', detail));
      } else {
        block(d.tabId, origin, 'too_large', detail, d.url);
      }
    } catch (err) {
      record({ origin, event: 'error', url: d.url, err: String(err) });
    } finally {
      filter.close();
    }
  };
  filter.onerror = () => record({ origin, event: 'filter_error', type: d.type, url: d.url, err: filter.error });
  filter.onstop = async () => {
    if (tooLarge) return; // already answered and closed
    const bytes = budget.bytes();
    try {
      if (d.type === 'main_frame') {
        filter.write(await onDocument(d, bytes));
      } else {
        const { verdict, manifest } = judgeResource(d, await sha256b64u(bytes));
        if (verdict === 'mismatch' || verdict === 'unlisted') {
          block(d.tabId, origin, verdict === 'mismatch' ? 'modified_file' : 'unlisted_file', `${path} is ${verdict === 'mismatch' ? 'not the bytes the release lists' : 'not part of the release'}`, d.url);
        } else if (d.type === 'sub_frame' && manifest) {
          // A listed same-origin frame gets the page's CSP: a frame does not inherit its
          // parent's, so without it it could nest another origin's frame or script, or eval.
          // Not an HTML document (e.g. an SVG, which can run script): refused, as a page is.
          const policed = policeDocument(bytes, manifest);
          if (policed.ok) filter.write(withPolicy(policed));
          else block(d.tabId, origin, policed.reason, `${path}: ${policed.detail}`, d.url);
        } else {
          filter.write(bytes);
        }
      }
    } catch (err) {
      record({ origin, event: 'error', url: d.url, err: String(err) });
    } finally {
      filter.close();
    }
  };
  return {};
}

/**
 * Refuse a service worker at ANY path, not only /sw.js: its script fetch (registration or
 * update check) carries a `Service-Worker` request header. A worker's responses never reach
 * the response filter (Firefox does not fire the response events for pages a worker serves),
 * so a registered one would serve pages this verifier never sees. Purge on sight, so even a
 * worker registered earlier is removed at its next update check.
 */
function onBeforeSendHeaders(d: any): object {
  if (fromExtension(d)) return {};
  const origin = originOf(d.url);
  if (!origin || !sites.has(origin)) return {};
  if (!isServiceWorkerScript(d.requestHeaders)) return {};
  record({ origin, event: 'worker_refused', url: d.url });
  void purgeWorkers(origin);
  return { cancel: true };
}

/**
 * A worker's policy comes from its script's RESPONSE, not from the page that started it, so
 * every script from an enrolled origin carries the verifier's policy as a header: no eval,
 * code only from this origin (whose bytes the filter checks). On a classic script the header
 * has no effect; on a dedicated or shared worker it is that worker's policy.
 */
const WORKER_POLICY = "script-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'";
function onScriptHeaders(d: any): object {
  if (fromExtension(d)) return {};
  const origin = originOf(d.url);
  if (!origin || !sites.has(origin)) return {};
  return { responseHeaders: [...(d.responseHeaders ?? []), { name: 'Content-Security-Policy', value: WORKER_POLICY }] };
}

function onHeadersReceived(d: any): object {
  if (d.type !== 'main_frame' || fromExtension(d)) return {};
  const origin = originOf(d.url);
  if (!origin || !sites.has(origin)) return {};
  const h = (d.responseHeaders as { name: string; value?: string }[]).find((x) => x.name.toLowerCase() === 'integrity-policy-waict-v1');
  pendingHeader.set(d.requestId, h?.value ?? null);
  return {};
}

async function enrol(p: SiteProfile): Promise<void> {
  // Roles checked here, at the edge: a witness key pasted as a log key is named now,
  // not discovered later as a confusing refusal.
  for (const k of p.logKeys) parseRoleKey(k, 'log');
  for (const k of p.witnessKeys) parseRoleKey(k, 'witness');
  const origin = originOf(p.origin);
  if (!origin) throw new Error('not an http(s) origin');
  if (p.logPath !== undefined) logUrl(origin, p.logPath, 'checkpoint'); // reject cross-origin / malformed log paths at enrolment
  // A policy that would fail open (minWitnesses 0/NaN, an infinite age) is refused here; one
  // already stored stays enrolled and its pages are refused (`bad_policy`) — never un-enrolled.
  const problem = witnessPolicyProblem({
    minWitnesses: p.minWitnesses ?? MIN_WITNESSES,
    maxCosignatureAgeSeconds: p.maxCosignatureAgeSeconds ?? MAX_COSIGNATURE_AGE_SECONDS,
  });
  if (problem) throw new Error(problem);
  if (p.witnessKeys.length === 0) throw new Error('at least one witness key is required');
  sites.set(origin, { ...p, origin, state: sites.get(origin)?.state ?? null });
  await saveSites();
  await purgeWorkers(origin);
  record({ origin, event: 'enrolled' });
}

browser.runtime.onMessage.addListener(async (msg: any) => {
  switch (msg?.type) {
    case 'status': {
      const t = tabs.get(msg.tabId);
      return { tab: t ? { ...t, manifest: undefined } : null, enrolled: t ? sites.has(t.origin) : false };
    }
    case 'sites':
      return [...sites.values()].map(({ state, ...p }) => ({ ...p, logSize: state?.size ?? null }));
    case 'enrol':
      await enrol(msg.profile as SiteProfile);
      return { ok: true };
    case 'forget':
      sites.delete(msg.origin);
      await saveSites();
      return { ok: true };
    case 'evidence':
      return evidenceLog;
    default:
      return null;
  }
});

browser.tabs.onRemoved.addListener((tabId: number) => tabs.delete(tabId));

/**
 * Until the enrolled sites and their stored log anchors are loaded, nothing is judged
 * against an empty list (which would let an enrolled page through, or check it with no
 * anchor): every listener WAITS for the load. Firefox lets a blocking listener answer with
 * a Promise, and filterResponseData still works after the wait (probed in Firefox 140).
 */
let sitesLoaded = false;
const ready = loadSites().finally(() => {
  sitesLoaded = true;
});
const afterLoad =
  <A>(listener: (d: A) => object) =>
  (d: A): object | Promise<object> =>
    sitesLoaded ? listener(d) : ready.then(() => listener(d));

browser.webRequest.onBeforeRequest.addListener(afterLoad(onBeforeRequest), { urls: ['http://*/*', 'https://*/*'] }, ['blocking']);
browser.webRequest.onBeforeSendHeaders.addListener(afterLoad(onBeforeSendHeaders), { urls: ['http://*/*', 'https://*/*'] }, ['blocking', 'requestHeaders']);
browser.webRequest.onHeadersReceived.addListener(afterLoad(onHeadersReceived), { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }, [
  'blocking',
  'responseHeaders',
]);
browser.webRequest.onHeadersReceived.addListener(afterLoad(onScriptHeaders), { urls: ['http://*/*', 'https://*/*'], types: ['script'] }, ['blocking', 'responseHeaders']);

// Start: once the sites are loaded, unregister their workers and reload their open tabs —
// a page opened before this extension started was not checked.
void ready.then(async () => {
  for (const origin of sites.keys()) await purgeWorkers(origin);
  const open = (await browser.tabs.query({})) as { id: number; url?: string }[];
  for (const t of open) if (t.url && sites.has(originOf(t.url) ?? '')) browser.tabs.reload(t.id).catch(() => {});
  record({ event: 'started', sites: [...sites.keys()] });
});
