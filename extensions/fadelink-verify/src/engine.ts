/**
 * FadeLink Verify — the decisions, with no browser API in them. See PROTOCOL.md.
 *
 * A web app's server sends the code that holds the keys, so a server that is
 * compromised, seized or compelled could send a different client to one person
 * and nobody would know. For each FadeLink site this browser is enrolled in, the
 * extension makes sure the code that arrives is a release the site's public log
 * vouches for, and blocks anything else:
 *
 *   - the page's Integrity-Policy-WAICT-v1 header names the release's manifest;
 *     the manifest, the log's checkpoint (signed, cosigned by witnesses) and its
 *     entries are fetched and judged by the shared policy evaluator
 *     (waict/policy.ts), against what this browser saw before — on first contact the
 *     whole entry list, afterwards only the entry bundles appended since (SPEC §10b);
 *   - every script, worker and stylesheet from the site is read as it arrives and
 *     passed on only if its SHA-256 is the manifest's; anything else is withheld;
 *   - the page's inline scripts and styles must be ones the manifest allows, and
 *     a Content-Security-Policy allowing exactly those is written into the page
 *     straight after its doctype — so whatever the server's own header says, no
 *     other inline code, eval or other origin's script can run;
 *   - the site's service workers are purged and their scripts refused: what a
 *     worker serves would never pass through the check.
 *
 * Once a site is enrolled there is no downgrade: a page without the header, a
 * log that went backwards or forked, a manifest nobody logged — each is blocked.
 *
 * How the bytes are read is the browser's part: `background.ts` (Firefox's webRequest response
 * filters) and `chromium.ts` (the debugger's Fetch domain). Both hand this module a
 * response's bytes and a {@link Kind}, and pass on only what it returns.
 */
import {
  advanceAnchor,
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
  fromBase64,
  fetchCapped,
  witnessPolicyProblem,
  distinctWitnessCount,
  type LogState,
  type LogView,
  type Trust,
  type ViewDecision,
  type WaictManifest,
} from '../../../packages/core/src/waict/index';
import { afterDoctype, inlineElements } from '../../../packages/core/src/waict/html';
import { DEFAULT_SITES } from './sites';
import { readDeadlineOverrides, tuning } from './testHooks';
import { logBundleUrl, logUrl, manifestUrl } from '../../../packages/core/src/waict/wellknown';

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
export interface SiteRecord extends SiteProfile {
  /** The last tree accepted: a view (frontier + this site's leaves) since v0.15, a bare `{size, root}` before. */
  state: LogView | LogState | null;
}

export type Status = 'checking' | 'verified' | 'tampered';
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

/**
 * What a response is, as far as checking goes. Each adapter maps its browser's own
 * request types onto these, and anything it cannot name is `code`, never `passive`.
 *   - `document`: a top-level page (judged as a whole, CSP written in);
 *   - `frame`: a document in a frame (judged as code, and given the page's CSP);
 *   - `code`: script, worker, stylesheet, object, XSLT (must be listed, byte for byte);
 *   - `passive`: images, fonts, media, fetch() (judged only if the release lists the path).
 */
export type Kind = 'document' | 'frame' | 'code' | 'passive';
export interface Req {
  url: string;
  tabId: number;
  kind: Kind;
  /** The tab's navigation count (`navOf`) when the adapter first saw this request or response. */
  seq?: number;
}

/** A withheld file's notice as kept for a worker that starts again (`Platform.keepNotices`). */
export interface KeptNotice {
  tabId: number;
  origin: string;
  reason: string;
  detail: string;
  /** When the file was refused (ms since the epoch): the notice lasts NOTICE_KEEP_MS from then. */
  takenAt: number;
}

/** The browser, as this module needs it. */
export interface Platform {
  loadSites(): Promise<SiteRecord[]>;
  saveSites(sites: SiteRecord[]): Promise<void>;
  /** A tab's badge; null clears it. */
  setBadge(tabId: number, status: Status | null): void;
  reloadTab(tabId: number): void;
  /** Unregister the origin's service workers and empty its caches. */
  purgeWorkers(origin: string): Promise<void>;
  /** Empty the browser's HTTP cache of the origin's responses (or more: Firefox cannot clear one site's). */
  clearCache(origin: string): Promise<void>;
  /** The enrolled sites, unreadable at start (`health`), were read after all: start as a healthy start does. */
  recovered(): void;
  /**
   * Move the stored sites, read but damaged, to a new key (returned), leaving none stored.
   * Only on the person's word, from the settings page (`setAside`).
   */
  setAsideSites(): Promise<string>;
  /**
   * Chromium: keep the notices waiting for a reload, or just shown, where a worker that
   * starts again finds them (`keptNotices`): its service worker can stop at any moment, and
   * what it held in memory goes with it. Session storage, emptied when the browser closes.
   * Firefox has neither: its background page runs as long as the browser does.
   */
  keepNotices?(notices: KeptNotice[]): Promise<void>;
  keptNotices?(): Promise<unknown>;
}

/**
 * Whether the enrolled sites were read from the browser's storage. Until they are, this
 * verifier does not know which sites to check or what it saw before, so it judges nothing
 * and SAVES nothing (a save would write a list without the sites it could not read); each
 * adapter fails closed in its own way (see BROWSERS.md), and the popup and settings say so.
 */
export type Health = { ok: true } | { ok: false; error: string; since: string; damaged: boolean };
export let health: Health = { ok: true };
/** Shown on every page held back while the enrolled sites cannot be read. */
export const UNHEALTHY_MESSAGE = 'FadeLink Verify could not read its saved sites, so it cannot tell which sites to check.';

let P: Platform;
export const sites = new Map<string, SiteRecord>();
const tabs = new Map<number, TabStatus>();
const accepted = new Map<string, WaictManifest[]>(); // origin → manifests accepted lately (a rolling deploy serves two)
const evidenceLog: Record<string, unknown>[] = [];

const now = () => Math.floor(Date.now() / 1000);
export const originOf = (url: string): string | null => {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.origin : null;
  } catch {
    return null;
  }
};

export function record(entry: Record<string, unknown>): void {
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
  const run = saveChain.then(() => {
    // Never write a list this verifier could not read first: it would drop every site in it.
    if (!health.ok) throw new Error(`${UNHEALTHY_MESSAGE} Nothing was saved.`);
    return P.saveSites([...sites.values()]);
  });
  saveChain = run.catch(() => {});
  return run;
}

/** Stored sites that were read, but are not a list of sites (`health.damaged`). */
class DamagedSites extends Error {}

/** A stored list that is not a list of sites is a failure to read it, not an empty list. */
function checkStored(stored: unknown): SiteRecord[] {
  if (stored === undefined || stored === null) return [];
  const strings = (a: unknown) => Array.isArray(a) && a.every((x) => typeof x === 'string');
  const optional = (v: unknown, type: string) => v === undefined || v === null || typeof v === type;
  // Each field as an enrolment writes it: an origin in its canonical form (one that is not
  // would never match a page, and the site would go unchecked), keys as strings.
  // The log state is what a later log must extend: its size a whole number and its root a
  // hash, or nothing (a `size` of "0" would compare as 0 and anchor nothing). A view's other
  // fields are checked where it is used; one that fails is read as this anchor alone.
  const anchor = (st: any) => {
    if (st === undefined || st === null) return true;
    if (typeof st !== 'object' || !Number.isSafeInteger(st.size) || st.size < 0 || typeof st.root !== 'string') return false;
    try {
      return fromBase64(st.root).length === 32;
    } catch {
      return false;
    }
  };
  const site = (p: any) =>
    p && typeof p === 'object' && typeof p.origin === 'string' && originOf(p.origin) === p.origin &&
    strings(p.logKeys) && strings(p.witnessKeys) && optional(p.minWitnesses, 'number') &&
    optional(p.maxCosignatureAgeSeconds, 'number') && optional(p.logPath, 'string') && anchor(p.state);
  if (!Array.isArray(stored) || !stored.every(site)) throw new DamagedSites('the stored sites are not a list of sites');
  return stored as SiteRecord[];
}

const LOAD_ATTEMPTS = 3;
/** While the sites cannot be read, try again this often (and whenever the settings page asks). */
const RETRY_MS = 30_000;
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
let retryTimer: ReturnType<typeof setTimeout> | null = null;

/** Read the stored sites (a few tries: a read can fail once and work the next time). */
async function loadSites(): Promise<boolean> {
  let stored: SiteRecord[] | null = null;
  let error = '';
  let damaged = false;
  for (let i = 0; i < LOAD_ATTEMPTS && stored === null; i++) {
    if (i) await pause(200 * i);
    try {
      stored = checkStored(await P.loadSites());
    } catch (err) {
      error = String(err);
      damaged = err instanceof DamagedSites;
      record({ event: 'load_failed', attempt: i + 1, err: error });
    }
  }
  if (stored === null) {
    if (health.ok) record({ event: 'unhealthy', err: error });
    health = { ok: false, error, since: health.ok ? new Date().toISOString() : health.since, damaged };
    retryTimer ??= setTimeout(() => {
      retryTimer = null;
      void retryLoad();
    }, RETRY_MS);
    return false;
  }
  for (const p of [...DEFAULT_SITES, ...stored]) {
    const prev = sites.get(p.origin);
    sites.set(p.origin, { ...p, state: (p as SiteRecord).state ?? prev?.state ?? null });
    workersRemain.add(p.origin); // until removed (`purgeAll` at start, or the first page)
  }
  if (!health.ok) record({ event: 'healthy' });
  health = { ok: true };
  return true;
}

/** Try to read the sites again; true once they are read. The adapter's own start runs then. */
let retrying: Promise<boolean> | null = null;
export function retryLoad(): Promise<boolean> {
  if (health.ok) return Promise.resolve(true);
  retrying ??= loadSites()
    .then((ok) => {
      if (ok) P.recovered();
      return ok;
    })
    .finally(() => {
      retrying = null;
    });
  return retrying;
}

/**
 * The person's way out when the stored sites were read but are damaged (trying again cannot
 * help): move them to a key of their own, kept, and start with none stored, so the sites
 * built in are checked again and the others must be enrolled again. Never after a failure to
 * READ them (that data may be whole: trying again is the way). Asked for from the settings
 * page only, after it has asked the person to confirm.
 */
export async function setAside(): Promise<{ ok: boolean; key: string; health: Health }> {
  if (health.ok || !health.damaged) throw new Error('Only saved sites that were read and found damaged can be set aside: these could not be read, so try again.');
  const key = await P.setAsideSites();
  record({ event: 'set_aside', key });
  const ok = await retryLoad();
  return { ok, key, health };
}

/**
 * Enrolled origins whose service workers are not known to be gone: every one as the sites
 * are read (a worker registered while this was not running survives a restart), an origin
 * as it is enrolled (in the same step that adds it), and any whose removal failed. A worker
 * could hand a tab a page without it passing through here, so until removing them has
 * worked, a page or frame of the site waits for it (and, in Firefox, is asked for again
 * once it has), and a page that cannot have them removed is refused.
 */
const workersRemain = new Set<string>();

/** Whether the origin's service workers are not known to be gone (not removed yet, or removing them failed). */
export const workersRemainFor = (origin: string): boolean => workersRemain.has(origin);

/** Unregister the origin's service workers and empty its caches; false (and recorded) when that fails. */
export async function purgeWorkers(origin: string): Promise<boolean> {
  try {
    await P.purgeWorkers(origin);
    workersRemain.delete(origin);
    return true;
  } catch (err) {
    workersRemain.add(origin);
    record({ origin, event: 'purge_failed', err: String(err) });
    return false;
  }
}

/**
 * A tab whose page loaded but sent a file that was withheld: its next load of that origin
 * shows why. The notice is KEPT until the load given it is the tab's page (`committed`):
 * a load that takes it and is then replaced by another (two reloads overlapping) leaves it
 * for the load that replaced it. `takenBy` is the navigation count of the load given it
 * last; `takenAt` is when the file was refused. A notice is dropped NOTICE_KEEP_MS after
 * that, shown or not, so neither a missed signal nor a reload that never came can leave a
 * later load of the site showing it.
 */
const showOnReload = new Map<number, { origin: string; reason: string; detail: string; takenBy?: number; takenAt?: number }>();
const NOTICE_KEEP_MS = 30_000;
/**
 * Reloads this verifier asks for as it starts (`reloading`): the tab's navigation count when
 * it asked. A file refused for the page such a reload replaces is still the tab's: the
 * person did not leave the page, this verifier reloaded it.
 */
const ownReload = new Map<number, number>();
/**
 * The notice each tab showed last, and the navigation that showed it: put back if this
 * verifier reloads that same page as it starts, so its own reload does not replace the
 * notice with the page. Only within NOTICE_KEEP_MS of when it was first shown, as for any
 * notice.
 */
const lastShown = new Map<number, { entry: { origin: string; reason: string; detail: string; takenAt?: number }; nav: number }>();

/**
 * The notices a worker that starts again needs (Chromium, `Platform.keepNotices`): each
 * tab's waiting notice, or else the one it showed last while that page is still the tab's,
 * within NOTICE_KEEP_MS of the refusal. Written in order, the newest state each time; a
 * write that fails is recorded, and nothing waits on it longer than it takes.
 */
let noticeWrite: Promise<void> = Promise.resolve();
function keepNotices(): Promise<void> {
  const keep = P?.keepNotices;
  if (!keep) return Promise.resolve();
  noticeWrite = noticeWrite
    .then(() => {
      const now = Date.now();
      const fresh = (at: number | undefined): at is number => at !== undefined && now - at <= NOTICE_KEEP_MS;
      const list: KeptNotice[] = [];
      for (const [tabId, w] of showOnReload) if (fresh(w.takenAt)) list.push({ tabId, origin: w.origin, reason: w.reason, detail: w.detail, takenAt: w.takenAt });
      for (const [tabId, l] of lastShown) {
        if (showOnReload.has(tabId) || l.nav !== navOf(tabId) || !fresh(l.entry.takenAt)) continue;
        list.push({ tabId, origin: l.entry.origin, reason: l.entry.reason, detail: l.entry.detail, takenAt: l.entry.takenAt });
      }
      return keep(list);
    })
    .catch((err) => record({ event: 'notices_not_kept', err: String(err) }));
  return noticeWrite;
}

/**
 * As the sites are read: the notices a worker before this one kept, each waiting for the
 * tab's next load of its site (the reload this verifier makes as it starts), if still within
 * NOTICE_KEEP_MS and the site still enrolled. What is not well-formed is ignored.
 */
async function restoreNotices(): Promise<void> {
  if (!P.keptNotices) return;
  let kept: unknown;
  try {
    kept = await P.keptNotices();
  } catch (err) {
    record({ event: 'notices_not_read', err: String(err) });
    return;
  }
  const now = Date.now();
  for (const n of Array.isArray(kept) ? (kept as Partial<KeptNotice>[]) : []) {
    if (!n || !Number.isInteger(n.tabId) || n.tabId! < 0 || typeof n.origin !== 'string' || typeof n.reason !== 'string' || typeof n.detail !== 'string') continue;
    if (typeof n.takenAt !== 'number' || !(now - n.takenAt <= NOTICE_KEEP_MS) || n.takenAt > now) continue;
    if (!sites.has(n.origin) || showOnReload.has(n.tabId!)) continue;
    showOnReload.set(n.tabId!, { origin: n.origin, reason: n.reason, detail: n.detail, takenAt: n.takenAt });
  }
  await keepNotices(); // what was not taken back is not kept either
}

/**
 * The tabs open as an adapter starts (Chromium): a notice taken back for a tab that is gone,
 * or that shows another origin now (it moved while no worker ran), is dropped.
 */
export function tabsAtStart(open: readonly { id: number; url: string }[]): void {
  const at = new Map(open.map((t) => [t.id, originOf(t.url)]));
  let dropped = false;
  for (const [id, w] of showOnReload) {
    if (at.get(id) === w.origin) continue;
    showOnReload.delete(id);
    dropped = true;
  }
  if (dropped) void keepNotices();
}
/**
 * The origin of the page each tab is navigating to or showing (null: not http(s)), as the
 * adapters report every top-level navigation (`navigated`). Absent until the first one is
 * seen (a tab opened before this started).
 */
const topOrigin = new Map<number, string | null>();
/**
 * Each tab's top-level navigations, counted as they start: a page check that finishes
 * after a newer navigation started says nothing about the tab (no status, badge or block).
 */
const navSeq = new Map<number, number>();
/** A tab's navigation count now: an adapter takes it as a request starts and passes it as `Req.seq`. */
export const navOf = (tabId: number): number => navSeq.get(tabId) ?? 0;
/** Whether no navigation has started in the tab since `req` was seen. */
const stillCurrent = (req: Req): boolean => req.seq === undefined || navOf(req.tabId) === req.seq;
/** Whether the only navigation since `req` was seen is a reload this verifier asked for as it started. */
const replacedByOwnReload = (req: Req): boolean =>
  req.seq !== undefined && ownReload.get(req.tabId) === req.seq && navOf(req.tabId) === req.seq + 1;

/**
 * The adapter is about to reload a tab as it starts (its page was not checked by this
 * start). A file the page asked for that is refused meanwhile still marks the tab and
 * waits for the reload, as it would have without it.
 */
export function reloading(tabId: number): void {
  if (tabId < 0) return;
  ownReload.set(tabId, navOf(tabId));
  // The page is a notice this verifier showed: the reload shows it again.
  const last = lastShown.get(tabId);
  const fresh = last?.entry.takenAt === undefined || Date.now() - last.entry.takenAt <= NOTICE_KEEP_MS;
  if (last && fresh && last.nav === navOf(tabId) && !showOnReload.has(tabId)) {
    showOnReload.set(tabId, { ...last.entry });
    void keepNotices();
  }
}

/**
 * A top-level page became the tab's, as the adapter hears it (Chromium: the navigation
 * committed; Firefox: the tab finished loading). A waiting notice the load now showing
 * was given has been seen: it is dropped. One given to an earlier load (replaced before it
 * committed) stays for the load that replaced it.
 */
export function committed(tabId: number, url: string): void {
  const w = showOnReload.get(tabId);
  if (!w || w.takenBy === undefined) return;
  if (originOf(url) !== w.origin) {
    showOnReload.delete(tabId);
    void keepNotices();
    return;
  }
  if (w.takenBy !== navOf(tabId)) return;
  if (ownReload.get(tabId) === navOf(tabId)) {
    // This verifier has asked to reload this very page (as it starts): that reload shows it again.
    w.takenBy = undefined;
    return;
  }
  showOnReload.delete(tabId);
  lastShown.set(tabId, { entry: { origin: w.origin, reason: w.reason, detail: w.detail, takenAt: w.takenAt }, nav: navOf(tabId) });
  void keepNotices();
}
/**
 * A file refused for `req`: the tab is told (status, badge, a reload to show why) only if
 * the page that asked for it is still the tab's; a file a page already left asked for is
 * recorded only.
 */
function blockFile(req: Req, origin: string, reason: string, detail: string): void {
  if (stillCurrent(req) || replacedByOwnReload(req)) block(req.tabId, origin, reason, detail, req.url);
  else record({ origin, event: 'blocked', reason, detail, url: req.url, superseded: true });
}

/**
 * A top-level navigation in a tab, reported by the adapter as it starts (`starting`), and
 * again as the address changes. What this verifier said about the page before no longer
 * describes the tab: a navigation that starts clears the status and its badge (the new
 * page's check sets them again), and so does an address of another origin; a notice
 * waiting for a reload of another origin is dropped. A navigation that never completes (a
 * download) clears them too; the page left showing is then simply not described.
 */
export function navigated(tabId: number, url: string, starting = true): void {
  if (tabId < 0) return;
  const origin = originOf(url);
  topOrigin.set(tabId, origin);
  if (starting) navSeq.set(tabId, (navSeq.get(tabId) ?? 0) + 1);
  const t = tabs.get(tabId);
  if (t && (starting || t.origin !== origin)) {
    tabs.delete(tabId);
    P.setBadge(tabId, null);
  }
  let changed = false;
  const waiting = showOnReload.get(tabId);
  if (waiting && waiting.origin !== origin) {
    showOnReload.delete(tabId);
    changed = true;
  }
  // A notice the tab showed belongs to that load: once another starts, it is not put back.
  if (starting && lastShown.delete(tabId)) changed = true;
  if (changed) void keepNotices();
}

/**
 * Record a block. A page refused as a whole is replaced, there and then, by the
 * notice (onDocument returns it). A file withheld from a page that already loaded
 * leaves that page broken, so the tab is reloaded and the reload shows the notice
 * — the tab stays at the site's address, which is where the person looks.
 *
 * A file withheld from ANOTHER site's page (one that loads this site's script, or frames
 * it) is recorded only: that page is not this site's, so it gets no status or badge from
 * it and is not reloaded (a reload would load the same file and be refused again).
 */
export function block(tabId: number, origin: string, reason: string, detail: string, url?: string): void {
  record({ origin, event: 'blocked', reason, detail, url });
  const top = topOrigin.get(tabId);
  if (url && top !== undefined && top !== origin) return;
  const t = tabs.get(tabId) ?? { origin, status: 'tampered' as Status, blocked: [], checkedAt: Date.now() };
  t.status = 'tampered';
  t.reason ??= reason;
  t.detail ??= detail;
  if (url) t.blocked.push(url);
  tabs.set(tabId, t);
  P.setBadge(tabId, 'tampered');
  if (url && tabId >= 0 && !showOnReload.has(tabId)) {
    const waiting: { origin: string; reason: string; detail: string; takenBy?: number; takenAt?: number } = { origin, reason, detail, takenAt: Date.now() };
    showOnReload.set(tabId, waiting);
    // The refused copy may sit in the browser's cache (a plain fetch() of a script's URL is
    // passive, so it is not read, and the server can give it a long life): empty the cache
    // first, so the site is not kept blocked by bytes its server no longer sends. Then
    // reload, unless another load (one this verifier asked for as it started) has shown the
    // notice meanwhile: reloading then would replace the notice with the page. The notice is
    // kept for a worker that starts again (Chromium) before the reload is asked for: should
    // this one stop before the reload shows it, the next shows it with its own.
    void Promise.all([P.clearCache(origin).catch((err) => record({ origin, event: 'cache_clear_failed', err: String(err) })), keepNotices()]).finally(() => {
      if (showOnReload.get(tabId) === waiting && waiting.takenBy === undefined) P.reloadTab(tabId);
    });
  }
}

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
/** What a blocked tab shows instead of the site: our own page, which runs nothing. */
export function notice(origin: string, reason: string, detail: string): Uint8Array {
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
  if (reason === 'workers_remain') {
    return encoder.encode(
      `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
        `<title>Blocked by FadeLink Verify</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}h1{color:#b91c1c}</style>` +
        `<main data-fadelink-verify-blocked="workers_remain"><h1>FadeLink Verify blocked this page</h1>` +
        `<p>FadeLink Verify could not remove ${escapeHtml(origin)}'s service workers. A worker can hand the browser a page that FadeLink Verify never reads, so this page is not shown, nor any of the site's pages that reach FadeLink Verify, until they are removed. Nothing it sent was run.</p>` +
        `<p>Reloading tries again. If it keeps happening, clear the site's data in the browser's settings.</p></main>`,
    );
  }
  // Too large, too slow, or too much at once: not read whole, so not judged (and not run); not evidence of tampering.
  const unread = reason === 'too_large' || reason === 'too_slow' || reason === 'too_much_at_once';
  return encoder.encode(
    `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
      `<title>Blocked by FadeLink Verify</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}h1{color:#b91c1c}</style>` +
      `<main data-fadelink-verify-blocked="${escapeHtml(reason)}"><h1>FadeLink Verify blocked this page</h1>` +
      (unread
        ? `<p>${escapeHtml(origin)} sent something this verifier could not read whole, so it could not check it. Nothing it sent was run.</p>`
        : `<p>${escapeHtml(origin)} sent code that is not a release its public log vouches for. Nothing it sent was run.</p>`) +
      `<p><strong>${escapeHtml(reason)}</strong>: ${escapeHtml(detail)}</p>` +
      (unread
        ? `<p>Reloading may help if the connection was slow. If it keeps happening, tell the site's operator.</p></main>`
        : `<p>Do not enter anything into this site until it is explained. Its operator, or anyone you trust, can verify what it serves against its public transparency log.</p></main>`),
  );
}

/**
 * What a page shows while the enrolled sites cannot be read (`health`): our own page, which
 * runs nothing. Firefox holds every http(s) page this way, since any could be an enrolled
 * site's; Chromium's persistent rule keeps blocking the sites enrolled before.
 */
export function holdNotice(): Uint8Array {
  const error = health.ok ? '' : health.error;
  return encoder.encode(
    `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
      `<title>Held back by FadeLink Verify</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}h1{color:#b91c1c}</style>` +
      `<main data-fadelink-verify-blocked="storage_unavailable"><h1>FadeLink Verify is holding pages back</h1>` +
      `<p>${escapeHtml(UNHEALTHY_MESSAGE)} Any page could be one of them, so none is shown until it can: nothing this page sent was run.</p>` +
      `<p><strong>storage_unavailable</strong>: ${escapeHtml(error)}</p>` +
      `<p>It tries again every 30 seconds. Its settings page (from the toolbar button) can try again now. To browse without it, turn the extension off: the sites you enrolled are then not checked.</p></main>`,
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

/** The verifier's CSP for a policed document (also written into it, below). */
export const documentPolicy = (p: Extract<Policed, { ok: true }>): string => verifyPolicy(p.scripts, p.styles);

/** The document with the verifier's CSP written in straight after its doctype. */
const withPolicy = (p: Extract<Policed, { ok: true }>): Uint8Array =>
  encoder.encode(p.html.slice(0, p.at) + `<meta http-equiv="Content-Security-Policy" content="${documentPolicy(p)}">` + p.html.slice(p.at));

/**
 * A top-level document, judged whole: the bytes to show instead — the release's page with
 * the verifier's CSP written in, or a notice. `header` is the page's
 * Integrity-Policy-WAICT-v1 response header (null when absent).
 */
export async function onDocument(req: { url: string; tabId: number; seq?: number }, header: string | null, bytes: Uint8Array): Promise<Uint8Array> {
  if (!health.ok) return holdNotice(); // the adapters hold first; this is the backstop
  const origin = originOf(req.url)!;
  const siteAtStart = sites.get(origin)!;
  const tabId = req.tabId;
  // A load that a newer navigation in the tab has replaced (`seq`) still gets its verdict,
  // but says nothing about the tab: no status, badge or block, and it leaves a waiting
  // notice for the load that replaced it.
  const seq = req.seq ?? navOf(tabId);
  const current = () => navOf(tabId) === seq;
  let shown = current() ? showOnReload.get(tabId) : undefined;
  if (shown && (shown.origin !== origin || (shown.takenAt !== undefined && Date.now() - shown.takenAt > NOTICE_KEEP_MS))) {
    showOnReload.delete(tabId);
    shown = undefined;
    void keepNotices();
  }
  if (shown) {
    // Kept until this load commits (`committed`): if it is replaced first, the next load shows it.
    shown.takenBy = seq;
    shown.takenAt ??= Date.now();
    topOrigin.set(tabId, origin);
    tabs.set(tabId, { origin, status: 'tampered', reason: shown.reason, detail: shown.detail, blocked: [], checkedAt: Date.now() });
    P.setBadge(tabId, 'tampered');
    return notice(origin, shown.reason, shown.detail);
  }
  if (current()) {
    topOrigin.set(tabId, origin);
    tabs.set(tabId, { origin, status: 'checking', blocked: [], checkedAt: Date.now() });
    P.setBadge(tabId, 'checking');
  }
  const refuse = (reason: string, detail: string) => {
    if (current()) block(tabId, origin, reason, detail);
    else record({ origin, event: 'blocked', reason, detail, superseded: true });
    return notice(origin, reason, detail);
  };
  if (workersRemain.has(origin) && !(await purgeWorkers(origin))) {
    return refuse('workers_remain', "the site's service workers could not be removed, so a page could reach this tab without being read (tried again on every load)");
  }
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
    const dv = documentVerdict(bytes, new URL(req.url).pathname, decision.manifest);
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
    if (!current()) {
      record({ origin, event: 'verified', release: decision.leaf.release, superseded: true });
      return withPolicy(policed);
    }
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
    P.setBadge(tabId, 'verified');
    record({ origin, event: 'verified', release: decision.leaf.release, leaf: decision.leafIndex, size: decision.state.size });
    return withPolicy(policed);
  });
}

/** Is this response one the release lists, byte for byte? null = not judged (not code, not listed). */
function judgeResource(req: Req, hash: string): { verdict: 'ok' | 'mismatch' | 'unlisted' | null; manifest?: WaictManifest } {
  const origin = originOf(req.url)!;
  const path = servedPathOf(new URL(req.url).pathname);
  const notListed = { verdict: req.kind === 'code' || req.kind === 'frame' ? ('unlisted' as const) : null };
  if (path === null) return notListed;
  const tab = tabs.get(req.tabId);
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

/**
 * A response from an enrolled origin that is not a top-level document: the bytes to pass
 * on (a listed frame gets the page's CSP written in), or null when it is withheld (and
 * recorded as a block).
 */
export async function onResponse(req: Req, bytes: Uint8Array): Promise<Uint8Array | null> {
  if (!health.ok) return null;
  const origin = originOf(req.url)!;
  const path = new URL(req.url).pathname;
  const { verdict, manifest } = judgeResource(req, await sha256b64u(bytes));
  if (verdict === 'mismatch' || verdict === 'unlisted') {
    blockFile(req, origin, verdict === 'mismatch' ? 'modified_file' : 'unlisted_file', `${path} is ${verdict === 'mismatch' ? 'not the bytes the release lists' : 'not part of the release'}`);
    return null;
  }
  if (req.kind === 'frame' && manifest) {
    // A listed same-origin frame gets the page's CSP: a frame does not inherit its
    // parent's, so without it it could nest another origin's frame or script, or eval.
    // Not an HTML document (e.g. an SVG, which can run script): refused, as a page is.
    const policed = policeDocument(bytes, manifest);
    if (policed.ok) return withPolicy(policed);
    blockFile(req, origin, policed.reason, `${path}: ${policed.detail}`);
    return null;
  }
  return bytes;
}

/** A response over the byte limit: the notice to show for a document, null for anything else (withheld). */
export function onTooLarge(req: Req, maxBytes: number): Uint8Array | null {
  const origin = originOf(req.url)!;
  const detail = `${req.kind === 'document' ? 'the page' : new URL(req.url).pathname} is over the ${maxBytes}-byte limit a verifier will read`;
  if (req.kind === 'document') {
    if (stillCurrent(req)) block(req.tabId, origin, 'too_large', detail);
    else record({ origin, event: 'blocked', reason: 'too_large', detail, superseded: true });
    return notice(origin, 'too_large', detail);
  }
  blockFile(req, origin, 'too_large', detail);
  return null;
}

/** The byte limit a verifier reads for a response of this kind. */
export const byteLimit = (kind: Kind): number => (kind === 'document' ? VERIFY_LIMITS.documentBytes : VERIFY_LIMITS.resourceBytes);

/**
 * The most bytes held at once for responses being read, in every tab together. Each
 * response is read whole within its own limit (`byteLimit`); this bounds them together, so
 * that many responses at once cannot make the browser hold more. It is at least the
 * largest single limit, so one response on its own always fits. Only the bytes of
 * responses being read count: this verifier's own reads of a manifest or log have their
 * own limits (VERIFY_LIMITS).
 */
export const HELD_BYTES_LIMIT = 256 * 1024 * 1024;
let heldTotal = 0;
const heldLimit = (): number => tuning.held ?? HELD_BYTES_LIMIT;
/** The bytes held now for responses being read. */
export const heldNow = (): number => heldTotal;
/**
 * One response's share of what is held: `take` before keeping a chunk (false, and nothing
 * taken, when the total would pass the limit); `release` once the response has been
 * answered, on every path (judging included: the bytes are held until then). A second
 * `release` does nothing.
 */
export class Held {
  private n = 0;
  private released = false;
  take(bytes: number): boolean {
    if (this.released || heldTotal + bytes > heldLimit()) return false;
    heldTotal += bytes;
    this.n += bytes;
    return true;
  }
  release(): void {
    if (this.released) return;
    this.released = true;
    heldTotal -= this.n;
    this.n = 0;
  }
}

/**
 * A response not read whole because the responses being read at once already hold the most
 * this verifier holds (`HELD_BYTES_LIMIT`): the notice for a page, null for anything else
 * (withheld). Not evidence of tampering.
 */
export function onTooMuchHeld(req: Req): Uint8Array | null {
  const origin = originOf(req.url)!;
  const what = req.kind === 'document' ? 'the page' : new URL(req.url).pathname;
  const detail = `${what} was not read whole: the responses being read at once already hold the most this verifier holds (${heldLimit()} bytes)`;
  if (req.kind === 'document') {
    if (stillCurrent(req)) block(req.tabId, origin, 'too_much_at_once', detail);
    else record({ origin, event: 'blocked', reason: 'too_much_at_once', detail, superseded: true });
    return notice(origin, 'too_much_at_once', detail);
  }
  blockFile(req, origin, 'too_much_at_once', detail);
  return null;
}

/** How long a response may go without new bytes, and take in all, before it is given up. */
export const readDeadlines = (): { idleMs: number; totalMs: number } => ({
  idleMs: readDeadlineOverrides.idleMs ?? VERIFY_LIMITS.responseIdleMs,
  totalMs: readDeadlineOverrides.totalMs ?? VERIFY_LIMITS.responseTotalMs,
});

/** A response that stopped, or trickled, past a deadline: the notice for a page, null for anything else (withheld). */
export function onTooSlow(req: Req, which: 'idle' | 'total'): Uint8Array | null {
  const origin = originOf(req.url)!;
  const { idleMs, totalMs } = readDeadlines();
  const what = req.kind === 'document' ? 'the page' : new URL(req.url).pathname;
  const detail =
    which === 'idle'
      ? `${what} stopped arriving: too little came in ${idleMs / 1000} s (a verifier reads it whole before passing any of it on)`
      : `${what} did not arrive in full within ${totalMs / 1000} s (a verifier reads it whole before passing any of it on)`;
  if (req.kind === 'document') {
    if (stillCurrent(req)) block(req.tabId, origin, 'too_slow', detail);
    else record({ origin, event: 'blocked', reason: 'too_slow', detail, superseded: true });
    return notice(origin, 'too_slow', detail);
  }
  blockFile(req, origin, 'too_slow', detail);
  return null;
}

/**
 * The enrolled origin a request is made FROM, if it is loading code from a different
 * origin: `from` is every URL the browser says it comes from (the page, frame or worker
 * that asked, and the frames above it).
 */
export function enrolledInitiator(from: readonly (string | undefined)[], target: string | null): string | null {
  for (const u of from) {
    const o = typeof u === 'string' ? originOf(u) : null;
    if (o && o !== target && sites.has(o)) return o;
  }
  return null;
}

/**
 * A worker's policy comes from its script's RESPONSE, not from the page that started it, so
 * every script from an enrolled origin carries the verifier's policy as a header: no eval,
 * code only from this origin (whose bytes are checked). On a classic script the header has
 * no effect; on a dedicated or shared worker it is that worker's policy.
 */
export const WORKER_POLICY = "script-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'";

/** What an enrolment is checked against before anything changes; the site's origin. */
function checkProfile(p: SiteProfile): string {
  if (!health.ok) throw new Error(`${UNHEALTHY_MESSAGE} Nothing can be added until it can: try again from the settings page.`);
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
  // Witnesses are counted as SPEC §10 counts them (keys sharing a name, or a key under two
  // names, are one witness): a requirement the enrolled keys can never meet is refused now.
  const min = p.minWitnesses ?? MIN_WITNESSES;
  const witnesses = distinctWitnessCount(p.witnessKeys.map((k) => ({ name: k.split('+')[0]!, keyB64: k.split('+').slice(2).join('+') })));
  if (min > witnesses)
    throw new Error(`${min} cosignatures required, but these witness keys belong to ${witnesses} witness${witnesses === 1 ? '' : 'es'}: it could never be met`);
  return origin;
}

export async function enrol(p: SiteProfile): Promise<void> {
  const origin = checkProfile(p);
  const before = sites.get(origin);
  const acceptedBefore = accepted.get(origin);
  accepted.delete(origin); // releases accepted under keys enrolled before vouch for nothing now
  // Enrolled and its workers not yet removed, in one step: a page asked for from here on
  // waits for their removal (see `workersRemain`).
  sites.set(origin, { ...p, origin, state: before?.state ?? null });
  workersRemain.add(origin);
  try {
    await saveSites();
  } catch (err) {
    undoEnrol(origin, before, acceptedBefore); // not saved: not enrolled, here either
    throw err;
  }
  await purgeWorkers(origin);
  record({ origin, event: 'enrolled' });
}

/**
 * Put a site back as it was before an enrolment that did not complete: its earlier record,
 * with the log state as it is now (a page checked meanwhile may have moved it on; it only
 * ever grows), and what had been accepted under its keys, which are its keys again; or no
 * record, for a site that was not enrolled.
 */
function undoEnrol(origin: string, before: SiteRecord | undefined, acceptedBefore: WaictManifest[] | undefined): void {
  if (before) {
    sites.set(origin, { ...before, state: sites.get(origin)?.state ?? before.state });
    if (acceptedBefore) accepted.set(origin, acceptedBefore);
    else accepted.delete(origin);
  } else {
    sites.delete(origin);
    accepted.delete(origin);
    workersRemain.delete(origin);
  }
}

/**
 * The popup's and options page's questions. `after` tells the adapter of a change to the
 * sites: 'enrolling' BEFORE an enrolment is saved (Chromium adds the site to its block rule
 * then, so there is no moment when the site is enrolled and not blocked; if that fails,
 * nothing is enrolled), 'enrolled' once it is saved, 'forgotten' once a forget is saved or
 * an enrolment is undone. `from` is the address of the page that asked.
 */
export type SitesEvent = 'enrolling' | 'enrolled' | 'forgotten';
export async function onMessage(msg: any, after?: (event: SitesEvent, origin: string) => Promise<void>, from?: string): Promise<unknown> {
  switch (msg?.type) {
    case 'status': {
      // What was decided about the page the tab shows NOW: the asker gives the tab's
      // address, and a status for another origin, or for a site no longer enrolled, is none.
      if (!health.ok) return { health, tab: null, enrolled: false };
      const here = typeof msg.url === 'string' ? originOf(msg.url) : null;
      const t = tabs.get(msg.tabId);
      const current = t && here !== null && t.origin === here && sites.has(here) ? t : null;
      return { health, tab: current ? { ...current, manifest: undefined } : null, enrolled: here !== null && sites.has(here) };
    }
    case 'health':
      return health;
    case 'retry':
      return { ok: await retryLoad(), health };
    case 'setAside':
      if (msg.confirmed !== true || !/^(moz|chrome)-extension:\/\/[^/]+\/options\.html(?:[?#]|$)/.test(from ?? '')) {
        throw new Error('Setting the saved sites aside is done from the settings page, after confirming.');
      }
      return setAside();
    case 'sites':
      return [...sites.values()].map(({ state, ...p }) => ({ ...p, logSize: state?.size ?? null }));
    case 'enrol': {
      const origin = checkProfile(msg.profile as SiteProfile);
      const before = sites.get(origin);
      const acceptedBefore = accepted.get(origin);
      try {
        await after?.('enrolling', origin);
      } catch (err) {
        await after?.('forgotten', origin).catch(() => {}); // the rules as they were (best effort)
        record({ origin, event: 'enrol_refused', err: String(err) });
        throw new Error(`the browser could not be set to check ${origin} (${(err as Error).message ?? err}), so it was not added`);
      }
      try {
        await enrol(msg.profile as SiteProfile);
      } catch (err) {
        await after?.('forgotten', origin).catch(() => {}); // not enrolled: the rules as they were (best effort)
        throw err;
      }
      try {
        await after?.('enrolled', origin);
      } catch (err) {
        // The browser could not be set up for the site (Chromium: its block rule): enrolled
        // but not blocked, its pages could load unread. So it is not enrolled after all.
        undoEnrol(origin, before, acceptedBefore);
        // If this save fails, storage keeps the enrolment: the next start then reads it and
        // blocks the site as it checks it (enrolled and blocked, never one without the other).
        await saveSites().catch((e) => record({ origin, event: 'enrol_undo_unsaved', err: String(e) }));
        await after?.('forgotten', origin).catch(() => {}); // the rules again, as they were (best effort)
        record({ origin, event: 'enrol_undone', err: String(err) });
        throw new Error(`the browser could not be set to check ${origin} (${(err as Error).message ?? err}), so it was not added`);
      }
      return { ok: true };
    }
    case 'forget':
      if (!health.ok) throw new Error(`${UNHEALTHY_MESSAGE} Nothing can be removed until it can.`);
      sites.delete(msg.origin);
      forgetOrigin(msg.origin);
      await saveSites();
      await after?.('forgotten', msg.origin);
      return { ok: true };
    case 'evidence':
      return evidenceLog;
    default:
      return null;
  }
}

export const forgetTab = (tabId: number): void => {
  tabs.delete(tabId);
  topOrigin.delete(tabId);
  const had = showOnReload.delete(tabId);
  ownReload.delete(tabId);
  if (lastShown.delete(tabId) || had) void keepNotices();
};

/** A site no longer enrolled: nothing said about it stays on show, and nothing accepted for it vouches. */
function forgetOrigin(origin: string): void {
  for (const [id, t] of tabs) {
    if (t.origin !== origin) continue;
    tabs.delete(id);
    P.setBadge(id, null);
  }
  for (const [id, w] of showOnReload) if (w.origin === origin) showOnReload.delete(id);
  for (const [id, l] of lastShown) if (l.entry.origin === origin) lastShown.delete(id);
  void keepNotices();
  accepted.delete(origin);
  workersRemain.delete(origin);
}

/**
 * Until the enrolled sites and their stored log anchors are loaded, nothing is judged
 * against an empty list (which would let an enrolled page through, or check it with no
 * anchor): every listener WAITS for `ready`.
 */
export let loaded = false;
let readyPromise: Promise<void> | null = null;
/**
 * Load the sites. `ready` settles either way, so nothing waits for ever: the adapters then
 * read `health`, and while it is not ok they fail closed (and the engine judges nothing).
 */
export function start(platform: Platform): Promise<void> {
  P = platform;
  readyPromise ??= loadSites()
    .then((ok) => (ok ? restoreNotices() : undefined))
    .finally(() => {
      loaded = true;
    });
  return readyPromise;
}
export const purgeAll = async (): Promise<void> => {
  for (const origin of sites.keys()) await purgeWorkers(origin);
};
