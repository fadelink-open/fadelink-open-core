/**
 * FadeLink Verify for desktop Chromium — the extension's service worker (Manifest V3): how
 * Chromium hands the decisions in `engine.ts` the bytes they judge. See PROTOCOL.md.
 *
 * Chromium has no webRequest response filter, so this reads responses with the debugger:
 *
 *   - FAIL CLOSED FIRST. A persistent (dynamic) declarativeNetRequest rule blocks every
 *     request to an enrolled site's host, in every tab and in no tab at all. A tab is let
 *     through (a session rule naming its id) only while the debugger is attached to it
 *     with the Fetch domain enabled. Anything that would reach the site without passing
 *     through this file is blocked, not let through: a tab this could not attach to, a
 *     shared or service worker (they belong to no tab), a request made before this worker
 *     started.
 *   - In an attached tab, every response is paused (CDP `Fetch`, response stage) in the
 *     tab's session and in each frame's or worker's session (`Target.setAutoAttach`, each
 *     child paused until its own interception is on). A response from an enrolled origin
 *     is read within the engine's byte limit and replaced by what the engine returns: the
 *     page with the verifier's CSP written in, the listed bytes, a notice, or nothing.
 *     The browser's cache and the site's service workers are bypassed in attached tabs,
 *     so nothing reaches a page from a store this did not read.
 *   - A navigation to an enrolled site in a tab not yet attached is blocked by the rule;
 *     this attaches to the tab and loads the address again, now under interception. The
 *     same for any address the rule blocks: one that is not of an enrolled origin (a
 *     subdomain, another port) then passes unread instead of staying blocked.
 *   - When this worker starts (browser start, install or update, a crash), it removes
 *     the allow rule, keeps the attachments that outlived it (with interception on
 *     again), attaches to every other tab showing an address the rule blocks, and reloads
 *     them.
 *   - If the enrolled sites cannot be read from storage (`E.health`), the block rule is
 *     left as the browser kept it (it names the sites enrolled before), the allow rule
 *     stays removed and nothing is attached: those sites stay blocked in every tab until
 *     the sites can be read (retried every 30 s, and from the settings page).
 *   - A response is read whole before any of it is passed on, within a byte limit and two
 *     deadlines (less than one read, READ_CHUNK_BYTES, in the idle time; not complete in
 *     time).
 *
 * The debugger shows the browser's "started debugging this browser" bar while attached;
 * cancelling it detaches, and the tab's next load of the site is blocked again until it is
 * attached once more.
 */
import * as E from './engine';
import type { Kind, Status } from './engine';
import { FAIL_LOAD_KEY, TEST } from './testHooks';

declare const chrome: any;

const BLOCK_RULE = 1;
const ALLOW_RULE = 2;
const ALL_TYPES = ['main_frame', 'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'csp_report', 'media', 'websocket', 'webtransport', 'webbundle', 'other'];

/** Tabs whose debugger session is attached with interception on, and their main frame ids. */
const attached = new Map<number, { mainFrame: string }>();
/** Attaches in progress, so two navigations do not attach twice. */
const attaching = new Map<number, Promise<boolean>>();
/**
 * `Sec-Fetch-Dest` of requests in attached tabs, by network request id. The Fetch domain's
 * request headers do not carry it (the network stack adds it later); the Network domain
 * reports the headers as sent. Bounded: the oldest are dropped first.
 */
const dests = new Map<string, string>();
function noteDest(tabId: number, requestId: string, headers: Record<string, string>): void {
  const dest = Object.entries(headers).find(([k]) => k.toLowerCase() === 'sec-fetch-dest')?.[1];
  if (dest === undefined) return;
  dests.set(`${tabId}:${requestId}`, dest);
  if (dests.size > 4096) dests.delete(dests.keys().next().value!);
}

const hostOf = (origin: string) => new URL(origin).hostname;
const enrolledHosts = () => [...new Set([...E.sites.keys()].map(hostOf))];

const ready = E.start({
  loadSites: async () => {
    const got = await chrome.storage.local.get(TEST?.storageSwitch ? ['sites', FAIL_LOAD_KEY] : 'sites');
    if (TEST?.storageSwitch && got[FAIL_LOAD_KEY]) throw new Error('storage could not be read (test switch)');
    return got.sites;
  },
  saveSites: (sites) => chrome.storage.local.set({ sites }),
  setBadge(tabId: number, status: Status | null) {
    if (tabId < 0) return;
    const [text, color] = status === null ? ['', '#6b7280'] : status === 'verified' ? ['✓', '#15803d'] : status === 'tampered' ? ['!', '#b91c1c'] : ['…', '#6b7280'];
    chrome.action.setBadgeText({ tabId, text }).catch(() => {});
    chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  },
  reloadTab: (tabId) => void chrome.tabs.reload(tabId).catch(() => {}),
  purgeWorkers: (origin) => chrome.browsingData.remove({ origins: [origin] }, { serviceWorkers: true, cache: true }),
  clearCache: (origin) => chrome.browsingData.remove({ origins: [origin] }, { cache: true }),
  recovered: () => void startUp(),
});

// ---- The rules: block the enrolled hosts everywhere; allow them only in attached tabs. ----

/**
 * The block is a DYNAMIC rule, which the browser keeps across restarts, so it is in force
 * before this worker runs. It matches hosts and their subdomains (scheme, port and any
 * user name in the address are ignored), so it is wider than the enrolled origins: never
 * narrower. A tab loading anything it blocks is attached (`blockedByRule`). This
 * extension's own reads of the manifest and log come from no tab and are excepted by
 * initiator.
 */
async function syncBlockRule(): Promise<void> {
  // Never from a list that could not be read: the rule as kept names the sites enrolled before.
  if (!E.health.ok) return;
  const hosts = enrolledHosts();
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [BLOCK_RULE],
    addRules: hosts.length
      ? [{ id: BLOCK_RULE, priority: 1, action: { type: 'block' }, condition: { requestDomains: hosts, resourceTypes: ALL_TYPES, excludedInitiatorDomains: [chrome.runtime.id] } }]
      : [],
  });
}

/** Whether the block rule matches an address: an enrolled host or a subdomain of one, any scheme or port. */
function blockedByRule(url: string): boolean {
  let host: string;
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    host = u.hostname;
  } catch {
    return false;
  }
  return enrolledHosts().some((h) => host === h || host.endsWith(`.${h}`));
}

/** The allow rule names exactly the attached tabs (all resource types, main_frame included). */
async function syncAllowRule(): Promise<void> {
  const tabIds = [...attached.keys()];
  const hosts = enrolledHosts();
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [ALLOW_RULE],
    addRules: tabIds.length && hosts.length ? [{ id: ALLOW_RULE, priority: 2, action: { type: 'allow' }, condition: { requestDomains: hosts, tabIds, resourceTypes: ALL_TYPES } }] : [],
  });
}

// ---- Attaching. ----

const send = (target: object, method: string, params: object = {}): Promise<any> => chrome.debugger.sendCommand(target, method, params);
const PATTERNS = { patterns: [{ urlPattern: '*', requestStage: 'Response' }] };

/** Interception on in a session: every response paused, no cache, no site service worker. */
async function intercept(target: object): Promise<void> {
  await send(target, 'Fetch.enable', PATTERNS);
  await send(target, 'Network.enable', { maxTotalBufferSize: 0, maxResourceBufferSize: 0 }).catch(() => {});
  await send(target, 'Network.setCacheDisabled', { cacheDisabled: true }).catch(() => {});
  await send(target, 'Network.setBypassServiceWorker', { bypass: true }).catch(() => {});
}

/** Attach to a tab and turn interception on; true when it is on. On failure the tab stays blocked. */
function attach(tabId: number): Promise<boolean> {
  if (attached.has(tabId)) return Promise.resolve(true);
  const running = attaching.get(tabId);
  if (running) return running;
  const p = (async () => {
    const target = { tabId };
    try {
      await chrome.debugger.attach(target, '1.3');
    } catch (err) {
      E.record({ event: 'attach_failed', tabId, err: String(err) });
      return false;
    }
    try {
      await intercept(target);
      await send(target, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
      const { targetInfo } = await send(target, 'Target.getTargetInfo');
      attached.set(tabId, { mainFrame: targetInfo.targetId });
      await syncAllowRule();
      E.record({ event: 'attached', tabId });
      return true;
    } catch (err) {
      E.record({ event: 'attach_failed', tabId, err: String(err) });
      attached.delete(tabId);
      await syncAllowRule().catch(() => {});
      await chrome.debugger.detach(target).catch(() => {});
      return false;
    }
  })().finally(() => attaching.delete(tabId));
  attaching.set(tabId, p);
  return p;
}

// ---- Reading a paused response. ----

function bytesToB64(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * How much one read of a response body asks for. Chromium answers a read only once it has
 * that many bytes or the end of the body, so the idle deadline can only see whole reads:
 * here "stopped arriving" means less than this much in `responseIdleMs` (64 KiB in 30 s,
 * about 17 kbit/s). Smaller reads see slower links as alive, at more round trips.
 */
const READ_CHUNK_BYTES = 64 * 1024;
const TIMED_OUT = Symbol('timed out');
/** `p`, or TIMED_OUT after `ms` (and `p`'s own outcome, when it comes later, is dropped). */
function within<T>(p: Promise<T>, ms: number): Promise<T | typeof TIMED_OUT> {
  let timer: ReturnType<typeof setTimeout>;
  p.catch(() => {});
  return Promise.race([p, new Promise<typeof TIMED_OUT>((r) => (timer = setTimeout(() => r(TIMED_OUT), ms)))]).finally(() => clearTimeout(timer));
}

/**
 * The response body, read as a stream within `maxBytes` and the deadlines: the bytes,
 * 'large' when it is longer, 'idle' when no bytes came for `idleMs`, 'total' when it was
 * not complete within `totalMs`. On a deadline the stream is closed and the read abandoned.
 */
async function readBody(target: object, requestId: string, maxBytes: number): Promise<Uint8Array | 'large' | 'idle' | 'total'> {
  const { idleMs, totalMs } = E.readDeadlines();
  const end = Date.now() + totalMs;
  const { stream } = await send(target, 'Fetch.takeResponseBodyAsStream', { requestId });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const left = end - Date.now();
      if (left <= 0) return 'total';
      const r = await within(send(target, 'IO.read', { handle: stream, size: READ_CHUNK_BYTES }), Math.min(idleMs, left));
      if (r === TIMED_OUT) return left <= idleMs ? 'total' : 'idle';
      const chunk = r.base64Encoded ? b64ToBytes(r.data) : new TextEncoder().encode(r.data);
      total += chunk.length;
      if (total > maxBytes) return 'large';
      chunks.push(chunk);
      if (r.eof) break;
    }
  } finally {
    await send(target, 'IO.close', { handle: stream }).catch(() => {});
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

const header = (headers: { name: string; value: string }[], name: string): string | null =>
  headers.find((h) => h.name.toLowerCase() === name)?.value ?? null;

/**
 * A response's kind, from the request's `Sec-Fetch-Dest` (what the browser will do with it),
 * not from the debugger's resource type (a worker's script and the tab's icon both arrive as
 * "Other"). Only destinations known to be inert are passive; anything else is code. Without
 * the header, the resource type decides, and "Other" is code.
 */
const PASSIVE_DESTS = new Set(['image', 'font', 'audio', 'video', 'track', 'empty', 'manifest', 'report']);
function kindOf(dest: string | null, resourceType: string, isMainFrame: boolean): Kind {
  if (dest === 'document' || (dest === null && resourceType === 'Document')) return isMainFrame ? 'document' : 'frame';
  if (dest === 'iframe' || dest === 'frame' || dest === 'fencedframe') return 'frame';
  if (dest !== null) return PASSIVE_DESTS.has(dest) ? 'passive' : 'code';
  return ['Image', 'Font', 'Media', 'TextTrack', 'XHR', 'Fetch', 'EventSource', 'Ping', 'CSPViolationReport', 'Manifest'].includes(resourceType) ? 'passive' : 'code';
}

/** The response headers to send with rewritten bytes: the body is new, so no length or encoding. */
function passHeaders(headers: { name: string; value: string }[], extra: { name: string; value: string }[] = []) {
  return [...headers.filter((h) => !/^(content-length|content-encoding|transfer-encoding)$/i.test(h.name)), ...extra];
}

async function onPaused(target: { tabId: number; sessionId?: string }, p: any): Promise<void> {
  const { requestId, request, resourceType, responseStatusCode, responseHeaders = [], frameId, networkId } = p;
  const pass = () => send(target, 'Fetch.continueRequest', { requestId });
  const refuse = () => send(target, 'Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' });
  const url: string = request.url;
  const origin = E.originOf(url);
  if (!origin || !E.sites.has(origin) || responseStatusCode === undefined) return pass();
  // A redirect carries no body to judge; where it leads is paused again on its own.
  if (responseStatusCode >= 300 && responseStatusCode < 400 && header(responseHeaders, 'location')) return pass();
  const reqHeaders: Record<string, string> = Object.fromEntries(Object.entries(request.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
  // A service worker's script: what a worker serves would never pass through here.
  if (reqHeaders['service-worker'] === 'script' || reqHeaders['sec-fetch-dest'] === 'serviceworker') {
    E.record({ origin, event: 'worker_refused', url });
    void E.purgeWorkers(origin);
    return refuse();
  }
  const tab = attached.get(target.tabId);
  const isMainFrame = !target.sessionId && !!tab && frameId === tab.mainFrame;
  const destKey = `${target.tabId}:${networkId}`;
  const dest = reqHeaders['sec-fetch-dest'] ?? dests.get(destKey) ?? null;
  dests.delete(destKey);
  const kind = kindOf(dest, resourceType, isMainFrame);
  const path = new URL(url).pathname;
  if (path === '/sw.js') {
    E.record({ origin, event: 'worker_refused', url });
    return refuse();
  }
  // Passive content not in the manifest (images, fonts, API calls, media) is not code.
  if (kind === 'passive' && !path.startsWith('/_next/static/')) return pass();
  const req = { url, tabId: target.tabId, kind };
  const bytes = await readBody(target, requestId, E.byteLimit(kind));
  if (typeof bytes === 'string') {
    const out = bytes === 'large' ? E.onTooLarge(req, E.byteLimit(kind)) : E.onTooSlow(req, bytes);
    return out ? fulfill(target, requestId, 200, [{ name: 'Content-Type', value: 'text/html; charset=utf-8' }], out) : refuse();
  }
  if (kind === 'document') {
    const out = await E.onDocument(req, header(responseHeaders, 'integrity-policy-waict-v1'), bytes);
    return fulfill(target, requestId, responseStatusCode, passHeaders(responseHeaders), out);
  }
  const out = await E.onResponse(req, bytes);
  if (!out) return refuse();
  // Every script from an enrolled site carries the worker policy (a worker's policy comes
  // from its script's response; on a classic script it has no effect).
  const extra = kind === 'code' && /javascript|ecmascript/i.test(header(responseHeaders, 'content-type') ?? 'javascript') ? [{ name: 'Content-Security-Policy', value: E.WORKER_POLICY }] : [];
  return fulfill(target, requestId, responseStatusCode, passHeaders(responseHeaders, extra), out);
}

const fulfill = (target: object, requestId: string, responseCode: number, responseHeaders: object[], body: Uint8Array) =>
  send(target, 'Fetch.fulfillRequest', { requestId, responseCode, responseHeaders, body: bytesToB64(body) });

// ---- Listeners: registered at the top level, so an event that wakes this worker finds them. ----

chrome.debugger.onEvent.addListener((source: { tabId: number; sessionId?: string }, method: string, params: any) => {
  const target = source.sessionId ? { tabId: source.tabId, sessionId: source.sessionId } : { tabId: source.tabId };
  if (method === 'Target.attachedToTarget') {
    const child = { tabId: source.tabId, sessionId: params.sessionId };
    const type: string = params.targetInfo?.type ?? '';
    void (async () => {
      if (type === 'service_worker') {
        // A service worker belongs to no tab: what it fetches is outside the allow rule (an
        // enrolled site's worker is blocked by the rule), and attached pages bypass workers.
        // Interception is not set up on it (the setup never completes on a waiting worker,
        // which would hold every registration in this tab, any site's).
        await send(child, 'Runtime.runIfWaitingForDebugger').catch(() => {});
        return;
      }
      // A frame or worker in this tab: interception on in its own session BEFORE it runs.
      try {
        await intercept(child);
      } catch (err) {
        // A dedicated worker cannot take Fetch.enable: its requests are paused in its
        // parent's session. Anything else stays paused: nothing it loads goes unread.
        if (type !== 'worker') {
          E.record({ event: 'child_not_intercepted', type, url: params.targetInfo?.url, err: String(err) });
          return;
        }
      }
      await send(child, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true }).catch(() => {});
      await send(child, 'Runtime.runIfWaitingForDebugger').catch(() => {});
    })();
    return;
  }
  if (method === 'Network.requestWillBeSentExtraInfo') return noteDest(source.tabId, params.requestId, params.headers ?? {});
  if (method !== 'Fetch.requestPaused') return;
  void (async () => {
    await ready;
    try {
      await onPaused(target, params);
    } catch (err) {
      // Nothing unread reaches the page.
      E.record({ event: 'error', url: params.request?.url, err: String(err) });
      await send(target, 'Fetch.failRequest', { requestId: params.requestId, errorReason: 'BlockedByClient' }).catch(() => {});
    }
  })();
});

chrome.debugger.onDetach.addListener((source: { tabId?: number }, reason: string) => {
  if (source.tabId === undefined) return;
  attached.delete(source.tabId);
  E.record({ event: 'detached', tabId: source.tabId, reason });
  void syncAllowRule();
});

/**
 * A navigation the block rule stops, in a tab that is not attached: attach, then load it
 * again. An enrolled origin is then checked; anything else the rule matches (a subdomain,
 * another port or scheme) passes unread.
 */
chrome.webNavigation.onBeforeNavigate.addListener((d: { tabId: number; frameId: number; url: string }) => {
  if (d.frameId !== 0 || d.tabId < 0) return;
  void (async () => {
    await ready;
    E.navigated(d.tabId, d.url);
    if (!blockedByRule(d.url) || attached.has(d.tabId)) return;
    if (await attach(d.tabId)) chrome.tabs.update(d.tabId, { url: d.url }).catch(() => {});
  })();
});

chrome.tabs.onRemoved.addListener((tabId: number) => {
  E.forgetTab(tabId);
  if (attached.delete(tabId)) void syncAllowRule();
});

// The address a tab shows, as it changes (navigations are also seen as they start, above).
chrome.tabs.onUpdated.addListener((tabId: number, change: { url?: string }) => {
  if (change.url !== undefined) void ready.then(() => E.navigated(tabId, change.url!));
});

/** An enrolment or a forget changes the hosts both rules name. */
async function sitesChanged(): Promise<void> {
  await syncBlockRule();
  await syncAllowRule();
}

chrome.runtime.onMessage.addListener((msg: any, _sender: unknown, reply: (r: unknown) => void) => {
  ready
    .then(async () => {
      if (TEST?.storageSwitch && msg?.type === 'test:failLoad') {
        await (msg.on ? chrome.storage.local.set({ [FAIL_LOAD_KEY]: true }) : chrome.storage.local.remove(FAIL_LOAD_KEY));
        return { ok: true };
      }
      return E.onMessage(msg, sitesChanged);
    })
    .then(reply, (err: unknown) => reply({ __error: (err as Error).message ?? String(err) }));
  return true; // the reply comes later
});

// The browser starts this worker for an install or update, and at browser start (restored
// tabs), only if it listens for them: the listeners are empty, the start below is the work.
chrome.runtime.onInstalled.addListener(() => {});
chrome.runtime.onStartup.addListener(() => {});

/** The toolbar button for every tab: the sites could not be read, or the normal look. */
function showHealth(): void {
  const ok = E.health.ok;
  chrome.action.setBadgeText({ text: ok ? '' : '!' }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color: '#b91c1c' }).catch(() => {});
  chrome.action.setTitle({ title: ok ? 'FadeLink Verify' : `FadeLink Verify: ${E.UNHEALTHY_MESSAGE} The sites enrolled before stay blocked.` }).catch(() => {});
}

/**
 * Start: no tab is allowed, whatever happens next. Unable to read the enrolled sites, that
 * is all: the block rule stays as the browser kept it, and nothing is attached. Otherwise
 * `startUp`.
 */
void (async () => {
  await ready;
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ALLOW_RULE] });
  showHealth();
  if (!E.health.ok) {
    E.record({ event: 'started', health: E.health });
    (globalThis as any).__fadelinkVerifyReady = true;
    return;
  }
  await startUp();
  (globalThis as any).__fadelinkVerifyReady = true;
})();

/**
 * The rules first (the block for the enrolled hosts). Then the tabs: an attachment from
 * before this worker started (it crashed, or was stopped) outlives it and still pauses
 * every response, for this worker to read, so it is kept, with interception turned on
 * again. Detaching it would let a response paused at that moment go on to the page
 * unread. Every tab showing an address the block rule matches is then attached if it is
 * not, and reloaded: this worker does not know what its page was checked against. Run
 * again when the sites, unreadable at start, are read after all.
 */
async function startUp(): Promise<void> {
  showHealth();
  await syncBlockRule();
  await E.purgeAll();
  const open = (await chrome.tabs.query({})) as { id: number; url?: string; pendingUrl?: string }[];
  let kept = 0;
  for (const t of open) {
    const target = { tabId: t.id };
    // Answers only if this extension is attached to the tab.
    const live = await send(target, 'Target.getTargetInfo').then((r) => r.targetInfo as { targetId: string }, () => null);
    if (!live) continue;
    try {
      await intercept(target);
      await send(target, 'Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: true, flatten: true });
      attached.set(t.id, { mainFrame: live.targetId });
      kept++;
    } catch (err) {
      E.record({ event: 'attach_failed', tabId: t.id, err: String(err) });
      await chrome.debugger.detach(target).catch(() => {});
    }
  }
  await syncAllowRule();
  for (const t of open) {
    if (blockedByRule(t.pendingUrl ?? t.url ?? '') && (await attach(t.id))) chrome.tabs.reload(t.id).catch(() => {});
  }
  E.record({ event: 'started', kept, sites: [...E.sites.keys()] });
}
