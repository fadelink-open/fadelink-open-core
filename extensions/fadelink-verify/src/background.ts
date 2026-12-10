/**
 * FadeLink Verify for Firefox — the background page: how Firefox hands the decisions
 * in `engine.ts` the bytes they judge. See PROTOCOL.md.
 *
 *   - every response from an enrolled site that is a page, a frame or code is read as
 *     it arrives (webRequest.filterResponseData, which only Firefox has), within a byte
 *     limit and two deadlines, and only what the engine returns is passed on;
 *   - code from ANOTHER origin, asked for by an enrolled page, frame or worker, is
 *     cancelled before it is sent;
 *   - a service worker's script is refused at any path: what a worker serves never
 *     passes through this filter (measured in Firefox 157 for /sw.js; refusal at any
 *     path, via the Service-Worker request header, is exercised in Firefox 140.7 ESR by
 *     tests/browser/, with a negative control);
 *   - every script from an enrolled site carries the worker policy as a header;
 *   - an enrolled site's service workers are not known to be gone until removing them has
 *     worked (as the sites are read, and as a site is enrolled): until then a page or frame
 *     of the site waits for their removal before it is asked for (measured in Firefox 140:
 *     a worker registered while this was not running then answers nothing);
 *   - an enrolled site's page is sent as `Cache-Control: no-store`, so Firefox does not
 *     keep it in its back/forward cache: going back to it loads it again, and checks it;
 *   - the bytes held for responses being read are limited in all, not only each (`E.Held`);
 *   - if the enrolled sites cannot be read from storage (`E.health`), Firefox keeps no
 *     other record of which sites they are, so EVERY http(s) page is held behind a notice
 *     and code is refused, until they can be read (retried every 30 s, and from the
 *     settings page). Tabs already open are reloaded into that state, as an enrolled
 *     site's tabs are at a healthy start: a page that loaded before this was not checked.
 */
import { ByteBudget } from '../../../packages/core/src/waict/index';
import { isServiceWorkerScript } from '../../../packages/core/src/waict/wellknown';
import * as E from './engine';
import type { Kind, Req, Status } from './engine';
import { beforeLoad, extraMessage, tuning } from './testHooks';
import { setAside } from './sites';

// Firefox's WebExtension API, untyped here to keep the extension free of
// dependencies; every use below is checked by the end-to-end suite.
declare const browser: any;

export type { SiteProfile } from './engine';

const pendingHeader = new Map<string, string | null>();
const CODE_TYPES = new Set(['script', 'stylesheet', 'object', 'sub_frame', 'xslt', 'other']);
const kindOf = (type: string): Kind => (type === 'main_frame' ? 'document' : type === 'sub_frame' ? 'frame' : CODE_TYPES.has(type) ? 'code' : 'passive');
const reqOf = (d: any): Req => ({ url: d.url, tabId: d.tabId, kind: kindOf(d.type), seq: E.navOf(d.tabId) });

const fromExtension = (d: { originUrl?: string; documentUrl?: string }) =>
  (d.originUrl ?? '').startsWith('moz-extension:') || (d.documentUrl ?? '').startsWith('moz-extension:');

/** Tabs holding a page back while the sites cannot be read: reloaded once they can. */
const held = new Set<number>();

/** Every listener waits for this: the enrolled sites and their log anchors, loaded (or not: `E.health`). */
const ready = E.start({
  loadSites: async () => {
    await beforeLoad(browser.storage.local);
    return (await browser.storage.local.get('sites')).sites;
  },
  saveSites: (sites) => browser.storage.local.set({ sites }) as Promise<void>,
  setAsideSites: () => setAside(browser.storage.local),
  setBadge(tabId: number, status: Status | null) {
    const [text, color] = status === null ? ['', '#6b7280'] : status === 'verified' ? ['✓', '#15803d'] : status === 'tampered' ? ['!', '#b91c1c'] : ['…', '#6b7280'];
    browser.browserAction.setBadgeText({ tabId, text }).catch(() => {});
    browser.browserAction.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  },
  reloadTab: (tabId) => void browser.tabs.reload(tabId).catch(() => {}),
  purgeWorkers: (origin) => browser.browsingData.remove({ hostnames: [new URL(origin).hostname] }, { serviceWorkers: true, cache: true }),
  // Firefox cannot clear one site's HTTP cache (the hostnames filter does not reach it), so a
  // refused file clears all of it. Only then: never at start or enrolment.
  clearCache: () => browser.browsingData.removeCache({}),
  recovered: () => void startUp(),
});

/** Request types that run code or carry a document. */
const CROSS_ORIGIN_REFUSED = new Set(['script', 'sub_frame', 'object', 'xslt']);

/**
 * The enrolled origin this request is made FROM, if it is loading code from a different
 * origin: the page, frame or worker that asked (`originUrl`/`documentUrl`) or any frame
 * above it (`frameAncestors`). Checked on the request itself, not on a tab record, so a
 * frame nested inside a same-origin frame, or a worker's importScripts, is caught too.
 */
const enrolledInitiator = (d: any, target: string | null): string | null =>
  E.enrolledInitiator([d.originUrl, d.documentUrl, ...((d.frameAncestors ?? []) as { url?: string }[]).map((a) => a.url)], target);

/**
 * While the enrolled sites cannot be read: a page is replaced by the notice as its response
 * starts (its own bytes are never passed on), code and frames are refused, and passive
 * loads (which could only come from a page not held, such as this extension's own) pass.
 */
function hold(d: any): object {
  if (d.type === 'main_frame') {
    held.add(d.tabId);
    let filter: any;
    try {
      filter = browser.webRequest.filterResponseData(d.requestId);
    } catch {
      return { cancel: true };
    }
    filter.onstart = () => {
      filter.write(E.holdNotice());
      filter.close();
    };
    filter.onerror = () => {};
    return {};
  }
  return kindOf(d.type) === 'passive' ? {} : { cancel: true };
}

function onBeforeRequest(d: any): object {
  if (fromExtension(d)) return {};
  if (d.type === 'main_frame') E.navigated(d.tabId, d.url);
  if (!E.health.ok) return hold(d);
  const origin = E.originOf(d.url);
  // Code from ANOTHER origin, asked for by an enrolled page, frame or worker, runs code no
  // log vouches for (and a path-only manifest cannot list it): refused, at any depth. The
  // injected CSP says the same for the page; this also covers nested frames and workers.
  if (CROSS_ORIGIN_REFUSED.has(d.type)) {
    const from = enrolledInitiator(d, origin);
    if (from) {
      E.record({ origin: from, event: 'cross_origin_refused', type: d.type, url: d.url });
      return { cancel: true };
    }
  }
  if (!origin || !E.sites.has(origin)) return {};
  // The site's service workers are not known to be gone (not removed yet, as at start or
  // enrolment, or removing them failed): one could answer this page itself, past the
  // response filter. Remove them first; if they are still there, stop the request.
  if ((d.type === 'main_frame' || d.type === 'sub_frame') && E.workersRemainFor(origin)) {
    return E.purgeWorkers(origin).then((gone) => {
      if (gone) return onBeforeRequest(d);
      E.record({ origin, event: 'blocked', reason: 'workers_remain', url: d.url });
      return { cancel: true };
    });
  }
  const path = new URL(d.url).pathname;
  if (path === '/sw.js') {
    E.record({ origin, event: 'worker_refused', url: d.url });
    return { cancel: true };
  }
  const req = reqOf(d);
  // Passive content not in the manifest (images, fonts, API calls, media) is not code.
  if (req.kind === 'passive' && !path.startsWith('/_next/static/')) return {};
  let filter: any;
  try {
    filter = browser.webRequest.filterResponseData(d.requestId);
  } catch (err) {
    // A response this cannot read must not reach the page unread.
    E.record({ origin, event: 'unfilterable', type: d.type, url: d.url, err: String(err) });
    return req.kind === 'passive' ? {} : { cancel: true };
  }
  // Buffer to verify before releasing — but never without bound (audit finding 3), in
  // bytes or in time: a response that stops or trickles is given up at a deadline.
  const budget = new ByteBudget(E.byteLimit(req.kind));
  // And within what every response being read may hold together, until this one is answered.
  const share = new E.Held();
  const { idleMs, totalMs } = E.readDeadlines();
  let done = false; // answered and closed: later events do nothing
  let idle: ReturnType<typeof setTimeout> | undefined;
  let total: ReturnType<typeof setTimeout> | undefined;
  const finish = () => {
    done = true;
    clearTimeout(idle);
    clearTimeout(total);
    pendingHeader.delete(d.requestId); // on every end: answered, given up, or failed
  };
  /** Answer now with what the engine says (a notice for a page, nothing for a file), and close. */
  const giveUp = (answer: () => Uint8Array | null) => {
    if (done) return;
    finish();
    try {
      const out = answer();
      if (out) filter.write(out);
    } catch (err) {
      E.record({ origin, event: 'error', url: d.url, err: String(err) });
    } finally {
      filter.close();
      share.release();
    }
  };
  const tooSlow = (which: 'idle' | 'total') => giveUp(() => E.onTooSlow(req, which));
  filter.onstart = () => {
    idle = setTimeout(() => tooSlow('idle'), idleMs);
    total = setTimeout(() => tooSlow('total'), totalMs);
  };
  filter.ondata = (e: { data: ArrayBuffer }) => {
    if (done) return;
    clearTimeout(idle);
    idle = setTimeout(() => tooSlow('idle'), idleMs);
    if (!share.take(e.data.byteLength)) return giveUp(() => E.onTooMuchHeld(req));
    if (budget.push(new Uint8Array(e.data))) return;
    // Over budget: fail closed at once — stop buffering, pass none of it through.
    giveUp(() => E.onTooLarge(req, budget.maxBytes));
  };
  filter.onerror = () => {
    finish();
    share.release();
    E.record({ origin, event: 'filter_error', type: d.type, url: d.url, err: filter.error });
  };
  filter.onstop = async () => {
    if (done) return; // already answered and closed
    const header = pendingHeader.get(d.requestId) ?? null;
    finish();
    const bytes = budget.bytes();
    try {
      if (req.kind === 'document') {
        filter.write(await E.onDocument(req, header, bytes));
      } else {
        const out = await E.onResponse(req, bytes);
        if (out) filter.write(out);
      }
    } catch (err) {
      E.record({ origin, event: 'error', url: d.url, err: String(err) });
    } finally {
      filter.close();
      share.release();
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
  const origin = E.originOf(d.url);
  if (!origin || !E.sites.has(origin)) return {};
  if (!isServiceWorkerScript(d.requestHeaders)) return {};
  E.record({ origin, event: 'worker_refused', url: d.url });
  void E.purgeWorkers(origin);
  return { cancel: true };
}

function onScriptHeaders(d: any): object {
  if (fromExtension(d)) return {};
  const origin = E.originOf(d.url);
  if (!origin || !E.sites.has(origin)) return {};
  return { responseHeaders: [...(d.responseHeaders ?? []), { name: 'Content-Security-Policy', value: E.WORKER_POLICY }] };
}

function onHeadersReceived(d: any): object {
  if (d.type !== 'main_frame' || fromExtension(d)) return {};
  if (!E.health.ok) {
    // A held page is our notice, whatever the response was: shown as a page, not saved as a file.
    const keep = (d.responseHeaders as { name: string }[]).filter((x) => !/^(content-type|content-disposition|content-length)$/i.test(x.name));
    return { responseHeaders: [...keep, { name: 'Content-Type', value: 'text/html; charset=utf-8' }] };
  }
  const origin = E.originOf(d.url);
  if (!origin || !E.sites.has(origin)) return {};
  const headers = d.responseHeaders as { name: string; value?: string }[];
  const h = headers.find((x) => x.name.toLowerCase() === 'integrity-policy-waict-v1');
  pendingHeader.set(d.requestId, h?.value ?? null);
  // Not kept in the back/forward cache: a page restored from it is shown with no response
  // to read. Going back loads it again, and it is checked (measured in Firefox 140).
  return { responseHeaders: [...headers.filter((x) => !/^cache-control$/i.test(x.name)), { name: 'Cache-Control', value: 'no-store' }] };
}

/** The popup's and settings page's questions, once the sites are loaded (or known not to be). */
browser.runtime.onMessage.addListener(async (msg: any, sender: { url?: string }) => {
  await ready;
  return (await extraMessage(browser.storage.local, msg)) ?? E.onMessage(msg, undefined, sender?.url);
});
browser.tabs.onRemoved.addListener((tabId: number) => {
  E.forgetTab(tabId);
  held.delete(tabId);
});
// The address a tab shows, as it changes (any scheme; http(s) navigations are seen as they
// start, above); and a page that finished loading, which a waiting notice given to it has been shown on.
browser.tabs.onUpdated.addListener((tabId: number, change: { url?: string; status?: string }, tab?: { url?: string }) => {
  if (change.url !== undefined) E.navigated(tabId, change.url, false);
  if (change.status === 'complete') E.committed(tabId, tab?.url ?? change.url ?? '');
});

/**
 * Every listener waits for the enrolled sites to load (`ready`). Firefox lets a blocking
 * listener answer with a Promise, and filterResponseData still works after the wait
 * (probed in Firefox 140).
 */
const afterLoad =
  <A>(listener: (d: A) => object) =>
  (d: A): object | Promise<object> =>
    E.loaded ? listener(d) : ready.then(() => listener(d));

browser.webRequest.onBeforeRequest.addListener(afterLoad(onBeforeRequest), { urls: ['http://*/*', 'https://*/*'] }, ['blocking']);
browser.webRequest.onBeforeSendHeaders.addListener(afterLoad(onBeforeSendHeaders), { urls: ['http://*/*', 'https://*/*'] }, ['blocking', 'requestHeaders']);
browser.webRequest.onHeadersReceived.addListener(afterLoad(onHeadersReceived), { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }, [
  'blocking',
  'responseHeaders',
]);
browser.webRequest.onHeadersReceived.addListener(afterLoad(onScriptHeaders), { urls: ['http://*/*', 'https://*/*'], types: ['script'] }, ['blocking', 'responseHeaders']);

/** The toolbar button for every tab: the sites could not be read, or the normal look. */
function showHealth(): void {
  const ok = E.health.ok;
  browser.browserAction.setBadgeText({ text: ok ? '' : '!' }).catch(() => {});
  browser.browserAction.setBadgeBackgroundColor({ color: '#b91c1c' }).catch(() => {});
  browser.browserAction.setTitle({ title: ok ? 'FadeLink Verify' : `FadeLink Verify: ${E.UNHEALTHY_MESSAGE} Pages are held back.` }).catch(() => {});
}

/**
 * Start (and start again once the sites can be read after all): unregister their workers
 * and reload their open tabs — a page opened before this extension started was not
 * checked — and every tab held back meanwhile. Unable to read them, reload every http(s)
 * tab, so each is held.
 */
async function startUp(): Promise<void> {
  showHealth();
  const open = (await browser.tabs.query({})) as { id: number; url?: string }[];
  if (!E.health.ok) {
    for (const t of open) if (E.originOf(t.url ?? '')) browser.tabs.reload(t.id).catch(() => {});
    E.record({ event: 'started', health: E.health });
    return;
  }
  if (tuning.purgeDelay) await new Promise((r) => setTimeout(r, tuning.purgeDelay));
  await E.purgeAll();
  for (const t of open) {
    if (!held.has(t.id) && !(t.url && E.sites.has(E.originOf(t.url) ?? ''))) continue;
    E.reloading(t.id); // a file its page asked for, refused meanwhile, still waits for this reload
    browser.tabs.reload(t.id).catch(() => {});
  }
  held.clear();
  E.record({ event: 'started', sites: [...E.sites.keys()] });
}

void ready.then(startUp);
