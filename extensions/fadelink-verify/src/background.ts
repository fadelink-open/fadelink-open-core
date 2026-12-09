/**
 * FadeLink Verify for Firefox — the background page: how Firefox hands the decisions
 * in `engine.ts` the bytes they judge. See PROTOCOL.md.
 *
 *   - every response from an enrolled site that is a page, a frame or code is read as
 *     it arrives (webRequest.filterResponseData, which only Firefox has), within a byte
 *     limit, and only what the engine returns is passed on;
 *   - code from ANOTHER origin, asked for by an enrolled page, frame or worker, is
 *     cancelled before it is sent;
 *   - a service worker's script is refused at any path: what a worker serves never
 *     passes through this filter (measured in Firefox 157 for /sw.js; refusal at any
 *     path, via the Service-Worker request header, is exercised in Firefox 140.7 ESR by
 *     tests/browser/, with a negative control);
 *   - every script from an enrolled site carries the worker policy as a header.
 */
import { ByteBudget } from '../../../packages/core/src/waict/index';
import { isServiceWorkerScript } from '../../../packages/core/src/waict/wellknown';
import * as E from './engine';
import type { Kind, Req, Status } from './engine';

// Firefox's WebExtension API, untyped here to keep the extension free of
// dependencies; every use below is checked by the end-to-end suite.
declare const browser: any;

export type { SiteProfile } from './engine';

const pendingHeader = new Map<string, string | null>();
const CODE_TYPES = new Set(['script', 'stylesheet', 'object', 'sub_frame', 'xslt', 'other']);
const kindOf = (type: string): Kind => (type === 'main_frame' ? 'document' : type === 'sub_frame' ? 'frame' : CODE_TYPES.has(type) ? 'code' : 'passive');
const reqOf = (d: any): Req => ({ url: d.url, tabId: d.tabId, kind: kindOf(d.type) });

const fromExtension = (d: { originUrl?: string; documentUrl?: string }) =>
  (d.originUrl ?? '').startsWith('moz-extension:') || (d.documentUrl ?? '').startsWith('moz-extension:');

/** Every listener waits for this: the enrolled sites and their log anchors, loaded. */
const ready = E.start({
  loadSites: async () => ((await browser.storage.local.get('sites')).sites ?? []),
  saveSites: (sites) => browser.storage.local.set({ sites }) as Promise<void>,
  setBadge(tabId: number, status: Status) {
    const [text, color] = status === 'verified' ? ['✓', '#15803d'] : status === 'tampered' ? ['!', '#b91c1c'] : ['…', '#6b7280'];
    browser.browserAction.setBadgeText({ tabId, text }).catch(() => {});
    browser.browserAction.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  },
  reloadTab: (tabId) => void browser.tabs.reload(tabId).catch(() => {}),
  purgeWorkers: (origin) => browser.browsingData.remove({ hostnames: [new URL(origin).hostname] }, { serviceWorkers: true, cache: true }),
  // Firefox cannot clear one site's HTTP cache (the hostnames filter does not reach it), so a
  // refused file clears all of it. Only then: never at start or enrolment.
  clearCache: () => browser.browsingData.removeCache({}),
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

function onBeforeRequest(d: any): object {
  if (fromExtension(d)) return {};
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
  // Buffer to verify before releasing — but never without bound (audit finding 3).
  const budget = new ByteBudget(E.byteLimit(req.kind));
  let tooLarge = false;
  filter.ondata = (e: { data: ArrayBuffer }) => {
    if (tooLarge || budget.push(new Uint8Array(e.data))) return;
    // Over budget: fail closed at once — stop buffering, pass none of it through.
    tooLarge = true;
    try {
      const out = E.onTooLarge(req, budget.maxBytes);
      if (out) filter.write(out);
    } catch (err) {
      E.record({ origin, event: 'error', url: d.url, err: String(err) });
    } finally {
      filter.close();
    }
  };
  filter.onerror = () => E.record({ origin, event: 'filter_error', type: d.type, url: d.url, err: filter.error });
  filter.onstop = async () => {
    if (tooLarge) return; // already answered and closed
    const bytes = budget.bytes();
    try {
      if (req.kind === 'document') {
        const header = pendingHeader.get(d.requestId) ?? null;
        pendingHeader.delete(d.requestId);
        filter.write(await E.onDocument(req, header, bytes));
      } else {
        const out = await E.onResponse(req, bytes);
        if (out) filter.write(out);
      }
    } catch (err) {
      E.record({ origin, event: 'error', url: d.url, err: String(err) });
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
  const origin = E.originOf(d.url);
  if (!origin || !E.sites.has(origin)) return {};
  const h = (d.responseHeaders as { name: string; value?: string }[]).find((x) => x.name.toLowerCase() === 'integrity-policy-waict-v1');
  pendingHeader.set(d.requestId, h?.value ?? null);
  return {};
}

browser.runtime.onMessage.addListener((msg: any) => E.onMessage(msg));
browser.tabs.onRemoved.addListener((tabId: number) => E.forgetTab(tabId));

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

// Start: once the sites are loaded, unregister their workers and reload their open tabs —
// a page opened before this extension started was not checked.
void ready.then(async () => {
  await E.purgeAll();
  const open = (await browser.tabs.query({})) as { id: number; url?: string }[];
  for (const t of open) if (t.url && E.sites.has(E.originOf(t.url) ?? '')) browser.tabs.reload(t.id).catch(() => {});
  E.record({ event: 'started', sites: [...E.sites.keys()] });
});
