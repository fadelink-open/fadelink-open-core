#!/usr/bin/env -S node --import tsx
/**
 * REAL-BROWSER tests of the FadeLink Verify extension: in Firefox over WebDriver BiDi, or in
 * desktop Chromium over the Chrome DevTools Protocol (the same checks, and one more for
 * Chromium: its service worker crashing).
 *
 *   npm run test:browser            (FIREFOX=/path/to/firefox to choose a binary)
 *   npm run test:browser:chromium   (CHROMIUM=/path/to/chromium; Chromium or Chrome for Testing:
 *                                    branded Chrome ignores --load-extension since version 137)
 *
 * Opt-in (not part of `npm test`), zero dependencies (Node 22's built-in WebSocket and the
 * browser's own endpoint), and it SKIPS cleanly (exit 0) when the browser is not found.
 *
 * It builds a real release with this project's CLIs (manifest → log → witness), logs it
 * for the browser's own origin (http://localhost:<port>), bakes that site into a test build
 * of the extension (`build.mjs --preset`), installs it in a fresh headless profile (a
 * temporary add-on in Firefox, `--load-extension` in Chromium), then checks — by reading the DOM — what the extension actually does:
 *
 *   - an honest page is verified (the extension's CSP <meta> is injected; scripts run);
 *   - a modified "/" is blocked            → `no_manifest_match`                (V1)
 *   - an absolute manifest URL is blocked  → `bad_manifest_url`                 (F1)
 *   - a tampered script is blocked         → `modified_file`
 *   - a cross-origin iframe never loads    (`frame-src 'self'`; other server: 0 hits)
 *   - a listed same-origin frame gets the CSP: its third-party frame/script never load
 *   - a listed worker cannot importScripts another origin or eval
 *   - a listed frame that is not HTML (an SVG, which can run script) is refused
 *   - a second release verifies; serving the OLDER log afterwards is refused
 *     (`rolled_back`) — in the same session, and again AFTER A BROWSER RESTART, which
 *     shows the accepted anchor was stored and reloaded (persistence, not crash-safety)
 *     — with a CONTROL: a fresh profile accepts that same older log;
 *   - a service worker at a non-/sw.js path cannot register                   (F2)
 *     — with a CONTROL: the same registration on a non-enrolled origin succeeds.
 *   - a withdrawal: the newest is refused as `withdrawn`, a replayed one is `outdated`;
 *   - a shared worker runs when listed and never when tampered; a script's URL fetched
 *     passively with tampered bytes and a long cache life never runs as the script, and
 *     does not keep the site blocked once the server sends the right bytes again; a
 *     script from the same host on another port never loads;
 *   - a subdomain of the enrolled host loads as an ordinary site; the enrolled origin written
 *     with a user name is checked;
 *   - the popup is told only about the page a tab shows now (not after it moves away);
 *   - a response that stops or trickles is given up at a deadline (the test build's,
 *     `--test`), a file or the page; one slow but within the deadlines still runs;
 *   - the settings page asks for 2 cosignatures and refuses keys that could never give them;
 *   - the enrolled sites unreadable on a restart (the test build's storage switch): nothing
 *     is saved or enrolled, the person is told, Chromium keeps blocking the sites enrolled
 *     before and Firefox holds every page; trying again once storage reads recovers;
 *   - Chromium only: a withheld file's notice, waiting for its reload or already shown,
 *     when the worker stops: the next worker's own reload shows it (the test build's
 *     `holdSwitch` holds the first reload back);
 *   - Chromium only: the extension's service worker stopped (as a crash would) while a
 *     checked page is open; a tampered script the page loads at once is read and refused
 *     (a request to the other server would show it ran), and the tab is checked again
 *     (FL_READ_CHUNK=<bytes> makes Chromium read responses that many bytes at a time, as
 *     the soak for the notice after a restart does);
 *   - going back to a page of the site from the back/forward cache: it is loaded again and
 *     checked, and the popup describes it, not the refused page before;
 *   - the bytes held for responses being read, all together (the test build's limit):
 *     two large files at once, one is not read (`too_much_at_once`); then one alone runs;
 *   - Chromium only: the browser's own page preloading is off while the extension is
 *     installed (another site's speculation rules, in a tab never attached, prefetch nothing);
 *   - Firefox only: a service worker of the site, registered while the extension was not
 *     running, answers nothing in the moments after it starts (the test build holds its
 *     start-up removal back 8 s); the page is read and checked;
 *   - the built Tamper Lab, opened from disk (file://, as `npm run lab` gives it): its
 *     hash-pinned script runs under its own CSP, and every attack card shows the verdict
 *     the Lab's data expects.
 *
 * Exit 0 only if every check passes. The service-worker checks run last (if a worker
 * ever registered, it could serve later pages).
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, extname, resolve } from 'node:path';
import { DEFAULT_LOG_PATH, MANIFEST_PREFIX, TILE_WIDTH, VERIFY_LIMITS, manifestResponse, serializeLeaf, waictHeaderValue } from '../../packages/core/src/waict/index';

const ROOT = resolve(import.meta.dirname, '..', '..');
const SCRIPTS = join(ROOT, 'scripts');

const CHROMIUM_RUN = process.argv.includes('--browser') && process.argv[process.argv.indexOf('--browser') + 1] === 'chromium';
const BROWSER_NAME = CHROMIUM_RUN ? 'Chromium' : 'Firefox';
function findBrowser(): string | null {
  const env = CHROMIUM_RUN ? process.env.CHROMIUM : process.env.FIREFOX;
  if (env) return existsSync(env) ? env : null;
  for (const name of CHROMIUM_RUN ? ['chromium', 'chromium-browser'] : ['firefox-esr', 'firefox']) {
    const r = spawnSync('sh', ['-c', `command -v ${name}`], { encoding: 'utf8' });
    if (r.status === 0 && r.stdout.trim()) return r.stdout.trim();
  }
  return null;
}
const BROWSER_BIN = findBrowser();
if (!BROWSER_BIN) {
  console.log(`SKIP: no ${BROWSER_NAME} found (set ${CHROMIUM_RUN ? 'CHROMIUM' : 'FIREFOX'}=/path/to/it).`);
  process.exit(0);
}

const work = mkdtempSync(join(tmpdir(), 'flv-browser-'));
const site = join(work, 'site');
const build = join(work, 'build');
const logDir = join(work, 'logdir');
let ff: ChildProcess | null = null;
const servers: Server[] = [];
function cleanup() {
  try { ff?.kill('SIGKILL'); } catch { /* gone */ }
  for (const s of servers) { try { s.closeAllConnections?.(); s.close(); } catch { /* closed */ } }
  rmSync(work, { recursive: true, force: true });
}
process.on('exit', cleanup);

const run = (script: string, args: string[]) => {
  const r = spawnSync('node', ['--import', 'tsx', join(SCRIPTS, script), ...args], { cwd: ROOT, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`${script} ${args[0]} failed: ${r.stderr || r.stdout}`);
  return r.stdout;
};
const vkeyOf = (out: string) => out.trim().split('\n').map((l) => l.trim()).filter(Boolean).at(-1)!;
const TYPES: Record<string, string> = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml' };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Firefox: the extension's internal address, fixed by a pref, so a tab can open its own pages. */
const EXT_UUID = '6c1f6b55-0f0a-4d6e-9d4e-2f2b7d3c9a10';
/** The test build's read deadlines (src/testHooks.ts): short enough to wait out here. */
const READ_IDLE_MS = 4000;
const READ_TOTAL_MS = 10000;
/**
 * The slow file: 512 KiB, eight of Chromium's 64 KiB reads (it answers a read only once it
 * has 64 KiB or the end), sent in 16 KiB pieces. Every 150 ms: a read each 0.6 s, done in
 * 4.8 s, inside both deadlines. Every 600 ms: a read each 2.4 s, never idle, but 19 s in all.
 */
const DRIP_FILE_BYTES = 512 * 1024;
/** The test build's limit on the bytes held at once for responses being read: one drip file fits, two do not. */
const HELD_BYTES = 768 * 1024;
/** How long the slow-start test build waits before removing the sites' service workers at start. */
const START_PURGE_DELAY_MS = 8000;

// ---- 1. Two servers: the enrolled site, and a different origin for the cross-origin checks. ----
let docOverride: string | null = null;
let headerOverride: string | null = null;
/** More headers on the site's pages (the preloading check's Speculation-Rules). */
let extraDocHeaders: Record<string, string> = {};
/** Requests that reached the site as a prefetch (`Sec-Purpose: prefetch`). */
const prefetchHits: string[] = [];
const fileOverrides: Record<string, string> = {};
/** Served with a long cache lifetime: a tampered response a cache might keep (the cache check). */
const cachedOverrides: Record<string, string> = {};
let poisonGo = false;
/** What the site serves as its log + manifest; `pinned` replays an OLDER state (rollback test). */
interface LogView { checkpoint: string; entries: string; manifestText: string }
const liveLog = (): LogView => ({
  checkpoint: readFileSync(join(logDir, 'checkpoint'), 'utf8'),
  entries: readFileSync(join(logDir, 'entries.json'), 'utf8'),
  manifestText: readFileSync(join(build, 'waict', 'manifest.json'), 'utf8').trim(),
});
let pinned: LogView | null = null;
let manifestTextOverride: string | null = null; // serve this manifest with the LIVE log (a replayed withdrawal)
let entriesHits = 0; // reads of the WHOLE entry list (first contact)
const bundleHits: string[] = []; // entry bundles read (a returning visitor, SPEC §10b)
const bundleOverrides: Record<string, Buffer> = {};
let bundlesMissing = false; // a log written before v0.15: no bundles at all
const otherHits: string[] = [];
/** Requests that reached the OTHER server as a prefetch (the preloading-off check). */
const otherPrefetch: string[] = [];
/** Requests for each path that reached the site's server (the back/forward check). */
const siteHits: Record<string, number> = {};
let siteWorkerHits = 0; // requests for /bg-worker.js that REACHED the enrolled site's server
let controlWorkerHeader: string | undefined; // the Service-Worker header Firefox sent on the control origin
const listen = (s: Server) => new Promise<number>((r) => s.listen(0, () => r((s.address() as AddressInfo).port)));

// The other origin also hosts the SAME service-worker page as a CONTROL: it is not enrolled,
// so the extension leaves it alone — registration there must SUCCEED, which shows the
// enrolled-origin rejection is the extension's doing, not a profile without workers.
const other = createServer((req, res) => {
  const url = (req.url ?? '/').split('?')[0]!;
  const local = join(site, url.replace(/^\//, ''));
  if (url === '/bg-worker.js') controlWorkerHeader = String(req.headers['service-worker'] ?? '');
  if (['/sw.html', '/sw-test.js', '/bg-worker.js'].includes(url) && existsSync(local)) {
    res.writeHead(200, { 'content-type': TYPES[extname(url)] ?? 'text/plain' });
    return res.end(readFileSync(local));
  }
  if (/prefetch/i.test(String(req.headers['sec-purpose'] ?? ''))) otherPrefetch.push(url);
  // A page of this origin whose speculation rules prefetch another of its own pages.
  if (url === '/self-prefetcher.html') {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(`<!doctype html><h1>self</h1><script type="speculationrules">${JSON.stringify({ prefetch: [{ source: 'list', urls: ['/self-target.html'], eagerness: 'immediate' }] })}</script>`);
  }
  otherHits.push(url); // anything else here is third-party content an enrolled page tried to load
  // Preloading: speculation rules naming a page of the enrolled site, and a page of this
  // origin carrying such rules inline.
  const rules = (page: string) => JSON.stringify({ prefetch: [{ source: 'list', urls: [`${ORIGIN}${page}`], eagerness: 'immediate' }] });
  if (url === '/rules-site.json') {
    res.writeHead(200, { 'content-type': 'application/speculationrules+json', 'access-control-allow-origin': '*' });
    return res.end(rules('/pf-site.html'));
  }
  if (url === '/prefetcher.html') {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(`<!doctype html><h1>prefetcher</h1><script type="speculationrules">${rules('/pf-other.html')}</script>`);
  }
  res.writeHead(200, { 'content-type': url.endsWith('.js') ? 'text/javascript' : 'text/html' });
  res.end(url.endsWith('.js') ? 'self.thirdParty = "ran";\n' : '<!doctype html><p>third-party</p>');
});
servers.push(other);

let ORIGIN = '';
const siteServer = createServer((req, res) => {
  const url = decodeURIComponent((req.url ?? '/').split('?')[0]!);
  siteHits[url] = (siteHits[url] ?? 0) + 1;
  if (/prefetch/i.test(String(req.headers['sec-purpose'] ?? ''))) prefetchHits.push(url);
  const L = pinned ?? liveLog();
  const { body, id } = manifestResponse(manifestTextOverride ?? L.manifestText, JSON.parse(L.entries) as string[], L.checkpoint, ORIGIN);
  // A slow server (the read-deadline checks), in 16 KiB pieces: `?drip=<ms>` sends one
  // every <ms>; `?stall` sends half the body, then nothing for a minute.
  const q = new URLSearchParams((req.url ?? '').split('?')[1] ?? '');
  const dripMs = Number(q.get('drip') ?? 0);
  const stall = q.has('stall');
  const send = (status: number, buf: string | Buffer, headers: Record<string, string> = {}) => {
    res.writeHead(status, headers);
    if (!dripMs && !stall) return void res.end(buf);
    const bytes = Buffer.from(buf);
    const half = Math.floor(bytes.length / 2);
    void (async () => {
      for (let i = 0; i < bytes.length && !res.destroyed; ) {
        const end = Math.min(bytes.length, i + 16 * 1024, stall && i < half ? half : bytes.length);
        res.write(bytes.subarray(i, end));
        i = end;
        if (stall && i === half) await sleep(60_000);
        else if (dripMs) await sleep(dripMs);
      }
      if (!res.destroyed) res.end();
    })();
  };
  const page = (buf: string | Buffer) =>
    send(200, buf, { 'content-type': 'text/html', 'Integrity-Policy-WAICT-v1': headerOverride ?? waictHeaderValue(id), ...extraDocHeaders });
  if (url === `${MANIFEST_PREFIX}${id}`) return send(200, body, { 'content-type': 'text/plain' });
  if (url === `${DEFAULT_LOG_PATH}/checkpoint`) return send(200, L.checkpoint);
  if (url === `${DEFAULT_LOG_PATH}/entries`) {
    entriesHits++;
    return send(200, L.entries);
  }
  if (url.startsWith(`${DEFAULT_LOG_PATH}/tile/entries/`)) {
    const rel = url.slice(DEFAULT_LOG_PATH.length + 1);
    bundleHits.push(rel);
    if (bundlesMissing) return send(404, 'not found');
    if (rel in bundleOverrides) return send(200, bundleOverrides[rel]!);
    const f = join(logDir, rel);
    if (!f.startsWith(logDir) || !existsSync(f)) return send(404, 'not found');
    return send(200, readFileSync(f), { 'content-type': 'application/octet-stream' });
  }
  if (url === '/bg-worker.js') siteWorkerHits++;
  if (url === '/') return page(docOverride ?? readFileSync(join(site, 'index.html')));
  if (url === '/go-poison') return send(200, poisonGo ? 'go' : 'wait', { 'cache-control': 'no-store' });
  if (url in cachedOverrides) return send(200, cachedOverrides[url]!, { 'content-type': TYPES[extname(url)] ?? 'application/octet-stream', 'cache-control': 'public, max-age=3600' });
  if (url in fileOverrides) return send(200, fileOverrides[url]!, { 'content-type': TYPES[extname(url)] ?? 'application/octet-stream' });
  const local = join(site, url.replace(/^\//, ''));
  if (!local.startsWith(site) || !existsSync(local)) return send(404, 'not found');
  if (extname(url) === '.html') return page(readFileSync(local));
  return send(200, readFileSync(local), { 'content-type': TYPES[extname(url)] ?? 'application/octet-stream' });
});
servers.push(siteServer);

// ---- Browser sessions (relaunchable on the same profile, for the restart check). ----
interface Session {
  /** Evaluate an expression in the page; its string value. */
  evaluate: (expression: string) => Promise<string>;
  /** Navigate the page and wait for it to load (or fail). */
  navigate: (url: string) => Promise<void>;
  close: () => Promise<void>;
  /** Open `url` in a new tab, evaluate `expression` there once it has loaded (or failed), close the tab. */
  inNewTab: (url: string, expression: string) => Promise<string>;
  /** Open one of the extension's own pages in a new tab, evaluate `expression` there (awaited), close the tab. */
  inExtensionPage: (page: 'popup.html' | 'options.html', expression: string) => Promise<string>;
  /** Chromium only: stop the extension's service worker (as a crash would); wait for it to start again. */
  extension?: { stop: () => Promise<void>; ready: () => Promise<void>; evidence: () => Promise<Array<Record<string, unknown>>> };
}
/** `install: false` (Firefox): no extension in this session; `settle`: how long to wait after installing it. */
interface LaunchOptions { install?: boolean; settle?: number }
const launch = (profile: string, ext: string, o: LaunchOptions = {}): Promise<Session> => (CHROMIUM_RUN ? launchChromium(profile, ext) : launchFirefox(profile, ext, o));
const quit = (S: Session): Promise<void> => S.close();

async function launchFirefox(profile: string, ext: string, o: LaunchOptions = {}): Promise<Session> {
  ff = spawn(BROWSER_BIN!, ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', '0'], { stdio: ['ignore', 'pipe', 'pipe'] });
  const wsUrl = await new Promise<string>((res, rej) => {
    let buf = '';
    const onData = (d: Buffer) => {
      buf += d.toString();
      const m = /WebDriver BiDi listening on (ws:\/\/\S+)/.exec(buf);
      if (m) res(m[1]!);
    };
    ff!.stderr!.on('data', onData);
    ff!.stdout!.on('data', onData);
    ff!.on('exit', (c) => rej(new Error(`firefox exited ${c}: ${buf.slice(-300)}`)));
  });
  const ws = new WebSocket(`${wsUrl}/session`);
  await new Promise<void>((r, j) => { ws.onopen = () => r(); ws.onerror = () => j(new Error('BiDi socket error')); });
  let nextId = 0;
  const pending = new Map<number, (m: any) => void>();
  ws.onmessage = (ev) => {
    const m = JSON.parse(String(ev.data));
    if (typeof m.id === 'number' && pending.has(m.id)) { pending.get(m.id)!(m); pending.delete(m.id); }
  };
  const bidi = (method: string, params: object = {}) =>
    new Promise<any>((res, rej) => {
      const id = ++nextId;
      pending.set(id, (m) => (m.type === 'success' ? res(m.result) : rej(new Error(`${method}: ${m.error} ${m.message ?? ''}`))));
      ws.send(JSON.stringify({ id, method, params }));
    });
  await bidi('session.new', { capabilities: {} });
  if (o.install !== false) await bidi('webExtension.install', { extensionData: { type: 'path', path: ext } });
  const tree = await bidi('browsingContext.getTree', {});
  const context = tree.contexts[0].context;
  await sleep(o.install === false ? 300 : o.settle ?? 1500); // let the extension load its sites before the first navigation
  return {
    evaluate: async (expression) => (await bidi('script.evaluate', { expression, target: { context }, awaitPromise: false })).result.value,
    navigate: async (url) => { await bidi('browsingContext.navigate', { context, url, wait: 'complete' }); },
    close: () => closeBrowser(() => bidi('browser.close'), ws),
    inNewTab: async (url, expression) => {
      const tab = (await bidi('browsingContext.create', { type: 'tab' })).context;
      try {
        await bidi('browsingContext.navigate', { context: tab, url, wait: 'complete' }).catch(() => {}); // a blocked load fails
        await sleep(500);
        return (await bidi('script.evaluate', { expression, target: { context: tab }, awaitPromise: false })).result.value;
      } finally {
        await bidi('browsingContext.close', { context: tab }).catch(() => {});
      }
    },
    inExtensionPage: async (page, expression) => {
      const tab = (await bidi('browsingContext.create', { type: 'tab' })).context;
      try {
        await bidi('browsingContext.navigate', { context: tab, url: `moz-extension://${EXT_UUID}/${page}`, wait: 'complete' });
        await sleep(300);
        return (await bidi('script.evaluate', { expression, target: { context: tab }, awaitPromise: true })).result.value;
      } finally {
        await bidi('browsingContext.close', { context: tab }).catch(() => {});
      }
    },
  };
}

/** A graceful quit (so the profile is written as a real shutdown would), then wait for exit. */
async function closeBrowser(ask: () => Promise<unknown>, ws: WebSocket): Promise<void> {
  const exited = new Promise<void>((r) => (ff?.exitCode !== null ? r() : ff!.once('exit', () => r())));
  try { await Promise.race([ask(), sleep(5000)]); } catch { /* the socket closes as it quits */ }
  await Promise.race([exited, sleep(15000)]);
  if (ff && ff.exitCode === null) ff.kill('SIGKILL');
  ff = null;
  try { ws.close(); } catch { /* closed */ }
}

/**
 * Chromium over CDP: the extension loaded unpacked (--load-extension), a fresh or reused
 * --user-data-dir. Ready once the extension's service worker says it has started (its rules
 * installed). Local Network Access checks are off: this test's sites are on loopback, and
 * Chrome 156 refuses a loopback frame under a document the extension rewrote.
 */
async function launchChromium(profile: string, ext: string): Promise<Session> {
  rmSync(join(profile, 'DevToolsActivePort'), { force: true });
  ff = spawn(BROWSER_BIN!, ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, `--load-extension=${ext}`, `--disable-extensions-except=${ext}`,
    '--no-first-run', '--no-default-browser-check', '--disable-features=LocalNetworkAccessChecks', 'about:blank'], { stdio: 'ignore' });
  let port: string[] | undefined;
  // Taken only once whole: Chromium may still be writing it (a port line and no path yet).
  for (let i = 0; i < 150 && !port; i++) {
    await sleep(100);
    try {
      const lines = readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').split('\n');
      if (/^\d+$/.test(lines[0] ?? '') && (lines[1] ?? '').startsWith('/devtools/')) port = lines;
    } catch { /* not yet */ }
  }
  if (!port) throw new Error('chromium did not open its DevTools port');
  const ws = new WebSocket(`ws://127.0.0.1:${port[0]}${port[1]}`);
  await new Promise<void>((r, j) => { ws.onopen = () => r(); ws.onerror = () => j(new Error('CDP socket error')); });
  let nextId = 0;
  const pending = new Map<number, { r: (v: any) => void; j: (e: Error) => void }>();
  ws.onmessage = (ev) => {
    const m = JSON.parse(String(ev.data));
    if (typeof m.id === 'number' && pending.has(m.id)) { const p = pending.get(m.id)!; pending.delete(m.id); m.error ? p.j(new Error(`${m.error.message}`)) : p.r(m.result); }
  };
  // A call never answered (a target that went away mid-call) fails after a minute instead of
  // holding the suite for ever.
  const cdp = (method: string, params: object = {}, sessionId?: string) =>
    new Promise<any>((r, j) => { const id = ++nextId; const t = setTimeout(() => { pending.delete(id); j(new Error(`CDP ${method}: no answer in 60 s`)); }, 60_000); pending.set(id, { r: (v: any) => { clearTimeout(t); r(v); }, j: (e: any) => { clearTimeout(t); j(e); } }); ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })); });
  // The extension's service worker (not the browser's own component extensions; Chrome for
  // Testing runs some with a background.js too): ours by its name. Run `expression` there.
  const inExtension = async (expression: string): Promise<{ found: boolean; value?: unknown; targetId?: string; url?: string }> => {
    const { targetInfos } = await cdp('Target.getTargets');
    for (const sw of (targetInfos as { type: string; url: string; targetId: string }[]).filter((t) => t.type === 'service_worker' && t.url.startsWith('chrome-extension://'))) {
      const { sessionId } = await cdp('Target.attachToTarget', { targetId: sw.targetId, flatten: true });
      try {
        const ours = await cdp('Runtime.evaluate', { expression: `chrome.runtime.getManifest().name === 'FadeLink Verify'`, returnByValue: true }, sessionId).catch(() => null);
        if (ours?.result?.value !== true) continue;
        const r = await cdp('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, sessionId).catch(() => null);
        return { found: true, value: r?.result?.value, targetId: sw.targetId, url: sw.url };
      } finally {
        await cdp('Target.detachFromTarget', { sessionId }).catch(() => {});
      }
    }
    return { found: false };
  };
  const extensionReady = async () => {
    for (let i = 0; i < 100; i++) {
      if ((await inExtension('globalThis.__fadelinkVerifyReady === true').catch(() => ({ found: false }))).value === true) return;
      await sleep(200);
    }
    throw new Error('the extension service worker did not start (is --load-extension honoured?)');
  };
  await extensionReady();
  // The extension's address, kept: its pages open even while its worker is stopped (and
  // opening one that sends a message starts the worker again).
  const extHost = new URL((await inExtension('1')).url!).host;
  const { targetInfos } = await cdp('Target.getTargets');
  const page = (targetInfos as { type: string; targetId: string }[]).find((t) => t.type === 'page');
  const { sessionId } = await cdp('Target.attachToTarget', { targetId: page!.targetId, flatten: true });
  const evaluate = async (expression: string) => (await cdp('Runtime.evaluate', { expression, returnByValue: true }, sessionId)).result.value;
  return {
    evaluate,
    navigate: async (url) => {
      await cdp('Page.navigate', { url }, sessionId);
      for (let i = 0; i < 40; i++) {
        await sleep(250);
        if ((await evaluate('document.readyState').catch(() => '')) === 'complete') break;
      }
    },
    close: () => closeBrowser(() => cdp('Browser.close'), ws),
    inNewTab: async (url, expression) => {
      const { targetId } = await cdp('Target.createTarget', { url: 'about:blank' });
      try {
        const { sessionId: tab } = await cdp('Target.attachToTarget', { targetId, flatten: true });
        await cdp('Page.navigate', { url }, tab).catch(() => {});
        await sleep(2500); // a first navigation to an enrolled site is blocked, attached and loaded again
        for (let i = 0; i < 40; i++) {
          const r = await cdp('Runtime.evaluate', { expression: 'document.readyState', returnByValue: true }, tab).catch(() => null);
          if (r?.result?.value === 'complete') break;
          await sleep(250);
        }
        return (await cdp('Runtime.evaluate', { expression, returnByValue: true }, tab)).result.value;
      } finally {
        await cdp('Target.closeTarget', { targetId }).catch(() => {});
      }
    },
    inExtensionPage: async (page, expression) => {
      const { targetId } = await cdp('Target.createTarget', { url: `chrome-extension://${extHost}/${page}` });
      try {
        const { sessionId: tab } = await cdp('Target.attachToTarget', { targetId, flatten: true });
        await sleep(500);
        return (await cdp('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, tab)).result.value;
      } finally {
        await cdp('Target.closeTarget', { targetId }).catch(() => {});
      }
    },
    extension: {
      // (chrome.runtime.reload() would be the update case, but a --load-extension extension
      // does not come back from it in headless Chrome for Testing.)
      stop: async () => {
        const { targetId } = await inExtension('1');
        if (!targetId) throw new Error('the extension service worker is not running');
        await cdp('Target.closeTarget', { targetId });
      },
      ready: extensionReady,
      // The worker keeps its evidence log in memory: ask for it from one of its own pages.
      evidence: async () => {
        const { url } = await inExtension('1');
        if (!url) return [];
        const { targetId } = await cdp('Target.createTarget', { url: `chrome-extension://${new URL(url).host}/popup.html` });
        try {
          const { sessionId: popup } = await cdp('Target.attachToTarget', { targetId, flatten: true });
          await sleep(500);
          const r = await cdp('Runtime.evaluate', { expression: `chrome.runtime.sendMessage({ type: 'evidence' }).then((e) => JSON.stringify(e))`, awaitPromise: true, returnByValue: true }, popup);
          return JSON.parse(r?.result?.value ?? '[]');
        } finally {
          await cdp('Target.closeTarget', { targetId }).catch(() => {});
        }
      },
    },
  };
}

async function main() {
  const otherPort = await listen(other);
  const sitePort = await listen(siteServer);
  ORIGIN = `http://localhost:${sitePort}`;
  const OTHER = `http://127.0.0.1:${otherPort}`;

  // ---- 2. The release: pages + scripts, committed, built, logged FOR THIS ORIGIN, witnessed. ----
  mkdirSync(site, { recursive: true });
  writeFileSync(join(site, 'index.html'),
    '<!doctype html><html><head><style>body{color:#111}</style></head><body><h1>verified-page</h1>' +
    '<script>document.body.dataset.inline="ran"</script><script src="/app.js"></script></body></html>');
  writeFileSync(join(site, 'app.js'), 'document.body.dataset.app = "ran";\n');
  // Served slowly in the read-deadline checks (listed: only time decides).
  const dripHead = 'document.body.dataset.drip = "ran";\n/*';
  writeFileSync(join(site, 'drip.js'), `${dripHead}${'.'.repeat(DRIP_FILE_BYTES - dripHead.length - 3)}*/\n`);
  writeFileSync(join(site, 'frame.html'),
    `<!doctype html><html><body><h1>frame-test</h1><iframe src="${OTHER}/frame"></iframe></body></html>`);
  writeFileSync(join(site, 'sw.html'), '<!doctype html><html><body><h1>sw-test</h1><script src="/sw-test.js"></script></body></html>');
  writeFileSync(join(site, 'sw-test.js'),
    '(async () => { const b = document.body; if (!("serviceWorker" in navigator)) { b.dataset.sw = "unavailable"; return; }\n' +
    '  try { await navigator.serviceWorker.register("/bg-worker.js"); b.dataset.sw = "registered"; }\n' +
    '  catch (e) { b.dataset.sw = "rejected:" + (e && e.name); } })();\n');
  writeFileSync(join(site, 'bg-worker.js'), 'self.addEventListener("fetch", () => {});\n');
  // Frames: a listed same-origin frame that tries to nest a third-party frame and script.
  writeFileSync(join(site, 'nesthost.html'), '<!doctype html><html><body><h1>nest-test</h1><iframe src="/nest.html"></iframe></body></html>');
  writeFileSync(join(site, 'nest.html'),
    '<!doctype html><html><body><p>nest</p><script>parent.document.body.dataset.frameInline="ran"</script>' +
    `<script src="${OTHER}/framescript.js"></script><iframe src="${OTHER}/nested.html"></iframe></body></html>`);
  // Workers: a listed dedicated worker that tries another origin's script and eval.
  writeFileSync(join(site, 'wk.html'), '<!doctype html><html><body><h1>worker-test</h1><script src="/wk-test.js"></script></body></html>');
  writeFileSync(join(site, 'wk-test.js'),
    'const w = new Worker("/wk.js"); w.onmessage = (e) => { document.body.dataset.worker = e.data; };\n' +
    'w.onerror = (e) => { document.body.dataset.worker = "error:" + (e.message || ""); };\n');
  writeFileSync(join(site, 'wk.js'),
    `let r = []; try { importScripts("${OTHER}/imported.js"); r.push("import:ok"); } catch (e) { r.push("import:" + e.name); }\n` +
    'try { r.push("eval:" + eval("1+1")); } catch (e) { r.push("eval:" + e.name); } postMessage(r.join(","));\n');
  // A listed frame that is not an HTML document: an SVG, which can run script.
  writeFileSync(join(site, 'svghost.html'), '<!doctype html><html><body><h1>svg-test</h1><iframe src="/pic.svg"></iframe></body></html>');
  writeFileSync(join(site, 'pic.svg'), '<svg xmlns="http://www.w3.org/2000/svg"><script>parent.document.body.dataset.svg="ran"</script></svg>');
  // WebAssembly: the smallest valid module, compiled two ways (the CSP has no wasm-unsafe-eval).
  writeFileSync(join(site, 'wasm.html'), '<!doctype html><html><body><h1>wasm-test</h1><script src="/wasm-test.js"></script></body></html>');
  writeFileSync(join(site, 'wasm-test.js'),
    'const b = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]); const r = [];\n' +
    'try { new WebAssembly.Module(b); r.push("module:compiled"); } catch (e) { r.push("module:" + e.name); }\n' +
    'WebAssembly.compile(b).then(() => r.push("compile:compiled"), (e) => r.push("compile:" + e.name))\n' +
    '  .then(() => { document.body.dataset.wasm = r.join(","); });\n');
  // Dynamic import: a listed module, loaded at run time (served tampered in the check). The
  // call is assembled at run time (an array join, which esbuild does not fold) because tsx
  // runs a module lexer over any compiled source holding that substring, and the lexer
  // cannot parse this file.
  writeFileSync(join(site, 'dyn.html'), '<!doctype html><html><body><h1>dyn-test</h1><script src="/dyn-test.js"></script></body></html>');
  writeFileSync(join(site, 'dyn-test.js'),
    ['import', '("/dynmod.js").then((m) => { document.body.dataset.dyn = m.v; }, (e) => { document.body.dataset.dyn = "error:" + e.name; });\n'].join(''));
  writeFileSync(join(site, 'dynmod.js'), 'export const v = "ran";\n');
  // A shared worker: it belongs to no tab, so the check must go by the script's origin
  // (red team). Listed honest; served tampered in the check.
  writeFileSync(join(site, 'shw.html'), '<!doctype html><html><body><h1>shw-test</h1><script src="/shw-test.js"></script></body></html>');
  writeFileSync(join(site, 'shw-test.js'),
    'try { const w = new SharedWorker("/shw.js", { name: String(Math.random()) }); w.port.onmessage = (e) => { document.body.dataset.shw = e.data; };\n' +
    '  w.onerror = () => { document.body.dataset.shw = "error"; }; w.port.start(); } catch (e) { document.body.dataset.shw = "throw:" + e.name; }\n');
  writeFileSync(join(site, 'shw.js'), 'onconnect = (e) => { e.ports[0].postMessage("ran"); };\n');
  // The cache: a plain fetch() of a script's URL is passive, so it is not read. If the server
  // answers it with tampered bytes and a long cache lifetime, the script element that follows
  // must not run them from the cache (red team).
  writeFileSync(join(site, 'poison.html'), '<!doctype html><html><body><h1>poison-test</h1><script src="/poison-test.js"></script></body></html>');
  writeFileSync(join(site, 'poison-test.js'),
    '(async () => { const b = document.body; await (await fetch("/app.js")).text(); b.dataset.poison = "fetched";\n' +
    '  for (;;) { const r = await fetch("/go-poison", { cache: "no-store" }); if ((await r.text()) === "go") break; await new Promise((ok) => setTimeout(ok, 100)); }\n' +
    '  const s = document.createElement("script"); s.src = "/app.js";\n' +
    '  s.onload = () => { b.dataset.poison = "script-loaded"; }; s.onerror = () => { b.dataset.poison = "script-error"; }; b.append(s); })();\n');
  // A script from the SAME host on another port is another origin (a rule that matches hosts
  // would not tell them apart): it must never be fetched.
  writeFileSync(join(site, 'port.html'), '<!doctype html><html><body><h1>port-test</h1><script src="/port-test.js"></script></body></html>');
  writeFileSync(join(site, 'port-test.js'),
    `const s = document.createElement("script"); s.src = "http://localhost:${otherPort}/samehost.js";\n` +
    's.onload = () => { document.body.dataset.port = self.thirdParty === "ran" ? "ran" : "loaded"; }; s.onerror = () => { document.body.dataset.port = "error"; }; document.body.append(s);\n');
  // Module workers: one statically imports a listed module; one imports another origin's.
  writeFileSync(join(site, 'mw.html'), '<!doctype html><html><body><h1>mw-test</h1><script src="/mw-test.js"></script></body></html>');
  writeFileSync(join(site, 'mw-test.js'),
    'for (const [k, f] of [["mw", "/mw.js"], ["mwx", "/mwx.js"]]) {\n' +
    '  const w = new Worker(f, { type: "module" });\n' +
    '  w.onmessage = (e) => { document.body.dataset[k] = e.data; };\n' +
    '  w.onerror = () => { document.body.dataset[k] = "error"; };\n' +
    '}\n');
  writeFileSync(join(site, 'mw.js'), 'import { dep } from "/mwdep.js";\npostMessage(dep);\n');
  writeFileSync(join(site, 'mwdep.js'), 'export const dep = "ran";\n');
  writeFileSync(join(site, 'mwx.js'), `import { x } from "${OTHER}/esm.js";\npostMessage("imported:" + x);\n`);
  // Two plain pages (the back/forward check).
  writeFileSync(join(site, 'a.html'), '<!doctype html><html><body><h1>page-a</h1></body></html>');
  writeFileSync(join(site, 'b.html'), '<!doctype html><html><body><h1>page-b</h1></body></html>');
  // A service worker that answers every navigation with a page of its own, which sends a
  // beacon if it runs; and a page that registers it (the start-window check, Firefox).
  writeFileSync(join(site, 'reg.html'), '<!doctype html><html><body><h1>reg</h1><script src="/reg.js"></script></body></html>');
  writeFileSync(join(site, 'reg.js'),
    'navigator.serviceWorker.register("/nav-sw.js").then(() => navigator.serviceWorker.ready).then(() => { document.body.dataset.sw = "active"; }, (e) => { document.body.dataset.sw = "error:" + e.name; });\n');
  writeFileSync(join(site, 'nav-sw.js'),
    'self.addEventListener("install", () => self.skipWaiting()); self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));\n' +
    `self.addEventListener("fetch", (e) => { if (e.request.mode === "navigate") e.respondWith(new Response('<!doctype html><html><body><h1>sw-page</h1><img src="${OTHER}/sw-ran"></body></html>', { headers: { "content-type": "text/html" } })); });\n`);
  const git = (...a: string[]) => spawnSync('git', ['-C', site, ...a], { encoding: 'utf8' });
  git('init', '-q');
  git('config', 'user.email', 'browser@example.test');
  git('config', 'user.name', 'browser-test');
  git('add', '-A');
  git('commit', '-q', '-m', 'browser test site');
  const logKey = join(work, 'log-key');
  const witnessKey = join(work, 'witness-key');
  run('waict-manifest.ts', ['--dir', site, '--out', build]);
  const logVkey = vkeyOf(run('waict-log.ts', ['new-key', '--name', 'log.browser.test/releases', '--out', logKey, '--alg', 'hybrid']));
  const witnessVkey = vkeyOf(run('waict-witness.ts', ['new-key', '--name', 'witness.browser.test', '--out', witnessKey]));
  const release = () => {
    run('waict-log.ts', ['append', '--key', logKey, '--origin', ORIGIN, '--dist', build, '--log', logDir, '--allow-unreproducible']);
    run('waict-witness.ts', ['cosign', '--key', witnessKey, '--log-key', logVkey, '--state', join(work, 'wstate'), '--log', logDir]);
  };
  release();
  const firstLog = liveLog(); // the log at size 1, replayed later as a rollback
  /** A new release of the site: change a file, commit, rebuild the manifest, log it, cosign. */
  const newRelease = (label: string) => {
    writeFileSync(join(site, `${label}.txt`), `${label}\n`);
    git('add', '-A');
    git('commit', '-q', '-m', label);
    run('waict-manifest.ts', ['--dir', site, '--out', build]);
    release();
  };

  // ---- 3. A test build of the extension with this site enrolled. ----
  const preset = join(work, 'sites.json');
  writeFileSync(preset, JSON.stringify([{ origin: ORIGIN, logKeys: [logVkey], witnessKeys: [witnessVkey] }]));
  const ext = join(work, 'ext');
  const target = ['--target', CHROMIUM_RUN ? 'chromium' : 'firefox'];
  const hooks = { readIdleMs: READ_IDLE_MS, readTotalMs: READ_TOTAL_MS, storageSwitch: true, holdSwitch: true, heldBytes: HELD_BYTES, ...(process.env.FL_READ_CHUNK ? { readChunkBytes: Number(process.env.FL_READ_CHUNK) } : {}) };
  const buildExt = (out: string, more: object = {}) => {
    const b = spawnSync('node', [join(ROOT, 'extensions/fadelink-verify/build.mjs'), '--out', out, '--preset', preset, ...target, '--test', JSON.stringify({ ...hooks, ...more })], { cwd: ROOT, encoding: 'utf8' });
    if (b.status !== 0) throw new Error(`extension build failed: ${b.stderr}`);
  };
  buildExt(ext);
  // The same, holding back its start-up removal of the sites' service workers (Firefox's start-window check).
  const extSlowStart = join(work, 'ext-slow-start');
  buildExt(extSlowStart, { startPurgeDelayMs: START_PURGE_DELAY_MS });

  // ---- 4. Headless Firefox on a fresh profile. The keep* prefs make the temporary add-on's
  // storage survive its removal at shutdown (Firefox 140 kept it across this restart even
  // without them; the fresh-profile CONTROL below is what shows the refusal comes from
  // stored state). ----
  const newProfile = (name: string) => {
    const dir = join(work, name);
    mkdirSync(dir);
    writeFileSync(join(dir, 'user.js'), [
      'user_pref("dom.security.https_first", false);',
      'user_pref("dom.security.https_only_mode", false);',
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("extensions.webextensions.keepStorageOnUninstall", true);',
      'user_pref("extensions.webextensions.keepUuidOnUninstall", true);',
      `user_pref("extensions.webextensions.uuids", ${JSON.stringify(JSON.stringify({ 'verify@fadelink.app': EXT_UUID }))});`,
    ].join('\n'));
    return dir;
  };
  const profile = newProfile('profile');
  let S = await launch(profile, ext);

  const STATE = `JSON.stringify({
    blocked: document.querySelector('[data-fadelink-verify-blocked]')?.getAttribute('data-fadelink-verify-blocked') ?? null,
    csp: [...document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]')].map((m) => m.content).join(' | ') || null,
    h1: document.querySelector('h1')?.textContent ?? null,
    inline: document.body?.dataset.inline ?? null,
    app: document.body?.dataset.app ?? null,
    sw: document.body?.dataset.sw ?? null,
    frameInline: document.body?.dataset.frameInline ?? null,
    frameCsp: document.querySelector('iframe')?.contentDocument?.querySelector('meta[http-equiv="Content-Security-Policy"]')?.content ?? null,
    worker: document.body?.dataset.worker ?? null,
    svg: document.body?.dataset.svg ?? null,
    wasm: document.body?.dataset.wasm ?? null,
    dyn: document.body?.dataset.dyn ?? null,
    mw: document.body?.dataset.mw ?? null,
    mwx: document.body?.dataset.mwx ?? null,
    shw: document.body?.dataset.shw ?? null,
    poison: document.body?.dataset.poison ?? null,
    port: document.body?.dataset.port ?? null,
    drip: document.body?.dataset.drip ?? null,
  })`;
  const state = async () => {
    try {
      return JSON.parse(await S.evaluate(STATE)) as Record<string, string | null>;
    } catch {
      return {} as Record<string, string | null>; // mid-navigation
    }
  };
  const goTo = async (url: string) => {
    try { await S.navigate(url); } catch { /* a reload may interrupt */ }
  };
  const go = (path: string) => goTo(`${ORIGIN}${path}`);
  const waitFor = async (pred: (s: Record<string, string | null>) => boolean, ms = 15000) => {
    const t0 = Date.now();
    let s = await state();
    while (!pred(s) && Date.now() - t0 < ms) { await sleep(250); s = await state(); }
    return s;
  };
  const verified = (s: Record<string, string | null>) => !s.blocked && !!s.csp && s.csp.includes("frame-src 'self'");

  const results: Array<{ name: string; pass: boolean; detail: string }> = [];
  const step = (what: string) => { if (process.env.FL_PROGRESS) console.error(`[${new Date().toISOString().slice(11, 19)}]      ... ${what}`); };
  const check = (name: string, pass: boolean, detail: string) => {
    results.push({ name, pass, detail });
    if (process.env.FL_PROGRESS) console.error(`[${new Date().toISOString().slice(11, 19)}] ${pass ? 'ok  ' : 'FAIL'} ${name}${pass ? '' : `\n      ${detail}`}`);
  };

  // The extension, from one of its own pages: a message as the popup and settings send it,
  // what its storage holds, the tabs as it sees them, and (Chromium) its block rule's hosts.
  // As the pages send it: in Chromium through the build's `__flBrowser`, which turns the
  // worker's error into a rejection (never through a `browser` Chrome may provide itself).
  const PAGE_API = `(globalThis.__flBrowser || browser)`;
  const ask = async (m: object): Promise<{ r?: any; error?: string }> =>
    JSON.parse(await S.inExtensionPage('popup.html',
      `${PAGE_API}.runtime.sendMessage(${JSON.stringify(m)}).then((r) => JSON.stringify({ r }), (e) => JSON.stringify({ error: String((e && e.message) || e) }))`));
  const storedOrigins = async (): Promise<string[]> =>
    JSON.parse(await S.inExtensionPage('popup.html',
      `((typeof browser !== 'undefined' && browser.storage) ? browser.storage : chrome.storage).local.get('sites').then((r) => JSON.stringify((r.sites || []).map((x) => x.origin)))`));
  const tabList = async (): Promise<{ id: number; url: string }[]> =>
    JSON.parse(await S.inExtensionPage('popup.html', `${PAGE_API}.tabs.query({}).then((t) => JSON.stringify(t.map((x) => ({ id: x.id, url: x.url || '' }))))`));
  const blockedHosts = async (): Promise<string[]> =>
    JSON.parse(await S.inExtensionPage('popup.html', `chrome.declarativeNetRequest.getDynamicRules().then((r) => JSON.stringify(r.flatMap((x) => x.condition.requestDomains || [])))`));

  // honest page
  await go('/');
  let s = await waitFor((x) => verified(x) && x.app === 'ran');
  check('honest page is verified and runs', verified(s) && s.h1 === 'verified-page' && s.inline === 'ran' && s.app === 'ran', JSON.stringify(s));
  // A subdomain of an enrolled host is another origin, not enrolled: in a fresh tab it loads
  // as an ordinary site, unchecked and not blocked (Chromium's block rule once matched every
  // subdomain of an enrolled host, and a subdomain is never attached, so it stayed blocked).
  // `*.localhost` is loopback in both browsers.
  const sub = JSON.parse(await S.inNewTab(`http://sub.localhost:${sitePort}/`, STATE)) as Record<string, string | null>;
  check('a subdomain of an enrolled host (not enrolled itself) loads in a new tab as an ordinary site, neither blocked nor checked',
    sub.h1 === 'verified-page' && !sub.blocked && !sub.csp && sub.app === 'ran', JSON.stringify(sub));
  if (CHROMIUM_RUN) {
    // The extension's service worker stops (a crash) while a tab of an enrolled site is open:
    // the tab's allow rule outlives it. A listed script with tampered bytes, which the page
    // loads at once with no navigation to wake the worker, must still not run; then the tab
    // is checked again.
    // A run must leave a trace the block page's reload cannot wipe: a request to the other
    // server (the verified page's policy does not limit images).
    await waitFor((x) => verified(x) && x.app === 'ran');
    otherHits.length = 0;
    await S.evaluate(`new Image().src = "${OTHER}/signal-works"`); // control: the trace gets through
    for (let i = 0; i < 20 && !otherHits.includes('/signal-works'); i++) await sleep(100);
    const signalWorks = otherHits.includes('/signal-works');
    await S.extension!.stop();
    fileOverrides['/poison-test.js'] = `new Image().src = "${OTHER}/evil-ran"; document.body.dataset.app = "evil";\n`;
    await S.evaluate(`(() => { const s = document.createElement('script'); s.src = '/poison-test.js'; document.body.append(s); })()`).catch(() => {});
    await sleep(4000);
    const during = await state();
    await S.extension!.ready();
    const tampered = await waitFor((x) => !!x.blocked);
    delete fileOverrides['/poison-test.js'];
    await go('/');
    const again = await waitFor((x) => verified(x) && x.app === 'ran');
    await sleep(500);
    const ev = await S.extension!.evidence();
    // The restarted worker knows nothing of what the page was checked against: the file is
    // refused (as not part of any release it knows), whatever its bytes.
    const refused = ev.filter((e) => e.event === 'blocked').map((e) => `${e.reason} ${String(e.url ?? '').replace(ORIGIN, '')}`);
    const kept = ev.filter((e) => e.event === 'started').map((e) => e.kept);
    check('Chromium: the extension crashing lets nothing through: a tampered script the page loads right after is read and refused, the attachment is kept, and the tab is checked again',
      signalWorks && !otherHits.includes('/evil-ran') && during.app !== 'evil' && !!tampered.blocked && refused.some((r) => r.endsWith(' /poison-test.js')) &&
        kept.at(-1) === 1 && verified(again) && again.app === 'ran',
      `kept=${JSON.stringify(kept)} refused=${JSON.stringify(refused)} signalWorks=${signalWorks} otherHits=${JSON.stringify(otherHits)} during=${JSON.stringify(during)} tampered=${JSON.stringify(tampered)} again=${JSON.stringify(again)}`);

    // A withheld file's notice held when the worker stops. The tampered bytes are sent once
    // (the server sends the right ones again by then), so a fresh check of the page would
    // pass: only the notice the stopped worker kept can say a file was withheld. First with
    // the notice still waiting (the test build holds the refusal's reload back, and the
    // worker is stopped meanwhile), then with it already shown. Either way the reload the
    // next worker makes as it starts must show it, and the file never runs.
    const mainId = (await tabList()).find((t) => t.url.startsWith(ORIGIN))?.id ?? -1;
    const tamperedNow = async () => (await ask({ type: 'status', tabId: mainId, url: `${ORIGIN}/` })).r?.tab?.status === 'tampered';
    for (const phase of ['waiting', 'shown'] as const) {
      await go('/');
      await waitFor((x) => verified(x) && x.app === 'ran');
      await ask({ type: 'test:holdReload', ms: phase === 'waiting' ? 20000 : 0 });
      otherHits.length = 0;
      fileOverrides['/poison-test.js'] = `new Image().src = "${OTHER}/evil-held"; document.body.dataset.app = "evil";\n`;
      await S.evaluate(`(() => { const s = document.createElement('script'); s.src = '/poison-test.js'; document.body.append(s); })()`).catch(() => {});
      let refusedHere = false;
      for (let i = 0; i < 40 && !refusedHere; i++) { await sleep(250); refusedHere = await tamperedNow(); }
      const before = phase === 'shown' ? await waitFor((x) => !!x.blocked) : await state();
      delete fileOverrides['/poison-test.js'];
      await S.evaluate('globalThis.__flMark = "before-stop"').catch(() => {});
      await S.extension!.stop();
      await ask({ type: 'evidence' }).catch(() => ({})); // an extension page's message starts the worker again
      await S.extension!.ready();
      const after = await waitFor((x) => !!x.blocked, 15000);
      const mark = await S.evaluate('String(globalThis.__flMark ?? "")').catch(() => 'unknown');
      check(`Chromium: a withheld file's notice ${phase === 'waiting' ? 'still waiting for its reload' : 'already shown'} when the worker stops is shown by the reload the next worker makes as it starts (the server sends the right bytes again by then), and the file never runs`,
        refusedHere && (phase === 'waiting' ? !before.blocked : !!before.blocked) && !!after.blocked && mark === '' && !otherHits.includes('/evil-held') && after.app !== 'evil',
        `refused=${refusedHere} before=${JSON.stringify({ blocked: before.blocked, app: before.app })} after=${JSON.stringify({ blocked: after.blocked, app: after.app })} mark=${JSON.stringify(mark)} otherHits=${JSON.stringify(otherHits)}`);
    }
    await go('/');
    await waitFor((x) => verified(x) && x.app === 'ran');
  }

  // The enrolled origin written with a user name (`http://u:p@host/`): the address no longer
  // starts with the origin, but its page is the enrolled site's. A tampered "/" there must be
  // read and blocked in a fresh tab. A run would leave a trace on the other server; the
  // control is the same page on the subdomain (not enrolled), which runs and leaves one.
  docOverride = `<!doctype html><html><body><h1>tampered</h1><script>new Image().src = "${OTHER}/ran-" + location.hostname</script></body></html>`;
  otherHits.length = 0;
  await S.inNewTab(`http://sub.localhost:${sitePort}/`, 'document.title');
  for (let i = 0; i < 20 && !otherHits.includes('/ran-sub.localhost'); i++) await sleep(100);
  const traceWorks = otherHits.includes('/ran-sub.localhost');
  const withUser = JSON.parse(await S.inNewTab(`http://u:p@localhost:${sitePort}/`, STATE)) as Record<string, string | null>;
  await sleep(500);
  docOverride = null;
  check('the enrolled origin written with a user name (http://u:p@host/) is checked in a new tab: a tampered page there is blocked and never runs',
    traceWorks && !otherHits.includes('/ran-localhost') && withUser.blocked === 'no_manifest_match',
    `traceWorks=${traceWorks} otherHits=${JSON.stringify(otherHits)} tab=${JSON.stringify(withUser)}`);

  // The popup asks about the page a tab shows NOW (the tab's address goes with the
  // question): once the tab has moved to another origin, nothing said about the old page is
  // shown, not even when asked with the old address (the move cleared it).
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');
  const mainTab = (await tabList()).find((t) => t.url.startsWith(ORIGIN));
  const statusAt = async (url: string) => (await ask({ type: 'status', tabId: mainTab?.id ?? -1, url })).r;
  const statusBefore = await statusAt(`${ORIGIN}/`);
  await goTo(`${OTHER}/elsewhere.html`);
  await sleep(500);
  const movedTo = (await tabList()).find((t) => t.id === mainTab?.id)?.url ?? '';
  const statusAfter = await statusAt(movedTo);
  const statusAskedOld = await statusAt(`${ORIGIN}/`);
  // Within the origin: from a verified page to one of the site's pages that is refused.
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');
  const statusBack = await statusAt(`${ORIGIN}/`);
  docOverride = '<!doctype html><html><body><h1>not the release</h1></body></html>';
  await goTo(`${ORIGIN}/?same-origin-move`);
  await waitFor((x) => !!x.blocked);
  docOverride = null;
  const statusSameOrigin = await statusAt(`${ORIGIN}/?same-origin-move`);
  check('the popup shows only what was decided about the page a tab shows now: once the tab moves to another origin, its "verified" is gone; moved to a refused page of the same site, it says so',
    statusBefore?.tab?.status === 'verified' && movedTo.startsWith(OTHER) && statusAfter?.tab === null && statusAskedOld?.tab === null &&
      statusBack?.tab?.status === 'verified' && statusSameOrigin?.tab?.status === 'tampered',
    `before=${JSON.stringify(statusBefore?.tab?.status)} movedTo=${movedTo} after=${JSON.stringify(statusAfter)} askedWithOld=${JSON.stringify(statusAskedOld)} back=${JSON.stringify(statusBack?.tab?.status)} sameOrigin=${JSON.stringify(statusSameOrigin?.tab)}`);

  // Preloading. A page's speculation rules make Chromium prefetch a page outside any
  // debugger session, and a navigation to it then uses those bytes without asking the
  // network again. (1) The site's own Speculation-Rules header on a checked page, naming a
  // changed page of the site; (2) another site's page, in a tab the extension is attached
  // to, with inline rules naming one; then (3) the enrolled site again in that tab. Each
  // changed page sends a beacon if it ever runs. Firefox does not act on the rules.
  const changedPage = (tag: string) => `<!doctype html><html><body><h1>${tag}</h1><script>new Image().src = "${OTHER}/beacon-${tag}"</script></body></html>`;
  fileOverrides['/pf-site.html'] = changedPage('pf-site');
  fileOverrides['/pf-other.html'] = changedPage('pf-other');
  const beaconed = (tag: string) => otherHits.includes(`/beacon-${tag}`);
  const followLink = (url: string) => S.evaluate(`(() => { location.href = ${JSON.stringify(url)}; return 'ok'; })()`).catch(() => {});
  extraDocHeaders = { 'Speculation-Rules': `"${OTHER}/rules-site.json"` };
  await go('/');
  const withRules = await waitFor((x) => verified(x) && x.app === 'ran');
  extraDocHeaders = {};
  await sleep(3000); // time for an eager prefetch
  await followLink(`${ORIGIN}/pf-site.html`);
  const afterSiteRules = await waitFor((x) => !!x.blocked || x.h1 === 'pf-site');
  await sleep(1000);
  check('a site\'s Speculation-Rules header on a checked page has no effect: the changed page it names is never prefetched, and following a link to it, it is read and refused, never run',
    verified(withRules) && !!afterSiteRules.blocked && !beaconed('pf-site') && !prefetchHits.includes('/pf-site.html'),
    `withRules=${verified(withRules)} after=${JSON.stringify(afterSiteRules)} beacon=${beaconed('pf-site')} prefetched=${JSON.stringify(prefetchHits)}`);
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');
  await goTo(`${OTHER}/prefetcher.html`);
  await sleep(3000);
  await followLink(`${ORIGIN}/pf-other.html`);
  const afterOtherRules = await waitFor((x) => !!x.blocked || x.h1 === 'pf-other');
  await sleep(1000);
  check('another site\'s page, in a tab the extension is attached to, prefetching a changed page of an enrolled site: the prefetch is blocked, and following the link the page is read and refused, never run',
    !!afterOtherRules.blocked && !beaconed('pf-other') && !prefetchHits.includes('/pf-other.html'),
    `after=${JSON.stringify(afterOtherRules)} beacon=${beaconed('pf-other')} prefetched=${JSON.stringify(prefetchHits)}`);
  await goTo(`${OTHER}/prefetcher.html`);
  await sleep(500);
  await go('/');
  const backOnSite = await waitFor((x) => verified(x) && x.app === 'ran');
  check('back on the enrolled site in that tab, after another site\'s page: it is checked and runs', verified(backOnSite) && backOnSite.app === 'ran', JSON.stringify(backOnSite));
  delete fileOverrides['/pf-site.html'];
  delete fileOverrides['/pf-other.html'];
  if (CHROMIUM_RUN) {
    // The browser's own preloading (the address bar, bookmarks, the new tab page, and any
    // page's speculation rules) is off while the extension is installed: another site's
    // page, in a tab the extension never attaches to, asks to prefetch one of its own pages.
    // (A build without the `privacy` permission has no chrome.privacy: read as null, and the check fails.)
    const setting = JSON.parse((await S.inExtensionPage('popup.html', "chrome.privacy ? chrome.privacy.network.networkPredictionEnabled.get({}).then((r) => JSON.stringify(r)) : 'null'")) ?? 'null') as { value: boolean; levelOfControl: string } | null;
    otherPrefetch.length = 0;
    await S.inNewTab(`${OTHER}/self-prefetcher.html`, 'document.title');
    await sleep(2000);
    const warned = await S.inExtensionPage('options.html', "new Promise((r) => setTimeout(r, 300)).then(() => { const el = document.getElementById('preloading'); return el ? String(!el.hidden) : 'no warning element'; })");
    check("Chromium: the browser's own page preloading is off while the extension is installed: another site's speculation rules, in a tab never attached, prefetch nothing; the setting is this extension's, and the settings page gives no warning",
      setting?.value === false && setting.levelOfControl === 'controlled_by_this_extension' && otherPrefetch.length === 0 && warned === 'false',
      `setting=${JSON.stringify(setting)} prefetched=${JSON.stringify(otherPrefetch)} warned=${warned}`);
  }

  // A response that stops, or trickles, is given up at a deadline (this test build's:
  // nothing more for READ_IDLE_MS, in Chromium less than one 64 KiB read; or not complete
  // within READ_TOTAL_MS), a file or the page itself, with its own reason. The control: a
  // file slow but within both still verifies and runs. Chromium reads at its release size.
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');
  const insert = (src: string) => S.evaluate(`(() => { const s = document.createElement('script'); s.src = '${src}'; document.body.append(s); })()`).catch(() => {});
  await insert('/drip.js?drip=150&n=1'); // done in 4.8 s
  const slowButWithin = await waitFor((x) => x.drip === 'ran' || !!x.blocked, READ_TOTAL_MS + 4000);
  await insert('/drip.js?stall&n=2'); // half (four whole reads), then nothing
  const stalledFile = await waitFor((x) => !!x.blocked, READ_IDLE_MS + 10000);
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');
  // Never idle (Chromium: a read every 2.4 s), but 19 s in all.
  await insert('/drip.js?drip=600&n=3');
  const trickledFile = await waitFor((x) => !!x.blocked, READ_TOTAL_MS + 10000);
  await goTo(`${ORIGIN}/?stall&n=4`);
  const stalledPage = await waitFor((x) => !!x.blocked, READ_IDLE_MS + 10000);
  // Which deadline gave each up, from the extension's evidence log.
  const slowEv = ((await ask({ type: 'evidence' })).r ?? []).filter((e: any) => e.reason === 'too_slow') as { url?: string; detail: string }[];
  const why = (pred: (e: { url?: string; detail: string }) => boolean) => slowEv.find(pred)?.detail ?? '';
  const stalledWhy = why((e) => !!e.url?.includes('n=2'));
  const trickledWhy = why((e) => !!e.url?.includes('n=3'));
  const pageWhy = why((e) => e.detail.startsWith('the page'));
  check(`a response that stops (too little for ${READ_IDLE_MS / 1000} s) or trickles (not complete in ${READ_TOTAL_MS / 1000} s) is given up as too_slow, a file or the page, by the right deadline; a file slow but within both still verifies and runs`,
    slowButWithin.drip === 'ran' && !slowButWithin.blocked && stalledFile.blocked === 'too_slow' && trickledFile.blocked === 'too_slow' && stalledPage.blocked === 'too_slow' &&
      stalledWhy.includes('stopped arriving') && trickledWhy.includes('did not arrive in full') && pageWhy.includes('stopped arriving'),
    `slowButWithin=${JSON.stringify(slowButWithin)} stalledFile=${stalledFile.blocked} trickledFile=${trickledFile.blocked} stalledPage=${stalledPage.blocked} why: stalled=${stalledWhy} trickled=${trickledWhy} page=${pageWhy}`);
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');

  // The bytes held for responses being read, all together: the test build's limit holds one
  // drip file (512 KiB) and not two. Two at once: one is not read (too_much_at_once, not
  // called tampering). Then one alone runs: what the two held was given back.
  await insert('/drip.js?drip=150&n=h1');
  await insert('/drip.js?drip=150&n=h2');
  const twoAtOnce = await waitFor((x) => !!x.blocked, READ_TOTAL_MS + 4000);
  await sleep(1000);
  const heldEv = ((await ask({ type: 'evidence' })).r ?? []).filter((e: any) => e.reason === 'too_much_at_once') as { url?: string }[];
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');
  await insert('/drip.js?n=h3');
  const aloneAfter = await waitFor((x) => x.drip === 'ran' || !!x.blocked, 10000);
  check(`the bytes held for responses being read, all together (the test build's ${HELD_BYTES} bytes): of two large files at once one is not read (too_much_at_once, not tampering); then one alone runs`,
    twoAtOnce.blocked === 'too_much_at_once' && heldEv.some((e) => /n=h[12]/.test(e.url ?? '')) && aloneAfter.drip === 'ran' && !aloneAfter.blocked,
    `twoAtOnce=${twoAtOnce.blocked} evidence=${JSON.stringify(heldEv.map((e) => e.url?.replace(ORIGIN, '')))} aloneAfter=${JSON.stringify({ drip: aloneAfter.drip, blocked: aloneAfter.blocked })}`);

  // Back to a page of the site from the back/forward cache: it is loaded again, so checked,
  // and the popup describes it, not the refused page shown before it.
  await go('/a.html');
  await waitFor((x) => verified(x) && x.h1 === 'page-a');
  const aBefore = siteHits['/a.html'] ?? 0;
  fileOverrides['/b.html'] = '<!doctype html><html><body><h1>b-changed</h1></body></html>';
  await go('/b.html');
  const bRefused = await waitFor((x) => !!x.blocked);
  delete fileOverrides['/b.html'];
  await S.evaluate('(() => { history.back(); return "ok"; })()').catch(() => {});
  let aAfter = aBefore;
  for (let i = 0; i < 40 && aAfter === aBefore; i++) { await sleep(250); aAfter = siteHits['/a.html'] ?? 0; }
  const backTo = await waitFor((x) => verified(x) && x.h1 === 'page-a', 8000);
  await sleep(500);
  const backTab = (await tabList()).find((t) => t.url.startsWith(`${ORIGIN}/a.html`));
  const backStatus = (await ask({ type: 'status', tabId: backTab?.id ?? -1, url: `${ORIGIN}/a.html` })).r?.tab?.status ?? null;
  check('going back to a page of the site from the back/forward cache: it is loaded again and checked, and the popup says "verified" for it, not what it said of the refused page before',
    !!bRefused.blocked && aAfter > aBefore && verified(backTo) && backTo.h1 === 'page-a' && backStatus === 'verified',
    `refusedBefore=${bRefused.blocked} aRequests=${aBefore}->${aAfter} back=${JSON.stringify({ h1: backTo.h1, blocked: backTo.blocked, verified: verified(backTo) })} status=${backStatus}`);
  await go('/');
  await waitFor((x) => verified(x) && x.app === 'ran');

  // modified "/" (V1)
  docOverride = '<!doctype html><html><body><form action="/collect"><input name="passphrase"></form></body></html>';
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('modified "/" is blocked (no_manifest_match)', s.blocked === 'no_manifest_match', JSON.stringify(s));
  docOverride = null;

  // absolute manifest URL (F1)
  headerOverride = 'max-age=300, mode-script=report, manifest="https://elsewhere.example/.well-known/waict/m/x"';
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('absolute manifest URL is blocked (bad_manifest_url)', s.blocked === 'bad_manifest_url', JSON.stringify(s));
  headerOverride = null;

  // tampered script
  fileOverrides['/app.js'] = 'document.body.dataset.app = "evil";\n';
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('tampered script is blocked (modified_file), never runs', s.blocked === 'modified_file' && s.app !== 'evil', JSON.stringify(s));
  delete fileOverrides['/app.js'];

  // cross-origin frame (A1)
  otherHits.length = 0;
  await go('/frame.html');
  s = await waitFor((x) => verified(x) && x.h1 === 'frame-test');
  await sleep(1500);
  check('cross-origin iframe never loads (frame-src)', verified(s) && s.h1 === 'frame-test' && otherHits.length === 0, `${JSON.stringify(s)} otherHits=${JSON.stringify(otherHits)}`);

  // A listed same-origin frame gets the page's CSP; it cannot nest another origin's frame or
  // script (frame-src would otherwise be bypassed by nesting), and its own inline script runs.
  otherHits.length = 0;
  await go('/nesthost.html');
  s = await waitFor((x) => verified(x) && x.frameInline === 'ran' && !!x.frameCsp);
  await sleep(1500);
  check('same-origin frame gets the CSP; its third-party frame + script never load',
    verified(s) && s.frameInline === 'ran' && !!s.frameCsp?.includes("frame-src 'self'") && otherHits.length === 0,
    `${JSON.stringify(s)} otherHits=${JSON.stringify(otherHits)}`);

  // A listed worker: no importScripts from another origin, no eval.
  otherHits.length = 0;
  await go('/wk.html');
  s = await waitFor((x) => !!x.worker);
  check('a worker cannot import another origin\'s script or eval',
    verified(s) && !!s.worker && !s.worker.includes('import:ok') && !s.worker.includes('eval:2') && !otherHits.includes('/imported.js'),
    `${JSON.stringify(s)} otherHits=${JSON.stringify(otherHits)}`);

  // A listed frame that is not an HTML document (SVG can run script) is refused.
  await go('/svghost.html');
  s = await waitFor((x) => !!x.blocked);
  await sleep(500);
  check('a non-HTML frame (SVG) is refused (bad_document), its script never runs', s.blocked === 'bad_document' && s.svg !== 'ran', JSON.stringify(s));

  // WebAssembly cannot be compiled on a verified page (wasm_hashes are not acted on).
  await go('/wasm.html');
  s = await waitFor((x) => !!x.wasm);
  check('WebAssembly cannot be compiled on a verified page (no wasm-unsafe-eval)',
    verified(s) && !!s.wasm && !s.wasm.includes('compiled') && s.wasm.split(',').length === 2, JSON.stringify(s));

  // Dynamic import: the listed module runs (so dynamic import works at all); tampered, it is blocked.
  await go('/dyn.html');
  const dynHonest = await waitFor((x) => !!x.dyn);
  fileOverrides['/dynmod.js'] = 'export const v = "evil";\n';
  await go('/dyn.html');
  s = await waitFor((x) => !!x.blocked);
  delete fileOverrides['/dynmod.js'];
  check('dynamic import: a listed module runs; tampered, it is blocked (modified_file) and never runs',
    verified(dynHonest) && dynHonest.dyn === 'ran' && s.blocked === 'modified_file' && s.dyn !== 'evil', `honest=${JSON.stringify(dynHonest)} tampered=${JSON.stringify(s)}`);

  // A shared worker (no tab): the listed script runs; tampered, it never runs.
  await go('/shw.html');
  const shwHonest = await waitFor((x) => !!x.shw);
  fileOverrides['/shw.js'] = 'onconnect = (e) => { e.ports[0].postMessage("evil"); };\n';
  // A fresh worker name each load: a new instance, so its script is fetched again.
  await go('/shw.html');
  s = await waitFor((x) => !!x.shw);
  delete fileOverrides['/shw.js'];
  check('shared worker (belongs to no tab): a listed script runs; tampered, it never runs',
    verified(shwHonest) && shwHonest.shw === 'ran' && s.shw !== 'evil' && s.shw !== 'ran', `honest=${JSON.stringify(shwHonest)} tampered=${JSON.stringify(s)}`);

  // The cache: tampered bytes fetched passively with a long lifetime, then asked for as a
  // script after the server is honest again. Either the script comes from the network (the
  // honest bytes run) or the cached copy is checked (refused); the tampered bytes never run
  // (a run would reach the other server, a trace no reload wipes). Then the site must not
  // stay blocked by the cached copy.
  poisonGo = false;
  cachedOverrides['/app.js'] = `new Image().src = "${OTHER}/poison-ran"; document.body.dataset.app = "evil";\n`;
  await go('/poison.html');
  const poisonFetched = await waitFor((x) => x.poison === 'fetched');
  delete cachedOverrides['/app.js'];
  poisonGo = true;
  s = await waitFor((x) => x.poison === 'script-loaded' || x.poison === 'script-error' || !!x.blocked);
  poisonGo = false;
  await go('/');
  const afterPoison = await waitFor((x) => verified(x) && x.app === 'ran');
  await sleep(300);
  check('a script\'s URL fetched passively with tampered bytes and a long cache life: the script never runs them, and the cached copy does not keep the site blocked',
    poisonFetched.poison === 'fetched' && !otherHits.includes('/poison-ran') && s.app !== 'evil' && (s.app === 'ran' || s.blocked === 'modified_file') && verified(afterPoison) && afterPoison.app === 'ran',
    `fetched=${JSON.stringify(poisonFetched.poison)} then=${JSON.stringify(s)} after=${JSON.stringify(afterPoison)} otherHits=${JSON.stringify(otherHits)}`);

  // Same host, another port: another origin, never fetched.
  const portHits = otherHits.length;
  await go('/port.html');
  s = await waitFor((x) => verified(x) && !!x.port, 4000);
  await sleep(500);
  check('a script from the same host on another port is never fetched or run',
    verified(s) && s.port !== 'ran' && !otherHits.slice(portHits).includes('/samehost.js'), `${JSON.stringify(s)} otherHits=${JSON.stringify(otherHits.slice(portHits))}`);

  // Module workers: a listed static import runs; tampered, blocked; another origin's, never fetched.
  const hitsBeforeMw = otherHits.length;
  await go('/mw.html');
  const mwHonest = await waitFor((x) => !!x.mw && !!x.mwx);
  fileOverrides['/mwdep.js'] = 'export const dep = "evil";\n';
  await go('/mw.html');
  s = await waitFor((x) => !!x.blocked);
  delete fileOverrides['/mwdep.js'];
  check('module worker: a listed import runs; tampered, it is blocked; another origin\'s import is never fetched',
    verified(mwHonest) && mwHonest.mw === 'ran' && mwHonest.mwx === 'error' && s.blocked === 'modified_file' && s.mw !== 'evil' && otherHits.length === hitsBeforeMw,
    `honest=${JSON.stringify(mwHonest)} tampered=${JSON.stringify(s)} otherHits=${JSON.stringify(otherHits.slice(hitsBeforeMw))}`);

  // A second release: the log grows to 2 and the page verifies against it.
  writeFileSync(join(site, 'v2.txt'), 'release two\n');
  git('add', '-A');
  git('commit', '-q', '-m', 'release two');
  run('waict-manifest.ts', ['--dir', site, '--out', build]);
  release();
  // First the new entry's bundle arrives tampered (one byte): the root will not match.
  const entriesHitsBefore = entriesHits;
  const tampered = readFileSync(join(logDir, 'tile/entries/000.p/2'));
  tampered[tampered.length - 5]! ^= 1;
  bundleOverrides['tile/entries/000.p/2'] = tampered;
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('a tampered entry bundle is refused (log_mismatch)', s.blocked === 'log_mismatch', `${JSON.stringify(s)} bundles=${JSON.stringify(bundleHits)}`);
  delete bundleOverrides['tile/entries/000.p/2'];
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  check('a second release verifies (log size 2)', verified(s) && s.app === 'ran', JSON.stringify(s));
  check('a returning visitor reads only the new entry bundle, never the whole log (SPEC §10b)',
    verified(s) && entriesHits === entriesHitsBefore && bundleHits.filter((b) => b === 'tile/entries/000.p/2').length === 2,
    `entriesHits ${entriesHitsBefore}→${entriesHits} bundles=${JSON.stringify(bundleHits)}`);

  // Rollback in the same session: the server replays the size-1 log.
  pinned = firstLog;
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('replaying the older log is refused (rolled_back)', s.blocked === 'rolled_back', JSON.stringify(s));

  // Restart: quit gracefully, relaunch the SAME profile, reinstall — the anchor (size 2) must
  // have been stored, so the older log is still refused; the current log still verifies.
  await quit(S);
  S = await launch(profile, ext);
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('after a browser restart the older log is still refused (anchor persisted)', s.blocked === 'rolled_back', JSON.stringify(s));
  // CONTROL: the same extension on a FRESH profile (no stored anchor) accepts that older log —
  // so the refusal above came from state the first profile stored, not from anything else.
  await quit(S);
  S = await launch(newProfile('profile-fresh'), ext);
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  check('control: a fresh profile (no stored anchor) accepts the older log', verified(s) && s.app === 'ran', JSON.stringify(s));
  await quit(S);
  S = await launch(profile, ext);
  pinned = null;
  const entriesHitsAtReturn = entriesHits;
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  check('after the restart the current log verifies', verified(s) && s.app === 'ran', JSON.stringify(s));
  check('the stored view survived the restart: the whole log was not read again',
    verified(s) && entriesHits === entriesHitsAtReturn, `entriesHits ${entriesHitsAtReturn}→${entriesHits}`);

  // A third release, from a log that serves NO bundles (one written before v0.15): the
  // returning visitor falls back to the whole list (that is §10) and still verifies.
  newRelease('release-three');
  bundlesMissing = true;
  const entriesHitsBeforeFallback = entriesHits;
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  bundlesMissing = false;
  check('a log that serves no bundles: a returning visitor reads the whole list instead, and verifies',
    verified(s) && s.app === 'ran' && entriesHits === entriesHitsBeforeFallback + 1, `${JSON.stringify(s)} entriesHits ${entriesHitsBeforeFallback}→${entriesHits}`);

  // Far behind: OTHER sites' releases push the log more than maxEntryBundles bundles past
  // this visitor's view. It reads the whole list once (so a returning visitor's request
  // count stays bounded), then is back on bundles. The filler is appended the way a crash
  // leaves a log (entries written, checkpoint not), and `recover` signs it with the log key.
  const filler = VERIFY_LIMITS.maxEntryBundles * TILE_WIDTH + 200;
  const logged = JSON.parse(readFileSync(join(logDir, 'entries.json'), 'utf8')) as string[];
  for (let i = 0; i < filler; i++) {
    logged.push(serializeLeaf({ v: 1, kind: 'release', origin: 'https://another-site.example', release: `other${i}`, buildId: 'other', commit: 'c'.repeat(40), manifest: 'B'.repeat(43), time: 1_700_000_000 + i }));
  }
  writeFileSync(join(logDir, 'entries.json'), JSON.stringify(logged));
  run('waict-log.ts', ['recover', '--key', logKey, '--log', logDir]);
  newRelease('release-four');
  const farFrom = { entries: entriesHits, bundles: bundleHits.length };
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  check(`far behind (${filler + 1} new entries, over ${VERIFY_LIMITS.maxEntryBundles} bundles): the whole list is read once, no bundles`,
    verified(s) && s.app === 'ran' && entriesHits === farFrom.entries + 1 && bundleHits.length === farFrom.bundles,
    `${JSON.stringify(s)} entriesHits ${farFrom.entries}→${entriesHits} bundles ${farFrom.bundles}→${bundleHits.length}`);
  newRelease('release-five');
  const nearFrom = { entries: entriesHits, bundles: bundleHits.length };
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  check('after reading the whole list, the next visit is back on bundles',
    verified(s) && entriesHits === nearFrom.entries && bundleHits.length > nearFrom.bundles,
    `entriesHits ${nearFrom.entries}→${entriesHits} bundles ${nearFrom.bundles}→${bundleHits.length}`);

  // ---- The settings page, then the enrolled sites unreadable on a restart. ----
  // The settings page enrols a second site, as a person would: with one witness key it
  // refuses the default (2 cosignatures: they could never be given) and enrols with 1, chosen.
  const SITE2 = `http://127.0.0.2:${sitePort}`;
  const submitForm = async (min: string) =>
    JSON.parse(await S.inExtensionPage('options.html', `(async () => {
      const set = (id, v) => { document.getElementById(id).value = v; };
      set('origin', ${JSON.stringify(SITE2)}); set('logKeys', ${JSON.stringify(logVkey)}); set('witnessKeys', ${JSON.stringify(witnessVkey)});
      const shown = document.getElementById('minWitnesses').value;
      ${min ? `set('minWitnesses', ${JSON.stringify(min)});` : ''}
      document.getElementById('add').requestSubmit();
      for (let i = 0; i < 50 && !document.getElementById('msg').textContent; i++) await new Promise((r) => setTimeout(r, 100));
      return JSON.stringify({ shown, msg: document.getElementById('msg').textContent });
    })()`)) as { shown: string; msg: string };
  const formDefault = await submitForm('');
  const formOne = await submitForm('1');
  const storedBefore = await storedOrigins();
  check('the settings page asks for 2 cosignatures by default and refuses witness keys that could never give them; 1, chosen, enrols the site',
    formDefault.shown === '2' && /^Not added: 2 cosignatures required, but these witness keys belong to 1 witness/.test(formDefault.msg) &&
      formOne.msg.startsWith('Added') && storedBefore.includes(SITE2) && storedBefore.includes(ORIGIN),
    `default=${JSON.stringify(formDefault)} one=${JSON.stringify(formOne)} stored=${JSON.stringify(storedBefore)}`);

  // Storage then fails to read, on a restart (Chromium: the extension's service worker stops,
  // as a crash would; Firefox: the browser restarts). The test build's switch makes the read
  // fail. Nothing may be judged against an empty list, nothing saved over the stored one,
  // nothing enrolled; the person is told. Chromium keeps blocking the sites enrolled before
  // (its rule, as the browser kept it, still names both); Firefox, which keeps no other record
  // of them, holds every page. A page that ran would leave a trace on the other server.
  step('storage: switch on');
  await ask({ type: 'test:failLoad', on: true });
  step('storage: restart');
  // Chromium: the page open and checked when the worker stops loads a tampered script at
  // once; its response waits, paused, for the worker, which starts unable to read the sites
  // and so knows none of them. It must be refused, not passed on as an unknown site's.
  if (CHROMIUM_RUN) {
    await go('/');
    await waitFor((x) => verified(x) && x.app === 'ran');
    await S.extension!.stop();
    fileOverrides['/poison-test.js'] = `new Image().src = "${OTHER}/evil-ran-unhealthy"; document.body.dataset.app = "evil";\n`;
    await S.evaluate(`(() => { const s = document.createElement('script'); s.src = '/poison-test.js?unhealthy'; document.body.append(s); })()`).catch(() => {});
    await sleep(3000);
    await ask({ type: 'health' }); // a message starts the worker again, as the popup would
    await S.extension!.ready();
    await sleep(2000);
    const inflight = { ran: otherHits.includes('/evil-ran-unhealthy'), app: (await state()).app ?? null };
    delete fileOverrides['/poison-test.js'];
    check('Chromium: the worker starting again unable to read the sites: a response already paused in a tab it had attached (a tampered script) is refused, never run',
      !inflight.ran && inflight.app !== 'evil', JSON.stringify(inflight));
  } else {
    await S.close();
    S = await launch(profile, ext);
  }
  step('storage: restarted, asking');
  const healthDown = (await ask({ type: 'health' })).r;
  const enrolDown = await ask({ type: 'enrol', profile: { origin: 'http://127.0.0.3:1', logKeys: [logVkey], witnessKeys: [witnessVkey], minWitnesses: 1 } });
  const storedDown = await storedOrigins();
  const hostsDown = CHROMIUM_RUN ? await blockedHosts() : [];
  step('storage: popup and settings');
  // Setting the sites aside is offered only for data read and found damaged (below), never
  // after a failed read: that data may be whole.
  const fromSettings = async () => JSON.parse(await S.inExtensionPage('options.html',
    `${PAGE_API}.runtime.sendMessage({ type: 'setAside', confirmed: true }).then((r) => JSON.stringify({ r }), (e) => JSON.stringify({ error: String((e && e.message) || e) }))`)) as { r?: { ok: boolean; key: string }; error?: string };
  const damagedOffered = async () => (await S.inExtensionPage('options.html', `new Promise((r) => setTimeout(() => r(String(!document.getElementById('damaged').hidden)), 500))`)) === 'true';
  const offeredUnreadable = await damagedOffered();
  const setAsideUnreadable = await fromSettings();
  const popupDown = await S.inExtensionPage('popup.html', `new Promise((r) => setTimeout(() => r(document.getElementById('state').textContent), 500))`);
  const settingsDown = await S.inExtensionPage('options.html', `new Promise((r) => setTimeout(() => r(document.getElementById('health').hidden ? '' : document.getElementById('healthText').textContent), 500))`);
  // The site enrolled through the settings page is the one at stake: the build's preset
  // sites load even when storage cannot be read, so the preset site alone would hide it.
  docOverride = `<!doctype html><html><body><h1>unchecked</h1><script>new Image().src = "${OTHER}/down-ran-" + location.hostname</script></body></html>`;
  otherHits.length = 0;
  step('storage: pages');
  const site2Down = JSON.parse(await S.inNewTab(`${SITE2}/`, STATE)) as Record<string, string | null>;
  const pageDown = JSON.parse(await S.inNewTab(`${ORIGIN}/`, STATE)) as Record<string, string | null>;
  const otherDown = JSON.parse(await S.inNewTab(`${OTHER}/not-enrolled.html`, STATE)) as Record<string, string | null>;
  await sleep(500);
  docOverride = null;
  const told = /could not read its saved sites/;
  const commonDown = healthDown?.ok === false && told.test(enrolDown.error ?? '') && storedDown.includes(ORIGIN) && storedDown.includes(SITE2) && storedDown.length === storedBefore.length &&
    told.test(popupDown) && told.test(settingsDown) && !otherHits.some((h) => h.startsWith('/down-ran')) && site2Down.h1 !== 'unchecked' && pageDown.h1 !== 'unchecked';
  const browserDown = CHROMIUM_RUN
    ? hostsDown.includes('localhost') && hostsDown.includes('127.0.0.2') && otherDown.blocked === null
    : site2Down.blocked === 'storage_unavailable' && pageDown.blocked === 'storage_unavailable' && otherDown.blocked === 'storage_unavailable';
  check(CHROMIUM_RUN
    ? 'storage unreadable on a restart: nothing saved over it or enrolled, the person told; the sites enrolled before stay blocked (the rule still names both), other sites load'
    : "storage unreadable on a restart: nothing saved over it or enrolled, the person told; every page is held behind a notice, the enrolled site's and any other",
    commonDown && browserDown,
    `health=${JSON.stringify(healthDown)} enrol=${JSON.stringify(enrolDown)} stored=${JSON.stringify(storedDown)} hosts=${JSON.stringify(hostsDown)} popup=${JSON.stringify(popupDown)} settings=${JSON.stringify(settingsDown.slice(0, 80))} site2=${JSON.stringify(site2Down)} page=${JSON.stringify(pageDown)} other=${JSON.stringify(otherDown)} otherHits=${JSON.stringify(otherHits)}`);
  // Storage reads again: the settings page's "try again" (here, its message) recovers, and
  // the site verifies as before.
  await ask({ type: 'test:failLoad', on: false });
  const retried = (await ask({ type: 'retry' })).r;
  await go('/');
  const recovered = await waitFor((x) => verified(x) && x.app === 'ran', 20000);
  check('once storage reads again, trying again recovers: the site verifies and runs',
    retried?.ok === true && verified(recovered) && recovered.app === 'ran', `retry=${JSON.stringify(retried)} page=${JSON.stringify(recovered)}`);
  await ask({ type: 'forget', origin: SITE2 });

  // Damaged rather than unreadable: the stored sites are read, but are not a list of sites.
  // Trying again cannot help, so the settings page offers to set them aside (asked from
  // there, confirmed; the popup cannot): they are kept under a key of their own, and the
  // extension starts with none stored, so the site built into this test build is checked
  // again.
  step('damaged: writing');
  const storageApi = `((typeof browser !== 'undefined' && browser.storage) ? browser.storage : chrome.storage).local`;
  await S.inExtensionPage('popup.html', `${storageApi}.set({ sites: 'not a list of sites' }).then(() => 'ok')`);
  if (CHROMIUM_RUN) {
    await S.extension!.stop();
    await sleep(500);
    await ask({ type: 'health' });
    await S.extension!.ready();
  } else {
    await S.close();
    S = await launch(profile, ext);
  }
  step('damaged: restarted');
  const healthDamaged = (await ask({ type: 'health' })).r;
  const offeredDamaged = await damagedOffered();
  const fromPopup = await ask({ type: 'setAside', confirmed: true });
  const setAsideDamaged = await fromSettings();
  const kept = JSON.parse(await S.inExtensionPage('popup.html',
    `${storageApi}.get(null).then((all) => JSON.stringify(Object.entries(all).filter(([k]) => k.startsWith('sites-set-aside-')).map(([, v]) => v)))`)) as unknown[];
  await go('/');
  const afterSetAside = await waitFor((x) => verified(x) && x.app === 'ran', 20000);
  check('stored sites read but damaged: the settings page offers to set them aside (not after a failed read, and not from the popup); confirmed, they are kept under a key of their own and the built-in site is checked again',
    !offeredUnreadable && /could not be read, so try again/.test(setAsideUnreadable.error ?? '') &&
      healthDamaged?.ok === false && healthDamaged?.damaged === true && offeredDamaged && /settings page/.test(fromPopup.error ?? '') &&
      setAsideDamaged.r?.ok === true && kept.includes('not a list of sites') && verified(afterSetAside) && afterSetAside.app === 'ran',
    `unreadable: offered=${offeredUnreadable} setAside=${JSON.stringify(setAsideUnreadable)} damaged: health=${JSON.stringify(healthDamaged)} offered=${offeredDamaged} popup=${JSON.stringify(fromPopup)} settings=${JSON.stringify(setAsideDamaged)} kept=${JSON.stringify(kept)} page=${JSON.stringify(afterSetAside)}`);

  if (!CHROMIUM_RUN) {
    // A service worker of the enrolled site, registered while the extension was not running
    // (a session without it, on a profile of its own), answers every navigation with a page
    // of its own. Then the extension starts, its start-up removal of the workers held back
    // by the test build, and the site is asked for at once: the page must be read and
    // checked, and the worker's page never run (it would send a beacon).
    await quit(S);
    const swProfile = newProfile('profile-sw-start');
    S = await launch(swProfile, ext, { install: false });
    await go('/reg.html');
    const registered = await waitFor((x) => !!x.sw, 10000);
    await go('/');
    const withoutExt = await waitFor((x) => x.h1 === 'sw-page', 5000);
    const workerAnswered = otherHits.includes('/sw-ran');
    await quit(S);
    otherHits.length = 0;
    S = await launch(swProfile, extSlowStart, { settle: 0 });
    await go('/');
    const atStart = await waitFor((x) => (verified(x) && x.app === 'ran') || !!x.blocked || x.h1 === 'sw-page', 8000);
    await sleep(500);
    check(`Firefox: a service worker of the site, registered while the extension was not running, answers nothing in the moments after it starts (its start-up removal held back ${START_PURGE_DELAY_MS / 1000} s): the page is read and checked, and the worker's page never runs`,
      registered.sw === 'active' && withoutExt.h1 === 'sw-page' && workerAnswered && verified(atStart) && atStart.h1 === 'verified-page' && !otherHits.includes('/sw-ran'),
      `registered=${registered.sw} without=${withoutExt.h1} workerAnswered=${workerAnswered} atStart=${JSON.stringify({ h1: atStart.h1, blocked: atStart.blocked, verified: verified(atStart) })} swRan=${otherHits.includes('/sw-ran')}`);
    await quit(S);
    S = await launch(profile, ext);
  }

  // service worker at a non-/sw.js path (F2)
  await go('/sw.html');
  s = await waitFor((x) => !!x.sw);
  // Zero hits on the server = the fetch was cancelled BEFORE it was sent, i.e. in
  // onBeforeSendHeaders, whose only cancel condition is a visible Service-Worker header.
  await sleep(500);
  const swPass = verified(s) && !!s.sw && s.sw.startsWith('rejected') && siteWorkerHits === 0;
  check('service worker at /bg-worker.js cannot register (F2), cancelled before send', swPass, `${JSON.stringify(s)} siteWorkerHits=${siteWorkerHits}`);

  // CONTROL: the same page on the NON-enrolled origin registers fine.
  await goTo(`${OTHER}/sw.html`);
  s = await waitFor((x) => !!x.sw);
  check('control: the same worker registers on a NON-enrolled origin, with a Service-Worker header',
    s.sw === 'registered' && !s.csp && controlWorkerHeader === 'script', `${JSON.stringify(s)} header=${JSON.stringify(controlWorkerHeader)}`);

  // Upgrade from v0.14, which stored only { size, root } for a site. Seeded through the build
  // preset (loadSites treats a preset's state exactly as a stored one), on fresh profiles.
  // (a) An honest v0.14 anchor: the first visit reads the whole list, checks it against the
  // old anchor, and stores a view; the next visit reads bundles only.
  const [, anchorSize, anchorRoot] = readFileSync(join(logDir, 'checkpoint'), 'utf8').split('\n');
  const v014Build = (name: string, root: string) => {
    const presetFile = join(work, `${name}.json`);
    writeFileSync(presetFile, JSON.stringify([{ origin: ORIGIN, logKeys: [logVkey], witnessKeys: [witnessVkey], state: { size: Number(anchorSize), root } }]));
    const dir = join(work, name);
    const r = spawnSync('node', [join(ROOT, 'extensions/fadelink-verify/build.mjs'), '--out', dir, '--preset', presetFile, ...target], { cwd: ROOT, encoding: 'utf8' });
    if (r.status !== 0) throw new Error(`extension build failed: ${r.stderr}`);
    return dir;
  };
  await quit(S);
  S = await launch(newProfile('profile-v014'), v014Build('ext-v014', anchorRoot!));
  const upFrom = { entries: entriesHits, bundles: bundleHits.length };
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  newRelease('release-six');
  const upNext = { entries: entriesHits, bundles: bundleHits.length };
  await go('/');
  const s2 = await waitFor((x) => verified(x) && x.app === 'ran');
  check('a v0.14 anchor upgrades: the whole list once (checked against the old anchor), then bundles only',
    verified(s) && verified(s2) && upNext.entries === upFrom.entries + 1 && entriesHits === upNext.entries && bundleHits.length > upNext.bundles,
    `${JSON.stringify(s2)} entriesHits ${upFrom.entries}→${upNext.entries}→${entriesHits} bundles ${upNext.bundles}→${bundleHits.length}`);
  // (b) CONTROL: a v0.14 anchor whose root is NOT this log's: the upgrade still enforces it.
  const wrongRoot = Buffer.alloc(32, 7).toString('base64');
  await quit(S);
  S = await launch(newProfile('profile-v014-forked'), v014Build('ext-v014-forked', wrongRoot));
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('control: a v0.14 anchor that disagrees with the log is still enforced (forked)', s.blocked === 'forked', JSON.stringify(s));

  // Withdrawal (SPEC §10 step 8, WAICT's tombstone), on a fresh profile. The site logs a
  // withdrawal as its newest release and serves it: the page is refused as `withdrawn`, with
  // its own notice, and nothing runs. Then the site comes back (a newer release) and the
  // server replays the old withdrawal: `outdated`, not `withdrawn`. The new release runs.
  await quit(S);
  S = await launch(newProfile('profile-withdrawal'), ext);
  run('waict-log.ts', ['withdraw', '--key', logKey, '--origin', ORIGIN, '--dist', build, '--log', logDir]);
  run('waict-witness.ts', ['cosign', '--key', witnessKey, '--log-key', logVkey, '--state', join(work, 'wstate'), '--log', logDir]);
  const withdrawalText = readFileSync(join(build, 'waict', 'manifest.json'), 'utf8').trim();
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  check('a logged, newest withdrawal: refused as withdrawn, with its own notice, and nothing runs',
    s.blocked === 'withdrawn' && s.h1 === 'This site withdrew from verification' && s.app !== 'ran' && s.inline !== 'ran', JSON.stringify(s));
  newRelease('release-back');
  manifestTextOverride = withdrawalText;
  await go('/');
  s = await waitFor((x) => !!x.blocked);
  manifestTextOverride = null;
  check('the old withdrawal, replayed after the site came back: outdated, never withdrawn', s.blocked === 'outdated', JSON.stringify(s));
  await go('/');
  s = await waitFor((x) => verified(x) && x.app === 'ran');
  check('the release that replaced the withdrawal verifies and runs', verified(s) && s.app === 'ran', JSON.stringify(s));

  // The Tamper Lab from disk: no server, its own CSP, every card's verdict.
  const labDir = join(work, 'lab');
  const lb = spawnSync('node', ['--import', 'tsx', join(SCRIPTS, 'build-lab.ts'), '--out', labDir], { cwd: ROOT, encoding: 'utf8' });
  if (lb.status !== 0) throw new Error(`build-lab failed: ${lb.stderr || lb.stdout}`);
  const labHtml = readFileSync(join(labDir, 'index.html'), 'utf8');
  const labData = JSON.parse(/<script type="application\/json" id="lab-data">([\s\S]*?)<\/script>/.exec(labHtml)![1]!) as { scenarios: { id: string; expect: string }[] };
  await goTo(`file://${join(labDir, 'index.html')}`);
  const labRead = async () => {
    try {
      const v = await S.evaluate(`JSON.stringify({ csp: !!document.querySelector('meta[http-equiv="Content-Security-Policy"]'), cards: [...document.querySelectorAll('.atk')].map((b) => { b.click(); return [b.id.slice(4), document.getElementById('vcode').textContent]; }) })`);
      return JSON.parse(v) as { csp: boolean; cards: [string, string][] };
    } catch {
      return { csp: false, cards: [] };
    }
  };
  let lab = await labRead();
  for (let i = 0; i < 20 && lab.cards.length === 0; i++) { await sleep(250); lab = await labRead(); }
  const wrong = labData.scenarios.filter((sc) => lab.cards.find(([id]) => id === sc.id)?.[1] !== sc.expect);
  check(`the Tamper Lab from disk (file://): its script runs under its own CSP, all ${labData.scenarios.length} cards give the expected verdict`,
    lab.csp && lab.cards.length === labData.scenarios.length && wrong.length === 0,
    `csp=${lab.csp} cards=${lab.cards.length} wrong=${JSON.stringify(wrong.map((w) => w.id))}`);

  await quit(S);
  console.log(`\n${BROWSER_NAME}: ${BROWSER_BIN}`);
  for (const r of results) console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.name}\n      ${r.detail}`);
  const failed = results.filter((r) => !r.pass).length;
  console.log(`\n${results.length - failed}/${results.length} browser checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => {
  console.error('browser harness error:', e);
  process.exit(2);
});
