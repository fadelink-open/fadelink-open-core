#!/usr/bin/env node
/**
 * Build FadeLink Verify: bundle the background, popup and options with the
 * transparency core, and copy the static files.
 *
 *   node extensions/fadelink-verify/build.mjs [--out <dir>] [--preset <sites.json>] [--target firefox|chromium] [--test <json>]
 *
 * --preset bakes enrolled sites in (the end-to-end suite's test keys); a release
 * build has none. --test is for the browser suite only (src/testHooks.ts). --target chooses the browser (default firefox): Firefox gets the
 * Manifest V2 background page (background.ts), desktop Chromium the Manifest V3
 * service worker (chromium.ts). The output directory is the unpacked extension: in
 * Firefox, load it as a temporary add-on (about:debugging); in Chromium, "Load
 * unpacked" with developer mode on.
 */
import { build } from 'esbuild';
import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const out = args.includes('--out') ? args[args.indexOf('--out') + 1] : join(here, 'dist');
const preset = args.includes('--preset') ? readFileSync(args[args.indexOf('--preset') + 1], 'utf8') : undefined;
const target = args.includes('--target') ? args[args.indexOf('--target') + 1] : 'firefox';
// Test builds only (tests/browser/): shorter read deadlines and a storage-failure switch
// (src/testHooks.ts). A release build never passes it, and gets src/testHooks.release.ts in
// that module's place (functions that do nothing), so none of the test code is in it.
const testHooks = args.includes('--test') ? JSON.stringify(JSON.parse(args[args.indexOf('--test') + 1])) : undefined;
const releaseHooks = {
  name: 'release-hooks',
  setup(b) {
    b.onResolve({ filter: /^\.\/testHooks$/ }, (a) => ({ path: join(a.resolveDir, 'testHooks.release.ts') }));
  },
};
if (target !== 'firefox' && target !== 'chromium') throw new Error(`--target must be firefox or chromium, not ${target}`);
const chromium = target === 'chromium';
// In Chromium the popup and options call the worker through this, never through a `browser`
// the browser may provide: an error from the worker comes back as a value, and is turned
// into a rejection here, as Firefox gives it. (Chromium 144 and Chrome for Testing 156
// have their own `browser`; using it made a refused enrolment read "Added".) Their `browser` is renamed to it at build time.
const CHROME_SHIM =
  'var __flBrowser = { tabs: chrome.tabs, runtime: { sendMessage: async (m) => { const r = await chrome.runtime.sendMessage(m); ' +
  'if (r && r.__error) throw new Error(r.__error); return r; } } };'
// A baked-in site whose witness policy would fail open is a build error, not a runtime surprise.
for (const s of preset ? JSON.parse(preset) : []) {
  const m = s.minWitnesses ?? 1;
  const a = s.maxCosignatureAgeSeconds ?? 604800;
  if (!Number.isSafeInteger(m) || m < 1) throw new Error(`--preset ${s.origin}: minWitnesses must be a whole number ≥ 1`);
  if (typeof a !== 'number' || !Number.isFinite(a) || a <= 0) throw new Error(`--preset ${s.origin}: maxCosignatureAgeSeconds must be finite and > 0`);
  if (!Array.isArray(s.witnessKeys) || s.witnessKeys.length === 0) throw new Error(`--preset ${s.origin}: at least one witness key is required`);
}

// --out is emptied first: only if it is empty or holds nothing but what a build writes,
// never a directory this did not make (a mistyped path would be deleted with everything in
// it). A file of anyone else's in an earlier build's folder stops it too.
const OUTPUTS = new Set(['manifest.json', 'background.js', 'popup.js', 'options.js', 'popup.html', 'options.html', 'style.css', 'icon.svg']);
if (existsSync(out)) {
  const ours = (f) => (OUTPUTS.has(f) || (f.endsWith('.js.map') && OUTPUTS.has(f.slice(0, -4)))) && lstatSync(join(out, f)).isFile();
  const foreign = readdirSync(out).filter((f) => !ours(f));
  if (foreign.length) throw new Error(`--out ${out} holds files a build does not write (${foreign.slice(0, 3).join(', ')}): not emptying it`);
}
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
const common = {
  bundle: true,
  format: 'iife',
  target: chromium ? 'chrome125' : 'firefox128',
  outdir: out,
  logLevel: 'warning',
  legalComments: 'none',
  define: {
    ...(preset ? { __FL_PRESET_SITES__: JSON.stringify(JSON.stringify(JSON.parse(preset))) } : {}),
    ...(testHooks ? { __FL_TEST__: JSON.stringify(testHooks) } : {}),
  },
  plugins: testHooks ? [] : [releaseHooks],
};
await build({ ...common, entryPoints: { background: join(here, 'src', chromium ? 'chromium.ts' : 'background.ts') } });
await build({
  ...common,
  entryPoints: ['popup', 'options'].map((n) => join(here, 'src', `${n}.ts`)),
  ...(chromium ? { banner: { js: CHROME_SHIM }, define: { ...common.define, browser: '__flBrowser' } } : {}),
});
copyFileSync(join(here, chromium ? 'manifest.chromium.json' : 'manifest.json'), join(out, 'manifest.json'));
for (const f of ['popup.html', 'options.html', 'style.css', 'icon.svg']) copyFileSync(join(here, f), join(out, f));
console.log(`FadeLink Verify (${target}) built → ${out}${preset ? ' (with preset sites)' : ''}`);
