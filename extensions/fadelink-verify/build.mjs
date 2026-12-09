#!/usr/bin/env node
/**
 * Build FadeLink Verify (v5.28): bundle the background page, popup, options and
 * blocked page with the transparency core, and copy the static files.
 *
 *   node extensions/fadelink-verify/build.mjs [--out <dir>] [--preset <sites.json>]
 *
 * --preset bakes enrolled sites in (the end-to-end suite's test keys); a release
 * build has none. The output directory is the unpacked extension: load it as a
 * temporary add-on (about:debugging) or sign it through addons.mozilla.org.
 */
import { build } from 'esbuild';
import { copyFileSync, mkdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const out = args.includes('--out') ? args[args.indexOf('--out') + 1] : join(here, 'dist');
const preset = args.includes('--preset') ? readFileSync(args[args.indexOf('--preset') + 1], 'utf8') : undefined;
// A baked-in site whose witness policy would fail open is a build error, not a runtime surprise.
for (const s of preset ? JSON.parse(preset) : []) {
  const m = s.minWitnesses ?? 1;
  const a = s.maxCosignatureAgeSeconds ?? 604800;
  if (!Number.isSafeInteger(m) || m < 1) throw new Error(`--preset ${s.origin}: minWitnesses must be a whole number ≥ 1`);
  if (typeof a !== 'number' || !Number.isFinite(a) || a <= 0) throw new Error(`--preset ${s.origin}: maxCosignatureAgeSeconds must be finite and > 0`);
  if (!Array.isArray(s.witnessKeys) || s.witnessKeys.length === 0) throw new Error(`--preset ${s.origin}: at least one witness key is required`);
}

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
await build({
  entryPoints: ['background', 'popup', 'options'].map((n) => join(here, 'src', `${n}.ts`)),
  bundle: true,
  format: 'iife',
  target: 'firefox128',
  outdir: out,
  logLevel: 'warning',
  legalComments: 'none',
  define: preset ? { __FL_PRESET_SITES__: JSON.stringify(JSON.stringify(JSON.parse(preset))) } : {},
});
for (const f of ['manifest.json', 'popup.html', 'options.html', 'style.css', 'icon.svg']) copyFileSync(join(here, f), join(out, f));
console.log(`FadeLink Verify built → ${out}${preset ? ' (with preset sites)' : ''}`);
