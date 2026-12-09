#!/usr/bin/env -S node --import tsx
/**
 * Build the Tamper Lab: one self-contained HTML page (site/lab) that runs this project's
 * real verifier against a real demo log, built now with fresh keys.
 *
 *   node --import tsx scripts/build-lab.ts [--out dist/lab] [--repo https://…] [--no-csp]
 *
 * The page carries its own Content-Security-Policy: no connections, no outside scripts,
 * styles or images, and exactly one script, pinned by hash. So "it loads nothing from the
 * network" is enforced by the browser, not just promised. `--no-csp` leaves that meta out,
 * for a host that injects scripts of its own into the page (an embedding viewer): the page
 * still makes no requests, but there the browser does not enforce it.
 */
import { build } from 'esbuild';
import { createHash, getRandomValues } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildLab } from '../site/lab/scenarios';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name: string, dflt?: string) => (args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : dflt);
const out = opt('out', join(ROOT, 'dist', 'lab'))!;
const repo = opt('repo');
if (repo && !/^https:\/\/[^\s"<>]+$/.test(repo)) throw new Error('--repo must be an https:// URL');

const data = buildLab({ now: Math.floor(Date.now() / 1000), random: (n) => getRandomValues(new Uint8Array(n)) });

const bundled = await build({
  entryPoints: [join(ROOT, 'site', 'lab', 'page.ts')],
  bundle: true,
  minify: true,
  format: 'iife',
  platform: 'browser',
  target: 'es2020',
  write: false,
  legalComments: 'none',
  logLevel: 'error',
});
// Inside a <script>, "</script" would end the element early; "<\/script" is the same JavaScript.
const js = bundled.outputFiles[0]!.text.replace(/<\/script/gi, '<\\/script');
const json = JSON.stringify(data).replace(/</g, '\\u003c');
const hash = createHash('sha256').update(js, 'utf8').digest('base64');
const csp = [
  "default-src 'none'",
  `script-src 'sha256-${hash}'`,
  "style-src 'unsafe-inline'",
  'img-src data:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

let html = readFileSync(join(ROOT, 'site', 'lab', 'template.html'), 'utf8');
const cspMeta = args.includes('--no-csp') ? '' : `<meta http-equiv="Content-Security-Policy" content="${csp}">\n`;
const head = `${cspMeta}${repo ? `<meta name="fadelink-repo" content="${repo}">\n` : ''}`;
// Replacer FUNCTIONS, not strings: in a replacement string `$&`, `$'` and `` $` `` are
// patterns, and minified code contains them (`$&&` re-inserted the marker into the script).
html = html
  .replace('<meta name="viewport"', () => `${head}<meta name="viewport"`)
  .replace('<!--LAB-DATA-->', () => `<script type="application/json" id="lab-data">${json}</script>`)
  .replace('<!--LAB-SCRIPT-->', () => `<script>${js}</script>`);
if (!html.includes(`<script>${js}</script>`)) throw new Error('the script was not inserted byte for byte (its CSP hash would not match)');
if (html.includes('<!--LAB-')) throw new Error('template placeholders left unfilled');

mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'index.html'), html);
console.log(`Tamper Lab built → ${join(out, 'index.html')} (${(html.length / 1024).toFixed(0)} KiB, ${data.scenarios.length} attacks, script ${(js.length / 1024).toFixed(0)} KiB)`);
console.log(`Open it in a browser (it works offline, from disk): ${pathToFileURL(resolve(out, 'index.html')).href}`);
