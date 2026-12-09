#!/usr/bin/env -S node --import tsx
/**
 * Build a release's integrity manifest from a directory of static files — the
 * generic, framework-agnostic "build" step (any site, not just a Next app). It
 * reads every file under --dir, lists each served path with the SHA-256 of its
 * bytes, and extracts the inline <script>/<style> of each .html page so a verifier
 * approves them. See PROTOCOL.md.
 *
 *   node --import tsx scripts/waict-manifest.ts --dir <sitedir> [--out build] \
 *        [--release <name>] [--commit <40-hex>] [--reproducible] [--expect-manifest <hash>]
 *
 * Writes <out>/waict/manifest.json (the manifest) and <out>/build-public-env.json
 * (the build stamp), then tell the log about it with `waict-log.ts append --dist <out>`.
 *
 * HONESTY: the stamp's `reproducible` is the BUILDER'S ATTESTATION — FALSE unless you pass
 * --reproducible. Nothing here rebuilds the site or compares artifacts, so it is a claim,
 * not a proof; pass it only if your build really is reproducible from the commit. The log
 * binds the served bytes to this manifest and to the commit the builder names — it does
 * not establish that the bytes were built from it. `commit` comes from --commit or
 * `git rev-parse` in --dir; it is never invented.
 *
 * --reproducible is refused unless --dir is inside a git checkout that is CLEAN (no
 * uncommitted or untracked changes) and at exactly the named commit — still an
 * attestation, but not one a modified tree or another commit can make.
 *
 * Checking someone's claim (rebuild and compare): check out the leaf's commit, run their
 * build, then `waict-manifest.ts --dir <output> --commit <commit> --expect-manifest
 * <the leaf's manifest hash>`. It exits non-zero, writing nothing, unless the rebuilt
 * manifest is byte-identical to the logged one.
 */
import { readdirSync, readFileSync, writeFileSync, mkdirSync, lstatSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, relative, sep } from 'node:path';
import {
  buildManifest,
  serializeManifest,
  inlineElements,
  hashB64u,
  manifestUrlId,
  utf8ToBytes,
  validServedPath,
} from '../packages/core/src/waict/index';

const args = process.argv.slice(2);
const opt = (name: string, fallback?: string): string => {
  const i = args.indexOf(`--${name}`);
  const v = i >= 0 ? args[i + 1] : undefined;
  if (v && !v.startsWith('--')) return v;
  if (fallback !== undefined) return fallback;
  die(`--${name} is required`);
};
function die(msg: string): never {
  console.error(`✗ ${msg}`);
  process.exit(1);
}

const dir = opt('dir');
const out = opt('out', 'build');

/**
 * Every file under `dir`, as [servedPath, bytes]; dotfiles/dirs (e.g. .git) skipped.
 * Only regular files and directories that are really in `dir`: a symlink is REFUSED (it
 * could list files from outside the release, or loop forever), and so is anything else
 * that is not a plain file — a FIFO would block the read, a device is not a release file.
 */
function walk(base: string, rel = ''): Array<[string, Uint8Array]> {
  const acc: Array<[string, Uint8Array]> = [];
  for (const entry of readdirSync(join(base, rel))) {
    if (entry.startsWith('.')) continue;
    const r = rel ? `${rel}${sep}${entry}` : entry;
    const abs = join(base, r);
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) die(`refusing a symlink: ${r} — copy the file in instead (a link could pull in files from elsewhere, or loop)`);
    if (st.isDirectory()) acc.push(...walk(base, r));
    else if (!st.isFile()) die(`refusing ${r}: not a regular file`);
    else {
      const served = '/' + relative(base, abs).split(sep).join('/');
      if (!validServedPath(served)) die(`not a servable path: ${served}`);
      acc.push([served, new Uint8Array(readFileSync(abs))]);
    }
  }
  return acc;
}

const files = walk(dir);
if (files.length === 0) die(`no files under ${dir}`);

// Inline scripts/styles of every HTML page, so a verifier approves them by hash.
const inlineScripts: string[] = [];
const inlineStyles: string[] = [];
const dec = new TextDecoder('utf-8');
for (const [path, bytes] of files) {
  if (!/\.html?$/i.test(path)) continue;
  for (const el of inlineElements(dec.decode(bytes))) {
    if (el.kind === 'style') inlineStyles.push(el.body);
    else if (!el.external && !el.inert) inlineScripts.push(el.body);
  }
}

const manifest = buildManifest({ files, inlineScripts, inlineStyles });
const manifestText = serializeManifest(manifest);

// commit: from --commit, else git in --dir. Never invented.
let commit = args.includes('--commit') ? opt('commit') : '';
if (!commit) {
  try { commit = execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(); } catch { /* not a repo */ }
}
if (!/^[0-9a-f]{40}$/.test(commit)) die('no 40-hex commit — pass --commit <hash> or build inside a git repo (a signed leaf must name a real commit)');

const release = args.includes('--release') ? opt('release') : (() => {
  try { return execFileSync('git', ['-C', dir, 'describe', '--tags', '--always', '--dirty'], { encoding: 'utf8' }).trim() || 'unknown'; } catch { return 'unknown'; }
})();

const reproducible = args.includes('--reproducible');
if (reproducible) {
  let head = '';
  let dirty = '';
  try {
    head = execFileSync('git', ['-C', dir, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    dirty = execFileSync('git', ['-C', dir, 'status', '--porcelain'], { encoding: 'utf8' }).trim();
  } catch {
    die('--reproducible needs --dir inside the git checkout the build came from');
  }
  if (dirty) die(`--reproducible refused: the checkout has uncommitted or untracked changes:\n${dirty.split('\n').slice(0, 5).join('\n')}`);
  if (head !== commit) die(`--reproducible refused: --commit names ${commit}, but the checkout is at ${head}`);
}

const manifestHash = hashB64u(utf8ToBytes(manifestText));
if (args.includes('--expect-manifest')) {
  const want = opt('expect-manifest');
  if (manifestHash !== want) die(`NOT reproduced: this build's manifest hash is ${manifestHash}; expected ${want}. Nothing written.`);
  console.log(`✓ reproduced: the rebuilt manifest is byte-identical to the expected one (${manifestHash})`);
}

const stamp = {
  v: 1 as const,
  buildId: hashB64u(utf8ToBytes(manifestText)), // content-derived, deterministic
  release,
  commit,
  reproducible,
  public: {},
};

mkdirSync(join(out, 'waict'), { recursive: true });
// No trailing newline: the log leaf commits hashB64u(manifest JSON), and a server
// serves that exact JSON as line 0 of the manifest response — the bytes must match.
writeFileSync(join(out, 'waict', 'manifest.json'), manifestText);
writeFileSync(join(out, 'build-public-env.json'), JSON.stringify(stamp, null, 1) + '\n');

const n = Object.keys(manifest.url_hashes).length;
console.log(`manifest: ${n} files, ${inlineScripts.length} inline script(s), ${inlineStyles.length} inline style(s)`);
console.log(`  manifest hash ${hashB64u(utf8ToBytes(manifestText))} (id ${manifestUrlId(manifestText)}), reproducible=${stamp.reproducible}`);
console.log(`  wrote ${join(out, 'waict', 'manifest.json')} + ${join(out, 'build-public-env.json')}`);
console.log(`  next: waict-log.ts append --key <logkey> --origin <https://site> --dist ${out}${stamp.reproducible ? '' : ' --allow-unreproducible'}`);
