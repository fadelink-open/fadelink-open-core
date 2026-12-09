#!/usr/bin/env -S node --import tsx
/**
 * The release log: appends a release to a transparency log and signs a checkpoint.
 * See PROTOCOL.md.
 *
 *   node --import tsx scripts/waict-log.ts new-key --name log.site.example/releases --out ~/log-key
 *       ONCE, offline, by the log operator. Writes the private key (0600, never
 *       over an existing one) and prints ONLY the verifier key, for the trust list
 *       and for the witnesses. The private key never appears on a terminal.
 *
 *   node --import tsx scripts/waict-log.ts append --key <file> --origin <https://site|generic> [--dist build] [--log transparency/log]
 *       Per release: one leaf committing to the build's manifest; a new checkpoint
 *       signed by the log key. Witnesses then cosign it (waict-witness.ts).
 *
 *   node --import tsx scripts/waict-log.ts revoke --key <file> --origin <…> --manifest <manifest.json>
 *       A release with a known flaw: a revocation leaf, after which Verify refuses it.
 *
 *   node --import tsx scripts/waict-log.ts withdraw --key <file> --origin <https://site> [--dist build] [--log transparency/log]
 *       The site stops offering releases (WAICT's tombstone): logs a withdrawal manifest as
 *       the site's newest release and writes it to <dist>/waict/manifest.json, which the site
 *       then serves like any manifest. Verifiers still refuse the pages (`withdrawn`); a
 *       person can then choose to stop checking the site. A newer `append` undoes it.
 *
 *   node --import tsx scripts/waict-log.ts recover --key <file> [--log transparency/log]
 *       After a crash between the writes of an append: re-sign the checkpoint so it
 *       covers every entry again (an append does the same automatically); also rewrites
 *       any entry bundle that is missing or wrong.
 *
 * The log directory holds `entries.json` (every leaf, in order), `checkpoint` (the latest
 * signed checkpoint, with whatever cosignatures it has gathered), and `tile/entries/…`:
 * the same entries as ENTRY BUNDLES in the C2SP tlog-tiles layout (SPEC §9 item 4), so a
 * returning verifier reads only what is new. Serve, under the log path: `entries.json` AS
 * `<logPath>/entries`, `checkpoint` as `<logPath>/checkpoint`, and `tile/…` as
 * `<logPath>/tile/…` — and nothing else from this directory (it also holds `.lock` and
 * temporary files).
 * Appending replaces the checkpoint: cosignatures are for one tree only.
 *
 * Every write holds the log directory's lock (`.lock`; witnesses take it too), and each
 * file is replaced atomically, in this order: `entries.json`, then the bundles, then
 * `checkpoint`, and only then are partial bundles no checkpoint names any more removed
 * (the one for the previous checkpoint is kept, for a verifier mid-check). A crash before
 * the checkpoint leaves more entries than it covers: verifiers refuse that log
 * (`log_mismatch`, fail-closed) until the next append or `recover` re-signs it; the old
 * checkpoint's bundles are all still there. A checkpoint covering MORE entries than
 * exist, or a different first N, is corruption: nothing is written. `recover` also
 * rewrites any bundle that is missing or wrong.
 */
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { CliFailure, failpoint, withLock, writeAtomic } from './lib/logFiles';
import { randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import {
  ALG_ED25519,
  ALG_HYBRID_ED25519_MLDSA65,
  TILE_WIDTH,
  encodeEntryBundle,
  entryBundlePath,
  formatCheckpoint,
  formatPrivateKey,
  bytesEqual,
  formatVerifierKey,
  hashB64u,
  leafHashOf,
  parseCheckpoint,
  parseManifest,
  parseNote,
  parsePrivateKey,
  rootHash,
  serializeLeaf,
  signNote,
  utf8ToBytes,
  serializeManifest,
  withdrawalManifest,
  type ReleaseLeaf,
} from '../packages/core/src/waict/index';

const args = process.argv.slice(2);
const cmd = args[0];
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

function readLog(dir: string): string[] {
  const f = join(dir, 'entries.json');
  return existsSync(f) ? (JSON.parse(readFileSync(f, 'utf8')) as string[]) : [];
}

/**
 * Is the stored log whole? 'ok', or 'behind' (more entries than the checkpoint covers — a
 * crash between an append's two writes; re-signing finishes that append). Anything else
 * is corruption and is refused.
 */
function checkLog(dir: string, entries: string[]): { status: 'ok' | 'behind'; signedSize: number } {
  const f = join(dir, 'checkpoint');
  if (!existsSync(f)) return { status: entries.length ? 'behind' : 'ok', signedSize: 0 };
  const cp = parseCheckpoint(parseNote(readFileSync(f, 'utf8')).text);
  if (cp.size > entries.length) {
    throw new CliFailure(`corrupt log: the checkpoint covers ${cp.size} entries but entries.json has ${entries.length}. Nothing written — restore entries.json from a backup.`);
  }
  if (!bytesEqual(rootHash(entries.slice(0, cp.size).map(leafHashOf)), cp.root)) {
    throw new CliFailure(`corrupt log: the first ${cp.size} entries are not the tree the checkpoint signed. Nothing written.`);
  }
  return { status: cp.size < entries.length ? 'behind' : 'ok', signedSize: cp.size };
}

/** The entry bundles for these entries: every full one, and the partial one for their size. */
function bundleFiles(entries: string[]): { path: string; bytes: Uint8Array }[] {
  const raw = entries.map(utf8ToBytes);
  const out: { path: string; bytes: Uint8Array }[] = [];
  for (let k = 0; k * TILE_WIDTH < raw.length; k++) {
    const part = raw.slice(k * TILE_WIDTH, (k + 1) * TILE_WIDTH);
    out.push({ path: entryBundlePath(k, part.length === TILE_WIDTH ? undefined : part.length), bytes: encodeEntryBundle(part) });
  }
  return out;
}

/** Write each bundle that is missing or differs (atomically); returns how many were written. */
function writeBundles(dir: string, entries: string[]): number {
  let written = 0;
  for (const b of bundleFiles(entries)) {
    const file = join(dir, b.path);
    if (existsSync(file) && Buffer.compare(readFileSync(file), Buffer.from(b.bytes)) === 0) continue;
    mkdirSync(dirname(file), { recursive: true });
    writeAtomic(file, b.bytes);
    written++;
  }
  return written;
}

/** Remove partial bundles for sizes no checkpoint names any more — all but those for `keep`. */
function pruneBundles(dir: string, keep: number[]): void {
  const kept = new Set(keep.filter((s) => s % TILE_WIDTH !== 0).map((s) => entryBundlePath(Math.floor(s / TILE_WIDTH), s % TILE_WIDTH)));
  const walk = (rel: string) => {
    for (const name of readdirSync(join(dir, rel))) {
      const r = `${rel}/${name}`;
      if (lstatSync(join(dir, r)).isDirectory()) {
        walk(r);
        if (name.endsWith('.p') && readdirSync(join(dir, r)).length === 0) rmdirSync(join(dir, r));
      } else if (rel.endsWith('.p') && !kept.has(r)) {
        unlinkSync(join(dir, r));
      }
    }
  };
  if (existsSync(join(dir, 'tile', 'entries'))) walk('tile/entries');
}

/**
 * Under the lock: entries, then the bundles, then the checkpoint that covers them; then
 * the partial bundles of sizes no checkpoint names (all but this one and `previousSize`).
 */
function writeLog(dir: string, keyFile: string, entries: string[], previousSize: number): string {
  const signer = parsePrivateKey(readFileSync(keyFile, 'utf8'));
  const body = formatCheckpoint({ origin: signer.name, size: entries.length, root: rootHash(entries.map(leafHashOf)) });
  const note = signNote(body, [signer]);
  writeAtomic(join(dir, 'entries.json'), `${JSON.stringify(entries, null, 1)}\n`);
  failpoint('log-after-entries');
  writeBundles(dir, entries);
  failpoint('log-after-bundles');
  writeAtomic(join(dir, 'checkpoint'), note);
  pruneBundles(dir, [entries.length, previousSize]);
  return note;
}

function leafFor(kind: ReleaseLeaf['kind'], manifestText: string, stamp: { release?: string; buildId?: string; commit?: string }, origin: string): string {
  parseManifest(manifestText);
  if (origin !== 'generic' && !/^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(origin) && !/^http:\/\/localhost(:\d+)?$/.test(origin)) die('--origin is https://<host> (or generic)');
  if (!stamp.commit || !/^[0-9a-f]{40}$/.test(stamp.commit)) die('the build stamp names no commit — log only a build of a commit');
  return serializeLeaf({
    v: 1,
    kind,
    origin,
    release: stamp.release ?? 'unknown',
    buildId: stamp.buildId ?? 'unknown',
    commit: stamp.commit,
    manifest: hashB64u(utf8ToBytes(manifestText)),
    time: Math.floor(Date.now() / 1000),
  });
}

if (cmd === 'new-key') {
  const name = opt('name');
  const out = opt('out');
  // Default to the post-quantum composite: a log key signs artifacts meant to be
  // verifiable for years, so it must survive a quantum computer. --alg ed25519 is
  // available for a classical-only key (e.g. strict Go/sumdb interop).
  const algName = opt('alg', 'hybrid');
  if (algName !== 'hybrid' && algName !== 'ed25519') die("--alg is 'hybrid' (default) or 'ed25519'");
  const alg = algName === 'hybrid' ? ALG_HYBRID_ED25519_MLDSA65 : ALG_ED25519;
  if (existsSync(out)) die(`${out} exists — refusing to overwrite a log key`);
  const seed = new Uint8Array(randomBytes(32));
  writeFileSync(out, `${formatPrivateKey(name, seed, alg)}\n`, { mode: 0o600, flag: 'wx' });
  console.log(`Log PRIVATE key written to ${out} (mode 600). Keep it offline. It is not shown here.`);
  console.log(`Algorithm: ${algName}${algName === 'hybrid' ? ' — post-quantum composite (Ed25519 + ML-DSA-65)' : ' — Ed25519 (classical)'}\n`);
  console.log(`Verifier key (for the trust list and the witnesses):\n  ${formatVerifierKey(parsePrivateKey(readFileSync(out, 'utf8')))}`);
} else if (cmd === 'append' || cmd === 'revoke') {
  const dir = opt('log', join('transparency', 'log'));
  const dist = opt('dist', 'build');
  const manifestFile = cmd === 'revoke' ? opt('manifest') : join(dist, 'waict', 'manifest.json');
  const stampFile = cmd === 'revoke' ? opt('stamp', join(dist, 'build-public-env.json')) : join(dist, 'build-public-env.json');
  const manifest = readFileSync(manifestFile, 'utf8');
  const stamp = JSON.parse(readFileSync(stampFile, 'utf8')) as { release?: string; buildId?: string; commit?: string; reproducible?: boolean };
  if (cmd === 'append' && stamp.reproducible === false && !args.includes('--allow-unreproducible')) {
    die('the builder did not attest this build as reproducible (waict-manifest --reproducible). The log would bind these bytes to the commit the builder names, but nothing would show they were built from it. Pass --allow-unreproducible to log it anyway.');
  }
  const leaf = leafFor(cmd === 'append' ? 'release' : 'revoke', manifest, stamp, opt('origin'));
  const keyFile = opt('key');
  mkdirSync(dir, { recursive: true });
  try {
    const size = withLock(join(dir, '.lock'), () => {
      const entries = readLog(dir);
      const { status, signedSize } = checkLog(dir, entries);
      if (status === 'behind') console.log(`recovering: ${entries.length} entries, but the checkpoint covers ${signedSize} — a previous run stopped between its two writes; this checkpoint covers them all.`);
      if (cmd === 'append' && entries.includes(leaf)) throw new CliFailure('this release is already logged');
      entries.push(leaf);
      writeLog(dir, keyFile, entries, signedSize);
      return entries.length;
    });
    console.log(`${cmd === 'append' ? 'logged' : 'revoked'}: leaf ${size - 1}, ${stamp.release} (${stamp.commit?.slice(0, 12)}), manifest ${hashB64u(utf8ToBytes(manifest))}`);
    console.log(`checkpoint: size ${size} → ${join(dir, 'checkpoint')} — now have the witnesses cosign it.`);
  } catch (err) {
    if (err instanceof CliFailure) die(err.message);
    throw err;
  }
} else if (cmd === 'withdraw') {
  const dir = opt('log', join('transparency', 'log'));
  const dist = opt('dist', 'build');
  const origin = opt('origin');
  if (origin === 'generic') die('a withdrawal is for one site: --origin https://<host>');
  const time = Math.floor(Date.now() / 1000);
  const manifest = serializeManifest(withdrawalManifest(origin, time));
  // No code, so no commit: the leaf names the all-zero commit.
  const leaf = leafFor('release', manifest, { release: 'withdrawn', buildId: 'withdrawn', commit: '0'.repeat(40) }, origin);
  const keyFile = opt('key');
  mkdirSync(dir, { recursive: true });
  try {
    const size = withLock(join(dir, '.lock'), () => {
      const entries = readLog(dir);
      const { status, signedSize } = checkLog(dir, entries);
      if (status === 'behind') console.log(`recovering: ${entries.length} entries, but the checkpoint covers ${signedSize}; this checkpoint covers them all.`);
      if (entries.includes(leaf)) throw new CliFailure('this withdrawal is already logged');
      entries.push(leaf);
      writeLog(dir, keyFile, entries, signedSize);
      return entries.length;
    });
    mkdirSync(join(dist, 'waict'), { recursive: true });
    writeAtomic(join(dist, 'waict', 'manifest.json'), manifest); // as waict-manifest writes it: no trailing newline
    console.log(`withdrawn: leaf ${size - 1} for ${origin}, manifest ${hashB64u(utf8ToBytes(manifest))} → ${join(dist, 'waict', 'manifest.json')}`);
    console.log(`checkpoint: size ${size} → ${join(dir, 'checkpoint')} — now have the witnesses cosign it, and serve the new manifest.`);
  } catch (err) {
    if (err instanceof CliFailure) die(err.message);
    throw err;
  }
} else if (cmd === 'recover') {
  const dir = opt('log', join('transparency', 'log'));
  const keyFile = opt('key');
  try {
    withLock(join(dir, '.lock'), () => {
      const entries = readLog(dir);
      const { status, signedSize } = checkLog(dir, entries);
      if (status === 'ok') {
        const repaired = writeBundles(dir, entries);
        if (repaired) return console.log(`repaired: rewrote ${repaired} entry bundle(s) that were missing or wrong. The checkpoint was already whole.`);
        return console.log(`consistent: the checkpoint covers all ${entries.length} entries, and every entry bundle is there. Nothing to do.`);
      }
      writeLog(dir, keyFile, entries, signedSize);
      console.log(`recovered: re-signed the checkpoint from ${signedSize} to ${entries.length} entries — now have the witnesses cosign it.`);
    });
  } catch (err) {
    if (err instanceof CliFailure) die(err.message);
    throw err;
  }
} else {
  die('usage: waict-log.ts new-key | append | revoke | withdraw | recover (see the header of this file)');
}
