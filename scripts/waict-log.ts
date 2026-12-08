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
 * The log directory holds `entries.json` (every leaf, in order) and `checkpoint`
 * (the latest signed checkpoint, with whatever cosignatures it has gathered).
 * Appending replaces the checkpoint: cosignatures are for one tree only.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import {
  ALG_ED25519,
  ALG_HYBRID_ED25519_MLDSA65,
  formatCheckpoint,
  formatPrivateKey,
  formatVerifierKey,
  hashB64u,
  leafHashOf,
  parseManifest,
  parsePrivateKey,
  rootHash,
  serializeLeaf,
  signNote,
  utf8ToBytes,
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

function writeLog(dir: string, keyFile: string, entries: string[]): string {
  const signer = parsePrivateKey(readFileSync(keyFile, 'utf8'));
  const body = formatCheckpoint({ origin: signer.name, size: entries.length, root: rootHash(entries.map(leafHashOf)) });
  const note = signNote(body, [signer]);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'entries.json'), `${JSON.stringify(entries, null, 1)}\n`);
  writeFileSync(join(dir, 'checkpoint'), note);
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
  const entries = readLog(dir);
  const leaf = leafFor(cmd === 'append' ? 'release' : 'revoke', manifest, stamp, opt('origin'));
  if (cmd === 'append' && entries.includes(leaf)) die('this release is already logged');
  entries.push(leaf);
  writeLog(dir, opt('key'), entries);
  console.log(`${cmd === 'append' ? 'logged' : 'revoked'}: leaf ${entries.length - 1}, ${stamp.release} (${stamp.commit?.slice(0, 12)}), manifest ${hashB64u(utf8ToBytes(manifest))}`);
  console.log(`checkpoint: size ${entries.length} → ${join(dir, 'checkpoint')} — now have the witnesses cosign it.`);
} else {
  die('usage: waict-log.ts new-key | append | revoke (see the header of this file)');
}
