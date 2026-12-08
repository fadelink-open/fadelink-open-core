#!/usr/bin/env -S node --import tsx
/**
 * A witness for the release log. See PROTOCOL.md.
 *
 * A witness is someone OTHER than the log operator who promises one thing: it
 * cosigns a checkpoint only if the tree it describes extends every tree it
 * cosigned before. A log that showed one history to some people and another to
 * others would need its witnesses to lie. A witness run by the log operator
 * proves nothing of the kind — choose one who is independent.
 *
 *   node --import tsx scripts/waict-witness.ts new-key --name witness.example --out ~/witness-key
 *   node --import tsx scripts/waict-witness.ts cosign --key <file> --log-key <verifier key> --state <file> [--log transparency/log]
 *
 * `cosign` checks the log's signature and that the entries ARE the signed tree,
 * then that its first `state.size` entries are exactly the tree this witness saw
 * last; only then does it add its cosignature to the checkpoint and remember the
 * new size and root. A rollback or a fork is refused, loudly, and nothing is
 * signed. Its state file is its memory: keep it.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import {
  ALG_COSIGNATURE_V1,
  ALG_COSIGNATURE_HYBRID,
  addCosignatures,
  bytesEqual,
  cosignLine,
  cosignLineHybrid,
  formatPrivateKey,
  formatVerifierKey,
  fromBase64,
  leafHashOf,
  parseCheckpoint,
  parseNote,
  parsePrivateKey,
  parseRoleKey,
  rootHash,
  toBase64,
  verifiedSigners,
} from '../packages/core/src/waict/index';

const args = process.argv.slice(2);
const opt = (name: string, fallback?: string): string => {
  const i = args.indexOf(`--${name}`);
  const v = i >= 0 ? args[i + 1] : undefined;
  if (v && !v.startsWith('--')) return v;
  if (fallback !== undefined) return fallback;
  die(`--${name} is required`);
};
function die(msg: string, code = 1): never {
  console.error(`✗ ${msg}`);
  process.exit(code);
}

if (args[0] === 'new-key') {
  const out = opt('out');
  if (existsSync(out)) die(`${out} exists — refusing to overwrite a witness key`);
  // --alg hybrid mints a post-quantum (0xc4) witness; default is classical (0x04).
  const algName = opt('alg', 'classical');
  if (algName !== 'classical' && algName !== 'hybrid') die('--alg must be classical or hybrid');
  const alg = algName === 'hybrid' ? ALG_COSIGNATURE_HYBRID : ALG_COSIGNATURE_V1;
  writeFileSync(out, `${formatPrivateKey(opt('name'), new Uint8Array(randomBytes(32)), alg)}\n`, { mode: 0o600, flag: 'wx' });
  console.log(`Witness PRIVATE key (${algName}) written to ${out} (mode 600). It is not shown here.\n`);
  console.log(`Witness verifier key:\n  ${formatVerifierKey(parsePrivateKey(readFileSync(out, 'utf8')))}`);
} else if (args[0] === 'cosign') {
  const witness = parsePrivateKey(readFileSync(opt('key'), 'utf8'));
  if (witness.alg !== ALG_COSIGNATURE_V1 && witness.alg !== ALG_COSIGNATURE_HYBRID) {
    die('that is not a witness key (algorithm 0x04 or 0xc4)');
  }
  let logKey;
  try {
    logKey = parseRoleKey(opt('log-key'), 'log');
  } catch (err) {
    die((err as Error).message, 2);
  }
  const dir = opt('log', join('transparency', 'log'));
  const stateFile = opt('state');
  const note = readFileSync(join(dir, 'checkpoint'), 'utf8');
  const entries = JSON.parse(readFileSync(join(dir, 'entries.json'), 'utf8')) as string[];
  const { text } = parseNote(note);
  const cp = parseCheckpoint(text);
  if (cp.origin !== logKey.name || verifiedSigners(note, [logKey]).length === 0) die('the checkpoint is not signed by that log key');
  const hashes = entries.map(leafHashOf);
  if (entries.length !== cp.size || !bytesEqual(rootHash(hashes), cp.root)) die('the entries are not the tree the checkpoint describes');
  const state = existsSync(stateFile) ? (JSON.parse(readFileSync(stateFile, 'utf8')) as { origin: string; size: number; root: string }) : null;
  if (state) {
    if (state.origin !== cp.origin) die(`this state is for ${state.origin}, not ${cp.origin}`);
    if (cp.size < state.size) die(`ROLLBACK: the log is at ${cp.size}; this witness cosigned ${state.size}. Not signing.`, 3);
    if (!bytesEqual(rootHash(hashes.slice(0, state.size)), fromBase64(state.root))) die(`FORK: the first ${state.size} entries are not the ones this witness cosigned. Not signing.`, 3);
  }
  const now = Math.floor(Date.now() / 1000);
  const line = witness.alg === ALG_COSIGNATURE_HYBRID ? cosignLineHybrid(witness, text, now) : cosignLine(witness, text, now);
  writeFileSync(join(dir, 'checkpoint'), addCosignatures(note, [line]));
  writeFileSync(stateFile, `${JSON.stringify({ origin: cp.origin, size: cp.size, root: toBase64(cp.root), cosignedAt: now })}\n`);
  console.log(`cosigned ${cp.origin} at size ${cp.size} (${state ? `extends ${state.size}` : 'first checkpoint seen'}) as ${witness.name}`);
} else {
  die('usage: waict-witness.ts new-key | cosign (see the header of this file)');
}
