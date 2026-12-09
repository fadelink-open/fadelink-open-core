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
 *
 * Crash-safety and concurrency: a run holds its state file's lock (`<state>.lock`), then
 * the log directory's lock (`.lock`, shared with waict-log). It records the new size and
 * root in its state DURABLY BEFORE publishing the cosignature — so a crash in between
 * leaves a witness that remembers the tree it signed and refuses any fork of it (re-running
 * re-signs that same tree, which is safe). Publishing re-reads the checkpoint under the
 * lock and merges: other witnesses' cosignatures are kept, this witness's older line for
 * the same key is replaced, and if the signed text changed nothing is written.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { CliFailure, failpoint, withLock, writeAtomic } from './lib/logFiles';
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

/** The checkpoint with this witness's line added — its own older line for the same key dropped. */
function mergeCosignature(note: string, text: string, line: string, name: string): string {
  const mine = parseNote(`${text}\n${line}`).signatures[0]!;
  const cut = note.lastIndexOf('\n\n');
  const lines = note.slice(cut + 2, -1).split('\n');
  const sigs = parseNote(note).signatures;
  const kept = lines.filter((_, i) => !(sigs[i]!.name === name && bytesEqual(sigs[i]!.keyHash, mine.keyHash)));
  return addCosignatures(`${note.slice(0, cut + 2)}${kept.map((l) => `${l}\n`).join('')}`, [line]);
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
  const checkpointFile = join(dir, 'checkpoint');
  try {
    const msg = withLock(`${stateFile}.lock`, () =>
      withLock(join(dir, '.lock'), () => {
        const note = readFileSync(checkpointFile, 'utf8');
        const entries = JSON.parse(readFileSync(join(dir, 'entries.json'), 'utf8')) as string[];
        const { text } = parseNote(note);
        const cp = parseCheckpoint(text);
        if (cp.origin !== logKey.name || verifiedSigners(note, [logKey]).length === 0) throw new CliFailure('the checkpoint is not signed by that log key');
        const hashes = entries.map(leafHashOf);
        if (entries.length !== cp.size || !bytesEqual(rootHash(hashes), cp.root)) throw new CliFailure('the entries are not the tree the checkpoint describes');
        const state = existsSync(stateFile) ? (JSON.parse(readFileSync(stateFile, 'utf8')) as { origin: string; size: number; root: string }) : null;
        if (state) {
          if (state.origin !== cp.origin) throw new CliFailure(`this state is for ${state.origin}, not ${cp.origin}`);
          if (cp.size < state.size) throw new CliFailure(`ROLLBACK: the log is at ${cp.size}; this witness cosigned ${state.size}. Not signing.`, 3);
          if (!bytesEqual(rootHash(hashes.slice(0, state.size)), fromBase64(state.root))) throw new CliFailure(`FORK: the first ${state.size} entries are not the ones this witness cosigned. Not signing.`, 3);
        }
        const now = Math.floor(Date.now() / 1000);
        const line = witness.alg === ALG_COSIGNATURE_HYBRID ? cosignLineHybrid(witness, text, now) : cosignLine(witness, text, now);
        // Remember BEFORE publishing: a crash after this still refuses any fork of this tree.
        writeAtomic(stateFile, `${JSON.stringify({ origin: cp.origin, size: cp.size, root: toBase64(cp.root), cosignedAt: now })}\n`);
        failpoint('witness-after-state');
        // Publish: merge into the checkpoint as it is NOW (another witness may have added a line).
        const current = readFileSync(checkpointFile, 'utf8');
        if (parseNote(current).text !== text) throw new CliFailure('the checkpoint changed while signing (a new release?) — run cosign again');
        writeAtomic(checkpointFile, mergeCosignature(current, text, line, witness.name));
        return `cosigned ${cp.origin} at size ${cp.size} (${state ? `extends ${state.size}` : 'first checkpoint seen'}) as ${witness.name}`;
      }),
    );
    console.log(msg);
  } catch (err) {
    if (err instanceof CliFailure) die(err.message, err.code);
    throw err;
  }
} else {
  die('usage: waict-witness.ts new-key | cosign (see the header of this file)');
}
