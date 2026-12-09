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
 *   node --import tsx scripts/waict-witness.ts new-key --name witness.example --out ~/witness-key [--alg ml-dsa-44|ed25519]
 *   node --import tsx scripts/waict-witness.ts cosign --key <file> [--key <file>] --log-key <verifier key> --state <file> [--log transparency/log]
 *   node --import tsx scripts/waict-witness.ts serve --key <file> [--key <file>] --log-key <verifier key> [--log-key …] --state-dir <dir> [--host 127.0.0.1] [--port 7380] [--prefix /]
 *   node --import tsx scripts/waict-witness.ts submit --log <dir> --witness <url prefix> --witness-key <verifier key> [--witness-key …]
 *
 * Keys are C2SP's two witness algorithms: ML-DSA-44 (0x06, post-quantum, the default and
 * C2SP's recommendation) and Ed25519 (0x04). A post-quantum witness that also wants the
 * classical safety net makes one key of each, WITH THE SAME NAME, and passes both `--key`s:
 * it then adds two lines, and a verifier that enrolls both counts it only when both verify.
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
 *
 * `serve` is the same promise over the network: C2SP tlog-witness. `POST <prefix>add-checkpoint`
 * takes the size it last cosigned, a consistency proof from there, and the checkpoint, and
 * answers with its cosignature line, or 400/403/404/409/422 (packages/core/src/waict/
 * witnessProtocol.ts says which, and why). It needs no copy of the log: the proof is the
 * evidence. Under its state lock it decides, signs, and records the new size and root
 * DURABLY before it answers. `GET <prefix><hex SHA-256 of the origin>/checkpoint` returns the
 * latest checkpoint it cosigned for that log (404 if none). Its memory is `--state-dir`, one
 * file per log: keep it. It logs status codes, never request bodies.
 *
 * `submit` is the log's side: it asks a witness to cosign the log's checkpoint (learning the
 * size the witness last saw from its 409 answer, then sending a consistency proof from that
 * size), verifies the returned line against the witness's verifier key, and merges it into
 * the checkpoint under the log's lock, like `cosign` does.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { CliFailure, failpoint, withLock, writeAtomic } from './lib/logFiles';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import {
  ALG_COSIGNATURE_V1,
  ALG_COSIGNATURE_MLDSA44,
  MAX_ADD_CHECKPOINT_BYTES,
  addCosignatures,
  consistencyProof,
  formatAddCheckpoint,
  verifiedCosignatures,
  witnessAddCheckpoint,
  type WitnessLogState,
  type Signer,
  type VerifierKey,
  bytesEqual,
  cosignLine,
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
const optAll = (name: string): string[] => args.flatMap((a, i) => (a === `--${name}` && args[i + 1] && !args[i + 1]!.startsWith('--') ? [args[i + 1]!] : []));
function die(msg: string, code = 1): never {
  console.error(`✗ ${msg}`);
  process.exit(code);
}

/** This witness's keys (`--key`, repeatable): witness algorithms only, all under one name. */
function loadWitnessKeys(): Signer[] {
  const files = optAll('key');
  if (files.length === 0) die('--key is required');
  const keys = files.map((f) => parsePrivateKey(readFileSync(f, 'utf8')));
  for (const k of keys) {
    if (k.alg !== ALG_COSIGNATURE_V1 && k.alg !== ALG_COSIGNATURE_MLDSA44) die(`${k.name}: not a witness key (algorithm 0x04 or 0x06)`);
  }
  if (new Set(keys.map((k) => k.name)).size !== 1) die('every --key of one witness must have the same name');
  if (new Set(keys.map((k) => k.alg)).size !== keys.length) die('give at most one key per algorithm');
  return keys;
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
  // C2SP's two witness algorithms; ML-DSA-44 is the default (C2SP: SHOULD for new witnesses).
  const algName = opt('alg', 'ml-dsa-44');
  if (algName === 'hybrid') die('the 0xc4 hybrid witness key was replaced by C2SP\'s ML-DSA-44: make an ml-dsa-44 key and an ed25519 key with the same --name, and pass both');
  if (algName !== 'ml-dsa-44' && algName !== 'ed25519' && algName !== 'classical') die('--alg must be ml-dsa-44 or ed25519');
  const alg = algName === 'ml-dsa-44' ? ALG_COSIGNATURE_MLDSA44 : ALG_COSIGNATURE_V1;
  writeFileSync(out, `${formatPrivateKey(opt('name'), new Uint8Array(randomBytes(32)), alg)}\n`, { mode: 0o600, flag: 'wx' });
  console.log(`Witness PRIVATE key (${algName}) written to ${out} (mode 600). It is not shown here.\n`);
  console.log(`Witness verifier key:\n  ${formatVerifierKey(parsePrivateKey(readFileSync(out, 'utf8')))}`);
} else if (args[0] === 'cosign') {
  const keys = loadWitnessKeys();
  const witness = keys[0]!;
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
        const lines = keys.map((k) => cosignLine(k, text, now));
        // Remember BEFORE publishing: a crash after this still refuses any fork of this tree.
        writeAtomic(stateFile, `${JSON.stringify({ origin: cp.origin, size: cp.size, root: toBase64(cp.root), cosignedAt: now })}\n`);
        failpoint('witness-after-state');
        // Publish: merge into the checkpoint as it is NOW (another witness may have added a line).
        const current = readFileSync(checkpointFile, 'utf8');
        if (parseNote(current).text !== text) throw new CliFailure('the checkpoint changed while signing (a new release?) — run cosign again');
        writeAtomic(checkpointFile, lines.reduce((n, l) => mergeCosignature(n, text, l, witness.name), current));
        return `cosigned ${cp.origin} at size ${cp.size} (${state ? `extends ${state.size}` : 'first checkpoint seen'}) as ${witness.name}`;
      }),
    );
    console.log(msg);
  } catch (err) {
    if (err instanceof CliFailure) die(err.message, err.code);
    throw err;
  }
} else if (args[0] === 'serve') {
  const keys = loadWitnessKeys();
  const witness = keys[0]!;
  const logKeys = optAll('log-key');
  if (logKeys.length === 0) die('--log-key is required (one per log this witness watches)');
  let logs;
  try {
    logs = logKeys.map((k) => parseRoleKey(k, 'log'));
  } catch (err) {
    die((err as Error).message, 2);
  }
  const stateDir = opt('state-dir');
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const prefix = opt('prefix', '/');
  if (!prefix.startsWith('/') || !prefix.endsWith('/')) die('--prefix starts and ends with "/"');
  const stateFile = (origin: string) => join(stateDir, `${createHash('sha256').update(origin).digest('hex')}.json`);
  const readState = (origin: string): (WitnessLogState & { checkpoint?: string }) | null => {
    const f = stateFile(origin);
    if (!existsSync(f)) return null;
    const st = JSON.parse(readFileSync(f, 'utf8')) as WitnessLogState & { checkpoint?: string };
    if (st.origin !== origin) throw new Error(`state file ${f} is for ${st.origin}`);
    return st;
  };
  // A client that sends its headers or body slowly is cut off (red team): the service has
  // no rate limit of its own, so do not let a few slow connections hold it open for minutes.
  // (Node 22 options this @types/node does not declare: hence the cast.)
  const timeouts = { headersTimeout: 10_000, requestTimeout: 30_000, connectionsCheckingInterval: 2_000 } as Parameters<typeof createServer>[0] & object;
  const server = createServer(timeouts, (req, res) => {
    const url = (req.url ?? '/').split('?')[0]!;
    const reply = (status: number, body: string, type = 'text/plain; charset=utf-8') => {
      res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' });
      res.end(body);
    };
    const monitor = /^([0-9a-f]{64})\/checkpoint$/.exec(url.startsWith(prefix) ? url.slice(prefix.length) : '');
    if (req.method === 'GET' && monitor) {
      const f = join(stateDir, `${monitor[1]}.json`);
      const st = existsSync(f) ? (JSON.parse(readFileSync(f, 'utf8')) as { checkpoint?: string }) : null;
      return st?.checkpoint ? reply(200, st.checkpoint) : reply(404, 'never cosigned a checkpoint for that log\n');
    }
    if (url !== `${prefix}add-checkpoint`) return reply(404, 'not found\n');
    if (req.method !== 'POST') return reply(405, 'POST only\n');
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_ADD_CHECKPOINT_BYTES) {
        reply(413, 'request too large\n');
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      if (res.headersSent) return;
      let body: string;
      try {
        body = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
      } catch {
        return reply(400, 'not UTF-8\n');
      }
      try {
        // Decide, sign and remember under the state lock, synchronously: the check of the
        // old size and the write of the new one are one atomic step (C2SP).
        const out = withLock(join(stateDir, '.lock'), () => {
          const a = witnessAddCheckpoint(body, logs!, readState);
          if (a.status !== 200) return a;
          const now = Math.floor(Date.now() / 1000);
          // One line per key (C2SP: "one or more signature lines"), all from this witness.
          const lines = keys.map((k) => cosignLine(k, a.text, now));
          const note = body.slice(body.indexOf('\n\n') + 2);
          writeAtomic(stateFile(a.origin), `${JSON.stringify({ ...a.next, cosignedAt: now, checkpoint: addCosignatures(note, lines) })}\n`, 0o600);
          return { ...a, line: lines.join('') };
        });
        console.log(`${out.status} ${'origin' in out ? `${out.origin} ${out.size}` : out.error}`);
        if (out.status === 200) return reply(200, (out as { line: string }).line);
        if (out.status === 409) return reply(409, out.body, out.contentType);
        return reply(out.status, `${out.error}\n`);
      } catch (err) {
        console.error(`500 ${(err as Error).message}`);
        return reply(500, 'internal error\n');
      }
    });
  });
  const host = opt('host', '127.0.0.1');
  server.listen(Number(opt('port', '7380')), host, () => {
    const { port } = server.address() as { port: number };
    console.log(`witness ${witness.name} listening on http://${host}:${port}${prefix} for ${logs!.map((l) => l.name).join(', ')}`);
  });
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
} else if (args[0] === 'submit') {
  const dir = opt('log', join('transparency', 'log'));
  let witnessKeys: VerifierKey[] = [];
  try {
    witnessKeys = optAll('witness-key').map((k) => parseRoleKey(k, 'witness'));
  } catch (err) {
    die((err as Error).message, 2);
  }
  if (witnessKeys.length === 0) die('--witness-key is required (one per key of that witness)');
  if (new Set(witnessKeys.map((k) => k.name)).size !== 1) die('every --witness-key must be the same witness (one name)');
  const base = opt('witness');
  const endpoint = new URL('add-checkpoint', base.endsWith('/') ? base : `${base}/`).toString();
  const checkpointFile = join(dir, 'checkpoint');
  const { note, entries } = withLock(join(dir, '.lock'), () => ({
    note: readFileSync(checkpointFile, 'utf8'),
    entries: JSON.parse(readFileSync(join(dir, 'entries.json'), 'utf8')) as string[],
  }));
  const { text } = parseNote(note);
  const cp = parseCheckpoint(text);
  const hashes = entries.slice(0, cp.size).map(leafHashOf);
  if (hashes.length !== cp.size || !bytesEqual(rootHash(hashes), cp.root)) die('the entries are not the tree the checkpoint describes');
  // Send only the log's own signature lines (named for its origin): other witnesses'
  // cosignatures mean nothing to this one, and at ~3.3 KB per post-quantum line they would
  // soon exceed a witness's request limit.
  const sigLines = note.slice(note.lastIndexOf('\n\n') + 2, -1).split('\n');
  const logOnly = `${text}\n${sigLines.filter((l) => l.startsWith(`— ${cp.origin} `)).map((l) => `${l}\n`).join('')}`;
  if (logOnly === `${text}\n`) die('the checkpoint carries no signature line from its log');
  const post = async (old: number) => {
    const proof = old === 0 || old === cp.size ? [] : consistencyProof(old, hashes);
    const r = await fetch(endpoint, { method: 'POST', body: formatAddCheckpoint(old, proof, logOnly), headers: { 'content-type': 'text/plain; charset=utf-8' } });
    return { status: r.status, body: await r.text() };
  };
  void (async () => {
    let r = await post(0);
    if (r.status === 409) {
      const seen = /^(0|[1-9][0-9]*)\n$/.exec(r.body);
      if (!seen) die(`the witness answered 409 without a size: ${JSON.stringify(r.body.slice(0, 80))}`);
      const old = Number(seen[1]);
      if (old > cp.size) die(`the witness has cosigned size ${old}, larger than this log's ${cp.size}: this log is behind, or not the one it watches`, 3);
      r = await post(old);
    }
    if (r.status !== 200) die(`the witness refused (${r.status}): ${r.body.trim()}`, r.status === 422 ? 3 : 1);
    const lines = r.body.split('\n').filter(Boolean).map((l) => `${l}\n`);
    // Every key we were given must come back with a valid line: a post-quantum witness
    // that answers with its Ed25519 line alone would not count where both are enrolled.
    const good: string[] = [];
    for (const k of witnessKeys) {
      const line = lines.find((l) => verifiedCosignatures(addCosignatures(note, [l]), [k]).length > 0);
      if (!line) die(`the witness answered, but with no valid cosignature from its 0x${k.alg.toString(16).padStart(2, '0')} key for this checkpoint`);
      good.push(line);
    }
    const name = witnessKeys[0]!.name;
    const msg = withLock(join(dir, '.lock'), () => {
      const current = readFileSync(checkpointFile, 'utf8');
      if (parseNote(current).text !== text) throw new CliFailure('the checkpoint changed while the witness was asked (a new release?): run submit again');
      writeAtomic(checkpointFile, good.reduce((n, l) => mergeCosignature(n, text, l, name), current));
      return `cosigned by ${name} over the network (${good.length} line${good.length === 1 ? '' : 's'}): ${cp.origin} at size ${cp.size}`;
    });
    console.log(msg);
  })().catch((err) => die(err instanceof CliFailure ? err.message : `could not reach the witness: ${(err as Error).message}`));
} else {
  die('usage: waict-witness.ts new-key | cosign | serve | submit (see the header of this file)');
}
