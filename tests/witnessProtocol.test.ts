/**
 * C2SP tlog-witness add-checkpoint, witness side (packages/core/src/waict/witnessProtocol.ts),
 * and the two CLIs that speak it over real HTTP: `waict-witness.ts serve` and `submit`.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  ALG_COSIGNATURE_MLDSA44,
  ALG_COSIGNATURE_V1,
  MAX_PROOF_LINES,
  TLOG_SIZE_CONTENT_TYPE,
  consistencyProof,
  cosignLine,
  evaluate,
  formatAddCheckpoint,
  formatCheckpoint,
  formatPrivateKey,
  formatVerifierKey,
  leafHash,
  parseAddCheckpoint,
  parseNote,
  parsePrivateKey,
  parseRoleKey,
  rootHash,
  signNote,
  signerFromSeed,
  hybridSignerFromSeed,
  toBase64,
  utf8ToBytes,
  verifiedCosignatures,
  witnessAddCheckpoint,
  type WitnessLogState,
} from '@fadelink/core/waict';

const LOG = 'log.witness.example/releases';
const log = signerFromSeed(LOG, new Uint8Array(32).fill(51));
const stranger = signerFromSeed(LOG, new Uint8Array(32).fill(52));
const pqLog = hybridSignerFromSeed('pq.witness.example/releases', new Uint8Array(32).fill(53));
const logs = [parseRoleKey(formatVerifierKey(log), 'log'), parseRoleKey(formatVerifierKey(pqLog), 'log')];

const leaves = (n: number, salt = '') => Array.from({ length: n }, (_, i) => leafHash(utf8ToBytes(`leaf ${i}${salt}`)));
const note = (hashes: Uint8Array[], signer = log, origin = LOG) => signNote(formatCheckpoint({ origin, size: hashes.length, root: rootHash(hashes) }), [signer]);
const stateOf = (hashes: Uint8Array[], origin = LOG): WitnessLogState => ({ origin, size: hashes.length, root: toBase64(rootHash(hashes)) });
const ask = (body: string, st: WitnessLogState | null = null) => witnessAddCheckpoint(body, logs, (o) => (st && st.origin === o ? st : null));

describe('add-checkpoint, the witness’s decision', () => {
  const t10 = leaves(10);
  const t17 = [...t10, ...leaves(7, 'x')];

  it('200 on first contact (old 0, no proof), and for a consistent extension', () => {
    expect(ask(formatAddCheckpoint(0, [], note(t10)))).toMatchObject({ status: 200, size: 10, next: stateOf(t10) });
    expect(ask(formatAddCheckpoint(10, consistencyProof(10, t17), note(t17)), stateOf(t10))).toMatchObject({ status: 200, size: 17 });
  });

  it('200 again for the same tree (old = size, same root, no proof)', () => {
    expect(ask(formatAddCheckpoint(10, [], note(t10)), stateOf(t10)).status).toBe(200);
  });

  it('409 when the old size is not what it last cosigned, with that size as text/x.tlog.size', () => {
    const a = ask(formatAddCheckpoint(0, [], note(t17)), stateOf(t10));
    expect(a).toEqual({ status: 409, error: expect.any(String), body: '10\n', contentType: TLOG_SIZE_CONTENT_TYPE });
    expect(ask(formatAddCheckpoint(5, consistencyProof(5, t17), note(t17)), stateOf(t10)).status).toBe(409);
  });

  it('422 for a fork: a different tree of the same size, or a proof that does not verify', () => {
    const fork = leaves(10, 'fork');
    expect(ask(formatAddCheckpoint(10, [], note(fork)), stateOf(t10))).toMatchObject({ status: 422, error: expect.stringMatching(/different tree/) });
    const forkGrown = [...fork, ...leaves(7, 'x')];
    expect(ask(formatAddCheckpoint(10, consistencyProof(10, forkGrown), note(forkGrown)), stateOf(t10))).toMatchObject({ status: 422, error: expect.stringMatching(/does not verify/) });
  });

  it('422 for a proof from size 0, and for an empty tree with the wrong root', () => {
    expect(ask(formatAddCheckpoint(0, [t10[0]!], note(t10))).status).toBe(422);
    const badEmpty = signNote(formatCheckpoint({ origin: LOG, size: 0, root: t10[0]! }), [log]);
    expect(ask(formatAddCheckpoint(0, [], badEmpty)).status).toBe(422);
    expect(ask(formatAddCheckpoint(0, [], note([]))).status).toBe(200);
  });

  it('400 when the old size is above the checkpoint’s', () => {
    expect(ask(formatAddCheckpoint(17, [], note(t10)), stateOf(t17))).toMatchObject({ status: 400 });
  });

  it('404 for a log it does not watch', () => {
    const other = signerFromSeed('other.example/log', new Uint8Array(32).fill(9));
    expect(ask(formatAddCheckpoint(0, [], note(t10, other, 'other.example/log'))).status).toBe(404);
  });

  it('403 without a valid trusted signature, or with a trusted key’s line that does not verify', () => {
    expect(ask(formatAddCheckpoint(0, [], note(t10, stranger))).status).toBe(403);
    const good = note(t10);
    const forged = good.replace(/(— \S+ )(\S)/, (_m, a: string, b: string) => `${a}${b === 'A' ? 'B' : 'A'}`);
    expect(ask(formatAddCheckpoint(0, [], forged)).status).toBe(403);
  });

  it('403 for a classical-only signature when the trusted key is the post-quantum composite (no downgrade)', () => {
    // A migration trust list: a classical key AND the composite for the same log. A note
    // signed only by the classical key verifies against it, and still must not count.
    const classical = signerFromSeed(pqLog.name, new Uint8Array(32).fill(54));
    const mixed = [parseRoleKey(formatVerifierKey(classical), 'log'), parseRoleKey(formatVerifierKey(pqLog), 'log')];
    const body = formatCheckpoint({ origin: pqLog.name, size: 10, root: rootHash(t10) });
    const askMixed = (b: string) => witnessAddCheckpoint(b, mixed, () => null);
    expect(askMixed(formatAddCheckpoint(0, [], signNote(body, [classical])))).toMatchObject({ status: 403, error: expect.stringMatching(/post-quantum/) });
    expect(askMixed(formatAddCheckpoint(0, [], signNote(body, [pqLog]))).status).toBe(200);
    expect(askMixed(formatAddCheckpoint(0, [], signNote(body, [classical, pqLog]))).status).toBe(200);
  });

  it('400 for malformed requests: old line, leading zeros, proof encoding, too many lines, no blank line', () => {
    const cp = note(t10);
    for (const bad of [
      `0\n\n${cp}`,
      `old 010\n\n${cp}`,
      `old -1\n\n${cp}`,
      `old 0\n${cp}`,
      `old 5\n${toBase64(t10[0]!).replace(/=$/, '')}\n\n${cp}`,
      `old 5\n${toBase64(t10[0]!.slice(0, 31))}\n\n${cp}`,
      formatAddCheckpoint(0, [], cp).replace(/\n$/, ''),
    ]) {
      expect(ask(bad).status, JSON.stringify(bad.slice(0, 40))).toBe(400);
    }
    expect(() => parseAddCheckpoint(`old 5\n${Array.from({ length: MAX_PROOF_LINES + 1 }, () => toBase64(t10[0]!)).join('\n')}\n\n${cp}`)).toThrow(/63/);
    expect(parseAddCheckpoint(formatAddCheckpoint(3, [t10[0]!, t10[1]!], cp))).toEqual({ oldSize: 3, proof: [t10[0], t10[1]], checkpoint: cp });
  });
});

// ---- The CLIs over real HTTP. ----
const ROOT = join(__dirname, '..');
const SCRIPTS = join(ROOT, 'scripts');
const work = mkdtempSync(join(tmpdir(), 'witness-net-'));
const procs: ChildProcess[] = [];
afterAll(() => {
  for (const p of procs) p.kill('SIGKILL');
  rmSync(work, { recursive: true, force: true });
});
const cli = (script: string, a: string[]) => spawnSync('node', ['--import', 'tsx', join(SCRIPTS, script), ...a], { cwd: ROOT, encoding: 'utf8' });
const cliAsync = (script: string, a: string[]) =>
  new Promise<{ status: number; out: string }>((resolve) => {
    const c = spawn('node', ['--import', 'tsx', join(SCRIPTS, script), ...a], { cwd: ROOT });
    let out = '';
    c.stdout.on('data', (d) => (out += d));
    c.stderr.on('data', (d) => (out += d));
    c.on('close', (code) => resolve({ status: code ?? -1, out }));
  });
const vkeyOf = (out: string) => out.trim().split('\n').map((l) => l.trim()).filter(Boolean).at(-1)!;

async function serve(keyFiles: string | string[], logVkey: string, stateDir: string): Promise<string> {
  const keys = (Array.isArray(keyFiles) ? keyFiles : [keyFiles]).flatMap((k) => ['--key', k]);
  const p = spawn('node', ['--import', 'tsx', join(SCRIPTS, 'waict-witness.ts'), 'serve', ...keys, '--log-key', logVkey, '--state-dir', stateDir, '--port', '0'], { cwd: ROOT });
  procs.push(p);
  return new Promise((resolve, reject) => {
    let out = '';
    p.stdout.on('data', (d) => {
      out += d;
      const m = /listening on (http:\/\/\S+)/.exec(out);
      if (m) resolve(m[1]!);
    });
    p.on('exit', (c) => reject(new Error(`serve exited ${c}`)));
  });
}

describe('waict-witness serve + submit, over HTTP', () => {
  const site = join(work, 'site');
  const build = join(work, 'build');
  const logDir = join(work, 'log');
  const logKey = join(work, 'log-key');
  let logVkey = '';
  let url2 = '';
  let wVkey2 = '';

  const appendRelease = (label: string) => {
    writeFileSync(join(site, `${label}.txt`), label);
    spawnSync('git', ['-C', site, 'add', '-A']);
    spawnSync('git', ['-C', site, 'commit', '-qm', label]);
    expect(cli('waict-manifest.ts', ['--dir', site, '--out', build]).status).toBe(0);
    const a = cli('waict-log.ts', ['append', '--key', logKey, '--origin', 'https://net.example', '--dist', build, '--log', logDir, '--allow-unreproducible']);
    expect(a.status, a.stderr).toBe(0);
  };

  it('a paired witness (ML-DSA-44 + Ed25519, one name) cosigns over the network; the checkpoint then satisfies the verifier; then it follows the log', async () => {
    spawnSync('mkdir', ['-p', site]);
    writeFileSync(join(site, 'index.html'), '<!doctype html><p>net</p>');
    spawnSync('git', ['-C', site, 'init', '-q']);
    spawnSync('git', ['-C', site, 'config', 'user.email', 'net@example.test']);
    spawnSync('git', ['-C', site, 'config', 'user.name', 'net']);
    logVkey = vkeyOf(cli('waict-log.ts', ['new-key', '--name', 'log.net.example/releases', '--out', logKey, '--alg', 'hybrid']).stdout);
    const wKeyPq = join(work, 'w-key-pq');
    const wKeyEd = join(work, 'w-key-ed');
    const wVkeyPq = vkeyOf(cli('waict-witness.ts', ['new-key', '--name', 'witness.net.example', '--out', wKeyPq]).stdout); // default: ML-DSA-44
    const wVkeyEd = vkeyOf(cli('waict-witness.ts', ['new-key', '--name', 'witness.net.example', '--out', wKeyEd, '--alg', 'ed25519']).stdout);
    appendRelease('one');
    const url = await serve([wKeyPq, wKeyEd], logVkey, join(work, 'w-state'));
    const wKeys = ['--witness-key', wVkeyPq, '--witness-key', wVkeyEd];

    const first = await cliAsync('waict-witness.ts', ['submit', '--log', logDir, '--witness', url, ...wKeys]);
    expect(first.status, first.out).toBe(0);
    expect(first.out).toMatch(/2 lines/);
    const trust = { origin: 'https://net.example', logs: [parseRoleKey(logVkey, 'log')], witnesses: [parseRoleKey(wVkeyPq, 'witness'), parseRoleKey(wVkeyEd, 'witness')], minWitnesses: 1, maxCosignatureAgeSeconds: 600 };
    const manifest = readFileSync(join(build, 'waict', 'manifest.json'), 'utf8');
    const entries = () => JSON.parse(readFileSync(join(logDir, 'entries.json'), 'utf8')) as string[];
    const checkpoint = () => readFileSync(join(logDir, 'checkpoint'), 'utf8');
    expect(evaluate(trust, { manifest, checkpoint: checkpoint(), entries: entries() }, null, Math.floor(Date.now() / 1000)).ok).toBe(true);
    expect(trust.witnesses.map((w) => w.alg)).toEqual([ALG_COSIGNATURE_MLDSA44, ALG_COSIGNATURE_V1]);

    // Two more releases: the second submit learns size 1 from the 409 and proves 1 → 3.
    appendRelease('two');
    appendRelease('three');
    const second = await cliAsync('waict-witness.ts', ['submit', '--log', logDir, '--witness', url, ...wKeys]);
    expect(second.status, second.out).toBe(0);
    expect(verifiedCosignatures(checkpoint(), trust.witnesses)).toHaveLength(2); // one line per key, older ones replaced
    const latest = readFileSync(join(build, 'waict', 'manifest.json'), 'utf8'); // release three's manifest
    expect(evaluate(trust, { manifest: latest, checkpoint: checkpoint(), entries: entries() }, null, Math.floor(Date.now() / 1000)).ok).toBe(true);
    // The monitoring endpoint serves the latest checkpoint it cosigned.
    const hex = (await import('node:crypto')).createHash('sha256').update('log.net.example/releases').digest('hex');
    const mon = await fetch(`${url}${hex}/checkpoint`);
    expect(mon.status).toBe(200);
    expect(parseNote(await mon.text()).text).toBe(parseNote(checkpoint()).text);
    expect((await fetch(`${url}${'0'.repeat(64)}/checkpoint`)).status).toBe(404);
    expect((await fetch(`${url}add-checkpoint`)).status).toBe(405);
  }, 60_000);

  it('a fork of the log is refused (422) and nothing is merged; the witness still answers for the real log', async () => {
    const wKey = join(work, 'w2-key');
    const wVkey = vkeyOf(cli('waict-witness.ts', ['new-key', '--name', 'witness2.net.example', '--out', wKey, '--alg', 'ed25519']).stdout);
    expect(parseRoleKey(wVkey, 'witness').alg).toBe(ALG_COSIGNATURE_V1);
    const url = await serve(wKey, logVkey, join(work, 'w2-state'));
    url2 = url;
    wVkey2 = wVkey;
    expect((await cliAsync('waict-witness.ts', ['submit', '--log', logDir, '--witness', url, '--witness-key', wVkey])).status).toBe(0);
    // A forked copy: same key, the last entry swapped, re-signed by the log key.
    const forkDir = join(work, 'fork');
    spawnSync('cp', ['-r', logDir, forkDir]);
    const e = JSON.parse(readFileSync(join(forkDir, 'entries.json'), 'utf8')) as string[];
    e[e.length - 1] = e[e.length - 1]!.replace(/"release":"[^"]*"/, '"release":"forked"');
    writeFileSync(join(forkDir, 'entries.json'), JSON.stringify(e));
    rmSync(join(forkDir, 'checkpoint'));
    expect(cli('waict-log.ts', ['recover', '--key', logKey, '--log', forkDir]).status).toBe(0);
    const before = readFileSync(join(forkDir, 'checkpoint'), 'utf8');
    const r = await cliAsync('waict-witness.ts', ['submit', '--log', forkDir, '--witness', url, '--witness-key', wVkey]);
    expect(r.status).toBe(3);
    expect(r.out).toMatch(/refused \(422\).*different tree/);
    expect(readFileSync(join(forkDir, 'checkpoint'), 'utf8')).toBe(before);
    expect((await cliAsync('waict-witness.ts', ['submit', '--log', logDir, '--witness', url, '--witness-key', wVkey])).status).toBe(0);
  }, 60_000);

  it('submit sends only the log’s own signature: 24 post-quantum cosignatures already on the checkpoint (~80 KB) do not hit the 64 KiB request limit', async () => {
    const crowded = join(work, 'crowded');
    spawnSync('cp', ['-r', logDir, crowded]);
    const cpFile = join(crowded, 'checkpoint');
    const before = readFileSync(cpFile, 'utf8');
    const text = parseNote(before).text;
    const extra = Array.from({ length: 24 }, (_, k) =>
      cosignLine(parsePrivateKey(formatPrivateKey(`pq${k}.witness.example`, new Uint8Array(32).fill(100 + k), ALG_COSIGNATURE_MLDSA44)), text, Math.floor(Date.now() / 1000)));
    writeFileSync(cpFile, before + extra.join(''));
    expect(readFileSync(cpFile, 'utf8').length).toBeGreaterThan(64 * 1024);
    const r = await cliAsync('waict-witness.ts', ['submit', '--log', crowded, '--witness', url2, '--witness-key', wVkey2]);
    expect(r.status, r.out).toBe(0);
    const after = readFileSync(cpFile, 'utf8');
    expect(extra.every((l) => after.includes(l))).toBe(true); // the others' lines are kept
    expect(verifiedCosignatures(after, [parseRoleKey(wVkey2, 'witness')])).toHaveLength(1);
  }, 60_000);
});
