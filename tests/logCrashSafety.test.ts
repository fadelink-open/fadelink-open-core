/**
 * The log and witness CLIs under concurrency and crashes (a review by another AI model: no lock, two
 * separate non-atomic writes, witness state saved AFTER publishing).
 *
 * Runs the real CLIs as separate processes. Crashes are simulated with the test-only
 * failpoint (scripts/lib/logFiles.ts): the process exits at that exact point, as if it
 * had crashed there, which is how the WRITE ORDER is proven.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  bundlesFor,
  bytesEqual,
  entriesFromBundles,
  formatCheckpoint,
  leafHashOf,
  parseCheckpoint,
  parseNote,
  parsePrivateKey,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  signNote,
  utf8ToBytes,
  verifiedCosignatures,
} from '@fadelink/core/waict';

const ROOT = join(__dirname, '..');
const SCRIPTS = join(ROOT, 'scripts');
type Out = { status: number | null; stdout: string; stderr: string };
const run = (script: string, args: string[], env: Record<string, string> = {}): Out =>
  spawnSync('node', ['--import', 'tsx', join(SCRIPTS, script), ...args], { cwd: ROOT, encoding: 'utf8', env: { ...process.env, ...env } });
const runAsync = (script: string, args: string[]): Promise<Out> =>
  new Promise((resolve) => {
    const p = spawn('node', ['--import', 'tsx', join(SCRIPTS, script), ...args], { cwd: ROOT });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    p.on('close', (status) => resolve({ status, stdout, stderr }));
  });
const vkeyOf = (out: string) => out.trim().split('\n').map((l) => l.trim()).filter(Boolean).at(-1)!;

let work: string;
let logKey: string;
let logVkey: string;
const witnesses: Array<{ key: string; vkey: string; name: string }> = [];
const builds: string[] = [];

beforeAll(() => {
  work = mkdtempSync(join(tmpdir(), 'waict-crash-'));
  const site = join(work, 'site');
  mkdirSync(site);
  writeFileSync(join(site, 'index.html'), '<!doctype html><p>x</p>');
  logKey = join(work, 'log-key');
  logVkey = vkeyOf(run('waict-log.ts', ['new-key', '--name', 'log.crash.test/releases', '--out', logKey]).stdout);
  for (const [name, alg] of [['w1.crash.test', 'ed25519'], ['w2.crash.test', 'ml-dsa-44']] as const) {
    const key = join(work, `${name}-key`);
    witnesses.push({ key, name, vkey: vkeyOf(run('waict-witness.ts', ['new-key', '--name', name, '--out', key, '--alg', alg]).stdout) });
  }
  // Six builds of the same files, as six named releases (distinct leaves).
  for (let i = 0; i < 6; i++) {
    const out = join(work, `build${i}`);
    const r = run('waict-manifest.ts', ['--dir', site, '--out', out, '--commit', 'a'.repeat(40), '--release', `r${i}`]);
    expect(r.status, r.stderr).toBe(0);
    builds.push(out);
  }
}, 120_000);
afterAll(() => rmSync(work, { recursive: true, force: true }));

const appendArgs = (log: string, i: number) => ['append', '--key', logKey, '--origin', 'generic', '--dist', builds[i]!, '--log', log, '--allow-unreproducible'];
const cosignArgs = (log: string, w: number, state: string) => ['cosign', '--key', witnesses[w]!.key, '--log-key', logVkey, '--state', state, '--log', log];
const readEntries = (log: string) => JSON.parse(readFileSync(join(log, 'entries.json'), 'utf8')) as string[];
const readCp = (log: string) => parseCheckpoint(parseNote(readFileSync(join(log, 'checkpoint'), 'utf8')).text);
const consistent = (log: string) => {
  const e = readEntries(log);
  const cp = readCp(log);
  return cp.size === e.length && bytesEqual(rootHash(e.map(leafHashOf)), cp.root);
};
let n = 0;
const freshLog = () => join(work, `log${n++}`);

describe('waict-log: one writer at a time, crash-safe', () => {
  it('six concurrent appends: no leaf lost, checkpoint covers all six', async () => {
    const log = freshLog();
    const outs = await Promise.all(builds.map((_, i) => runAsync('waict-log.ts', appendArgs(log, i))));
    for (const o of outs) expect(o.status, o.stderr).toBe(0);
    const releases = readEntries(log).map((l) => (JSON.parse(l) as { release: string }).release).sort();
    expect(releases).toEqual(['r0', 'r1', 'r2', 'r3', 'r4', 'r5']);
    expect(consistent(log)).toBe(true);
    expect(existsSync(join(log, '.lock'))).toBe(false);
  }, 120_000);

  it('a crash between the two writes leaves the log refused, and `recover` completes it', () => {
    const log = freshLog();
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    const crashed = run('waict-log.ts', appendArgs(log, 1), { FADELINK_TEST_FAILPOINT: 'log-after-entries' });
    expect(crashed.status).toBe(86);
    expect(readEntries(log)).toHaveLength(2); // entries written FIRST…
    expect(readCp(log).size).toBe(1); // …the checkpoint not yet: verifiers refuse (log_mismatch)
    const rec = run('waict-log.ts', ['recover', '--key', logKey, '--log', log]);
    expect(rec.status, rec.stderr).toBe(0);
    expect(consistent(log)).toBe(true);
    expect(readCp(log).size).toBe(2);
    expect(run('waict-log.ts', ['recover', '--key', logKey, '--log', log]).stdout).toMatch(/Nothing to do/);
  }, 60_000);

  it('the next append also completes an interrupted one', () => {
    const log = freshLog();
    expect(run('waict-log.ts', appendArgs(log, 0), { FADELINK_TEST_FAILPOINT: 'log-after-entries' }).status).toBe(86);
    const next = run('waict-log.ts', appendArgs(log, 1));
    expect(next.status, next.stderr).toBe(0);
    expect(next.stdout).toMatch(/recovering/);
    expect(consistent(log)).toBe(true);
    expect(readCp(log).size).toBe(2);
  }, 60_000);

  it('corruption is refused and nothing is written', () => {
    const log = freshLog();
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    expect(run('waict-log.ts', appendArgs(log, 1)).status).toBe(0);
    const both = readEntries(log);
    // checkpoint (size 2) covers MORE entries than exist
    writeFileSync(join(log, 'entries.json'), JSON.stringify([both[0]]));
    let r = run('waict-log.ts', appendArgs(log, 2));
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/corrupt log/);
    expect(readEntries(log)).toHaveLength(1);
    // the first N entries are not the signed tree
    writeFileSync(join(log, 'entries.json'), JSON.stringify([both[1], both[0]]));
    r = run('waict-log.ts', appendArgs(log, 2));
    expect(r.stderr).toMatch(/corrupt log/);
    expect(readEntries(log)).toEqual([both[1], both[0]]);
  }, 60_000);

  it('a live lock is waited for and never stolen; a dead one on this host is broken; another host’s is not', () => {
    const log = freshLog();
    mkdirSync(log);
    const lock = join(log, '.lock');
    writeFileSync(lock, JSON.stringify({ pid: process.pid, host: hostname() })); // alive: this test runner
    let r = run('waict-log.ts', appendArgs(log, 0), { WAICT_LOCK_TIMEOUT_MS: '300' });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/is held by/);
    expect(existsSync(lock)).toBe(true);
    const dead = spawnSync('true').pid!; // a process that has exited
    writeFileSync(lock, JSON.stringify({ pid: dead, host: 'another-host.example' }));
    r = run('waict-log.ts', appendArgs(log, 0), { WAICT_LOCK_TIMEOUT_MS: '300' });
    expect(r.stderr).toMatch(/is held by/); // a dead pid on ANOTHER host is not ours to judge
    writeFileSync(lock, JSON.stringify({ pid: dead, host: hostname() }));
    r = run('waict-log.ts', appendArgs(log, 0), { WAICT_LOCK_TIMEOUT_MS: '300' });
    expect(r.status, r.stderr).toBe(0);
    expect(existsSync(lock)).toBe(false);
  }, 60_000);
});

describe('waict-witness: state before signature, merged publication', () => {
  it('two witnesses cosigning at once: both cosignatures land', async () => {
    const log = freshLog();
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    const outs = await Promise.all([0, 1].map((w) => runAsync('waict-witness.ts', cosignArgs(log, w, `${log}-s${w}`))));
    for (const o of outs) expect(o.status, o.stderr).toBe(0);
    const note = readFileSync(join(log, 'checkpoint'), 'utf8');
    const valid = verifiedCosignatures(note, witnesses.map((w) => parseVerifierKey(w.vkey)));
    expect(valid.map((c) => c.witness).sort()).toEqual(['w1.crash.test', 'w2.crash.test']);
  }, 60_000);

  it('cosigning again replaces this witness’s line instead of adding a second', () => {
    const log = freshLog();
    const state = `${log}-state`;
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    expect(run('waict-witness.ts', cosignArgs(log, 0, state)).status).toBe(0);
    expect(run('waict-witness.ts', cosignArgs(log, 0, state)).status).toBe(0);
    const lines = readFileSync(join(log, 'checkpoint'), 'utf8').split('\n').filter((l) => l.startsWith('— w1.crash.test '));
    expect(lines).toHaveLength(1);
  }, 60_000);

  it('a crash after signing remembers the tree first: a fork of it is then refused', () => {
    const log = freshLog();
    const state = `${log}-state`;
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    const crashed = run('waict-witness.ts', cosignArgs(log, 0, state), { FADELINK_TEST_FAILPOINT: 'witness-after-state' });
    expect(crashed.status).toBe(86);
    // State is already durable (size 1, this root) though nothing was published yet.
    expect(JSON.parse(readFileSync(state, 'utf8'))).toMatchObject({ size: 1 });
    expect(verifiedCosignatures(readFileSync(join(log, 'checkpoint'), 'utf8'), [parseVerifierKey(witnesses[0]!.vkey)])).toHaveLength(0);
    // The log now shows this witness a DIFFERENT tree of the same size: refused.
    const fork = freshLog();
    expect(run('waict-log.ts', appendArgs(fork, 3)).status).toBe(0);
    const forked = run('waict-witness.ts', cosignArgs(fork, 0, state));
    expect(forked.status).toBe(3);
    expect(forked.stderr).toMatch(/FORK/);
    // Re-running on the tree it remembered publishes the cosignature (same tree: safe).
    const again = run('waict-witness.ts', cosignArgs(log, 0, state));
    expect(again.status, again.stderr).toBe(0);
    expect(verifiedCosignatures(readFileSync(join(log, 'checkpoint'), 'utf8'), [parseVerifierKey(witnesses[0]!.vkey)])).toHaveLength(1);
  }, 60_000);
});

describe('waict-log: entry bundles (SPEC §9 item 4)', () => {
  const bundleFile = (log: string, path: string) => join(log, path);
  /** What a verifier at `from` reads for the served checkpoint: the bundles' entries, which must be the log's. */
  const readViaBundles = (log: string, from: number) => {
    const size = readCp(log).size;
    const bundles = bundlesFor(from, size).map((b) => new Uint8Array(readFileSync(bundleFile(log, b.path))));
    return entriesFromBundles(from, size, bundles).map((e) => new TextDecoder().decode(e));
  };
  /** A log of `n` synthetic leaves with a checkpoint signed by the real log key — to reach a tile boundary without 255 CLI runs. */
  function seed(log: string, n: number): void {
    mkdirSync(log, { recursive: true });
    const entries = Array.from({ length: n }, (_, i) =>
      serializeLeaf({ v: 1, kind: 'release', origin: 'generic', release: `seed${i}`, buildId: 'seed', commit: 'b'.repeat(40), manifest: 'A'.repeat(43), time: 1_700_000_000 + i }),
    );
    writeFileSync(join(log, 'entries.json'), JSON.stringify(entries));
    const signer = parsePrivateKey(readFileSync(logKey, 'utf8'));
    writeFileSync(join(log, 'checkpoint'), signNote(formatCheckpoint({ origin: signer.name, size: n, root: rootHash(entries.map(leafHashOf)) }), [signer]));
  }

  it('an append writes the bundles; across a tile boundary the full one appears and stale partials go', () => {
    const log = freshLog();
    seed(log, 254);
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0); // → 255
    expect(existsSync(bundleFile(log, 'tile/entries/000.p/255'))).toBe(true);
    expect(readViaBundles(log, 0)).toEqual(readEntries(log));
    expect(run('waict-log.ts', appendArgs(log, 1)).status).toBe(0); // → 256: a full bundle
    expect(existsSync(bundleFile(log, 'tile/entries/000'))).toBe(true);
    expect(existsSync(bundleFile(log, 'tile/entries/000.p/255'))).toBe(true); // the previous checkpoint's, kept
    expect(run('waict-log.ts', appendArgs(log, 2)).status).toBe(0); // → 257
    expect(existsSync(bundleFile(log, 'tile/entries/000.p/255'))).toBe(false); // no checkpoint names it now
    expect(existsSync(bundleFile(log, 'tile/entries/001.p/1'))).toBe(true);
    expect(readViaBundles(log, 0)).toEqual(readEntries(log));
    expect(readViaBundles(log, 250)).toEqual(readEntries(log).slice(250));
  }, 60_000);

  it('a crash after the bundles, before the checkpoint: the served checkpoint’s bundles are all still there', () => {
    const log = freshLog();
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    expect(run('waict-log.ts', appendArgs(log, 1)).status).toBe(0);
    const crashed = run('waict-log.ts', appendArgs(log, 2), { FADELINK_TEST_FAILPOINT: 'log-after-bundles' });
    expect(crashed.status).toBe(86);
    expect(readEntries(log)).toHaveLength(3);
    expect(readCp(log).size).toBe(2);
    expect(existsSync(bundleFile(log, 'tile/entries/000.p/3'))).toBe(true); // written before the checkpoint…
    expect(readViaBundles(log, 0)).toEqual(readEntries(log).slice(0, 2)); // …and the old checkpoint's are intact
    const rec = run('waict-log.ts', ['recover', '--key', logKey, '--log', log]);
    expect(rec.status, rec.stderr).toBe(0);
    expect(readCp(log).size).toBe(3);
    expect(readViaBundles(log, 0)).toEqual(readEntries(log));
  }, 60_000);

  it('recover rewrites a missing or damaged bundle, and says so', () => {
    const log = freshLog();
    expect(run('waict-log.ts', appendArgs(log, 0)).status).toBe(0);
    const f = bundleFile(log, 'tile/entries/000.p/1');
    writeFileSync(f, 'damaged');
    let rec = run('waict-log.ts', ['recover', '--key', logKey, '--log', log]);
    expect(rec.stdout).toMatch(/repaired: rewrote 1 entry bundle/);
    expect(readViaBundles(log, 0)).toEqual(readEntries(log));
    rec = run('waict-log.ts', ['recover', '--key', logKey, '--log', log]);
    expect(rec.stdout).toMatch(/Nothing to do/);
    expect(utf8ToBytes(readEntries(log)[0]!).length).toBeLessThan(65536);
  }, 60_000);
});
