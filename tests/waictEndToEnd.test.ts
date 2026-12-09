/**
 * The whole chain, end to end, with no product and no framework: build a manifest
 * for a sample site, mint a log key, log the release, cosign it as an independent
 * witness, serve it over a throwaway HTTP server, and verify it from outside with
 * `verify-release`, which runs the same trust-policy code the browser extension uses.
 *
 * It proves REFUSAL as well as success: a tampered file, the wrong log key, a
 * missing witness, an unlogged manifest and a revoked release must each make
 * verification FAIL. A happy path alone proves nothing about security.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import {
  DEFAULT_LOG_PATH,
  MANIFEST_PREFIX,
  waictHeaderValue,
  manifestResponse,
  hashB64u,
  utf8ToBytes,
  bundlesFor,
  entriesFromBundles,
  parseCheckpoint,
  parseNote,
} from '@fadelink/core/waict';

const SCRIPTS = join(__dirname, '..', 'scripts');
const SITE_ORIGIN = 'https://demo.example';
const LOG_PATH = DEFAULT_LOG_PATH;

let work: string;
let server: Server;
let port: number;
let logVkey: string;
let witnessVkey: string;
// Per-test server tweaks (reset after each case):
let fileOverrides: Record<string, Buffer> = {};
let manifestOverride: string | null = null;
let docOverride: Buffer | null = null; // what "/" serves instead of index.html (the navigated document)
let headerOverride: string | null = null; // the Integrity-Policy-WAICT-v1 value "/" sends instead of the real one

const ROOT = join(__dirname, '..'); // run from here so `node --import tsx` resolves tsx; all file args are absolute
function run(script: string, args: string[]) {
  return spawnSync('node', ['--import', 'tsx', join(SCRIPTS, script), ...args], { cwd: ROOT, encoding: 'utf8' });
}
/** The verifier key a `new-key` run prints (its last non-empty line). */
function vkeyOf(stdout: string): string {
  const lines = stdout.trim().split('\n').map((l) => l.trim()).filter(Boolean);
  return lines[lines.length - 1]!;
}

beforeAll(async () => {
  work = mkdtempSync(join(tmpdir(), 'waict-e2e-'));
  const site = join(work, 'site');
  mkdirSync(site, { recursive: true });
  writeFileSync(join(site, 'index.html'),
    '<!doctype html><html><head><style>body{color:#111}</style></head>' +
    '<body><h1>hi</h1><script>console.log("inline ok")</script><script src="/app.js"></script></body></html>');
  writeFileSync(join(site, 'app.js'), 'export const x = 1;\n');
  writeFileSync(join(site, 'style.css'), 'h1{font:16px sans-serif}\n');

  // A real commit, so the signed leaf names a real commit (the builder refuses to invent one).
  const git = (...a: string[]) => spawnSync('git', ['-C', site, ...a], { encoding: 'utf8' });
  git('init', '-q');
  git('config', 'user.email', 'e2e@example.test');
  git('config', 'user.name', 'e2e');
  git('add', '-A');
  git('commit', '-q', '-m', 'sample site');

  const build = join(work, 'build');
  const b = run('waict-manifest.ts', ['--dir', site, '--out', build]);
  expect(b.status, b.stderr).toBe(0);

  const logKey = join(work, 'log-key');
  const nk = run('waict-log.ts', ['new-key', '--name', 'log.demo.example/releases', '--out', logKey, '--alg', 'hybrid']);
  expect(nk.status, nk.stderr).toBe(0);
  logVkey = vkeyOf(nk.stdout);

  const witnessKey = join(work, 'witness-key');
  const wnk = run('waict-witness.ts', ['new-key', '--name', 'witness.example', '--out', witnessKey]);
  expect(wnk.status, wnk.stderr).toBe(0);
  witnessVkey = vkeyOf(wnk.stdout);

  const logDir = join(work, 'logdir');
  const ap = run('waict-log.ts', ['append', '--key', logKey, '--origin', SITE_ORIGIN, '--dist', build, '--log', logDir, '--allow-unreproducible']);
  expect(ap.status, ap.stderr).toBe(0);
  const co = run('waict-witness.ts', ['cosign', '--key', witnessKey, '--log-key', logVkey, '--state', join(work, 'wstate'), '--log', logDir]);
  expect(co.status, co.stderr).toBe(0);

  const siteDir = site, buildDir = build, ld = logDir;
  server = createServer((req, res) => {
    const url = decodeURIComponent((req.url ?? '/').split('?')[0]!);
    const entries = JSON.parse(readFileSync(join(ld, 'entries.json'), 'utf8')) as string[];
    const checkpoint = readFileSync(join(ld, 'checkpoint'), 'utf8');
    const manifestText = manifestOverride ?? readFileSync(join(buildDir, 'waict', 'manifest.json'), 'utf8').trim();
    const { body, id } = manifestResponse(manifestText, entries, checkpoint, SITE_ORIGIN); // core assembles the response + id
    const send = (status: number, buf: string | Buffer, headers: Record<string, string> = {}) => { res.writeHead(status, headers); res.end(buf); };

    if (url === '/') return send(200, docOverride ?? readFileSync(join(siteDir, 'index.html')), { 'content-type': 'text/html', 'Integrity-Policy-WAICT-v1': headerOverride ?? waictHeaderValue(id) });
    if (url === `${MANIFEST_PREFIX}${id}`) return send(200, body, { 'content-type': 'text/plain' });
    if (url === `${LOG_PATH}/checkpoint`) return send(200, checkpoint);
    if (url === `${LOG_PATH}/entries`) return send(200, readFileSync(join(ld, 'entries.json')));
    if (url.startsWith(`${LOG_PATH}/tile/entries/`)) {
      // Entry bundles (SPEC §9 item 4): the log directory's tile/ tree, under the log path.
      const f = join(ld, url.slice(LOG_PATH.length + 1));
      if (!f.startsWith(join(ld, 'tile'))) return send(404, 'not found');
      try { return send(200, readFileSync(f)); } catch { return send(404, 'not found'); }
    }
    if (url in fileOverrides) return send(200, fileOverrides[url]!);
    const local = join(siteDir, url.replace(/^\//, ''));
    try { return send(200, readFileSync(local)); } catch { return send(404, 'not found'); }
  });
  await new Promise<void>((r) => server.listen(0, r));
  port = (server.address() as AddressInfo).port;
});

afterAll(() => { server?.close(); if (work) rmSync(work, { recursive: true, force: true }); });

// verify-release fetches the in-process HTTP server, so it MUST run async: a
// spawnSync would block this process's event loop and the server could never
// answer (deadlock). spawn + await keeps the loop free to serve.
function verifyRun(keyArgs: string[]): Promise<{ status: number; output: string }> {
  return new Promise((resolve) => {
    const c = spawn('node', ['--import', 'tsx', join(SCRIPTS, 'verify-release.ts'), `http://localhost:${port}`, '--as', SITE_ORIGIN, '--log-path', LOG_PATH, ...keyArgs], { cwd: ROOT });
    let output = '';
    c.stdout.on('data', (d) => (output += d));
    c.stderr.on('data', (d) => (output += d));
    c.on('close', (code) => resolve({ status: code ?? -1, output }));
  });
}
const bothKeys = () => ['--log-key', logVkey, '--witness-key', witnessVkey];

describe('verifiable-delivery chain, end to end (open core, no product)', () => {
  it('the reference server serves the entry bundles (SPEC §9 item 4), and they hold exactly the log', async () => {
    const get = async (path: string) => {
      const r = await fetch(`http://localhost:${port}${LOG_PATH}/${path}`);
      expect(r.status, path).toBe(200);
      return new Uint8Array(await r.arrayBuffer());
    };
    const size = parseCheckpoint(parseNote(new TextDecoder().decode(await get('checkpoint'))).text).size;
    const entries = JSON.parse(new TextDecoder().decode(await get('entries'))) as string[];
    const bundles = await Promise.all(bundlesFor(0, size).map((b) => get(b.path)));
    expect(entriesFromBundles(0, size, bundles).map((e) => new TextDecoder().decode(e))).toEqual(entries);
    expect((await fetch(`http://localhost:${port}${LOG_PATH}/tile/../.lock`)).status).not.toBe(200);
  });

  it('ACCEPTS a correctly built, logged, cosigned, honestly served release', async () => {
    const r = await verifyRun(bothKeys());
    expect(r.output).toMatch(/all \d+ served files are the release/);
    expect(r.status).toBe(0);
  });

  it('ACCEPTS a paired post-quantum witness (CLI: ML-DSA-44 + Ed25519 keys, one name → cosign → verify), and refuses it with one line stripped', async () => {
    const pqKey = join(work, 'pq-witness-key');
    const edKey = join(work, 'pq-witness-ed-key');
    const pnk = run('waict-witness.ts', ['new-key', '--name', 'witness.pq', '--out', pqKey]);
    expect(pnk.status, pnk.stderr).toBe(0);
    expect(pnk.stdout).toMatch(/ml-dsa-44/);
    const enk = run('waict-witness.ts', ['new-key', '--name', 'witness.pq', '--out', edKey, '--alg', 'ed25519']);
    expect(enk.status, enk.stderr).toBe(0);
    const pvkey = vkeyOf(pnk.stdout);
    const evkey = vkeyOf(enk.stdout);
    const co = run('waict-witness.ts', ['cosign', '--key', pqKey, '--key', edKey, '--log-key', logVkey, '--state', join(work, 'pqstate'), '--log', join(work, 'logdir')]);
    expect(co.status, co.stderr).toBe(0);
    const r = await verifyRun(['--log-key', logVkey, '--witness-key', pvkey, '--witness-key', evkey]);
    expect(r.output).toMatch(/all \d+ served files are the release/);
    expect(r.status).toBe(0);
    // The old composite key type is gone, with a message saying what replaced it.
    const old = run('waict-witness.ts', ['new-key', '--name', 'witness.old', '--out', join(work, 'old-key'), '--alg', 'hybrid']);
    expect(old.status).not.toBe(0);
    expect(old.stderr).toMatch(/ML-DSA-44/);
  });

  it('REFUSES when "/" serves a different document than the release lists, even if /index.html is intact (document integrity)', async () => {
    // A server that serves the honest bytes at /index.html but different HTML at "/" —
    // the URL users actually load. Previously the CLI only read the header from "/".
    docOverride = Buffer.from('<!DOCTYPE html><html><body><form action="/collect"><input name="passphrase"></form></body></html>');
    try {
      const r = await verifyRun(bothKeys());
      expect(r.status).not.toBe(0);
      expect(r.output).toMatch(/no_manifest_match|not the document/);
    } finally {
      docOverride = null;
    }
  });

  it('REFUSES a manifest URL that points at another origin (absolute or protocol-relative)', async () => {
    for (const bad of ['https://elsewhere.example/.well-known/waict/m/x', '//elsewhere.example/x']) {
      headerOverride = `max-age=300, mode-script=report, manifest="${bad}"`;
      try {
        const r = await verifyRun(bothKeys());
        expect(r.status, bad).not.toBe(0);
        expect(r.output, bad).toMatch(/manifest URL must/);
      } finally {
        headerOverride = null;
      }
    }
  });

  it('the builder extracted the inline script + style into the manifest', () => {
    const m = JSON.parse(readFileSync(join(work, 'build', 'waict', 'manifest.json'), 'utf8'));
    expect(m.inline_js_hashes?.length ?? 0).toBeGreaterThan(0);
    expect(m.inline_css_hashes?.length ?? 0).toBeGreaterThan(0);
  });

  it('REFUSES a tampered served file', async () => {
    fileOverrides = { '/app.js': Buffer.from('export const x = 2; // swapped\n') };
    const r = await verifyRun(bothKeys());
    fileOverrides = {};
    expect(r.status).not.toBe(0);
    expect(r.output).toMatch(/not the bytes the manifest lists|served files differ/);
  });

  it('REFUSES the wrong log key (log_signature)', async () => {
    const other = run('waict-log.ts', ['new-key', '--name', 'evil.example/log', '--out', join(work, 'evil-key'), '--alg', 'hybrid']);
    expect(other.status, other.stderr).toBe(0);
    const r = await verifyRun(['--log-key', vkeyOf(other.stdout), '--witness-key', witnessVkey]);
    expect(r.status).not.toBe(0);
    expect(r.output).toMatch(/log_signature/);
  });

  it('REFUSES with no trusted witness (minWitnesses not met)', async () => {
    const r = await verifyRun(['--log-key', logVkey]);
    expect(r.status).not.toBe(0);
    expect(r.output).toMatch(/witness|cosignature/);
  });

  it('REFUSES an unlogged (tampered) manifest (not_logged)', async () => {
    const m = JSON.parse(readFileSync(join(work, 'build', 'waict', 'manifest.json'), 'utf8'));
    m.url_hashes['/sneaky.js'] = hashB64u(utf8ToBytes('malware'));
    manifestOverride = JSON.stringify(m);
    const r = await verifyRun(bothKeys());
    manifestOverride = null;
    expect(r.status).not.toBe(0);
    expect(r.output).toMatch(/not_logged/);
  });

  it('REFUSES a revoked release (revoked)', async () => {
    const rev = run('waict-log.ts', ['revoke', '--key', join(work, 'log-key'), '--origin', SITE_ORIGIN, '--manifest', join(work, 'build', 'waict', 'manifest.json'), '--stamp', join(work, 'build', 'build-public-env.json'), '--log', join(work, 'logdir')]);
    expect(rev.status, rev.stderr).toBe(0);
    const co2 = run('waict-witness.ts', ['cosign', '--key', join(work, 'witness-key'), '--log-key', logVkey, '--state', join(work, 'wstate'), '--log', join(work, 'logdir')]);
    expect(co2.status, co2.stderr).toBe(0); // must re-cosign, else it fails on "witness" not "revoked"
    const r = await verifyRun(bothKeys());
    expect(r.status).not.toBe(0);
    expect(r.output).toMatch(/revoked/);
  });

  it('a WITHDRAWAL (CLI withdraw → cosign → serve): refused as `withdrawn`, never accepted; "generic" cannot withdraw', async () => {
    const g = run('waict-log.ts', ['withdraw', '--key', join(work, 'log-key'), '--origin', 'generic', '--dist', join(work, 'build'), '--log', join(work, 'logdir')]);
    expect(g.status).not.toBe(0);
    const w = run('waict-log.ts', ['withdraw', '--key', join(work, 'log-key'), '--origin', SITE_ORIGIN, '--dist', join(work, 'build'), '--log', join(work, 'logdir')]);
    expect(w.status, w.stderr).toBe(0);
    const served = JSON.parse(readFileSync(join(work, 'build', 'waict', 'manifest.json'), 'utf8'));
    expect(served).toMatchObject({ emergency_opt_out: true, url_hashes: {} });
    const co = run('waict-witness.ts', ['cosign', '--key', join(work, 'witness-key'), '--log-key', logVkey, '--state', join(work, 'wstate'), '--log', join(work, 'logdir')]);
    expect(co.status, co.stderr).toBe(0);
    const r = await verifyRun(bothKeys());
    expect(r.status).not.toBe(0);
    expect(r.output).toMatch(/withdrawn — the site publicly withdrew/);
  });
});
