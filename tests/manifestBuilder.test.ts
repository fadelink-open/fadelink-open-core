/**
 * scripts/waict-manifest.ts — what it agrees to list, and what --reproducible requires.
 *
 * A review by another AI model: the builder followed directory symlinks without checking the resolved
 * files stay inside the source directory (unintended files; a symlink cycle recursed),
 * and --reproducible only set a flag.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ROOT = join(__dirname, '..');
const build = (args: string[]) =>
  spawnSync('node', ['--import', 'tsx', join(ROOT, 'scripts', 'waict-manifest.ts'), ...args], { cwd: ROOT, encoding: 'utf8', timeout: 30_000 });

let work: string;
let site: string;
beforeEach(() => {
  work = mkdtempSync(join(tmpdir(), 'waict-builder-'));
  site = join(work, 'site');
  mkdirSync(join(site, 'sub'), { recursive: true });
  writeFileSync(join(site, 'index.html'), '<!doctype html><p>ok</p>');
  writeFileSync(join(site, 'sub', 'a.js'), '1');
});
afterEach(() => rmSync(work, { recursive: true, force: true }));

const COMMIT = ['--commit', 'a'.repeat(40)];

describe('waict-manifest: only regular files really inside --dir', () => {
  it('a plain directory builds', () => {
    const r = build(['--dir', site, '--out', join(work, 'out'), ...COMMIT]);
    expect(r.status, r.stderr).toBe(0);
    expect(Object.keys(JSON.parse(readFileSync(join(work, 'out', 'waict', 'manifest.json'), 'utf8')).url_hashes).sort()).toEqual(['/index.html', '/sub/a.js']);
  });

  it('refuses a symlink to a file outside the release', () => {
    writeFileSync(join(work, 'secret.txt'), 'not for publication');
    symlinkSync(join(work, 'secret.txt'), join(site, 'leak.txt'));
    const r = build(['--dir', site, '--out', join(work, 'out'), ...COMMIT]);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/refusing a symlink: leak\.txt/);
  });

  it('refuses a symlink cycle instead of recursing', () => {
    symlinkSync(site, join(site, 'sub', 'loop'));
    const r = build(['--dir', site, '--out', join(work, 'out'), ...COMMIT]);
    expect(r.error).toBeUndefined(); // did not hang into the timeout
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/refusing a symlink/);
  });

  it('refuses a FIFO instead of blocking on it', () => {
    const mk = spawnSync('mkfifo', [join(site, 'pipe')]);
    if (mk.status !== 0) return; // no mkfifo here: nothing to test
    const r = build(['--dir', site, '--out', join(work, 'out'), ...COMMIT]);
    expect(r.error).toBeUndefined(); // did not hang into the timeout
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/not a regular file/);
  });
});

describe('waict-manifest --reproducible and --expect-manifest', () => {
  const git = (...a: string[]) => spawnSync('git', ['-C', site, ...a], { encoding: 'utf8' });
  const commitAll = () => {
    git('init', '-q');
    git('config', 'user.email', 'b@example.test');
    git('config', 'user.name', 'b');
    git('add', '-A');
    git('commit', '-q', '-m', 'site');
    return git('rev-parse', 'HEAD').stdout.trim();
  };
  const out = () => join(work, 'out');

  it('a clean checkout at the named commit may attest reproducible', () => {
    commitAll();
    const r = build(['--dir', site, '--out', out(), '--reproducible']);
    expect(r.status, r.stderr).toBe(0);
    expect(JSON.parse(readFileSync(join(out(), 'build-public-env.json'), 'utf8')).reproducible).toBe(true);
  });

  it('refuses the attestation for uncommitted or untracked changes', () => {
    commitAll();
    writeFileSync(join(site, 'index.html'), '<!doctype html><p>changed, not committed</p>');
    let r = build(['--dir', site, '--out', out(), '--reproducible']);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/uncommitted or untracked/);
    git('checkout', '--', 'index.html');
    writeFileSync(join(site, 'stray.js'), '2');
    r = build(['--dir', site, '--out', out(), '--reproducible']);
    expect(r.stderr).toMatch(/uncommitted or untracked/);
  });

  it('refuses the attestation for a commit other than the checkout', () => {
    commitAll();
    const r = build(['--dir', site, '--out', out(), '--reproducible', '--commit', 'b'.repeat(40)]);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/but the checkout is at/);
  });

  it('refuses the attestation outside a git checkout', () => {
    const r = build(['--dir', site, '--out', out(), '--reproducible', ...COMMIT]);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/needs --dir inside the git checkout/);
  });

  it('--expect-manifest: a rebuild matches the logged hash, or nothing is written', () => {
    const first = build(['--dir', site, '--out', out(), ...COMMIT]);
    const hash = /manifest hash (\S+)/.exec(first.stdout)![1]!;
    const again = build(['--dir', site, '--out', join(work, 'rebuilt'), ...COMMIT, '--expect-manifest', hash]);
    expect(again.status, again.stderr).toBe(0);
    expect(again.stdout).toMatch(/reproduced/);
    writeFileSync(join(site, 'sub', 'a.js'), '1 // a different build');
    const differs = build(['--dir', site, '--out', join(work, 'other'), ...COMMIT, '--expect-manifest', hash]);
    expect(differs.status).not.toBe(0);
    expect(differs.stderr).toMatch(/NOT reproduced/);
    expect(spawnSync('ls', [join(work, 'other')]).status).not.toBe(0); // nothing written
  });
});
