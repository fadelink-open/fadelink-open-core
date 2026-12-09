#!/usr/bin/env node
/**
 * Run the CI workflow's steps in a CLEAN CONTAINER, from a fresh clone of HEAD.
 *
 *   npm run ci:local [-- <commit or branch>]     (default: HEAD)
 *
 * The steps are read from .github/workflows/ci.yml AS COMMITTED in the clone being tested
 * (every `- run:` line, in order), so they cannot drift from the workflow. They run in Debian Node 22 (`node:22-bookworm`,
 * PINNED BY DIGEST below, as the workflow's actions are pinned by SHA), as a non-root
 * user, on a fresh `git clone` of the committed HEAD — not this working tree, so
 * uncommitted changes and local node_modules/dist are NOT tested.
 *
 * What this shows: the workflow's steps pass in a clean container. It is NOT a CI run:
 * the workflow has never run on GitHub (there is no remote yet), and the runner image
 * there (ubuntu-latest + actions/setup-node) differs from this one.
 */
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Resolved 2026-12-09 with `docker image inspect node:22-bookworm` (Node 22.23.5, npm 10.9.9).
// To update: pull the new tag, inspect its RepoDigests, replace the digest and this comment.
const IMAGE = 'node:22-bookworm@sha256:452a97b71465cc1dfb61eddf8e5f3b6f156bab7de21f37d25d8a61eaccc24844';

const root = join(import.meta.dirname, '..');
const git = (...a) => execFileSync('git', ['-C', root, ...a], { encoding: 'utf8' }).trim();
const ref = process.argv[2] ?? 'HEAD';
const head = git('rev-parse', '--verify', `${ref}^{commit}`);
if (ref === 'HEAD' && git('status', '--porcelain')) console.warn('note: the working tree has uncommitted changes — they are NOT tested; HEAD is.');

const work = mkdtempSync(join(tmpdir(), 'fadelink-ci-'));
let status = 1;
try {
  execFileSync('git', ['clone', '--quiet', '--no-local', root, join(work, 'repo')]);
  execFileSync('git', ['-C', join(work, 'repo'), 'checkout', '--quiet', '--detach', head]);
  const steps = readFileSync(join(work, 'repo', '.github/workflows/ci.yml'), 'utf8')
    .split('\n')
    .map((l) => /^\s*- run: (.+?)(?:\s+#.*)?$/.exec(l)?.[1])
    .filter(Boolean);
  if (!steps.length) throw new Error('no `- run:` steps found in .github/workflows/ci.yml');
  const script = ['set -eu', ...steps.flatMap((s) => [`echo; echo "== ${s.replace(/"/g, '\\"')}"`, s]), 'echo; echo "== all steps passed"'].join('\n');
  console.log(`ci:local — ${steps.length} steps from ci.yml, commit ${head.slice(0, 12)}, image ${IMAGE.split('@')[0]}@${IMAGE.split(':').at(-1).slice(0, 12)}…`);
  const r = spawnSync(
    'docker',
    [
      'run', '--rm',
      '--user', `${process.getuid()}:${process.getgid()}`,
      '-e', 'HOME=/tmp/home', '-e', 'npm_config_cache=/tmp/home/.npm', '-e', 'CI=true',
      '-v', `${join(work, 'repo')}:/w`, '-w', '/w',
      IMAGE, 'sh', '-c', `mkdir -p /tmp/home && ${script.replace(/\n/g, ' ; ')}`,
    ],
    { stdio: 'inherit' },
  );
  status = r.status ?? 1;
} finally {
  rmSync(work, { recursive: true, force: true });
}
console.log(status === 0 ? `\n✓ ci:local passed (${head.slice(0, 12)}) — the workflow's steps pass in a clean container; CI itself has not run.` : `\n✗ ci:local failed (exit ${status})`);
process.exit(status);
