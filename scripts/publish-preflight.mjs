#!/usr/bin/env node
/**
 * Publish preflight: what must be true before this repository goes public. Read-only;
 * prints every finding and exits 1 if any is blocking.
 *
 *   node scripts/publish-preflight.mjs [--history]     (or: npm run preflight)
 *
 * Checks the tracked files (and, with --history, every commit message) for: absolute home
 * paths, email addresses outside an allowlist of placeholders, private keys outside the
 * known test fixtures, files that look like secrets, files over 5 MiB, session links in
 * commit messages, unfilled publish-time markers, and MANIFEST.json integrity. It knows
 * nothing private: it looks for SHAPES of private data, so it is safe to publish itself.
 */
import { execFileSync } from 'node:child_process';
import { statSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const git = (...a) => execFileSync('git', ['-C', root, ...a], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
const files = git('ls-files', '-z').split('\0').filter(Boolean);
const findings = [];
const block = (what, where) => findings.push({ level: 'BLOCK', what, where });
const warn = (what, where) => findings.push({ level: 'WARN', what, where });

// Placeholders and identities that are meant to be public.
const OK_EMAILS = [/@example\.(com|org|net|test)$/, /@[a-z0-9.-]+\.example$/, /@fadelink\.local$/, /^noreply@anthropic\.com$/, /^verify@fadelink\.app$/];
// Private keys that are deliberately public test material.
const OK_KEY_FILES = new Set(['tests/waictCore.test.ts', 'vectors/vectors.json', 'SPEC.md', 'packages/core/src/waict/note.ts']);
const SECRET_NAMES = /(^|\/)(\.env(\..*)?|.*\.pem|.*\.key|id_(rsa|ed25519)(\.pub)?|.*-key|.*\.p12|credentials\.json|secrets?\..*)$/i;

for (const f of files) {
  if (f === 'package-lock.json') continue;
  if (SECRET_NAMES.test(f)) block('a file name that looks like a secret', f);
  const size = statSync(join(root, f)).size;
  if (size > 5 * 1024 * 1024) warn(`a large file (${(size / 1048576).toFixed(1)} MiB)`, f);
}

const grep = (pattern, ...extra) => {
  try {
    return git('grep', '-n', '-I', '-E', pattern, '--', '.', ':!package-lock.json', ...extra).split('\n').filter(Boolean);
  } catch {
    return []; // no match
  }
};
for (const line of grep('/(home|Users)/[A-Za-z0-9._-]+/', ':!scripts/publish-preflight.mjs')) block('an absolute home path', line.slice(0, 160));
for (const line of grep('[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}', ':!scripts/publish-preflight.mjs')) {
  for (const m of line.matchAll(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g)) {
    if (!OK_EMAILS.some((r) => r.test(m[0]))) block(`an email address (${m[0]}) not on the placeholder list`, line.slice(0, 160));
  }
}
for (const line of grep('PRIVATE\\+KEY\\+[^+ ]+\\+[0-9a-f]{8}\\+[A-Za-z0-9+/=]{20,}|BEGIN [A-Z ]*PRIVATE KEY')) {
  const file = line.split(':')[0];
  if (!OK_KEY_FILES.has(file)) block('private key material outside the known test fixtures', line.slice(0, 120));
}
for (const line of grep('LINK-AT-PUBLISH', ':!scripts/publish-preflight.mjs')) block('a publish-time marker is still unfilled', line.slice(0, 160));

if (process.argv.includes('--history')) {
  const log = git('log', '--all', '--format=%H%x00%B%x00');
  const parts = log.split('\0');
  let withSession = 0;
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const body = parts[i + 1];
    if (/claude\.ai\/code\/session_|^Claude-Session:/m.test(body)) withSession++;
  }
  if (withSession) block(`${withSession} commit message(s) carry a session link or Claude-Session trailer (GOVERNANCE.md, Before publishing)`, 'git history');
  const authors = new Set(git('log', '--all', '--format=%ae%n%ce').split('\n').filter(Boolean));
  for (const a of authors) if (!OK_EMAILS.some((r) => r.test(a))) warn(`a commit author/committer address not on the placeholder list: ${a}`, 'git history');
}

try {
  execFileSync('node', [join(root, 'scripts', 'check-sync.mjs')], { cwd: root, stdio: 'pipe' });
} catch (e) {
  block('MANIFEST.json does not match the files (npm run check-sync)', String(e.stdout ?? '').trim().split('\n').pop() ?? '');
}

for (const f of findings) console.log(`${f.level}  ${f.what}\n       ${f.where}`);
const blocking = findings.filter((f) => f.level === 'BLOCK').length;
console.log(`\npreflight: ${files.length} tracked files${process.argv.includes('--history') ? ' + history' : ''}; ${blocking} blocking, ${findings.length - blocking} warning(s)`);
process.exit(blocking ? 1 : 0);
