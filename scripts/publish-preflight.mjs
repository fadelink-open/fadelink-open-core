#!/usr/bin/env node
/**
 * Publish preflight: what must be true before this repository goes public. Read-only;
 * prints every finding and exits 1 if any is blocking.
 *
 *   node scripts/publish-preflight.mjs [--history]     (or: npm run preflight)
 *
 * Checks the tracked files (and, with --history, every commit message and every file as it
 * was in every commit) for: absolute home paths, email addresses outside an allowlist of
 * placeholders, private keys outside the known test fixtures, files that look like
 * secrets, files over 5 MiB, session links in commit messages, unfilled publish-time
 * markers (in the files as they are now), and MANIFEST.json integrity. It knows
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
const HOME_PATH = /\/(home|Users)\/[A-Za-z0-9._-]+\//;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const PRIVATE_KEY = /PRIVATE\+KEY\+[^+ ]+\+[0-9a-f]{8}\+[A-Za-z0-9+/=]{20,}|BEGIN [A-Z ]*PRIVATE KEY/;
for (const line of grep(HOME_PATH.source, ':!scripts/publish-preflight.mjs')) block('an absolute home path', line.slice(0, 160));
for (const line of grep(EMAIL.source, ':!scripts/publish-preflight.mjs')) {
  for (const m of line.matchAll(EMAIL)) {
    if (!OK_EMAILS.some((r) => r.test(m[0]))) block(`an email address (${m[0]}) not on the placeholder list`, line.slice(0, 160));
  }
}
for (const line of grep(PRIVATE_KEY.source)) {
  const file = line.split(':')[0];
  if (!OK_KEY_FILES.has(file)) block('private key material outside the known test fixtures', line.slice(0, 120));
}
for (const line of grep('LINK-AT-PUBLISH', ':!scripts/publish-preflight.mjs')) block('a publish-time marker is still unfilled', line.slice(0, 160));

/**
 * Every version of every file any commit holds: publishing the history publishes them too.
 * Each commit's tree is walked, so a file version is judged under every path it had: names
 * that look like secrets, sizes, and the content checks above (each version read once).
 * A publish-time marker in an old commit is not looked for: it is a placeholder, filled in
 * the tree that is published.
 */
function scanHistory() {
  const pathsOf = new Map(); // blob → every path it had
  const sizeOf = new Map();
  for (const commit of git('rev-list', '--all').split('\n').filter(Boolean)) {
    for (const entry of git('ls-tree', '-r', '-z', '--long', commit).split('\0').filter(Boolean)) {
      const tab = entry.indexOf('\t');
      const [, type, sha, size] = entry.slice(0, tab).trim().split(/\s+/);
      if (type !== 'blob') continue;
      if (!pathsOf.has(sha)) pathsOf.set(sha, new Set());
      pathsOf.get(sha).add(entry.slice(tab + 1));
      sizeOf.set(sha, Number(size));
    }
  }
  const now = new Set(files);
  const allPaths = new Set([...pathsOf.values()].flatMap((p) => [...p]));
  for (const path of allPaths) {
    if (!now.has(path) && path !== 'package-lock.json' && SECRET_NAMES.test(path)) block('a file name that looks like a secret (in an earlier commit)', path);
  }
  for (const [sha, size] of sizeOf) {
    const paths = [...pathsOf.get(sha)];
    if (size > 5 * 1024 * 1024 && !paths.every((p) => now.has(p) || p === 'package-lock.json')) warn(`a large file in an earlier commit (${(size / 1048576).toFixed(1)} MiB)`, paths.join(', '));
  }
  const blobs = [...pathsOf.keys()].filter((sha) => ![...pathsOf.get(sha)].every((p) => p === 'package-lock.json'));
  const all = execFileSync('git', ['-C', root, 'cat-file', '--batch'], { input: blobs.join('\n') + '\n', maxBuffer: 1024 * 1024 * 1024 });
  const seen = new Set();
  const once = (k) => !seen.has(k) && !!seen.add(k);
  for (let at = 0; at < all.length; ) {
    const nl = all.indexOf(10, at);
    const [sha, , size] = all.subarray(at, nl).toString('utf8').split(' ');
    const body = all.subarray(nl + 1, nl + 1 + Number(size));
    at = nl + 1 + Number(size) + 1;
    if (body.includes(0)) continue; // binary
    const paths = [...pathsOf.get(sha)].filter((p) => p !== 'package-lock.json');
    const where = `${paths.join(', ')} (in an earlier commit)`;
    const text = body.toString('utf8');
    // The exceptions hold only when every path the version had is excepted.
    if (!paths.every((p) => p === 'scripts/publish-preflight.mjs')) {
      const home = HOME_PATH.exec(text);
      if (home && once(`home ${where}`)) block('an absolute home path', `${where}: ${home[0]}`);
      // Only around each "@" (the pattern is slow over long runs of letters, e.g. base64).
      for (let i = text.indexOf('@'); i >= 0; i = text.indexOf('@', i + 1)) {
        for (const m of text.slice(Math.max(0, i - 64), i + 256).matchAll(EMAIL)) {
          if (!OK_EMAILS.some((r) => r.test(m[0])) && once(`${m[0]} ${where}`)) block(`an email address (${m[0]}) not on the placeholder list`, where);
        }
      }
    }
    if (PRIVATE_KEY.test(text) && !paths.every((p) => OK_KEY_FILES.has(p)) && once(`key ${where}`)) block('private key material outside the known test fixtures', where);
  }
}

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
  scanHistory();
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
