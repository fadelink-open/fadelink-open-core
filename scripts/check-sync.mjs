#!/usr/bin/env node
/**
 * Release-file integrity check.
 *
 * MANIFEST.json records the SHA-256 of every source, test and extension file in
 * this project. This script re-computes each hash and compares it, so a published
 * copy (a clone or a downloaded tarball) can be checked for tampering against the
 * manifest.
 *
 * Exit 0 = every file matches. Exit 1 = drift (prints every offending file).
 */
import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const manifest = JSON.parse(readFileSync(join(root, 'MANIFEST.json'), 'utf8'));

const drift = [];
for (const entry of manifest.files) {
  const p = join(root, entry.path);
  if (!existsSync(p)) drift.push(`${entry.path} (missing)`);
  else if (sha(p) !== entry.sha256) drift.push(`${entry.path} (hash changed)`);
}

if (drift.length === 0) {
  console.log(`check-sync OK: ${manifest.files.length} files match MANIFEST.json`);
  process.exit(0);
}
console.error(`INTEGRITY DRIFT (${drift.length}): files no longer match MANIFEST.json:`);
for (const d of drift) console.error('  - ' + d);
process.exit(1);
