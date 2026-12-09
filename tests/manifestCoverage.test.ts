/**
 * MANIFEST.json must list EVERY source / test / vector file under the covered
 * directories — not just the ones it happens to already name. `check-sync.mjs`
 * only verifies listed files, so without this assertion a new file could ship
 * unprotected and "records every file" would quietly become false.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, relative, sep } from 'node:path';

const root = fileURLToPath(new URL('..', import.meta.url));
const COVERED = ['packages', 'tests', 'scripts', 'extensions', 'vectors', 'site'];
const SKIP = new Set(['node_modules', 'dist', '.git']);

function walk(dir: string, acc: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(entry.name)) continue;
    const p = join(dir, entry.name);
    if (entry.isDirectory()) walk(p, acc);
    else if (entry.isFile()) acc.push(relative(root, p).split(sep).join('/'));
  }
}

const manifest = JSON.parse(readFileSync(join(root, 'MANIFEST.json'), 'utf8'));
const listed = new Set<string>(manifest.files.map((f: { path: string }) => f.path));
const onDisk: string[] = [];
for (const d of COVERED) walk(join(root, d), onDisk);

describe('MANIFEST.json coverage', () => {
  it('lists every file under the covered directories', () => {
    const missing = onDisk.filter((p) => !listed.has(p)).sort();
    expect(missing).toEqual([]);
  });

  it('lists no covered-directory file that is absent from disk', () => {
    const onDiskSet = new Set(onDisk);
    const stale = (manifest.files as Array<{ path: string }>)
      .map((f) => f.path)
      .filter((p) => COVERED.some((d) => p.startsWith(d + '/')) && !onDiskSet.has(p))
      .sort();
    expect(stale).toEqual([]);
  });
});
