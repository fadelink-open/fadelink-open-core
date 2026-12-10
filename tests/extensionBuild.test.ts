/**
 * The extension's release build: none of the test build's switches is in it (build.mjs puts
 * src/testHooks.release.ts in place of src/testHooks.ts), in either browser's build; the
 * test build still has them, so the check below can tell the two apart. And neither build
 * passes a site's speculation rules on (src/chromium.ts, PRELOADING). The build empties
 * --out first only when it holds nothing but what a build writes.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

const ROOT = resolve(import.meta.dirname, '..');
const out = mkdtempSync(join(tmpdir(), 'flv-build-'));
afterAll(() => rmSync(out, { recursive: true, force: true }));

const TEST_CODE = /__testFailLoad|storageSwitch|test:failLoad|readIdleMs|readChunkBytes|heldBytes|startPurgeDelayMs|holdSwitch|test:holdReload/g;
function background(target: 'firefox' | 'chromium', test: boolean): string {
  const dir = join(out, `${target}${test ? '-test' : ''}`);
  const args = [join(ROOT, 'extensions/fadelink-verify/build.mjs'), '--out', dir, '--target', target];
  if (test) args.push('--test', JSON.stringify({ readIdleMs: 4000, readTotalMs: 10000, storageSwitch: true }));
  const r = spawnSync(process.execPath, args, { cwd: ROOT, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`build failed: ${r.stderr}`);
  return readFileSync(join(dir, 'background.js'), 'utf8');
}

describe('extension build', () => {
  for (const target of ['firefox', 'chromium'] as const) {
    it(`${target}: the release build has none of the test switches; the test build has them`, () => {
      expect(background(target, false).match(TEST_CODE)).toBeNull();
      expect(background(target, true).match(TEST_CODE)?.length ?? 0).toBeGreaterThan(0);
    });
  }
  it('chromium: the Speculation-Rules header is among those taken off what an enrolled site sends', () => {
    expect(background('chromium', false)).toMatch(/content-length\|content-encoding\|transfer-encoding\|speculation-rules/);
  });
  it('--out: a folder the build did not make is left as it is; an earlier build is built again', () => {
    const run = (dir: string) => spawnSync(process.execPath, [join(ROOT, 'extensions/fadelink-verify/build.mjs'), '--out', dir], { cwd: ROOT, encoding: 'utf8' });
    const foreign = join(out, 'foreign');
    mkdirSync(foreign);
    writeFileSync(join(foreign, 'keep.txt'), 'mine');
    const r = run(foreign);
    expect(r.status).not.toBe(0);
    expect(r.stderr).toMatch(/holds files a build does not write \(keep\.txt\): not emptying it/);
    expect(readFileSync(join(foreign, 'keep.txt'), 'utf8')).toBe('mine');
    // a folder that looks built but holds anything else (sources, a file of someone's) is not one either
    const looksBuilt = join(out, 'looks-built');
    mkdirSync(looksBuilt);
    for (const f of ['manifest.json', 'background.js', 'popup.js']) writeFileSync(join(looksBuilt, f), '');
    writeFileSync(join(looksBuilt, 'keep.txt'), 'mine');
    expect(run(looksBuilt).status).not.toBe(0);
    expect(existsSync(join(looksBuilt, 'keep.txt'))).toBe(true);
    // a folder named like a file the build writes is not one
    const dirNamed = join(out, 'dir-named');
    mkdirSync(join(dirNamed, 'background.js'), { recursive: true });
    writeFileSync(join(dirNamed, 'background.js', 'keep.txt'), 'mine');
    expect(run(dirNamed).status).not.toBe(0);
    expect(existsSync(join(dirNamed, 'background.js', 'keep.txt'))).toBe(true);
    // a source map is not a file the build writes (it writes none)
    const mapOnly = join(out, 'map-only');
    mkdirSync(mapOnly);
    writeFileSync(join(mapOnly, 'background.js.map'), 'mine');
    expect(run(mapOnly).status).not.toBe(0);
    expect(readFileSync(join(mapOnly, 'background.js.map'), 'utf8')).toBe('mine');
    const earlier = join(out, 'earlier');
    expect(run(earlier).status).toBe(0);
    expect(run(earlier).status).toBe(0); // an earlier build: built again
    expect(existsSync(join(earlier, 'background.js'))).toBe(true);
  });
});
