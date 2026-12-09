/**
 * Entry-bundle and frontier conformance vectors (vectors/tiles/vectors.json, SPEC §9
 * item 4, §10b): the reference AND the independent verifier (scripts/independent-
 * verifier.mjs — imports no core code) must reproduce every one; the generator must
 * reproduce the committed file. `tile_index` 1234067 → x001/x234/067 is C2SP tlog-tiles'
 * own example, so at least that value is not ours.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import * as ref from '@fadelink/core/waict';
import * as iv from '../scripts/independent-verifier.mjs';

const V = JSON.parse(readFileSync(new URL('../vectors/tiles/vectors.json', import.meta.url), 'utf8'));
const fromB64 = (s: string) => new Uint8Array(Buffer.from(s, 'base64'));
const entry = (i: number) => new TextEncoder().encode(`{"entry":${i}}`);
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');

describe('entry bundles and frontier: reference and independent verifier both match the vectors', () => {
  it('tile index paths (incl. the tlog-tiles example)', () => {
    expect(V.tile_index.find((t: { index: number }) => t.index === 1234067).path).toBe('x001/x234/067');
    for (const t of V.tile_index) {
      expect(ref.tileIndexPath(t.index), `ref ${t.index}`).toBe(t.path);
      expect(iv.tileIndexPath(t.index), `iv ${t.index}`).toBe(t.path);
    }
    for (const b of V.bundle_path) {
      expect(ref.entryBundlePath(b.index, b.width)).toBe(b.path);
      expect(iv.entryBundlePath(b.index, b.width)).toBe(b.path);
    }
  });

  it('which bundles hold [from, size)', () => {
    for (const c of V.bundles_for) {
      expect(ref.bundlesFor(c.from, c.size).map((b) => b.path), `ref ${c.from}..${c.size}`).toEqual(c.paths);
      expect(iv.bundlesFor(c.from, c.size), `iv ${c.from}..${c.size}`).toEqual(c.paths);
    }
  });

  it('bundle bytes, and the malformed ones both refuse', () => {
    for (const c of V.bundle) {
      const entries = c.entries_utf8.map((s: string) => new TextEncoder().encode(s));
      expect(b64(ref.encodeEntryBundle(entries))).toBe(c.bundle_b64);
      expect(ref.parseEntryBundle(fromB64(c.bundle_b64), entries.length)).toEqual(entries);
      expect(iv.parseEntryBundle(fromB64(c.bundle_b64), entries.length)).toEqual(entries);
    }
    for (const c of V.bundle_reject) {
      expect(() => ref.parseEntryBundle(fromB64(c.bundle_b64), c.count), `ref: ${c.why}`).toThrow();
      expect(() => iv.parseEntryBundle(fromB64(c.bundle_b64), c.count), `iv: ${c.why}`).toThrow();
    }
  });

  it('the frontier and its root, at every listed size', () => {
    for (const c of V.frontier) {
      const hashes = Array.from({ length: c.size }, (_, i) => ref.leafHash(entry(i)));
      expect(ref.frontierOf(hashes).map(ref.toBase64), `ref ${c.size}`).toEqual(c.frontier_b64);
      const ivHashes = Array.from({ length: c.size }, (_, i) => iv.leafHash(entry(i)));
      expect(iv.frontierOf(ivHashes).map(b64), `iv ${c.size}`).toEqual(c.frontier_b64);
      expect(b64(iv.frontierRoot(c.frontier_b64.map(fromB64))), `iv root ${c.size}`).toBe(c.root_b64);
      expect(b64(iv.rootHash(hashes)), `RFC 6962 root ${c.size}`).toBe(c.root_b64);
    }
  });

  it('the generator reproduces the committed file', () => {
    const r = spawnSync('node', ['--import', 'tsx', join(__dirname, '..', 'scripts', 'gen-tile-vectors.ts'), '--check'], { encoding: 'utf8' });
    expect(r.status, r.stderr).toBe(0);
  });
});
