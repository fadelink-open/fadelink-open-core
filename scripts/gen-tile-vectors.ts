#!/usr/bin/env -S node --import tsx
/**
 * Deterministic conformance vectors for entry bundles and the Merkle frontier
 * (SPEC §9 item 4, §10b) → vectors/tiles/vectors.json. No keys, no randomness: re-running
 * it must reproduce the committed file byte for byte (tests/tileVectors.test.ts checks).
 *
 *   node --import tsx scripts/gen-tile-vectors.ts [--check]
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  bundlesFor,
  encodeEntryBundle,
  entryBundlePath,
  frontierOf,
  frontierRoot,
  leafHash,
  tileIndexPath,
  toBase64,
  utf8ToBytes,
} from '../packages/core/src/waict/index';

const entry = (i: number) => utf8ToBytes(`{"entry":${i}}`);
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');

const vectors = {
  meta: {
    spec: 'SPEC.md §9 item 4 (entry bundles, C2SP tlog-tiles layout) and §10b (frontier)',
    note: 'Deterministic: entry i is the UTF-8 of {"entry":i}. Leaf hash = SHA-256(0x00 || entry). tile_index 1234067 is the C2SP tlog-tiles example.',
    generator: 'scripts/gen-tile-vectors.ts',
  },
  tile_index: [0, 7, 999, 1000, 1001, 999999, 1000000, 1234067].map((n) => ({ index: n, path: tileIndexPath(n) })),
  bundle_path: [
    { index: 0, path: entryBundlePath(0) },
    { index: 0, width: 1, path: entryBundlePath(0, 1) },
    { index: 1000, width: 255, path: entryBundlePath(1000, 255) },
  ],
  bundles_for: [
    [0, 0], [0, 3], [0, 256], [5, 5], [255, 257], [256, 512], [300, 600], [10, 1000],
  ].map(([from, size]) => ({ from, size, paths: bundlesFor(from!, size!).map((b) => b.path) })),
  bundle: [1, 3, 256].map((n) => {
    const es = Array.from({ length: n }, (_, i) => entry(i));
    return { entries_utf8: es.map((e) => Buffer.from(e).toString('utf8')), bundle_b64: b64(encodeEntryBundle(es)) };
  }),
  bundle_reject: (() => {
    const two = encodeEntryBundle([entry(0), entry(1)]);
    return [
      { why: 'fewer entries than the count', count: 3, bundle_b64: b64(two) },
      { why: 'bytes after the counted entries', count: 1, bundle_b64: b64(two) },
      { why: 'an entry runs past the end', count: 2, bundle_b64: b64(two.slice(0, -1)) },
      { why: 'a dangling length byte', count: 2, bundle_b64: b64(new Uint8Array([...two, 0])) },
    ];
  })(),
  frontier: [0, 1, 2, 3, 4, 5, 7, 8, 255, 256, 257, 1000].map((size) => {
    const f = frontierOf(Array.from({ length: size }, (_, i) => leafHash(entry(i))));
    return { size, frontier_b64: f.map(toBase64), root_b64: toBase64(frontierRoot(f)) };
  }),
};

const out = join(import.meta.dirname, '..', 'vectors', 'tiles', 'vectors.json');
const text = `${JSON.stringify(vectors, null, 1)}\n`;
if (process.argv.includes('--check')) {
  if (readFileSync(out, 'utf8') !== text) {
    console.error('✗ vectors/tiles/vectors.json differs from what the generator produces');
    process.exit(1);
  }
  console.log('✓ vectors/tiles/vectors.json reproduces');
} else {
  writeFileSync(out, text);
  console.log(`wrote ${out}`);
}
