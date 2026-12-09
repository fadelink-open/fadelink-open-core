#!/usr/bin/env -S node --import tsx
/**
 * How verification cost grows with the log (audit finding 4).
 *
 *   node --import tsx scripts/bench-evaluate.ts [sizes…]   (default: 1000 10000 100000)
 *
 * Builds a log of N release leaves spread over many origins (the site under test logs
 * near the end), signs a checkpoint and one witness cosignature, then reports what one
 * page check costs: the size of the `entries` array a verifier downloads on first contact
 * (and gzipped, as it would cross the network) and the time `evaluate()` takes — first visit (no anchor) and a returning visit with only
 * a `{size, root}` anchor at N-1 (v0.14 and earlier: every check O(N)) — and, since v0.15,
 * a returning visit with a remembered VIEW 10 leaves behind (SPEC §10b): the entry-bundle
 * bytes it downloads instead, and the time `evaluateIncremental()` takes.
 */
import { gzipSync } from 'node:zlib';
import {
  ALG_COSIGNATURE_MLDSA44,
  addCosignatures,
  buildManifest,
  cosignLine,
  bundlesFor,
  encodeEntryBundle,
  evaluate,
  evaluateIncremental,
  formatCheckpoint,
  frontierOf,
  formatVerifierKey,
  hashB64u,
  leafHashOf,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  signerFromSeed,
  signNote,
  toBase64,
  utf8ToBytes,
  type LogView,
  type Trust,
} from '../packages/core/src/waict/index';

const sizes = process.argv.slice(2).map(Number).filter((n) => n > 0);
const SIZES = sizes.length ? sizes : [1000, 10_000, 100_000];
const LOG = 'log.bench.example/releases';
const SITE = 'https://site.bench.example';
const NOW = 1_795_000_000;
const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(1));
const witness = signerFromSeed('witness.bench.example', new Uint8Array(32).fill(2), ALG_COSIGNATURE_MLDSA44); // v0.18 default
const manifest = serializeManifest(buildManifest({ files: [['/app.js', utf8ToBytes('console.log(1)')]] }));
const trust: Trust = {
  origin: SITE,
  logs: [parseVerifierKey(formatVerifierKey(logKey))],
  witnesses: [parseVerifierKey(formatVerifierKey(witness))],
  minWitnesses: 1,
  maxCosignatureAgeSeconds: 7 * 86400,
};

function leafFor(i: number, n: number): string {
  const ours = i === n - 1; // the site under test is the newest release
  return serializeLeaf({
    v: 1,
    kind: 'release',
    origin: ours ? SITE : `https://site${i % 5000}.bench.example`,
    release: `v${i}`,
    buildId: hashB64u(utf8ToBytes(`b${i}`)),
    commit: (i % 16).toString(16).repeat(40),
    manifest: ours ? hashB64u(utf8ToBytes(manifest)) : hashB64u(utf8ToBytes(`m${i}`)),
    time: NOW - n + i,
  });
}

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
function time(f: () => void, runs = 5): number {
  const t: number[] = [];
  for (let r = 0; r < runs; r++) {
    const t0 = performance.now();
    f();
    t.push(performance.now() - t0);
  }
  return median(t);
}

const NEW = 10; // leaves appended since a returning visitor's last check
console.log(`entries   | entries JSON (gzip) | first visit | returning, anchor only | returning with a view, ${NEW} new: bundles read, time`);
for (const n of SIZES) {
  const entries = Array.from({ length: n }, (_, i) => leafFor(i, n));
  const body = formatCheckpoint({ origin: LOG, size: n, root: rootHash(entries.map(leafHashOf)) });
  const checkpoint = addCosignatures(signNote(body, [logKey]), [cosignLine(witness, body, NOW - 60)]);
  const prev = entries.slice(0, n - 1);
  const last = { size: n - 1, root: Buffer.from(rootHash(prev.map(leafHashOf))).toString('base64') };
  const ev = { manifest, checkpoint, entries };
  const ok = evaluate(trust, ev, null, NOW);
  if (!ok.ok) throw new Error(`bench setup did not verify: ${ok.reason} ${ok.detail}`);
  const jsonBytes = Buffer.byteLength(JSON.stringify(entries));
  const first = time(() => evaluate(trust, ev, null, NOW));
  const again = time(() => evaluate(trust, ev, last, NOW));
  const mib = (jsonBytes / 1024 / 1024).toFixed(1);
  const gz = (gzipSync(JSON.stringify(entries)).length / 1024 / 1024).toFixed(1);
  // A returning visitor that remembers the view of the tree NEW leaves ago (none of them its site's).
  const prefix = entries.slice(0, n - NEW).map(leafHashOf);
  const view: LogView = { size: n - NEW, root: toBase64(rootHash(prefix)), origin: SITE, frontier: frontierOf(prefix).map(toBase64), siteLeaves: [] };
  const bundles = bundlesFor(n - NEW, n).map((r) => encodeEntryBundle(entries.slice(r.index * 256, r.index * 256 + (r.width ?? 256)).map(utf8ToBytes)));
  const incEv = { manifest, checkpoint, bundles };
  const incOk = evaluateIncremental(trust, incEv, view, NOW);
  if (!incOk.ok) throw new Error(`bench incremental did not verify: ${incOk.reason} ${incOk.detail}`);
  const inc = time(() => evaluateIncremental(trust, incEv, view, NOW));
  const kib = (bundles.reduce((a, b) => a + b.length, 0) / 1024).toFixed(0);
  console.log(`${String(n).padStart(8)}  | ${mib.padStart(6)} MiB (${gz} MiB) | ${first.toFixed(0).padStart(8)} ms | ${again.toFixed(0).padStart(18)} ms | ${kib.padStart(6)} KiB in ${bundles.length} bundle(s), ${inc.toFixed(0)} ms`);
}
