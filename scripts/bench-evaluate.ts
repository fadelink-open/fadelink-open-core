#!/usr/bin/env -S node --import tsx
/**
 * How verification cost grows with the log (audit finding 4).
 *
 *   node --import tsx scripts/bench-evaluate.ts [sizes…]   (default: 1000 10000 100000)
 *
 * Builds a log of N release leaves spread over many origins (the site under test logs
 * near the end), signs a checkpoint and one witness cosignature, then reports what one
 * page check costs today: the size of the `entries` array the verifier downloads, and the
 * time `evaluate()` takes — first visit (no anchor) and a returning visit (anchor at N-1,
 * which also recomputes the prefix root). Every check is O(N) in network, memory and CPU.
 */
import {
  ALG_COSIGNATURE_V1,
  addCosignatures,
  buildManifest,
  cosignLine,
  evaluate,
  formatCheckpoint,
  formatVerifierKey,
  hashB64u,
  leafHashOf,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  signerFromSeed,
  signNote,
  utf8ToBytes,
  type Trust,
} from '../packages/core/src/waict/index';

const sizes = process.argv.slice(2).map(Number).filter((n) => n > 0);
const SIZES = sizes.length ? sizes : [1000, 10_000, 100_000];
const LOG = 'log.bench.example/releases';
const SITE = 'https://site.bench.example';
const NOW = 1_795_000_000;
const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(1));
const witness = signerFromSeed('witness.bench.example', new Uint8Array(32).fill(2), ALG_COSIGNATURE_V1);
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

console.log('entries   | entries JSON | evaluate (first visit) | evaluate (returning, anchor N-1)');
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
  console.log(`${String(n).padStart(8)}  | ${mib.padStart(8)} MiB | ${first.toFixed(0).padStart(10)} ms           | ${again.toFixed(0).padStart(10)} ms`);
}
