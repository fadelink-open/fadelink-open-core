/**
 * Randomized property test for the MPT (seeded, reproducible): over many random
 * key/value sets, every leaf must prove and verify, and a single-bit tamper of the
 * proof — or of the value — must ALWAYS be rejected (false or a Malformed throw).
 * Reliability evidence beyond the fixed KATs.
 */
import { describe, it, expect } from 'vitest';
import { mptRoot, proveInclusion, verifyInclusion, MptMalformedError, type MptLeaf } from '@fadelink/core/waict/mpt';

const SEED = 0x9e3779b9; // recorded; change only deliberately

function mulberry32(a: number): () => number {
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomLeaves(rng: () => number, n: number): MptLeaf[] {
  const seen = new Set<string>();
  const leaves: MptLeaf[] = [];
  while (leaves.length < n) {
    const key = Uint8Array.from({ length: 32 }, () => Math.floor(rng() * 256));
    const hex = Buffer.from(key).toString('hex');
    if (seen.has(hex)) continue; // keep keys distinct
    seen.add(hex);
    leaves.push({ key, value: Uint8Array.from({ length: 32 }, () => Math.floor(rng() * 256)) });
  }
  return leaves;
}

function verifiesFalseOrThrows(root: Uint8Array, key: Uint8Array, value: Uint8Array, proof: Uint8Array): boolean {
  try {
    return verifyInclusion(root, key, value, proof) === false;
  } catch (e) {
    return e instanceof MptMalformedError;
  }
}

describe(`MPT property test (seed ${SEED.toString(16)})`, () => {
  it('every leaf proves and verifies; tampering always rejects', () => {
    const rng = mulberry32(SEED);
    for (const n of [1, 2, 3, 5, 8, 13, 32, 64]) {
      const leaves = randomLeaves(rng, n);
      const root = mptRoot(leaves);
      for (let i = 0; i < leaves.length; i++) {
        const { key, value } = leaves[i]!;
        const proof = proveInclusion(leaves, i);
        // positive
        expect(verifyInclusion(root, key, value, proof)).toBe(true);
        // tamper the proof: flip a bit at a pseudo-random position
        const pos = Math.floor(rng() * proof.length);
        const badProof = proof.slice();
        badProof[pos] ^= 1 << Math.floor(rng() * 8);
        expect(verifiesFalseOrThrows(root, key, value, badProof)).toBe(true);
        // tamper the value
        const badValue = value.slice();
        badValue[Math.floor(rng() * 32)] ^= 1 << Math.floor(rng() * 8);
        expect(verifiesFalseOrThrows(root, key, badValue, proof)).toBe(true);
      }
    }
  });
});
