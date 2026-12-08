/**
 * WAICT witness cosignature `0x06` and its post-quantum `0xc6` hybrid profile.
 * No cross-implementation KATs exist for this format (unlike the MPT), so these
 * are round-trip + adversarial tests of our own implementation against the spec
 * text. The point of the hybrid is the both-must-verify / no-downgrade property.
 */
import { describe, it, expect } from 'vitest';
import { fromBase64, toBase64 } from '@fadelink/core/waict/encoding';
import {
  waictCosignLineEd25519,
  waictCosignLineHybrid,
  waictHybridWitnessPublicKey,
  verifyWaictCosignatureEd25519,
  verifyWaictCosignatureHybrid,
} from '@fadelink/core/waict/waictCosignature';
import { ed25519 } from '@noble/curves/ed25519';

const SEED = new Uint8Array(32).fill(7);
const NAME = 'witness.example';
const TS = 1_765_200_000;
const TDOMAIN = 'log.example';
const N = 42;
const ROOT = toBase64(new Uint8Array(32).fill(0xab));

/** Rebuild a cosignature line after mutating a byte of its decoded blob. */
function mutateLine(line: string, fn: (b: Uint8Array) => Uint8Array): string {
  const m = line.match(/^— (\S+) (\S+)\n$/);
  if (!m) throw new Error('unparseable line');
  return `— ${m[1]} ${toBase64(fn(fromBase64(m[2]!)))}\n`;
}

describe('WAICT cosignature 0x06 (classical Ed25519)', () => {
  const edPub = ed25519.getPublicKey(SEED);
  const key = { name: NAME, pub: edPub };

  it('round-trips', () => {
    const line = waictCosignLineEd25519(NAME, SEED, TS, TDOMAIN, N, ROOT);
    expect(verifyWaictCosignatureEd25519(line, key, TDOMAIN, N, ROOT)).toBe(TS);
  });

  it('rejects a different root', () => {
    const line = waictCosignLineEd25519(NAME, SEED, TS, TDOMAIN, N, ROOT);
    const otherRoot = toBase64(new Uint8Array(32).fill(0xcd));
    expect(verifyWaictCosignatureEd25519(line, key, TDOMAIN, N, otherRoot)).toBeNull();
  });

  it('rejects a different tree size N', () => {
    const line = waictCosignLineEd25519(NAME, SEED, TS, TDOMAIN, N, ROOT);
    expect(verifyWaictCosignatureEd25519(line, key, TDOMAIN, N + 1, ROOT)).toBeNull();
  });
});

describe('WAICT cosignature 0xc6 (post-quantum hybrid)', () => {
  const pub = waictHybridWitnessPublicKey(SEED);
  const key = { name: NAME, pub };

  it('composite key is 1984 bytes', () => {
    expect(pub.length).toBe(1984);
  });

  it('round-trips', () => {
    const line = waictCosignLineHybrid(NAME, SEED, TS, TDOMAIN, N, ROOT);
    expect(verifyWaictCosignatureHybrid(line, key, TDOMAIN, N, ROOT)).toBe(TS);
  });

  it('rejects a tampered Ed25519 half (both must verify)', () => {
    const line = waictCosignLineHybrid(NAME, SEED, TS, TDOMAIN, N, ROOT);
    const bad = mutateLine(line, (b) => {
      b[12] ^= 0x01; // first byte of the Ed25519 signature (after keyHash[4]+time[8])
      return b;
    });
    expect(verifyWaictCosignatureHybrid(bad, key, TDOMAIN, N, ROOT)).toBeNull();
  });

  it('rejects a tampered ML-DSA half (both must verify)', () => {
    const line = waictCosignLineHybrid(NAME, SEED, TS, TDOMAIN, N, ROOT);
    const bad = mutateLine(line, (b) => {
      b[12 + 64] ^= 0x01; // first byte of the ML-DSA signature
      return b;
    });
    expect(verifyWaictCosignatureHybrid(bad, key, TDOMAIN, N, ROOT)).toBeNull();
  });

  it('rejects a stripped ML-DSA half (truncated to the Ed25519-only body)', () => {
    const line = waictCosignLineHybrid(NAME, SEED, TS, TDOMAIN, N, ROOT);
    const stripped = mutateLine(line, (b) => b.subarray(0, 4 + 8 + 64));
    expect(verifyWaictCosignatureHybrid(stripped, key, TDOMAIN, N, ROOT)).toBeNull();
  });

  it('NO-DOWNGRADE: rejects a bare 0x06 Ed25519 line under a hybrid key', () => {
    const edLine = waictCosignLineEd25519(NAME, SEED, TS, TDOMAIN, N, ROOT);
    expect(verifyWaictCosignatureHybrid(edLine, key, TDOMAIN, N, ROOT)).toBeNull();
  });

  it('rejects a different root', () => {
    const line = waictCosignLineHybrid(NAME, SEED, TS, TDOMAIN, N, ROOT);
    const otherRoot = toBase64(new Uint8Array(32).fill(0xcd));
    expect(verifyWaictCosignatureHybrid(line, key, TDOMAIN, N, otherRoot)).toBeNull();
  });
});
