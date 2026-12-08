/**
 * Seeded mutation fuzzing of the verifiers (reliability / robustness): a mutated or
 * random input must never verify as true/ok, and the parsers/verifiers must only ever
 * raise their own domain errors — never a raw TypeError / RangeError that escapes.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fromBase64 } from '@fadelink/core/waict/encoding';
import { verifyInclusion, MptMalformedError } from '@fadelink/core/waict/mpt';
import { parseChainHeadWithProof, verifyChainHeadWithProof, ChwpMalformedError, type WitnessKey } from '@fadelink/core/waict/chainProof';
import { ALG_WAICT_COSIGNATURE_V1, ALG_WAICT_COSIGNATURE_HYBRID } from '@fadelink/core/waict/waictCosignature';

const SEED = 0x1234abcd;
function mulberry32(a: number): () => number {
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rng = mulberry32(SEED);
const rint = (n: number) => Math.floor(rng() * n);
const randBytes = (n: number) => Uint8Array.from({ length: n }, () => rint(256));

const F = JSON.parse(readFileSync(new URL('./fixtures/waict-chwp.json', import.meta.url), 'utf8'));
const validChwp = fromBase64(F.chwpBase64);
const witnesses: WitnessKey[] = [
  { name: F.hybridWitnessName, pub: fromBase64(F.hybridPubBase64), alg: ALG_WAICT_COSIGNATURE_HYBRID },
  { name: F.edWitnessName, pub: fromBase64(F.edPubBase64), alg: ALG_WAICT_COSIGNATURE_V1 },
];
const policy = {
  domain: F.domain,
  expectedResourceHash: fromBase64(F.expectedResourceHashBase64),
  trustedTdomains: [F.tdomain],
  witnesses,
  minWitnesses: 2,
  now: F.cosignTimestamp + 60,
  maxCosignatureAgeSeconds: 604800,
};

describe(`verifier fuzzing (seed ${SEED.toString(16)})`, () => {
  it('the frozen CHWP verifies, but any bit-flip is rejected (never ok/tombstone)', () => {
    expect(verifyChainHeadWithProof(validChwp, policy).status).toBe('ok');
    for (let i = 0; i < 400; i++) {
      const m = validChwp.slice();
      const flips = 1 + rint(3);
      for (let f = 0; f < flips; f++) m[rint(m.length)] ^= 1 << rint(8);
      const r = verifyChainHeadWithProof(m, policy); // must not throw
      expect(r.status).toBe('rejected');
    }
  });

  it('random bytes never verify and never throw past the verifier', () => {
    for (let i = 0; i < 400; i++) {
      const r = verifyChainHeadWithProof(randBytes(rint(300)), policy);
      expect(r.status).toBe('rejected');
    }
  });

  it('parseChainHeadWithProof only ever throws ChwpMalformedError on junk', () => {
    for (let i = 0; i < 500; i++) {
      try {
        parseChainHeadWithProof(randBytes(rint(400)));
      } catch (e) {
        expect(e).toBeInstanceOf(ChwpMalformedError);
      }
    }
  });

  it('verifyInclusion never returns true on junk, only false or MptMalformedError', () => {
    for (let i = 0; i < 500; i++) {
      const root = randBytes(rint(2) ? 32 : rint(40));
      const key = randBytes(rint(2) ? 32 : rint(40));
      const value = randBytes(32);
      const proof = randBytes(rint(120));
      try {
        expect(verifyInclusion(root, key, value, proof)).toBe(false);
      } catch (e) {
        expect(e).toBeInstanceOf(MptMalformedError);
      }
    }
  });
});
