/**
 * Frozen ChainHeadWithProof fixture (generated under pinned @noble 0.2.0). It carries
 * a 0xc6 hybrid cosignature built from a hand-made FIPS-204 external message, so a
 * library interface drift would break verification of this stored proof — which a
 * round-trip test cannot catch. Also the first end-to-end CHWP vector for the WG.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fromBase64, toBase64 } from '@fadelink/core/waict/encoding';
import {
  verifyChainHeadWithProof,
  type WitnessKey,
} from '@fadelink/core/waict/chainProof';
import {
  waictHybridWitnessPublicKey,
  ALG_WAICT_COSIGNATURE_V1,
  ALG_WAICT_COSIGNATURE_HYBRID,
} from '@fadelink/core/waict/waictCosignature';

const F = JSON.parse(readFileSync(new URL('./fixtures/waict-chwp.json', import.meta.url), 'utf8'));

describe('WAICT ChainHeadWithProof frozen fixture (catches @noble drift)', () => {
  it('derived hybrid witness key matches the stored one', () => {
    const seed = new Uint8Array(Buffer.from(F.hybridSeedHex, 'hex'));
    expect(toBase64(waictHybridWitnessPublicKey(seed))).toBe(F.hybridPubBase64);
  });

  it('the frozen CHWP verifies (fails if the ML-DSA interface drifts)', () => {
    const witnesses: WitnessKey[] = [
      { name: F.hybridWitnessName, pub: fromBase64(F.hybridPubBase64), alg: ALG_WAICT_COSIGNATURE_HYBRID },
      { name: F.edWitnessName, pub: fromBase64(F.edPubBase64), alg: ALG_WAICT_COSIGNATURE_V1 },
    ];
    const r = verifyChainHeadWithProof(fromBase64(F.chwpBase64), {
      domain: F.domain,
      expectedResourceHash: fromBase64(F.expectedResourceHashBase64),
      trustedTdomains: [F.tdomain],
      witnesses,
      minWitnesses: 2,
      now: F.cosignTimestamp + 60,
      maxCosignatureAgeSeconds: 604800,
    });
    expect(r.status).toBe('ok');
    if (r.status === 'ok') expect(r.treeSize).toBe(F.treeSize);
  });
});
