/**
 * Frozen verify-only fixture for the WAICT `0x06` / `0xc6` cosignatures, generated
 * once under the pinned @noble/post-quantum 0.2.0 (see the fixture's `note`). Like
 * the `0xc0` hybrid note, the `0xc6` hybrid uses a hand-built FIPS-204 external
 * message, so a library that later changes the ML-DSA context interface would still
 * pass round-trip tests (both sign and verify double-wrap) — only a FROZEN line
 * catches the drift, because the stored 0.2.0 line fails to verify under the new path.
 * This also gives the WG the first test vector for the cosignature format.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { ed25519 } from '@noble/curves/ed25519';
import { fromBase64, toBase64 } from '@fadelink/core/waict/encoding';
import {
  waictHybridWitnessPublicKey,
  waictCosignLineEd25519,
  verifyWaictCosignatureEd25519,
  verifyWaictCosignatureHybrid,
} from '@fadelink/core/waict/waictCosignature';

const F = JSON.parse(
  readFileSync(new URL('./fixtures/waict-cosignature.json', import.meta.url), 'utf8'),
);
const seed = new Uint8Array(Buffer.from(F.seedHex, 'hex'));

describe('WAICT cosignature frozen fixture (catches @noble drift)', () => {
  it('derived Ed25519 key matches the stored one (keygen drift)', () => {
    expect(toBase64(ed25519.getPublicKey(seed))).toBe(F.ed25519PubBase64);
  });

  it('derived hybrid composite key matches the stored one (ML-DSA keygen drift)', () => {
    expect(toBase64(waictHybridWitnessPublicKey(seed))).toBe(F.hybridPubBase64);
  });

  it('the frozen 0x06 line verifies', () => {
    const key = { name: F.name, pub: fromBase64(F.ed25519PubBase64) };
    expect(verifyWaictCosignatureEd25519(F.ed25519Line, key, F.tdomain, F.treeSize, F.rootBase64)).toBe(
      F.timestamp,
    );
  });

  it('the frozen 0xc6 hybrid line verifies (fails if the ML-DSA interface drifts)', () => {
    const key = { name: F.name, pub: fromBase64(F.hybridPubBase64) };
    expect(verifyWaictCosignatureHybrid(F.hybridLine, key, F.tdomain, F.treeSize, F.rootBase64)).toBe(
      F.timestamp,
    );
  });

  it('the 0x06 line re-signs byte-identically (Ed25519 is deterministic)', () => {
    expect(waictCosignLineEd25519(F.name, seed, F.timestamp, F.tdomain, F.treeSize, F.rootBase64)).toBe(
      F.ed25519Line,
    );
  });
});
