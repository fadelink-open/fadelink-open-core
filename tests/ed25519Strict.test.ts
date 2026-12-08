/**
 * Strict Ed25519 verification (`zip215:false`) — the property the hybrid `0xc0`/`0xc6`
 * security rests on. Checked against a vendored Wycheproof subset (CC-/Apache-2.0; see
 * vectors/wycheproof-ed25519-strict/PROVENANCE.md): all 8 SmallOrderPublicKey forgeries
 * and every invalid case MUST be rejected, valid signatures MUST verify. Plus a
 * constructive non-canonical-S malleability check. `note.ts` cites this file.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { ed25519 } from '@noble/curves/ed25519';
import { verifyEd25519 } from '@fadelink/core/waict/note';

function hex(s: string): Uint8Array {
  return Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
}

const V = JSON.parse(
  readFileSync(new URL('../vectors/wycheproof-ed25519-strict/vectors.json', import.meta.url), 'utf8'),
);

describe('strict Ed25519 (zip215:false) — Wycheproof subset', () => {
  it('covers all 8 SmallOrderPublicKey cases', () => {
    const small = V.vectors.filter((v: any) => (v.flags ?? []).includes('SmallOrderPublicKey'));
    expect(small.length).toBe(8);
  });

  it.each(V.vectors.map((v: any) => [`tc${v.tcId} ${v.result} [${(v.flags ?? []).join(',')}]`, v] as const))(
    '%s',
    (_label, v: any) => {
      let ok = false;
      try {
        ok = verifyEd25519(hex(v.pk), hex(v.msg), hex(v.sig));
      } catch {
        ok = false;
      }
      expect(ok).toBe(!v.expectReject);
    },
  );
});

describe('strict Ed25519 — constructive non-canonical S is rejected', () => {
  const L = 2n ** 252n + 27742317777372353535851937790883648493n;
  const seed = new Uint8Array(32).fill(5);
  const pub = ed25519.getPublicKey(seed);
  const msg = new TextEncoder().encode('fadelink-strict-ed25519');
  const sig = ed25519.sign(msg, seed);

  it('accepts the canonical signature', () => {
    expect(verifyEd25519(pub, msg, sig)).toBe(true);
  });

  it('rejects the same signature with S replaced by S + L (non-canonical)', () => {
    let S = 0n;
    for (let i = 0; i < 32; i++) S += BigInt(sig[32 + i]!) << BigInt(8 * i);
    const Sp = S + L; // S + L < 2^253, fits in 32 bytes
    const bad = sig.slice();
    for (let i = 0; i < 32; i++) bad[32 + i] = Number((Sp >> BigInt(8 * i)) & 0xffn);
    expect(verifyEd25519(pub, msg, bad)).toBe(false);
  });
});
