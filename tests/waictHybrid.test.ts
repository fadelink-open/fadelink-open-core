/**
 * Hybrid Ed25519 + ML-DSA-65 composite note signatures (algorithm 0xc0).
 *
 * The property that matters: a composite signature is valid ONLY if BOTH halves
 * verify, and a verifier pinning a composite key is NEVER satisfied by a bare
 * Ed25519 (0x01) line. That is what keeps the transparency log forgery-proof once
 * Ed25519 falls to a quantum computer. The ML-DSA half uses the FIPS 204 external
 * interface (a FadeLink context), so a conforming ML-DSA verifier accepts it.
 */
import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import {
  ALG_ED25519,
  ALG_HYBRID_ED25519_MLDSA65,
  HYBRID_PUB_LEN,
  HYBRID_SIG_LEN,
  formatPrivateKey,
  formatVerifierKey,
  hybridPublicKey,
  hybridSignatureHalves,
  hybridSignerFromSeed,
  parseNote,
  parsePrivateKey,
  parseVerifierKey,
  signNote,
  signerFromSeed,
  verifiedSigners,
  verifyHybrid,
} from '@fadelink/core/waict/note';

const seed = () => new Uint8Array(randomBytes(32));
const TEXT = 'fadelink transparency checkpoint\n17\nq1p4...\n';
const enc = (s: string) => new TextEncoder().encode(s);

describe('hybrid composite note signatures (0xc0)', () => {
  it('signs and verifies a round-trip; the key is ed25519(32) || ml-dsa-65(1952)', () => {
    const s = hybridSignerFromSeed('fadelink-log', seed());
    expect(s.alg).toBe(ALG_HYBRID_ED25519_MLDSA65);
    expect(s.pub.length).toBe(HYBRID_PUB_LEN);
    const note = signNote(TEXT, [s]);
    const [ok] = verifiedSigners(note, [s]);
    expect(ok?.name).toBe('fadelink-log');
  });

  it('the signature body is ed(64) || ml-dsa(3309)', () => {
    const s = hybridSignerFromSeed('fadelink-log', seed());
    const { signatures } = parseNote(signNote(TEXT, [s]));
    expect(signatures[0]!.body.length).toBe(HYBRID_SIG_LEN);
  });

  it('a composite key derives deterministically from its master seed', () => {
    const sd = seed();
    expect(hybridPublicKey(sd)).toEqual(hybridSignerFromSeed('x', sd).pub);
  });

  it('REJECTS a note whose ML-DSA half is corrupted (both halves must verify)', () => {
    const s = hybridSignerFromSeed('fadelink-log', seed());
    const { text, signatures } = parseNote(signNote(TEXT, [s]));
    const body = Uint8Array.from(signatures[0]!.body);
    const last = body.length - 1;
    body[last] = ((body[last] ?? 0) ^ 0xff) & 0xff;
    expect(verifyHybrid(s.pub, enc(text), body)).toBe(false);
  });

  it('hybridSignatureHalves (diagnostic) names the half that fails, and agrees with verifyHybrid', () => {
    const s = hybridSignerFromSeed('fadelink-log', seed());
    const { text, signatures } = parseNote(signNote(TEXT, [s]));
    const good = signatures[0]!.body;
    const flip = (i: number) => { const b = Uint8Array.from(good); b[i] = (b[i]! ^ 0x01) & 0xff; return b; };
    const cases: [Uint8Array, { ed25519: boolean; mlDsa65: boolean }][] = [
      [good, { ed25519: true, mlDsa65: true }],
      [flip(0), { ed25519: false, mlDsa65: true }],
      [flip(good.length - 1), { ed25519: true, mlDsa65: false }],
      [good.slice(0, 64), { ed25519: false, mlDsa65: false }],
    ];
    for (const [body, want] of cases) {
      const got = hybridSignatureHalves(s.pub, enc(text), body);
      expect(got).toEqual(want);
      expect(verifyHybrid(s.pub, enc(text), body)).toBe(got.ed25519 && got.mlDsa65);
    }
  });

  it('REJECTS a note whose Ed25519 half is corrupted', () => {
    const s = hybridSignerFromSeed('fadelink-log', seed());
    const { text, signatures } = parseNote(signNote(TEXT, [s]));
    const body = Uint8Array.from(signatures[0]!.body);
    body[0] = ((body[0] ?? 0) ^ 0xff) & 0xff;
    expect(verifyHybrid(s.pub, enc(text), body)).toBe(false);
  });

  it('REJECTS a stripped/truncated signature (ML-DSA half removed)', () => {
    const s = hybridSignerFromSeed('fadelink-log', seed());
    const { text, signatures } = parseNote(signNote(TEXT, [s]));
    expect(verifyHybrid(s.pub, enc(text), signatures[0]!.body.slice(0, 64))).toBe(false);
  });

  it('REJECTS a wrong key', () => {
    const note = signNote(TEXT, [hybridSignerFromSeed('fadelink-log', seed())]);
    expect(verifiedSigners(note, [hybridSignerFromSeed('fadelink-log', seed())])).toHaveLength(0);
  });

  it('NO FALLBACK: a composite verifier is not satisfied by a bare Ed25519 (0x01) line', () => {
    const hybrid = hybridSignerFromSeed('fadelink-log', seed());
    const edOnly = signerFromSeed('fadelink-log', seed(), ALG_ED25519);
    expect(verifiedSigners(signNote(TEXT, [edOnly]), [hybrid])).toHaveLength(0); // composite key NOT matched
    expect(verifiedSigners(signNote(TEXT, [hybrid]), [hybrid])).toHaveLength(1); // only a real 0xc0 line matches
  });

  it('REGRESSION: a checkpoint signed today must verify forever (pins the wire format + the ML-DSA interface)', () => {
    // A composite signature produced once (deterministic seed 0x01..0x20, fixed note),
    // stored in tests/fixtures/hybrid-checkpoint.json. If a @noble/post-quantum bump or a
    // refactor ever changes behaviour so this known-good signature stops verifying, this
    // test fails loudly — before any real log key is minted.
    const fx = JSON.parse(readFileSync(new URL('./fixtures/hybrid-checkpoint.json', import.meta.url), 'utf8')) as {
      name: string; pub_b64: string; note_b64: string;
    };
    const pub = new Uint8Array(Buffer.from(fx.pub_b64, 'base64'));
    const note = Buffer.from(fx.note_b64, 'base64').toString('utf8');
    const vkey = parseVerifierKey(formatVerifierKey({ name: fx.name, alg: ALG_HYBRID_ED25519_MLDSA65, pub }));
    expect(verifiedSigners(note, [vkey])).toHaveLength(1);
    const sd = new Uint8Array(32); for (let i = 0; i < 32; i++) sd[i] = i + 1;
    expect(hybridPublicKey(sd)).toEqual(pub);
  });

  it('verifier-key and private-key text round-trip for the composite algorithm', () => {
    const master = seed();
    const s = hybridSignerFromSeed('fadelink-log', master);
    const vkey = parseVerifierKey(formatVerifierKey(s));
    expect(vkey.alg).toBe(ALG_HYBRID_ED25519_MLDSA65);
    expect(vkey.pub).toEqual(s.pub);
    const s2 = parsePrivateKey(formatPrivateKey('fadelink-log', master, ALG_HYBRID_ED25519_MLDSA65));
    expect(s2.pub).toEqual(s.pub);
    expect(verifiedSigners(signNote(TEXT, [s2]), [vkey])).toHaveLength(1);
  });
});
