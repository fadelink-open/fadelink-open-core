/**
 * The independent verifier (scripts/independent-verifier.mjs — imports NO core
 * code, only @noble + SPEC.md) must agree with the reference on the committed
 * vectors. If it does, the wire format is implementable from the spec alone; any
 * disagreement is a real finding about the spec or the code, not something to
 * paper over.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import * as iv from '../scripts/independent-verifier.mjs';
import { documentVerdict as referenceDocumentVerdict, parseManifest } from '@fadelink/core/waict';
import { createHash } from 'node:crypto';

const V = JSON.parse(readFileSync(new URL('../vectors/vectors.json', import.meta.url), 'utf8'));
const hexToBytes = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));
const hx = (u: Uint8Array) => Buffer.from(u).toString('hex');

describe('independent verifier agrees with the reference (no core import)', () => {
  it('accepts the valid hybrid note and rejects every negative', () => {
    const vkey = iv.parseVerifierKey(V.note_hybrid.vkey);
    expect(iv.verifies(V.note_hybrid.valid, vkey)).toBe(true);
    for (const neg of V.note_hybrid.negatives) expect(iv.verifies(neg.note, vkey), neg.name).toBe(false);
  });

  it('parses the checkpoint identically', () => {
    const cp = iv.parseCheckpoint(V.checkpoint.text);
    expect(cp.origin).toBe(V.checkpoint.origin);
    expect(cp.size).toBe(V.checkpoint.size);
    expect(hx(cp.root)).toBe(Buffer.from(V.checkpoint.root_b64, 'base64').toString('hex'));
  });

  it('computes the same Merkle root and leaf hash', () => {
    const leaves = V.merkle.leaves_hex.map(hexToBytes);
    expect(hx(iv.rootHash(leaves))).toBe(V.merkle.root_hex);
    expect(hx(iv.rootHash([]))).toBe(V.merkle.empty_root_hex);
  });
});

describe('independent verifier agrees on the WAICT cosignature vectors (0x06 + 0xc6)', () => {
  const C = JSON.parse(readFileSync(new URL('../vectors/waict-cosignature/vectors.json', import.meta.url), 'utf8'));
  const b64 = (s: string) => new Uint8Array(Buffer.from(s, 'base64'));
  const edKey = { name: C.name, pub: b64(C.ed25519PubBase64) };
  const hyKey = { name: C.name, pub: b64(C.hybridPubBase64) };

  it('verifies the classical 0x06 line', () => {
    expect(iv.verifyWaictCosigEd25519(C.ed25519Line, edKey, C.tdomain, C.treeSize, C.rootBase64)).toBe(true);
  });

  it('verifies the post-quantum 0xc6 hybrid line (both halves)', () => {
    expect(iv.verifyWaictCosigHybrid(C.hybridLine, hyKey, C.tdomain, C.treeSize, C.rootBase64)).toBe(true);
  });

  it('rejects a wrong root, a wrong tree size, and the no-downgrade case', () => {
    const otherRoot = Buffer.from(new Uint8Array(32).fill(0xcd)).toString('base64');
    expect(iv.verifyWaictCosigEd25519(C.ed25519Line, edKey, C.tdomain, C.treeSize, otherRoot)).toBe(false);
    expect(iv.verifyWaictCosigHybrid(C.hybridLine, hyKey, C.tdomain, C.treeSize + 1, C.rootBase64)).toBe(false);
    // NO-DOWNGRADE: a bare 0x06 line is never accepted under the hybrid verifier.
    expect(iv.verifyWaictCosigHybrid(C.ed25519Line, hyKey, C.tdomain, C.treeSize, C.rootBase64)).toBe(false);
  });
});

describe('SPEC §10a document-integrity vectors: reference AND independent verifier match the spec', () => {
  const D = JSON.parse(readFileSync(new URL('../vectors/document/vectors.json', import.meta.url), 'utf8'));
  it('has the cases', () => expect(D.cases.length).toBeGreaterThanOrEqual(13));
  for (const c of D.cases as Array<{ name: string; pathname: string; bodyUtf8: string; manifest: any; expect: any }>) {
    it(`${c.name}`, () => {
      const bytes = new Uint8Array(Buffer.from(c.bodyUtf8, 'utf8'));
      expect(referenceDocumentVerdict(bytes, c.pathname, c.manifest), 'reference').toEqual(c.expect);
      expect(iv.documentVerdict(bytes, c.pathname, c.manifest), 'independent').toEqual(c.expect);
    });
  }
  it('SPEC §8: unknown fields ignored and absent url_hashes = empty — both verifiers agree', () => {
    const body = new Uint8Array(Buffer.from('<!doctype html><p>shell</p>', 'utf8'));
    const h = createHash('sha256').update(body).digest('base64url');
    const cases: Array<[string, string, unknown]> = [
      [JSON.stringify({ fallback_hashes: [h], surprise: { nested: 1 } }), '/any/path', { ok: true, how: 'fallback' }],
      ['{"surprise":1}', '/', { ok: false, reason: 'missing_from_manifest' }],
    ];
    for (const [text, path, want] of cases) {
      expect(referenceDocumentVerdict(body, path, parseManifest(text)), `reference ${text}`).toEqual(want);
      expect(iv.documentVerdict(body, path, JSON.parse(text)), `independent ${text}`).toEqual(want);
    }
  });
});

describe('independent verifier agrees on the C2SP ML-DSA-44 (0x06) cosignature vector', () => {
  const H = JSON.parse(readFileSync(new URL('../vectors/cosignature-mldsa44/vectors.json', import.meta.url), 'utf8'));
  const b64 = (s: string) => new Uint8Array(Buffer.from(s, 'base64'));
  const key = { name: H.name, pub: b64(H.publicKeyBase64) };

  it('rebuilds the exact CosignedSubtree bytes, verifies the frozen line, and rejects a different checkpoint', () => {
    const [origin, size, root] = H.checkpointText.split('\n');
    expect(Buffer.from(iv.cosignedSubtree(H.name, H.timestamp, origin, Number(size), b64(root))).toString('hex')).toBe(H.cosignedSubtreeHex);
    expect(iv.verifyOwnLogCosigMlDsa44(H.line, key, H.checkpointText)).toBe(true);
    expect(iv.verifyOwnLogCosigMlDsa44(H.line, key, H.checkpointText.replace('\n2\n', '\n3\n'))).toBe(false);
    expect(iv.verifyOwnLogCosigMlDsa44(H.line, { ...key, name: 'witness.other.example' }, H.checkpointText)).toBe(false);
  });
});
