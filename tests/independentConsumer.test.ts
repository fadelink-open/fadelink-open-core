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
