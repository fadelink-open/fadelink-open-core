/**
 * The transparency core (v5.28) — packages/core/src/waict/. Checked against
 * published vectors where they exist (RFC 6962 roots as Certificate Transparency
 * uses them; the Go sumdb/note package's documented example), and against every
 * proof for every size up to 40 where they do not.
 */
import { describe, expect, it } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519';
import {
  consistencyProof,
  inclusionProof,
  leafHash,
  rootHash,
  verifyConsistency,
  verifyInclusion,
} from '@fadelink/core/waict/merkle';
import { formatVerifierKey, parseNote, parsePrivateKey, parseVerifierKey, signNote, signerFromSeed, verifiedSigners, ALG_COSIGNATURE_V1 } from '@fadelink/core/waict/note';
import { formatCheckpoint, parseCheckpoint } from '@fadelink/core/waict/checkpoint';
import { addCosignatures, cosignedMessage, cosignLine, verifiedCosignatures } from '@fadelink/core/waict/cosignature';
import { fromBase64, toBase64 } from '@fadelink/core/waict/encoding';

const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const unhex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));

describe('the Merkle tree (RFC 6962 / 9162)', () => {
  // The inputs and roots of the reference test vectors (certificate-transparency).
  const inputs = ['', '00', '10', '2021', '3031', '40414243', '5051525354555657', '606162636465666768696a6b6c6d6e6f'].map(unhex);
  const roots = [
    '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d',
    'fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125',
    'aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77',
    'd37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7',
    '4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4',
    '76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef',
    'ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c',
    '5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328',
  ];
  const leaves = inputs.map(leafHash);

  it('computes the reference roots for every size 1–8, and the empty tree', () => {
    for (let n = 1; n <= 8; n++) expect(hex(rootHash(leaves.slice(0, n))), `size ${n}`).toBe(roots[n - 1]);
    expect(hex(rootHash([]))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  const many = Array.from({ length: 40 }, (_, i) => leafHash(new Uint8Array([i, i >> 8, 7])));

  it('every inclusion proof verifies, for every leaf of every size up to 40', () => {
    for (let n = 1; n <= 40; n++) {
      const root = rootHash(many.slice(0, n));
      for (let i = 0; i < n; i++) expect(verifyInclusion(i, n, many[i]!, inclusionProof(i, many.slice(0, n)), root), `${i} of ${n}`).toBe(true);
    }
  });

  it('ATTACK: an inclusion proof does not prove a different leaf, index, size or root', () => {
    const n = 13;
    const tree = many.slice(0, n);
    const root = rootHash(tree);
    const proof = inclusionProof(5, tree);
    expect(verifyInclusion(5, n, many[6]!, proof, root)).toBe(false);
    expect(verifyInclusion(4, n, many[5]!, proof, root)).toBe(false);
    // (Not checked: the same proof under a claimed size of n+1 with this root. In RFC
    // 9162 the size only says where the path stops, and for this leaf the paths of 13
    // and 14 have one shape; size and root are bound together by the signed checkpoint.)
    expect(verifyInclusion(5, n, many[5]!, proof, rootHash(many.slice(0, n + 1)))).toBe(false);
    expect(verifyInclusion(5, n, many[5]!, proof.slice(1), root)).toBe(false);
    expect(verifyInclusion(5, n, many[5]!, [...proof, proof[0]!], root)).toBe(false);
    expect(verifyInclusion(n, n, many[5]!, proof, root)).toBe(false);
    expect(verifyInclusion(-1, n, many[5]!, proof, root)).toBe(false);
    // A complete proof for a tree of 4, claimed for a tree of 8 with the same root:
    // the path ends before the larger tree's root is reached.
    const four = many.slice(0, 4);
    expect(verifyInclusion(0, 8, many[0]!, inclusionProof(0, four), rootHash(four))).toBe(false);
  });

  it('every consistency proof verifies, for every pair of sizes up to 40', () => {
    for (let n = 1; n <= 40; n++) {
      const rootN = rootHash(many.slice(0, n));
      for (let m = 1; m <= n; m++) {
        expect(verifyConsistency(m, n, rootHash(many.slice(0, m)), rootN, consistencyProof(m, many.slice(0, n))), `${m}→${n}`).toBe(true);
      }
    }
  });

  it('ATTACK: a log that rewrote its past cannot prove it only appended', () => {
    const old = many.slice(0, 9);
    const forked = [...many.slice(0, 4), leafHash(new Uint8Array([99])), ...many.slice(5, 16)];
    const proof = consistencyProof(9, forked);
    expect(verifyConsistency(9, 16, rootHash(old), rootHash(forked), proof)).toBe(false);
    // Nor with no proof at all, even between a power-of-two size and a larger one.
    expect(verifyConsistency(8, 16, rootHash(many.slice(0, 8)), rootHash(many.slice(0, 16)), [])).toBe(false);
    // Nor a smaller tree claiming to extend a larger one.
    expect(verifyConsistency(16, 9, rootHash(many.slice(0, 16)), rootHash(old), [])).toBe(false);
  });
});

describe('signed notes (C2SP, as golang.org/x/mod/sumdb/note)', () => {
  // The Go package's own documented example.
  const skey = 'PRIVATE+KEY+PeterNeumann+c74f20a3+AYEKFALVFGyNhPJEMzD1QIDr+Y7hfZx09iUvxdXHKDFz';
  const vkey = 'PeterNeumann+c74f20a3+ARpc2QcUPDhMQegwxbzhKqiBfsVkmqq/LDE4izWy10TW';
  const text = "If you think cryptography is the answer to your problem,\nthen you don't know what your problem is.\n";
  const signed = `${text}\n— PeterNeumann x08go/ZJkuBS9UG/SffcvIAQxVBtiFupLLr8pAcElZInNIuGUgYN1FFYC2pZSNXgKvqfqdngotpRZb6KE6RyyBwJnAM=\n`;

  it('reproduces the reference keys and signature byte for byte', () => {
    const signer = parsePrivateKey(skey);
    expect(formatVerifierKey(signer)).toBe(vkey);
    expect(signNote(text, [signer])).toBe(signed);
    expect(verifiedSigners(signed, [parseVerifierKey(vkey)]).map((v) => v.name)).toEqual(['PeterNeumann']);
  });

  it('ATTACK: a changed text, a changed signature or another key does not verify', () => {
    const v = parseVerifierKey(vkey);
    expect(verifiedSigners(signed.replace('answer', 'Answer'), [v])).toEqual([]);
    const other = signerFromSeed('PeterNeumann', new Uint8Array(32).fill(9));
    expect(verifiedSigners(signNote(text, [other]), [v])).toEqual([]);
    const sigLine = signed.split('\n').at(-2)!;
    const raw = fromBase64(sigLine.split(' ').at(-1)!);
    raw[10] = raw[10]! ^ 1;
    expect(verifiedSigners(signed.replace(sigLine, `— PeterNeumann ${toBase64(raw)}`), [v])).toEqual([]);
  });

  it('ATTACK: a small-order public key cannot sign for anyone (strict Ed25519)', () => {
    // The identity point as a "public key" verifies R = S·B forgeries under ZIP-215.
    const identity = new Uint8Array(32);
    identity[0] = 1;
    const fake = { name: 'Mallory', alg: 1 as const, pub: identity, keyHash: new Uint8Array(4) };
    const sig = new Uint8Array(64);
    sig.set(ed25519.ExtendedPoint.BASE.toRawBytes(), 0);
    sig[32] = 1;
    const note = `${text}\n— Mallory ${toBase64(new Uint8Array([...fake.keyHash, ...sig]))}\n`;
    expect(verifiedSigners(note, [fake])).toEqual([]);
  });

  it('a signature line must carry the key’s own hash, as the spec requires', () => {
    const v = parseVerifierKey(vkey);
    const sigLine = signed.split('\n').at(-2)!;
    const raw = fromBase64(sigLine.split(' ').at(-1)!);
    raw[0] = raw[0]! ^ 0xff; // the key hash, not the signature
    expect(verifiedSigners(signed.replace(sigLine, `\u2014 PeterNeumann ${toBase64(raw)}`), [v])).toEqual([]);
  });

  it('ATTACK: a witness’s key is not a log key, even signing a plain note', () => {
    const w = signerFromSeed('PeterNeumann', new Uint8Array(32).fill(5), ALG_COSIGNATURE_V1);
    const note = signNote(text, [w]);
    expect(verifiedSigners(note, [parseVerifierKey(formatVerifierKey(w))])).toEqual([]);
  });

  it('refuses malformed notes and keys', () => {
    expect(() => parseNote(text)).toThrow();
    expect(() => parseNote(`${text}\nnot a signature\n`)).toThrow();
    expect(() => signNote('no newline', [parsePrivateKey(skey)])).toThrow();
    expect(() => signNote('a\n\nb\n', [parsePrivateKey(skey)])).toThrow();
    expect(() => parseVerifierKey(vkey.replace('c74f20a3', 'c74f20a4'))).toThrow();
    expect(() => parseVerifierKey('a+b')).toThrow();
    expect(() => fromBase64('YQ')).toThrow(); // unpadded
    expect(() => fromBase64('YR==')).toThrow(); // non-canonical trailing bits
  });
});

describe('checkpoints and cosignatures (C2SP)', () => {
  const root = new Uint8Array(32).fill(7);
  const body = formatCheckpoint({ origin: 'log.fadelink.example/releases', size: 12, root });

  it('round-trips a checkpoint, and refuses a malformed one', () => {
    expect(parseCheckpoint(body)).toEqual({ origin: 'log.fadelink.example/releases', size: 12, root, extensions: [] });
    expect(() => parseCheckpoint('origin\n012\n' + toBase64(root) + '\n')).toThrow(); // leading zero
    expect(() => parseCheckpoint('origin\n12\n' + toBase64(new Uint8Array(31)) + '\n')).toThrow();
    expect(() => parseCheckpoint('origin\n12\n')).toThrow();
  });

  it('a witness cosigns a checkpoint, and only its own key and statement verify', () => {
    const log = signerFromSeed('log.fadelink.example/releases', new Uint8Array(32).fill(1));
    const witness = signerFromSeed('witness.example', new Uint8Array(32).fill(2), ALG_COSIGNATURE_V1);
    const note = addCosignatures(signNote(body, [log]), [cosignLine(witness, body, 1_795_000_000)]);
    const wkey = parseVerifierKey(formatVerifierKey(witness));
    expect(verifiedCosignatures(note, [wkey])).toMatchObject([{ witness: 'witness.example', timestamp: 1_795_000_000 }]);
    expect(verifiedSigners(note, [parseVerifierKey(formatVerifierKey(log))])).toHaveLength(1);
    // A cosignature is not a log signature, and the log's key is not a witness's.
    expect(verifiedSigners(note, [{ ...wkey, alg: 1 }])).toEqual([]);
    expect(verifiedCosignatures(note, [{ ...parseVerifierKey(formatVerifierKey(log)), alg: ALG_COSIGNATURE_V1 }])).toEqual([]);
    // A cosignature checked as though it were a plain signature key is not one.
    expect(verifiedCosignatures(note, [{ ...wkey, alg: 1 }])).toEqual([]);
    // The statement is exactly the spec's: version, time, then the checkpoint.
    expect(Buffer.from(cosignedMessage(5, 'x\n')).toString()).toBe('cosignature/v1\ntime 5\nx\n');
    // A cosignature moved onto another checkpoint does not verify there.
    const other = formatCheckpoint({ origin: 'log.fadelink.example/releases', size: 13, root });
    const moved = signNote(other, [log]) + note.split('\n').filter((l) => l.startsWith('— witness')).join('\n') + '\n';
    expect(verifiedCosignatures(moved, [wkey])).toEqual([]);
  });
});
