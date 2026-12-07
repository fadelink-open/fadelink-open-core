/**
 * The transparency log's tree (v5.28): RFC 6962 / RFC 9162 §2.1 Merkle tree
 * hashing, inclusion proofs and consistency proofs — the same tree Certificate
 * Transparency and the Go checksum database use, so their tooling can read ours.
 *
 *   leaf hash  = SHA-256(0x00 || leaf)
 *   node hash  = SHA-256(0x01 || left || right)
 *   MTH(D[n])  splits at the largest power of two smaller than n.
 *
 * Everything here works on LEAF HASHES (already 0x00-prefixed and hashed), so a
 * caller never hashes a leaf twice or forgets the prefix.
 */
import { sha256 } from '@noble/hashes/sha256';
import { bytesEqual, concatBytes } from './encoding';

export const HASH_BYTES = 32;

export function leafHash(leaf: Uint8Array): Uint8Array {
  return sha256(concatBytes(new Uint8Array([0]), leaf));
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(new Uint8Array([1]), left, right));
}

/** The largest power of two strictly smaller than n (n > 1). */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** MTH over leaf hashes. The empty tree's root is SHA-256 of the empty string (RFC 6962 §2.1). */
export function rootHash(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  return nodeHash(rootHash(leaves.slice(0, k)), rootHash(leaves.slice(k)));
}

/** PATH(m, D[n]) — RFC 9162 §2.1.3.1. */
export function inclusionProof(index: number, leaves: readonly Uint8Array[]): Uint8Array[] {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new RangeError('index outside the tree');
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return index < k
    ? [...inclusionProof(index, leaves.slice(0, k)), rootHash(leaves.slice(k))]
    : [...inclusionProof(index - k, leaves.slice(k)), rootHash(leaves.slice(0, k))];
}

/** Verify an inclusion proof — RFC 9162 §2.1.3.2. */
export function verifyInclusion(index: number, size: number, leaf: Uint8Array, proof: readonly Uint8Array[], root: Uint8Array): boolean {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size) return false;
  if (proof.some((p) => p.length !== HASH_BYTES) || leaf.length !== HASH_BYTES) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(r, root);
}

/** SUBPROOF(m, D[n], b) — RFC 9162 §2.1.4.1. */
function subproof(m: number, leaves: readonly Uint8Array[], whole: boolean): Uint8Array[] {
  const n = leaves.length;
  if (m === n) return whole ? [] : [rootHash(leaves)];
  const k = split(n);
  return m <= k
    ? [...subproof(m, leaves.slice(0, k), whole), rootHash(leaves.slice(k))]
    : [...subproof(m - k, leaves.slice(k), false), rootHash(leaves.slice(0, k))];
}

/** PROOF(m, D[n]): that the first m leaves are a prefix of these n. */
export function consistencyProof(m: number, leaves: readonly Uint8Array[]): Uint8Array[] {
  if (!Number.isInteger(m) || m < 1 || m > leaves.length) throw new RangeError('size outside the tree');
  return subproof(m, leaves, true);
}

/** Verify a consistency proof between a tree of size m and one of size n — RFC 9162 §2.1.4.2. */
export function verifyConsistency(m: number, n: number, rootM: Uint8Array, rootN: Uint8Array, proof: readonly Uint8Array[]): boolean {
  if (!Number.isInteger(m) || !Number.isInteger(n) || m < 1 || m > n) return false;
  if (proof.some((p) => p.length !== HASH_BYTES)) return false;
  if (m === n) return proof.length === 0 && bytesEqual(rootM, rootN);
  // An empty proof between two different sizes proves nothing (step 1 — before
  // the prepend below, or a power-of-two tree would "prove" itself).
  if (proof.length === 0) return false;
  let path = [...proof];
  // A tree whose size is a power of two is its own first subtree.
  if ((m & (m - 1)) === 0) path = [rootM, ...path];
  let fn = m - 1;
  let sn = n - 1;
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = path[0]!;
  let sr = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(fr, rootM) && bytesEqual(sr, rootN);
}
