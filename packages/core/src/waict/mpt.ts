/**
 * WAICT transparency Merkle Patricia Tree — reference implementation.
 *
 * Implements `merkle-patricia-tree.md` from the WAICT transparency draft
 * (github.com/waict-wg/waict-transparency-spec, CC0). This is the data structure
 * WAICT's transparency service uses for its `signed_prefix_root`; this project's
 * own log is an RFC-6962 binary tree (see `merkle.ts`), so this module exists so
 * the open core can read and verify WAICT's *own* structure — proven against
 * WAICT's published known-answer tests in `tests/waictMpt.test.ts`.
 *
 * The tree over a set of (key, value) pairs with key,value ∈ {0,1}^256 is a binary
 * radix (Patricia) trie on the keys, so its root and inclusion proofs are uniquely
 * determined by the key set — independent of insertion order. Hashing:
 *   leaf        H(key ‖ value)
 *   interior    H(leftChildHash ‖ rightChildHash ‖ r)   where r is a single byte
 *   empty tree  H("")
 * `r` is the branch depth in bits (the length of the common prefix of the subtree).
 *
 * Inclusion proof wire form:  "mptproof" ‖ 0x01 ‖ value ‖ (r ‖ siblingHash)*
 * with segments ordered deepest-branch-first (r strictly decreasing from < 256).
 */
import { sha256 } from '@noble/hashes/sha256';
import { concatBytes } from './encoding';

const PROOF_MAGIC = new TextEncoder().encode('mptproof'); // 8 bytes
const PROOF_VERSION = 0x01;
const KEY_BYTES = 32;

/** A verifier rejects a structurally invalid proof by throwing this. */
export class MptMalformedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MptMalformedError';
  }
}

export interface MptLeaf {
  key: Uint8Array; // 32 bytes
  value: Uint8Array; // 32 bytes
}

function H(...parts: Uint8Array[]): Uint8Array {
  return sha256(concatBytes(...parts));
}

/** Bit `i` (0 = most significant bit of byte 0) of a 32-byte array. */
function bitAt(a: Uint8Array, i: number): number {
  return (a[i >>> 3]! >>> (7 - (i & 7))) & 1;
}

/** Length of the common leading-bit prefix of two 32-byte arrays (0..256). */
function commonPrefixLen(a: Uint8Array, b: Uint8Array): number {
  for (let byte = 0; byte < KEY_BYTES; byte++) {
    const x = a[byte]! ^ b[byte]!;
    if (x !== 0) {
      // leading zeros within this byte
      let lz = 0;
      for (let bit = 7; bit >= 0; bit--) {
        if ((x >>> bit) & 1) break;
        lz++;
      }
      return byte * 8 + lz;
    }
  }
  return 256;
}

function compareKeys(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < KEY_BYTES; i++) {
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  }
  return 0;
}

interface TreeNode {
  hash: Uint8Array;
  leaf: boolean;
  r?: number; // branch depth, interior only
  left?: TreeNode;
  right?: TreeNode;
  key?: Uint8Array; // leaf only
}

/** Build the trie over leaves already sorted ascending by key (length >= 1). */
function buildTree(sorted: MptLeaf[]): TreeNode {
  if (sorted.length === 1) {
    const { key, value } = sorted[0]!;
    return { hash: H(key, value), leaf: true, key };
  }
  const first = sorted[0]!.key;
  const last = sorted[sorted.length - 1]!.key;
  const r = commonPrefixLen(first, last);
  if (r >= 256) throw new MptMalformedError('duplicate key in leaf set');
  // Split at the first leaf whose bit `r` is 1 (sorted order groups 0s then 1s).
  let split = sorted.length;
  for (let i = 0; i < sorted.length; i++) {
    if (bitAt(sorted[i]!.key, r) === 1) {
      split = i;
      break;
    }
  }
  const left = buildTree(sorted.slice(0, split));
  const right = buildTree(sorted.slice(split));
  return {
    hash: H(left.hash, right.hash, Uint8Array.of(r)),
    leaf: false,
    r,
    left,
    right,
  };
}

function sortLeaves(leaves: MptLeaf[]): MptLeaf[] {
  return [...leaves].sort((a, b) => compareKeys(a.key, b.key));
}

/** Root hash of the MPT over `leaves`. Empty set → H(""). */
export function mptRoot(leaves: MptLeaf[]): Uint8Array {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  return buildTree(sortLeaves(leaves)).hash;
}

/**
 * Inclusion proof for the leaf at `targetIndex` in the ORIGINAL (unsorted) list,
 * in the `"mptproof"‖0x01‖value‖(r‖sibling)*` wire form.
 */
export function proveInclusion(leaves: MptLeaf[], targetIndex: number): Uint8Array {
  if (leaves.length === 0) throw new MptMalformedError('cannot prove inclusion in an empty set');
  if (targetIndex < 0 || targetIndex >= leaves.length) {
    throw new MptMalformedError('target index out of range');
  }
  const target = leaves[targetIndex]!;
  const root = buildTree(sortLeaves(leaves));
  // Walk root → leaf collecting (r, siblingHash) at each interior node.
  const segments: Array<{ r: number; sibling: Uint8Array }> = [];
  let node: TreeNode = root;
  while (!node.leaf) {
    const bit = bitAt(target.key, node.r!);
    const sibling = bit === 0 ? node.right! : node.left!;
    segments.push({ r: node.r!, sibling: sibling.hash });
    node = bit === 0 ? node.left! : node.right!;
  }
  // Proof lists segments deepest-branch-first (r strictly decreasing): reverse.
  segments.reverse();
  const parts: Uint8Array[] = [PROOF_MAGIC, Uint8Array.of(PROOF_VERSION), target.value];
  for (const seg of segments) parts.push(Uint8Array.of(seg.r), seg.sibling);
  return concatBytes(...parts);
}

/**
 * Verify that `(key, value)` is in the tree with root `root`, given `proof`.
 * Returns true/false; throws {@link MptMalformedError} on a structurally
 * malformed proof (bad magic, wrong length, non-decreasing `r`, trailing junk).
 */
export function verifyInclusion(
  root: Uint8Array,
  key: Uint8Array,
  value: Uint8Array,
  proof: Uint8Array,
): boolean {
  if (root.length !== KEY_BYTES || key.length !== KEY_BYTES || value.length !== KEY_BYTES) {
    throw new MptMalformedError('root, key and value must each be 32 bytes');
  }
  const headerLen = PROOF_MAGIC.length + 1 + KEY_BYTES; // 8 + 1 + 32 = 41
  if (proof.length < headerLen) throw new MptMalformedError('proof shorter than header');
  for (let i = 0; i < PROOF_MAGIC.length; i++) {
    if (proof[i] !== PROOF_MAGIC[i]) throw new MptMalformedError('bad proof magic');
  }
  if (proof[PROOF_MAGIC.length] !== PROOF_VERSION) throw new MptMalformedError('bad proof version');
  const embeddedValue = proof.subarray(PROOF_MAGIC.length + 1, headerLen);
  if (compareKeys(embeddedValue, value) !== 0) return false;

  let nodeHash = H(key, value);
  let lastR = 256;
  let off = headerLen;
  while (off < proof.length) {
    if (proof.length - off < 1 + KEY_BYTES) throw new MptMalformedError('trailing junk / short segment');
    const r = proof[off]!;
    if (r >= lastR) throw new MptMalformedError('r not strictly decreasing');
    const sibling = proof.subarray(off + 1, off + 1 + KEY_BYTES);
    const children =
      bitAt(key, r) === 0
        ? concatBytes(nodeHash, sibling)
        : concatBytes(sibling, nodeHash);
    nodeHash = H(children, Uint8Array.of(r));
    lastR = r;
    off += 1 + KEY_BYTES;
  }
  return compareKeys(nodeHash, root) === 0;
}
