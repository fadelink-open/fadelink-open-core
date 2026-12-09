/**
 * WAICT transparency `ChainHeadWithProof` (CHWP) — the layer above the Merkle
 * Patricia tree primitive: `ChainNode`/`Entry` hashing and serialization
 * (`waict-apis.md` §"Hash Computations"), and the end-to-end inclusion-proof
 * verification of `waict-proofs.md` (steps 1–5), composed from `mpt.ts`
 * (`verifyInclusion`) and `waictCosignature.ts` (0x06 / post-quantum 0xc6).
 *
 * This completes a runnable WAICT transparency *verifier* — and enforces the
 * trust policy here (≥ minWitnesses distinct trusted cosigners; a hybrid-enrolled
 * witness is satisfied ONLY by a 0xc6 line, never a bare 0x06), closing the
 * "no-downgrade is a caller contract" gap.
 *
 * READING OF AN IN-FLUX SPEC (2026-12-08, upstream `174a2d5`): the WAICT drafts are
 * internally inconsistent about the proof system and the leaf value (see
 * `proposals/waict-proofs-clarifications.md`). This implements the *self-consistent*
 * reading: the MPT leaf value for a domain is `SHA-256("waict-ch" ‖ TLS(head))` (a
 * 32-byte value, as the MPT requires and as `waict-apis.md` L105 states), and
 * `signed_prefix_root` is a C2SP note whose text is
 * `<tdomain>/prefix-tree\n<N>\n<root>\n`. There are no upstream KATs for CHWP.
 *
 * `<N>` is the number of event batches processed, i.e. the range `[0, N)` — the same
 * field `waictCosignature.ts` passes as `treeSize`.
 */
import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, bytesEqual, fromBase64, toBase64, utf8ToBytes } from './encoding';
import { parseNote } from './note';
import { verifyInclusion, MptMalformedError } from './mpt';
import { distinctWitnessCount, witnessPolicyProblem } from './witnessCount';
import {
  verifyWaictCosignatureEd25519,
  verifyWaictCosignatureHybrid,
  ALG_WAICT_COSIGNATURE_V1,
  ALG_WAICT_COSIGNATURE_HYBRID,
} from './waictCosignature';

const RH_PREFIX = utf8ToBytes('waict-rh');
const CH_PREFIX = utf8ToBytes('waict-ch');
const AH_PREFIX = utf8ToBytes('waict-ah');
const KH_PREFIX = utf8ToBytes('waict-kh');

/** Initial chain hash: 32 bytes of 0x00. */
export const GENESIS_CHAIN_HASH = new Uint8Array(32);

export interface Entry {
  positionInChain: number;
  timeCreated: number;
  resourceHash: Uint8Array; // 32
  assetHostsHash: Uint8Array; // 32
}
export interface ChainNode {
  entry: Entry;
  chainHash: Uint8Array; // 32
}

export class ChwpMalformedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ChwpMalformedError';
  }
}

function u64be(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('chainProof: bad u64');
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

/** Resource hash: `SHA-256("waict-rh" ‖ resource)`. */
export function resourceHash(resource: Uint8Array): Uint8Array {
  return sha256(concatBytes(RH_PREFIX, resource));
}

/**
 * Is `d` already the canonical host a browser origin carries (WHATWG URL host
 * serialisation: lower-case, IDNA → punycode, IPv4 normalised)? The verifier does not
 * REWRITE a domain — it refuses one that is not already canonical, so a hand-typed
 * `Example.COM`, `evil@good`, `host:443`, `bücher.example` or `0x7f.1` cannot quietly
 * key a different MPT leaf. A trailing dot is left as the parser keeps it (WG Q8).
 */
export function isCanonicalHost(d: string): boolean {
  if (d.length === 0 || d.length > 253) return false;
  let u: URL;
  try {
    u = new URL(`https://${d}`);
  } catch {
    return false;
  }
  return (
    u.hostname === d && u.username === '' && u.password === '' && u.port === '' &&
    u.pathname === '/' && u.search === '' && u.hash === ''
  );
}

/** The 32-byte MPT key for a domain: `SHA-256("waict-kh" ‖ domain)`.
 * NOTE: WAICT does not specify domain normalisation (case/IDNA); this keys on the
 * exact bytes. `verifyChainHeadWithProof` first requires `isCanonicalHost(domain)`. */
export function domainKey(domain: string): Uint8Array {
  return sha256(concatBytes(KH_PREFIX, utf8ToBytes(domain)));
}

/**
 * Asset-hosts hash: sort URLs ascending by bytes, serialize as a TLS
 * `AssetHost arr<..>` and hash `SHA-256("waict-ah" ‖ s)`.
 * ASSUMPTION (spec leaves the outer prefix width unstated): outer and inner (`url<1..511>`)
 * vector length prefixes are both 2 bytes, matching the `<1..2^13-1>` / `<1..511>` bounds.
 */
export function assetHostsHash(urls: readonly string[]): Uint8Array {
  const sorted = [...urls].map((u) => utf8ToBytes(u)).sort((a, b) => {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
    return a.length - b.length;
  });
  const u16 = (n: number) => Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
  const elems = concatBytes(...sorted.map((u) => concatBytes(u16(u.length), u)));
  return sha256(concatBytes(AH_PREFIX, u16(elems.length), elems));
}

/** TLS serialization of an `Entry` (fixed 80 bytes). */
export function entryTLS(e: Entry): Uint8Array {
  if (e.resourceHash.length !== 32 || e.assetHostsHash.length !== 32) {
    throw new Error('chainProof: entry hashes must be 32 bytes');
  }
  return concatBytes(u64be(e.positionInChain), u64be(e.timeCreated), e.resourceHash, e.assetHostsHash);
}

/** TLS serialization of a `ChainNode` (fixed 112 bytes). */
export function chainNodeTLS(cn: ChainNode): Uint8Array {
  if (cn.chainHash.length !== 32) throw new Error('chainProof: chainHash must be 32 bytes');
  return concatBytes(entryTLS(cn.entry), cn.chainHash);
}

/** The MPT leaf value for a head node: `SHA-256("waict-ch" ‖ TLS(head))` (32 bytes). */
export function chainHash(head: ChainNode): Uint8Array {
  return sha256(concatBytes(CH_PREFIX, chainNodeTLS(head)));
}

const HEAD_LEN = 112;

export interface ParsedChwp {
  head: ChainNode;
  /** The raw 112 bytes of the head, exactly as received (hashed for the MPT leaf). */
  headBytes: Uint8Array;
  incProof: Uint8Array;
  signedPrefixRoot: string;
}

/** Parse a `ChainHeadWithProof`: 112-byte head, u16-len `inc_proof`, u24-len `signed_prefix_root`. */
export function parseChainHeadWithProof(bytes: Uint8Array): ParsedChwp {
  if (bytes.length < HEAD_LEN + 2) throw new ChwpMalformedError('too short for head + inc_proof length');
  const entry: Entry = {
    positionInChain: Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, false)),
    timeCreated: Number(new DataView(bytes.buffer, bytes.byteOffset + 8, 8).getBigUint64(0, false)),
    resourceHash: bytes.slice(16, 48),
    assetHostsHash: bytes.slice(48, 80),
  };
  const head: ChainNode = { entry, chainHash: bytes.slice(80, 112) };

  let off = HEAD_LEN;
  const incLen = (bytes[off]! << 8) | bytes[off + 1]!;
  off += 2;
  if (incLen < 1 || incLen > 0x3fff) throw new ChwpMalformedError('inc_proof length out of range');
  if (bytes.length < off + incLen + 3) throw new ChwpMalformedError('truncated inc_proof / spr length');
  const incProof = bytes.slice(off, off + incLen);
  off += incLen;

  const sprLen = (bytes[off]! << 16) | (bytes[off + 1]! << 8) | bytes[off + 2]!;
  off += 3;
  if (sprLen < 1) throw new ChwpMalformedError('empty signed_prefix_root');
  if (bytes.length !== off + sprLen) throw new ChwpMalformedError('trailing bytes or truncated signed_prefix_root');
  let signedPrefixRoot: string;
  try {
    signedPrefixRoot = new TextDecoder('utf-8', { fatal: true }).decode(bytes.slice(off, off + sprLen));
  } catch {
    throw new ChwpMalformedError('signed_prefix_root is not valid UTF-8');
  }
  return { head, headBytes: bytes.slice(0, HEAD_LEN), incProof, signedPrefixRoot };
}

export interface WitnessKey {
  name: string;
  /** 32-byte Ed25519 key for 0x06, or 1984-byte composite for 0xc6. */
  pub: Uint8Array;
  alg: typeof ALG_WAICT_COSIGNATURE_V1 | typeof ALG_WAICT_COSIGNATURE_HYBRID;
}

export interface ChwpPolicy {
  domain: string;
  expectedResourceHash: Uint8Array; // 32
  trustedTdomains: readonly string[];
  witnesses: readonly WitnessKey[];
  minWitnesses: number;
  /** Current unix time (seconds); required for cosignature freshness. */
  now: number;
  /** Maximum age of a witness cosignature, in seconds. */
  maxCosignatureAgeSeconds: number;
  /** Clock-skew slack for future-dated cosignatures, in seconds (default 600). */
  futureSlackSeconds?: number;
  /**
   * Optional monotonicity anchor, bound to ONE transparency log (`tdomain`). Applied
   * only when the head's tdomain matches, because independent logs have independent
   * counters. For that log: `treeSize` below `treeSize` is a rollback (rejected); if
   * `root` is given, an EQUAL `treeSize` committing to a different root is equivocation
   * — cryptographic proof that log signed two conflicting views. Fill it from a prior
   * `ok` result's `{tdomain, treeSize, root}`.
   */
  lastAccepted?: { tdomain: string; treeSize: number; root?: Uint8Array };
}

export type ChwpResult =
  | { status: 'ok'; tdomain: string; treeSize: number; witnessCount: number; root: Uint8Array }
  | { status: 'tombstone'; tdomain: string; root: Uint8Array }
  | { status: 'equivocation'; tdomain: string; treeSize: number }
  | { status: 'rejected'; reason: string };

function isAllZero(b: Uint8Array): boolean {
  for (const x of b) if (x !== 0) return false;
  return true;
}

/** Reconstruct a cosignature line from a parsed note signature. */
function sigLine(name: string, keyHash: Uint8Array, body: Uint8Array): string {
  return `— ${name} ${toBase64(concatBytes(keyHash, body))}\n`;
}

/**
 * Verify a `ChainHeadWithProof` per `waict-proofs.md` steps 1–5 under the reading in
 * the module header, enforcing the witness trust policy.
 */
export function verifyChainHeadWithProof(bytes: Uint8Array, policy: ChwpPolicy): ChwpResult {
  // A witness policy that would fail open is refused, not evaluated.
  if (witnessPolicyProblem(policy)) return { status: 'rejected', reason: 'bad_policy' };
  // The caller's domain must already be the canonical browser host (not rewritten).
  if (!isCanonicalHost(policy.domain)) return { status: 'rejected', reason: 'bad_domain' };
  let parsed: ParsedChwp;
  try {
    parsed = parseChainHeadWithProof(bytes);
  } catch (e) {
    return { status: 'rejected', reason: e instanceof ChwpMalformedError ? `malformed: ${e.message}` : 'malformed' };
  }

  // 1. Parse signed_prefix_root and extract the root hash.
  let text: string;
  let signatures: Array<{ name: string; keyHash: Uint8Array; body: Uint8Array }>;
  try {
    ({ text, signatures } = parseNote(parsed.signedPrefixRoot));
  } catch {
    return { status: 'rejected', reason: 'bad_signed_prefix_root' };
  }
  // Strict note text: EXACTLY `<tdomain>/prefix-tree\n<N>\n<root>\n`. No malleability
  // in N ("07"/"0x7"/""), and the first line must be precisely tdomain + "/prefix-tree".
  const lines = text.split('\n');
  if (lines.length !== 4 || lines[3] !== '') return { status: 'rejected', reason: 'bad_note_text' };
  const firstSlash = lines[0]!.indexOf('/');
  if (firstSlash <= 0) return { status: 'rejected', reason: 'bad_note_text' };
  const tdomain = lines[0]!.slice(0, firstSlash);
  if (lines[0] !== `${tdomain}/prefix-tree`) return { status: 'rejected', reason: 'bad_note_text' };
  if (!/^(0|[1-9][0-9]*)$/.test(lines[1]!)) return { status: 'rejected', reason: 'bad_tree_size' };
  const treeSize = Number(lines[1]);
  if (!Number.isSafeInteger(treeSize)) return { status: 'rejected', reason: 'bad_tree_size' };
  const rootBase64 = lines[2]!;
  let root: Uint8Array;
  try {
    root = fromBase64(rootBase64);
  } catch {
    return { status: 'rejected', reason: 'bad_root' };
  }
  if (root.length !== 32) return { status: 'rejected', reason: 'bad_root' };

  // 4. Domain of the prefix root must be a trusted transparency service.
  if (!policy.trustedTdomains.includes(tdomain)) return { status: 'rejected', reason: 'untrusted_tdomain' };

  // Monotonicity anchor applies ONLY to the same log (tdomain) — independent logs have
  // independent counters, so a different log at the same/lower N is not a rollback.
  const anchor =
    policy.lastAccepted && policy.lastAccepted.tdomain === tdomain ? policy.lastAccepted : undefined;

  // Rollback: never accept a tree version below the last accepted one for THIS log.
  if (anchor && treeSize < anchor.treeSize) {
    return { status: 'rejected', reason: 'rolled_back' };
  }

  // 3. Inclusion of (domainKey, SHA-256("waict-ch" ‖ RECEIVED head bytes)) under the root.
  const leafValue = sha256(concatBytes(CH_PREFIX, parsed.headBytes));
  let included = false;
  try {
    included = verifyInclusion(root, domainKey(policy.domain), leafValue, parsed.incProof);
  } catch (e) {
    return { status: 'rejected', reason: e instanceof MptMalformedError ? `inclusion_malformed: ${e.message}` : 'inclusion_malformed' };
  }
  if (!included) return { status: 'rejected', reason: 'not_included' };

  // 5. Cosignatures: ≥ minWitnesses DISTINCT trusted witnesses, each FRESH, with
  //    no-downgrade and connected-component (name↔key) counting — the same rule as
  //    the own-log policy. No-downgrade: a name enrolled as the hybrid 0xc6 ignores its
  //    classical 0x06 entries, so a line stripped to its Ed25519 half cannot satisfy it.
  const slack = policy.futureSlackSeconds ?? 600;
  const hybridWitnessNames = new Set(
    policy.witnesses.filter((w) => w.alg === ALG_WAICT_COSIGNATURE_HYBRID).map((w) => w.name),
  );
  const effectiveWitnesses = policy.witnesses.filter(
    (w) => !(w.alg === ALG_WAICT_COSIGNATURE_V1 && hybridWitnessNames.has(w.name)),
  );
  const valid: Array<{ name: string; keyB64: string }> = [];
  for (const w of effectiveWitnesses) {
    for (const s of signatures) {
      if (s.name !== w.name) continue;
      const line = sigLine(s.name, s.keyHash, s.body);
      const ts =
        w.alg === ALG_WAICT_COSIGNATURE_HYBRID
          ? verifyWaictCosignatureHybrid(line, w, tdomain, treeSize, rootBase64)
          : verifyWaictCosignatureEd25519(line, w, tdomain, treeSize, rootBase64);
      if (ts === null) continue;
      if (policy.now - ts > policy.maxCosignatureAgeSeconds || ts > policy.now + slack) continue; // stale / future
      valid.push({ name: w.name, keyB64: toBase64(w.pub) });
      break;
    }
  }
  const witnessCount = distinctWitnessCount(valid);
  if (witnessCount < policy.minWitnesses) return { status: 'rejected', reason: 'insufficient_witnesses' };

  // Equivocation — a fully-verified head at a tree size we have ALREADY accepted,
  // but committing to a DIFFERENT root, is proof the log signed two conflicting views
  // of history. Checked ONLY after inclusion + cosignatures verify: an equivocation
  // alarm acted on before verification would itself be attacker-forgeable (the same
  // ordering lesson as the tombstone). Same size + same root is a benign re-present.
  if (anchor?.root && treeSize === anchor.treeSize && !bytesEqual(root, anchor.root)) {
    return { status: 'equivocation', tdomain, treeSize };
  }

  // Tombstone — honoured ONLY after full verification + freshness ("a sufficiently
  // recent tombstone entry", waict-apis.md). Never a pre-crypto kill switch.
  if (isAllZero(parsed.head.entry.resourceHash)) return { status: 'tombstone', tdomain, root };

  // 2. Expected resource hash.
  if (policy.expectedResourceHash.length !== 32 || !bytesEqual(parsed.head.entry.resourceHash, policy.expectedResourceHash)) {
    return { status: 'rejected', reason: 'resource_mismatch' };
  }

  return { status: 'ok', tdomain, treeSize, witnessCount, root };
}
