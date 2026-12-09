/**
 * Witness cosignatures (https://c2sp.org/tlog-cosignature) — a witness's statement that
 * it saw this checkpoint and that it is consistent with every earlier one it saw.
 * Two standard algorithms, both from C2SP:
 *
 *   0x04 Ed25519:    signed = "cosignature/v1\ntime <unix seconds>\n" || checkpoint text
 *   0x06 ML-DSA-44:  signed = CosignedSubtree (binary, below), FIPS 204 pure, empty context
 *
 *   signature line = "— <name> <base64(key hash || timestamp (8 bytes, BE) || signature)>"
 *
 * A post-quantum witness may hold both keys under one name; then policy.ts counts it only
 * when BOTH lines verify (two standard signatures, not a composite).
 */
import { bytesEqual, concatBytes, fromBase64, toBase64, utf8ToBytes } from './encoding';
import {
  ALG_COSIGNATURE_V1,
  ALG_COSIGNATURE_MLDSA44,
  MLDSA44_SIG_LEN,
  parseNote,
  verifyEd25519,
  verifyMlDsa44,
  type Signer,
  type VerifierKey,
} from './note';

const ED_COSIG_BODY_LEN = 8 + 64; // timestamp ‖ ed25519 (keyHash already stripped by parseNote)
const MLDSA44_COSIG_BODY_LEN = 8 + MLDSA44_SIG_LEN; // timestamp ‖ ml-dsa-44 = 2428

const DASH = '— ';

export function cosignedMessage(timestamp: number, checkpointText: string): Uint8Array {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('cosignature: bad timestamp');
  return utf8ToBytes(`cosignature/v1\ntime ${timestamp}\n${checkpointText}`);
}

const SUBTREE_LABEL = utf8ToBytes('subtree/v1\n\0'); // 12 bytes
const u64 = (n: number): Uint8Array => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
};
const opaque8 = (b: Uint8Array): Uint8Array => {
  if (b.length < 1 || b.length > 255) throw new Error('cosignature: a name or origin must be 1 to 255 bytes');
  return concatBytes(new Uint8Array([b.length]), b);
};

/**
 * The `CosignedSubtree` structure an ML-DSA-44 cosigner signs (tlog-cosignature), for a
 * CHECKPOINT cosignature: start = 0, end = tree size, hash = the tree's root.
 */
export function cosignedSubtreeMessage(cosignerName: string, timestamp: number, origin: string, size: number, root: Uint8Array): Uint8Array {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('cosignature: bad timestamp');
  if (!Number.isSafeInteger(size) || size < 0) throw new Error('cosignature: bad tree size');
  if (root.length !== 32) throw new Error('cosignature: the hash is 32 bytes');
  return concatBytes(SUBTREE_LABEL, opaque8(utf8ToBytes(cosignerName)), u64(timestamp), opaque8(utf8ToBytes(origin)), u64(0), u64(size), root);
}

/**
 * The first three lines of a checkpoint (origin, size, root): what an ML-DSA-44
 * checkpoint cosignature covers (extension lines are not signed, per tlog-checkpoint).
 * null if they are not a well-formed checkpoint head.
 */
function checkpointHead(text: string): { origin: string; size: number; root: Uint8Array } | null {
  const lines = text.split('\n');
  if (lines.length < 4) return null;
  const [origin, size, rootB64] = lines as [string, string, string];
  if (!origin || !/^(0|[1-9][0-9]{0,15})$/.test(size)) return null;
  const n = Number(size);
  if (!Number.isSafeInteger(n)) return null;
  try {
    const root = fromBase64(rootB64);
    return root.length === 32 ? { origin, size: n, root } : null;
  } catch {
    return null;
  }
}

/** The message a witness of algorithm `alg` signs for this checkpoint at `timestamp`. */
function messageFor(alg: number, name: string, timestamp: number, checkpointText: string): Uint8Array | null {
  if (alg === ALG_COSIGNATURE_V1) return cosignedMessage(timestamp, checkpointText);
  const head = checkpointHead(checkpointText);
  if (!head) return null;
  try {
    return cosignedSubtreeMessage(name, timestamp, head.origin, head.size, head.root);
  } catch {
    return null;
  }
}

/** The signature line a witness (0x04 Ed25519 or 0x06 ML-DSA-44) adds to a checkpoint note. */
export function cosignLine(witness: Signer, checkpointText: string, timestamp: number): string {
  if (witness.alg !== ALG_COSIGNATURE_V1 && witness.alg !== ALG_COSIGNATURE_MLDSA44) {
    throw new Error('a witness signs with algorithm 0x04 (Ed25519) or 0x06 (ML-DSA-44)');
  }
  const msg = messageFor(witness.alg, witness.name, timestamp, checkpointText);
  if (!msg) throw new Error('cosignature: not a checkpoint');
  const sig = witness.sign(msg);
  return `${DASH}${witness.name} ${toBase64(concatBytes(witness.keyHash, u64(timestamp), sig))}\n`;
}

/** Add cosignature lines to a signed checkpoint note. */
export function addCosignatures(note: string, lines: readonly string[]): string {
  parseNote(note);
  return note + lines.join('');
}

export interface ValidCosignature {
  witness: string;
  /** Unix seconds, as the witness stated it. */
  timestamp: number;
  /** Base64 of the witness public key that verified — for de-duplication by key. */
  keyB64: string;
  /** `0x04` (Ed25519) or `0x06` (ML-DSA-44). */
  alg: number;
}

/**
 * The known witness KEYS whose cosignature on this note is valid, with the time each
 * stated (one entry per key at most). Handles `0x04` and `0x06`; a log key (`0x01`,
 * `0xc0`) is NOT a witness and is skipped. Pairing a name's two keys, no-downgrade and
 * distinct-witness counting are the caller's (see `policy.ts`), which has the trust list.
 *
 * `acceptTime`, if given, skips a valid line whose timestamp it refuses and keeps
 * looking: a key counts when SOME line of it verifies with an acceptable time (SPEC §10
 * step 2), so a stale line before a fresh one from the same key does not hide it.
 */
export function verifiedCosignatures(
  note: string,
  witnesses: readonly VerifierKey[],
  acceptTime: (timestamp: number) => boolean = () => true,
): ValidCosignature[] {
  const { text, signatures } = parseNote(note);
  const out: ValidCosignature[] = [];
  for (const w of witnesses) {
    const pq = w.alg === ALG_COSIGNATURE_MLDSA44;
    if (w.alg !== ALG_COSIGNATURE_V1 && !pq) continue;
    const bodyLen = pq ? MLDSA44_COSIG_BODY_LEN : ED_COSIG_BODY_LEN;
    for (const s of signatures) {
      if (s.name !== w.name || !bytesEqual(s.keyHash, w.keyHash) || s.body.length !== bodyLen) continue;
      const timestamp = Number(new DataView(s.body.buffer, s.body.byteOffset, 8).getBigUint64(0, false));
      if (!Number.isSafeInteger(timestamp) || !acceptTime(timestamp)) continue;
      const msg = messageFor(w.alg, w.name, timestamp, text);
      if (!msg) continue;
      const ok = pq ? verifyMlDsa44(w.pub, msg, s.body.slice(8)) : verifyEd25519(w.pub, msg, s.body.slice(8));
      if (ok) {
        out.push({ witness: w.name, timestamp, keyB64: toBase64(w.pub), alg: w.alg });
        break;
      }
    }
  }
  return out;
}

/**
 * Which valid cosignatures COUNT, by the pairing rule (SPEC §10 step 2): a witness NAME
 * enrolled with an ML-DSA-44 (0x06) key counts only if a 0x06 line of that name verified
 * AND, when the name also has an Ed25519 (0x04) key enrolled, a 0x04 line verified too.
 * So stripping either line of a post-quantum witness removes it (no downgrade to
 * Ed25519 alone, and no reliance on ML-DSA-44 alone where the operator enrolled both).
 * A name with only 0x04 keys counts on a 0x04 line. Pass only FRESH cosignatures.
 */
export function countableCosignatures(fresh: readonly ValidCosignature[], enrolled: readonly VerifierKey[]): ValidCosignature[] {
  const pqNames = new Set(enrolled.filter((w) => w.alg === ALG_COSIGNATURE_MLDSA44).map((w) => w.name));
  const edNames = new Set(enrolled.filter((w) => w.alg === ALG_COSIGNATURE_V1).map((w) => w.name));
  return fresh.filter((c) => {
    if (!pqNames.has(c.witness)) return c.alg === ALG_COSIGNATURE_V1;
    const hasPq = fresh.some((x) => x.witness === c.witness && x.alg === ALG_COSIGNATURE_MLDSA44);
    const hasEd = !edNames.has(c.witness) || fresh.some((x) => x.witness === c.witness && x.alg === ALG_COSIGNATURE_V1);
    return hasPq && hasEd;
  });
}
