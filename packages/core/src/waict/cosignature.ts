/**
 * Witness cosignatures (https://c2sp.org/tlog-cosignature, cosignature/v1) —
 * a witness's statement that it saw this checkpoint and that it is consistent
 * with every earlier one it saw (v5.28).
 *
 *   signed message = "cosignature/v1\ntime <unix seconds>\n" || checkpoint text
 *   signature line = "— <name> <base64(key hash || timestamp (8 bytes, BE) || Ed25519 signature)>"
 *   key hash uses algorithm byte 0x04.
 */
import { bytesEqual, concatBytes, toBase64, utf8ToBytes } from './encoding';
import {
  ALG_COSIGNATURE_V1,
  ALG_COSIGNATURE_HYBRID,
  parseNote,
  verifyEd25519,
  verifyHybridCosign,
  type Signer,
  type VerifierKey,
} from './note';

const ED_COSIG_BODY_LEN = 8 + 64; // timestamp ‖ ed25519 (keyHash already stripped by parseNote)
const HYBRID_COSIG_BODY_LEN = 8 + 64 + 3309; // timestamp ‖ ed25519 ‖ ml-dsa-65 = 3381

const DASH = '— ';

export function cosignedMessage(timestamp: number, checkpointText: string): Uint8Array {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('cosignature: bad timestamp');
  return utf8ToBytes(`cosignature/v1\ntime ${timestamp}\n${checkpointText}`);
}

function cosignLineWith(witness: Signer, checkpointText: string, timestamp: number): string {
  const ts = new Uint8Array(8);
  new DataView(ts.buffer).setBigUint64(0, BigInt(timestamp), false);
  const sig = witness.sign(cosignedMessage(timestamp, checkpointText));
  return `${DASH}${witness.name} ${toBase64(concatBytes(witness.keyHash, ts, sig))}\n`;
}

/** The classical (0x04) signature line a witness adds to a checkpoint note. */
export function cosignLine(witness: Signer, checkpointText: string, timestamp: number): string {
  if (witness.alg !== ALG_COSIGNATURE_V1) throw new Error('a 0x04 witness signs with algorithm 0x04');
  return cosignLineWith(witness, checkpointText, timestamp);
}

/** The post-quantum (0xc4) hybrid cosignature line a witness adds to a checkpoint note. */
export function cosignLineHybrid(witness: Signer, checkpointText: string, timestamp: number): string {
  if (witness.alg !== ALG_COSIGNATURE_HYBRID) throw new Error('a hybrid witness signs with algorithm 0xc4');
  return cosignLineWith(witness, checkpointText, timestamp);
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
  /** `0x04` (classical) or `0xc4` (post-quantum hybrid). */
  alg: number;
}

/**
 * The known witnesses whose cosignature on this note is valid, with the time each stated.
 * Handles classical `0x04` and post-quantum hybrid `0xc4`; a `0xc0` (note) key is NOT a
 * witness and is skipped. No-downgrade and distinct-witness counting are the caller's
 * (see `policy.ts`), which has the full trust list.
 */
export function verifiedCosignatures(note: string, witnesses: readonly VerifierKey[]): ValidCosignature[] {
  const { text, signatures } = parseNote(note);
  const out: ValidCosignature[] = [];
  for (const w of witnesses) {
    const hybrid = w.alg === ALG_COSIGNATURE_HYBRID;
    if (w.alg !== ALG_COSIGNATURE_V1 && !hybrid) continue;
    const bodyLen = hybrid ? HYBRID_COSIG_BODY_LEN : ED_COSIG_BODY_LEN;
    for (const s of signatures) {
      if (s.name !== w.name || !bytesEqual(s.keyHash, w.keyHash) || s.body.length !== bodyLen) continue;
      const timestamp = Number(new DataView(s.body.buffer, s.body.byteOffset, 8).getBigUint64(0, false));
      if (!Number.isSafeInteger(timestamp)) continue;
      const msg = cosignedMessage(timestamp, text);
      const ok = hybrid ? verifyHybridCosign(w.pub, msg, s.body.slice(8)) : verifyEd25519(w.pub, msg, s.body.slice(8));
      if (ok) {
        out.push({ witness: w.name, timestamp, keyB64: toBase64(w.pub), alg: w.alg });
        break;
      }
    }
  }
  return out;
}
