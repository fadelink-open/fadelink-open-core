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
import { ALG_COSIGNATURE_V1, parseNote, verifyEd25519, type Signer, type VerifierKey } from './note';

const DASH = '— ';

export function cosignedMessage(timestamp: number, checkpointText: string): Uint8Array {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error('cosignature: bad timestamp');
  return utf8ToBytes(`cosignature/v1\ntime ${timestamp}\n${checkpointText}`);
}

/** The signature line a witness adds to a checkpoint note. */
export function cosignLine(witness: Signer, checkpointText: string, timestamp: number): string {
  if (witness.alg !== ALG_COSIGNATURE_V1) throw new Error('a witness signs with algorithm 0x04');
  const ts = new Uint8Array(8);
  new DataView(ts.buffer).setBigUint64(0, BigInt(timestamp), false);
  const sig = witness.sign(cosignedMessage(timestamp, checkpointText));
  return `${DASH}${witness.name} ${toBase64(concatBytes(witness.keyHash, ts, sig))}\n`;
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
}

/** The known witnesses whose cosignature on this note is valid, with the time each stated. */
export function verifiedCosignatures(note: string, witnesses: readonly VerifierKey[]): ValidCosignature[] {
  const { text, signatures } = parseNote(note);
  const out: ValidCosignature[] = [];
  for (const w of witnesses) {
    if (w.alg !== ALG_COSIGNATURE_V1) continue;
    for (const s of signatures) {
      if (s.name !== w.name || !bytesEqual(s.keyHash, w.keyHash) || s.body.length !== 72) continue;
      const timestamp = Number(new DataView(s.body.buffer, s.body.byteOffset, 8).getBigUint64(0, false));
      if (!Number.isSafeInteger(timestamp)) continue;
      if (verifyEd25519(w.pub, cosignedMessage(timestamp, text), s.body.slice(8))) {
        out.push({ witness: w.name, timestamp });
        break;
      }
    }
  }
  return out;
}
