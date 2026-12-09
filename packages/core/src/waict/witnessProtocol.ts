/**
 * The witness side of C2SP tlog-witness `add-checkpoint`: a log (or anyone) POSTs
 *
 *     old <size the witness last cosigned for this log>\n
 *     <base64 hash>\n            (a consistency proof from that size: 0 to 63 lines)
 *     \n
 *     <the checkpoint note, with its log signature(s)>
 *
 * and the witness answers with its cosignature line(s), or a status that says why not:
 * 400 malformed / old size above the checkpoint's; 404 an origin it does not witness;
 * 403 no valid signature from a trusted log key (or a line from a trusted key that does not
 * verify); 409 the old size is not the size it last cosigned (body: that size, then a
 * newline; `text/x.tlog.size`); 422 the checkpoint is not a consistent extension (bad
 * consistency proof, a proof from size 0, an empty tree with the wrong root, or the same
 * size with a different root). Pure: no I/O, no clock, no signing; the caller holds the
 * witness's state, persists `next` BEFORE answering, and signs (scripts/waict-witness.ts).
 *
 * The rules are C2SP tlog-witness (editor's copy, read 2026-12-09). This project's own
 * addition: if the trust list holds the post-quantum composite (0xc0) key for an origin,
 * only a valid composite signature counts (the no-downgrade rule of SPEC §5).
 */
import { parseCheckpoint } from './checkpoint';
import { bytesEqual, concatBytes, fromBase64, toBase64 } from './encoding';
import { rootHash, verifyConsistency } from './merkle';
import { ALG_HYBRID_ED25519_MLDSA65, parseNote, verifiedSigners, type VerifierKey } from './note';

/** C2SP: "The client MUST NOT send more than 63 consistency proof lines." */
export const MAX_PROOF_LINES = 63;
/** A cap on the request body this implementation reads (not set by C2SP). */
export const MAX_ADD_CHECKPOINT_BYTES = 64 * 1024;
export const TLOG_SIZE_CONTENT_TYPE = 'text/x.tlog.size';

export interface AddCheckpointRequest {
  oldSize: number;
  proof: Uint8Array[];
  /** The checkpoint note, exactly as sent. */
  checkpoint: string;
}

/** What a witness remembers per log: the latest checkpoint it cosigned. */
export interface WitnessLogState {
  origin: string;
  size: number;
  /** base64 root hash. */
  root: string;
}

export type WitnessAnswer =
  | { status: 200; origin: string; size: number; root: Uint8Array; text: string; next: WitnessLogState }
  | { status: 400 | 403 | 404 | 422; error: string }
  | { status: 409; error: string; body: string; contentType: typeof TLOG_SIZE_CONTENT_TYPE };

const decimal = /^(0|[1-9][0-9]*)$/;

/** Canonical standard base64 of exactly 32 bytes, or throw. */
function proofHash(line: string): Uint8Array {
  const h = fromBase64(line);
  if (h.length !== 32 || toBase64(h) !== line) throw new Error('a consistency proof line is not the canonical base64 of 32 bytes');
  return h;
}

/** Parse an add-checkpoint body. Throws (→ 400) if it is not one. */
export function parseAddCheckpoint(body: string): AddCheckpointRequest {
  if (body.length > MAX_ADD_CHECKPOINT_BYTES) throw new Error('request too large');
  const first = body.indexOf('\n');
  if (first < 0) throw new Error('no old size line');
  const oldLine = body.slice(0, first);
  if (!oldLine.startsWith('old ') || !decimal.test(oldLine.slice(4))) throw new Error('the first line must be "old <size>" (decimal, no leading zeros)');
  const oldSize = Number(oldLine.slice(4));
  if (!Number.isSafeInteger(oldSize)) throw new Error('old size out of range');
  const blank = body.indexOf('\n\n', first);
  if (blank < 0) throw new Error('no empty line before the checkpoint');
  const proofText = body.slice(first + 1, blank + 1);
  const proofLines = proofText === '' ? [] : proofText.slice(0, -1).split('\n');
  if (proofLines.length > MAX_PROOF_LINES) throw new Error(`more than ${MAX_PROOF_LINES} consistency proof lines`);
  const proof = proofLines.map(proofHash);
  const checkpoint = body.slice(blank + 2);
  parseNote(checkpoint); // a note, ending in a newline, with at least one signature line
  return { oldSize, proof, checkpoint };
}

/** The request body for a checkpoint, from the size the witness last cosigned. */
export function formatAddCheckpoint(oldSize: number, proof: readonly Uint8Array[], checkpoint: string): string {
  if (!Number.isSafeInteger(oldSize) || oldSize < 0) throw new Error('old size');
  if (proof.length > MAX_PROOF_LINES) throw new Error('proof too long');
  return `old ${oldSize}\n${proof.map((h) => `${toBase64(h)}\n`).join('')}\n${checkpoint}`;
}

/**
 * Decide an add-checkpoint request. `logs`: the log keys this witness trusts (any origin);
 * `state(origin)`: what it last cosigned for that origin, or null if never.
 */
export function witnessAddCheckpoint(
  body: string,
  logs: readonly VerifierKey[],
  state: (origin: string) => WitnessLogState | null,
): WitnessAnswer {
  let req: AddCheckpointRequest;
  let text: string;
  let cp: { origin: string; size: number; root: Uint8Array };
  try {
    req = parseAddCheckpoint(body);
    text = parseNote(req.checkpoint).text;
    cp = parseCheckpoint(text);
  } catch (e) {
    return { status: 400, error: (e as Error).message };
  }

  // 404: an origin this witness does not witness.
  const trusted = logs.filter((k) => k.name === cp.origin);
  if (trusted.length === 0) return { status: 404, error: `unknown log ${cp.origin}` };

  // 403: no valid trusted signature, or a trusted key's line that does not verify.
  const { signatures } = parseNote(req.checkpoint);
  for (const s of signatures) {
    const k = trusted.find((v) => v.name === s.name && bytesEqual(v.keyHash, s.keyHash));
    if (!k) continue; // C2SP: ignore signatures from unknown keys
    const line = `— ${s.name} ${toBase64(concatBytes(s.keyHash, s.body))}\n`;
    if (verifiedSigners(`${text}\n${line}`, [k]).length === 0) return { status: 403, error: `the signature from ${k.name} does not verify` };
  }
  const requireComposite = trusted.some((k) => k.alg === ALG_HYBRID_ED25519_MLDSA65);
  const signed = verifiedSigners(req.checkpoint, trusted).some((k) => !requireComposite || k.alg === ALG_HYBRID_ED25519_MLDSA65);
  if (!signed) return { status: 403, error: requireComposite ? `no post-quantum (composite) signature from ${cp.origin}` : `no trusted signature from ${cp.origin}` };

  // 400: the old size must not exceed the checkpoint's.
  if (req.oldSize > cp.size) return { status: 400, error: `old size ${req.oldSize} is above the checkpoint size ${cp.size}` };

  // 409: the old size must be the size this witness last cosigned for the log (0 if never).
  const last = state(cp.origin);
  const lastSize = last?.size ?? 0;
  if (req.oldSize !== lastSize) {
    return { status: 409, error: `this witness last cosigned size ${lastSize}`, body: `${lastSize}\n`, contentType: TLOG_SIZE_CONTENT_TYPE };
  }

  // 422: a consistent extension of what it cosigned before.
  if (cp.size === 0 && !bytesEqual(cp.root, rootHash([]))) return { status: 422, error: 'an empty tree must have the empty-tree root' };
  if (req.oldSize === 0) {
    if (req.proof.length !== 0) return { status: 422, error: 'a proof from size 0 must be empty' };
  } else {
    const lastRoot = fromBase64(last!.root);
    if (req.oldSize === cp.size) {
      if (!bytesEqual(lastRoot, cp.root)) return { status: 422, error: `a different tree of size ${cp.size} than the one this witness cosigned` };
      if (req.proof.length !== 0) return { status: 422, error: 'a proof between equal sizes must be empty' };
    } else if (!verifyConsistency(req.oldSize, cp.size, lastRoot, cp.root, req.proof)) {
      return { status: 422, error: `the consistency proof from ${req.oldSize} to ${cp.size} does not verify` };
    }
  }
  return { status: 200, origin: cp.origin, size: cp.size, root: cp.root, text, next: { origin: cp.origin, size: cp.size, root: toBase64(cp.root) } };
}
