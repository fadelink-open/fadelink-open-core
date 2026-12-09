/**
 * WAICT witness cosignatures — the `waict-cosignature/v1` signed-note format
 * (type `0x06`) from waict-wg/waict-transparency-spec (`waict-apis.md`,
 * `/upload-cosignature`), plus a **post-quantum profile** (`0xc6`) that WAICT does
 * not have: the SAME statement, signed with a hybrid Ed25519 + ML-DSA-65 composite
 * valid only if BOTH halves verify.
 *
 * WAICT today signs its prefix-tree root with Ed25519 only; this file is the
 * runnable demonstration of the profile proposed in
 * `proposals/waict-pq-signature-profile.md`.
 *
 * Signed message (both algorithms sign exactly these bytes):
 *     waict-cosignature/v1
 *     time <seconds>
 *     <tdomain>/prefix-tree
 *     <N>
 *     <root base64>
 *   (with a trailing newline — `<root>` line ends in U+000A).
 * Signature line:  "— <name> base64(keyHash ‖ u64be(time) ‖ sig)".
 *   0x06  sig = ed25519(64)                       keyHash alg byte 0x06
 *   0xc6  sig = ed25519(64) ‖ ml-dsa-65(3309)     keyHash alg byte 0xc6, over the 1984-byte composite key
 *
 * NOTE: `0x06` is the byte WAICT's draft uses (its codepoint is a TODO there). C2SP's
 * signed-note registry assigns `0x06` to the ML-DSA-44 checkpoint cosignature, which
 * this repository uses on its own log (note.ts); the two never meet, since each path
 * checks key and body lengths. `0xc6` is self-assigned and unregistered (the registry
 * has no private-use range). The format matches WAICT's spec text but has no
 * cross-implementation KATs yet (unlike the MPT, which does).
 */
import { ed25519 } from '@noble/curves/ed25519';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { bytesEqual, concatBytes, fromBase64, toBase64, utf8ToBytes } from './encoding';
import { keyHash, verifyEd25519 } from './note';

export const ALG_WAICT_COSIGNATURE_V1 = 0x06;
/** Self-assigned, unregistered: hybrid Ed25519 + ML-DSA-65 cosignature (this project's proposal). */
export const ALG_WAICT_COSIGNATURE_HYBRID = 0xc6;

const ED_SIG_LEN = 64;
const MLDSA65_PUB_LEN = 1952;
const MLDSA65_SIG_LEN = 3309;
const ED_BODY_LEN = 4 + 8 + ED_SIG_LEN; // keyHash ‖ time ‖ ed25519
const HYBRID_BODY_LEN = ED_BODY_LEN + MLDSA65_SIG_LEN;

/** Domain-separates the ML-DSA half of a cosignature from the `0xc0` hybrid note. */
const MLDSA_COSIG_CONTEXT = utf8ToBytes('fadelink/waict-cosignature-hybrid/v1');

function u64be(n: number): Uint8Array {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('waict-cosignature: bad timestamp');
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

/** FIPS 204 external message: 0x00 ‖ len(ctx) ‖ ctx ‖ M. */
function mldsaExternal(message: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0x00, MLDSA_COSIG_CONTEXT.length), MLDSA_COSIG_CONTEXT, message);
}

/** The exact bytes a witness signs. */
export function waictCosignedMessage(
  timestamp: number,
  tdomain: string,
  treeSize: number,
  rootBase64: string,
): Uint8Array {
  if (!Number.isSafeInteger(treeSize) || treeSize < 0) throw new Error('waict-cosignature: bad N');
  return utf8ToBytes(
    `waict-cosignature/v1\ntime ${timestamp}\n${tdomain}/prefix-tree\n${treeSize}\n${rootBase64}\n`,
  );
}

/**
 * Role-specific HKDF salt for the 0xc6 witness key. Distinct from the 0xc0 note key
 * (`fadelink/hybrid-note/v1`), so one master seed reused across roles still yields
 * unrelated keys in each role. (The own-log witness key is ML-DSA-44, generated
 * directly from its seed as FIPS 204 specifies.) (Signing side only: verifiers use published keys.)
 */
const WAICT_COSIG_KEY_SALT = utf8ToBytes('fadelink/hybrid-waict-cosignature/v1');

/** Derive the hybrid witness halves + composite key for the 0xc6 role. */
function deriveHybrid(seed: Uint8Array): {
  edSeed: Uint8Array;
  mldsaSecret: Uint8Array;
  pub: Uint8Array;
} {
  if (seed.length !== 32) throw new Error('waict-cosignature: a hybrid witness seed is 32 bytes');
  const edSeed = hkdf(sha256, seed, WAICT_COSIG_KEY_SALT, utf8ToBytes('ed25519'), 32);
  const mldsaSeed = hkdf(sha256, seed, WAICT_COSIG_KEY_SALT, utf8ToBytes('ml-dsa-65'), 32);
  const mldsa = ml_dsa65.keygen(mldsaSeed);
  return { edSeed, mldsaSecret: mldsa.secretKey, pub: concatBytes(ed25519.getPublicKey(edSeed), mldsa.publicKey) };
}

/** Composite public key (`ed25519Pub(32) ‖ mlDsa65Pub(1952)` = 1984 bytes) for a 0xc6 witness seed. */
export function waictHybridWitnessPublicKey(seed: Uint8Array): Uint8Array {
  return deriveHybrid(seed).pub;
}

interface ParsedLine {
  name: string;
  body: Uint8Array; // keyHash ‖ time ‖ sig...
}

function parseCosignLine(line: string): ParsedLine | null {
  if (!line.startsWith('— ')) return null;
  const rest = line.replace(/\n$/, '').slice(2);
  const sp = rest.indexOf(' ');
  if (sp < 0) return null;
  const name = rest.slice(0, sp);
  try {
    return { name, body: fromBase64(rest.slice(sp + 1)) };
  } catch {
    return null;
  }
}

/** A classical `0x06` cosignature line over the prefix-tree statement. */
export function waictCosignLineEd25519(
  name: string,
  seed: Uint8Array,
  timestamp: number,
  tdomain: string,
  treeSize: number,
  rootBase64: string,
): string {
  const pub = ed25519.getPublicKey(seed);
  const kh = keyHash(name, ALG_WAICT_COSIGNATURE_V1, pub);
  const msg = waictCosignedMessage(timestamp, tdomain, treeSize, rootBase64);
  const sig = ed25519.sign(msg, seed);
  return `— ${name} ${toBase64(concatBytes(kh, u64be(timestamp), sig))}\n`;
}

/** The post-quantum `0xc6` hybrid cosignature line over the same statement. */
export function waictCosignLineHybrid(
  name: string,
  seed: Uint8Array,
  timestamp: number,
  tdomain: string,
  treeSize: number,
  rootBase64: string,
): string {
  const { edSeed, mldsaSecret, pub } = deriveHybrid(seed);
  const kh = keyHash(name, ALG_WAICT_COSIGNATURE_HYBRID, pub);
  const msg = waictCosignedMessage(timestamp, tdomain, treeSize, rootBase64);
  const edSig = ed25519.sign(msg, edSeed);
  const mldsaSig = ml_dsa65.sign(mldsaSecret, mldsaExternal(msg));
  return `— ${name} ${toBase64(concatBytes(kh, u64be(timestamp), edSig, mldsaSig))}\n`;
}

/**
 * Verify a classical `0x06` cosignature. Returns the stated timestamp, or null.
 * `pub` is the 32-byte Ed25519 cosigner key.
 */
export function verifyWaictCosignatureEd25519(
  line: string,
  key: { name: string; pub: Uint8Array },
  tdomain: string,
  treeSize: number,
  rootBase64: string,
): number | null {
  const p = parseCosignLine(line);
  if (!p || p.name !== key.name || p.body.length !== ED_BODY_LEN) return null;
  if (!bytesEqual(p.body.subarray(0, 4), keyHash(key.name, ALG_WAICT_COSIGNATURE_V1, key.pub))) return null;
  const timestamp = Number(new DataView(p.body.buffer, p.body.byteOffset + 4, 8).getBigUint64(0, false));
  if (!Number.isSafeInteger(timestamp)) return null;
  const sig = p.body.subarray(12, 12 + ED_SIG_LEN);
  const msg = waictCosignedMessage(timestamp, tdomain, treeSize, rootBase64);
  return verifyEd25519(key.pub, msg, sig) ? timestamp : null;
}

/**
 * Verify a post-quantum `0xc6` hybrid cosignature. Valid ONLY if BOTH halves
 * verify. `pub` is the 1984-byte composite key. A bare `0x06` (Ed25519-only) line
 * is rejected under a hybrid key — the no-downgrade rule — because its body length
 * never matches {@link HYBRID_BODY_LEN}.
 */
export function verifyWaictCosignatureHybrid(
  line: string,
  key: { name: string; pub: Uint8Array },
  tdomain: string,
  treeSize: number,
  rootBase64: string,
): number | null {
  const p = parseCosignLine(line);
  if (!p || p.name !== key.name || p.body.length !== HYBRID_BODY_LEN) return null;
  // The trusted composite key must be EXACTLY ed25519(32) ‖ ml-dsa-65(1952) before we
  // split it; a short key would otherwise yield truncated sub-slices.
  if (key.pub.length !== 32 + MLDSA65_PUB_LEN) return null;
  if (!bytesEqual(p.body.subarray(0, 4), keyHash(key.name, ALG_WAICT_COSIGNATURE_HYBRID, key.pub))) return null;
  const timestamp = Number(new DataView(p.body.buffer, p.body.byteOffset + 4, 8).getBigUint64(0, false));
  if (!Number.isSafeInteger(timestamp)) return null;
  const edSig = p.body.subarray(12, 12 + ED_SIG_LEN);
  const mldsaSig = p.body.subarray(12 + ED_SIG_LEN, 12 + ED_SIG_LEN + MLDSA65_SIG_LEN);
  const edPub = key.pub.subarray(0, 32);
  const mldsaPub = key.pub.subarray(32, 32 + MLDSA65_PUB_LEN);
  const msg = waictCosignedMessage(timestamp, tdomain, treeSize, rootBase64);
  let mldsaOk = false;
  try {
    mldsaOk = ml_dsa65.verify(mldsaPub, mldsaExternal(msg), mldsaSig);
  } catch {
    mldsaOk = false;
  }
  return verifyEd25519(edPub, msg, edSig) && mldsaOk ? timestamp : null;
}
