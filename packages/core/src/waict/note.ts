/**
 * C2SP signed notes (https://c2sp.org/signed-note) — the envelope the log's
 * checkpoints and the witnesses' cosignatures travel in (v5.28). Byte-compatible
 * with golang.org/x/mod/sumdb/note, so standard tooling verifies our log.
 *
 *   <text, every line ending "\n">
 *   "\n"
 *   — <key name> <base64(key hash (4 bytes) || signature)>\n   (one or more)
 *
 * key hash = SHA-256(name || "\n" || algorithm byte || public key)[:4]
 * verifier key = "<name>+<key hash, 8 hex>+<base64(algorithm byte || public key)>"
 * Algorithm 0x01 is Ed25519 over the text; 0x04 is a cosignature/v1 (cosignature.ts).
 *
 * Ed25519 verification is strict (zip215: false), as everywhere in this product:
 * the lenient default accepts small-order keys under which a signature can be
 * forged for any message (tests/ed25519Strict.test.ts).
 */
import { ed25519 } from '@noble/curves/ed25519';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { sha256 } from '@noble/hashes/sha256';
import { hkdf } from '@noble/hashes/hkdf';
import { bytesEqual, concatBytes, fromBase64, toBase64, utf8ToBytes } from './encoding';

export const ALG_ED25519 = 0x01;
export const ALG_COSIGNATURE_V1 = 0x04;
/**
 * FadeLink private-use algorithm (v5.29): a COMPOSITE Ed25519 + ML-DSA-65
 * signature over the note text, for the long-lived verifiable artifacts (the
 * transparency log's checkpoint) that must stay forgery-proof for years — past a
 * cryptographically-relevant quantum computer. The verifier key is
 * `ed25519Pub(32) ‖ mlDsa65Pub(1952)`; the signature is
 * `ed25519Sig(64) ‖ mlDsa65Sig(3309)`; it is valid ONLY if BOTH halves verify.
 *
 * It is ADDITIVE to the C2SP signed-note registry (standard tooling ignores an
 * algorithm byte it does not know, so a note may still carry a plain 0x01 line for
 * Go/sumdb interop). 0xc0 is self-assigned in the high (private-use) range and is
 * documented here and in docs/PQ_SIGNATURES_DESIGN.md.
 *
 * THE RULE THAT MAKES THE PQ GUARANTEE REAL: a verifier that pins a composite key
 * must REQUIRE this line and never accept a bare Ed25519 (0x01) line in its place.
 * Otherwise a future classical forger forges the 0x01 line, strips the composite,
 * and the hybrid buys nothing. Enforced in policy.ts and the Verify extension.
 */
export const ALG_HYBRID_ED25519_MLDSA65 = 0xc0;
/**
 * Private-use: a post-quantum witness cosignature — a composite Ed25519 + ML-DSA-65
 * over the `cosignature/v1` statement, valid only if BOTH halves verify. It is the
 * hybrid counterpart of `0x04`, as `0xc0` is of `0x01`. Witness-only: it is NOT a log
 * signer (see `verifiedSigners`), and `0xc0` is NOT a witness (see `verifiedCosignatures`).
 * Unregistered. Added in the open core only (owner-authorised 2026-12-08); main keeps
 * Ed25519 witnesses by design, so this forks `note.ts`/`cosignature.ts`/`policy.ts`.
 */
export const ALG_COSIGNATURE_HYBRID = 0xc4;

// Fixed byte lengths for the composite algorithm.
const ED_PUB_LEN = 32;
const ED_SIG_LEN = 64;
const MLDSA65_PUB_LEN = 1952;
const MLDSA65_SIG_LEN = 3309;
export const HYBRID_PUB_LEN = ED_PUB_LEN + MLDSA65_PUB_LEN; // 1984
export const HYBRID_SIG_LEN = ED_SIG_LEN + MLDSA65_SIG_LEN; // 3373

/**
 * The ML-DSA half signs the FIPS 204 *external* message, not the raw note.
 *
 * `@noble/post-quantum` exposes only ML-DSA.Sign/Verify_**internal** (it operates on
 * the message bytes directly). A conforming FIPS 204 verifier runs the *external*
 * interface `ML-DSA.Verify(pk, M, ctx)`, which first forms
 * `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M` and verifies THAT. So we build `M'` ourselves and
 * feed it to the internal routine — then any standards-conforming ML-DSA verifier
 * that uses this context accepts our signature (confirmed against NIST ACVP's
 * external/pure vectors). The context also domain-separates the ML-DSA half from any
 * other ML-DSA use. ctx must be ≤ 255 bytes.
 */
const MLDSA_CONTEXT = utf8ToBytes('fadelink/hybrid-note/v1');
function mldsaExternalMessage(m: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([0x00, MLDSA_CONTEXT.length]), MLDSA_CONTEXT, m);
}

const DASH = '— ';
const MAX_SIGNATURES = 100;

export type NoteAlg =
  | typeof ALG_ED25519
  | typeof ALG_COSIGNATURE_V1
  | typeof ALG_HYBRID_ED25519_MLDSA65
  | typeof ALG_COSIGNATURE_HYBRID;

export interface VerifierKey {
  name: string;
  alg: NoteAlg;
  pub: Uint8Array;
  keyHash: Uint8Array;
}

export interface Signer extends VerifierKey {
  sign(message: Uint8Array): Uint8Array;
}

/** A key name: non-empty, no "+", no whitespace (C2SP). */
export function validKeyName(name: string): boolean {
  return name.length > 0 && utf8ToBytes(name).length <= 256 && !/[+\s]/.test(name) && !/[\u0000-\u001f\u007f]/.test(name);
}

export function keyHash(name: string, alg: number, pub: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8ToBytes(name), new Uint8Array([0x0a, alg]), pub)).slice(0, 4);
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export function formatVerifierKey(k: Pick<VerifierKey, 'name' | 'alg' | 'pub'>): string {
  return `${k.name}+${hex(keyHash(k.name, k.alg, k.pub))}+${toBase64(concatBytes(new Uint8Array([k.alg]), k.pub))}`;
}

/** Parse "<name>+<hash>+<key>". Throws on anything malformed or inconsistent. */
export function parseVerifierKey(vkey: string): VerifierKey {
  // Standard base64 can contain "+", so only the first two separate fields.
  const parts = vkey.split('+');
  if (parts.length < 3) throw new Error('verifier key: want name+hash+key');
  const [name, h] = parts as [string, string];
  const k = parts.slice(2).join('+');
  if (!validKeyName(name) || !/^[0-9a-f]{8}$/.test(h)) throw new Error('verifier key: bad name or hash');
  const raw = fromBase64(k);
  const alg = raw[0];
  const okEdLike = (alg === ALG_ED25519 || alg === ALG_COSIGNATURE_V1) && raw.length === 33;
  const okHybrid =
    (alg === ALG_HYBRID_ED25519_MLDSA65 || alg === ALG_COSIGNATURE_HYBRID) && raw.length === 1 + HYBRID_PUB_LEN;
  if (!okEdLike && !okHybrid) throw new Error('verifier key: unknown algorithm or wrong key length');
  const pub = raw.slice(1);
  const kh = keyHash(name, alg, pub);
  if (hex(kh) !== h) throw new Error('verifier key: hash does not match the key');
  return { name, alg: alg as NoteAlg, pub, keyHash: kh };
}

/** A signer from a 32-byte seed. Ed25519/cosignature by default; 0xc0 = composite hybrid. */
export function signerFromSeed(name: string, seed: Uint8Array, alg: NoteAlg = ALG_ED25519): Signer {
  if (alg === ALG_HYBRID_ED25519_MLDSA65) return hybridSignerFromSeed(name, seed);
  if (alg === ALG_COSIGNATURE_HYBRID) return hybridCosignerFromSeed(name, seed);
  if (!validKeyName(name)) throw new Error('bad key name');
  if (seed.length !== 32) throw new Error('an Ed25519 seed is 32 bytes');
  const pub = ed25519.getPublicKey(seed);
  return { name, alg, pub, keyHash: keyHash(name, alg, pub), sign: (m) => ed25519.sign(m, seed) };
}

/**
 * The Go note package's private key text: "PRIVATE+KEY+<name>+<hash>+<base64(alg || seed)>".
 * A composite (0xc0) key still stores one 32-byte master seed; both halves derive from it.
 */
export function formatPrivateKey(name: string, seed: Uint8Array, alg: NoteAlg = ALG_ED25519): string {
  const s = signerFromSeed(name, seed, alg);
  return `PRIVATE+KEY+${name}+${hex(s.keyHash)}+${toBase64(concatBytes(new Uint8Array([alg]), seed))}`;
}

export function parsePrivateKey(text: string): Signer {
  const parts = text.trim().split('+');
  if (parts.length < 5 || parts[0] !== 'PRIVATE' || parts[1] !== 'KEY') throw new Error('private key: want PRIVATE+KEY+name+hash+key');
  const raw = fromBase64(parts.slice(4).join('+'));
  const alg = raw[0];
  if (
    (alg !== ALG_ED25519 && alg !== ALG_COSIGNATURE_V1 && alg !== ALG_HYBRID_ED25519_MLDSA65 && alg !== ALG_COSIGNATURE_HYBRID) ||
    raw.length !== 33
  ) {
    throw new Error('private key: not a 32-byte note seed');
  }
  const s = signerFromSeed(parts[2]!, raw.slice(1), alg as NoteAlg);
  if (hex(s.keyHash) !== parts[3]) throw new Error('private key: hash does not match');
  return s;
}

export function verifyEd25519(pub: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  try {
    return sig.length === 64 && ed25519.verify(sig, message, pub, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * Derive the two component seeds of a composite key from one 32-byte master seed,
 * domain-separated, so the private key stays a single 32-byte secret (and the
 * `PRIVATE+KEY` text stays compact). HKDF-SHA256, distinct `info` per half.
 */
function hybridSeeds(seed: Uint8Array): { edSeed: Uint8Array; mldsaSeed: Uint8Array } {
  if (seed.length !== 32) throw new Error('a hybrid note seed is 32 bytes');
  const salt = utf8ToBytes('fadelink/hybrid-note/v1');
  return {
    edSeed: hkdf(sha256, seed, salt, utf8ToBytes('ed25519'), 32),
    mldsaSeed: hkdf(sha256, seed, salt, utf8ToBytes('ml-dsa-65'), 32),
  };
}

/** The composite public key `ed25519Pub(32) ‖ mlDsa65Pub(1952)` for a master seed. */
export function hybridPublicKey(seed: Uint8Array): Uint8Array {
  const { edSeed, mldsaSeed } = hybridSeeds(seed);
  return concatBytes(ed25519.getPublicKey(edSeed), ml_dsa65.keygen(mldsaSeed).publicKey);
}

/** A composite Ed25519 + ML-DSA-65 signer (algorithm 0xc0) from a 32-byte seed. */
export function hybridSignerFromSeed(name: string, seed: Uint8Array): Signer {
  if (!validKeyName(name)) throw new Error('bad key name');
  const { edSeed, mldsaSeed } = hybridSeeds(seed);
  const mldsa = ml_dsa65.keygen(mldsaSeed);
  const pub = concatBytes(ed25519.getPublicKey(edSeed), mldsa.publicKey);
  const alg = ALG_HYBRID_ED25519_MLDSA65;
  return {
    name,
    alg,
    pub,
    keyHash: keyHash(name, alg, pub),
    // Ed25519 signs the raw note text (a standard note signature); ML-DSA-65 signs the
    // FIPS 204 external message (context-bound). The composite body is ed ‖ ml-dsa.
    sign: (m) => concatBytes(ed25519.sign(m, edSeed), ml_dsa65.sign(mldsa.secretKey, mldsaExternalMessage(m))),
  };
}

/**
 * Verify a composite signature. Valid ONLY if the Ed25519 half (strict) AND the
 * ML-DSA-65 half both verify over the same message. A tampered, truncated, or
 * stripped half fails the whole check.
 */
export function verifyHybrid(pub: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (pub.length !== HYBRID_PUB_LEN || sig.length !== HYBRID_SIG_LEN) return false;
    const edPub = pub.slice(0, ED_PUB_LEN);
    const mldsaPub = pub.slice(ED_PUB_LEN);
    const edSig = sig.slice(0, ED_SIG_LEN);
    const mldsaSig = sig.slice(ED_SIG_LEN);
    return (
      ed25519.verify(edSig, message, edPub, { zip215: false }) &&
      ml_dsa65.verify(mldsaPub, mldsaExternalMessage(message), mldsaSig)
    );
  } catch {
    return false;
  }
}

/**
 * DIAGNOSTIC ONLY — never use this for a decision; `verifyHybrid` is the check. Reports
 * each half of a 0xc0 composite signature separately (both halves are always checked),
 * so a tool can show WHICH half failed, e.g. "Ed25519 verifies, ML-DSA-65 does not".
 * A signature of the wrong shape reports both halves as failed.
 */
export function hybridSignatureHalves(pub: Uint8Array, message: Uint8Array, sig: Uint8Array): { ed25519: boolean; mlDsa65: boolean } {
  if (pub.length !== HYBRID_PUB_LEN || sig.length !== HYBRID_SIG_LEN) return { ed25519: false, mlDsa65: false };
  const half = (f: () => boolean): boolean => {
    try {
      return f();
    } catch {
      return false;
    }
  };
  return {
    ed25519: half(() => ed25519.verify(sig.slice(0, ED_SIG_LEN), message, pub.slice(0, ED_PUB_LEN), { zip215: false })),
    mlDsa65: half(() => ml_dsa65.verify(pub.slice(ED_PUB_LEN), mldsaExternalMessage(message), sig.slice(ED_SIG_LEN))),
  };
}

// --- Post-quantum witness cosignature (0xc4): same composite, a distinct role ---
// A DISTINCT ML-DSA context and a DISTINCT HKDF salt from the 0xc0 note hybrid, so a
// 0xc0 note / 0xc6 WAICT signature can never be replayed here and the per-role key
// separation does not regress.
const MLDSA_COSIGN_CONTEXT = utf8ToBytes('fadelink/cosignature-hybrid/v1');
if (
  MLDSA_COSIGN_CONTEXT.length === MLDSA_CONTEXT.length &&
  MLDSA_COSIGN_CONTEXT.every((b, i) => b === MLDSA_CONTEXT[i])
) {
  throw new Error('cosignature-hybrid context must differ from the note-hybrid context');
}
function mldsaExternalCosign(m: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([0x00, MLDSA_COSIGN_CONTEXT.length]), MLDSA_COSIGN_CONTEXT, m);
}
function hybridCosignSeeds(seed: Uint8Array): { edSeed: Uint8Array; mldsaSeed: Uint8Array } {
  if (seed.length !== 32) throw new Error('a hybrid cosignature seed is 32 bytes');
  const salt = utf8ToBytes('fadelink/hybrid-cosignature/v1');
  return {
    edSeed: hkdf(sha256, seed, salt, utf8ToBytes('ed25519'), 32),
    mldsaSeed: hkdf(sha256, seed, salt, utf8ToBytes('ml-dsa-65'), 32),
  };
}

/** The composite public key for a 0xc4 witness (role-separated from `hybridPublicKey`). */
export function hybridCosignPublicKey(seed: Uint8Array): Uint8Array {
  const { edSeed, mldsaSeed } = hybridCosignSeeds(seed);
  return concatBytes(ed25519.getPublicKey(edSeed), ml_dsa65.keygen(mldsaSeed).publicKey);
}

/** A composite Ed25519 + ML-DSA-65 WITNESS signer (algorithm 0xc4) from a 32-byte seed. */
export function hybridCosignerFromSeed(name: string, seed: Uint8Array): Signer {
  if (!validKeyName(name)) throw new Error('bad key name');
  const { edSeed, mldsaSeed } = hybridCosignSeeds(seed);
  const mldsa = ml_dsa65.keygen(mldsaSeed);
  const pub = concatBytes(ed25519.getPublicKey(edSeed), mldsa.publicKey);
  const alg = ALG_COSIGNATURE_HYBRID;
  return {
    name,
    alg,
    pub,
    keyHash: keyHash(name, alg, pub),
    sign: (m) => concatBytes(ed25519.sign(m, edSeed), ml_dsa65.sign(mldsa.secretKey, mldsaExternalCosign(m))),
  };
}

/** Verify a 0xc4 composite witness signature: Ed25519 (strict) AND ML-DSA-65 both verify. */
export function verifyHybridCosign(pub: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  try {
    if (pub.length !== HYBRID_PUB_LEN || sig.length !== HYBRID_SIG_LEN) return false;
    return (
      ed25519.verify(sig.slice(0, ED_SIG_LEN), message, pub.slice(0, ED_PUB_LEN), { zip215: false }) &&
      ml_dsa65.verify(pub.slice(ED_PUB_LEN), mldsaExternalCosign(message), sig.slice(ED_SIG_LEN))
    );
  } catch {
    return false;
  }
}

/** Note text: non-empty, ends in a newline, no blank line, no control character but "\n". */
export function validNoteText(text: string): boolean {
  return text.length > 0 && text.endsWith('\n') && !text.includes('\n\n') && !/[\u0000-\u0009\u000b-\u001f\u007f]/.test(text);
}

/** Sign `text` with each signer (algorithm 0x01). */
export function signNote(text: string, signers: readonly Signer[]): string {
  if (!validNoteText(text)) throw new Error('note text: non-empty, newline-terminated, no blank lines, no control characters');
  const msg = utf8ToBytes(text);
  return `${text}\n${signers.map((s) => `${DASH}${s.name} ${toBase64(concatBytes(s.keyHash, s.sign(msg)))}\n`).join('')}`;
}

export interface NoteSignature {
  name: string;
  keyHash: Uint8Array;
  /** What follows the key hash: a signature, or (cosignature/v1) timestamp || signature. */
  body: Uint8Array;
}

/** Split a note into its text and its signature lines, without judging any signature. Throws if malformed. */
export function parseNote(note: string): { text: string; signatures: NoteSignature[] } {
  const cut = note.lastIndexOf('\n\n');
  if (cut < 0 || !note.endsWith('\n')) throw new Error('note: no signature block');
  const text = note.slice(0, cut + 1);
  if (!validNoteText(text)) throw new Error('note: malformed text');
  const lines = note.slice(cut + 2, -1).split('\n');
  if (lines.length === 0 || lines.length > MAX_SIGNATURES) throw new Error('note: too few or too many signatures');
  const signatures = lines.map((line) => {
    if (!line.startsWith(DASH)) throw new Error('note: a signature line must start with "— "');
    const rest = line.slice(DASH.length);
    const sp = rest.lastIndexOf(' ');
    const name = rest.slice(0, sp);
    if (sp <= 0 || !validKeyName(name)) throw new Error('note: bad key name');
    const raw = fromBase64(rest.slice(sp + 1));
    if (raw.length < 5) throw new Error('note: signature too short');
    return { name, keyHash: raw.slice(0, 4), body: raw.slice(4) };
  });
  return { text, signatures };
}

/**
 * The verifiers whose signature on this note is valid. Ed25519 (0x01) and the
 * composite hybrid (0xc0) are each checked with their own verifier; a composite
 * key is satisfied ONLY by a valid 0xc0 line (never by a bare 0x01 line — a caller
 * that pins a composite key gets the post-quantum guarantee precisely because this
 * never falls back). Cosignature/v1 (0x04) is verified in cosignature.ts, not here.
 */
export function verifiedSigners(note: string, verifiers: readonly VerifierKey[]): VerifierKey[] {
  const { text, signatures } = parseNote(note);
  const msg = utf8ToBytes(text);
  const check = (v: VerifierKey, body: Uint8Array): boolean =>
    v.alg === ALG_ED25519
      ? verifyEd25519(v.pub, msg, body)
      : v.alg === ALG_HYBRID_ED25519_MLDSA65
        ? verifyHybrid(v.pub, msg, body)
        : false;
  return verifiers.filter((v) =>
    signatures.some((s) => s.name === v.name && bytesEqual(s.keyHash, v.keyHash) && check(v, s.body)),
  );
}
