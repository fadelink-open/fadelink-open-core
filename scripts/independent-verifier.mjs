/**
 * An INDEPENDENT verifier, written from SPEC.md and @noble ALONE — it imports
 * nothing from packages/core. Its only purpose is conformance evidence: if this
 * from-scratch reimplementation agrees with the reference on the committed
 * vectors, the wire format is implementable by someone who only has the spec.
 *
 * It covers the interop-critical crypto layers: verifier keys, signed notes, the
 * hybrid (0xc0) signature, checkpoints and the Merkle tree. (The trust-policy
 * layer stays reference-only for now.)
 */
import { ed25519 } from '@noble/curves/ed25519';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { sha256 } from '@noble/hashes/sha256';

const utf8 = (s) => new TextEncoder().encode(s);
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const fromB64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
const eq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

const ALG_ED25519 = 0x01;
const ALG_HYBRID = 0xc0;
const MLDSA_CTX = utf8('fadelink/hybrid-note/v1');
const HYBRID_PUB = 1984, HYBRID_SIG = 3373, ED_PUB = 32, ED_SIG = 64;

function keyHash(name, alg, pub) {
  return sha256(cat(utf8(name), new Uint8Array([0x0a, alg]), pub)).slice(0, 4);
}

export function parseVerifierKey(vkey) {
  const parts = vkey.split('+');
  const name = parts[0];
  const raw = fromB64(parts.slice(2).join('+'));
  const alg = raw[0];
  const pub = raw.slice(1);
  return { name, alg, pub, keyHash: keyHash(name, alg, pub) };
}

const mldsaExternal = (m) => cat(new Uint8Array([0x00, MLDSA_CTX.length]), MLDSA_CTX, m);

function verifyHybrid(pub, msg, sig) {
  if (pub.length !== HYBRID_PUB || sig.length !== HYBRID_SIG) return false;
  try {
    return ed25519.verify(sig.slice(0, ED_SIG), msg, pub.slice(0, ED_PUB), { zip215: false })
      && ml_dsa65.verify(pub.slice(ED_PUB), mldsaExternal(msg), sig.slice(ED_SIG));
  } catch { return false; }
}

export function parseNote(note) {
  const cut = note.lastIndexOf('\n\n');
  if (cut < 0 || !note.endsWith('\n')) throw new Error('note: no signature block');
  const text = note.slice(0, cut + 1);
  const signatures = note.slice(cut + 2, -1).split('\n').map((line) => {
    const rest = line.slice('— '.length);
    const sp = rest.lastIndexOf(' ');
    const raw = fromB64(rest.slice(sp + 1));
    return { name: rest.slice(0, sp), keyHash: raw.slice(0, 4), body: raw.slice(4) };
  });
  return { text, signatures };
}

/** Does `vkey` validly sign `note`? (Ed25519 0x01 strict, or hybrid 0xc0 both-halves.) */
export function verifies(note, vkey) {
  const { text, signatures } = parseNote(note);
  const msg = utf8(text);
  const check = (body) => {
    if (vkey.alg === ALG_ED25519) { try { return body.length === 64 && ed25519.verify(body, msg, vkey.pub, { zip215: false }); } catch { return false; } }
    if (vkey.alg === ALG_HYBRID) return verifyHybrid(vkey.pub, msg, body);
    return false;
  };
  return signatures.some((s) => s.name === vkey.name && eq(s.keyHash, vkey.keyHash) && check(s.body));
}

export function parseCheckpoint(text) {
  const lines = text.slice(0, -1).split('\n');
  return { origin: lines[0], size: Number(lines[1]), root: fromB64(lines[2]) };
}

export const leafHash = (leaf) => sha256(cat(new Uint8Array([0]), leaf));
const nodeHash = (l, r) => sha256(cat(new Uint8Array([1]), l, r));
const split = (n) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
export function rootHash(leaves) {
  if (leaves.length === 0) return sha256(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0];
  const k = split(leaves.length);
  return nodeHash(rootHash(leaves.slice(0, k)), rootHash(leaves.slice(k)));
}
