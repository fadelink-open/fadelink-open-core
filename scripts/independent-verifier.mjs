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

// --- WAICT `waict-cosignature/v1` (0x06) and the post-quantum hybrid (0xc6) ---
// Written from SPEC.md §12 / the clarifications; imports nothing from packages/core.
const ALG_WAICT_COSIG = 0x06;
const ALG_WAICT_COSIG_HYBRID = 0xc6;
const MLDSA_COSIG_CTX = utf8('fadelink/waict-cosignature-hybrid/v1');
const MLDSA65_PUB = 1952, MLDSA65_SIG = 3309;
const mldsaExternalCosig = (m) => cat(new Uint8Array([0x00, MLDSA_COSIG_CTX.length]), MLDSA_COSIG_CTX, m);

/** The exact bytes a witness cosigns. */
export function waictCosignedMessage(timestamp, tdomain, treeSize, rootBase64) {
  return utf8(`waict-cosignature/v1\ntime ${timestamp}\n${tdomain}/prefix-tree\n${treeSize}\n${rootBase64}\n`);
}

/** `— <name> base64(keyHash4 ‖ u64be(time) ‖ sig)` → {name, body}. */
function parseCosignLine(line) {
  const rest = line.replace(/\n$/, '').slice('— '.length);
  const sp = rest.indexOf(' ');
  if (sp < 0) return null;
  return { name: rest.slice(0, sp), body: fromB64(rest.slice(sp + 1)) };
}
const readTime = (body) => Number(new DataView(body.buffer, body.byteOffset + 4, 8).getBigUint64(0, false));

/** Verify a classical 0x06 cosignature line against a 32-byte Ed25519 key. */
export function verifyWaictCosigEd25519(line, key, tdomain, treeSize, rootBase64) {
  const p = parseCosignLine(line);
  if (!p || p.name !== key.name || p.body.length !== 4 + 8 + ED_SIG) return false;
  if (!eq(p.body.slice(0, 4), keyHash(key.name, ALG_WAICT_COSIG, key.pub))) return false;
  const msg = waictCosignedMessage(readTime(p.body), tdomain, treeSize, rootBase64);
  try { return ed25519.verify(p.body.slice(12, 12 + ED_SIG), msg, key.pub, { zip215: false }); } catch { return false; }
}

/** Verify a post-quantum 0xc6 hybrid cosignature line against the 1984-byte composite key (both halves). */
export function verifyWaictCosigHybrid(line, key, tdomain, treeSize, rootBase64) {
  const p = parseCosignLine(line);
  if (!p || p.name !== key.name || p.body.length !== 4 + 8 + ED_SIG + MLDSA65_SIG) return false;
  if (key.pub.length !== ED_PUB + MLDSA65_PUB) return false;
  if (!eq(p.body.slice(0, 4), keyHash(key.name, ALG_WAICT_COSIG_HYBRID, key.pub))) return false;
  const msg = waictCosignedMessage(readTime(p.body), tdomain, treeSize, rootBase64);
  const edSig = p.body.slice(12, 12 + ED_SIG);
  const mldsaSig = p.body.slice(12 + ED_SIG, 12 + ED_SIG + MLDSA65_SIG);
  try {
    return ed25519.verify(edSig, msg, key.pub.slice(0, ED_PUB), { zip215: false })
      && ml_dsa65.verify(key.pub.slice(ED_PUB, ED_PUB + MLDSA65_PUB), mldsaExternalCosig(msg), mldsaSig);
  } catch { return false; }
}

// --- SPEC §10a document integrity, written from the SPEC (served-path grammar: §8) ---
const SERVED_PATH = /^\/[A-Za-z0-9._~\-\/@+\[\]()!,]*$/;
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');
function servedPath(pathname) {
  let p;
  try { p = decodeURIComponent(pathname); } catch { return null; }
  if (!SERVED_PATH.test(p) || p.includes('//')) return null;
  if (p.split('/').some((seg) => seg === '.' || seg === '..')) return null;
  return p;
}
// SPEC §8: an absent hash map is empty.
const ownKey = (o, k) => (o != null && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);

/** §10a: fallback_hashes → exact url_hashes key → (path ends "/", no exact key) path+"index.html" → missing. */
export function documentVerdict(bytes, pathname, manifest) {
  const h = b64u(sha256(bytes));
  if ((manifest.fallback_hashes ?? []).includes(h)) return { ok: true, how: 'fallback' };
  const p = servedPath(pathname);
  if (p === null) return { ok: false, reason: 'missing_from_manifest' };
  const exact = ownKey(manifest.url_hashes, p);
  if (exact !== undefined) return exact === h ? { ok: true, how: 'path' } : { ok: false, reason: 'no_manifest_match' };
  if (p.endsWith('/')) {
    const idx = ownKey(manifest.url_hashes, `${p}index.html`);
    if (idx !== undefined) return idx === h ? { ok: true, how: 'directory_index' } : { ok: false, reason: 'no_manifest_match' };
  }
  return { ok: false, reason: 'missing_from_manifest' };
}

// --- OWN-LOG post-quantum witness cosignature (0xc4) — a DISTINCT statement + context ---
const ALG_COSIG_HYBRID = 0xc4;
const MLDSA_OWN_COSIGN_CTX = utf8('fadelink/cosignature-hybrid/v1');
const mldsaExternalOwnCosign = (m) => cat(new Uint8Array([0x00, MLDSA_OWN_COSIGN_CTX.length]), MLDSA_OWN_COSIGN_CTX, m);
const ownCosignedMessage = (timestamp, checkpointText) => utf8(`cosignature/v1\ntime ${timestamp}\n${checkpointText}`);

/** Verify a 0xc4 own-log hybrid witness cosignature line against the 1984-byte composite key. */
export function verifyOwnLogCosigHybrid(line, key, checkpointText) {
  const p = parseCosignLine(line);
  if (!p || p.name !== key.name || p.body.length !== 4 + 8 + ED_SIG + MLDSA65_SIG) return false;
  if (key.pub.length !== ED_PUB + MLDSA65_PUB) return false;
  if (!eq(p.body.slice(0, 4), keyHash(key.name, ALG_COSIG_HYBRID, key.pub))) return false;
  const msg = ownCosignedMessage(readTime(p.body), checkpointText);
  const edSig = p.body.slice(12, 12 + ED_SIG);
  const mldsaSig = p.body.slice(12 + ED_SIG, 12 + ED_SIG + MLDSA65_SIG);
  try {
    return ed25519.verify(edSig, msg, key.pub.slice(0, ED_PUB), { zip215: false })
      && ml_dsa65.verify(key.pub.slice(ED_PUB, ED_PUB + MLDSA65_PUB), mldsaExternalOwnCosign(msg), mldsaSig);
  } catch { return false; }
}

// --- Entry bundles (SPEC §9 item 4) and the frontier (§10b) ---
// Written from SPEC.md alone; imports nothing from packages/core. The frontier is derived
// here from its DEFINITION (one perfect subtree per set bit of the size, largest first),
// not by the reference's incremental merging.
export function tileIndexPath(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError('tile index');
  const groups = [];
  let rest = n;
  do {
    groups.unshift(String(rest % 1000).padStart(3, '0'));
    rest = Math.floor(rest / 1000);
  } while (rest > 0);
  return groups.map((g, i) => (i === groups.length - 1 ? g : `x${g}`)).join('/');
}

export function entryBundlePath(index, width) {
  if (width !== undefined && !(Number.isInteger(width) && width >= 1 && width <= 255)) throw new RangeError('width');
  return `tile/entries/${tileIndexPath(index)}${width === undefined ? '' : `.p/${width}`}`;
}

export function bundlesFor(from, size) {
  const out = [];
  if (from === size) return out;
  const first = Math.floor(from / 256);
  const last = Math.floor((size - 1) / 256);
  for (let k = first; k <= last; k++) {
    const width = k === last && size % 256 !== 0 ? size % 256 : undefined;
    out.push(entryBundlePath(k, width));
  }
  return out;
}

export function parseEntryBundle(bytes, count) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out = [];
  let at = 0;
  for (let i = 0; i < count; i++) {
    if (at + 2 > bytes.length) throw new Error('truncated length');
    const n = view.getUint16(at, false);
    if (at + 2 + n > bytes.length) throw new Error('truncated entry');
    out.push(bytes.slice(at + 2, at + 2 + n));
    at += 2 + n;
  }
  if (at !== bytes.length) throw new Error('trailing bytes');
  return out;
}

export function frontierOf(leafHashes) {
  const out = [];
  let start = 0;
  for (let bit = 2 ** 52; bit >= 1; bit /= 2) {
    if (Math.floor(leafHashes.length / bit) % 2 === 1) {
      out.push(rootHash(leafHashes.slice(start, start + bit)));
      start += bit;
    }
  }
  return out;
}

export function frontierRoot(frontier) {
  if (frontier.length === 0) return sha256(new Uint8Array(0));
  return frontier.slice(0, -1).reduceRight((acc, h) => nodeHash(h, acc), frontier[frontier.length - 1]);
}
