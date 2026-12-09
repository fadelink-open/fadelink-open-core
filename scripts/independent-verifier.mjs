/**
 * An INDEPENDENT verifier, written from SPEC.md and @noble ALONE — it imports
 * nothing from packages/core. Its only purpose is conformance evidence: if this
 * from-scratch reimplementation agrees with the reference on the committed
 * vectors, the wire format is implementable by someone who only has the spec.
 *
 * It covers the crypto layers (verifier keys, signed notes, the hybrid 0xc0 signature,
 * checkpoints, the Merkle tree, cosignatures), §10a document integrity, §9/§10b entry
 * bundles and frontiers, and, since v0.17, the WHOLE §10 trust-policy decision
 * (`evaluatePolicy`), held to the hand-written decision vectors in vectors/policy/. The
 * §10 part was written against SPEC.md by the author of the reference, who had just
 * read it: a second implementation, not an independent one. Writing it found SPEC silent
 * on several points the reference decided; SPEC v0.5 now states them (see
 * vectors/policy/PROVENANCE.md).
 */
import { ed25519 } from '@noble/curves/ed25519';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa';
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

// --- OWN-LOG post-quantum witness cosignature: C2SP ML-DSA-44 (0x06), from tlog-cosignature ---
// FIPS 204 ML-DSA-44, pure, empty context (M' = 0x00 || 0x00 || M), over CosignedSubtree:
//   "subtree/v1\n\0" (12 bytes) || u8 len || cosigner name || u64 timestamp
//   || u8 len || origin || u64 start (0) || u64 end (tree size) || 32-byte root
const ALG_COSIG_MLDSA44 = 0x06;
const MLDSA44_PUB = 1312, MLDSA44_SIG = 2420;
const be64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), false); return b; };
const len8 = (b) => { if (b.length < 1 || b.length > 255) throw new Error('length'); return cat(new Uint8Array([b.length]), b); };
export function cosignedSubtree(name, timestamp, origin, size, root) {
  return cat(utf8('subtree/v1\n\0'), len8(utf8(name)), be64(timestamp), len8(utf8(origin)), be64(0), be64(size), root);
}
const mlDsa44Ok = (pub, msg, sig) => {
  try { return pub.length === MLDSA44_PUB && sig.length === MLDSA44_SIG && ml_dsa44.verify(pub, cat(new Uint8Array([0, 0]), msg), sig); } catch { return false; }
};
const ownCosignedMessage = (timestamp, checkpointText) => utf8(`cosignature/v1\ntime ${timestamp}\n${checkpointText}`);
/** The origin, size and root of a checkpoint text (its first three lines), or null. */
function headOf(text) {
  const l = text.split('\n');
  if (l.length < 4 || !l[0] || !/^(0|[1-9][0-9]{0,15})$/.test(l[1])) return null;
  const root = fromB64(l[2]);
  return root.length === 32 && Number.isSafeInteger(Number(l[1])) ? { origin: l[0], size: Number(l[1]), root } : null;
}

/** Verify an own-log ML-DSA-44 (0x06) witness cosignature line against its 1312-byte key. */
export function verifyOwnLogCosigMlDsa44(line, key, checkpointText) {
  const p = parseCosignLine(line);
  if (!p || p.name !== key.name || p.body.length !== 4 + 8 + MLDSA44_SIG) return false;
  if (!eq(p.body.slice(0, 4), keyHash(key.name, ALG_COSIG_MLDSA44, key.pub))) return false;
  const h = headOf(checkpointText);
  if (!h) return false;
  let msg;
  try { msg = cosignedSubtree(key.name, readTime(p.body), h.origin, h.size, h.root); } catch { return false; }
  return mlDsa44Ok(key.pub, msg, p.body.slice(12));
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

// --- SPEC §10: the whole trust-policy decision, against SPEC.md (§1–§8, §10) ---
// Strict parsers of its own: the lax helpers above (parseNote, parseCheckpoint) are for
// the crypto-layer vectors and are not used here.
const B64_STD = /^[A-Za-z0-9+/]*={0,2}$/;
const HASH43 = /^[A-Za-z0-9_-]{43}$/;
const KEEP_RELEASES = 2;
const FUTURE_SLACK_SECONDS = 600;
const MAX_NOTE_SIGNATURES = 100;
const HASH_LIST_FIELDS = ['inline_js_hashes', 'fadelink_inline_js_templates', 'inline_css_hashes', 'fallback_hashes', 'wasm_hashes', 'wildcard_hashes', 'event_handler_hashes', 'eval_hashes', 'style_attr_hashes', 'inline_url_hashes'];

/** §1: standard base64, canonical (re-encodes to the same text). */
function b64Strict(s) {
  if (typeof s !== 'string' || s.length % 4 !== 0 || !B64_STD.test(s)) throw new Error('not base64');
  const b = Buffer.from(s, 'base64');
  if (b.toString('base64') !== s) throw new Error('non-canonical base64');
  return new Uint8Array(b);
}

/** §3 key name. */
function keyNameOk(name) {
  return name.length > 0 && utf8(name).length <= 256 && !/[+\s]/.test(name) && !/[\u0000-\u001f\u007f]/.test(name);
}

/** §4: a well-formed note, or throw. */
function noteStrict(note) {
  if (typeof note !== 'string' || !note.endsWith('\n')) throw new Error('note: no final newline');
  const cut = note.lastIndexOf('\n\n');
  if (cut < 0) throw new Error('note: no signature block');
  const text = note.slice(0, cut + 1);
  if (text.includes('\n\n') || /[\u0000-\u0009\u000b-\u001f\u007f]/.test(text)) throw new Error('note: bad text');
  const lines = note.slice(cut + 2, -1).split('\n');
  if (lines.length > MAX_NOTE_SIGNATURES) throw new Error('note: too many signatures');
  const signatures = lines.map((line) => {
    if (!line.startsWith('— ')) throw new Error('note: bad signature line');
    const rest = line.slice(2);
    const sp = rest.lastIndexOf(' ');
    const name = rest.slice(0, sp);
    if (sp <= 0 || !keyNameOk(name)) throw new Error('note: bad key name');
    const raw = b64Strict(rest.slice(sp + 1));
    if (raw.length < 5) throw new Error('note: signature too short');
    return { name, keyHash: raw.slice(0, 4), body: raw.slice(4) };
  });
  return { text, signatures };
}

/** §8 checkpoint text, or throw. */
function checkpointStrict(text) {
  const lines = text.slice(0, -1).split('\n');
  if (lines.length < 3) throw new Error('checkpoint: too short');
  const [origin, size, root, ...ext] = lines;
  if (!origin || !/^(0|[1-9][0-9]{0,15})$/.test(size) || !Number.isSafeInteger(Number(size))) throw new Error('checkpoint: origin or size');
  const r = b64Strict(root);
  if (r.length !== 32) throw new Error('checkpoint: root');
  if (ext.some((e) => e === '')) throw new Error('checkpoint: empty extension line');
  return { origin, size: Number(size), root: r };
}

/** §2 canonical JSON. */
function canonical(v) {
  if (v === null || typeof v !== 'object') {
    if (typeof v === 'number' && !Number.isFinite(v)) throw new Error('canonical: non-finite');
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
}

/** §8 valid leaf, or throw. */
function leafStrict(text) {
  if (typeof text !== 'string' || utf8(text).length > 65535) throw new Error('leaf: over 65,535 bytes');
  const l = JSON.parse(text);
  const str = (x, max) => typeof x === 'string' && x.length > 0 && x.length <= max;
  if (!l || typeof l !== 'object' || Array.isArray(l) || l.v !== 1 || (l.kind !== 'release' && l.kind !== 'revoke')
    || !str(l.origin, 200) || !str(l.release, 64) || !str(l.buildId, 64)
    || typeof l.commit !== 'string' || !/^[0-9a-f]{40}$/.test(l.commit)
    || typeof l.manifest !== 'string' || !HASH43.test(l.manifest)
    || !Number.isSafeInteger(l.time) || canonical(l) !== text) throw new Error('leaf: not valid');
  return l;
}

/** §8 manifest, or throw. Unknown top-level fields are ignored. */
function manifestStrict(text) {
  const m = JSON.parse(text);
  if (!m || typeof m !== 'object' || Array.isArray(m)) throw new Error('manifest: not an object');
  const urls = m.url_hashes === undefined ? {} : m.url_hashes;
  if (!urls || typeof urls !== 'object' || Array.isArray(urls)) throw new Error('manifest: url_hashes');
  for (const [p, h] of Object.entries(urls)) {
    const pathOk = SERVED_PATH.test(p) && !p.includes('//') && !p.split('/').some((seg) => seg === '.' || seg === '..');
    if (!pathOk || typeof h !== 'string' || !HASH43.test(h)) throw new Error('manifest: url_hashes entry');
  }
  for (const k of HASH_LIST_FIELDS) {
    if (m[k] !== undefined && (!Array.isArray(m[k]) || m[k].some((h) => typeof h !== 'string' || !HASH43.test(h)))) throw new Error(`manifest: ${k}`);
  }
  if (m.resource_delimiter !== undefined && typeof m.resource_delimiter !== 'string') throw new Error('manifest: resource_delimiter');
  if (m.emergency_opt_out !== undefined && typeof m.emergency_opt_out !== 'boolean') throw new Error('manifest: emergency_opt_out');
  if (m.fadelink_withdrawal !== undefined && (typeof m.fadelink_withdrawal !== 'string' || m.fadelink_withdrawal.length === 0 || m.fadelink_withdrawal.length > 300)) throw new Error('manifest: fadelink_withdrawal');
  return { ...m, url_hashes: urls };
}

const listsAnyCode = (m) => Object.keys(m.url_hashes).length > 0 || HASH_LIST_FIELDS.some((k) => Array.isArray(m[k]) && m[k].length > 0);

/** A log signature body under a log key (§4 0x01, §5 0xc0); any other algorithm never verifies. */
function logSigOk(key, text, body) {
  if (key.alg === ALG_ED25519) { try { return body.length === ED_SIG && ed25519.verify(body, utf8(text), key.pub, { zip215: false }); } catch { return false; } }
  if (key.alg === ALG_HYBRID) return verifyHybrid(key.pub, utf8(text), body);
  return false;
}

/** A cosignature body (after the keyHash) under a witness key (§6 0x04, §6a 0x06): its time, or null. */
function cosigTime(key, text, body) {
  const want = key.alg === 0x04 ? 8 + ED_SIG : key.alg === ALG_COSIG_MLDSA44 ? 8 + MLDSA44_SIG : -1;
  if (body.length !== want) return null;
  const t = Number(new DataView(body.buffer, body.byteOffset, 8).getBigUint64(0, false));
  if (!Number.isSafeInteger(t)) return null;
  if (key.alg === 0x04) {
    try { return ed25519.verify(body.slice(8), ownCosignedMessage(t, text), key.pub, { zip215: false }) ? t : null; } catch { return null; }
  }
  const h = headOf(text);
  if (!h) return null;
  let msg;
  try { msg = cosignedSubtree(key.name, t, h.origin, h.size, h.root); } catch { return null; }
  return mlDsa44Ok(key.pub, msg, body.slice(8)) ? t : null;
}

/**
 * SPEC §10: `{ok:true}` or `{ok:false, reason}`. `trust` = {origin, logs, witnesses (verifier
 * key strings), minWitnesses, maxCosignatureAgeSeconds}; `evidence` = {manifest, checkpoint,
 * entries}; `last` = {size, root} or null; `now` in Unix seconds.
 */
export function evaluatePolicy(trust, evidence, last, now) {
  const no = (reason) => ({ ok: false, reason });
  // 0.
  if (!Number.isSafeInteger(trust.minWitnesses) || trust.minWitnesses < 1) return no('bad_policy');
  if (typeof trust.maxCosignatureAgeSeconds !== 'number' || !Number.isFinite(trust.maxCosignatureAgeSeconds) || trust.maxCosignatureAgeSeconds <= 0) return no('bad_policy');
  if (typeof now !== 'number' || !Number.isFinite(now)) return no('bad_policy');
  // 1.
  let note, cp;
  try { note = noteStrict(evidence.checkpoint); cp = checkpointStrict(note.text); } catch { return no('bad_checkpoint'); }
  const logKeys = trust.logs.map(parseVerifierKey).filter((k) => k.name === cp.origin);
  const composite = logKeys.some((k) => k.alg === ALG_HYBRID);
  const logSigned = note.signatures.some((s) => logKeys.some((k) =>
    (!composite || k.alg === ALG_HYBRID) && s.name === k.name && eq(s.keyHash, k.keyHash) && logSigOk(k, note.text, s.body)));
  if (!logSigned) return no('log_signature');
  // 2.
  // Every witness key with a valid, fresh line; then, per NAME: a name with an ML-DSA-44
  // key enrolled needs a fresh 0x06 line, and also a fresh 0x04 line if it has an Ed25519
  // key enrolled; a name with only Ed25519 keys needs a fresh 0x04 line.
  const wkeys = trust.witnesses.map(parseVerifierKey).filter((w) => w.alg === 0x04 || w.alg === ALG_COSIG_MLDSA44);
  const good = wkeys.filter((w) => note.signatures.some((s) => {
    if (s.name !== w.name || !eq(s.keyHash, w.keyHash)) return false;
    const t = cosigTime(w, note.text, s.body);
    return t !== null && now - t <= trust.maxCosignatureAgeSeconds && t <= now + FUTURE_SLACK_SECONDS;
  }));
  const enrolled = (name, alg) => wkeys.some((w) => w.name === name && w.alg === alg);
  const has = (name, alg) => good.some((w) => w.name === name && w.alg === alg);
  const nameCounts = (name) => enrolled(name, ALG_COSIG_MLDSA44)
    ? has(name, ALG_COSIG_MLDSA44) && (!enrolled(name, 0x04) || has(name, 0x04))
    : has(name, 0x04);
  const edges = good.filter((w) => nameCounts(w.name)).map((w) => [`n:${w.name}`, `k:${Buffer.from(w.pub).toString('base64')}`]);
  if (componentCount(edges) < trust.minWitnesses) return no('witness');
  // 3.
  const entries = evidence.entries;
  if (!Array.isArray(entries) || entries.length !== cp.size) return no('log_mismatch');
  const hashes = entries.map((e) => leafHash(utf8(e)));
  if (!eq(rootHash(hashes), cp.root)) return no('log_mismatch');
  // 4.
  if (last) {
    if (cp.size < last.size) return no('rolled_back');
    let lastRoot;
    try { lastRoot = b64Strict(last.root); } catch { return no('forked'); }
    if (!eq(rootHash(hashes.slice(0, last.size)), lastRoot)) return no('forked');
  }
  const leaves = [];
  for (const e of entries) { try { leaves.push(leafStrict(e)); } catch { return no('log_mismatch'); } }
  // 5.
  let manifest;
  try { manifest = manifestStrict(evidence.manifest); } catch { return no('bad_manifest'); }
  const h = b64u(sha256(utf8(evidence.manifest)));
  const mine = leaves.map((l, i) => ({ l, i })).filter(({ l }) => l.origin === trust.origin || l.origin === 'generic');
  const L = mine.find(({ l }) => l.kind === 'release' && l.manifest === h);
  if (!L) return no('not_logged');
  // 6.
  if (mine.some(({ l, i }) => i > L.i && l.kind === 'revoke' && l.manifest === h)) return no('revoked');
  // 7.
  const revokedHashes = new Set(mine.filter(({ l }) => l.kind === 'revoke').map(({ l }) => l.manifest));
  const C = mine.filter(({ l }) => l.kind === 'release' && !revokedHashes.has(l.manifest));
  if (!C.slice(-KEEP_RELEASES).some(({ i }) => i === L.i)) return no('outdated');
  // 8.
  if (manifest.emergency_opt_out === true) {
    if (L.l.origin === 'generic' || listsAnyCode(manifest)) return no('bad_manifest');
    if (C[C.length - 1].i !== L.i) return no('outdated');
    return no('withdrawn');
  }
  return { ok: true };
}

/** §10 step 2: distinct witnesses = connected components of the bipartite name–key graph. */
function componentCount(edges) {
  const parent = new Map();
  const find = (x) => { if (!parent.has(x)) parent.set(x, x); let r = x; while (parent.get(r) !== r) r = parent.get(r); return r; };
  for (const [a, b] of edges) { const ra = find(a), rb = find(b); if (ra !== rb) parent.set(ra, rb); }
  return new Set([...parent.keys()].map(find)).size;
}
