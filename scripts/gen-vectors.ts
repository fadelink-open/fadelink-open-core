#!/usr/bin/env -S node --import tsx
/**
 * Generate language-neutral CONFORMANCE VECTORS for the verifiable-delivery
 * format (see SPEC.md). Run DELIBERATELY; it writes vectors/vectors.json, which is
 * committed. The read-only test (tests/vectors.test.ts) and an independent verifier
 * (tests/independentConsumer.test.ts) check implementations against those bytes.
 *
 *   node --import tsx scripts/gen-vectors.ts
 *
 * All keys here are TEST ONLY, derived from fixed seeds — never a production key.
 * Signatures are FROZEN (ML-DSA signing may be hedged, so they are produced once
 * and only ever verified, never re-signed). Deterministic layers get byte-exact
 * expected outputs. Provenance: @noble/post-quantum 0.2.0 (pinned).
 */
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALG_ED25519, ALG_COSIGNATURE_V1, ALG_HYBRID_ED25519_MLDSA65,
  signerFromSeed, hybridSignerFromSeed, hybridPublicKey, keyHash, formatVerifierKey, formatPrivateKey,
  signNote, formatCheckpoint, cosignLine, serializeLeaf,
  leafHash, leafHashOf, rootHash, inclusionProof, consistencyProof,
  buildManifest, serializeManifest, manifestUrlId, hashB64u,
  normalizeLogPath, waictHeaderValue, MANIFEST_PREFIX, addCosignatures,
  type ReleaseLeaf,
} from '../packages/core/src/waict/index';
import { canonicalJson } from '../packages/core/src/workspace/canonical';
import { toBase64, toBase64Url, utf8ToBytes } from '../packages/core/src/waict/encoding';

const here = dirname(fileURLToPath(import.meta.url));
const hx = (u: Uint8Array) => Buffer.from(u).toString('hex');
const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64');

// --- fixed TEST-ONLY seeds -------------------------------------------------
const LOG_SEED = new Uint8Array(32); for (let i = 0; i < 32; i++) LOG_SEED[i] = i + 1;
const ED_SEED = new Uint8Array(32).fill(0x22);
const WITNESS_SEED = new Uint8Array(32).fill(0x11);
const ORIGIN = 'https://demo.example';
const COMMIT = 'a'.repeat(40);
const NOW = 1_800_000_000; // fixed reference time for policy + cosignatures

const logSigner = hybridSignerFromSeed('log.demo.example/releases', LOG_SEED);
const edSigner = signerFromSeed('ed.demo.example', ED_SEED, ALG_ED25519);
const witness = signerFromSeed('witness.example', WITNESS_SEED, ALG_COSIGNATURE_V1);
const flip = (s: string, i: number) => { const u = Buffer.from(s, 'base64'); u[i]! ^= 0xff; return u.toString('base64'); };

// --- a small log: one release leaf, checkpoint, cosignature ----------------
const files: Array<[string, Uint8Array]> = [['/index.html', utf8ToBytes('<!doctype html><script>1</script>')], ['/app.js', utf8ToBytes('export const x=1;\n')]];
const manifest = serializeManifest(buildManifest({ files, inlineScripts: ['1'] }));
const leaf = (kind: ReleaseLeaf['kind'], manifestText: string, release: string): string => serializeLeaf({ v: 1, kind, origin: ORIGIN, release, buildId: hashB64u(utf8ToBytes(manifestText)), commit: COMMIT, manifest: hashB64u(utf8ToBytes(manifestText)), time: NOW - 100 });
const relLeaf = leaf('release', manifest, 'v1');
const entries = [relLeaf];
const checkpointText = formatCheckpoint({ origin: logSigner.name, size: entries.length, root: rootHash(entries.map(leafHashOf)) });
const signedNote = signNote(checkpointText, [logSigner]);
const cosignedNote = addCosignatures(signedNote, [cosignLine(witness, checkpointText, NOW - 50)]);

const logVkey = formatVerifierKey(logSigner);
const witnessVkey = formatVerifierKey(witness);
const otherVkey = formatVerifierKey(hybridSignerFromSeed('log.demo.example/releases', new Uint8Array(32).fill(0x99)));

// a plain Ed25519 note under the SAME name as the composite log key (downgrade attempt)
const edUnderLogName = hybridSignerFromSeed('log.demo.example/releases', LOG_SEED); // same name/pub via composite
const plainEd = signerFromSeed('log.demo.example/releases', LOG_SEED, ALG_ED25519); // 0x01 line, same name
const downgradeNote = signNote(checkpointText, [plainEd]);

// --- extra logs for refusal policy vectors ---------------------------------
const m2 = serializeManifest(buildManifest({ files: [['/index.html', utf8ToBytes('<!doctype html>v2')]] }));
const m3 = serializeManifest(buildManifest({ files: [['/index.html', utf8ToBytes('<!doctype html>v3')]] }));
const threeEntries = [leaf('release', manifest, 'v1'), leaf('release', m2, 'v2'), leaf('release', m3, 'v3')];
const cp3 = formatCheckpoint({ origin: logSigner.name, size: 3, root: rootHash(threeEntries.map(leafHashOf)) });
const note3 = addCosignatures(signNote(cp3, [logSigner]), [cosignLine(witness, cp3, NOW - 50)]);

const revEntries = [relLeaf, leaf('revoke', manifest, 'v1')];
const cpRev = formatCheckpoint({ origin: logSigner.name, size: 2, root: rootHash(revEntries.map(leafHashOf)) });
const noteRev = addCosignatures(signNote(cpRev, [logSigner]), [cosignLine(witness, cpRev, NOW - 50)]);

const trust = (logs: string[], witnesses: string[]) => ({ origin: ORIGIN, logs, witnesses, minWitnesses: 1, maxCosignatureAgeSeconds: 604800 });
const accept = { logs: [logVkey], witnesses: [witnessVkey] };

// --- Merkle sample ---------------------------------------------------------
const leaves = Array.from({ length: 5 }, (_, i) => leafHash(utf8ToBytes(`leaf-${i}`)));
const incIdx = 2;

const vectors = {
  meta: {
    note: 'TEST ONLY conformance vectors for the FadeLink verifiable-delivery format (SPEC.md). Keys derived from fixed seeds; never production. Signatures are frozen (verify-only).',
    noble_post_quantum: '0.2.0',
    algorithms: { ed25519: ALG_ED25519, cosignature_v1: ALG_COSIGNATURE_V1, hybrid_ed25519_mldsa65: ALG_HYBRID_ED25519_MLDSA65 },
  },
  keys: {
    hybrid_log: { seed_hex: hx(LOG_SEED), pub_hex: hx(hybridPublicKey(LOG_SEED)), keyHash_hex: hx(logSigner.keyHash), vkey: logVkey, privateKey: formatPrivateKey(logSigner.name, LOG_SEED, ALG_HYBRID_ED25519_MLDSA65) },
    ed25519: { seed_hex: hx(ED_SEED), pub_hex: hx(edSigner.pub), keyHash_hex: hx(edSigner.keyHash), vkey: formatVerifierKey(edSigner) },
    witness: { seed_hex: hx(WITNESS_SEED), pub_hex: hx(witness.pub), keyHash_hex: hx(witness.keyHash), vkey: witnessVkey },
  },
  canonical_json: [
    { value: { b: 1, a: 2 }, canonical: canonicalJson({ b: 1, a: 2 }) },
    { value: { z: [3, 2, 1], y: { d: 4, c: 5 } }, canonical: canonicalJson({ z: [3, 2, 1], y: { d: 4, c: 5 } }) },
    { value: { s: 'héllo "wörld"\n\t\\/', u: 'a b' }, canonical: canonicalJson({ s: 'héllo "wörld"\n\t\\/', u: 'a b' }) },
    { value: { n: 0, neg: -1, big: 1000000 }, canonical: canonicalJson({ n: 0, neg: -1, big: 1000000 }) },
  ],
  merkle: {
    leaves_hex: leaves.map(hx),
    root_hex: hx(rootHash(leaves)),
    empty_root_hex: hx(rootHash([])),
    inclusion: { index: incIdx, size: leaves.length, leaf_hex: hx(leaves[incIdx]!), proof_hex: inclusionProof(incIdx, leaves).map(hx), root_hex: hx(rootHash(leaves)) },
    consistency: { m: 3, n: 5, rootM_hex: hx(rootHash(leaves.slice(0, 3))), rootN_hex: hx(rootHash(leaves)), proof_hex: consistencyProof(3, leaves).map(hx) },
  },
  checkpoint: { origin: logSigner.name, size: entries.length, root_b64: b64(rootHash(entries.map(leafHashOf))), text: checkpointText },
  note_hybrid: {
    vkey: logVkey,
    valid: cosignedNote,
    // verify-only negatives: each MUST NOT verify against vkey (composite).
    negatives: [
      { name: 'stripped ML-DSA half (ed25519 line only, under composite key name)', note: downgradeNote, reason: 'no 0xc0 line; a composite key must not be satisfied by a bare 0x01 line' },
      { name: 'flipped byte in the signature', note: (() => { const line = signedNote.split('\n').find((l) => l.startsWith('— '))!; const sig = line.slice(line.lastIndexOf(' ') + 1); return signedNote.replace(sig, flip(sig, 70)); })(), reason: 'ML-DSA half corrupted' },
      { name: 'flipped byte in the ed25519 half', note: (() => { const line = signedNote.split('\n').find((l) => l.startsWith('— '))!; const sig = line.slice(line.lastIndexOf(' ') + 1); return signedNote.replace(sig, flip(sig, 6)); })(), reason: 'Ed25519 half corrupted' },
    ],
  },
  cosignature: {
    checkpoint_text: checkpointText, witness_vkey: witnessVkey, timestamp: NOW - 50,
    note: cosignedNote, verifies_at: NOW,
    future_dated: { timestamp: NOW + 100000, note: addCosignatures(signedNote, [cosignLine(witness, checkpointText, NOW + 100000)]), verifies_at: NOW, expect_valid: false },
  },
  wellknown: {
    manifest_prefix: MANIFEST_PREFIX,
    header_example: { id: 'abc123', value: waictHeaderValue('abc123') },
    logpath_valid: [ { in: null, out: normalizeLogPath(undefined) }, { in: '/custom/log/', out: normalizeLogPath('/custom/log/') } ],
    logpath_reject: ['https://evil.example/log', '//evil.example', '/\\evil', '/a\tb', 'nope'],
  },
  manifest: { files_b64: files.map(([p, b]) => [p, b64(b)]), inline_scripts: ['1'], manifest_json: manifest, hash: hashB64u(utf8ToBytes(manifest)), id: manifestUrlId(manifest) },
  policy: [
    { name: 'ACCEPT valid release', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: cosignedNote, entries }, last: null, now: NOW, expect: { ok: true } },
    { name: 'log_signature: wrong log key', trust: trust([otherVkey], accept.witnesses), evidence: { manifest, checkpoint: cosignedNote, entries }, last: null, now: NOW, expect: { ok: false, reason: 'log_signature' } },
    { name: 'witness: no cosignature', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: signedNote, entries }, last: null, now: NOW, expect: { ok: false, reason: 'witness' } },
    { name: 'log_mismatch: entries not the tree', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: cosignedNote, entries: [] }, last: null, now: NOW, expect: { ok: false, reason: 'log_mismatch' } },
    { name: 'not_logged: manifest not committed', trust: trust(accept.logs, accept.witnesses), evidence: { manifest: m2, checkpoint: cosignedNote, entries }, last: null, now: NOW, expect: { ok: false, reason: 'not_logged' } },
    { name: 'revoked', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: noteRev, entries: revEntries }, last: null, now: NOW, expect: { ok: false, reason: 'revoked' } },
    { name: 'outdated: older than KEEP_RELEASES', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: note3, entries: threeEntries }, last: null, now: NOW, expect: { ok: false, reason: 'outdated' } },
    { name: 'rolled_back', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: cosignedNote, entries }, last: { size: 5, root: b64(rootHash(leaves)) }, now: NOW, expect: { ok: false, reason: 'rolled_back' } },
    { name: 'forked', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: cosignedNote, entries }, last: { size: 1, root: b64(rootHash([leafHash(utf8ToBytes('other'))])) }, now: NOW, expect: { ok: false, reason: 'forked' } },
    { name: 'bad_manifest', trust: trust(accept.logs, accept.witnesses), evidence: { manifest: 'not json', checkpoint: cosignedNote, entries }, last: null, now: NOW, expect: { ok: false, reason: 'bad_manifest' } },
    { name: 'bad_checkpoint', trust: trust(accept.logs, accept.witnesses), evidence: { manifest, checkpoint: 'garbage', entries }, last: null, now: NOW, expect: { ok: false, reason: 'bad_checkpoint' } },
  ],
};

mkdirSync(join(here, '..', 'vectors'), { recursive: true });
writeFileSync(join(here, '..', 'vectors', 'vectors.json'), JSON.stringify(vectors, null, 1) + '\n');
console.log(`wrote vectors/vectors.json: ${vectors.policy.length} policy, ${vectors.note_hybrid.negatives.length} note negatives, ${vectors.merkle.leaves_hex.length}-leaf tree`);
