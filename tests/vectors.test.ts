/**
 * Conformance: the reference implementation against the COMMITTED vectors
 * (vectors/vectors.json, produced by scripts/gen-vectors.ts). This test only
 * READS the vectors — it never regenerates them, so it is not a tautology.
 * Deterministic layers are checked byte-exact; signatures are verify-only; policy
 * decisions are checked against a fixed `now`.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  hybridPublicKey, keyHash, formatVerifierKey, parseVerifierKey, ALG_HYBRID_ED25519_MLDSA65,
  verifiedSigners, verifiedCosignatures,
  formatCheckpoint, parseCheckpoint,
  leafHash, rootHash, verifyInclusion, verifyConsistency,
  buildManifest, serializeManifest, manifestUrlId, hashB64u,
  normalizeLogPath, waictHeaderValue, MANIFEST_PREFIX,
  evaluate, utf8ToBytes, parseLeaf,
} from '@fadelink/core/waict';
import { canonicalJson } from '@fadelink/core/workspace/canonical';

const V = JSON.parse(readFileSync(new URL('../vectors/vectors.json', import.meta.url), 'utf8'));
const hexToBytes = (h: string) => new Uint8Array(Buffer.from(h, 'hex'));
const b = (h: string) => Buffer.from(h, 'hex').toString('hex'); // normalise
const hx = (u: Uint8Array) => Buffer.from(u).toString('hex');

describe('conformance vectors (read-only)', () => {
  it('keys: hybrid public key, keyhash and verifier-key string are byte-exact', () => {
    const seed = hexToBytes(V.keys.hybrid_log.seed_hex);
    expect(hx(hybridPublicKey(seed))).toBe(V.keys.hybrid_log.pub_hex);
    expect(hx(keyHash(V.keys.hybrid_log.vkey.split('+')[0], ALG_HYBRID_ED25519_MLDSA65, hexToBytes(V.keys.hybrid_log.pub_hex)))).toBe(V.keys.hybrid_log.keyHash_hex);
    const k = parseVerifierKey(V.keys.hybrid_log.vkey);
    expect(formatVerifierKey(k)).toBe(V.keys.hybrid_log.vkey);
    expect(hx(k.pub)).toBe(V.keys.hybrid_log.pub_hex);
  });

  it('canonical JSON is byte-exact (key order, escaping, numbers)', () => {
    for (const c of V.canonical_json) expect(canonicalJson(c.value)).toBe(c.canonical);
  });

  it('Merkle root, inclusion and consistency proofs verify', () => {
    const leaves = V.merkle.leaves_hex.map(hexToBytes);
    expect(hx(rootHash(leaves))).toBe(V.merkle.root_hex);
    expect(hx(rootHash([]))).toBe(V.merkle.empty_root_hex);
    const inc = V.merkle.inclusion;
    expect(verifyInclusion(inc.index, inc.size, hexToBytes(inc.leaf_hex), inc.proof_hex.map(hexToBytes), hexToBytes(inc.root_hex))).toBe(true);
    const con = V.merkle.consistency;
    expect(verifyConsistency(con.m, con.n, hexToBytes(con.rootM_hex), hexToBytes(con.rootN_hex), con.proof_hex.map(hexToBytes))).toBe(true);
  });

  it('checkpoint body round-trips', () => {
    const cp = V.checkpoint;
    const text = formatCheckpoint({ origin: cp.origin, size: cp.size, root: new Uint8Array(Buffer.from(cp.root_b64, 'base64')) });
    expect(text).toBe(cp.text);
    expect(parseCheckpoint(cp.text).size).toBe(cp.size);
  });

  it('hybrid note: the valid note verifies, every negative is rejected', () => {
    const vkey = parseVerifierKey(V.note_hybrid.vkey);
    expect(verifiedSigners(V.note_hybrid.valid, [vkey])).toHaveLength(1);
    for (const neg of V.note_hybrid.negatives) {
      expect(verifiedSigners(neg.note, [vkey]), neg.name).toHaveLength(0);
    }
  });

  it('cosignature verifies and its timestamp reads back', () => {
    const w = parseVerifierKey(V.cosignature.witness_vkey);
    const cs = verifiedCosignatures(V.cosignature.note, [w]);
    expect(cs).toHaveLength(1);
    expect(cs[0]!.timestamp).toBe(V.cosignature.timestamp);
  });

  it('well-known: log paths and the header are byte-exact', () => {
    expect(MANIFEST_PREFIX).toBe(V.wellknown.manifest_prefix);
    expect(waictHeaderValue(V.wellknown.header_example.id)).toBe(V.wellknown.header_example.value);
    for (const ok of V.wellknown.logpath_valid) expect(normalizeLogPath(ok.in ?? undefined)).toBe(ok.out);
    for (const bad of V.wellknown.logpath_reject) expect(() => normalizeLogPath(bad), bad).toThrow();
  });

  it('manifest build is byte-exact', () => {
    const files = V.manifest.files_b64.map(([p, b64]: [string, string]) => [p, new Uint8Array(Buffer.from(b64, 'base64'))]) as Array<[string, Uint8Array]>;
    const m = serializeManifest(buildManifest({ files, inlineScripts: V.manifest.inline_scripts }));
    expect(m).toBe(V.manifest.manifest_json);
    expect(hashB64u(utf8ToBytes(m))).toBe(V.manifest.hash);
    expect(manifestUrlId(m)).toBe(V.manifest.id);
  });

  it('policy decisions match for accept and every refusal', () => {
    for (const p of V.policy) {
      const trust = { origin: p.trust.origin, logs: p.trust.logs.map(parseVerifierKey), witnesses: p.trust.witnesses.map(parseVerifierKey), minWitnesses: p.trust.minWitnesses, maxCosignatureAgeSeconds: p.trust.maxCosignatureAgeSeconds };
      const d = evaluate(trust, p.evidence, p.last, p.now);
      if (p.expect.ok) expect(d.ok, p.name).toBe(true);
      else {
        expect(d.ok, p.name).toBe(false);
        expect((d as { reason: string }).reason, p.name).toBe(p.expect.reason);
      }
    }
  });

  it('every SPEC §10 refusal code has at least one policy vector', () => {
    const REASONS = ['bad_checkpoint', 'log_signature', 'witness', 'log_mismatch', 'rolled_back', 'forked', 'bad_manifest', 'not_logged', 'revoked', 'outdated'];
    const covered = new Set(V.policy.filter((p: { expect: { ok: boolean } }) => !p.expect.ok).map((p: { expect: { reason: string } }) => p.expect.reason));
    for (const r of REASONS) expect(covered.has(r), `no vector covers refusal "${r}"`).toBe(true);
  });

  it('malformed leaves are rejected (parseLeaf)', () => {
    for (const lr of V.leaf_reject) expect(() => parseLeaf(lr.leaf), lr.name).toThrow();
  });

  it('bad served paths are rejected (manifest build)', () => {
    for (const path of V.manifest_path_reject) expect(() => buildManifest({ files: [[path, new Uint8Array([1])]] }), path).toThrow();
  });
});
