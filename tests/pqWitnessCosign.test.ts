/**
 * Post-quantum witness cosignatures (0xc4) on the open core's OWN RFC-6962 log —
 * the hybrid counterpart of 0x04, mirroring the 0xc0/0xc6 pattern. Owner-authorised
 * open-core fork of note.ts/cosignature.ts/policy.ts (2026-12-08); main keeps Ed25519
 * witnesses by design. Covers the both-must-verify property, role separation,
 * cross-protocol replay, exact lengths, and the mixed-enrollment policy rules.
 */
import { describe, it, expect } from 'vitest';
import {
  ALG_COSIGNATURE_V1,
  ALG_COSIGNATURE_HYBRID,
  signerFromSeed,
  hybridSignerFromSeed,
  hybridCosignerFromSeed,
  hybridCosignPublicKey,
  hybridPublicKey,
  verifyHybridCosign,
  cosignLine,
  cosignLineHybrid,
  cosignedMessage,
  addCosignatures,
  signNote,
  verifiedCosignatures,
  verifiedSigners,
  keyHash,
  parseVerifierKey,
  formatVerifierKey,
  buildManifest,
  serializeManifest,
  serializeLeaf,
  leafHashOf,
  rootHash,
  formatCheckpoint,
  hashB64u,
  utf8ToBytes,
  toBase64,
  fromBase64,
  concatBytes,
  evaluate,
  type Trust,
  type Evidence,
  type Signer,
  type VerifierKey,
} from '@fadelink/core/waict';

const enc = (s: string) => utf8ToBytes(s);
const LOG = 'log.example/releases';
const SITE = 'https://site.example';
const NOW = 1_795_000_000;
const WT = NOW - 60;

const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(1));
const pqSeed = new Uint8Array(32).fill(3);
const pqWitness = hybridCosignerFromSeed('witness.example', pqSeed); // 0xc4
const pqAlias = hybridCosignerFromSeed('witness.alias', pqSeed); // SAME key, different name

const manifestText = serializeManifest(buildManifest({ files: [['/a.js', enc('x')]] }));
const leafStr = serializeLeaf({ v: 1, kind: 'release', origin: SITE, release: 'v1', buildId: 'b1', commit: '1'.repeat(40), manifest: hashB64u(enc(manifestText)), time: NOW - 100 });
const entries = [leafStr];
const cpBody = formatCheckpoint({ origin: LOG, size: entries.length, root: rootHash(entries.map(leafHashOf)) });

const vkey = (s: Signer): VerifierKey => parseVerifierKey(formatVerifierKey(s));
const noteWith = (lines: string[]) => addCosignatures(signNote(cpBody, [logKey]), lines);
const evWith = (lines: string[]): Evidence => ({ manifest: manifestText, entries, checkpoint: noteWith(lines) });
const trustOf = (witnesses: VerifierKey[], minWitnesses = 1): Trust => ({ origin: SITE, logs: [vkey(logKey)], witnesses, minWitnesses, maxCosignatureAgeSeconds: 7 * 86400 });
const mutate = (line: string, fn: (b: Uint8Array) => Uint8Array) => {
  const m = line.match(/^— (\S+) (\S+)\n$/)!;
  return `— ${m[1]} ${toBase64(fn(fromBase64(m[2]!)))}\n`;
};
const pqLine = cosignLineHybrid(pqWitness, cpBody, WT);

describe('0xc4 post-quantum witness cosignature — crypto', () => {
  it('a valid 0xc4 line verifies and evaluate() accepts it', () => {
    expect(verifiedCosignatures(noteWith([pqLine]), [vkey(pqWitness)])).toMatchObject([
      { witness: 'witness.example', timestamp: WT, alg: ALG_COSIGNATURE_HYBRID },
    ]);
    expect(evaluate(trustOf([vkey(pqWitness)]), evWith([pqLine]), null, NOW)).toMatchObject({ ok: true, witnesses: ['witness.example'] });
  });

  it('both halves must verify: a tampered ML-DSA half and a stripped line are rejected', () => {
    const tamperedMldsa = mutate(pqLine, (b) => { b[4 + 8 + 64] ^= 0x01; return b; }); // first ML-DSA byte
    const tamperedEd = mutate(pqLine, (b) => { b[4 + 8] ^= 0x01; return b; }); // first Ed25519 byte
    const stripped = mutate(pqLine, (b) => b.subarray(0, 4 + 8 + 64)); // drop the ML-DSA half
    for (const bad of [tamperedMldsa, tamperedEd, stripped]) {
      expect(verifiedCosignatures(noteWith([bad]), [vkey(pqWitness)])).toEqual([]);
    }
  });

  it('verifyHybridCosign rejects wrong-length key and signature', () => {
    const msg = cosignedMessage(WT, cpBody);
    const sig = fromBase64(pqLine.match(/^— \S+ (\S+)\n$/)![1]!).slice(12); // edSig ‖ mldsaSig
    expect(verifyHybridCosign(pqWitness.pub, msg, sig)).toBe(true);
    expect(verifyHybridCosign(pqWitness.pub.subarray(0, 1983), msg, sig)).toBe(false);
    expect(verifyHybridCosign(pqWitness.pub, msg, sig.subarray(0, sig.length - 1))).toBe(false);
  });

  it('role separation: 0xc4 is NOT a log signer, and 0xc0 is NOT a witness', () => {
    // A 0xc4 key cannot act as a log signer, even on a note it "signed".
    expect(verifiedSigners(signNote('hello\n', [pqWitness]), [vkey(pqWitness)])).toEqual([]);
    // A 0xc0 (note) key is skipped by the witness verifier.
    const noteKey = vkey(hybridSignerFromSeed('witness.example', pqSeed));
    expect(verifiedCosignatures(noteWith([pqLine]), [noteKey])).toEqual([]);
  });

  it('cross-protocol: the 0xc4 key differs from the 0xc0 key for the same seed, and a 0xc0 line is not a 0xc4 cosignature', () => {
    expect(toBase64(hybridCosignPublicKey(pqSeed))).not.toBe(toBase64(hybridPublicKey(pqSeed)));
    // A 0xc0 note signature line over the checkpoint text, offered as a cosignature, fails.
    const noteSig = signNote(cpBody, [hybridSignerFromSeed('witness.example', pqSeed)]);
    const line = noteSig.slice(noteSig.indexOf('\n—') + 1);
    expect(verifiedCosignatures(noteWith([line]), [vkey(pqWitness)])).toEqual([]);
  });
});

describe('0xc4 — mixed-enrollment policy (no-downgrade + distinct counting)', () => {
  const edPub = pqWitness.pub.slice(0, 32);
  // The attacker strips the 0xc4 line to its Ed25519 half and re-encodes it as a 0x04 line.
  const blob = fromBase64(pqLine.match(/^— \S+ (\S+)\n$/)![1]!);
  const downgrade = `— witness.example ${toBase64(concatBytes(keyHash('witness.example', ALG_COSIGNATURE_V1, edPub), blob.slice(4, 12), blob.slice(12, 12 + 64)))}\n`;
  const edWitnessKey: VerifierKey = { name: 'witness.example', alg: ALG_COSIGNATURE_V1, pub: edPub, keyHash: keyHash('witness.example', ALG_COSIGNATURE_V1, edPub) };

  it('the stripped-to-0x04 line IS accepted when the witness is enrolled only as 0x04 (baseline)', () => {
    expect(evaluate(trustOf([edWitnessKey]), evWith([downgrade]), null, NOW)).toMatchObject({ ok: true });
  });

  it('NO-DOWNGRADE: once the witness is also enrolled as 0xc4, the stripped 0x04 line no longer counts', () => {
    const r = evaluate(trustOf([edWitnessKey, vkey(pqWitness)]), evWith([downgrade]), null, NOW);
    expect(r).toMatchObject({ ok: false, reason: 'witness' });
  });

  it('DISTINCT COUNT: a 0x04 + a 0xc4 line from the same witness name count as one', () => {
    const lines = [downgrade, pqLine];
    // min 1 passes (the 0xc4 line), min 2 fails (same witness counted once).
    expect(evaluate(trustOf([edWitnessKey, vkey(pqWitness)], 1), evWith(lines), null, NOW).ok).toBe(true);
    expect(evaluate(trustOf([edWitnessKey, vkey(pqWitness)], 2), evWith(lines), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });

  it('DISTINCT COUNT: one key under two names counts as one', () => {
    const lines = [pqLine, cosignLineHybrid(pqAlias, cpBody, WT)];
    expect(evaluate(trustOf([vkey(pqWitness), vkey(pqAlias)], 2), evWith(lines), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });
});
