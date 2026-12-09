/**
 * Post-quantum witness cosignatures on the open core's OWN RFC-6962 log: C2SP's ML-DSA-44
 * checkpoint cosignature (tlog-cosignature / tlog-checkpoint, registry byte 0x06). A
 * witness may hold it alone, or paired with an Ed25519 (0x04) key under the same name;
 * a paired witness counts only when BOTH lines verify. Covers the exact signed bytes, a
 * frozen vector, role separation, lengths, and the pairing rule (no downgrade, distinct
 * counting).
 */
import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519';
import { waictCosignLineEd25519, verifyWaictCosignatureEd25519 } from '@fadelink/core/waict/waictCosignature';
import {
  ALG_COSIGNATURE_V1,
  ALG_COSIGNATURE_MLDSA44,
  signerFromSeed,
  hybridSignerFromSeed,
  verifyMlDsa44,
  cosignLine,
  cosignedSubtreeMessage,
  addCosignatures,
  signNote,
  verifiedCosignatures,
  verifiedSigners,
  parseVerifierKey,
  parseRoleKey,
  keyHash,
  concatBytes,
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
  evaluate,
  type Trust,
  type Evidence,
  type Signer,
  type VerifierKey,
} from '@fadelink/core/waict';

const enc = (s: string) => utf8ToBytes(s);
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const LOG = 'log.example/releases';
const SITE = 'https://site.example';
const NOW = 1_795_000_000;
const WT = NOW - 60;

const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(1));
const pqSeed = new Uint8Array(32).fill(3);
const pqWitness = signerFromSeed('witness.example', pqSeed, ALG_COSIGNATURE_MLDSA44); // 0x06
const edWitness = signerFromSeed('witness.example', new Uint8Array(32).fill(4), ALG_COSIGNATURE_V1); // same name, 0x04
const pqAlias = signerFromSeed('witness.alias', pqSeed, ALG_COSIGNATURE_MLDSA44); // SAME key, another name

const manifestText = serializeManifest(buildManifest({ files: [['/a.js', enc('x')]] }));
const leafStr = serializeLeaf({ v: 1, kind: 'release', origin: SITE, release: 'v1', buildId: 'b1', commit: '1'.repeat(40), manifest: hashB64u(enc(manifestText)), time: NOW - 100 });
const entries = [leafStr];
const root = rootHash(entries.map(leafHashOf));
const cpBody = formatCheckpoint({ origin: LOG, size: entries.length, root });

const vkey = (s: Signer): VerifierKey => parseVerifierKey(formatVerifierKey(s));
const noteWith = (lines: string[]) => addCosignatures(signNote(cpBody, [logKey]), lines);
const evWith = (lines: string[]): Evidence => ({ manifest: manifestText, entries, checkpoint: noteWith(lines) });
const trustOf = (witnesses: VerifierKey[], minWitnesses = 1): Trust => ({ origin: SITE, logs: [vkey(logKey)], witnesses, minWitnesses, maxCosignatureAgeSeconds: 7 * 86400 });
const mutate = (line: string, fn: (b: Uint8Array) => Uint8Array) => {
  const m = line.match(/^— (\S+) (\S+)\n$/)!;
  return `— ${m[1]} ${toBase64(fn(fromBase64(m[2]!)))}\n`;
};
const pqLine = cosignLine(pqWitness, cpBody, WT);
const edLine = cosignLine(edWitness, cpBody, WT);

describe('C2SP ML-DSA-44 (0x06) witness cosignature — crypto', () => {
  it('signs exactly the CosignedSubtree bytes of tlog-cosignature', () => {
    const m = cosignedSubtreeMessage('w.example', 0x0001020304050607, 'o.example', 5, new Uint8Array(32).fill(0xab));
    expect(hex(m)).toBe(
      hex(enc('subtree/v1\n\0')) + '09' + hex(enc('w.example')) + '0001020304050607' + '09' + hex(enc('o.example')) +
        '0000000000000000' + '0000000000000005' + 'ab'.repeat(32),
    );
    expect(m.length).toBe(12 + 1 + 9 + 8 + 1 + 9 + 8 + 8 + 32);
  });

  it('a valid 0x06 line verifies, and evaluate() accepts a witness enrolled with ML-DSA-44 alone', () => {
    expect(verifiedCosignatures(noteWith([pqLine]), [vkey(pqWitness)])).toMatchObject([
      { witness: 'witness.example', timestamp: WT, alg: ALG_COSIGNATURE_MLDSA44 },
    ]);
    expect(evaluate(trustOf([vkey(pqWitness)]), evWith([pqLine]), null, NOW)).toMatchObject({ ok: true, witnesses: ['witness.example'] });
  });

  it('a tampered signature, a changed timestamp or another checkpoint is rejected', () => {
    const tamperedSig = mutate(pqLine, (b) => { b[4 + 8 + 100] ^= 0x01; return b; });
    const tamperedTime = mutate(pqLine, (b) => { b[4 + 7] ^= 0x01; return b; });
    for (const bad of [tamperedSig, tamperedTime]) expect(verifiedCosignatures(noteWith([bad]), [vkey(pqWitness)])).toEqual([]);
    const other = formatCheckpoint({ origin: LOG, size: 1, root: new Uint8Array(32).fill(9) });
    expect(verifiedCosignatures(addCosignatures(signNote(other, [logKey]), [pqLine]), [vkey(pqWitness)])).toEqual([]);
  });

  it('it commits to the cosigner name: the same key enrolled under another name does not accept the line', () => {
    const relabelled = pqLine.replace('— witness.example ', '— witness.alias ');
    expect(verifiedCosignatures(noteWith([relabelled]), [vkey(pqAlias)])).toEqual([]);
  });

  it('extension lines are not covered (tlog-checkpoint), unlike Ed25519; the log signature still covers them', () => {
    const withExt = `${cpBody}ext line\n`;
    const note = addCosignatures(signNote(withExt, [logKey]), [pqLine, edLine]);
    expect(verifiedCosignatures(note, [vkey(pqWitness), vkey(edWitness)]).map((c) => c.alg)).toEqual([ALG_COSIGNATURE_MLDSA44]);
  });

  it('verifyMlDsa44 rejects a wrong-length key or signature, and the signer refuses a name over 255 bytes', () => {
    const msg = cosignedSubtreeMessage('witness.example', WT, LOG, 1, root);
    const sig = fromBase64(pqLine.match(/^— \S+ (\S+)\n$/)![1]!).slice(12);
    expect(verifyMlDsa44(pqWitness.pub, msg, sig)).toBe(true);
    expect(verifyMlDsa44(pqWitness.pub.subarray(0, 1311), msg, sig)).toBe(false);
    expect(verifyMlDsa44(pqWitness.pub, msg, sig.subarray(0, sig.length - 1))).toBe(false);
    expect(() => signerFromSeed('a'.repeat(256), pqSeed, ALG_COSIGNATURE_MLDSA44)).toThrow(/255 bytes/);
  });

  it('role separation: 0x06 is NOT a log signer, and a 0xc0 log key is NOT a witness', () => {
    expect(verifiedSigners(signNote('hello\n', [pqWitness]), [vkey(pqWitness)])).toEqual([]);
    const noteKey = vkey(hybridSignerFromSeed('witness.example', pqSeed));
    expect(verifiedCosignatures(noteWith([pqLine]), [noteKey])).toEqual([]);
  });

  it('the frozen vector: same key from the seed, same signed bytes, and the stored line verifies', () => {
    const V = JSON.parse(readFileSync(new URL('../vectors/cosignature-mldsa44/vectors.json', import.meta.url), 'utf8'));
    const s = signerFromSeed(V.name, Buffer.from(V.seedHex, 'hex'), ALG_COSIGNATURE_MLDSA44);
    expect(toBase64(s.pub)).toBe(V.publicKeyBase64);
    expect(formatVerifierKey(s)).toBe(V.vkey);
    const [origin, size, r] = V.checkpointText.split('\n');
    expect(hex(cosignedSubtreeMessage(V.name, V.timestamp, origin, Number(size), fromBase64(r)))).toBe(V.cosignedSubtreeHex);
    expect(verifiedCosignatures(`${V.checkpointText}\n${V.line}`, [parseVerifierKey(V.vkey)])).toHaveLength(1);
  });
});

describe('the pairing rule: a witness enrolled with ML-DSA-44 AND Ed25519 needs both lines', () => {
  const paired = [vkey(pqWitness), vkey(edWitness)];

  it('baseline: an Ed25519 line counts when the name is enrolled only with Ed25519', () => {
    expect(evaluate(trustOf([vkey(edWitness)]), evWith([edLine]), null, NOW)).toMatchObject({ ok: true });
  });

  it('both lines: accepted, and the pair is ONE witness (minWitnesses 2 fails)', () => {
    expect(evaluate(trustOf(paired), evWith([pqLine, edLine]), null, NOW)).toMatchObject({ ok: true });
    expect(evaluate(trustOf(paired, 2), evWith([pqLine, edLine]), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });

  it('NO DOWNGRADE: the Ed25519 line alone does not count once ML-DSA-44 is enrolled', () => {
    expect(evaluate(trustOf(paired), evWith([edLine]), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });

  it('BOTH NEEDED: the ML-DSA-44 line alone does not count when Ed25519 is enrolled too', () => {
    expect(evaluate(trustOf(paired), evWith([pqLine]), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });

  it('a stale ML-DSA-44 line with a fresh Ed25519 line does not count', () => {
    const stale = cosignLine(pqWitness, cpBody, NOW - 8 * 86400);
    expect(evaluate(trustOf(paired), evWith([stale, edLine]), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });

  it('DISTINCT COUNT: one ML-DSA-44 key under two names counts as one', () => {
    const lines = [pqLine, cosignLine(pqAlias, cpBody, WT)];
    expect(evaluate(trustOf([vkey(pqWitness), vkey(pqAlias)], 2), evWith(lines), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
  });
});

describe('0x06 means two things in this repository, and neither is accepted as the other', () => {
  // C2SP's signed-note registry gives 0x06 to the ML-DSA-44 checkpoint cosignature (own log).
  // WAICT's draft uses 0x06 for its Ed25519 `waict-cosignature/v1` (the WAICT path). The two
  // differ in key length (1312 vs 32 bytes), body length and signed message.
  const TDOMAIN = 'site.example';

  it('a C2SP ML-DSA-44 line and key are refused by the WAICT 0x06 verifier', () => {
    const r = toBase64(root);
    expect(verifyWaictCosignatureEd25519(pqLine, { name: 'witness.example', pub: pqWitness.pub }, TDOMAIN, 1, r)).toBeNull();
    expect(verifyWaictCosignatureEd25519(pqLine, { name: 'witness.example', pub: pqWitness.pub.subarray(0, 32) }, TDOMAIN, 1, r)).toBeNull();
  });

  it('a WAICT 0x06 (32-byte Ed25519) key cannot be enrolled as an own-log witness, and its line does not verify there', () => {
    const seed = new Uint8Array(32).fill(7);
    const pub = ed25519.getPublicKey(seed);
    const waictVkey = `witness.example+${hex(keyHash('witness.example', 0x06, pub))}+${toBase64(concatBytes(new Uint8Array([0x06]), pub))}`;
    expect(() => parseVerifierKey(waictVkey)).toThrow(/wrong key length/);
    expect(() => parseRoleKey(waictVkey, 'witness')).toThrow();
    const waictLine = waictCosignLineEd25519('witness.example', seed, WT, TDOMAIN, 1, toBase64(root));
    expect(verifiedCosignatures(noteWith([waictLine]), [vkey(pqWitness)])).toEqual([]);
  });
});
