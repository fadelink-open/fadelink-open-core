/**
 * A witness policy that would FAIL OPEN is refused (`bad_policy`), never evaluated.
 * Before this check, `minWitnesses: 0` accepted a checkpoint no witness had cosigned, and
 * NaN did too (`count < NaN` is false); an age limit of Infinity accepted any cosignature.
 */
import { describe, it, expect } from 'vitest';
import {
  ALG_COSIGNATURE_V1,
  addCosignatures,
  buildManifest,
  cosignLine,
  evaluate,
  formatCheckpoint,
  formatVerifierKey,
  hashB64u,
  leafHashOf,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  signerFromSeed,
  signNote,
  utf8ToBytes,
  witnessPolicyProblem,
  type Trust,
} from '@fadelink/core/waict';
import { verifyChainHeadWithProof } from '@fadelink/core/waict/chainProof';

const NOW = 1_795_000_000;
const SITE = 'https://site.example';
const LOG = 'log.example/releases';
const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(7));
const witness = signerFromSeed('witness.example', new Uint8Array(32).fill(8), ALG_COSIGNATURE_V1);
const manifest = serializeManifest(buildManifest({ files: [['/app.js', utf8ToBytes('1')]] }));
const leaf = serializeLeaf({
  v: 1, kind: 'release', origin: SITE, release: 'v1', buildId: hashB64u(utf8ToBytes('b')),
  commit: 'a'.repeat(40), manifest: hashB64u(utf8ToBytes(manifest)), time: NOW - 100,
});
const body = formatCheckpoint({ origin: LOG, size: 1, root: rootHash([leafHashOf(leaf)]) });
const unwitnessed = signNote(body, [logKey]); // the log's signature, NO cosignature
const staleWitnessed = addCosignatures(unwitnessed, [cosignLine(witness, body, NOW - 365 * 86400)]);

const trust = (over: Partial<Trust>): Trust => ({
  origin: SITE,
  logs: [parseVerifierKey(formatVerifierKey(logKey))],
  witnesses: [parseVerifierKey(formatVerifierKey(witness))],
  minWitnesses: 1,
  maxCosignatureAgeSeconds: 7 * 86400,
  ...over,
});
const run = (over: Partial<Trust>, checkpoint = unwitnessed, now = NOW) =>
  evaluate(trust(over), { manifest, checkpoint, entries: [leaf] }, null, now);

describe('witness policy validation', () => {
  it('names every fail-open value and accepts sound ones', () => {
    for (const m of [0, -1, 1.5, NaN, Infinity, '1', undefined, null])
      expect(witnessPolicyProblem({ minWitnesses: m, maxCosignatureAgeSeconds: 60 }), String(m)).toMatch(/minWitnesses/);
    for (const a of [0, -5, NaN, Infinity, '60', undefined])
      expect(witnessPolicyProblem({ minWitnesses: 1, maxCosignatureAgeSeconds: a }), String(a)).toMatch(/maxCosignatureAgeSeconds/);
    expect(witnessPolicyProblem({ minWitnesses: 1, maxCosignatureAgeSeconds: 60, now: NaN })).toMatch(/now/);
    expect(witnessPolicyProblem({ minWitnesses: 1, maxCosignatureAgeSeconds: 60, now: NOW, futureSlackSeconds: NaN })).toMatch(/futureSlack/);
    expect(witnessPolicyProblem({ minWitnesses: 1, maxCosignatureAgeSeconds: 60, now: NOW })).toBeNull();
    expect(witnessPolicyProblem({ minWitnesses: 3, maxCosignatureAgeSeconds: 1, now: NOW, futureSlackSeconds: 0 })).toBeNull();
  });

  it('own log: an unwitnessed checkpoint is refused, and minWitnesses 0 / NaN cannot change that', () => {
    expect(run({})).toMatchObject({ ok: false, reason: 'witness' });
    expect(run({ minWitnesses: 0 })).toMatchObject({ ok: false, reason: 'bad_policy' });
    expect(run({ minWitnesses: NaN })).toMatchObject({ ok: false, reason: 'bad_policy' });
    expect(run({ minWitnesses: -1 })).toMatchObject({ ok: false, reason: 'bad_policy' });
    expect(run({ minWitnesses: 0.5 })).toMatchObject({ ok: false, reason: 'bad_policy' });
  });

  it('own log: an age limit of Infinity cannot make a year-old cosignature count', () => {
    expect(run({}, staleWitnessed)).toMatchObject({ ok: false, reason: 'witness' });
    expect(run({ maxCosignatureAgeSeconds: Infinity }, staleWitnessed)).toMatchObject({ ok: false, reason: 'bad_policy' });
    expect(run({}, staleWitnessed, NaN)).toMatchObject({ ok: false, reason: 'bad_policy' });
  });

  it('own log: a sound policy with a fresh cosignature still verifies', () => {
    const fresh = addCosignatures(unwitnessed, [cosignLine(witness, body, NOW - 60)]);
    expect(run({}, fresh)).toMatchObject({ ok: true });
  });

  it('WAICT ChainHeadWithProof: a fail-open policy is refused before anything else', () => {
    const base = {
      domain: 'site.example', expectedResourceHash: new Uint8Array(32), trustedTdomains: ['t.example'],
      witnesses: [], minWitnesses: 1, now: NOW, maxCosignatureAgeSeconds: 600,
    };
    for (const over of [{ minWitnesses: 0 }, { minWitnesses: NaN }, { maxCosignatureAgeSeconds: Infinity }, { now: NaN }, { futureSlackSeconds: NaN }]) {
      expect(verifyChainHeadWithProof(new Uint8Array(0), { ...base, ...over }), JSON.stringify(over)).toEqual({ status: 'rejected', reason: 'bad_policy' });
    }
    expect(verifyChainHeadWithProof(new Uint8Array(0), base).status).toBe('rejected'); // sound policy: fails on the bytes, not the policy
    expect(verifyChainHeadWithProof(new Uint8Array(0), base)).not.toEqual({ status: 'rejected', reason: 'bad_policy' });
  });
});
