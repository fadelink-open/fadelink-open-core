/**
 * SPEC §10 step 8: a WITHDRAWAL (WAICT's tombstone, `emergency_opt_out`). It is decided only
 * after steps 1–7 pass, only as the site's own newest release, and even then it is a
 * refusal: a withdrawal never makes a page run, so it can never act as a remote off-switch.
 */
import * as iv from '../scripts/independent-verifier.mjs';
import { describe, expect, it } from 'vitest';
import {
  ALG_COSIGNATURE_V1,
  addCosignatures,
  buildManifest,
  bundlesFor,
  cosignLine,
  documentVerdict,
  encodeEntryBundle,
  evaluate,
  evaluateFull,
  evaluateIncremental,
  formatCheckpoint,
  formatVerifierKey,
  hashB64u,
  leafHashOf,
  listsCode,
  parseManifest,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  signNote,
  signerFromSeed,
  utf8ToBytes,
  withdrawalManifest,
  type ReleaseLeaf,
  type Trust,
} from '@fadelink/core/waict';

const LOG = 'log.withdrawal.example/releases';
const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(41));
const otherLogKey = signerFromSeed(LOG, new Uint8Array(32).fill(43));
const witness = signerFromSeed('witness.withdrawal.example', new Uint8Array(32).fill(42), ALG_COSIGNATURE_V1);
const SITE = 'https://withdrawal.example';
const NOW = 1_795_000_000;
const DAY = 86_400;
const trust: Trust = {
  origin: SITE,
  logs: [parseVerifierKey(formatVerifierKey(logKey))],
  witnesses: [parseVerifierKey(formatVerifierKey(witness))],
  minWitnesses: 1,
  maxCosignatureAgeSeconds: 7 * DAY,
};

const app = (n: number) => serializeManifest(buildManifest({ files: [['/index.html', utf8ToBytes(`page ${n}`)]] }));
const W1 = serializeManifest(withdrawalManifest(SITE, NOW - 3 * DAY));
const W2 = serializeManifest(withdrawalManifest(SITE, NOW - DAY));

let t = 0;
const leaf = (manifest: string, o: Partial<ReleaseLeaf> = {}) =>
  serializeLeaf({ v: 1, kind: 'release', origin: SITE, release: `r${++t}`, buildId: `b${t}`, commit: '0'.repeat(40), manifest: hashB64u(utf8ToBytes(manifest)), time: NOW - 10 * DAY + t, ...o });

function checkpoint(entries: string[], o: { signer?: typeof logKey; cosignedAt?: number | null } = {}) {
  const body = formatCheckpoint({ origin: LOG, size: entries.length, root: rootHash(entries.map(leafHashOf)) });
  const note = signNote(body, [o.signer ?? logKey]);
  const at = o.cosignedAt === undefined ? NOW - 60 : o.cosignedAt;
  return at === null ? note : addCosignatures(note, [cosignLine(witness, body, at)]);
}
const judge = (entries: string[], manifest: string, o: Parameters<typeof checkpoint>[1] = {}) =>
  evaluate(trust, { manifest, checkpoint: checkpoint(entries, o), entries }, null, NOW);

const v1 = leaf(app(1));
const v2 = leaf(app(2));
const withdrawn = [v1, v2, leaf(W1)];

describe('a withdrawal (SPEC §10 step 8)', () => {
  it('the site’s newest, logged, cosigned withdrawal is refused as `withdrawn`, on both paths', () => {
    const d = judge(withdrawn, W1);
    expect(d).toMatchObject({ ok: false, reason: 'withdrawn' });
    expect(!d.ok && d.detail).toMatch(/publicly withdrew.*log entry 2/);
    // The incremental path (SPEC §10b), from a view of the log before the withdrawal.
    const before = evaluateFull(trust, { manifest: app(2), checkpoint: checkpoint([v1, v2]), entries: [v1, v2] }, null, NOW);
    if (!before.ok) throw new Error(before.detail);
    const raw = withdrawn.map(utf8ToBytes);
    const bundles = bundlesFor(before.view.size, raw.length).map((r) => encodeEntryBundle(raw.slice(r.index * 256, r.index * 256 + (r.width ?? 256))));
    expect(evaluateIncremental(trust, { manifest: W1, checkpoint: checkpoint(withdrawn), bundles }, before.view, NOW)).toMatchObject({ ok: false, reason: 'withdrawn' });
  });

  it('replayed after the site logged a newer release, it is `outdated`, not `withdrawn`', () => {
    const cameBack = [...withdrawn, leaf(app(3))];
    const d = judge(cameBack, W1);
    expect(d).toMatchObject({ ok: false, reason: 'outdated' });
    expect(!d.ok && d.detail).toMatch(/is a withdrawal, and the site has logged a newer release since/);
    // ...and the release that superseded it runs.
    expect(judge(cameBack, app(3)).ok).toBe(true);
  });

  it('a second withdrawal after a comeback is honoured; the first stays superseded', () => {
    const again = [...withdrawn, leaf(app(3)), leaf(W2)];
    expect(judge(again, W2)).toMatchObject({ ok: false, reason: 'withdrawn' });
    expect(judge(again, W1)).toMatchObject({ ok: false, reason: 'outdated' });
  });

  it('a revoked withdrawal is not honoured, and the release before it is current again', () => {
    const revoked = [...withdrawn, leaf(W1, { kind: 'revoke' })];
    expect(judge(revoked, W1)).toMatchObject({ ok: false, reason: 'revoked' });
    expect(judge(revoked, app(2)).ok).toBe(true);
  });

  it('a withdrawal nobody logged is `not_logged`', () => {
    expect(judge([v1, v2], W1)).toMatchObject({ ok: false, reason: 'not_logged' });
  });

  it('one logged as "generic" (for every site) is refused: a withdrawal is for one site', () => {
    expect(judge([v1, leaf(W1, { origin: 'generic' })], W1)).toMatchObject({ ok: false, reason: 'bad_manifest', detail: expect.stringMatching(/generic/) });
  });

  it('one that also lists code is refused (`bad_manifest`)', () => {
    const mixed = serializeManifest({ ...withdrawalManifest(SITE, NOW - DAY), url_hashes: { '/index.html': hashB64u(utf8ToBytes('page 9')) } });
    expect(judge([v1, leaf(mixed)], mixed)).toMatchObject({ ok: false, reason: 'bad_manifest', detail: 'a withdrawal lists code' });
  });

  it('it is never decided before steps 1–4: signature, witnesses, freshness, memory all come first', () => {
    expect(judge(withdrawn, W1, { signer: otherLogKey })).toMatchObject({ reason: 'log_signature' });
    expect(judge(withdrawn, W1, { cosignedAt: null })).toMatchObject({ reason: 'witness' });
    expect(judge(withdrawn, W1, { cosignedAt: NOW - 8 * DAY })).toMatchObject({ reason: 'witness' });
    const later = [...withdrawn, leaf(app(3))];
    const seen = { size: later.length, root: Buffer.from(rootHash(later.map(leafHashOf))).toString('base64') };
    expect(evaluate(trust, { manifest: W1, checkpoint: checkpoint(withdrawn), entries: withdrawn }, seen, NOW)).toMatchObject({ reason: 'rolled_back' });
    const forked = [v1, v2, leaf(W2)];
    const sameSize = { size: withdrawn.length, root: Buffer.from(rootHash(withdrawn.map(leafHashOf))).toString('base64') };
    expect(evaluate(trust, { manifest: W2, checkpoint: checkpoint(forked), entries: forked }, sameSize, NOW)).toMatchObject({ reason: 'forked' });
  });

  it('it does not revoke the release before it: that release still runs (revoke it if it must not)', () => {
    expect(judge(withdrawn, app(2)).ok).toBe(true);
  });

  it('no document is ever acceptable under a withdrawal manifest (WAICT’s tombstone → accept is not applied)', () => {
    const m = parseManifest(W1);
    for (const [bytes, path] of [[utf8ToBytes('page 1'), '/'], [utf8ToBytes(''), '/index.html'], [utf8ToBytes('<!doctype html>'), '/x/']] as const) {
      expect(documentVerdict(bytes, path, m)).toEqual({ ok: false, reason: 'missing_from_manifest' });
      // The independent verifier (SPEC §10a, no core imports) agrees: this is what a verifier
      // without step 8 (SPEC v0.4) would fall back on.
      expect(iv.documentVerdict(bytes, path, JSON.parse(W1))).toEqual({ ok: false, reason: 'missing_from_manifest' });
    }
  });
});

describe('withdrawalManifest', () => {
  it('lists no code, sets emergency_opt_out, and is unique to its origin and time', () => {
    const m = withdrawalManifest(SITE, 100);
    expect(m.emergency_opt_out).toBe(true);
    expect(listsCode(m)).toBe(false);
    expect(listsCode(buildManifest({ files: [['/a.js', utf8ToBytes('a')]] }))).toBe(true);
    expect(listsCode({ url_hashes: {}, fallback_hashes: [hashB64u(utf8ToBytes('x'))] })).toBe(true);
    expect(serializeManifest(withdrawalManifest(SITE, 100))).not.toBe(serializeManifest(withdrawalManifest(SITE, 101)));
    expect(serializeManifest(withdrawalManifest(SITE, 100))).not.toBe(serializeManifest(withdrawalManifest('https://other.example', 100)));
    expect(parseManifest(serializeManifest(m))).toEqual(m);
  });

  it('refuses a bad origin or time, and a parser refuses a malformed withdrawal field', () => {
    expect(() => withdrawalManifest('generic', 1)).toThrow(/origin/);
    expect(() => withdrawalManifest(SITE, -1)).toThrow(/time/);
    expect(() => withdrawalManifest(SITE, 1.5)).toThrow(/time/);
    expect(() => parseManifest('{"url_hashes":{},"fadelink_withdrawal":7}')).toThrow(/fadelink_withdrawal/);
    expect(() => parseManifest('{"url_hashes":{},"fadelink_withdrawal":""}')).toThrow(/fadelink_withdrawal/);
  });
});
