#!/usr/bin/env -S node --import tsx
/**
 * Generate the SPEC §10 DECISION vectors: vectors/policy/vectors.json (see PROVENANCE.md
 * there). Each case changes one thing, and its expected outcome is written HERE, by hand,
 * from SPEC §10, not taken from the reference: the generator runs the reference on every
 * case and refuses to write the file if any decision differs. So the vectors test the
 * reference against the spec's intent, and any other implementation against the vectors.
 *
 *   node --import tsx scripts/gen-policy-vectors.ts
 *
 * TEST-ONLY keys from fixed seeds. The default log key is Ed25519 (0x01), to keep the
 * file small; the post-quantum cases use the 0xc0 composite and a C2SP ML-DSA-44 (0x06)
 * witness, alone or paired with an Ed25519 (0x04) key under the same name.
 * Regenerating changes signature bytes (ML-DSA signing is hedged), never a decision.
 */
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ALG_COSIGNATURE_MLDSA44,
  ALG_COSIGNATURE_V1,
  ALG_ED25519,
  buildManifest,
  cosignLine,
  evaluate,
  formatCheckpoint,
  formatPrivateKey,
  formatVerifierKey,
  hashB64u,
  hybridSignerFromSeed,
  leafHashOf,
  parsePrivateKey,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  signNote,
  signerFromSeed,
  toBase64,
  utf8ToBytes,
  withdrawalManifest,
  type ReleaseLeaf,
  type Signer,
} from '../packages/core/src/waict/index';

const here = dirname(fileURLToPath(import.meta.url));
const NOW = 1_800_000_000;
const MAX_AGE = 604_800;
const SITE = 'https://site.example';
const LOG = 'log.policy.example/releases';
const seed = (b: number) => new Uint8Array(32).fill(b);

const edLog = signerFromSeed(LOG, seed(0x31), ALG_ED25519);
const otherLog = signerFromSeed(LOG, seed(0x32), ALG_ED25519);
const pqLog = hybridSignerFromSeed(LOG, seed(0x33));
const witnessAlgAsLog = signerFromSeed(LOG, seed(0x34), ALG_COSIGNATURE_V1);
const w = (name: string, s: number) => signerFromSeed(name, seed(s), ALG_COSIGNATURE_V1);
const W1 = w('w1.example', 0x41);
const W2 = w('w2.example', 0x42);
const W1rotated = w('w1.example', 0x43); // one name, a second key
const W1alias = w('w1-alias.example', 0x41); // one key, a second name
const WB = w('wb.example', 0x43); // shares W1rotated's key under another name
const WPQ = parsePrivateKey(formatPrivateKey('wpq.example', seed(0x44), ALG_COSIGNATURE_MLDSA44));
const WPQclassical = w('wpq.example', 0x45); // the same NAME's Ed25519 key: with WPQ, one paired witness
const stranger = w('stranger.example', 0x46);
const vk = (s: Signer) => formatVerifierKey(s);

const manifestOf = (label: string, extra: Record<string, unknown> = {}) =>
  serializeManifest({ ...buildManifest({ files: [['/index.html', utf8ToBytes(`<!doctype html><p>${label}</p>`)]] }), ...extra } as never);
const M = { v1: manifestOf('v1'), v2: manifestOf('v2'), v3: manifestOf('v3'), v4: manifestOf('v4') };
const W_SITE = serializeManifest(withdrawalManifest(SITE, NOW - 3000));
const W_GENERIC = serializeManifest(withdrawalManifest('https://generic.example', NOW - 3000));
const W_CODE = serializeManifest({ ...withdrawalManifest(SITE, NOW - 2999), url_hashes: { '/index.html': hashB64u(utf8ToBytes('x')) } } as never);
const W_FALLBACK = serializeManifest({ ...withdrawalManifest(SITE, NOW - 2998), fallback_hashes: [hashB64u(utf8ToBytes('x'))] } as never);

let t = NOW - 10_000;
const leaf = (kind: ReleaseLeaf['kind'], manifest: string, release: string, origin = SITE): string =>
  serializeLeaf({ v: 1, kind, origin, release, buildId: release, commit: '0'.repeat(40), manifest: hashB64u(utf8ToBytes(manifest)), time: t++ });
const rel = (m: string, r: string, o = SITE) => leaf('release', m, r, o);
const rev = (m: string, r: string, o = SITE) => leaf('revoke', m, r, o);

type Cosigner = [Signer, number];
function note(entries: string[], opts: { signers?: Signer[]; cosigners?: Cosigner[]; text?: string } = {}): string {
  const text = opts.text ?? formatCheckpoint({ origin: LOG, size: entries.length, root: rootHash(entries.map(leafHashOf)) });
  let n = signNote(text, opts.signers ?? [edLog]);
  for (const [s, at] of opts.cosigners ?? [[W1, NOW - 50]]) n += cosignLine(s, text, at);
  return n;
}

interface Trust { origin: string; logs: string[]; witnesses: string[]; minWitnesses: number | string; maxCosignatureAgeSeconds: number | string }
const trust = (o: Partial<Trust> = {}): Trust => ({ origin: SITE, logs: [vk(edLog)], witnesses: [vk(W1)], minWitnesses: 1, maxCosignatureAgeSeconds: MAX_AGE, ...o });
type Expect = { ok: true } | { ok: false; reason: string };
interface Case { name: string; trust: Trust; evidence: { manifest: string; checkpoint: string; entries: string[] }; last: { size: number; root: string } | null; now: number | string; expect: Expect }
const cases: Case[] = [];
const ok: Expect = { ok: true };
const no = (reason: string): Expect => ({ ok: false, reason });
function add(name: string, expect: Expect, entries: string[], manifest: string, o: { trust?: Partial<Trust>; noteOpts?: Parameters<typeof note>[1]; checkpoint?: string; last?: Case['last']; now?: number | string; served?: string[] } = {}) {
  cases.push({ name, trust: trust(o.trust), evidence: { manifest, checkpoint: o.checkpoint ?? note(entries, o.noteOpts), entries: o.served !== undefined ? o.served : entries }, last: o.last ?? null, now: o.now ?? NOW, expect });
}

// ---- A. Accepted ----
const one = [rel(M.v1, 'v1')];
add('accept: one release, Ed25519 log, one fresh witness', ok, one, M.v1);
add('accept: the vendor\'s generic release', ok, [rel(M.v1, 'v1', 'generic')], M.v1);
add('accept: the post-quantum composite (0xc0) log key', ok, one, M.v1, { trust: { logs: [vk(pqLog)] }, noteOpts: { signers: [pqLog] } });
add('accept: a post-quantum witness (ML-DSA-44, 0x06) enrolled alone', ok, one, M.v1, { trust: { witnesses: [vk(WPQ)] }, noteOpts: { cosigners: [[WPQ, NOW - 50]] } });
add('accept: a paired witness (ML-DSA-44 + Ed25519, one name) with both lines', ok, one, M.v1,
  { trust: { witnesses: [vk(WPQ), vk(WPQclassical)] }, noteOpts: { cosigners: [[WPQ, NOW - 50], [WPQclassical, NOW - 40]] } });
add('accept: two independent witnesses, minWitnesses 2', ok, one, M.v1, { trust: { witnesses: [vk(W1), vk(W2)], minWitnesses: 2 }, noteOpts: { cosigners: [[W1, NOW - 50], [W2, NOW - 40]] } });
const two = [rel(M.v1, 'v1'), rel(M.v2, 'v2')];
add('accept: the previous release (second newest; a rolling deploy)', ok, two, M.v1);
add('accept: an unknown manifest field is ignored (SPEC §8)', ok, [rel(manifestOf('u', { x_future_field: [1, 2] }), 'u')], manifestOf('u', { x_future_field: [1, 2] }));
add('accept: url_hashes absent means empty', ok, [rel('{}', 'empty')], '{}');
add('accept: the tree extends the one remembered', ok, two, M.v2, { last: { size: 1, root: toBase64(rootHash([leafHashOf(two[0]!)])) } });

// ---- B. bad_policy (step 0): a policy that would fail open ----
add('bad_policy: minWitnesses 0', no('bad_policy'), one, M.v1, { trust: { minWitnesses: 0 } });
add('bad_policy: minWitnesses NaN (written "NaN")', no('bad_policy'), one, M.v1, { trust: { minWitnesses: 'NaN' } });
add('bad_policy: minWitnesses 1.5', no('bad_policy'), one, M.v1, { trust: { minWitnesses: 1.5 } });
add('bad_policy: maxCosignatureAgeSeconds Infinity (written "Infinity")', no('bad_policy'), one, M.v1, { trust: { maxCosignatureAgeSeconds: 'Infinity' } });
add('bad_policy: maxCosignatureAgeSeconds 0', no('bad_policy'), one, M.v1, { trust: { maxCosignatureAgeSeconds: 0 } });
add('bad_policy: now NaN', no('bad_policy'), one, M.v1, { now: 'NaN' });

// ---- C. bad_checkpoint ----
add('bad_checkpoint: not a note', no('bad_checkpoint'), one, M.v1, { checkpoint: 'garbage' });
const root1 = toBase64(rootHash(one.map(leafHashOf)));
add('bad_checkpoint: size with a leading zero', no('bad_checkpoint'), one, M.v1, { noteOpts: { text: `${LOG}\n01\n${root1}\n` } });
const nonCanonicalRoot = root1.slice(0, -2) + String.fromCharCode(root1.charCodeAt(root1.length - 2) + 1) + '=';
add('bad_checkpoint: root is non-canonical base64 (a bit set under the padding)', no('bad_checkpoint'), one, M.v1, { noteOpts: { text: `${LOG}\n1\n${nonCanonicalRoot}\n` } });
{
  const n = note(one);
  const cut = n.indexOf('\n\n') + 2; // only the signature block: the root line above also ends in "="
  const sigs = n.slice(cut);
  if (!/^— \S+ \S+=\n/.test(sigs)) throw new Error('expected a padded log signature line first');
  add('bad_checkpoint: a signature line\'s base64 lacks its padding', no('bad_checkpoint'), one, M.v1, { checkpoint: n.slice(0, cut) + sigs.replace(/=\n/, '\n') });
}

// ---- D. log_signature ----
add('log_signature: signed by a key that is not trusted', no('log_signature'), one, M.v1, { noteOpts: { signers: [otherLog] } });
add('log_signature: DOWNGRADE, an Ed25519 signature while the composite is also trusted for the log', no('log_signature'), one, M.v1, { trust: { logs: [vk(edLog), vk(pqLog)] } });
{
  const full = note(one, { signers: [pqLog] });
  const sigLine = full.split('\n').find((l) => l.startsWith(`— ${LOG} `))!;
  const raw = Buffer.from(sigLine.slice(`— ${LOG} `.length), 'base64');
  const stripped = `— ${LOG} ${Buffer.concat([raw.subarray(0, 4 + 64)]).toString('base64')}`;
  add('log_signature: the composite line stripped to its Ed25519 half', no('log_signature'), one, M.v1, { trust: { logs: [vk(pqLog)] }, checkpoint: full.replace(sigLine, stripped) });
}
{
  const text = formatCheckpoint({ origin: LOG, size: 1, root: rootHash(one.map(leafHashOf)) });
  add('log_signature: a witness-algorithm (0x04) key listed as a log key never signs a checkpoint', no('log_signature'), one, M.v1,
    { trust: { logs: [vk(witnessAlgAsLog)] }, checkpoint: `${text}\n${cosignLine(witnessAlgAsLog, text, NOW - 50)}${cosignLine(W1, text, NOW - 50)}` });
}

// ---- E. witness ----
add('witness: no cosignature', no('witness'), one, M.v1, { noteOpts: { cosigners: [] } });
add('witness: only an untrusted witness cosigned', no('witness'), one, M.v1, { noteOpts: { cosigners: [[stranger, NOW - 50]] } });
add('witness: one second older than the limit', no('witness'), one, M.v1, { noteOpts: { cosigners: [[W1, NOW - MAX_AGE - 1]] } });
add('accept: exactly at the age limit', ok, one, M.v1, { noteOpts: { cosigners: [[W1, NOW - MAX_AGE]] } });
add('accept: 600 seconds in the future (the slack)', ok, one, M.v1, { noteOpts: { cosigners: [[W1, NOW + 600]] } });
add('witness: 601 seconds in the future', no('witness'), one, M.v1, { noteOpts: { cosigners: [[W1, NOW + 601]] } });
add('witness: [A/K1, A/K2, B/K2] is ONE witness (a greedy count says 2), minWitnesses 2', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(W1), vk(W1rotated), vk(WB)], minWitnesses: 2 }, noteOpts: { cosigners: [[W1, NOW - 50], [W1rotated, NOW - 50], [WB, NOW - 50]] } });
add('witness: one key under two names is one witness, minWitnesses 2', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(W1), vk(W1alias)], minWitnesses: 2 }, noteOpts: { cosigners: [[W1, NOW - 50], [W1alias, NOW - 50]] } });
add('witness: one name with two keys is one witness, minWitnesses 2', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(W1), vk(W1rotated)], minWitnesses: 2 }, noteOpts: { cosigners: [[W1, NOW - 50], [W1rotated, NOW - 50]] } });
add('witness: DOWNGRADE, only the Ed25519 line of a witness enrolled with ML-DSA-44 too', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(WPQclassical), vk(WPQ)] }, noteOpts: { cosigners: [[WPQclassical, NOW - 50]] } });
add('witness: only the ML-DSA-44 line of a witness enrolled with Ed25519 too (both are needed)', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(WPQclassical), vk(WPQ)] }, noteOpts: { cosigners: [[WPQ, NOW - 50]] } });
add('witness: a paired witness whose ML-DSA-44 line is stale', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(WPQ), vk(WPQclassical)] }, noteOpts: { cosigners: [[WPQ, NOW - MAX_AGE - 1], [WPQclassical, NOW - 50]] } });
add('witness: a paired witness is ONE witness, minWitnesses 2', no('witness'), one, M.v1,
  { trust: { witnesses: [vk(WPQ), vk(WPQclassical)], minWitnesses: 2 }, noteOpts: { cosigners: [[WPQ, NOW - 50], [WPQclassical, NOW - 50]] } });
// A key with two lines: it counts when SOME line verifies and is fresh, whichever comes first.
add('accept: one key, a stale line BEFORE a fresh one', ok, one, M.v1,
  { noteOpts: { cosigners: [[W1, NOW - MAX_AGE - 1], [W1, NOW - 50]] } });
add('accept: one key, a line too far in the future BEFORE a fresh one', ok, one, M.v1,
  { noteOpts: { cosigners: [[W1, NOW + 601], [W1, NOW - 50]] } });
add('witness: one key, two lines, both stale', no('witness'), one, M.v1,
  { noteOpts: { cosigners: [[W1, NOW - MAX_AGE - 1], [W1, NOW - MAX_AGE - 2]] } });
add('accept: a paired witness whose ML-DSA-44 key has a stale line, then a fresh one', ok, one, M.v1,
  { trust: { witnesses: [vk(WPQ), vk(WPQclassical)] }, noteOpts: { cosigners: [[WPQ, NOW - MAX_AGE - 1], [WPQclassical, NOW - 50], [WPQ, NOW - 50]] } });
add('accept: the same classical line when the name is enrolled only classically (control)', ok, one, M.v1,
  { trust: { witnesses: [vk(WPQclassical)] }, noteOpts: { cosigners: [[WPQclassical, NOW - 50]] } });

// ---- F. log_mismatch ----
add('log_mismatch: fewer entries than the checkpoint size', no('log_mismatch'), two, M.v1, { served: [two[0]!] });
add('log_mismatch: an entry changed (not the signed tree)', no('log_mismatch'), two, M.v1, { served: [two[0]!, rel(M.v3, 'v3')] });
// From the server, so possibly not a list at all (red team: the reference used to throw).
add('log_mismatch: entries is null, not a list', no('log_mismatch'), one, M.v1, { served: null as unknown as string[] });
add('log_mismatch: an entry is a number, not a string', no('log_mismatch'), one, M.v1, { served: [42 as unknown as string] });
{
  const malformed = [rel(M.v1, 'v1'), JSON.stringify({ v: 1, kind: 'release', origin: SITE, release: 'x', buildId: 'x', commit: '0'.repeat(40), manifest: hashB64u(utf8ToBytes(M.v2)), time: 1 })];
  add('log_mismatch: a signed entry is not a canonical leaf', no('log_mismatch'), malformed, M.v1);
  add('log_mismatch before bad_manifest: a malformed entry AND a manifest that does not parse', no('log_mismatch'), malformed, 'not json');
}
{
  // §8: a valid leaf is at most 65,535 bytes of UTF-8. At the limit in ASCII (65,535
  // characters too); one over in two-byte characters (about 33,000), so the bound is in
  // bytes, not characters.
  const padded = (bytes: number, ch: string) => {
    const base = { ...JSON.parse(rel(M.v2, 'pad')), x_pad: '' };
    const room = bytes - utf8ToBytes(serializeLeaf(base)).length;
    const unit = utf8ToBytes(ch).length;
    const text = serializeLeaf({ ...base, x_pad: ch.repeat(Math.floor(room / unit)) + 'x'.repeat(room % unit) });
    if (utf8ToBytes(text).length !== bytes) throw new Error(`padded leaf is ${utf8ToBytes(text).length} bytes, not ${bytes}`);
    return text;
  };
  add('accept: a leaf with an extra member, exactly 65,535 bytes (SPEC §8)', ok, [rel(M.v1, 'v1'), padded(65535, 'x')], M.v1);
  add('log_mismatch: a leaf of 65,536 bytes, in two-byte characters (SPEC §8)', no('log_mismatch'), [rel(M.v1, 'v1'), padded(65536, '\u00e9')], M.v1);
  const extra = serializeLeaf({ v: 1, kind: 'release', origin: SITE, release: 'x', buildId: 'x', commit: '0'.repeat(40), manifest: hashB64u(utf8ToBytes(M.v1)), time: 1, note: 'extra member' } as never);
  add('accept: a leaf with an extra member (allowed; the leaf hash covers it)', ok, [extra], M.v1);
}

// ---- G. rolled_back / forked ----
add('rolled_back: smaller than the tree remembered', no('rolled_back'), one, M.v1, { last: { size: 2, root: toBase64(rootHash(two.map(leafHashOf))) } });
add('forked: same size, another root', no('forked'), one, M.v1, { last: { size: 1, root: toBase64(rootHash([leafHashOf(rel(M.v4, 'other'))])) } });
add('forked: the remembered root is unreadable', no('forked'), one, M.v1, { last: { size: 1, root: '!!' } });

// ---- H. bad_manifest ----
add('bad_manifest: not JSON', no('bad_manifest'), one, 'not json');
add('bad_manifest: a JSON array', no('bad_manifest'), one, '[]');
add('bad_manifest: a path with a .. segment', no('bad_manifest'), one, JSON.stringify({ url_hashes: { '/a/../b.js': hashB64u(utf8ToBytes('x')) } }));
add('bad_manifest: an absolute-URL key', no('bad_manifest'), one, JSON.stringify({ url_hashes: { 'https://site.example/a.js': hashB64u(utf8ToBytes('x')) } }));
add('bad_manifest: a hash that is not 43 base64url characters', no('bad_manifest'), one, JSON.stringify({ url_hashes: { '/a.js': 'short' } }));
add('bad_manifest: emergency_opt_out is not a boolean', no('bad_manifest'), one, JSON.stringify({ emergency_opt_out: 'yes' }));

// ---- I. not_logged ----
add('not_logged: no leaf commits to the manifest', no('not_logged'), one, M.v2);
add('not_logged: logged only for another origin', no('not_logged'), [rel(M.v1, 'v1', 'https://other.example')], M.v1);
add('not_logged: only a revoke leaf names it', no('not_logged'), [rel(M.v2, 'v2'), rev(M.v1, 'v1')], M.v1);

// ---- J. revoked ----
add('revoked: a later revoke leaf', no('revoked'), [rel(M.v1, 'v1'), rev(M.v1, 'v1')], M.v1);
add('revoked: logging a revoked manifest again does not revive it (the FIRST leaf counts)', no('revoked'), [rel(M.v1, 'v1'), rev(M.v1, 'v1'), rel(M.v1, 'v1-again')], M.v1);

// ---- K. outdated ----
const three = [rel(M.v1, 'v1'), rel(M.v2, 'v2'), rel(M.v3, 'v3')];
add('outdated: the third newest release', no('outdated'), three, M.v1);
add('outdated: a release whose manifest was revoked BEFORE it was logged', no('outdated'), [rev(M.v1, 'v0'), rel(M.v1, 'v1')], M.v1);
add('accept: an older release is current again once the newer ones are revoked', ok, [...three, rev(M.v2, 'v2'), rev(M.v3, 'v3')], M.v1);
add('outdated: the first of two leaves for one manifest is not among the newest two', no('outdated'), [rel(M.v1, 'v1'), rel(M.v2, 'v2'), rel(M.v3, 'v3'), rel(M.v1, 'v1-again')], M.v1);

// ---- L. withdrawal (step 8) ----
const withdrawn = [rel(M.v1, 'v1'), rel(W_SITE, 'withdrawn')];
add('withdrawn: the site\'s newest release is a withdrawal', no('withdrawn'), withdrawn, W_SITE);
add('accept: the release before a withdrawal still verifies (a withdrawal revokes nothing)', ok, withdrawn, M.v1);
add('outdated: a withdrawal replayed after the site logged a newer release', no('outdated'), [...withdrawn, rel(M.v2, 'v2')], W_SITE);
add('bad_manifest: a withdrawal logged as generic', no('bad_manifest'), [rel(M.v1, 'v1'), rel(W_GENERIC, 'withdrawn', 'generic')], W_GENERIC);
add('bad_manifest: a withdrawal that lists code', no('bad_manifest'), [rel(M.v1, 'v1'), rel(W_CODE, 'withdrawn')], W_CODE);
add('bad_manifest: a withdrawal whose only code is a fallback hash', no('bad_manifest'), [rel(M.v1, 'v1'), rel(W_FALLBACK, 'withdrawn')], W_FALLBACK);
add('revoked: a revoked withdrawal', no('revoked'), [...withdrawn, rev(W_SITE, 'withdrawn')], W_SITE);
add('accept: the release before a revoked withdrawal is current again', ok, [...withdrawn, rev(W_SITE, 'withdrawn')], M.v1);
add('not_logged: a withdrawal that is not in the log', no('not_logged'), one, W_SITE);
add('witness before withdrawn: an unwitnessed withdrawal', no('witness'), withdrawn, W_SITE, { noteOpts: { cosigners: [] } });
add('log_signature before withdrawn: a withdrawal signed by an untrusted key', no('log_signature'), withdrawn, W_SITE, { noteOpts: { signers: [otherLog] } });

// ---- M. precedence ----
add('witness before bad_manifest: no witness, and a manifest that does not parse', no('witness'), one, 'not json', { noteOpts: { cosigners: [] } });
add('log_signature before witness: untrusted log key, and no witness', no('log_signature'), one, M.v1, { noteOpts: { signers: [otherLog], cosigners: [] } });
add('bad_policy before bad_checkpoint: minWitnesses 0 and a garbage checkpoint', no('bad_policy'), one, M.v1, { trust: { minWitnesses: 0 }, checkpoint: 'garbage' });

// ---- Check every expectation against the reference, then write. ----
const num = (x: number | string) => (typeof x === 'string' ? Number(x) : x);
const failures: string[] = [];
for (const c of cases) {
  const d = evaluate(
    { origin: c.trust.origin, logs: c.trust.logs.map(parseVerifierKey), witnesses: c.trust.witnesses.map(parseVerifierKey), minWitnesses: num(c.trust.minWitnesses), maxCosignatureAgeSeconds: num(c.trust.maxCosignatureAgeSeconds) },
    c.evidence, c.last, num(c.now),
  );
  const got = d.ok ? 'accept' : d.reason;
  const want = c.expect.ok ? 'accept' : c.expect.reason;
  if (got !== want) failures.push(`${c.name}: expected ${want}, the reference says ${got}${d.ok ? '' : ` (${d.detail})`}`);
}
if (failures.length) {
  console.error(`The reference disagrees with ${failures.length} hand-written expectation(s); nothing written:\n  ${failures.join('\n  ')}`);
  process.exit(1);
}
const names = new Set(cases.map((c) => c.name));
if (names.size !== cases.length) throw new Error('duplicate case names');
const out = join(here, '..', 'vectors', 'policy');
mkdirSync(out, { recursive: true });
writeFileSync(join(out, 'vectors.json'), `${JSON.stringify({
  note: 'TEST ONLY. SPEC §10 decision vectors; expected outcomes written by hand from the spec. Numbers JSON cannot hold are strings ("NaN", "Infinity"): decode with Number(). trust.logs / trust.witnesses are verifier-key strings (SPEC §3).',
  now: NOW,
  cases,
}, null, 1)}\n`);
console.log(`wrote vectors/policy/vectors.json: ${cases.length} cases, every one matching the reference`);
