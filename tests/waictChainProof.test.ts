/**
 * End-to-end WAICT transparency verification: build a prefix tree over several
 * domains, prove one domain's inclusion, cosign the prefix root (one post-quantum
 * 0xc6 + one classical 0x06), serialize a ChainHeadWithProof, and verify it — then
 * the negative battery. No upstream KATs exist for CHWP; this exercises the verifier
 * against constructions it builds itself, under the reading documented in chainProof.ts.
 */
import { describe, it, expect } from 'vitest';
import { concatBytes, toBase64 } from '@fadelink/core/waict/encoding';
import { mptRoot, proveInclusion, type MptLeaf } from '@fadelink/core/waict/mpt';
import {
  waictCosignLineEd25519,
  waictCosignLineHybrid,
  waictHybridWitnessPublicKey,
  ALG_WAICT_COSIGNATURE_V1,
  ALG_WAICT_COSIGNATURE_HYBRID,
} from '@fadelink/core/waict/waictCosignature';
import {
  verifyChainHeadWithProof,
  chainNodeTLS,
  chainHash,
  domainKey,
  isCanonicalHost,
  type ChainNode,
  type WitnessKey,
} from '@fadelink/core/waict/chainProof';
import { ed25519 } from '@noble/curves/ed25519';

const TDOMAIN = 'log.example';
const N = 7;
const TS = 1_765_300_000;

const HSEED = new Uint8Array(32).fill(3); // hybrid witness
const ESEED = new Uint8Array(32).fill(9); // classical witness
const HNAME = 'witness.pq';
const ENAME = 'witness.classical';
const hybridPub = waictHybridWitnessPublicKey(HSEED);
const edPub = ed25519.getPublicKey(ESEED);

function u16(n: number) { return Uint8Array.of((n >>> 8) & 0xff, n & 0xff); }
function u24(n: number) { return Uint8Array.of((n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff); }

function node(pos: number, rh: Uint8Array): ChainNode {
  return {
    entry: { positionInChain: pos, timeCreated: TS, resourceHash: rh, assetHostsHash: new Uint8Array(32).fill(0x11) },
    chainHash: new Uint8Array(32).fill(pos & 0xff),
  };
}

const RH_TARGET = new Uint8Array(32).fill(0xaa);
const domains = ['a.example', 'target.example', 'c.example'];
const heads: Record<string, ChainNode> = {
  'a.example': node(1, new Uint8Array(32).fill(0x01)),
  'target.example': node(5, RH_TARGET),
  'c.example': node(2, new Uint8Array(32).fill(0x03)),
};

function leavesFor(h: Record<string, ChainNode>): MptLeaf[] {
  return domains.map((d) => ({ key: domainKey(d), value: chainHash(h[d]!) }));
}

/** Build a signed_prefix_root note and a full ChainHeadWithProof for `target.example`. */
function buildChwp(opts?: {
  heads?: Record<string, ChainNode>;
  cosigLines?: string[];
  rootOverride?: string;
  tamperInc?: boolean;
  trailing?: boolean;
  noteOverride?: string;
  tdomain?: string;
}): Uint8Array {
  const h = opts?.heads ?? heads;
  const td = opts?.tdomain ?? TDOMAIN;
  const leaves = leavesFor(h);
  const root = mptRoot(leaves);
  const rootB64 = opts?.rootOverride ?? toBase64(root);
  const idx = domains.indexOf('target.example');
  let inc = proveInclusion(leaves, idx);
  if (opts?.tamperInc) { inc = inc.slice(); inc[inc.length - 1] ^= 0x01; }
  const text = `${td}/prefix-tree\n${N}\n${rootB64}\n`;
  const cosigs =
    opts?.cosigLines ??
    [
      waictCosignLineHybrid(HNAME, HSEED, TS, td, N, rootB64),
      waictCosignLineEd25519(ENAME, ESEED, TS, td, N, rootB64),
    ];
  const note = opts?.noteOverride ?? `${text}\n${cosigs.join('')}`;
  const noteBytes = new TextEncoder().encode(note);
  const headBytes = chainNodeTLS(h['target.example']!);
  const chwp = concatBytes(headBytes, u16(inc.length), inc, u24(noteBytes.length), noteBytes);
  return opts?.trailing ? concatBytes(chwp, Uint8Array.of(0)) : chwp;
}

const WITNESSES: WitnessKey[] = [
  { name: HNAME, pub: hybridPub, alg: ALG_WAICT_COSIGNATURE_HYBRID },
  { name: ENAME, pub: edPub, alg: ALG_WAICT_COSIGNATURE_V1 },
];
const basePolicy = {
  domain: 'target.example',
  expectedResourceHash: RH_TARGET,
  trustedTdomains: [TDOMAIN],
  witnesses: WITNESSES,
  minWitnesses: 2,
  now: TS + 60,
  maxCosignatureAgeSeconds: 604800,
};

/** Assemble a raw ChainHeadWithProof from explicit parts (for forged/malleable cases). */
function assemble(headBytes: Uint8Array, inc: Uint8Array, noteStr: string): Uint8Array {
  const nb = new TextEncoder().encode(noteStr);
  return concatBytes(headBytes, u16(inc.length), inc, u24(nb.length), nb);
}

describe('WAICT ChainHeadWithProof — end to end', () => {
  it('accepts a valid proof with a 0xc6 + 0x06 cosignature', () => {
    const r = verifyChainHeadWithProof(buildChwp(), basePolicy);
    expect(r.status).toBe('ok');
    if (r.status === 'ok') {
      expect(r.tdomain).toBe(TDOMAIN);
      expect(r.treeSize).toBe(N);
      expect(r.witnessCount).toBe(2);
    }
  });

  it('rejects a wrong expected resource hash', () => {
    const r = verifyChainHeadWithProof(buildChwp(), { ...basePolicy, expectedResourceHash: new Uint8Array(32).fill(0xbb) });
    expect(r).toMatchObject({ status: 'rejected', reason: 'resource_mismatch' });
  });

  it('rejects an untrusted transparency domain', () => {
    const r = verifyChainHeadWithProof(buildChwp(), { ...basePolicy, trustedTdomains: ['other.example'] });
    expect(r).toMatchObject({ status: 'rejected', reason: 'untrusted_tdomain' });
  });

  it('rejects a tampered head (inclusion fails)', () => {
    const bad = buildChwp();
    bad[80] ^= 0x01; // flip a byte of the head chainHash field
    const r = verifyChainHeadWithProof(bad, basePolicy);
    expect(r).toMatchObject({ status: 'rejected' });
    if (r.status === 'rejected') expect(r.reason).toMatch(/not_included|inclusion_malformed/);
  });

  it('rejects a tampered inclusion proof', () => {
    const r = verifyChainHeadWithProof(buildChwp({ tamperInc: true }), basePolicy);
    expect(r).toMatchObject({ status: 'rejected' });
    if (r.status === 'rejected') expect(r.reason).toMatch(/not_included|inclusion_malformed/);
  });

  it('rejects when fewer than minWitnesses verify', () => {
    const r = verifyChainHeadWithProof(buildChwp(), { ...basePolicy, minWitnesses: 3 });
    expect(r).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('rejects a stripped cosignature (only the classical line present, min 2)', () => {
    const rootB64 = toBase64(mptRoot(leavesFor(heads)));
    const chwp = buildChwp({ cosigLines: [waictCosignLineEd25519(ENAME, ESEED, TS, TDOMAIN, N, rootB64)] });
    const r = verifyChainHeadWithProof(chwp, basePolicy);
    expect(r).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('NO-DOWNGRADE: a hybrid-enrolled witness is NOT satisfied by a bare 0x06 line', () => {
    const rootB64 = toBase64(mptRoot(leavesFor(heads)));
    // The PQ witness signs with a CLASSICAL 0x06 line under its own name.
    const downgrade = waictCosignLineEd25519(HNAME, HSEED, TS, TDOMAIN, N, rootB64);
    const chwp = buildChwp({ cosigLines: [downgrade] });
    // Only the hybrid witness is trusted, enrolled as 0xc6, min 1 → must NOT count the 0x06 line.
    const r = verifyChainHeadWithProof(chwp, {
      ...basePolicy,
      witnesses: [{ name: HNAME, pub: hybridPub, alg: ALG_WAICT_COSIGNATURE_HYBRID }],
      minWitnesses: 1,
    });
    expect(r).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('returns tombstone for an all-zero resource hash', () => {
    const tombHeads = { ...heads, 'target.example': node(6, new Uint8Array(32)) };
    const r = verifyChainHeadWithProof(buildChwp({ heads: tombHeads }), basePolicy);
    expect(r.status).toBe('tombstone');
  });

  it('rejects a truncated CHWP', () => {
    const r = verifyChainHeadWithProof(buildChwp().slice(0, 60), basePolicy);
    expect(r).toMatchObject({ status: 'rejected' });
    if (r.status === 'rejected') expect(r.reason).toMatch(/malformed/);
  });

  it('rejects a CHWP with trailing bytes', () => {
    const r = verifyChainHeadWithProof(buildChwp({ trailing: true }), basePolicy);
    expect(r).toMatchObject({ status: 'rejected' });
    if (r.status === 'rejected') expect(r.reason).toMatch(/malformed/);
  });
});

describe('WAICT ChainHeadWithProof — adversarial / security', () => {
  const liveRoot = () => toBase64(mptRoot(leavesFor(heads)));
  const junkSig = `— x ${toBase64(new Uint8Array(8))}\n`;
  const idx = domains.indexOf('target.example');

  it('REGRESSION (kill switch): a forged all-zero tombstone with no valid crypto is REJECTED', () => {
    const head = new Uint8Array(112); // all zero → tombstone entry
    const note = `evil.example/prefix-tree\n1\n${toBase64(new Uint8Array(32))}\n\n${junkSig}`;
    const chwp = assemble(head, Uint8Array.of(0, 0, 0), note);
    const r = verifyChainHeadWithProof(chwp, {
      ...basePolicy,
      domain: 'victim.example',
      trustedTdomains: ['evil.example'],
      minWitnesses: 1,
    });
    expect(r.status).toBe('rejected'); // NOT 'tombstone'
  });

  it('rejects a malleable tree size "07"', () => {
    const head = chainNodeTLS(heads['target.example']!);
    const inc = proveInclusion(leavesFor(heads), idx);
    const note = `${TDOMAIN}/prefix-tree\n07\n${liveRoot()}\n\n${junkSig}`;
    expect(verifyChainHeadWithProof(assemble(head, inc, note), basePolicy)).toMatchObject({
      status: 'rejected',
      reason: 'bad_tree_size',
    });
  });

  it('rejects a malleable first line "a/junk/prefix-tree"', () => {
    const head = chainNodeTLS(heads['target.example']!);
    const inc = proveInclusion(leavesFor(heads), idx);
    const note = `a/junk/prefix-tree\n${N}\n${liveRoot()}\n\n${junkSig}`;
    expect(verifyChainHeadWithProof(assemble(head, inc, note), { ...basePolicy, trustedTdomains: ['a'] })).toMatchObject({
      status: 'rejected',
      reason: 'bad_note_text',
    });
  });

  it('counts DISTINCT KEYS not names: one key under two names fails min 2', () => {
    const r = liveRoot();
    const chwp = buildChwp({
      cosigLines: [
        waictCosignLineHybrid(HNAME, HSEED, TS, TDOMAIN, N, r),
        waictCosignLineHybrid('witness.pq.alias', HSEED, TS, TDOMAIN, N, r),
      ],
    });
    const res = verifyChainHeadWithProof(chwp, {
      ...basePolicy,
      witnesses: [
        { name: HNAME, pub: hybridPub, alg: ALG_WAICT_COSIGNATURE_HYBRID },
        { name: 'witness.pq.alias', pub: hybridPub, alg: ALG_WAICT_COSIGNATURE_HYBRID },
      ],
      minWitnesses: 2,
    });
    expect(res).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('rejects stale cosignatures (older than maxCosignatureAgeSeconds)', () => {
    expect(verifyChainHeadWithProof(buildChwp(), { ...basePolicy, now: TS + 604800 + 100 })).toMatchObject({
      status: 'rejected',
      reason: 'insufficient_witnesses',
    });
  });

  it('rejects future-dated cosignatures beyond the slack', () => {
    expect(verifyChainHeadWithProof(buildChwp(), { ...basePolicy, now: TS - 10000 })).toMatchObject({
      status: 'rejected',
      reason: 'insufficient_witnesses',
    });
  });

  it('rejects a rolled-back tree size', () => {
    expect(verifyChainHeadWithProof(buildChwp(), { ...basePolicy, lastAccepted: { tdomain: TDOMAIN, treeSize: N + 1 } })).toMatchObject({
      status: 'rejected',
      reason: 'rolled_back',
    });
  });

  it('EQUIVOCATION: same tree size committing to a DIFFERENT root is flagged', () => {
    const otherRoot = new Uint8Array(32).fill(0x55); // a root we "already accepted" at size N
    const r = verifyChainHeadWithProof(buildChwp(), { ...basePolicy, lastAccepted: { tdomain: TDOMAIN, treeSize: N, root: otherRoot } });
    expect(r).toMatchObject({ status: 'equivocation', tdomain: TDOMAIN, treeSize: N });
  });

  it('EQUIVOCATION: same tree size + SAME root is a benign re-present (ok, not equivocation)', () => {
    const liveRootBytes = mptRoot(leavesFor(heads));
    const r = verifyChainHeadWithProof(buildChwp(), { ...basePolicy, lastAccepted: { tdomain: TDOMAIN, treeSize: N, root: liveRootBytes } });
    expect(r.status).toBe('ok');
  });

  it('EQUIVOCATION is post-verification: a forged head with a conflicting root but no valid crypto is REJECTED, not equivocation', () => {
    const head = chainNodeTLS(heads['target.example']!);
    const note = `${TDOMAIN}/prefix-tree\n${N}\n${toBase64(new Uint8Array(32).fill(0x55))}\n\n${junkSig}`;
    const chwp = assemble(head, Uint8Array.of(0, 0, 0), note);
    const r = verifyChainHeadWithProof(chwp, { ...basePolicy, lastAccepted: { tdomain: TDOMAIN, treeSize: N, root: new Uint8Array(32).fill(0x77) } });
    expect(r.status).toBe('rejected'); // NOT 'equivocation' — the conflicting root was never cosigned
  });

  it('DOMAIN: a non-canonical policy.domain is refused as bad_domain (never rewritten)', () => {
    for (const d of ['evil@target.example', 'Target.Example', 'target.example:443', 'target.example/x', 'bücher.example', '0x7f.1', '', 'target.example ']) {
      expect(verifyChainHeadWithProof(buildChwp(), { ...basePolicy, domain: d }), d).toMatchObject({ status: 'rejected', reason: 'bad_domain' });
    }
    expect(isCanonicalHost('target.example')).toBe(true);
    expect(isCanonicalHost('xn--bcher-kva.example')).toBe(true); // the punycode form is canonical
    expect(isCanonicalHost('127.0.0.1')).toBe(true);
    expect(verifyChainHeadWithProof(buildChwp(), basePolicy).status).toBe('ok');
  });

  it('NO-DOWNGRADE (mixed enrollment): a name enrolled as 0xc6 is NOT satisfied by its bare 0x06 line', () => {
    const r = toBase64(mptRoot(leavesFor(heads)));
    const sEd = new Uint8Array(32).fill(0x21);
    const sHy = new Uint8Array(32).fill(0x22);
    // Only a classical 0x06 line is present, under a name also enrolled as 0xc6.
    const chwp = buildChwp({ cosigLines: [waictCosignLineEd25519('w.mix', sEd, TS, TDOMAIN, N, r)] });
    const res = verifyChainHeadWithProof(chwp, {
      ...basePolicy,
      witnesses: [
        { name: 'w.mix', pub: ed25519.getPublicKey(sEd), alg: ALG_WAICT_COSIGNATURE_V1 },
        { name: 'w.mix', pub: waictHybridWitnessPublicKey(sHy), alg: ALG_WAICT_COSIGNATURE_HYBRID },
      ],
      minWitnesses: 1,
    });
    expect(res).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('DISTINCT COUNT (mixed enrollment): a 0x06 + a 0xc6 line from the same name count as one', () => {
    const r = toBase64(mptRoot(leavesFor(heads)));
    const sEd = new Uint8Array(32).fill(0x23);
    const sHy = new Uint8Array(32).fill(0x24);
    const chwp = buildChwp({ cosigLines: [waictCosignLineEd25519('w.mix', sEd, TS, TDOMAIN, N, r), waictCosignLineHybrid('w.mix', sHy, TS, TDOMAIN, N, r)] });
    const witnesses = [
      { name: 'w.mix', pub: ed25519.getPublicKey(sEd), alg: ALG_WAICT_COSIGNATURE_V1 },
      { name: 'w.mix', pub: waictHybridWitnessPublicKey(sHy), alg: ALG_WAICT_COSIGNATURE_HYBRID },
    ];
    expect(verifyChainHeadWithProof(chwp, { ...basePolicy, witnesses, minWitnesses: 1 }).status).toBe('ok');
    expect(verifyChainHeadWithProof(chwp, { ...basePolicy, witnesses, minWitnesses: 2 })).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('DISTINCT COUNT: one 0xc6 key under two names counts as one (connected component)', () => {
    const r = toBase64(mptRoot(leavesFor(heads)));
    const shared = new Uint8Array(32).fill(0x25); // same seed → same composite key
    const chwp = buildChwp({ cosigLines: [waictCosignLineHybrid('w.one', shared, TS, TDOMAIN, N, r), waictCosignLineHybrid('w.two', shared, TS, TDOMAIN, N, r)] });
    const pub = waictHybridWitnessPublicKey(shared);
    const witnesses = [
      { name: 'w.one', pub, alg: ALG_WAICT_COSIGNATURE_HYBRID },
      { name: 'w.two', pub, alg: ALG_WAICT_COSIGNATURE_HYBRID },
    ];
    expect(verifyChainHeadWithProof(chwp, { ...basePolicy, witnesses, minWitnesses: 2 })).toMatchObject({ status: 'rejected', reason: 'insufficient_witnesses' });
  });

  it('EQUIVOCATION anchor is PER-TDOMAIN: an honest head from a DIFFERENT trusted log at the same N is NOT a false alarm', () => {
    // Anchor is for log A (TDOMAIN) with some root; the head comes from a DIFFERENT trusted
    // log B at the same N. Two independent logs are EXPECTED to differ at the same N — this
    // must verify ok, never 'equivocation'.
    const chwpB = buildChwp({ tdomain: 'logB.example' });
    const r = verifyChainHeadWithProof(chwpB, {
      ...basePolicy,
      trustedTdomains: [TDOMAIN, 'logB.example'],
      lastAccepted: { tdomain: TDOMAIN, treeSize: N, root: new Uint8Array(32).fill(0x55) },
    });
    expect(r.status).toBe('ok');
  });

  it('the ok result returns the verified root (so the caller can anchor the next check)', () => {
    const r = verifyChainHeadWithProof(buildChwp(), basePolicy);
    expect(r.status).toBe('ok');
    if (r.status === 'ok') {
      expect(r.root).toBeInstanceOf(Uint8Array);
      expect(r.root.length).toBe(32);
      // Feeding it straight back as the anchor is a benign re-present, not equivocation.
      const again = verifyChainHeadWithProof(buildChwp(), { ...basePolicy, lastAccepted: { tdomain: r.tdomain, treeSize: r.treeSize, root: r.root } });
      expect(again.status).toBe('ok');
    }
  });
});
