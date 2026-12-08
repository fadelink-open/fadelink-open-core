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
}): Uint8Array {
  const h = opts?.heads ?? heads;
  const leaves = leavesFor(h);
  const root = mptRoot(leaves);
  const rootB64 = opts?.rootOverride ?? toBase64(root);
  const idx = domains.indexOf('target.example');
  let inc = proveInclusion(leaves, idx);
  if (opts?.tamperInc) { inc = inc.slice(); inc[inc.length - 1] ^= 0x01; }
  const text = `${TDOMAIN}/prefix-tree\n${N}\n${rootB64}\n`;
  const cosigs =
    opts?.cosigLines ??
    [
      waictCosignLineHybrid(HNAME, HSEED, TS, TDOMAIN, N, rootB64),
      waictCosignLineEd25519(ENAME, ESEED, TS, TDOMAIN, N, rootB64),
    ];
  const note = `${text}\n${cosigs.join('')}`;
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
};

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
