/**
 * SPEC §10b: a returning verifier that remembers a view (frontier + its site's leaves) and
 * reads only the entry bundles appended since must reach the SAME decision as §10 over the
 * whole log — packages/core/src/waict/policy.ts `evaluateIncremental` vs `evaluateFull`.
 */
import { describe, expect, it } from 'vitest';
import {
  ALG_COSIGNATURE_V1,
  addCosignatures,
  buildManifest,
  bundlesFor,
  cosignLine,
  encodeEntryBundle,
  evaluateFull,
  evaluateIncremental,
  formatCheckpoint,
  formatVerifierKey,
  frontierRoot,
  hashB64u,
  leafHash,
  leafHashOf,
  parseVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  signNote,
  signerFromSeed,
  utf8ToBytes,
  viewProblem,
  withdrawalManifest,
  type LogView,
  type ReleaseLeaf,
  type Trust,
} from '@fadelink/core/waict';

const enc = (s: string) => utf8ToBytes(s);
const LOG = 'log.tiles.example/releases';
const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(31));
const witness = signerFromSeed('witness.tiles.example', new Uint8Array(32).fill(32), ALG_COSIGNATURE_V1);
const SITE = 'https://tiles.example';
const OTHER = 'https://other.example';
const NOW = 1_795_000_000;
const trust: Trust = {
  origin: SITE,
  logs: [parseVerifierKey(formatVerifierKey(logKey))],
  witnesses: [parseVerifierKey(formatVerifierKey(witness))],
  minWitnesses: 1,
  maxCosignatureAgeSeconds: 7 * 86400,
};
const manifests = new Map<number, string>();
/** Numbers from here up are WITHDRAWALS (SPEC §10 step 8): no code, `emergency_opt_out`, unique bytes. */
const WITHDRAWAL = 1_000_000;
let withdrawals = 0;
const manifestText = (n: number): string => {
  if (!manifests.has(n)) {
    manifests.set(
      n,
      n >= WITHDRAWAL
        ? serializeManifest(withdrawalManifest(SITE, NOW - 5000 + (n - WITHDRAWAL)))
        : serializeManifest(buildManifest({ files: [[`/app-${n}.js`, enc(`build ${n}`)]] })),
    );
  }
  return manifests.get(n)!;
};
const hashes = new Map<number, string>();
const manifestHash = (n: number): string => {
  if (!hashes.has(n)) hashes.set(n, hashB64u(enc(manifestText(n))));
  return hashes.get(n)!;
};
const leaf = (n: number, o: Partial<ReleaseLeaf> = {}): string =>
  serializeLeaf({ v: 1, kind: 'release', origin: SITE, release: `r${n}`, buildId: `b${n}`, commit: String(n % 10).repeat(40), manifest: manifestHash(n), time: NOW - 5000, ...o });

/** A signed, cosigned checkpoint over these raw entries. */
function checkpointOver(raw: Uint8Array[]): string {
  const body = formatCheckpoint({ origin: LOG, size: raw.length, root: rootHash(raw.map(leafHash)) });
  return addCosignatures(signNote(body, [logKey]), [cosignLine(witness, body, NOW - 60)]);
}
const checkpointFor = (entries: string[]) => checkpointOver(entries.map(enc));

/** The bundles a client at `from` reads for a log of these entries. */
function bundlesOf(raw: Uint8Array[], from: number): Uint8Array[] {
  return bundlesFor(from, raw.length).map((r) => encodeEntryBundle(raw.slice(r.index * 256, r.index * 256 + (r.width ?? 256))));
}

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * A random multi-site log: releases (sometimes re-releasing a manifest), withdrawals (as the
 * site's or, wrongly, as "generic"), revokes (of the newest release, of an old one, or of
 * one never released), "generic" leaves, other sites' leaves, and — in some runs —
 * malformed entries.
 */
class RandomLog {
  readonly entries: string[] = [];
  private siteReleases: number[] = [];
  private next = 0;
  constructor(
    private readonly r: () => number,
    private readonly malformedRate: number,
  ) {}
  push(): void {
    const { r } = this;
    const i = this.entries.length;
    if (r() < this.malformedRate) {
      this.entries.push(`{"not":"a leaf","i":${i}}`);
      return;
    }
    const o = r();
    const origin = o < 0.55 ? SITE : o < 0.7 ? 'generic' : OTHER;
    const forSite = origin !== OTHER;
    let kind: 'release' | 'revoke' = 'release';
    let n = this.next++;
    const k = r();
    if (k < 0.12 && this.siteReleases.length) {
      kind = 'revoke';
      n = this.siteReleases[this.siteReleases.length - 1]!; // the newest
    } else if (k < 0.18) {
      kind = 'revoke';
      n = Math.floor(r() * (this.next + 3)); // an old one, or one not released (yet)
    } else if (k < 0.24 && this.siteReleases.length) {
      n = this.siteReleases[Math.floor(r() * this.siteReleases.length)]!; // a re-release
    }
    if (kind === 'release' && forSite) this.siteReleases.push(n);
    this.entries.push(leaf(n, { kind, origin, release: `r${n}.${i}`, time: NOW - 5000 + i }));
  }
  private lastWithdrawal: number | null = null;
  /** A withdrawal, logged by the site (or, wrongly, as "generic"); it is then the newest release. */
  withdraw(origin: string): void {
    const n = WITHDRAWAL + withdrawals++;
    const i = this.entries.length;
    this.siteReleases.push(n);
    this.lastWithdrawal = n;
    this.entries.push(leaf(n, { origin, release: `w${n}.${i}`, time: NOW - 5000 + i }));
  }
  /** Mostly a recent release (so checks can pass), sometimes anything (not_logged, outdated, revoked). */
  served(): string {
    const { r } = this;
    const recent = this.siteReleases.slice(-2);
    // The latest withdrawal: still the newest (withdrawn), superseded (outdated), revoked, or "generic" (bad_manifest).
    if (this.lastWithdrawal !== null && r() < 0.2) return manifestText(this.lastWithdrawal);
    const x = r();
    if (x < 0.75 && recent.length) return manifestText(recent[Math.floor(r() * recent.length)]!);
    return manifestText(Math.floor(r() * (this.next + 2)));
  }
}

describe('incremental verification decides exactly as the whole log does', () => {
  it('on random multi-site logs, at random sizes across tile boundaries', () => {
    const tally = { compared: 0, accepted: 0, refused: new Map<string, number>() };
    for (let run = 0; run < 16; run++) {
      const r = rng(1000 + run);
      const log = new RandomLog(r, run % 5 === 4 ? 0.003 : 0);
      let view: LogView | null = null;
      for (let step = 0; step < 12; step++) {
        // Big jumps cross tile boundaries (256, 512, …) while the log is small; then it grows slowly (keeps the test quick).
        const jumps = log.entries.length < 700 ? [0, 1, 2, 3, 255, 256, 257, 40] : [0, 1, 2, 3, 7];
        const grow = jumps[Math.floor(r() * jumps.length)]!;
        for (let k = 0; k < grow; k++) log.push();
        if (r() < 0.15) log.withdraw(r() < 0.75 ? SITE : 'generic');
        if (log.entries.length === 0) continue;
        const checkpoint = checkpointFor(log.entries);
        const manifest = log.served();
        const full = evaluateFull(trust, { manifest, checkpoint, entries: log.entries }, view, NOW);
        if (view) {
          const inc = evaluateIncremental(trust, { manifest, checkpoint, bundles: bundlesOf(log.entries.map(enc), view.size) }, view, NOW);
          tally.compared++;
          expect(inc.ok, `run ${run} step ${step}`).toBe(full.ok);
          if (full.ok && inc.ok) {
            tally.accepted++;
            expect(inc.leafIndex).toBe(full.leafIndex);
            expect(inc.state).toEqual(full.state);
            expect(inc.view).toEqual(full.view);
          } else if (!full.ok && !inc.ok) {
            expect(inc.reason, `run ${run} step ${step}: ${full.detail} / ${inc.detail}`).toBe(full.reason);
            tally.refused.set(full.reason, (tally.refused.get(full.reason) ?? 0) + 1);
          }
        }
        if (full.ok) view = full.view;
      }
    }
    // The generator must reach every outcome steps 5–7 can give, or the comparison proves little.
    expect(tally.compared).toBeGreaterThan(120);
    expect(tally.accepted).toBeGreaterThan(50);
    for (const reason of ['not_logged', 'revoked', 'outdated', 'log_mismatch', 'withdrawn', 'bad_manifest']) {
      expect(tally.refused.get(reason) ?? 0, `${reason}: ${JSON.stringify([...tally.refused])}`).toBeGreaterThan(0);
    }
  });

  it('keeps every leaf for its site (and "generic"), and no other site’s', () => {
    const log = [leaf(1), leaf(2, { origin: OTHER }), leaf(3, { origin: 'generic' }), leaf(4)];
    const d = evaluateFull(trust, { manifest: manifestText(4), checkpoint: checkpointFor(log), entries: log }, null, NOW);
    expect(d.ok && d.view.siteLeaves.map((s) => s.i)).toEqual([0, 2, 3]);
  });
});

describe('what the incremental path refuses', () => {
  // One manifest per release: a manifest's FIRST release leaf is the one judged, so a re-release would be `outdated`.
  const base = Array.from({ length: 300 }, (_, i) => leaf(i, { release: `r${i}`, time: NOW - 5000 + i }));
  const start = evaluateFull(trust, { manifest: manifestText(299), checkpoint: checkpointFor(base), entries: base }, null, NOW);
  if (!start.ok) throw new Error(`setup: ${start.detail}`);
  const view = start.view;
  const grown = [...base, leaf(1000, { release: 'r-new', time: NOW - 10 }), leaf(1001, { release: 'r-new2', time: NOW - 9 })];
  const inc = (entries: Uint8Array[], manifest = manifestText(1001), bundles = bundlesOf(entries, view.size), v: LogView = view) =>
    evaluateIncremental(trust, { manifest, checkpoint: checkpointOver(entries), bundles }, v, NOW);

  it('accepts the honest next tree, reading only the one bundle that holds the new entries', () => {
    expect(bundlesFor(view.size, grown.length).map((b) => b.path)).toEqual(['tile/entries/001.p/46']);
    const d = inc(grown.map(enc));
    expect(d.ok && d.view.size).toBe(302);
  });

  it('a smaller tree: rolled_back, with nothing fetched', () => {
    const d = evaluateIncremental(trust, { manifest: manifestText(199), checkpoint: checkpointFor(base.slice(0, 200)), bundles: [] }, view, NOW);
    expect(!d.ok && d.reason).toBe('rolled_back');
  });

  it('a different tree of the same size: forked — as the whole-log check says', () => {
    const other = [...base.slice(0, 299), leaf(1, { release: 'evil', time: NOW - 1 })];
    const d = evaluateIncremental(trust, { manifest: manifestText(9), checkpoint: checkpointFor(other), bundles: [] }, view, NOW);
    expect(!d.ok && d.reason).toBe('forked');
    const f = evaluateFull(trust, { manifest: manifestText(9), checkpoint: checkpointFor(other), entries: other }, view, NOW);
    expect(!f.ok && f.reason).toBe('forked');
  });

  it('a LARGER tree that rewrote the past: refused, as log_mismatch (the whole-log check names it forked)', () => {
    const rewritten = [...base.slice(0, 100), leaf(1, { release: 'evil', time: NOW - 1 }), ...grown.slice(101)].map(enc);
    // An honest-looking bundle for the new part, signed by the log, over a history this client never saw.
    const d = inc(rewritten);
    expect(!d.ok && d.reason).toBe('log_mismatch');
    const texts = rewritten.map((b) => new TextDecoder().decode(b));
    const f = evaluateFull(trust, { manifest: manifestText(1001), checkpoint: checkpointOver(rewritten), entries: texts }, view, NOW);
    expect(!f.ok && f.reason).toBe('forked');
  });

  it('a tampered, truncated, padded or missing bundle: log_mismatch', () => {
    const honest = bundlesOf(grown.map(enc), view.size);
    const flipped = honest.map((b) => b.slice());
    flipped[0]![flipped[0]!.length - 5]! ^= 1;
    expect(inc(grown.map(enc), undefined, flipped)).toMatchObject({ ok: false, reason: 'log_mismatch' });
    expect(inc(grown.map(enc), undefined, [honest[0]!.slice(0, -1)])).toMatchObject({ ok: false, reason: 'log_mismatch' });
    expect(inc(grown.map(enc), undefined, [new Uint8Array([...honest[0]!, 0, 0])])).toMatchObject({ ok: false, reason: 'log_mismatch' });
    expect(inc(grown.map(enc), undefined, [])).toMatchObject({ ok: false, reason: 'log_mismatch' });
  });

  it('a signed entry that is not canonical UTF-8 (here a BOM) is malformed, not silently cleaned', () => {
    const raw = grown.map(enc);
    raw[301] = new Uint8Array([0xef, 0xbb, 0xbf, ...raw[301]!]);
    const d = inc(raw);
    expect(d).toMatchObject({ ok: false, reason: 'log_mismatch' });
    expect(!d.ok && d.detail).toMatch(/malformed/);
  });

  it('a revocation that arrives later is seen, though the release was remembered', () => {
    const revoked = [...grown, leaf(1001, { kind: 'revoke', release: 'r-new2', time: NOW - 5 })];
    expect(inc(revoked.map(enc))).toMatchObject({ ok: false, reason: 'revoked' });
  });

  it('will not use a view for another site, or one whose frontier is not its root', () => {
    expect(viewProblem(view, SITE)).toBeNull();
    expect(viewProblem(view, OTHER)).toMatch(/another site/);
    const bent = { ...view, frontier: [...view.frontier.slice(0, -1), view.frontier[0]!] };
    expect(viewProblem(bent, SITE)).toMatch(/frontier does not give its root/);
    expect(viewProblem({ size: 300, root: view.root }, SITE)).toBeTruthy(); // a v0.14 anchor: no frontier
    expect(inc(grown.map(enc), undefined, undefined, bent)).toMatchObject({ ok: false, reason: 'forked' });
    expect(frontierRoot([])).toEqual(rootHash([]));
    expect(leafHashOf(base[0]!)).toEqual(leafHash(enc(base[0]!)));
  });
});
