/**
 * SPEC §10 decision vectors (vectors/policy/vectors.json, hand-written expectations; see
 * PROVENANCE.md there): the reference (`evaluate`) AND the from-scratch independent
 * verifier (`scripts/independent-verifier.mjs`, no core imports) must both give every
 * expected decision. The independent verifier is also held to the 13 policy vectors in
 * vectors/vectors.json.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as iv from '../scripts/independent-verifier.mjs';
import { evaluate, parseVerifierKey } from '@fadelink/core/waict';

interface Case {
  name: string;
  trust: { origin: string; logs: string[]; witnesses: string[]; minWitnesses: number | string; maxCosignatureAgeSeconds: number | string };
  evidence: { manifest: string; checkpoint: string; entries: string[] };
  last: { size: number; root: string } | null;
  now: number | string;
  expect: { ok: true } | { ok: false; reason: string };
}
const P = JSON.parse(readFileSync(join(__dirname, '..', 'vectors', 'policy', 'vectors.json'), 'utf8')) as { cases: Case[] };
const OLD = (JSON.parse(readFileSync(join(__dirname, '..', 'vectors', 'vectors.json'), 'utf8')) as { policy: Case[] }).policy;
const num = (x: number | string) => (typeof x === 'string' ? Number(x) : x);
const decode = (c: Case) => ({ ...c.trust, minWitnesses: num(c.trust.minWitnesses), maxCosignatureAgeSeconds: num(c.trust.maxCosignatureAgeSeconds) });
const want = (c: Case) => (c.expect.ok ? 'accept' : c.expect.reason);
const reference = (c: Case) => {
  const t = decode(c);
  const d = evaluate({ ...t, logs: t.logs.map(parseVerifierKey), witnesses: t.witnesses.map(parseVerifierKey) }, c.evidence, c.last, num(c.now));
  return d.ok ? 'accept' : d.reason;
};
const independent = (c: Case) => {
  const d = iv.evaluatePolicy(decode(c), c.evidence, c.last, num(c.now)) as { ok: boolean; reason?: string };
  return d.ok ? 'accept' : d.reason;
};

describe('SPEC §10 decision vectors', () => {
  it('cover accept and every §10 refusal', () => {
    const seen = new Set(P.cases.map(want));
    for (const r of ['accept', 'bad_policy', 'bad_checkpoint', 'log_signature', 'witness', 'log_mismatch', 'rolled_back', 'forked', 'bad_manifest', 'not_logged', 'revoked', 'outdated', 'withdrawn']) {
      expect(seen.has(r), `no case for ${r}`).toBe(true);
    }
    expect(P.cases.length).toBeGreaterThanOrEqual(70);
  });

  for (const c of P.cases) {
    it(c.name, () => {
      expect(reference(c), 'reference').toBe(want(c));
      expect(independent(c), 'independent verifier').toBe(want(c));
    });
  }

  it('the independent verifier also gives the 13 policy decisions in vectors/vectors.json', () => {
    for (const c of OLD) expect(independent(c), c.name).toBe(want(c));
  });
});
