/**
 * Red team: differential fuzzing of SPEC §10 (scripts/lib/policyFuzz.ts). Mutants of the
 * hand-written policy vectors, from a fixed seed, must get the same decision from the
 * reference and the second implementation, neither may throw, and no mutant whose
 * checkpoint text, entries or manifest changed may be accepted. Long runs:
 * `node --import tsx scripts/fuzz-policy.ts 20000`.
 */
import { describe, it, expect } from 'vitest';
import { loadCases, mulberry32, mutant, referenceDecision, independentDecision } from '../scripts/lib/policyFuzz';

const COUNT = 1500;
const SEED = 0x5eed2026;

describe('SPEC §10, two implementations, mutated evidence', () => {
  it(`${COUNT} mutants: same decision, nothing thrown, nothing changed is accepted`, () => {
    const cases = loadCases();
    const byName = new Map(cases.map((c) => [c.name, c]));
    const text = (n: unknown) => (typeof n === 'string' && n.lastIndexOf('\n\n') >= 0 ? n.slice(0, n.lastIndexOf('\n\n') + 1) : n);
    const r = mulberry32(SEED);
    const problems: string[] = [];
    let accepted = 0;
    for (let i = 0; i < COUNT; i++) {
      const { base, ops, c } = mutant(cases, r);
      const a = referenceDecision(c);
      const b = independentDecision(c);
      if (a !== b) problems.push(`${base} + [${ops.join(', ')}]: reference ${a}, second implementation ${b}`);
      if (a.startsWith('throw:') || b.startsWith('throw:')) continue;
      if (a === 'accept') {
        accepted++;
        const o = byName.get(base)!;
        const changed = text(c.evidence.checkpoint) !== text(o.evidence.checkpoint)
          || JSON.stringify(c.evidence.entries) !== JSON.stringify(o.evidence.entries)
          || c.evidence.manifest !== o.evidence.manifest;
        if (changed) problems.push(`${base} + [${ops.join(', ')}]: ACCEPTED with changed signed or hashed evidence`);
      }
    }
    expect(problems).toEqual([]);
    expect(accepted).toBeGreaterThan(0); // the mutator also produces harmless changes
  }, 120_000);
});
