/**
 * The Tamper Lab (site/lab) shows the real verifier's verdict for each attack. This
 * suite builds the lab's evidence exactly as the page build does and checks every card
 * gets the verdict it promises — so the demo cannot drift from the code it demonstrates.
 */
import { describe, it, expect } from 'vitest';
import { randomBytes } from 'node:crypto';
import { buildLab } from '../site/lab/scenarios';
import { judge } from '../site/lab/judge';

const data = buildLab({ now: 1_765_000_000, random: (n) => new Uint8Array(randomBytes(n)) });

describe('Tamper Lab scenarios get the verdict their card promises', () => {
  for (const sc of data.scenarios) {
    it(`${sc.id}: ${sc.expect}`, () => {
      const r = judge(data, sc.served, sc.last, data.generated + sc.clockOffset);
      expect(r.outcome, r.detail).toBe(sc.expect);
    });
  }

  it('the "forge the classical half" card really has a valid Ed25519 half and an invalid ML-DSA-65 half', () => {
    const sc = data.scenarios.find((s) => s.id === 'quantum')!;
    expect(judge(data, sc.served, sc.last, data.generated).halves).toEqual({ ed25519: true, mlDsa65: false });
    const honest = data.scenarios.find((s) => s.id === 'honest')!;
    expect(judge(data, honest.served, null, data.generated).halves).toEqual({ ed25519: true, mlDsa65: true });
  });

  it('covers every group, and the only accepted cards are the honest one and the stated first-visit limit', () => {
    expect(new Set(data.scenarios.map((s) => s.group)).size).toBe(4);
    expect(data.scenarios.filter((s) => s.expect === 'runs').map((s) => s.id)).toEqual(['honest', 'fork-first']);
  });
});
