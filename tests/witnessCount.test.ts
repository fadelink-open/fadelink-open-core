/**
 * distinctWitnessCount — the shared distinct-witness rule for both trust layers
 * (policy.ts 0x04/0x06 C2SP and chainProof.ts WAICT 0x06/0xc6). It counts connected components
 * of the name↔key graph, so a rotation (one name, two keys), an alias (one key, two
 * names), or a chain of both is one witness — and it is order-independent, unlike a
 * greedy "neither name nor key seen" scan that over-counts.
 */
import { describe, it, expect } from 'vitest';
import { distinctWitnessCount } from '@fadelink/core/waict';

describe('distinctWitnessCount (connected components)', () => {
  it('counts genuinely independent witnesses', () => {
    expect(distinctWitnessCount([{ name: 'A', keyB64: 'K1' }, { name: 'B', keyB64: 'K2' }])).toBe(2);
  });
  it('one name under two keys (rotation) counts once', () => {
    expect(distinctWitnessCount([{ name: 'A', keyB64: 'K1' }, { name: 'A', keyB64: 'K2' }])).toBe(1);
  });
  it('one key under two names (alias) counts once', () => {
    expect(distinctWitnessCount([{ name: 'A', keyB64: 'K1' }, { name: 'B', keyB64: 'K1' }])).toBe(1);
  });
  it('A/K1, A/K2, B/K2 is ONE component (a greedy scan would wrongly say 2), order-independent', () => {
    const rows = [{ name: 'A', keyB64: 'K1' }, { name: 'A', keyB64: 'K2' }, { name: 'B', keyB64: 'K2' }];
    expect(distinctWitnessCount(rows)).toBe(1);
    expect(distinctWitnessCount([rows[2]!, rows[0]!, rows[1]!])).toBe(1); // permuted
    expect(distinctWitnessCount([rows[1]!, rows[2]!, rows[0]!])).toBe(1);
  });
  it('empty is zero', () => {
    expect(distinctWitnessCount([])).toBe(0);
  });
});
