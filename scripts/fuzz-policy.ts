#!/usr/bin/env -S node --import tsx
/**
 * Long runs of the §10 differential fuzzer (scripts/lib/policyFuzz.ts).
 *
 *   node --import tsx scripts/fuzz-policy.ts [count=20000] [seed=random]
 *
 * Prints a tally of the reference's decisions and every case where the reference and the
 * second implementation disagree (or one throws), with the mutations that produced it.
 * Exit 1 if there is any. A disagreement is a finding: fix it, then pin it as a vector.
 */
import { writeFileSync } from 'node:fs';
import { runDifferential } from './lib/policyFuzz';

const count = Number(process.argv[2] ?? 20000);
const seed = process.argv[3] !== undefined ? Number(process.argv[3]) : (Math.random() * 2 ** 32) >>> 0;
const t0 = Date.now();
const { disagreements, tally } = runDifferential(seed, count);
console.log(`seed ${seed}: ${count} mutants in ${((Date.now() - t0) / 1000).toFixed(1)} s`);
console.log('reference decisions:', JSON.stringify(tally));
const kinds = new Map<string, number>();
for (const d of disagreements) kinds.set(`${d.reference} vs ${d.independent}`, (kinds.get(`${d.reference} vs ${d.independent}`) ?? 0) + 1);
for (const [k, n] of kinds) console.log(`  ${n} × reference ${k.replace(' vs ', ', second implementation ')}`);
if (disagreements.length) {
  const out = `fuzz-policy-${seed}.json`;
  writeFileSync(out, JSON.stringify(disagreements.slice(0, 50), null, 1));
  console.log(`${disagreements.length} disagreement(s); the first 50 are in ${out}`);
  process.exit(1);
}
console.log('no disagreements');
