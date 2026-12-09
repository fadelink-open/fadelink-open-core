/**
 * Count DISTINCT witness entities among a set of valid, fresh cosignatures.
 *
 * A witness is one entity even if it appears under several names (an alias) or several
 * keys (a rotation), and a chain of shared names/keys links them all. So the count is
 * the number of **connected components** of the bipartite graph whose nodes are the
 * witness names and the witness keys, with an edge per cosignature `(name, key)`.
 *
 * This is **order-independent** (union-find), unlike a greedy "neither name nor key
 * already seen" scan, which over-counts and disagrees between implementations: for
 * `[A/K1, A/K2, B/K2]` the greedy scan yields 2, but A–K1–K2–B is one component → 1.
 *
 * Both trust-policy layers use it: `policy.ts` (own RFC-6962 log, 0x04/0xc4) and
 * `chainProof.ts` (WAICT prefix tree, 0x06/0xc6). Apply the no-downgrade filter
 * (drop a name's classical entries when it also has a hybrid entry) BEFORE counting.
 */
/**
 * Why a witness policy would FAIL OPEN, or null if it is sound. Both trust layers refuse
 * (`bad_policy`) rather than evaluate with such a policy: `minWitnesses` of 0 (no witness
 * needed), a negative, a fraction or NaN (`count < NaN` is false, so NaN passes); an age
 * limit of Infinity (any cosignature is "recent") or NaN; a non-finite clock or slack
 * (the freshness comparisons then pass vacuously).
 */
export function witnessPolicyProblem(p: {
  minWitnesses: unknown;
  maxCosignatureAgeSeconds: unknown;
  now?: unknown;
  futureSlackSeconds?: unknown;
}): string | null {
  const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
  if (!Number.isSafeInteger(p.minWitnesses) || (p.minWitnesses as number) < 1)
    return `minWitnesses must be a whole number ≥ 1 (got ${String(p.minWitnesses)})`;
  if (!finite(p.maxCosignatureAgeSeconds) || p.maxCosignatureAgeSeconds <= 0)
    return `maxCosignatureAgeSeconds must be a finite number > 0 (got ${String(p.maxCosignatureAgeSeconds)})`;
  if ('now' in p && !finite(p.now)) return `now must be a finite number (got ${String(p.now)})`;
  if (p.futureSlackSeconds !== undefined && (!finite(p.futureSlackSeconds) || p.futureSlackSeconds < 0))
    return `futureSlackSeconds must be a finite number ≥ 0 (got ${String(p.futureSlackSeconds)})`;
  return null;
}

export function distinctWitnessCount(cosigs: readonly { name: string; keyB64: string }[]): number {
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    if (!parent.has(x)) parent.set(x, x);
    let root = x;
    while (parent.get(root) !== root) root = parent.get(root)!;
    // path compression
    let cur = x;
    while (parent.get(cur) !== root) {
      const next = parent.get(cur)!;
      parent.set(cur, root);
      cur = next;
    }
    return root;
  };
  const union = (a: string, b: string): void => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(ra, rb);
  };
  for (const c of cosigs) union(`name:${c.name}`, `key:${c.keyB64}`);
  const roots = new Set<string>();
  for (const c of cosigs) roots.add(find(`name:${c.name}`));
  return roots.size;
}
