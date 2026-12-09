/**
 * The CBOM is checked against the code, not against memory.
 *
 * `crypto/inventory.ts` lists every primitive this open core uses; this test
 * holds that list to what the core actually imports from `@noble/*`. Add a
 * primitive without an entry, or leave a stale entry, and the build fails — the
 * only way the compliance answer stays true.
 */
import { describe, expect, it } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import {
  CMVP_VALIDATED_MODULE,
  CRYPTO_INVENTORY,
  approvedAlgorithms,
  nonApprovedAlgorithms,
} from '@fadelink/core/crypto/inventory';

const CORE_SRC = join(process.cwd(), 'packages/core/src');

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (p.endsWith('.ts')) out.push(p);
  }
  return out;
}

/** Every symbol the core imports from a @noble package, by its ORIGINAL name. */
function importedPrimitives(): Set<string> {
  const found = new Set<string>();
  for (const file of walk(CORE_SRC)) {
    const src = readFileSync(file, 'utf8');
    for (const m of src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'(@noble\/[^']+)'/g)) {
      for (const raw of m[1]!.split(',')) {
        const name = raw.trim().split(/\s+as\s+/)[0]!.trim();
        if (name) found.add(name);
      }
    }
  }
  return found;
}

describe('crypto inventory (CBOM)', () => {
  it('covers every primitive the core actually imports', () => {
    const inventoried = new Set(CRYPTO_INVENTORY.map((p) => p.name));
    const missing = [...importedPrimitives()].filter((n) => !inventoried.has(n));
    expect(missing, `uninventoried primitives — add them to crypto/inventory.ts: ${missing.join(', ')}`).toEqual([]);
  });

  it('does not claim primitives that are no longer used', () => {
    const imported = importedPrimitives();
    const stale = CRYPTO_INVENTORY.filter((p) => !imported.has(p.name)).map((p) => p.name);
    expect(stale, `inventory lists primitives nothing imports: ${stale.join(', ')}`).toEqual([]);
  });

  it('every entry states a standard or explains why it has none, and says what it protects', () => {
    for (const p of CRYPTO_INVENTORY) {
      if (p.standard === null) expect(p.note, `${p.name} has no standard and no note`).toBeTruthy();
      expect(p.usedFor.length, `${p.name} does not say what it protects`).toBeGreaterThan(10);
    }
  });

  it('every non-approved primitive justifies itself', () => {
    for (const p of nonApprovedAlgorithms()) {
      expect(p.note, `${p.name} is not FIPS-approved and carries no justification`).toBeTruthy();
    }
  });

  it('states plainly that no module is CMVP-validated, yet approved algorithms exist', () => {
    expect(CMVP_VALIDATED_MODULE).toBe(false);
    expect(approvedAlgorithms().length).toBeGreaterThan(0);
  });

  it('the exact primitive set is the five this core uses, all approved', () => {
    // A NEW name here is a change that needs a decision, not a test update.
    expect(CRYPTO_INVENTORY.map((p) => p.name).sort()).toEqual(['ed25519', 'hkdf', 'ml_dsa44', 'ml_dsa65', 'sha256']);
    expect(nonApprovedAlgorithms()).toEqual([]); // this core uses only FIPS-approved algorithms
  });
});
