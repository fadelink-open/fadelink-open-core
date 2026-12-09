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
    expect([...new Set(data.scenarios.map((s) => s.group))]).toEqual(['The page', 'The release', 'The signatures', "Your browser's memory", 'Withdrawal']);
    expect(data.scenarios.filter((s) => s.expect === 'runs').map((s) => s.id)).toEqual(['honest', 'fork-first']);
  });

  it('withdrawal: a fake one is not logged, a replayed one is outdated, and even a real one never runs', () => {
    const byId = new Map(data.scenarios.map((s) => [s.id, s]));
    const real = judge(data, byId.get('withdrawn')!.served, null, data.generated);
    expect(real).toMatchObject({ outcome: 'withdrawn', station: 'current' });
    expect(real.detail).toMatch(/publicly withdrew/);
    expect(judge(data, byId.get('withdraw-replay')!.served, null, data.generated)).toMatchObject({ outcome: 'outdated', detail: expect.stringMatching(/is a withdrawal/) });
    expect(judge(data, byId.get('withdraw-fake')!.served, null, data.generated).outcome).toBe('not_logged');
  });
});

describe('the built Lab page (scripts/build-lab.ts)', () => {
  it('inlines the script byte for byte, so its CSP hash matches, and leaves no template marker', async () => {
    const { spawnSync } = await import('node:child_process');
    const { mkdtempSync, readFileSync, rmSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');
    const { createHash } = await import('node:crypto');
    const out = mkdtempSync(join(tmpdir(), 'lab-build-'));
    try {
      const r = spawnSync('node', ['--import', 'tsx', join(__dirname, '..', 'scripts', 'build-lab.ts'), '--out', out], { encoding: 'utf8' });
      expect(r.status, r.stderr).toBe(0);
      const html = readFileSync(join(out, 'index.html'), 'utf8');
      expect(html).not.toContain('<!--LAB-');
      const pinned = /script-src 'sha256-([A-Za-z0-9+/=]+)'/.exec(html)![1];
      const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]!);
      expect(scripts).toHaveLength(1);
      expect(createHash('sha256').update(scripts[0]!, 'utf8').digest('base64')).toBe(pinned);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, 60_000);
});
