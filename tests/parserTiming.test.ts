/**
 * Red team: pathological input must not make the HTML scanner super-linear. A loop of
 * indexOf('<') + startsWith(…, pos) became quadratic in V8 once optimised: after scanning
 * one large script tag, 512 KiB of "</<</scrip" took 78 s (a page may be 16 MiB). The
 * bounds are generous (tens of times the measured cost) so the test is not flaky.
 */
import { describe, it, expect } from 'vitest';
import { inlineElements } from '@fadelink/core/waict/html';
import { MAX_LEAF_CHARS, parseLeaf, serializeLeaf } from '@fadelink/core/waict/leaf';

const flat = (s: string) => new TextDecoder().decode(new TextEncoder().encode(s)); // as the extension gets it
const timed = (f: () => unknown) => { const t = performance.now(); f(); return performance.now() - t; };

describe('HTML scanner on hostile input', () => {
  it('stays linear on 4 MiB of near-miss tags, even once optimised', () => {
    for (let k = 0; k < 5; k++) inlineElements(`<script ${'a="b" '.repeat(40000)}>x</script>`); // the warm-up that triggered it
    for (const unit of ['</<</scrip', '<scrip', '<!-', '<styl', '<script x']) {
      const html = flat(unit.repeat((4 * 1024 * 1024) / unit.length));
      expect(timed(() => inlineElements(html)), unit).toBeLessThan(2000);
    }
  }, 60_000);

  it('refuses an oversized entry before parsing it, and no valid leaf is that long', () => {
    // The longest canonical leaf: every bounded string at its limit, every character escaped
    // (a control character, or a lone surrogate, is six characters in JSON).
    const worst = (n: number) => String.fromCharCode(1).repeat(n - 1) + String.fromCharCode(0xd800);
    const leaf = { v: 1 as const, kind: 'release' as const, origin: worst(200), release: worst(64), buildId: worst(64), commit: 'f'.repeat(40), manifest: 'A'.repeat(43), time: -Number.MAX_SAFE_INTEGER };
    const text = serializeLeaf(leaf);
    expect(parseLeaf(text)).toEqual(leaf);
    expect(text.length).toBeGreaterThan(2000);
    expect(text.length).toBeLessThan(MAX_LEAF_CHARS);
    const nested = '['.repeat(16 * 1024 * 1024) + ']'.repeat(16 * 1024 * 1024);
    expect(timed(() => expect(() => parseLeaf(nested)).toThrow('leaf: malformed'))).toBeLessThan(100);
  });
});
