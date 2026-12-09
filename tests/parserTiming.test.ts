/**
 * Red team: pathological input must not make the HTML scanner super-linear. A loop of
 * indexOf('<') + startsWith(…, pos) became quadratic in V8 once optimised: after scanning
 * one large script tag, 512 KiB of "</<</scrip" took 78 s (a page may be 16 MiB). The
 * bounds are generous (tens of times the measured cost) so the test is not flaky.
 */
import { describe, it, expect } from 'vitest';
import { inlineElements } from '@fadelink/core/waict/html';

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
});
