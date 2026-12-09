/**
 * Red team: pathological input must not make the HTML scanner super-linear. A loop of
 * indexOf('<') + startsWith(…, pos) became quadratic in V8 once optimised: after scanning
 * one large script tag, 512 KiB of "</<</scrip" took 78 s (a page may be 16 MiB). The
 * bounds are generous (tens of times the measured cost) so the test is not flaky.
 */
import { describe, it, expect } from 'vitest';
import { inlineElements } from '@fadelink/core/waict/html';
import { MAX_LEAF_BYTES, parseLeaf, serializeLeaf } from '@fadelink/core/waict/leaf';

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

  it('finds the exact body after characters whose lower case is longer (U+0130)', () => {
    const dotted = String.fromCharCode(0x130); // "İ" lower-cases to two code units
    expect(inlineElements(`<p>${dotted.repeat(3)}</p><SCRIPT>alert(1)</SCRIPT><style>b{}</style>`).map((e) => e.body)).toEqual(['alert(1)', 'b{}']);
    // ASCII folding only, as the HTML tokenizer does: a long s is not an "s".
    expect(inlineElements(`<${String.fromCharCode(0x17f)}cript>x</script>`)).toEqual([]);
  });

  it('refuses an entry over 65,535 bytes before parsing it (SPEC §8)', () => {
    const base = { v: 1 as const, kind: 'release' as const, origin: 'https://s.example', release: 'v1', buildId: 'b', commit: 'f'.repeat(40), manifest: 'A'.repeat(43), time: 1 };
    const sized = (bytes: number) => {
      const probe = serializeLeaf({ ...base, x_pad: '' } as never);
      return serializeLeaf({ ...base, x_pad: 'x'.repeat(bytes - probe.length) } as never);
    };
    expect(() => parseLeaf(sized(MAX_LEAF_BYTES))).not.toThrow(); // extra members are allowed, up to the limit
    expect(() => parseLeaf(sized(MAX_LEAF_BYTES + 1))).toThrow('leaf: malformed');
    const nested = '['.repeat(16 * 1024 * 1024) + ']'.repeat(16 * 1024 * 1024);
    expect(timed(() => expect(() => parseLeaf(nested)).toThrow('leaf: malformed'))).toBeLessThan(100);
  });
});
