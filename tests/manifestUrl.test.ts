/**
 * manifestUrl — the manifest URL named by a page's Integrity-Policy-WAICT-v1 header
 * must stay on the site's origin (review finding F1). Same rule as the log path:
 * the header is the untrusted server's word.
 */
import { describe, it, expect } from 'vitest';
import { manifestUrl } from '@fadelink/core/waict';

const O = 'https://site.example';

describe('manifestUrl (same-origin guard)', () => {
  it('accepts an origin-relative path and resolves it on the site origin', () => {
    expect(manifestUrl(O, '/.well-known/waict/m/abc')).toBe('https://site.example/.well-known/waict/m/abc');
    // WAICT's own prefix is accepted too: MANIFEST_PREFIX is not required.
    expect(manifestUrl(O, '/.well-known/waict/manifests/x_y')).toBe('https://site.example/.well-known/waict/manifests/x_y');
  });

  it('refuses absolute URLs — including a same-origin one, since the value must be a path', () => {
    expect(() => manifestUrl(O, 'https://elsewhere.example/m')).toThrow(/manifest URL must/);
    expect(() => manifestUrl(O, 'https://site.example/m')).toThrow(/manifest URL must/);
    expect(() => manifestUrl(O, 'http://10.0.0.1/admin')).toThrow(/manifest URL must/);
  });

  it('refuses protocol-relative, backslash and control-character tricks', () => {
    for (const bad of ['//elsewhere.example/m', '/\\elsewhere.example/m', '\\\\elsewhere.example', '/m\nx', '/m\tx', '/m\rx', 'm', '', ' /m']) {
      expect(() => manifestUrl(O, bad), JSON.stringify(bad)).toThrow(/manifest URL must/);
    }
  });
});
