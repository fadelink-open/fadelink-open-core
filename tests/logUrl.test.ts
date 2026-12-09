import { describe, expect, it } from 'vitest';
import { logBundleUrl, logUrl, normalizeLogPath, DEFAULT_LOG_PATH } from '@fadelink/core/waict/wellknown';

describe('logUrl — origin-relative, same-origin-only transparency-log path', () => {
  const O = 'https://files.example.com';

  it('defaults to the neutral well-known path', () => {
    expect(DEFAULT_LOG_PATH).toBe('/.well-known/transparency/v1');
    expect(logUrl(O, undefined, 'checkpoint')).toBe('https://files.example.com/.well-known/transparency/v1/checkpoint');
  });

  it('honours a per-site override', () => {
    expect(logUrl(O, '/custom/log', 'entries')).toBe('https://files.example.com/custom/log/entries');
  });

  it('strips a trailing slash', () => {
    expect(logUrl(O, '/custom/log/', 'checkpoint')).toBe('https://files.example.com/custom/log/checkpoint');
  });

  it('rejects an absolute URL (would fetch from another origin)', () => {
    expect(() => normalizeLogPath('https://evil.example/log')).toThrow();
  });

  it('rejects a protocol-relative value', () => {
    expect(() => normalizeLogPath('//evil.example/log')).toThrow();
  });

  it('rejects a backslash value the URL parser would rewrite to cross-origin', () => {
    expect(() => normalizeLogPath('/\\evil.example/log')).toThrow();
  });

  it('rejects a path not beginning with "/"', () => {
    expect(() => normalizeLogPath('log')).toThrow();
  });

  it('builds entry-bundle URLs under the log path, and nothing but bundle paths', () => {
    expect(logBundleUrl(O, undefined, 'tile/entries/x001/000.p/5')).toBe('https://files.example.com/.well-known/transparency/v1/tile/entries/x001/000.p/5');
    for (const bad of ['tile/entries/../../x', 'tile/entries/000.p/0', 'tile/entries/00', '/tile/entries/000', 'tile/entries/000?x']) {
      expect(() => logBundleUrl(O, undefined, bad), bad).toThrow();
    }
    expect(() => logBundleUrl(O, '//evil.example', 'tile/entries/000')).toThrow();
  });

  it('rejects an embedded tab/newline the URL parser would strip into cross-origin', () => {
    expect(() => normalizeLogPath('/\t/evil.example')).toThrow();
    expect(() => logUrl(O, '/\t/evil.example', 'checkpoint')).toThrow();
  });
});
