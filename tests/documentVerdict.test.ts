/**
 * documentVerdict — the navigated-document integrity rule shared by the Verify
 * extension and verify-release (WAICT `mode-document`, an ACTIVE category), and the
 * parser's validation of `fallback_hashes`. Closes review findings V1–V4: the
 * extension never hash-checked the document, the CLI never checked "/", unlisted
 * documents were accepted, and `fallback_hashes` was accepted unvalidated.
 */
import { describe, it, expect } from 'vitest';
import { documentVerdict, hashB64u, parseManifest, utf8ToBytes } from '@fadelink/core/waict';

const enc = (s: string) => utf8ToBytes(s);
const DOC = enc('<!DOCTYPE html><h1>release</h1>');
const OTHER = enc('<!DOCTYPE html><form action="/collect"><input name="passphrase"></form>');
const SHELL = enc('<!DOCTYPE html><div id="app"></div>');
const H = hashB64u(DOC);

describe('documentVerdict (WAICT mode-document order)', () => {
  it('exact listed path: match accepts, mismatch is no_manifest_match', () => {
    const m = { url_hashes: { '/about.html': H } };
    expect(documentVerdict(DOC, '/about.html', m)).toEqual({ ok: true, how: 'path' });
    expect(documentVerdict(OTHER, '/about.html', m)).toEqual({ ok: false, reason: 'no_manifest_match' });
  });

  it('"/" and "/dir/" map to their listed index.html', () => {
    const m = { url_hashes: { '/index.html': H, '/docs/index.html': H } };
    expect(documentVerdict(DOC, '/', m)).toEqual({ ok: true, how: 'directory_index' });
    expect(documentVerdict(DOC, '/docs/', m)).toEqual({ ok: true, how: 'directory_index' });
    // The V2 attack at unit level: honest index.html listed, different bytes at "/".
    expect(documentVerdict(OTHER, '/', m)).toEqual({ ok: false, reason: 'no_manifest_match' });
  });

  it('an exact key wins over the directory-index mapping', () => {
    const m = { url_hashes: { '/': hashB64u(SHELL), '/index.html': H } };
    expect(documentVerdict(DOC, '/', m)).toEqual({ ok: false, reason: 'no_manifest_match' });
    expect(documentVerdict(SHELL, '/', m)).toEqual({ ok: true, how: 'path' });
  });

  it('fallback_hashes accept a document at any path — even a listed one (WAICT order)', () => {
    const m = { url_hashes: { '/about.html': H }, fallback_hashes: [hashB64u(SHELL)] };
    expect(documentVerdict(SHELL, '/any/route', m)).toEqual({ ok: true, how: 'fallback' });
    expect(documentVerdict(SHELL, '/about.html', m)).toEqual({ ok: true, how: 'fallback' });
    expect(documentVerdict(OTHER, '/any/route', m)).toEqual({ ok: false, reason: 'missing_from_manifest' });
  });

  it('an unlisted document is REFUSED (missing_from_manifest), as is an invalid path', () => {
    const m = { url_hashes: { '/index.html': H } };
    expect(documentVerdict(DOC, '/login-help', m)).toEqual({ ok: false, reason: 'missing_from_manifest' });
    expect(documentVerdict(DOC, '/a/../index.html', m)).toEqual({ ok: false, reason: 'missing_from_manifest' });
    expect(documentVerdict(DOC, '/%zz', m)).toEqual({ ok: false, reason: 'missing_from_manifest' });
  });
});

describe('parseManifest validates fallback_hashes', () => {
  const base = { url_hashes: { '/index.html': H } };
  it('accepts a list of hashes', () => {
    expect(parseManifest(JSON.stringify({ ...base, fallback_hashes: [hashB64u(SHELL)] })).fallback_hashes).toEqual([hashB64u(SHELL)]);
  });
  it('rejects a non-list, or an entry that is not a 32-byte base64url hash', () => {
    expect(() => parseManifest(JSON.stringify({ ...base, fallback_hashes: hashB64u(SHELL) }))).toThrow(/fallback_hashes/);
    expect(() => parseManifest(JSON.stringify({ ...base, fallback_hashes: ['short'] }))).toThrow(/fallback_hashes/);
    expect(() => parseManifest(JSON.stringify({ ...base, fallback_hashes: [42] }))).toThrow(/fallback_hashes/);
  });
});
