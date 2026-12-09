/**
 * The integrity manifest (v5.28): every file a server may send a browser, by
 * path, with the SHA-256 of its bytes — the format of the WAICT integrity draft
 * (github.com/waict-wg/waict-integrity-spec, 2026-09-29): `url_hashes`,
 * `inline_js_hashes`, `emergency_opt_out`, hashes base64url without padding.
 *
 * One field is FadeLink's own, `fadelink_inline_js_templates`: React's streaming
 * runtime emits `$RC("B:0","S:0")` calls whose two arguments are element ids
 * that differ per page (inline.ts). Those scripts are hashed with the ids
 * replaced, and listed here. A browser that implements the draft ignores the
 * field; FadeLink Verify reads it.
 */
import { sha256 } from '@noble/hashes/sha256';
import { canonicalJson } from '../workspace/canonical';
import { toBase64Url, utf8ToBytes } from './encoding';

export interface WaictManifest {
  url_hashes: Record<string, string>;
  inline_js_hashes?: string[];
  fadelink_inline_js_templates?: string[];
  inline_css_hashes?: string[];
  /** WAICT: hashes permitted for a top-level DOCUMENT at any path (e.g. an SPA shell). */
  fallback_hashes?: string[];
  // Defined by WAICT and validated, but not acted on by this verifier — each is an
  // allowlist, so what it would permit stays refused here (fail-closed):
  wasm_hashes?: string[];
  wildcard_hashes?: string[];
  event_handler_hashes?: string[];
  eval_hashes?: string[];
  style_attr_hashes?: string[];
  inline_url_hashes?: string[];
  resource_delimiter?: string;
  /**
   * WAICT's tombstone flag. Here it marks a WITHDRAWAL: the site publicly stops offering
   * releases to check. Decided only by the trust policy (SPEC §10 step 8), after every other
   * check, and only as the site's newest release; it never makes a page acceptable.
   */
  emergency_opt_out?: boolean;
  /** FadeLink's own, on a withdrawal only: "<origin> <unix seconds>", so each withdrawal's manifest (and hash) is unique. */
  fadelink_withdrawal?: string;
}

/** SHA-256, base64url without padding (43 characters). */
export function hashB64u(bytes: Uint8Array): string {
  return toBase64Url(sha256(bytes));
}

const HASH = /^[A-Za-z0-9_-]{43}$/;
/**
 * A served path, as the file is named on disk: absolute, no traversal, no query
 * or fragment, no percent sign (a key is the DECODED path — `/app/w/[slug]/page.js`
 * — and a browser may send it as `%5Bslug%5D` or with the brackets as they are,
 * so whoever compares decodes first; a literal "%" would make that ambiguous).
 * Next.js names chunks after dynamic routes (`[id]`, `[...slug]`) and route
 * groups (`(group)`), hence brackets and parentheses.
 */
export function validServedPath(p: string): boolean {
  return /^\/[A-Za-z0-9._~\-\/@+\[\]()!,]*$/.test(p) && !p.split('/').some((seg) => seg === '..' || seg === '.') && !p.includes('//');
}

/** The manifest key a request path names: percent-decoded, or null if it cannot be. */
export function servedPathOf(pathname: string): string | null {
  try {
    const p = decodeURIComponent(pathname);
    return validServedPath(p) ? p : null;
  } catch {
    return null;
  }
}

/** A navigated document's verdict. Failure names are WAICT's own. */
export type DocumentVerdict =
  | { ok: true; how: 'fallback' | 'path' | 'directory_index' }
  | { ok: false; reason: 'no_manifest_match' | 'missing_from_manifest' };

const own = (o: Record<string, string>, k: string): string | undefined =>
  Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;

/**
 * Judge a top-level DOCUMENT (a navigation) against the release, on the RAW bytes as
 * received — before anything rewrites them. This is WAICT's integrity check for
 * `mode-document`, an ACTIVE category, in WAICT's order (intentionally):
 *   1. `fallback_hashes` non-empty and containing the hash → accept;
 *   2. `url_hashes` has the EXACT served path → the hash must match, else `no_manifest_match`;
 *   3. only if the path ends in "/" and that exact key is absent: this project's builder
 *      names a document by its file, so `url_hashes[path + "index.html"]` must match,
 *      else `no_manifest_match`;
 *   4. otherwise `missing_from_manifest` — an unlisted document is REFUSED.
 * WAICT's "tombstone manifest → success" step is deliberately NOT applied here: a
 * withdrawal is decided by the trust policy (SPEC §10 step 8) and never makes any document
 * acceptable.
 */
export function documentVerdict(
  bytes: Uint8Array,
  pathname: string,
  m: Pick<WaictManifest, 'url_hashes' | 'fallback_hashes'>,
): DocumentVerdict {
  const h = hashB64u(bytes);
  if ((m.fallback_hashes ?? []).includes(h)) return { ok: true, how: 'fallback' };
  const path = servedPathOf(pathname);
  if (path === null) return { ok: false, reason: 'missing_from_manifest' };
  const exact = own(m.url_hashes, path);
  if (exact !== undefined) return exact === h ? { ok: true, how: 'path' } : { ok: false, reason: 'no_manifest_match' };
  if (path.endsWith('/')) {
    const index = own(m.url_hashes, `${path}index.html`);
    if (index !== undefined) {
      return index === h ? { ok: true, how: 'directory_index' } : { ok: false, reason: 'no_manifest_match' };
    }
  }
  return { ok: false, reason: 'missing_from_manifest' };
}

export function buildManifest(input: { files: Iterable<[string, Uint8Array]>; inlineScripts?: string[]; inlineTemplates?: string[]; inlineStyles?: string[] }): WaictManifest {
  const url_hashes: Record<string, string> = {};
  for (const [path, bytes] of input.files) {
    if (!validServedPath(path)) throw new Error(`manifest: not a servable path: ${path}`);
    url_hashes[path] = hashB64u(bytes);
  }
  const sortedUnique = (xs: string[] = []) => [...new Set(xs)].sort();
  return {
    url_hashes,
    inline_js_hashes: sortedUnique(input.inlineScripts?.map((s) => hashB64u(utf8ToBytes(s)))),
    fadelink_inline_js_templates: sortedUnique(input.inlineTemplates?.map((s) => hashB64u(utf8ToBytes(s)))),
    inline_css_hashes: sortedUnique(input.inlineStyles?.map((s) => hashB64u(utf8ToBytes(s)))),
    emergency_opt_out: false,
  };
}

/**
 * A withdrawal (WAICT's tombstone manifest): no code at all, `emergency_opt_out`, and a
 * field that makes this withdrawal's bytes unique to its origin and time. A site that
 * withdraws logs this as its newest release and serves it as its manifest.
 */
export function withdrawalManifest(origin: string, time: number): WaictManifest {
  if (!/^https?:\/\/\S+$/.test(origin) || /\s/.test(origin)) throw new Error('withdrawal: origin is http(s)://<host>');
  if (!Number.isSafeInteger(time) || time < 0) throw new Error('withdrawal: time is whole Unix seconds');
  return {
    url_hashes: {},
    inline_js_hashes: [],
    fadelink_inline_js_templates: [],
    inline_css_hashes: [],
    emergency_opt_out: true,
    fadelink_withdrawal: `${origin} ${time}`,
  };
}

/** Does this manifest permit any code or document at all (a path, or any hash list entry)? */
export function listsCode(m: WaictManifest): boolean {
  if (Object.keys(m.url_hashes).length > 0) return true;
  const r = m as unknown as Record<string, unknown>;
  return HASH_LISTS.some((k) => Array.isArray(r[k]) && (r[k] as unknown[]).length > 0);
}

/** Canonical JSON: sorted keys, no whitespace — the bytes the log commits to. */
export function serializeManifest(m: WaictManifest): string {
  return canonicalJson(m);
}

/** Every hash list WAICT defines (32-byte SHA-256, base64url, no padding), plus FadeLink's own. */
const HASH_LISTS = [
  'inline_js_hashes',
  'fallback_hashes',
  'wasm_hashes',
  'wildcard_hashes',
  'event_handler_hashes',
  'eval_hashes',
  'inline_css_hashes',
  'style_attr_hashes',
  'inline_url_hashes',
  'fadelink_inline_js_templates',
] as const;

/**
 * Parse and check a manifest. Throws if a field it knows is the wrong shape.
 *
 * WAICT: "All top-level items not specified above MUST be ignored" — so an unknown field
 * is ignored, not an error. That is safe here because every WAICT field is an ALLOWLIST:
 * one this verifier does not act on grants nothing. `url_hashes` is optional in WAICT
 * (absent = empty). Keys must be origin-relative served paths: WAICT also allows absolute
 * URL keys, which this path-only verifier cannot use and rejects (a documented limit).
 */
export function parseManifest(text: string): WaictManifest {
  const m = JSON.parse(text) as Record<string, unknown>;
  if (!m || typeof m !== 'object' || Array.isArray(m)) throw new Error('manifest: not an object');
  const urls = (m.url_hashes === undefined ? {} : m.url_hashes) as Record<string, unknown>;
  if (!urls || typeof urls !== 'object' || Array.isArray(urls)) throw new Error('manifest: url_hashes');
  for (const [p, h] of Object.entries(urls)) if (!validServedPath(p) || typeof h !== 'string' || !HASH.test(h)) throw new Error(`manifest: bad entry ${p}`);
  for (const k of HASH_LISTS) {
    const v = m[k];
    if (v !== undefined && (!Array.isArray(v) || v.some((h) => typeof h !== 'string' || !HASH.test(h)))) throw new Error(`manifest: ${k}`);
  }
  if (m.resource_delimiter !== undefined && typeof m.resource_delimiter !== 'string') throw new Error('manifest: resource_delimiter');
  if (m.emergency_opt_out !== undefined && typeof m.emergency_opt_out !== 'boolean') throw new Error('manifest: emergency_opt_out');
  if (m.fadelink_withdrawal !== undefined && (typeof m.fadelink_withdrawal !== 'string' || m.fadelink_withdrawal.length === 0 || m.fadelink_withdrawal.length > 300)) {
    throw new Error('manifest: fadelink_withdrawal');
  }
  return { ...m, url_hashes: urls } as unknown as WaictManifest;
}

/**
 * The manifest URL's id (WAICT draft): SHA-256 of the whole response body,
 * base64url, the first 22 characters. The body at that URL never changes.
 */
export function manifestUrlId(body: string): string {
  return hashB64u(utf8ToBytes(body)).slice(0, 22);
}
