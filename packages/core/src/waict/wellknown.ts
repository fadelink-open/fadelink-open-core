/**
 * The verifiable-delivery **serving contract** — where a site publishes its
 * integrity manifest and its transparency log, and the header that points a
 * browser at them. ONE shared source: the Verify extension, the `verify-release`
 * CLI and the manifest builder all import these, so the path rules (and the
 * cross-origin guard) exist in exactly one place.
 *
 * A conforming site serves:
 *   - every page with the header below (report mode), naming the manifest URL;
 *   - the manifest response at `<origin><MANIFEST_PREFIX><id>` (line 0 is the
 *     manifest JSON; the rest is the inclusion proof);
 *   - its transparency log at `<origin><logPath>/checkpoint` and `.../entries`,
 *     where `logPath` defaults to DEFAULT_LOG_PATH and is origin-relative.
 */

import { hashB64u, manifestUrlId } from './manifest';
import { utf8ToBytes, toBase64, toBase64Url } from './encoding';
import { parseLeaf, leafHashOf } from './leaf';
import { inclusionProof } from './merkle';

/** Manifest well-known prefix (WAICT draft): the manifest lives at `<prefix><id>`. */
export const MANIFEST_PREFIX = '/.well-known/waict/m/';

/** Default transparency-log location, relative to a site's origin. Neutral and
 * not vendor-specific; a site may serve its log elsewhere via a per-site logPath. */
export const DEFAULT_LOG_PATH = '/.well-known/transparency/v1';

/**
 * The log path must be an origin-relative path beginning with a single "/": this
 * rejects absolute URLs, protocol-relative "//host" and backslash/control-char
 * tricks that the URL parser would rewrite to a DIFFERENT origin than the one the
 * verifier is vouching for.
 */
export function normalizeLogPath(logPath: string | undefined): string {
  const p = (logPath ?? DEFAULT_LOG_PATH).trim();
  if (!p.startsWith('/') || p.startsWith('//') || p.includes('\\') || /[\t\n\r]/.test(p)) {
    throw new Error('logPath must be an origin-relative path beginning with a single "/" (no "//", "\\", tab or newline)');
  }
  return p.replace(/\/+$/, '');
}

/**
 * Resolve the manifest URL named by a page's `Integrity-Policy-WAICT-v1` header,
 * guaranteed same-origin — the same rule as the log path. The header value comes from
 * the (untrusted) server, so it MUST be an origin-relative path beginning with a single
 * "/" (SPEC §9): an absolute URL (even a same-origin one), protocol-relative "//host",
 * a backslash, or a tab/CR/LF is refused, so the server cannot point the verifier at
 * another host. `MANIFEST_PREFIX` is deliberately NOT required (WAICT's own examples use
 * `/.well-known/waict/manifests/…`).
 */
export function manifestUrl(origin: string, manifestPath: string): string {
  const p = manifestPath;
  if (!p.startsWith('/') || p.startsWith('//') || p.includes('\\') || /[\t\n\r]/.test(p)) {
    throw new Error('manifest URL must be an origin-relative path beginning with a single "/" (no "//", "\\", tab or newline)');
  }
  const url = new URL(p, origin);
  if (url.origin !== new URL(origin).origin) throw new Error('manifest URL must not change the site origin');
  return url.href;
}

/**
 * Is this request a service worker's SCRIPT fetch (registration or update check), at any
 * path? The W3C Service Workers update algorithm appends a `Service-Worker` request header
 * (value `script`) to it. Matched by PRESENCE of that exact header name, case-insensitive —
 * not a prefix, so `Service-Worker-Navigation-Preload` does not match. The verifier refuses
 * every worker because what a worker serves never reaches its response filter.
 */
export function isServiceWorkerScript(headers: readonly { name: string; value?: string }[] | undefined): boolean {
  return (headers ?? []).some((h) => h.name.toLowerCase() === 'service-worker');
}

/** Build a site's log URL for `checkpoint`/`entries`, guaranteed same-origin. */
export function logUrl(origin: string, logPath: string | undefined, leaf: 'checkpoint' | 'entries'): string {
  const url = new URL(`${normalizeLogPath(logPath)}/${leaf}`, origin);
  if (url.origin !== new URL(origin).origin) throw new Error('logPath must not change the site origin');
  return url.href;
}

/** The `Integrity-Policy-WAICT-v1` header value a server sends on every page,
 * pointing at the manifest URL (report mode, no report-to). `id` is manifestUrlId. */
export function waictHeaderValue(manifestId: string): string {
  return `max-age=300, mode-script=report, mode-worker=report, mode-wasm=report, manifest="${MANIFEST_PREFIX}${manifestId}"`;
}

/** A bundle path as `tiles.ts` writes it: `tile/entries/<x-grouped index>[.p/<1..255>]`, nothing else. */
const BUNDLE_PATH = /^tile\/entries\/(?:x\d{3}\/)*\d{3}(?:\.p\/[1-9]\d{0,2})?$/;

/** Build the URL of one of a site's entry bundles (SPEC §9 item 4), guaranteed same-origin. */
export function logBundleUrl(origin: string, logPath: string | undefined, bundlePath: string): string {
  if (!BUNDLE_PATH.test(bundlePath)) throw new Error(`not an entry bundle path: ${bundlePath}`);
  const url = new URL(`${normalizeLogPath(logPath)}/${bundlePath}`, origin);
  if (url.origin !== new URL(origin).origin) throw new Error('logPath must not change the site origin');
  return url.href;
}

/**
 * Assemble the manifest response body a server serves at `<MANIFEST_PREFIX><id>`,
 * and that id. Line 0 is the manifest JSON; line 1 is a base64url JSON bundle
 * `{ v, leafIndex, leaf, inclusion, checkpoint }` carrying the RFC 6962 inclusion
 * proof of the release's leaf; a trailing newline follows. Verifiers read line 0
 * and recompute inclusion from the log's entries, so the bundle is advisory — but
 * serving it is part of the contract and keeps the format in one place.
 */
export function manifestResponse(manifestText: string, entries: string[], checkpoint: string | null, origin: string): { body: string; id: string } {
  const want = hashB64u(utf8ToBytes(manifestText));
  const idx = entries.findIndex((e) => {
    try { const l = parseLeaf(e); return l.kind === 'release' && l.manifest === want && (l.origin === origin || l.origin === 'generic'); } catch { return false; }
  });
  const hashes = entries.map(leafHashOf);
  const bundle = { v: 1, leafIndex: idx, leaf: idx >= 0 ? entries[idx] : null, inclusion: idx >= 0 ? inclusionProof(idx, hashes).map(toBase64) : [], checkpoint };
  const body = `${manifestText}\n${toBase64Url(utf8ToBytes(JSON.stringify(bundle)))}\n`;
  return { body, id: manifestUrlId(body) };
}
