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
