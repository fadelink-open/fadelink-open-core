/**
 * Build a site's transparency-log URL — safely.
 *
 * The verifier must fetch the checkpoint and entries from a path on the SITE's
 * OWN origin, never somewhere else. `logPath` is therefore constrained to an
 * origin-relative path beginning with a single "/": this rejects absolute URLs
 * (`https://evil/…`), protocol-relative values (`//evil/…`) and backslash tricks
 * (`/\evil/…`, which the URL parser rewrites to `//evil/…`) that would otherwise
 * make the verifier fetch the log from a DIFFERENT origin than the one whose code
 * it is vouching for. As a final guard, the resolved URL's origin must equal the
 * site's.
 */
export const DEFAULT_LOG_PATH = '/.well-known/transparency/v1';

export function normalizeLogPath(logPath: string | undefined): string {
  const p = (logPath ?? DEFAULT_LOG_PATH).trim();
  if (!p.startsWith('/') || p.startsWith('//') || p.includes('\\') || /[\t\n\r]/.test(p)) {
    throw new Error('logPath must be an origin-relative path beginning with a single "/" (no "//", "\\", tab or newline)');
  }
  return p.replace(/\/+$/, ''); // drop any trailing slash so `${path}/leaf` is clean
}

export function logUrl(origin: string, logPath: string | undefined, leaf: 'checkpoint' | 'entries'): string {
  const url = new URL(`${normalizeLogPath(logPath)}/${leaf}`, origin);
  if (url.origin !== new URL(origin).origin) {
    throw new Error('logPath must not change the site origin');
  }
  return url.href;
}
