/**
 * Which inline scripts a page may run — what FadeLink Verify approves, and the CSP it
 * then enforces.
 *
 * The verifier first requires the navigated DOCUMENT to be byte-exact to the release
 * (SPEC §10a); per-request HTML is refused until an explicit opt-in exists. So these
 * rules apply only to inline scripts inside a listed, byte-exact document, where they
 * yield the CSP hashes those scripts need to run. Three forms are recognised (the
 * template and flight forms come from server-rendered React and stay a strict
 * allowlist — inside a byte-exact document they add no new freedom):
 *
 *   1. a fixed script — Next's bootstrap, React's runtime, Next's icon hoist —
 *      approved when its exact hash is in `inline_js_hashes`;
 *   2. React's `$RC("B:0","S:0")` boundary calls, alone or after the runtime —
 *      approved when the script, with each argument replaced by a placeholder, has
 *      its hash in `fadelink_inline_js_templates`. Only arguments that are short
 *      element ids are replaced, so nothing else can hide in them;
 *   3. Next's flight data — `self.__next_f.push([1,"<json string>"])` or
 *      `[3,"<base64>"]` — approved only if parsing it and serialising it again the
 *      way Next does reproduces the script exactly. Data, never code.
 *
 * The approval is a PROPOSAL: the browser enforces it, because Verify injects a
 * CSP that allows exactly the approved scripts' hashes. A parsing disagreement
 * between this and the browser can block a script; it cannot run one.
 */
import { sha256 } from '@noble/hashes/sha256';
import { toBase64, utf8ToBytes } from './encoding';
import { hashB64u, type WaictManifest } from './manifest';

const RC_CALL = /\$RC\("([^"]*)","([^"]*)"\)/g;
const ELEMENT_ID = /^[A-Z]:[0-9a-z]{1,12}$/;
const PLACEHOLDER = String.fromCharCode(0);

/** The script with each `$RC` call's element ids replaced — or null if any argument is not an id. */
export function templateOf(body: string): string | null {
  let ok = true;
  let calls = 0;
  const out = body.replace(RC_CALL, (_, a: string, b: string) => {
    calls++;
    if (!ELEMENT_ID.test(a) || !ELEMENT_ID.test(b)) ok = false;
    return `$RC("${PLACEHOLDER}","${PLACEHOLDER}")`;
  });
  return ok && calls > 0 ? out : null;
}

// U+2028 and U+2029 built from their codes: written as escapes they have been
// turned into the raw characters on the way to disk, which ends a regex literal.
const LS = String.fromCharCode(0x2028);
const PS = String.fromCharCode(0x2029);
const ESCAPES: Record<string, string> = { '&': '\\u0026', '>': '\\u003e', '<': '\\u003c', [LS]: '\\u2028', [PS]: '\\u2029' };
const ESCAPE_RE = new RegExp(`[&><${LS}${PS}]`, 'g');
/** Next's htmlEscapeJsonString (next/dist/shared/lib/htmlescape.js). */
export function htmlEscapeJsonString(s: string): string {
  return s.replace(ESCAPE_RE, (c) => ESCAPES[c]!);
}

const FLIGHT_PREFIX = 'self.__next_f.push(';
/** Is this exactly a flight-data script Next would emit — data, no code? */
export function isFlightData(body: string): boolean {
  if (!body.startsWith(FLIGHT_PREFIX) || !body.endsWith(')')) return false;
  const inner = body.slice(FLIGHT_PREFIX.length, -1);
  let v: unknown;
  try {
    v = JSON.parse(inner);
  } catch {
    return false;
  }
  if (!Array.isArray(v) || v.length !== 2 || typeof v[1] !== 'string') return false;
  if (v[0] === 3 && !/^[A-Za-z0-9+/]*={0,2}$/.test(v[1])) return false;
  if (v[0] !== 1 && v[0] !== 3) return false;
  return htmlEscapeJsonString(JSON.stringify(v)) === inner;
}

export type InlineVerdict = { ok: true; how: 'listed' | 'template' | 'flight'; cspHash: string } | { ok: false };

/** The CSP source for a script: 'sha256-<base64 of SHA-256 of its exact text>'. */
export function cspHashOf(body: string): string {
  return `'sha256-${toBase64(sha256(utf8ToBytes(body)))}'`;
}

export function classifyInline(body: string, m: Pick<WaictManifest, 'inline_js_hashes' | 'fadelink_inline_js_templates'>): InlineVerdict {
  const cspHash = cspHashOf(body);
  if ((m.inline_js_hashes ?? []).includes(hashB64u(utf8ToBytes(body)))) return { ok: true, how: 'listed', cspHash };
  const t = templateOf(body);
  if (t !== null && (m.fadelink_inline_js_templates ?? []).includes(hashB64u(utf8ToBytes(t)))) return { ok: true, how: 'template', cspHash };
  if (isFlightData(body)) return { ok: true, how: 'flight', cspHash };
  return { ok: false };
}

/**
 * The policy Verify writes into an approved page, straight after its doctype.
 * It intersects the server's own header, so it can only take away: no inline
 * script but the approved ones, no eval, nothing from another origin, no plugin,
 * no <base>, no stylesheet but the site's own (attribute selectors in an injected
 * <style> are a way to read the page out).
 */
/** An inline <style> is approved only by its exact hash (WAICT `inline_css_hashes`). */
export function classifyStyle(body: string, m: Pick<WaictManifest, 'inline_css_hashes'>): InlineVerdict {
  return (m.inline_css_hashes ?? []).includes(hashB64u(utf8ToBytes(body))) ? { ok: true, how: 'listed', cspHash: cspHashOf(body) } : { ok: false };
}

/**
 * `frame-src 'self'`: a cross-origin frame is a different origin's code that nobody's
 * log vouches for, and the path-only manifest cannot list it — so, like a cross-origin
 * script (`script-src 'self'`), it is refused. Same-origin frames load and are judged by
 * hash like any other code. Compatibility cost, by design: embedded third-party players,
 * maps and payment iframes are blocked on an enrolled site. No `form-action` /
 * `default-src`: forms and passive content (images, fonts, media) do not run code.
 */
export function verifyPolicy(approvedHashes: string[], approvedStyleHashes: string[] = []): string {
  return [
    `script-src 'self' ${[...new Set(approvedHashes)].join(' ')}`.trim(),
    `style-src 'self' ${[...new Set(approvedStyleHashes)].join(' ')}`.trim(),
    "style-src-attr 'unsafe-inline'",
    "worker-src 'self'",
    "frame-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
  ].join('; ');
}
