/**
 * Encodings the transparency formats use (v5.28): standard base64 WITH padding
 * (C2SP signed notes and checkpoints) and base64url WITHOUT padding (WAICT
 * manifest hashes). Pure, no Buffer — the same code runs in a browser extension.
 */
import { fromBase64Url, toBase64Url, utf8ToBytes, bytesToUtf8 } from '../crypto/encoding';

export { fromBase64Url, toBase64Url, utf8ToBytes, bytesToUtf8 };

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function toBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]!;
    const b = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    const n = (a << 16) | (b << 8) | c;
    out += STD[(n >> 18) & 63]! + STD[(n >> 12) & 63]!;
    out += i + 1 < bytes.length ? STD[(n >> 6) & 63]! : '=';
    out += i + 2 < bytes.length ? STD[n & 63]! : '=';
  }
  return out;
}

/** Strict: only the standard alphabet, correct padding, canonical trailing bits. Throws otherwise. */
export function fromBase64(s: string): Uint8Array {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error('not base64');
  const pad = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    const v = [0, 1, 2, 3].map((k) => (s[i + k] === '=' ? 0 : STD.indexOf(s[i + k]!)));
    const n = (v[0]! << 18) | (v[1]! << 12) | (v[2]! << 6) | v[3]!;
    if (o < out.length) out[o++] = (n >> 16) & 255;
    if (o < out.length) out[o++] = (n >> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  // Canonical: re-encoding gives the same text (no stray bits under the padding).
  if (toBase64(out) !== s) throw new Error('not canonical base64');
  return out;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}
