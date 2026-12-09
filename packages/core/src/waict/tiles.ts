/**
 * The log's entries, served in fixed-size pieces, so a verifier that has seen the log
 * before reads only what was appended since (SPEC §9 item 4, §10b).
 *
 * The layout is the ENTRY BUNDLE part of C2SP tlog-tiles (https://c2sp.org/tlog-tiles;
 * read from the editor's copy, 2026-12-09): `tile/entries/<N>[.p/<W>]` under the log
 * path; a full bundle holds 256 entries; `N` is written in 3-digit groups, all but the
 * last prefixed with `x` (1234067 → `x001/x234/067`); a partial bundle `.p/<W>` (W in
 * 1..255) holds the first W entries of an unfinished one. Each entry is a big-endian
 * uint16 length and then the leaf's bytes — the bytes its leaf hash covers. Hash tiles
 * are NOT served, so this is not a full tlog-tiles log.
 */
import { bytesEqual, utf8ToBytes } from './encoding';

export const TILE_WIDTH = 256;
const MAX_ENTRY_BYTES = 0xffff;

/** `N` as path elements: zero-padded 3-digit groups, all but the last prefixed `x`. */
export function tileIndexPath(n: number): string {
  if (!Number.isSafeInteger(n) || n < 0) throw new RangeError('tile index must be a whole number ≥ 0');
  const digits = String(n);
  const padded = digits.padStart(Math.ceil(digits.length / 3) * 3, '0');
  const groups = padded.match(/.../g)!;
  return groups.map((g, i) => (i < groups.length - 1 ? `x${g}` : g)).join('/');
}

/** The path of entry bundle `index` (full, or the first `width` entries of it), relative to the log path. */
export function entryBundlePath(index: number, width?: number): string {
  if (width !== undefined && (!Number.isInteger(width) || width < 1 || width >= TILE_WIDTH)) {
    throw new RangeError('a partial bundle holds 1..255 entries');
  }
  return `tile/entries/${tileIndexPath(index)}${width === undefined ? '' : `.p/${width}`}`;
}

export interface BundleRequest {
  index: number;
  /** Set for a partial bundle. */
  width?: number;
  path: string;
}

/** The bundles holding entries [from, size) of a tree of `size` entries, in order. */
export function bundlesFor(from: number, size: number): BundleRequest[] {
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(size) || from < 0 || from > size) {
    throw new RangeError('need 0 ≤ from ≤ size');
  }
  const out: BundleRequest[] = [];
  if (from === size) return out; // nothing new: no bundle, not even the one `from` falls in
  for (let k = Math.floor(from / TILE_WIDTH); k * TILE_WIDTH < size; k++) {
    const width = Math.min(size, (k + 1) * TILE_WIDTH) - k * TILE_WIDTH;
    out.push(width === TILE_WIDTH ? { index: k, path: entryBundlePath(k) } : { index: k, width, path: entryBundlePath(k, width) });
  }
  return out;
}

export function encodeEntryBundle(entries: readonly Uint8Array[]): Uint8Array {
  if (entries.length < 1 || entries.length > TILE_WIDTH) throw new RangeError('a bundle holds 1..256 entries');
  let total = 0;
  for (const e of entries) {
    if (e.length > MAX_ENTRY_BYTES) throw new RangeError(`an entry of ${e.length} bytes does not fit a bundle (max ${MAX_ENTRY_BYTES})`);
    total += 2 + e.length;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const e of entries) {
    out[at] = e.length >> 8;
    out[at + 1] = e.length & 0xff;
    out.set(e, at + 2);
    at += 2 + e.length;
  }
  return out;
}

/** Exactly `count` entries, and nothing after them — else it throws. */
export function parseEntryBundle(bytes: Uint8Array, count: number): Uint8Array[] {
  const out: Uint8Array[] = [];
  let at = 0;
  while (out.length < count) {
    if (at + 2 > bytes.length) throw new Error(`entry bundle: ${out.length} of ${count} entries, then it ends`);
    const n = (bytes[at]! << 8) | bytes[at + 1]!;
    at += 2;
    if (at + n > bytes.length) throw new Error(`entry bundle: entry ${out.length} runs past the end`);
    out.push(bytes.slice(at, at + n));
    at += n;
  }
  if (at !== bytes.length) throw new Error(`entry bundle: ${bytes.length - at} bytes after its ${count} entries`);
  return out;
}

/** Entries [from, size), out of the bundles `bundlesFor(from, size)` names, given in that order. */
export function entriesFromBundles(from: number, size: number, bundles: readonly Uint8Array[]): Uint8Array[] {
  const wanted = bundlesFor(from, size);
  if (bundles.length !== wanted.length) throw new Error(`expected ${wanted.length} entry bundle(s), got ${bundles.length}`);
  const out: Uint8Array[] = [];
  wanted.forEach((b, j) => {
    const entries = parseEntryBundle(bundles[j]!, b.width ?? TILE_WIDTH);
    const first = b.index * TILE_WIDTH;
    entries.forEach((e, i) => {
      if (first + i >= from) out.push(e);
    });
  });
  return out;
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** An entry's text: valid UTF-8 that encodes back to the SAME bytes (the bytes the leaf hash covers). */
export function entryText(bytes: Uint8Array): string {
  const text = strictUtf8.decode(bytes);
  if (!bytesEqual(utf8ToBytes(text), bytes)) throw new Error('entry: not canonical UTF-8');
  return text;
}
