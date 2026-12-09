/**
 * Entry bundles in the C2SP tlog-tiles layout, and the Merkle frontier a returning
 * verifier remembers — packages/core/src/waict/{tiles,merkle}.ts (SPEC §9 item 4, §10b).
 */
import { describe, expect, it } from 'vitest';
import {
  bundlesFor,
  encodeEntryBundle,
  entriesFromBundles,
  entryBundlePath,
  entryText,
  frontierLength,
  frontierOf,
  frontierPush,
  frontierRoot,
  leafHash,
  parseEntryBundle,
  rootHash,
  tileIndexPath,
  toBase64,
  utf8ToBytes,
} from '@fadelink/core/waict';

const leafBytes = (n: number) => utf8ToBytes(`entry ${n}`);

describe('tile paths (C2SP tlog-tiles layout)', () => {
  it('writes the index in 3-digit groups, all but the last prefixed x', () => {
    expect(tileIndexPath(0)).toBe('000');
    expect(tileIndexPath(7)).toBe('007');
    expect(tileIndexPath(999)).toBe('999');
    expect(tileIndexPath(1000)).toBe('x001/000');
    expect(tileIndexPath(1234067)).toBe('x001/x234/067'); // the spec's own example
    expect(() => tileIndexPath(-1)).toThrow();
    expect(() => tileIndexPath(1.5)).toThrow();
  });

  it('names full and partial entry bundles', () => {
    expect(entryBundlePath(0)).toBe('tile/entries/000');
    expect(entryBundlePath(1000, 5)).toBe('tile/entries/x001/000.p/5');
    for (const bad of [0, 256, 1.5, -1]) expect(() => entryBundlePath(0, bad), String(bad)).toThrow();
  });

  it('asks for exactly the bundles that hold [from, size)', () => {
    expect(bundlesFor(0, 0)).toEqual([]);
    expect(bundlesFor(5, 5)).toEqual([]);
    expect(bundlesFor(256, 256)).toEqual([]);
    expect(bundlesFor(0, 3).map((b) => b.path)).toEqual(['tile/entries/000.p/3']);
    expect(bundlesFor(0, 256).map((b) => b.path)).toEqual(['tile/entries/000']);
    expect(bundlesFor(255, 257).map((b) => b.path)).toEqual(['tile/entries/000', 'tile/entries/001.p/1']);
    expect(bundlesFor(300, 600).map((b) => b.path)).toEqual(['tile/entries/001', 'tile/entries/002.p/88']);
    expect(() => bundlesFor(3, 2)).toThrow();
  });
});

describe('entry bundles', () => {
  it('round-trips: big-endian uint16 length, then the bytes', () => {
    const entries = [utf8ToBytes('a'), new Uint8Array(0), new Uint8Array(300).fill(7)];
    const b = encodeEntryBundle(entries);
    expect(Array.from(b.slice(0, 3))).toEqual([0, 1, 97]);
    expect(Array.from(b.slice(5, 7))).toEqual([1, 44]); // 300 = 0x012c
    expect(parseEntryBundle(b, 3)).toEqual(entries);
  });

  it('refuses a wrong count, a truncated entry and trailing bytes', () => {
    const b = encodeEntryBundle([leafBytes(1), leafBytes(2)]);
    expect(() => parseEntryBundle(b, 3)).toThrow(/then it ends/);
    expect(() => parseEntryBundle(b, 1)).toThrow(/after its 1 entries/);
    expect(() => parseEntryBundle(b.slice(0, b.length - 1), 2)).toThrow(/past the end/);
    expect(() => parseEntryBundle(new Uint8Array([...b, 0]), 2)).toThrow(/after its 2/);
  });

  it('will not bundle an entry over 65,535 bytes, or more than 256 entries', () => {
    expect(() => encodeEntryBundle([new Uint8Array(65536)])).toThrow(/does not fit/);
    expect(() => encodeEntryBundle(Array.from({ length: 257 }, (_, i) => leafBytes(i)))).toThrow();
    expect(() => encodeEntryBundle([])).toThrow();
  });

  it('slices exactly the entries after `from` out of the bundles', () => {
    const all = Array.from({ length: 600 }, (_, i) => leafBytes(i));
    const bundleOf = (from: number, size: number) =>
      bundlesFor(from, size).map((r) => encodeEntryBundle(all.slice(r.index * 256, r.index * 256 + (r.width ?? 256))));
    for (const [from, size] of [[0, 1], [3, 9], [255, 257], [256, 600], [10, 600], [599, 600]] as const) {
      expect(entriesFromBundles(from, size, bundleOf(from, size)), `${from}..${size}`).toEqual(all.slice(from, size));
    }
    expect(() => entriesFromBundles(0, 300, bundleOf(0, 256))).toThrow(/expected 2/);
  });

  it('reads an entry as text only if it is canonical UTF-8 (a BOM or a bad byte is not stripped or replaced)', () => {
    expect(entryText(utf8ToBytes('{"v":1}'))).toBe('{"v":1}');
    expect(() => entryText(new Uint8Array([0xff]))).toThrow();
    expect(entryText(new Uint8Array([0xef, 0xbb, 0xbf, 0x41]))).toBe('﻿A'); // kept, so the leaf will not parse
  });
});

describe('the Merkle frontier', () => {
  it('gives the RFC 6962 root for every size up to 600', () => {
    const hashes = Array.from({ length: 600 }, (_, i) => leafHash(leafBytes(i)));
    const f: Uint8Array[] = [];
    for (let n = 0; n <= 600; n++) {
      expect(f.length, `size ${n}`).toBe(frontierLength(n));
      expect(toBase64(frontierRoot(f)), `size ${n}`).toBe(toBase64(rootHash(hashes.slice(0, n))));
      if (n < 600) frontierPush(f, n, hashes[n]!);
    }
    expect(frontierOf(hashes).map(toBase64)).toEqual(f.map(toBase64));
  });

  it('extends a remembered tree with only the new leaves', () => {
    const hashes = Array.from({ length: 1000 }, (_, i) => leafHash(leafBytes(i)));
    const f = frontierOf(hashes.slice(0, 333));
    hashes.slice(333).forEach((h, k) => frontierPush(f, 333 + k, h));
    expect(toBase64(frontierRoot(f))).toBe(toBase64(rootHash(hashes)));
  });
});
