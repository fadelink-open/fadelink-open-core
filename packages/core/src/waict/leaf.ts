/**
 * What the release log holds (v5.28): one leaf per release — or per revocation —
 * as canonical JSON. A leaf commits to the SHA-256 of the manifest's JSON, not to
 * the manifest response (whose body also carries the proof, which is made after).
 */
import { canonicalJson } from '../workspace/canonical';
import { utf8ToBytes } from './encoding';
import { leafHash } from './merkle';

export interface ReleaseLeaf {
  v: 1;
  kind: 'release' | 'revoke';
  /** The site it is for ("https://…"), or "generic" for the vendor's image that any install may run. */
  origin: string;
  release: string;
  buildId: string;
  commit: string;
  /** hashB64u of the manifest JSON. */
  manifest: string;
  /** Unix seconds, as the log appended it. */
  time: number;
}

export function serializeLeaf(l: ReleaseLeaf): string {
  return canonicalJson(l);
}

/**
 * SPEC §8: a valid leaf is at most this many bytes of UTF-8, the most an entry bundle can
 * carry, so the whole-log and bundle paths agree. Checked before JSON.parse (red team:
 * 16 MiB of nested brackets took 5.8 s to reject). A UTF-16 length over the limit means a
 * UTF-8 length over it too, so the cheap test runs first.
 */
export const MAX_LEAF_BYTES = 65_535;

export function parseLeaf(text: string): ReleaseLeaf {
  if (typeof text !== 'string' || text.length > MAX_LEAF_BYTES || utf8ToBytes(text).length > MAX_LEAF_BYTES) {
    throw new Error('leaf: malformed or not canonical');
  }
  const l = JSON.parse(text) as ReleaseLeaf;
  const str = (x: unknown, max = 200) => typeof x === 'string' && x.length > 0 && x.length <= max;
  if (
    !l ||
    l.v !== 1 ||
    (l.kind !== 'release' && l.kind !== 'revoke') ||
    !str(l.origin) ||
    !str(l.release, 64) ||
    !str(l.buildId, 64) ||
    !/^[0-9a-f]{40}$/.test(l.commit) ||
    !/^[A-Za-z0-9_-]{43}$/.test(l.manifest) ||
    !Number.isSafeInteger(l.time) ||
    serializeLeaf(l) !== text
  ) {
    throw new Error('leaf: malformed or not canonical');
  }
  return l;
}

export function leafHashOf(text: string): Uint8Array {
  return leafHash(utf8ToBytes(text));
}
