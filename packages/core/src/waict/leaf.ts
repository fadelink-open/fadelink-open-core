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
 * No canonical leaf is this long: every string field is bounded and an escaped character
 * is at most six. Checked before JSON.parse, so a 32 MiB entry costs nothing (red team:
 * 16 MiB of nested brackets took 5.8 s to reject). It changes no decision.
 */
export const MAX_LEAF_CHARS = 4096;

export function parseLeaf(text: string): ReleaseLeaf {
  if (typeof text !== 'string' || text.length > MAX_LEAF_CHARS) throw new Error('leaf: malformed or not canonical');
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
