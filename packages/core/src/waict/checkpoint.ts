/**
 * C2SP checkpoints (https://c2sp.org/tlog-checkpoint): the signed statement of a
 * log's size and root (v5.28).
 *
 *   <origin>\n<tree size, decimal>\n<root hash, base64>\n[<extension line>\n]*
 */
import { fromBase64, toBase64 } from './encoding';
import { HASH_BYTES } from './merkle';

export interface Checkpoint {
  origin: string;
  size: number;
  root: Uint8Array;
  extensions: string[];
}

export function formatCheckpoint(c: Pick<Checkpoint, 'origin' | 'size' | 'root'> & { extensions?: string[] }): string {
  if (!c.origin || /\n/.test(c.origin)) throw new Error('checkpoint: bad origin');
  if (!Number.isSafeInteger(c.size) || c.size < 0) throw new Error('checkpoint: bad size');
  if (c.root.length !== HASH_BYTES) throw new Error('checkpoint: bad root');
  return `${c.origin}\n${c.size}\n${toBase64(c.root)}\n${(c.extensions ?? []).map((e) => `${e}\n`).join('')}`;
}

/** Parse a checkpoint's text (the note text, without signatures). Throws if malformed. */
export function parseCheckpoint(text: string): Checkpoint {
  if (!text.endsWith('\n')) throw new Error('checkpoint: must end in a newline');
  const lines = text.slice(0, -1).split('\n');
  if (lines.length < 3) throw new Error('checkpoint: want origin, size and root');
  const [origin, size, root, ...extensions] = lines as [string, string, string, ...string[]];
  if (!origin || !/^(0|[1-9][0-9]{0,15})$/.test(size)) throw new Error('checkpoint: bad origin or size');
  const n = Number(size);
  if (!Number.isSafeInteger(n)) throw new Error('checkpoint: size too large');
  const r = fromBase64(root);
  if (r.length !== HASH_BYTES) throw new Error('checkpoint: root is not a SHA-256 hash');
  if (extensions.some((e) => e === '')) throw new Error('checkpoint: empty extension line');
  return { origin, size: n, root: r, extensions };
}
