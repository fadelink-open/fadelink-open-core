/**
 * Whether to trust the code a site is serving — the one decision the Verify
 * extension and any release-verification tool make the same way.
 *
 * Accepted only if ALL hold:
 *   1. the checkpoint is signed by a log key we trust, and names that log;
 *   2. at least `minWitnesses` witnesses we trust cosigned it, recently
 *      (`maxCosignatureAgeSeconds`; not from the future) — a log that showed
 *      different trees to different people would need them to collude;
 *   3. the entries we were given ARE that tree (same size, same root);
 *   4. that tree extends the last one this client accepted — never smaller
 *      (`rolled_back`), never a different past (`forked`);
 *   5. the manifest parses, and a release leaf for this site (or the vendor's
 *      generic image) commits to exactly its bytes;
 *   6. no later leaf revoked that release;
 *   7. it is the newest release for this site, or the one before it — so a
 *      rolling deploy, two releases serving one origin, passes, and an old release
 *      with a known flaw cannot be served back to someone indefinitely.
 */
import { parseCheckpoint } from './checkpoint';
import { verifiedCosignatures } from './cosignature';
import { distinctWitnessCount, witnessPolicyProblem } from './witnessCount';
import { bytesEqual, fromBase64, toBase64, utf8ToBytes } from './encoding';
import { leafHashOf, parseLeaf, type ReleaseLeaf } from './leaf';
import { hashB64u, parseManifest, type WaictManifest } from './manifest';
import { rootHash } from './merkle';
import { ALG_COSIGNATURE_V1, ALG_COSIGNATURE_HYBRID, ALG_HYBRID_ED25519_MLDSA65, parseNote, verifiedSigners, type VerifierKey } from './note';

export interface Trust {
  /** The site, e.g. "https://fadelink.example". */
  origin: string;
  logs: VerifierKey[];
  witnesses: VerifierKey[];
  minWitnesses: number;
  maxCosignatureAgeSeconds: number;
}

export interface Evidence {
  /** The manifest JSON (the first line of the manifest response). */
  manifest: string;
  /** The latest checkpoint, signed and cosigned. */
  checkpoint: string;
  /** Every leaf of the log, in order. */
  entries: string[];
}

/** What a client remembers of the last tree it accepted. */
export interface LogState {
  size: number;
  /** base64 root hash. */
  root: string;
}

export type Refusal =
  | 'bad_policy'
  | 'bad_checkpoint'
  | 'log_signature'
  | 'witness'
  | 'log_mismatch'
  | 'rolled_back'
  | 'forked'
  | 'bad_manifest'
  | 'not_logged'
  | 'revoked'
  | 'outdated';

export type Decision =
  | { ok: true; manifest: WaictManifest; leaf: ReleaseLeaf; leafIndex: number; witnesses: string[]; state: LogState }
  | { ok: false; reason: Refusal; detail: string };

export const KEEP_RELEASES = 2;
const FUTURE_SLACK_SECONDS = 600;

const refuse = (reason: Refusal, detail: string): Decision => ({ ok: false, reason, detail });

export function evaluate(trust: Trust, ev: Evidence, last: LogState | null, nowSeconds: number): Decision {
  // 0. A policy that would fail open is refused, not evaluated (e.g. minWitnesses 0 or NaN).
  const problem = witnessPolicyProblem({ minWitnesses: trust.minWitnesses, maxCosignatureAgeSeconds: trust.maxCosignatureAgeSeconds, now: nowSeconds });
  if (problem) return refuse('bad_policy', problem);
  // 1. The log's own signature.
  let text: string;
  let size: number;
  let root: Uint8Array;
  let origin: string;
  try {
    text = parseNote(ev.checkpoint).text;
    ({ size, root, origin } = parseCheckpoint(text));
  } catch (e) {
    return refuse('bad_checkpoint', (e as Error).message);
  }
  const signers = verifiedSigners(ev.checkpoint, trust.logs);
  // No downgrade on a mixed trust list: if ANY trusted key for this origin is the
  // post-quantum composite, a bare Ed25519 signature must NOT satisfy it — only the
  // composite does. Otherwise a migration that lists both key types reopens the
  // classical-forge-then-strip path the composite exists to close.
  const requireComposite = trust.logs.some((k) => k.name === origin && k.alg === ALG_HYBRID_ED25519_MLDSA65);
  const signed = signers.some((s) => s.name === origin && (!requireComposite || s.alg === ALG_HYBRID_ED25519_MLDSA65));
  if (!signed) {
    return refuse(
      'log_signature',
      requireComposite
        ? `no post-quantum (composite) log signature for ${origin}`
        : `no trusted log key signed the checkpoint for ${origin}`,
    );
  }

  // 2. Witnesses, recent — with no-downgrade and distinct-witness counting.
  // No-downgrade: if a witness NAME is enrolled as the post-quantum composite (0xc4), its
  // classical 0x04 entries are dropped, so a line stripped to its Ed25519 half cannot
  // satisfy it — the same rule as the log key above, applied to witnesses.
  const hybridWitnessNames = new Set(
    trust.witnesses.filter((w) => w.alg === ALG_COSIGNATURE_HYBRID).map((w) => w.name),
  );
  const effectiveWitnesses = trust.witnesses.filter(
    (w) => !(w.alg === ALG_COSIGNATURE_V1 && hybridWitnessNames.has(w.name)),
  );
  const fresh = verifiedCosignatures(ev.checkpoint, effectiveWitnesses).filter(
    (c) => nowSeconds - c.timestamp <= trust.maxCosignatureAgeSeconds && c.timestamp <= nowSeconds + FUTURE_SLACK_SECONDS,
  );
  // Distinct witnesses = connected components of the name↔key graph (one key under two
  // names, one name under two keys, or a chain of both, is one entity). Order-independent.
  const witnessCount = distinctWitnessCount(fresh.map((c) => ({ name: c.witness, keyB64: c.keyB64 })));
  if (witnessCount < trust.minWitnesses) {
    return refuse('witness', `${witnessCount} distinct recent cosignature(s) from trusted witnesses; ${trust.minWitnesses} needed`);
  }
  const counted = fresh;

  // 3. The entries are that tree.
  if (ev.entries.length !== size) return refuse('log_mismatch', `checkpoint size ${size}, ${ev.entries.length} entries`);
  const hashes = ev.entries.map(leafHashOf);
  if (!bytesEqual(rootHash(hashes), root)) return refuse('log_mismatch', 'the entries do not hash to the checkpoint root');

  // 4. Append-only, as far as this client has seen.
  if (last) {
    if (size < last.size) return refuse('rolled_back', `the log is at ${size}; this client already saw ${last.size}`);
    let lastRoot: Uint8Array;
    try {
      lastRoot = fromBase64(last.root);
    } catch {
      return refuse('forked', 'the remembered root is unreadable');
    }
    if (!bytesEqual(rootHash(hashes.slice(0, last.size)), lastRoot)) return refuse('forked', `the first ${last.size} entries are not the ones this client saw`);
  }

  // 5. The manifest, and the leaf that commits to it.
  let manifest: WaictManifest;
  try {
    manifest = parseManifest(ev.manifest);
  } catch (e) {
    return refuse('bad_manifest', (e as Error).message);
  }
  const want = hashB64u(utf8ToBytes(ev.manifest));
  const leaves: ReleaseLeaf[] = [];
  for (const e of ev.entries) {
    try {
      leaves.push(parseLeaf(e));
    } catch (err) {
      return refuse('log_mismatch', `an entry is malformed: ${(err as Error).message}`);
    }
  }
  const forSite = (l: ReleaseLeaf) => l.origin === trust.origin || l.origin === 'generic';
  const index = leaves.findIndex((l) => l.kind === 'release' && forSite(l) && l.manifest === want);
  if (index < 0) return refuse('not_logged', 'no release for this site commits to the manifest it serves');
  const leaf = leaves[index]!;

  // 6. Revoked?
  if (leaves.some((l, i) => i > index && l.kind === 'revoke' && forSite(l) && l.manifest === want)) {
    return refuse('revoked', `release ${leaf.release} was revoked`);
  }

  // 7. Recent enough.
  const revoked = new Set(leaves.filter((l) => l.kind === 'revoke' && forSite(l)).map((l) => l.manifest));
  const current = leaves.map((l, i) => ({ l, i })).filter(({ l }) => l.kind === 'release' && forSite(l) && !revoked.has(l.manifest));
  const newest = current.slice(-KEEP_RELEASES).map(({ i }) => i);
  if (!newest.includes(index)) return refuse('outdated', `release ${leaf.release} is older than the newest ${KEEP_RELEASES} for this site`);

  return {
    ok: true,
    manifest,
    leaf,
    leafIndex: index,
    witnesses: [...new Set(counted.map((c) => c.witness))],
    state: { size, root: toBase64(root) },
  };
}
