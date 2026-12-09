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
 *      with a known flaw cannot be served back to someone indefinitely;
 *   8. it is not a WITHDRAWAL (WAICT's tombstone, `emergency_opt_out`). A withdrawal that
 *      passed 1–7 and is the site's own NEWEST release is refused as `withdrawn`: the site
 *      has publicly stopped offering releases, and the page still does not run. Turning
 *      checking off for the site is the user's act, never the verifier's. One that is not
 *      the newest is refused as `outdated`, so an old withdrawal replayed after the site
 *      came back cannot even produce the `withdrawn` message.
 */
import { parseCheckpoint } from './checkpoint';
import { countableCosignatures, verifiedCosignatures } from './cosignature';
import { distinctWitnessCount, witnessPolicyProblem } from './witnessCount';
import { bytesEqual, fromBase64, toBase64, utf8ToBytes } from './encoding';
import { leafHashOf, parseLeaf, type ReleaseLeaf } from './leaf';
import { hashB64u, listsCode, parseManifest, type WaictManifest } from './manifest';
import { frontierLength, frontierOf, frontierPush, frontierRoot, leafHash, rootHash } from './merkle';
import { entriesFromBundles, entryText } from './tiles';
import { ALG_HYBRID_ED25519_MLDSA65, parseNote, verifiedSigners, type VerifierKey } from './note';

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

/**
 * What a client remembers to check the NEXT tree incrementally (SPEC §10b): the tree's
 * frontier, and every leaf for its site. With it, a returning client reads only the
 * entries appended since (`evaluateIncremental`), and still decides exactly as §10 does.
 */
export interface LogView extends LogState {
  /** The site whose leaves `siteLeaves` holds. */
  origin: string;
  /** base64 roots of the tree's perfect subtrees, largest first (merkle.ts `frontierOf`). */
  frontier: string[];
  /** Every leaf for `origin` or "generic", with its index in the log, in log order. */
  siteLeaves: { i: number; leaf: string }[];
}

/** The evidence for an incremental check: the new entries come as entry bundles (tiles.ts). */
export interface IncrementalEvidence {
  manifest: string;
  checkpoint: string;
  /** The bundles `bundlesFor(view.size, <checkpoint size>)` names, in that order; none if the log has not grown. */
  bundles: Uint8Array[];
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
  | 'outdated'
  | 'withdrawn';

export type Decision =
  | { ok: true; manifest: WaictManifest; leaf: ReleaseLeaf; leafIndex: number; witnesses: string[]; state: LogState }
  | { ok: false; reason: Refusal; detail: string };

export const KEEP_RELEASES = 2;
const FUTURE_SLACK_SECONDS = 600;

const refuse = (reason: Refusal, detail: string): Extract<Decision, { ok: false }> => ({ ok: false, reason, detail });

type Accepted = Extract<Decision, { ok: true }>;
/** A decision that, when it accepts, also carries the view to remember for next time. */
export type ViewDecision = (Accepted & { view: LogView }) | Extract<Decision, { ok: false }>;

/** A checkpoint that passed steps 0–2. */
export type CheckedCheckpoint = { ok: true; size: number; root: Uint8Array; witnesses: string[] } | Extract<Decision, { ok: false }>;

/**
 * Steps 0–2: the policy, the log's signature, the witnesses. Needs no entries, so a client
 * learns the size it must read up to before fetching any of them.
 */
export function checkCheckpoint(trust: Trust, checkpoint: string, nowSeconds: number): CheckedCheckpoint {
  // 0. A policy that would fail open is refused, not evaluated (e.g. minWitnesses 0 or NaN).
  const problem = witnessPolicyProblem({ minWitnesses: trust.minWitnesses, maxCosignatureAgeSeconds: trust.maxCosignatureAgeSeconds, now: nowSeconds });
  if (problem) return refuse('bad_policy', problem);
  // 1. The log's own signature.
  let text: string;
  let size: number;
  let root: Uint8Array;
  let origin: string;
  try {
    text = parseNote(checkpoint).text;
    ({ size, root, origin } = parseCheckpoint(text));
  } catch (e) {
    return refuse('bad_checkpoint', (e as Error).message);
  }
  const signers = verifiedSigners(checkpoint, trust.logs);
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

  // 2. Witnesses, recent — with the pairing rule (no downgrade) and distinct counting.
  // A witness NAME enrolled with an ML-DSA-44 (0x06) key counts only if its 0x06 line
  // verified, and its 0x04 line too when it also has an Ed25519 key enrolled: stripping
  // either line removes the witness — the same rule as the log key above.
  const fresh = verifiedCosignatures(
    checkpoint,
    trust.witnesses,
    (t) => nowSeconds - t <= trust.maxCosignatureAgeSeconds && t <= nowSeconds + FUTURE_SLACK_SECONDS,
  );
  const counted = countableCosignatures(fresh, trust.witnesses);
  // Distinct witnesses = connected components of the name↔key graph (one key under two
  // names, one name under two keys, or a chain of both, is one entity). Order-independent.
  const witnessCount = distinctWitnessCount(counted.map((c) => ({ name: c.witness, keyB64: c.keyB64 })));
  if (witnessCount < trust.minWitnesses) {
    return refuse('witness', `${witnessCount} distinct recent cosignature(s) from trusted witnesses; ${trust.minWitnesses} needed`);
  }
  return { ok: true, size, root, witnesses: [...new Set(counted.map((c) => c.witness))] };
}

/** A site's leaves, parsed, with their log indexes. */
type SiteLeaf = { i: number; text: string; leaf: ReleaseLeaf };

/** Parse each entry; keep this site's (and "generic") leaves; note the FIRST entry that does not parse. */
function collect(origin: string, texts: Iterable<string | Error>, firstIndex: number): { site: SiteLeaf[]; malformed: string | null } {
  const site: SiteLeaf[] = [];
  let malformed: string | null = null;
  let i = firstIndex;
  for (const t of texts) {
    try {
      if (t instanceof Error) throw t;
      const leaf = parseLeaf(t);
      if (leaf.origin === origin || leaf.origin === 'generic') site.push({ i, text: t, leaf });
    } catch (err) {
      malformed ??= (err as Error).message;
    }
    i++;
  }
  return { site, malformed };
}

/**
 * Steps 5–7, over EVERY leaf for this site (or "generic") in the log, in order — all the
 * leaves they look at. `malformed`: the first entry anywhere in the log that did not parse.
 */
function decide(cp: Extract<CheckedCheckpoint, { ok: true }>, manifestText: string, leaves: readonly SiteLeaf[], malformed: string | null): Accepted | Extract<Decision, { ok: false }> {
  // 4 (end). Every entry is a valid leaf: the log is malformed before any manifest is judged.
  if (malformed !== null) return refuse('log_mismatch', `an entry is malformed: ${malformed}`);
  // 5. The manifest, and the FIRST leaf that commits to it. First, so that a manifest once
  // revoked stays revoked: logging it again cannot revive it (step 6 looks after the first).
  let manifest: WaictManifest;
  try {
    manifest = parseManifest(manifestText);
  } catch (e) {
    return refuse('bad_manifest', (e as Error).message);
  }
  const want = hashB64u(utf8ToBytes(manifestText));
  const found = leaves.find(({ leaf: l }) => l.kind === 'release' && l.manifest === want);
  if (!found) return refuse('not_logged', 'no release for this site commits to the manifest it serves');
  const { i: index, leaf } = found;

  // 6. Revoked?
  if (leaves.some(({ i, leaf: l }) => i > index && l.kind === 'revoke' && l.manifest === want)) {
    return refuse('revoked', `release ${leaf.release} was revoked`);
  }

  // 7. Recent enough: among the releases whose manifest no revoke leaf names (anywhere in the log).
  const revoked = new Set(leaves.filter(({ leaf: l }) => l.kind === 'revoke').map(({ leaf: l }) => l.manifest));
  const current = leaves.filter(({ leaf: l }) => l.kind === 'release' && !revoked.has(l.manifest));
  const newest = current.slice(-KEEP_RELEASES).map(({ i }) => i);
  if (!newest.includes(index)) return refuse('outdated', `release ${leaf.release} is older than the newest ${KEEP_RELEASES} for this site`);

  // 8. A withdrawal — only now, after 1–7 have all passed — and still never a page that runs.
  if (manifest.emergency_opt_out === true) {
    if (leaf.origin === 'generic') return refuse('bad_manifest', 'a withdrawal must be logged for this site, not as a generic release');
    if (listsCode(manifest)) return refuse('bad_manifest', 'a withdrawal lists code');
    if (current[current.length - 1]!.i !== index) {
      return refuse('outdated', `release ${leaf.release} is a withdrawal, and the site has logged a newer release since (log entry ${current[current.length - 1]!.i})`);
    }
    return refuse('withdrawn', `the site publicly withdrew from verification: log entry ${index} (${leaf.release}), in a tree of ${cp.size} cosigned by ${cp.witnesses.join(', ')}`);
  }

  return { ok: true, manifest, leaf, leafIndex: index, witnesses: cp.witnesses, state: { size: cp.size, root: toBase64(cp.root) } };
}

/** The whole log: SPEC §10 as written. Also returns the view to remember when it accepts. */
export function evaluateFull(trust: Trust, ev: Evidence, last: LogState | null, nowSeconds: number): ViewDecision {
  return wholeLog(trust, ev, last, nowSeconds, true) as ViewDecision;
}

/** SPEC §10: the whole log, every check (no view is built). */
export function evaluate(trust: Trust, ev: Evidence, last: LogState | null, nowSeconds: number): Decision {
  return wholeLog(trust, ev, last, nowSeconds, false);
}

function wholeLog(trust: Trust, ev: Evidence, last: LogState | null, nowSeconds: number, withView: boolean): Decision | ViewDecision {
  const cp = checkCheckpoint(trust, ev.checkpoint, nowSeconds);
  if (!cp.ok) return cp;
  const { size, root } = cp;

  // 3. The entries are that tree. They come from the server: anything but a list of
  // strings is a wrong list, not an error to throw (red team, differential fuzzing).
  if (!Array.isArray(ev.entries) || !ev.entries.every((e) => typeof e === 'string')) {
    return refuse('log_mismatch', 'the entries are not a list of strings');
  }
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

  // 5–7.
  const { site, malformed } = collect(trust.origin, ev.entries, 0);
  const d = decide(cp, ev.manifest, site, malformed);
  if (!d.ok || !withView) return d;
  return { ...d, view: viewOf(trust.origin, size, root, frontierOf(hashes), site) };
}

function viewOf(origin: string, size: number, root: Uint8Array, frontier: readonly Uint8Array[], site: readonly SiteLeaf[]): LogView {
  return { size, root: toBase64(root), origin, frontier: frontier.map(toBase64), siteLeaves: site.map(({ i, text }) => ({ i, leaf: text })) };
}

/** Why a remembered view cannot be used for `origin` (null if it can): wrong shape, another site, or a frontier that is not its root. */
export function viewProblem(view: unknown, origin: string): string | null {
  const v = view as Partial<LogView> | null;
  if (!v || typeof v !== 'object') return 'no view';
  if (!Number.isSafeInteger(v.size) || v.size! < 0 || typeof v.root !== 'string') return 'no tree';
  if (v.origin !== origin) return 'it is for another site';
  if (!Array.isArray(v.frontier) || v.frontier.length !== frontierLength(v.size!)) return 'no frontier for its size';
  if (!Array.isArray(v.siteLeaves)) return 'no site leaves';
  try {
    const frontier = v.frontier.map((h) => fromBase64(h));
    if (frontier.some((h) => h.length !== 32)) return 'a frontier hash is not 32 bytes';
    if (!bytesEqual(frontierRoot(frontier), fromBase64(v.root))) return 'its frontier does not give its root';
    let prev = -1;
    for (const e of v.siteLeaves) {
      if (!e || !Number.isSafeInteger(e.i) || e.i <= prev || e.i >= v.size! || typeof e.leaf !== 'string') return 'its site leaves are out of order';
      const l = parseLeaf(e.leaf);
      if (l.origin !== origin && l.origin !== 'generic') return 'it holds another site’s leaf';
      prev = e.i;
    }
  } catch (err) {
    return `unreadable: ${(err as Error).message}`;
  }
  return null;
}

/**
 * SPEC §10b: the same decision as `evaluateFull`, from the view remembered last time and
 * ONLY the entries appended since. Steps 0–2 and 5–7 are the same code; steps 3–4 become
 * "the remembered frontier plus the new entries give the signed root" — which proves the
 * new tree extends the remembered one. A fork to a LARGER tree is then refused as
 * `log_mismatch` (it cannot be told apart from wrong entries without the whole log).
 */
export function evaluateIncremental(trust: Trust, ev: IncrementalEvidence, view: LogView, nowSeconds: number): ViewDecision {
  const cp = checkCheckpoint(trust, ev.checkpoint, nowSeconds);
  if (!cp.ok) return cp;
  const problem = viewProblem(view, trust.origin);
  if (problem) return refuse('forked', `the remembered log state is unusable: ${problem}`);

  // 3–4, from the frontier.
  if (cp.size < view.size) return refuse('rolled_back', `the log is at ${cp.size}; this client already saw ${view.size}`);
  let entries: Uint8Array[];
  try {
    entries = entriesFromBundles(view.size, cp.size, ev.bundles);
  } catch (err) {
    return refuse('log_mismatch', `a log entry bundle is malformed: ${(err as Error).message}`);
  }
  const frontier = view.frontier.map((h) => fromBase64(h));
  entries.forEach((e, k) => frontierPush(frontier, view.size + k, leafHash(e)));
  if (!bytesEqual(frontierRoot(frontier), cp.root)) {
    return cp.size === view.size
      ? refuse('forked', `two different trees of size ${cp.size}`)
      : refuse('log_mismatch', 'the new entries, appended to the tree this client remembers, do not give the checkpoint root (wrong entries, or a log that does not extend it)');
  }

  // 5–7, over the remembered site leaves and the new ones.
  const texts = entries.map((e) => {
    try {
      return entryText(e);
    } catch (err) {
      return err as Error;
    }
  });
  const fresh = collect(trust.origin, texts, view.size);
  const site: SiteLeaf[] = [...view.siteLeaves.map(({ i, leaf }) => ({ i, text: leaf, leaf: parseLeaf(leaf) })), ...fresh.site];
  const d = decide(cp, ev.manifest, site, fresh.malformed);
  if (!d.ok) return d;
  return { ...d, view: viewOf(trust.origin, cp.size, cp.root, frontier, site) };
}
