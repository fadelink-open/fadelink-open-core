/**
 * What the Tamper Lab shows for one served bundle: the REAL verifier's decision
 * (`evaluate`, SPEC §10), then the extension's document and file checks (§10a and the
 * per-file hash rule), plus display-only detail (which signature half failed, how old each
 * cosignature is). Shared by the page and by `tests/tamperLab.test.ts`.
 */
import {
  documentVerdict,
  evaluate,
  hashB64u,
  hybridSignatureHalves,
  parseNote,
  parseRoleKey,
  utf8ToBytes,
  verifiedCosignatures,
  type LogState,
  type Refusal,
  type Trust,
} from '../../packages/core/src/waict/index';
import type { LabData, LabOutcome, Served } from './scenarios';

/** The route a page takes, in the verifier's order. */
export const STATIONS = [
  { id: 'signature', label: 'Signed by the log' },
  { id: 'witness', label: 'Cosigned by a witness' },
  { id: 'memory', label: 'Same history as before' },
  { id: 'logged', label: 'Release is in the log' },
  { id: 'current', label: 'Latest, not revoked' },
  { id: 'files', label: 'Every file matches' },
] as const;
export type StationId = (typeof STATIONS)[number]['id'];

const STATION_OF: Record<Refusal, StationId> = {
  bad_policy: 'signature',
  bad_checkpoint: 'signature',
  log_signature: 'signature',
  witness: 'witness',
  log_mismatch: 'memory',
  rolled_back: 'memory',
  forked: 'memory',
  bad_manifest: 'logged',
  not_logged: 'logged',
  revoked: 'current',
  outdated: 'current',
  withdrawn: 'current',
};

export interface LabResult {
  outcome: LabOutcome | 'missing_from_manifest';
  /** Where it stopped; null when it runs. */
  station: StationId | null;
  detail: string;
  /** Each half of the log's hybrid signature, if the checkpoint carries one from the trusted key. */
  halves: { ed25519: boolean; mlDsa65: boolean } | null;
  cosignatures: { witness: string; alg: string; ageSeconds: number }[];
  release: string | null;
  logSize: number | null;
}

export function trustOf(data: LabData): Trust {
  return {
    origin: data.origin,
    logs: [parseRoleKey(data.logKey, 'log')],
    witnesses: data.witnessKeys.map((k) => parseRoleKey(k, 'witness')),
    minWitnesses: data.minWitnesses,
    maxCosignatureAgeSeconds: data.maxCosignatureAgeSeconds,
  };
}

export function judge(data: LabData, served: Served, last: LogState | null, clock: number): LabResult {
  const trust = trustOf(data);
  let halves: LabResult['halves'] = null;
  let cosignatures: LabResult['cosignatures'] = [];
  try {
    const { text, signatures } = parseNote(served.checkpoint);
    const key = trust.logs[0]!;
    const line = signatures.find((s) => s.keyHash.every((b, i) => b === key.keyHash[i]));
    if (line) halves = hybridSignatureHalves(key.pub, utf8ToBytes(text), line.body);
    cosignatures = verifiedCosignatures(served.checkpoint, trust.witnesses).map((c) => ({
      witness: c.witness,
      alg: c.alg === 0x06 ? 'ML-DSA-44' : 'Ed25519',
      ageSeconds: clock - c.timestamp,
    }));
  } catch {
    /* an unparseable note: evaluate() names the problem */
  }
  const base = { halves, cosignatures };
  const d = evaluate(trust, { manifest: served.manifest, checkpoint: served.checkpoint, entries: served.entries }, last, clock);
  if (!d.ok) return { ...base, outcome: d.reason, station: STATION_OF[d.reason], detail: d.detail, release: null, logSize: null };
  const accepted = { ...base, release: d.leaf.release, logSize: d.state.size };
  const doc = documentVerdict(utf8ToBytes(served.indexHtml), '/', d.manifest);
  if (!doc.ok) return { ...accepted, outcome: doc.reason, station: 'files', detail: 'the page (/) is not the bytes the logged release lists' };
  const listed = d.manifest.url_hashes['/app.js'];
  if (listed !== hashB64u(utf8ToBytes(served.appJs))) {
    return { ...accepted, outcome: 'modified_file', station: 'files', detail: '/app.js is not the bytes the logged release lists' };
  }
  return { ...accepted, outcome: 'runs', station: null, detail: `release ${d.leaf.release}, entry ${d.leafIndex} of a ${d.state.size}-entry log, ${d.witnesses.length} witness${d.witnesses.length === 1 ? '' : 'es'}` };
}
