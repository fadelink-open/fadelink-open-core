/**
 * The settings page's "Add a site" form, turned into an enrolment. Pure (no browser API),
 * so tests/verifyEngine.test.ts checks it; the engine then checks the result again
 * (`enrol`), including that the keys can ever meet the number of cosignatures asked for.
 */
import type { SiteProfile } from './engine';

export interface EnrolForm {
  origin: string;
  /** One key per line. */
  logKeys: string;
  witnessKeys: string;
  logPath: string;
  /** "Cosignatures required": the page offers 2; 1 is a choice the person makes. */
  minWitnesses: string;
}

/** What an empty field means: 2, never fewer by default (SPEC §10: one witness can collude with the log). */
export const DEFAULT_MIN_WITNESSES = 2;

const lines = (v: string) =>
  v
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);

export function profileFromForm(f: EnrolForm, builtIn: { logKeys: readonly string[]; witnessKeys: readonly string[] }): SiteProfile {
  const logKeys = lines(f.logKeys).length ? lines(f.logKeys) : [...builtIn.logKeys];
  const witnessKeys = lines(f.witnessKeys).length ? lines(f.witnessKeys) : [...builtIn.witnessKeys];
  const raw = f.minWitnesses.trim();
  const minWitnesses = raw === '' ? DEFAULT_MIN_WITNESSES : Number(raw);
  if (!/^\d*$/.test(raw) || !Number.isSafeInteger(minWitnesses) || minWitnesses < 1)
    throw new Error(`Cosignatures required must be a whole number, 1 or more (got "${raw}")`);
  const logPath = f.logPath.trim();
  return { origin: f.origin.trim(), logKeys, witnessKeys, minWitnesses, ...(logPath ? { logPath } : {}) };
}
