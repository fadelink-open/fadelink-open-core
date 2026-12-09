/**
 * Differential fuzzing of SPEC §10: mutate the hand-written policy vectors and ask both
 * implementations (the reference `evaluate` and `scripts/independent-verifier.mjs`
 * `evaluatePolicy`, which share no code) for a decision. Any difference in `{ok, reason}`,
 * or either one throwing, is a finding: a bug in one of them, or a place the spec is silent.
 *
 * Only what a hostile server or a wrong clock controls is mutated: the checkpoint (text and
 * signature lines), the entries, the manifest, the anchor (`last`), `now`, and the two
 * numbers of the policy. Trust keys are parsed at enrolment, not per check, so they are
 * left alone.
 *
 * Used by tests/policyDifferential.test.ts (fixed seed) and scripts/fuzz-policy.ts (long runs).
 */
import { readFileSync } from 'node:fs';
import { evaluate, parseVerifierKey } from '../../packages/core/src/waict/index';
// @ts-expect-error — plain .mjs with no type declarations, by design (it imports no core code)
import * as iv from '../independent-verifier.mjs';

export interface PolicyCase {
  name: string;
  trust: { origin: string; logs: string[]; witnesses: string[]; minWitnesses: number | string; maxCosignatureAgeSeconds: number | string };
  evidence: { manifest: string; checkpoint: string; entries: string[] };
  last: { size: number; root: string } | null;
  now: number | string;
}

export function loadCases(): PolicyCase[] {
  const url = new URL('../../vectors/policy/vectors.json', import.meta.url);
  return (JSON.parse(readFileSync(url, 'utf8')) as { cases: PolicyCase[] }).cases;
}

export function mulberry32(seed: number): () => number {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const num = (x: number | string) => (typeof x === 'string' ? Number(x) : x);

/** The reference's decision, or `throw:<message>` if it threw. */
export function referenceDecision(c: PolicyCase): string {
  try {
    const t = { ...c.trust, minWitnesses: num(c.trust.minWitnesses), maxCosignatureAgeSeconds: num(c.trust.maxCosignatureAgeSeconds) };
    const d = evaluate({ ...t, logs: t.logs.map(parseVerifierKey), witnesses: t.witnesses.map(parseVerifierKey) }, c.evidence, c.last, num(c.now));
    return d.ok ? 'accept' : d.reason;
  } catch (e) {
    return `throw:${(e as Error).message}`;
  }
}

/** The second implementation's decision, or `throw:<message>`. */
export function independentDecision(c: PolicyCase): string {
  try {
    const t = { ...c.trust, minWitnesses: num(c.trust.minWitnesses), maxCosignatureAgeSeconds: num(c.trust.maxCosignatureAgeSeconds) };
    const d = iv.evaluatePolicy(t, c.evidence, c.last, num(c.now)) as { ok: boolean; reason?: string };
    return d.ok ? 'accept' : String(d.reason);
  } catch (e) {
    return `throw:${(e as Error).message}`;
  }
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';
const WEIRD = ['\r', '\0', ' ', '\t', ' ', ' ', '﻿', '\ud800', '—', '+', '\n', '\\', '"', 'é', '0', '-'];

type Mutator = (c: PolicyCase, r: () => number) => PolicyCase;
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)]!;
const at = (r: () => number, n: number) => Math.floor(r() * Math.max(1, n));
const clone = (c: PolicyCase): PolicyCase => JSON.parse(JSON.stringify(c));

function splitNote(note: string): { text: string; lines: string[] } {
  const cut = note.lastIndexOf('\n\n');
  if (cut < 0) return { text: note, lines: [] };
  return { text: note.slice(0, cut + 1), lines: note.slice(cut + 2).split('\n').filter((l) => l !== '') };
}
const joinNote = (text: string, lines: string[]) => `${text}\n${lines.map((l) => `${l}\n`).join('')}`;

function mutateString(s: string, r: () => number): string {
  if (s.length === 0) return pick(r, WEIRD);
  const i = at(r, s.length);
  switch (at(r, 6)) {
    case 0: return s.slice(0, i) + pick(r, WEIRD) + s.slice(i); // insert an odd character
    case 1: return s.slice(0, i) + s.slice(i + 1); // delete one
    case 2: return s.slice(0, i) + pick(r, B64.split('')) + s.slice(i + 1); // replace with base64 alphabet
    case 3: return s.slice(0, i) + s.slice(i, i + 1 + at(r, 8)) + s.slice(i); // duplicate a run
    case 4: return s.slice(0, i) + String.fromCharCode(s.charCodeAt(i) ^ (1 << at(r, 7))) + s.slice(i + 1); // flip a bit
    default: return s.replace(/\n/g, '\r\n'); // CRLF everywhere
  }
}

const MUTATORS: Array<[string, Mutator]> = [
  ['sig line: mutate one', (c, r) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    if (lines.length) { const k = at(r, lines.length); lines[k] = mutateString(lines[k]!, r); }
    c.evidence.checkpoint = joinNote(text, lines);
    return c;
  }],
  ['sig line: duplicate one', (c, r) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    if (lines.length) lines.splice(at(r, lines.length + 1), 0, lines[at(r, lines.length)]!);
    c.evidence.checkpoint = joinNote(text, lines);
    return c;
  }],
  ['sig line: drop one', (c, r) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    if (lines.length) lines.splice(at(r, lines.length), 1);
    c.evidence.checkpoint = joinNote(text, lines);
    return c;
  }],
  ['sig lines: reverse', (c) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    c.evidence.checkpoint = joinNote(text, lines.reverse());
    return c;
  }],
  ['sig line: rename', (c, r) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    if (lines.length) { const k = at(r, lines.length); lines[k] = lines[k]!.replace(/^— (\S+) /, (_, n: string) => `— ${pick(r, [n + 'x', n.toUpperCase(), n + '​', '', n.slice(1), 'w1.example', 'wpq.example'])} `); }
    c.evidence.checkpoint = joinNote(text, lines);
    return c;
  }],
  ['sig lines: 101 of them', (c) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    const extra = lines.length ? lines[lines.length - 1]! : '— x AAAAAAA=';
    while (lines.length < 101) lines.push(extra);
    c.evidence.checkpoint = joinNote(text, lines);
    return c;
  }],
  ['checkpoint text: mutate', (c, r) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    c.evidence.checkpoint = joinNote(mutateString(text.slice(0, -1), r) + '\n', lines);
    return c;
  }],
  ['checkpoint text: add an extension line', (c, r) => {
    const { text, lines } = splitNote(c.evidence.checkpoint);
    c.evidence.checkpoint = joinNote(`${text}${pick(r, ['ext', 'x y', '0', 'é'])}\n`, lines);
    return c;
  }],
  ['checkpoint: whole note mutate', (c, r) => { c.evidence.checkpoint = mutateString(c.evidence.checkpoint, r); return c; }],
  ['entries: mutate one', (c, r) => {
    const e = c.evidence.entries;
    if (!Array.isArray(e) || e.some((x) => typeof x !== 'string')) return c;
    if (e.length) { const k = at(r, e.length); e[k] = mutateString(e[k]!, r); }
    return c;
  }],
  ['entries: drop / duplicate / swap', (c, r) => {
    const e = c.evidence.entries;
    if (!Array.isArray(e) || !e.length) return c;
    const k = at(r, e.length);
    const op = at(r, 3);
    if (op === 0) e.splice(k, 1);
    else if (op === 1) e.splice(k, 0, e[k]!);
    else { const j = at(r, e.length); [e[k], e[j]] = [e[j]!, e[k]!]; }
    return c;
  }],
  ['entries: not an array of strings', (c, r) => {
    const e = Array.isArray(c.evidence.entries) ? c.evidence.entries : [];
    (c.evidence as { entries: unknown }).entries = pick(r, [null, {}, 'x', [1], [null], [['a']], e.slice(0, -1).concat([42 as unknown as string])]);
    return c;
  }],
  ['manifest: mutate', (c, r) => { if (typeof c.evidence.manifest === 'string') c.evidence.manifest = mutateString(c.evidence.manifest, r); return c; }],
  ['manifest: not a string', (c, r) => { (c.evidence as { manifest: unknown }).manifest = pick(r, [null, 1, {}, []]); return c; }],
  ['last: change', (c, r) => {
    const n = Array.isArray(c.evidence.entries) ? c.evidence.entries.length : 1;
    const sizes = [0, 1, -1, 0.5, Number.MAX_SAFE_INTEGER, n, n + 1, n - 1];
    const root = c.last?.root ?? 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
    c.last = pick(r, [null, { size: pick(r, sizes), root }, { size: c.last?.size ?? 1, root: mutateString(root, r) }, { size: pick(r, sizes), root: '' }]);
    return c;
  }],
  ['now: shift', (c, r) => {
    const now = num(c.now);
    const age = num(c.trust.maxCosignatureAgeSeconds);
    c.now = pick(r, [now + age, now + age + 50, now + age + 51, now - 551, now - 550, now - 549, now + 1e12, -1, 0, 'NaN', 'Infinity', now + 0.5]);
    return c;
  }],
  ['policy numbers', (c, r) => {
    if (r() < 0.5) c.trust.minWitnesses = pick(r, [0, 1, 2, 3, -1, 1.5, 'NaN', 'Infinity', 2 ** 53]);
    else c.trust.maxCosignatureAgeSeconds = pick(r, [0, 1, 60, -5, 0.5, 'NaN', 'Infinity', 1e18]);
    return c;
  }],
];

/** One mutant: one to three mutations of a randomly chosen case. */
export function mutant(cases: PolicyCase[], r: () => number): { base: string; ops: string[]; c: PolicyCase } {
  const base = cases[Math.floor(r() * cases.length)]!;
  let c = clone(base);
  const ops: string[] = [];
  const n = 1 + Math.floor(r() * 3);
  for (let k = 0; k < n; k++) {
    const [name, f] = MUTATORS[Math.floor(r() * MUTATORS.length)]!;
    ops.push(name);
    c = f(c, r);
  }
  return { base: base.name, ops, c };
}

export interface Disagreement { base: string; ops: string[]; reference: string; independent: string; c: PolicyCase }

/** Run `count` mutants from `seed`; return the disagreements and a tally of outcomes. */
export function runDifferential(seed: number, count: number): { disagreements: Disagreement[]; tally: Record<string, number> } {
  const cases = loadCases();
  const r = mulberry32(seed);
  const disagreements: Disagreement[] = [];
  const tally: Record<string, number> = {};
  for (let i = 0; i < count; i++) {
    const { base, ops, c } = mutant(cases, r);
    const a = referenceDecision(c);
    const b = independentDecision(c);
    tally[a] = (tally[a] ?? 0) + 1;
    if (a !== b) disagreements.push({ base, ops, reference: a, independent: b, c });
  }
  return { disagreements, tally };
}
