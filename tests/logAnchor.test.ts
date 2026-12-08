/**
 * KeyedQueue + advanceAnchor — the log anchor under concurrent navigations (audit
 * finding 2). Deterministic: deferred promises, no timers.
 */
import { describe, expect, it } from 'vitest';
import { advanceAnchor, KeyedQueue, type LogState } from '@fadelink/core/waict';

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
const flush = () => new Promise<void>((r) => setImmediate(r));
const S = (size: number, root = `r${size}`): LogState => ({ size, root });

describe('KeyedQueue', () => {
  it('B starts only after A has committed, and sees A’s anchor', async () => {
    const q = new KeyedQueue();
    let anchor: LogState | null = null;
    const gateA = deferred();
    const log: string[] = [];
    let seenByB: LogState | null = null;
    const a = q.run('https://site.example', async () => {
      log.push('A start');
      await gateA.promise; // A is mid-check (fetching) …
      anchor = S(10);
      log.push('A commit');
    });
    const b = q.run('https://site.example', async () => {
      log.push('B start');
      seenByB = anchor;
    });
    await flush();
    expect(log).toEqual(['A start']); // B has NOT started while A is in its critical section
    gateA.resolve();
    await Promise.all([a, b]);
    expect(log).toEqual(['A start', 'A commit', 'B start']);
    expect(seenByB).toEqual(S(10));
  });

  it('a failing check does not block the next one for that origin', async () => {
    const q = new KeyedQueue();
    const a = q.run('o', async () => {
      throw new Error('fetch failed');
    });
    const b = q.run('o', async () => 'b ran');
    await expect(a).rejects.toThrow('fetch failed');
    await expect(b).resolves.toBe('b ran');
  });

  it('different origins run concurrently', async () => {
    const q = new KeyedQueue();
    const gate = deferred();
    let otherRan = false;
    const a = q.run('https://one.example', () => gate.promise);
    const b = q.run('https://two.example', async () => {
      otherRan = true;
    });
    await b;
    expect(otherRan).toBe(true); // not held behind one.example
    gate.resolve();
    await a;
  });
});

describe('advanceAnchor (backstop)', () => {
  it('advances on a larger tree, keeps the anchor on an identical one', () => {
    expect(advanceAnchor(null, S(5))).toEqual({ ok: true, state: S(5), advanced: true });
    expect(advanceAnchor(S(5), S(9))).toEqual({ ok: true, state: S(9), advanced: true });
    expect(advanceAnchor(S(9), S(9))).toEqual({ ok: true, state: S(9), advanced: false });
  });

  it('never lets the stored size decrease (rolled_back), and refuses an equal-size fork (forked)', () => {
    expect(advanceAnchor(S(12), S(10))).toMatchObject({ ok: false, reason: 'rolled_back' });
    expect(advanceAnchor(S(10), S(10, 'other-root'))).toMatchObject({ ok: false, reason: 'forked' });
  });

  it('the audit’s interleaving: an older result committing LAST cannot regress the anchor', async () => {
    // Without serialisation both checks read the same old anchor; the newer commits first.
    let anchor: LogState | null = null;
    const older = S(10);
    const newer = S(12);
    const naive: LogState[] = [];
    for (const next of [newer, older]) naive.push((anchor = next)); // plain assignment: the bug
    expect(anchor).toEqual(S(10)); // regressed

    anchor = null;
    for (const next of [newer, older]) {
      const step = advanceAnchor(anchor, next);
      if (step.ok) anchor = step.state;
    }
    expect(anchor).toEqual(S(12)); // the backstop keeps the newer anchor
  });
});
