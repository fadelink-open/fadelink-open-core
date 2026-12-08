/**
 * The log anchor under concurrency (audit finding 2).
 *
 * A verifier remembers the last log state it accepted (`{size, root}`) and refuses a
 * log that went backwards or forked. Two navigations to the same origin that overlap
 * would each evaluate against the SAME old anchor and then commit in either order —
 * so an older result could overwrite a newer anchor, or two results could each extend
 * the old anchor yet fork from each other.
 *
 * The fix is a per-origin CRITICAL SECTION from reading the anchor through committing
 * it (`KeyedQueue`): every evaluation then runs against the latest committed anchor,
 * and `evaluate()`'s own prefix check makes consistency transitive. `advanceAnchor` is a
 * backstop that never lets the stored size decrease and refuses an equal-size fork.
 */
import type { LogState } from './policy';

/** Runs async tasks one at a time per key, in arrival order; different keys run concurrently. */
export class KeyedQueue {
  private tails = new Map<string, Promise<unknown>>();

  run<T>(key: string, task: () => Promise<T>): Promise<T> {
    const prev = this.tails.get(key) ?? Promise.resolve();
    // Start after the previous task SETTLES — a failure must not block the next one.
    const result = prev.then(task, task);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    this.tails.set(key, tail);
    void tail.then(() => {
      if (this.tails.get(key) === tail) this.tails.delete(key);
    });
    return result;
  }
}

export type AnchorStep =
  | { ok: true; state: LogState; advanced: boolean }
  | { ok: false; reason: 'rolled_back' | 'forked'; detail: string };

/** The anchor to store after an accepted decision — never smaller, never an equal-size fork. */
export function advanceAnchor(current: LogState | null, next: LogState): AnchorStep {
  if (!current || next.size > current.size) return { ok: true, state: next, advanced: true };
  if (next.size < current.size) {
    return { ok: false, reason: 'rolled_back', detail: `the log is at ${next.size}; this client already saw ${current.size}` };
  }
  if (next.root !== current.root) {
    return { ok: false, reason: 'forked', detail: `two different trees of size ${next.size}` };
  }
  return { ok: true, state: current, advanced: false };
}
