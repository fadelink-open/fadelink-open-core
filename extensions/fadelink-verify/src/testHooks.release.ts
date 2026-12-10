/**
 * What a release build has in place of `testHooks.ts` (build.mjs swaps it in): nothing to
 * switch. The real deadlines, read size and byte limits apply, the sites are read as
 * stored, workers are removed at start without waiting, a withheld file's reload is not
 * held back, and no message is answered here.
 */
import type { Store } from './sites';

export const readDeadlineOverrides: { idleMs?: number; totalMs?: number } = {};

export const tuning: { chunk?: number; held?: number; purgeDelay?: number; reloadHold?: number } = {};

export async function beforeLoad(_store: Store): Promise<void> {}

export async function extraMessage(_store: Store, _msg: unknown): Promise<null> {
  return null;
}
