/**
 * What a release build has in place of `testHooks.ts` (build.mjs swaps it in): nothing to
 * switch. The real deadlines apply, the sites are read as stored, and no message is
 * answered here.
 */
import type { Store } from './sites';

export const readDeadlineOverrides: { idleMs?: number; totalMs?: number } = {};

export async function beforeLoad(_store: Store): Promise<void> {}

export async function extraMessage(_store: Store, _msg: unknown): Promise<null> {
  return null;
}
