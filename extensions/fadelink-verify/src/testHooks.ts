/**
 * What only a TEST build changes (`build.mjs --test '<json>'`, used by tests/browser/). A
 * release build does not contain this module: build.mjs puts `testHooks.release.ts` in its
 * place, whose functions do nothing, so none of the switch below is in a release.
 *
 *   - `readIdleMs`, `readTotalMs`: shorter deadlines for reading a response, so a test can
 *     wait them out (the real ones are VERIFY_LIMITS.responseIdleMs / responseTotalMs);
 *   - `storageSwitch`: loading the enrolled sites fails while the key `__testFailLoad` is
 *     set in the extension's storage, and the messages `test:failLoad` set or clear it. It
 *     is how the suite makes storage fail on a restart, after a real enrolment.
 */
import type { Store } from './sites';

declare const __FL_TEST__: string | undefined;

export interface TestHooks {
  readIdleMs?: number;
  readTotalMs?: number;
  storageSwitch?: boolean;
}

const TEST: TestHooks | null = typeof __FL_TEST__ === 'string' ? (JSON.parse(__FL_TEST__) as TestHooks) : null;
const FAIL_LOAD_KEY = '__testFailLoad';

/** Deadlines that replace the real ones (none in a release). */
export const readDeadlineOverrides: { idleMs?: number; totalMs?: number } = { idleMs: TEST?.readIdleMs, totalMs: TEST?.readTotalMs };

/** Run before the enrolled sites are read: fails while the switch is set. */
export async function beforeLoad(store: Store): Promise<void> {
  if (TEST?.storageSwitch && (await store.get(FAIL_LOAD_KEY))[FAIL_LOAD_KEY]) throw new Error('storage could not be read (test switch)');
}

/** A message only a test build answers (`test:failLoad`); null for any other. */
export async function extraMessage(store: Store, msg: { type?: string; on?: boolean } | null): Promise<{ ok: true } | null> {
  if (!TEST?.storageSwitch || msg?.type !== 'test:failLoad') return null;
  await (msg.on ? store.set({ [FAIL_LOAD_KEY]: true }) : store.remove(FAIL_LOAD_KEY));
  return { ok: true };
}
