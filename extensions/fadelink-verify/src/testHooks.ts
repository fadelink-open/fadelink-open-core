/**
 * What only a TEST build changes (`build.mjs --test '<json>'`, used by tests/browser/). A
 * release build does not contain this module: build.mjs puts `testHooks.release.ts` in its
 * place, whose functions do nothing, so none of the switch below is in a release.
 *
 *   - `readIdleMs`, `readTotalMs`: shorter deadlines for reading a response, so a test can
 *     wait them out (the real ones are VERIFY_LIMITS.responseIdleMs / responseTotalMs);
 *   - `storageSwitch`: loading the enrolled sites fails while the key `__testFailLoad` is
 *     set in the extension's storage, and the messages `test:failLoad` set or clear it. It
 *     is how the suite makes storage fail on a restart, after a real enrolment;
 *   - `readChunkBytes`: Chromium asks for this many bytes per read of a response body (the
 *     release asks for 64 KiB): many small reads make a race in reading easier to hit;
 *   - `heldBytes`: the most bytes held at once for responses being read (the release's is
 *     HELD_BYTES_LIMIT), small enough for a test to reach with two files;
 *   - `startPurgeDelayMs`: wait this long before removing the enrolled sites' service
 *     workers at start, so a test can make a request in that window;
 *   - `holdSwitch` (Chromium): the message `test:holdReload` with `ms` holds the reload a
 *     withheld file asks for back that long (0 lets it go at once), so a test can stop the
 *     worker before it is made. It lasts as long as the worker that got it.
 */
import type { Store } from './sites';

declare const __FL_TEST__: string | undefined;

export interface TestHooks {
  readIdleMs?: number;
  readTotalMs?: number;
  storageSwitch?: boolean;
  readChunkBytes?: number;
  heldBytes?: number;
  startPurgeDelayMs?: number;
  holdSwitch?: boolean;
}

const TEST: TestHooks | null = typeof __FL_TEST__ === 'string' ? (JSON.parse(__FL_TEST__) as TestHooks) : null;
const FAIL_LOAD_KEY = '__testFailLoad';

/** Deadlines that replace the real ones (none in a release). */
export const readDeadlineOverrides: { idleMs?: number; totalMs?: number } = { idleMs: TEST?.readIdleMs, totalMs: TEST?.readTotalMs };

/** Other values a test build changes (none in a release): see the list above. */
export const tuning: { chunk?: number; held?: number; purgeDelay?: number; reloadHold?: number } = {
  chunk: TEST?.readChunkBytes,
  held: TEST?.heldBytes,
  purgeDelay: TEST?.startPurgeDelayMs,
};

/** Run before the enrolled sites are read: fails while the switch is set. */
export async function beforeLoad(store: Store): Promise<void> {
  if (TEST?.storageSwitch && (await store.get(FAIL_LOAD_KEY))[FAIL_LOAD_KEY]) throw new Error('storage could not be read (test switch)');
}

/** A message only a test build answers (`test:failLoad`, `test:holdReload`); null for any other. */
export async function extraMessage(store: Store, msg: { type?: string; on?: boolean; ms?: number } | null): Promise<{ ok: true } | null> {
  if (TEST?.holdSwitch && msg?.type === 'test:holdReload') {
    tuning.reloadHold = typeof msg.ms === 'number' && msg.ms > 0 ? msg.ms : undefined;
    return { ok: true };
  }
  if (!TEST?.storageSwitch || msg?.type !== 'test:failLoad') return null;
  await (msg.on ? store.set({ [FAIL_LOAD_KEY]: true }) : store.remove(FAIL_LOAD_KEY));
  return { ok: true };
}
