/**
 * What only a TEST build changes (`build.mjs --test '<json>'`, used by tests/browser/). In a
 * release build `TEST` is null, so the code that reads it never runs: the switch below is
 * never looked for, and the real deadlines apply.
 *
 *   - `readIdleMs`, `readTotalMs`: shorter deadlines for reading a response, so a test can
 *     wait them out (the real ones are VERIFY_LIMITS.responseIdleMs / responseTotalMs);
 *   - `storageSwitch`: loading the enrolled sites fails while the key `__testFailLoad` is
 *     set in the extension's storage, and the messages `test:failLoad` set or clear it. It
 *     is how the suite makes storage fail on a restart, after a real enrolment.
 */
declare const __FL_TEST__: string | undefined;

export interface TestHooks {
  readIdleMs?: number;
  readTotalMs?: number;
  storageSwitch?: boolean;
}

export const TEST: TestHooks | null = typeof __FL_TEST__ === 'string' ? (JSON.parse(__FL_TEST__) as TestHooks) : null;

/** The storage key the switch lives under (test builds only). */
export const FAIL_LOAD_KEY = '__testFailLoad';
