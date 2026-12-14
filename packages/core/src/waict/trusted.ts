/**
 * The log and witness keys this verifier trusts by default. EMPTY on purpose:
 * this is a generic verifier, so no key is built in.
 *
 * An operator enrols the keys of the log that vouches for a site's releases and
 * of the witnesses who cosign it — in the extension's options page, or by passing
 * them explicitly (as the tests do). Those keys are generated offline
 * (`scripts/waict-log.ts new-key`, `scripts/waict-witness.ts new-key`). Until keys are provided,
 * nothing verifies against this built-in list.
 */
export const TRUSTED_LOG_KEYS: readonly string[] = [];
export const TRUSTED_WITNESS_KEYS: readonly string[] = [];
export const MIN_WITNESSES = 1;
/** A witness cosigns at least weekly (its cron), so a checkpoint older than this is stale. */
export const MAX_COSIGNATURE_AGE_SECONDS = 7 * 86400;
