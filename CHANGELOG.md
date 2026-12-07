# Changelog

All notable changes to FadeLink Open Core. Pre-1.0: every version is a draft. Format
loosely follows Keep a Changelog. There is no public remote yet, so dates are omitted;
entries track the local tag trail.

## v0.4.0-draft
- **Conformance vectors hardened** (`vectors/vectors.json`): a *true* stripped-ML-DSA
  negative (correct keyHash, 64-byte body) and a wrong-keyHash negative; the downgrade
  and future-dated-cosignature cases are now real **policy** vectors; added
  malformed-leaf and bad-served-path rejects; a test asserts every `SPEC.md` §10
  refusal code has at least one vector.
- **Project readiness** (Foundation Gap 4): `CODE_OF_CONDUCT.md` (Contributor
  Covenant 2.1), `SECURITY.md`, `GOVERNANCE.md`, this changelog, and a CI workflow
  (present, never run — no remote).
- **CLIs typechecked**: added `@types/node` and included `scripts/` in `tsconfig`.

## v0.3.0-draft
- **Candidate standard**: `SPEC.md` (the normative wire format), language-neutral
  conformance vectors, a read-only conformance test, and a from-scratch independent
  verifier (`scripts/independent-verifier.mjs`) that imports no core code.

## v0.2.1-draft
- Hardened the end-to-end test so each refusal asserts its specific reason; moved the
  manifest-response assembly into the core (`waict/wellknown.ts`).

## v0.2.0-draft
- **Complete runnable chain**: a generic manifest builder, the log/witness/verify
  CLIs, the serving contract in the core, and an end-to-end test with five refusal
  cases.

## v0.1.0-draft
- Initial standalone extraction from the FadeLink product: the WAICT transparency core,
  the hybrid Ed25519 + ML-DSA-65 signed note (`0xc0`), the crypto bill of materials,
  and the Verify extension — under MPL-2.0, with `@noble` pinned for reproducibility.
