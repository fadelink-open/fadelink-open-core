# Provenance — `0xc4` post-quantum own-log witness cosignature vector

**Self-generated — NOT upstream.** `0xc4` is this project's **private-use** post-quantum
witness cosignature on the own RFC-6962 log (the hybrid counterpart of C2SP
`tlog-cosignature/v1` `0x04`); it is not a registered codepoint and no external vectors
exist. This one frozen, **verify-only** example was generated under `@noble/post-quantum`
**0.2.0**, per `SPEC.md` §6a.

- `vectors.json` — a `0xc4` cosignature line over a fixed `cosignature/v1` statement, with
  the witness's `1984`-byte composite key. Body = `keyHash(4) ‖ time(8) ‖ Ed25519(64) ‖
  ML-DSA-65(3309)`; valid iff BOTH halves verify. The ML-DSA half signs the FIPS-204
  external message with context `fadelink/cosignature-hybrid/v1` and the key is derived
  with salt `fadelink/hybrid-cosignature/v1` — both distinct from the `0xc0`/`0xc6`
  strings, so a note or WAICT-root signature cannot be replayed here.
- ML-DSA signing is randomized → the line is **not** reproducible; consumers **verify**
  it. A `@noble` interface drift makes the stored line fail — the point of freezing it.

Verified by both the reference (`tests/pqWitnessCosign.test.ts`) and the from-scratch
`scripts/independent-verifier.mjs` (`verifyOwnLogCosigHybrid`, no core imports) via
`tests/independentConsumer.test.ts` — **consistency** evidence, not cross-implementation
interop.
