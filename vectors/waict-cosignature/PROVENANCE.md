# Provenance — `waict-cosignature/v1` (`0x06`) + post-quantum hybrid (`0xc6`) vectors

**Self-generated — NOT upstream.** WAICT publishes known-answer tests for the
Merkle-Patricia tree (see `../waict-mpt/`, which this project passes byte-for-byte) but
**none** for `waict-cosignature/v1` or for a post-quantum cosignature. These vectors were
generated once by this project under the reading documented in
`../../proposals/waict-proofs-clarifications.md` and `../../SPEC.md`, using
`@noble/post-quantum` **0.2.0**.

- `vectors.json` — one frozen, **verify-only** example: a classical `0x06` Ed25519
  cosignature line and a post-quantum `0xc6` hybrid (Ed25519 + ML-DSA-65, valid only if
  **both** halves verify) over the same statement, plus the signer's public keys.
- ML-DSA signing is randomized, so the `0xc6` line is **not** reproducible; consumers
  **verify** it, they do not regenerate-and-match. A library interface drift (e.g. a
  double-wrapped FIPS-204 external message in a later `@noble` release) makes the stored
  `0xc6` line fail to verify — which is the point.

**What agreement proves, and does not.** Both the reference (`packages/core/src/waict/
waictCosignature.ts`) and a from-scratch verifier that shares no code with it
(`scripts/independent-verifier.mjs`) accept these lines. That is **consistency** evidence —
the format is implementable twice from the spec text and agrees — **not**
cross-implementation interop with an independent party. These are offered to the WG
(clarifications Q11) as a starting point for official vectors.
