# Proposal: a post-quantum signature profile for WAICT transparency

**Status:** draft for discussion — *not yet filed*. Intended as an issue/PR against
`waict-wg/waict-transparency-spec`. Filing is the maintainer's decision.
**Author context:** written from a reference implementation of the
WAICT integrity draft that adds a hybrid post-quantum signature; see
`WAICT_ALIGNMENT.md` in this repository.

## Summary

The WAICT transparency draft signs its tree head (`signed_prefix_root`) and its
witness cosignatures (`waict-cosignature/v1`, type `0x06`) with **Ed25519 only**.
A transparency log is a *long-lived* record — its whole purpose is to remain
checkable years after a release — so its signatures are precisely the ones a future
cryptographically-relevant quantum computer threatens, and precisely what migration
mandates such as US OMB M-26-15 (June 2026) target. This proposes an **optional,
backward-compatible post-quantum signature profile** for both signature sites.

## Non-goals

- No change to the Merkle Patricia prefix-tree structure, the APIs, or the manifest.
- No mandate. Ed25519 stays valid; the profile is opt-in per log/witness.
- Not a new signature scheme — it reuses NIST FIPS 204 (ML-DSA) in a standard
  composite with Ed25519.

## Proposal

Define a **hybrid composite** signature usable wherever WAICT uses a C2SP signed
note (the `signed_prefix_root` and `waict-cosignature`):

- **Public key:** `ed25519_pub(32) ‖ mldsa65_pub(1952)` = 1984 bytes.
- **Signature:** `ed25519_sig(64) ‖ mldsa65_sig(3309)` = 3373 bytes.
- **Validity rule:** the signature verifies **iff both halves verify** against the
  same signed-note body. There is no fallback, so an adversary who breaks one
  primitive cannot strip the other down to the weaker one (a "no-downgrade" rule a
  trusted hybrid key MUST enforce: it must not accept a bare Ed25519 line).
- **ML-DSA message:** the ML-DSA-65 half signs the **FIPS 204 external** message
  `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M` with a context string, so any conforming
  independent ML-DSA verifier accepts it (verified upstream, in the product repo,
  against NIST ACVP sigVer vectors).
- **Algorithm id:** request a C2SP signed-note algorithm codepoint for the composite.
  The reference uses `0xc0`, self-assigned and unregistered: the registry has no
  private-use range (`0xff` plus a longer identifier is its escape). The draft's own
  `0x06` TODO now collides with C2SP's ML-DSA-44 cosignature (see below).

The key-id derivation and signed-note line format are otherwise unchanged from the
draft's existing cosignature definition.

## Why composite rather than pure ML-DSA

A composite keeps the classical guarantee intact for the transition period
(defence against a flaw in the newer lattice scheme or its implementation) while
adding quantum durability — the approach the IETF LAMPS composite-signature work
takes. When confidence in a pure PQ scheme is
sufficient, a second profile can drop the classical half; the `iff both` rule makes
the hybrid safe to deploy immediately.

## Reproducibility note (implementation guidance)

ML-DSA key derivation is deterministic but **library-version-sensitive**: a library
that later adds a native context parameter can double-wrap the hand-built FIPS-204
external message. A profile MUST therefore specify the external-message construction
exactly (as above) and pin test vectors, so independent implementations agree
byte-for-byte. The reference ships frozen conformance vectors and a from-scratch
verifier that imports no project code and still agrees (`vectors/`,
`scripts/independent-verifier.mjs`).

## What exists to back this

- **WAICT's MPT primitive, passing WAICT's own KATs** (24 root + 36 inclusion + 5
  adversarial): `packages/core/src/waict/mpt.ts`, `tests/waictMpt.test.ts` —
  cross-implementation interop, not a self-check.
- **This profile, running on WAICT's cosignature format**: a `0x06`
  `waict-cosignature/v1` and the `0xc6` hybrid, with both-must-verify, no-downgrade,
  and stripped-half tests (`packages/core/src/waict/waictCosignature.ts`,
  `tests/waictCosignature.test.ts`).
- The underlying `0xc0` hybrid note with conformance vectors and a from-scratch
  second verifier (same author) that imports no project code (`SPEC.md` §5, `vectors/`,
  `scripts/independent-verifier.mjs`).

## Since this was drafted: C2SP's ML-DSA-44 cosignature

C2SP tlog-cosignature now defines a post-quantum checkpoint cosignature: ML-DSA-44 over
a `CosignedSubtree` structure, registry byte `0x06`, and tlog-witness says witnesses
SHOULD use it. This project's own RFC-6962 log adopted it in v0.18, replacing its own
composite witness cosignature; OpenSSL 3.5's ML-DSA-44 agrees with our keys and
signatures (`npm run check:openssl`).

That changes the best ask for WAICT's **witness** cosignature: the smallest step is
probably to use C2SP's form (pure ML-DSA-44) rather than the composite above, so WAICT
witnesses and C2SP witnesses can be the same software and keys. The composite remains a
proposal for the **tree head** (`signed_prefix_root`), which has no C2SP post-quantum
form. WAICT's `waict-cosignature/v1` also uses `0x06` for Ed25519, which C2SP has since
given to ML-DSA-44 (clarification question 12).

## Open questions for the WG

1. Composite algorithm id for the tree head: request a registered C2SP codepoint, or
   `0xff` plus an identifier? (The registry has no private-use range.)
2. Witness cosignature: adopt C2SP's ML-DSA-44 cosignature (as the reference's own log
   now does), the composite, or both? Tree head first?
3. Parameter set: ML-DSA-65 (NIST level 3) is proposed; is a level-2/level-5 option wanted?
4. Alignment with `draft-ietf-lamps-pq-composite-sigs` encoding vs the concatenation above.

## References

- WAICT transparency draft — <https://github.com/waict-wg/waict-transparency-spec>
- C2SP signed-note & tlog-cosignature — <https://github.com/C2SP/C2SP>
- NIST FIPS 204 (ML-DSA)
- US OMB M-26-15 (June 2026) — <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>
