# Roadmap

Where this goes next, in order. Each item ships something anyone can check. Dates are
not promised: this is a one-maintainer project (see `GOVERNANCE.md`).

## Done (v0.18)

- **Witnesses sign with C2SP's post-quantum cosignature.** ML-DSA-44 (`0x06`) over the
  `CosignedSubtree` bytes, as tlog-cosignature specifies, alone or paired with Ed25519
  under one name (a paired witness counts only with both). It replaces this project's own
  `0xc4`. OpenSSL 3.5 derives the same keys and accepts our signatures, and we accept its
  (`npm run check:openssl`); C2SP publishes no vectors for the signed bytes.

## Done (v0.17)

- A browser extension that enforces the integrity rule in Firefox, checked in a real
  Firefox by 30 checks (`SECURITY_REVIEW.md` says which were also run with their guard
  removed, and failed).
- A post-quantum log: checkpoints signed Ed25519 **and** ML-DSA-65, valid only if both
  verify; post-quantum witness cosignatures too (C2SP's ML-DSA-44 since v0.18).
- A returning visitor reads only new log entries (C2SP tlog-tiles entry bundles).
- A normative spec, conformance vectors and WAICT interop vectors, and a second
  implementation of the whole verify decision that agrees with the reference on 71 cases
  (75 since v0.18)
  whose outcomes were written by hand. Writing it found eight places where the spec was
  silent; it now says them.
- Witnesses over the network: a C2SP tlog-witness `add-checkpoint` endpoint
  (`waict-witness.ts serve`) and its client (`submit`).
- A site can withdraw publicly, in its own log (WAICT's emergency opt-out). Verifiers
  refuse its pages, and only the visitor can turn checking off.
- The Tamper Lab: 16 attacks through the real verifier, in any browser, no install; or
  offline with `npm run lab`.

## Next: open it up

- **Publish** the repository, the Tamper Lab (GitHub Pages) and the CI results.
- **List the extension** on addons.mozilla.org, with a brand-neutral name and add-on ID.
- **A second log and witness run by someone else.** The witness side is ready to run
  (`waict-witness.ts serve`, `docs/RUN_A_WITNESS.md`). Until one exists, nothing here is
  watched by anyone but the maintainer: that proves the format, not the trust model.
- **A port in another language** that passes the vectors (`docs/PORTING.md`).

## Then: make it a standard

- Align the composite signature identifier with the IETF LAMPS composite-signature draft;
  ask C2SP for a codepoint; take the post-quantum profile in `proposals/` to the WAICT
  working group. `0xc0` and `0xc6` are self-assigned: the signed-note registry has no
  private-use range, so until one is registered, moving them to `0xff` plus an
  identifier (the registry's escape for longer identifiers) is the safe step. Deferred
  because it changes frozen vectors and every enrolled key.
- **Test the ML-DSA-44 cosignature against another tlog-cosignature implementation.**
  The signature encoding agrees with OpenSSL's; the signed bytes rest on our reading of
  the spec text until a second implementation (Go's, when one ships) is tested against
  `vectors/cosignature-mldsa44/`.
- Answer the WAICT proofs-spec questions in `proposals/waict-proofs-clarifications.md`
  with the editors, and keep the interop vectors in step.

## Then: close the honest limits

- **Bounded first contact.** A first visit still reads the whole log. The fix is a
  verifiable per-origin map; WAICT's prefix tree is implemented and verified here but not
  yet wired into the extension.
- **An independent security review**, scoped to the `0xc0` construction and the policy
  evaluator, published in full.
- **Chromium.** Manifest V3 cannot filter response bodies the way Firefox can; write down
  exactly what can and cannot be enforced there before building anything.

## Not planned

Anything specific to the FadeLink product (chat, files, calls, accounts, billing). This
repository is the mechanism only.
