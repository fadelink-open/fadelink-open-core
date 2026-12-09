# Roadmap

Where this goes next, in order. Each item ships something anyone can check. Dates are
not promised: this is a one-maintainer project (see `GOVERNANCE.md`).

## Done (v0.16)

- A browser extension that enforces the integrity rule in Firefox, checked in a real
  Firefox by 26 checks, each shown to fail with its guard removed.
- A post-quantum log: checkpoints signed Ed25519 **and** ML-DSA-65, valid only if both
  verify; post-quantum witness cosignatures too.
- A returning visitor reads only new log entries (C2SP tlog-tiles entry bundles).
- A normative spec, conformance vectors, an independent verifier, WAICT interop vectors.
- The Tamper Lab: 13 attacks through the real verifier, in any browser, no install.

## Next: open it up

- **Publish** the repository, the Tamper Lab (GitHub Pages) and the CI results.
- **List the extension** on addons.mozilla.org, with a brand-neutral name and add-on ID.
- **Witnesses over the network**: an `add-checkpoint` endpoint in the style of C2SP
  `tlog-witness`, and a command that merges a cosignature line into a log.
- **A second log and witness run by someone else.** Until one exists, nothing here is
  watched by anyone but the maintainer: that proves the format, not the trust model.
- **A port in another language** that passes the vectors (`docs/PORTING.md`).

## Then: make it a standard

- Align the composite signature identifier with the IETF LAMPS composite-signature draft;
  ask C2SP for a codepoint; take the post-quantum profile in `proposals/` to the WAICT
  working group.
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
