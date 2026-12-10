# Roadmap

Where this goes next, in order. Each item ships something anyone can check. Dates are
not promised: this is a one-maintainer project (see `GOVERNANCE.md`).

## Done (v0.20)

- **Preloading in Chromium closed** for the cases a page can start: a site's
  `Speculation-Rules` header, and another site's page prefetching an enrolled site's page
  in a tab the extension was attached to (`docs/BROWSERS.md`, "Preloading").
- **A fourth AI-model review's issues, closed** (`SECURITY_REVIEW.md`, "Fourth review by
  another AI model"): a response paused across a restart that cannot read the sites is
  refused; an enrolment Chromium cannot block is undone; damaged saved sites are found as
  damaged, and can be set aside from the settings page; a site whose service workers could
  not be removed is refused until they are; the popup's status follows each navigation.
- **Release builds carry no test code**, checked by a test.

## Done (v0.19)

- **A third AI-model review's issues, closed**, each first shown on v0.18's code and now
  checked in both browsers (`SECURITY_REVIEW.md`, "Third review by another AI model"): unreadable
  saved sites no longer turn checking off; the popup describes only the page a tab shows
  now; responses that stop or trickle are given up at a deadline; the settings page asks
  for two cosignatures by default.
- **Trust operations written down** (`docs/RUN_A_WITNESS.md`): what makes witnesses
  independent, how log and witness keys reach visitors out of band, and how they are
  rotated.

## Done (v0.18)

- **Witnesses sign with C2SP's post-quantum cosignature.** ML-DSA-44 (`0x06`) over the
  `CosignedSubtree` bytes, as tlog-cosignature specifies, alone or paired with Ed25519
  under one name (a paired witness counts only with both). It replaces this project's own
  `0xc4`. OpenSSL 3.5 derives the same keys and accepts our signatures, and we accept its
  (`npm run check:openssl`); C2SP publishes no vectors for the signed bytes.
- **Chromium.** The extension also runs in desktop Chromium, through `chrome.debugger`,
  with the same decisions as in Firefox (`src/engine.ts`): 36 checks passed in Chromium 144
  and Chrome for Testing 156. It shows a debugging bar while it runs; Safari, the
  browsers on iOS and Chrome on Android cannot run it (`docs/BROWSERS.md`).
- **A red team of the whole open core**, eight findings fixed, each with a test
  (`SECURITY_REVIEW.md`, "Red team (v0.18)").

## Done (v0.17)

- A browser extension that enforces the integrity rule in Firefox, checked in a real
  Firefox by 30 checks (`SECURITY_REVIEW.md` says which were also run with their guard
  removed, and failed).
- A post-quantum log: checkpoints signed Ed25519 **and** ML-DSA-65, valid only if both
  verify; post-quantum witness cosignatures too (C2SP's ML-DSA-44 since v0.18).
- A returning visitor reads only new log entries (C2SP tlog-tiles entry bundles).
- A normative spec, conformance vectors and WAICT interop vectors, and a second
  implementation of the whole verify decision that agrees with the reference on 71 cases
  (83 since v0.18)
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
- **List the extension** on addons.mozilla.org, with a brand-neutral name and add-on ID,
  and ask the Chrome Web Store, whose review of the `debugger` permission decides whether
  it can be listed there.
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

- **Bounded first contact.** A first visit still reads the whole log; a returning visit
  reads only what is new. Measured with `scripts/bench-evaluate.ts` (i5-10300H, Node 22,
  ML-DSA-44 witness, 2026-12-09):

  | Releases in the log | First visit downloads (gzipped) | First visit check | Returning, 10 new |
  |---|---|---|---|
  | 1,000 | 0.3 MiB (0.1 MiB) | 48 ms | 12 ms |
  | 10,000 | 2.8 MiB (0.8 MiB) | 312 ms | 4 KiB, 14 ms |
  | 100,000 | 28.5 MiB (7.9 MiB) | 2.9 s | 42 KiB, 8 ms |

  A log run by one site stays near the first row for years. A log shared by many sites
  reaches the last row, and that is where this matters.

  **Design (not built).** The log appends, every so often, an *index leaf*: the root of a
  per-origin map (WAICT's Merkle prefix tree, already implemented and checked against
  WAICT's own test vectors here) from each origin to its newest release and revocation
  entries. A first visitor fetches the newest index leaf with an inclusion proof, the
  map proof for its origin, and only that origin's entries. The index must be a leaf,
  not a checkpoint extension line: C2SP's ML-DSA-44 cosignature does not cover extension
  lines, so a witness would not vouch for it.

  **The new trust assumption, stated plainly.** Reading the whole log, a visitor checks
  for itself that no newer release or revocation of its site exists. With the index it
  trusts that one: a log could publish an index that leaves out a revocation, and the
  checkpoint would still be consistent. It is caught only by someone who replays the log
  and recomputes the index. So the design needs *verifying witnesses* (witnesses that
  recompute the index before cosigning, which C2SP witnesses do not do today) or
  monitors, and a visitor's guarantee becomes "at least one witness I trust verified the
  index" instead of "I verified it". Until that exists, a first visit reads the whole log.
  It should stay an option a site turns on, never the default.
- **An independent security review**, scoped to the `0xc0` construction and the policy
  evaluator, published in full.
- **Chromium, the rest.** Test what `docs/BROWSERS.md` lists as untested (an update of
  the extension, restored tabs, the debugging bar's cancel button, preloading the browser
  starts on its own, a page restored from the back/forward cache) and branded Chrome, Edge
  and Brave by hand. Preloading could also be turned off while the extension runs, at the
  cost of one more permission (`privacy`); not decided. The bar stays as long as reading a
  response's bytes in Chromium needs the debugger.
- **A memory budget across responses.** Each response is read within its own byte limit,
  but many at once are not limited together: a site could make the browser hold several
  large responses at a time.
- **The notice after a restart.** Keep a withheld file's notice until a load that was
  given it has committed, so that two overlapping reloads after a crash of the Chromium
  worker cannot lose it (`SECURITY_REVIEW.md`, "Third review by another AI model").

## Not planned

Anything specific to the FadeLink product (chat, files, calls, accounts, billing). This
repository is the mechanism only.
