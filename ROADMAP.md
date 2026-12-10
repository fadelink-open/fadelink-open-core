# Roadmap

The aim: a small, dependable piece of shared infrastructure that lets any site, or any
project that ships code, publish each release in a public, post-quantum transparency log,
have witnesses run by other people vouch for it, and let anyone check, in a browser or a
script, that the code they were given is the code that was logged.

**Where it stands (December 2026).** It works end to end and is tested (`README.md`), but
it has **one maintainer**, **no site depends on it**, it has had **no independent security
review**, and its CI is set up but **has not yet run** on a hosted service. It is pre-1.0:
nothing is promised to stay compatible yet. Dates are not promised either.

Every item below says when it is done. Most of the ones that matter most cannot be done by
the maintainer alone: they are done when someone else runs, ports, reviews or uses the
thing. That is deliberate. A project others depend on is one that does not depend on one
person.

## What does not change

- **Fail closed.** A page that cannot be checked is not run, and checking never turns
  itself off; only the visitor can turn it off.
- **Every claim checkable.** Behaviour is pinned by vectors and tests anyone can run, and
  release files by `MANIFEST.json`.
- **Follow the drafts; extend only where they are silent.** The WAICT drafts and C2SP
  formats are followed where they exist. Where they say nothing (post-quantum
  signatures), this project proposes rather than forks.
- **Nothing to run for sites.** A site serves static files (its manifest and its log) and
  adds one response header to its pages (`Integrity-Policy-WAICT-v1`, `SPEC.md` §9). A
  witness is a small service anyone can run.

## 1. Safe to depend on

The things people check before they rely on a project. They come before features.

| Item | Done when |
|---|---|
| **CI that has run.** `.github/workflows/ci.yml` runs the tests, the type-check, the builds and the integrity check; so far only its steps have run, in a clean local container (`npm run ci:local`). | It has run on the public repository and the README links the result. |
| **A versioned spec with a compatibility promise.** `SPEC.md` 1.0: which wire formats and vectors are frozen, how a change is proposed, and how long a deprecated format is still accepted. | `SPEC.md` carries a version and a written compatibility policy, and the vectors are versioned with it. |
| **This project's own releases, logged.** Each release's files in a manifest, appended to a log for the project, cosigned by witnesses run by others. | Someone who has never talked to the maintainer verifies a release with `scripts/verify-release.ts`. |
| **A security process that is not one person.** Private vulnerability reporting on; published advisories; a second person who can receive and act on a report. | Two people can handle a report end to end. |
| **A second maintainer.** | Someone other than the original author has reviewed and merged changes to the security-critical code (`packages/core/src/waict/`, the extension's engine). |
| **An independent security review**, scoped to the `0xc0` construction, the trust-policy evaluator and the extension's engine. | The report is published in full, with the fixes. |
| **A neutral home and name.** The open core still carries the product's name, and its repository, name and keys are held by one person. | A brand-neutral name is chosen, and the repository, name and release keys are held by an organisation (a foundation or fiscal host), not the author alone. |

## 2. Easy to adopt

Today a site runs four command-line tools by hand (`README.md`). Each item here removes
steps.

| Item | Done when |
|---|---|
| **Packages.** The core and the command-line tools as versioned packages (today the package is private). | A manifest can be built with one command from the registry, with no checkout. |
| **Build-tool plugins.** A plugin for the common bundlers (Vite, Rollup, webpack, esbuild) that writes the manifest at build time. | A project not run by the maintainer uses one in its own releases. |
| **A release step for CI.** A reusable step that builds the manifest, appends it to the log, asks witnesses to cosign and publishes the log as static files: a plain script for any CI, and a GitHub Action. | One outside project's releases are logged by it. |
| **Hosting recipes.** How to serve the manifest, the log and the page header from GitHub Pages, a CDN or object storage, and what to do where a host cannot set the header. | Tested on at least two hosts, and written up. |
| **A monitor.** A small tool that watches a log and tells a site owner of every release logged for their origin. Logging only helps if someone notices an unexpected entry. | A site owner is told of a new release of their origin by a tool they run themselves. |
| **Listed extensions.** The extension on addons.mozilla.org under a brand-neutral name and add-on ID, and a request to the Chrome Web Store, whose review of the `debugger` permission decides whether it can be listed there. | Installable from a store, in at least Firefox. |

## 3. Pieces others can use on their own

Parts of this project are useful beyond web pages: any transparency log, whether for
packages, programs or keys, needs signed checkpoints, witnesses and a way to test
implementations against each other.

| Item | Done when |
|---|---|
| **Post-quantum signed notes and cosignatures as a small library**: the `0xc0` hybrid checkpoint signature (Ed25519 and ML-DSA-65, valid only if both verify) and C2SP's ML-DSA-44 witness cosignature, with their vectors. | Another log or witness implementation uses it, or tests itself against its vectors. |
| **The conformance vectors as a suite with a runner**: the trust decision (83 hand-written cases), documents, cosignatures, tiles and the WAICT interop vectors, runnable against another implementation in one command (`docs/PORTING.md`). | A port in another language passes them in its own CI. |
| **The witness as a small program or container** (`waict-witness.ts serve`, `docs/RUN_A_WITNESS.md`). | Two people other than the maintainer run one. |
| **Beyond web pages.** The manifest describes a set of files by hash, so the same log and decision may fit other releases: browser extensions, downloadable programs, package archives. To explore, not promised. | One release that is not a web page is logged and verified with the existing tools, and the steps are written up. |

## 4. Other operators

The trust model needs people other than the maintainer. Until they take part, nothing here
is watched by anyone but the maintainer: that proves the format, not the trust model.

| Item | Done when |
|---|---|
| **A log and witnesses run by others.** The witness side is ready to run (`docs/RUN_A_WITNESS.md`). | At least two witnesses, run by different people or organisations, cosign a public log for a month. |
| **A test against another tlog-witness implementation.** Submit this log's checkpoints to a witness not written here, and serve this witness to a client not written here. | Both directions are tested and the result, pass or fail, is recorded. |
| **The ML-DSA-44 cosignature against another implementation.** The signature encoding agrees with OpenSSL's; the signed bytes rest on our reading of the spec text until a second implementation is tested against `vectors/cosignature-mldsa44/`. | Tested against one, with the result recorded. |
| **A port in another language** that passes the vectors (`docs/PORTING.md`). | Written by someone else, and listed there. |

## 5. Toward browsers

The lasting path is the browser checking this itself, through the WAICT drafts
(`WAICT_ALIGNMENT.md`). This project's part there is post-quantum signatures, test vectors
and careful reading of the drafts.

- **Keep in step with the WAICT drafts.** Answer the proofs-spec questions in
  `proposals/waict-proofs-clarifications.md` with the editors, and keep the interop
  vectors current.
- **The post-quantum profile, as a standards-track proposal** to the WAICT working group
  (`proposals/waict-pq-signature-profile.md`). Done when the group has discussed it.
- **Identifiers.** Align the composite signature identifier with the IETF LAMPS
  composite-signature draft, and ask C2SP for a codepoint. `0xc0` and `0xc6` are
  self-assigned: the signed-note registry has no private-use range, so until one is
  registered, moving them to `0xff` plus an identifier (the registry's escape for longer
  identifiers) is the safe step. Deferred because it changes frozen vectors and every
  enrolled key.
- **Compare with Firefox's own WAICT implementation**, in development, once it can be
  turned on: run the same sites through both and publish where their verdicts differ.
- **The extension's end state.** When browsers check WAICT themselves, the extension
  becomes a test bed and a post-quantum add-on, not the main path. That is a good outcome.

## 6. Limits to close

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
- **Chromium, the rest.** Test what `docs/BROWSERS.md` lists as untested (an update of
  the extension, restored tabs, the debugging bar's cancel button, what the address bar,
  bookmarks and the new-tab page would preload with the setting off, another site's page
  restored from the back/forward cache in a tab that was let through) and branded Chrome,
  Edge and Brave by hand. The bar stays as long as reading a response's bytes in Chromium
  needs the debugger.
- **The memory a response takes.** The limit on what responses being read hold together
  counts each response once; checking one and passing it on copies it, so memory can reach
  a few times the limit (`SECURITY_REVIEW.md`, T3). Done when the copies are counted too,
  or fewer are made.

## Done so far

The full list is in `CHANGELOG.md`.

- **v0.21.1**: a withheld file's notice is kept in Chromium's session storage, so it
  survives the worker stopping (a crash, or Chromium stopping it) while it waits for its
  reload or just after it was shown (`SECURITY_REVIEW.md`, U1).

- **v0.21**: the four items v0.20 left are closed, each with a check that fails on
  v0.20's code where a browser can show it. Chromium turns its own preloading off (one
  more permission, `privacy`); a page restored from the back/forward cache is read again
  in both browsers; in Firefox a site's pages wait, after a start or during an enrolment,
  until its service workers are removed, and Chromium blocks a site before saving its
  enrolment; a withheld file's notice survives a crash of the Chromium worker (lost in 3
  of 24 probe rounds before, in none of 119 after); and the bytes received for
  responses being read are limited together (256 MiB). Of review round 5's eight points,
  six fixed in full, one in part and one documented and listed below (`SECURITY_REVIEW.md`,
  T1–T8).

- **v0.20**: preloading in Chromium closed for the cases a page can start (a site's
  `Speculation-Rules` header, and another site's page prefetching an enrolled site's page
  in a tab the extension was attached to). The issues from review round 4 closed: a
  response paused across a restart that cannot read the sites is refused, an enrolment
  Chromium cannot block is undone, damaged saved sites are found and can be set aside, a
  site whose service workers could not be removed is refused until they are, and the
  popup's status follows each navigation. Release builds carry no test code.
- **v0.19**: the issues from review round 3 closed, each first shown on v0.18's code and
  checked in both browsers: unreadable saved sites no longer turn checking off; the popup
  describes only the page a tab shows now; responses that stop or trickle are given up at
  a deadline; two cosignatures by default. Trust operations written down
  (`docs/RUN_A_WITNESS.md`).
- **v0.18**: witnesses sign with C2SP's ML-DSA-44 cosignature, alone or paired with
  Ed25519 (OpenSSL 3.5 derives the same keys and accepts our signatures, and we accept
  its: `npm run check:openssl`). The extension runs in desktop Chromium through
  `chrome.debugger`, with the same decisions as in Firefox. A red team of the whole open
  core, by the author, with AI help: eight findings fixed, each with a test.
- **v0.17 and before**: the Firefox extension; checkpoints signed Ed25519 and ML-DSA-65,
  valid only if both verify; returning visitors read only new entries (C2SP tlog-tiles
  entry bundles); a normative spec, conformance vectors, WAICT interop vectors and a
  second implementation of the verify decision; witnesses over the network (C2SP
  tlog-witness); public withdrawal in a site's own log; the Tamper Lab.

## Not planned

- Anything specific to the FadeLink product (chat, files, calls, accounts, billing). This
  repository is the mechanism only.
- A service run for this project that sees which pages people visit. Checking happens in
  the visitor's browser.
