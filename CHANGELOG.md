# Changelog

All notable changes to FadeLink Open Core. Pre-1.0: every version is a draft. Format
loosely follows Keep a Changelog. Entries carry no dates; they follow the tag trail,
published on GitHub since 14 December 2026.

## v0.21.1-draft
A withheld file's notice held when the Chromium worker stops (`SECURITY_REVIEW.md`, U1).
- **The notice survives the worker.** A notice waiting for its reload, or shown less than
  30 seconds before, was kept only in the Chromium worker's memory: if the worker stopped
  and the server had sent the changed bytes once only, the page came back checked afresh,
  with nothing to say a file had been withheld (the file was still refused). The notices
  are now kept in the browser's session storage before the reload is asked for, and a
  worker that starts again after a crash, or after Chromium stopped it, shows each one,
  still within 30 seconds of the refusal, with its own reload. In a probe, 10 rounds of
  each case in each Chromium build: lost in 40 of 40 on v0.21.0-draft's code, shown in 40
  of 40 with the fix; the file ran in none. An update, reload or disabling of the
  extension empties session storage, so a notice waiting then is still lost. Firefox is
  unchanged: its background page does not stop while the browser runs.
- **The Firefox manifest declares that the extension collects no data**
  (`browser_specific_settings.gecko.data_collection_permissions`, `none`), which
  addons.mozilla.org requires of a new add-on since November 2025. It sends nothing to
  anyone but the enrolled site it is checking. Firefox reads the key from version 140 (on
  Android, 142), so the extension now asks for Firefox 140 or later (it asked for 128;
  140.7 ESR is the version tested), and AMO's linter reports no errors or warnings.
- **Wording.** `SECURITY_REVIEW.md` now marks, where review round 4's items are listed,
  the ones v0.21 closed (S1 to S6).
- **Test builds** take `holdSwitch`: the message `test:holdReload` holds a withheld file's
  reload back, so a check can stop the worker before it is made. Release builds carry
  none of it. Both extension manifests at 0.21.1.
- **Tests 587 → 591.** **Browser checks 49 → 51** in Chromium and Chrome for Testing;
  Firefox's stay at 47.

## v0.21.0-draft
The four items v0.20 left (`SECURITY_REVIEW.md`, "The items left in v0.20"), and review
round 5 (not an audit) of this version before its release: of its eight points, six fixed
in full, one in part and one documented. Each of the
four has a check in a browser that fails on v0.20.0-draft's code, except the enrolment's
moment (unit tests, seen to fail on v0.20's engine).
- **The browser's own preloading is off (Chromium).** As its worker starts, the extension
  turns off Chromium's network prediction setting and keeps it off while installed: one
  more permission (`privacy`), and no preloading for any site in that profile. If another
  extension holds the setting, the settings page says so.
- **Back and forward.** A page of an enrolled site that Chromium shows again from its
  back/forward cache, unread, is reloaded once under interception; Firefox gets the
  site's pages with `Cache-Control: no-store`, which it does not keep in that cache. Going
  back or forward on an enrolled site now loads the page again.
- **Service workers after a start or during an enrolment (Firefox).** A site's workers
  count as not known to be gone until removing them has worked, from the start or from
  the moment the site is added; a page or frame of the site requested meanwhile waits for
  the removal.
- **Enrolment order (Chromium).** A site is added to the block rule before its enrolment
  is saved; if the rule cannot be updated nothing is saved, and if the save fails the site
  is taken off the rule again.
- **A withheld file's notice after a crash of the Chromium worker** is no longer lost: the
  restart's own reload no longer replaces it (lost in 3 of 24 probe rounds on
  v0.20.0-draft, in none of 119 rounds with a refused file after). A notice is kept
  until the load given it is the tab's page, for 30 seconds from the refusal at most.
- **The bytes received for responses being read are limited together**, at 256 MiB,
  besides each response's own limit, each counted once (the copies made checking and
  passing one on are not, so memory can reach a few times that). A response that would
  pass it is not read whole: a page gets a notice (`too_much_at_once`, not tampering), a
  file is withheld.
- **Review round 5** (`SECURITY_REVIEW.md`, T1–T8): Chromium no longer lets a tab through
  if turning its cache off or service workers aside fails; an allow-rule update that fails
  with its fallback is retried on a timer (the moment after a detach, before the browser
  drops the tab's rule, stays, and is documented); the byte limit's wording above (the
  copies are not counted: documented, on the roadmap); `scripts/verify-release.ts` hashes listed files
  as they arrive instead of holding eight at once, and reads the manifest, checkpoint and
  entries as strict UTF-8, as the extension does; a waiting notice expires 30 seconds from
  the refusal even if never shown; Firefox drops a page's policy header on every end of a
  response; the build's `--out` guard no longer counts source maps as its own.
- **Smaller:** a page paused across a restart of the Chromium worker, before the worker
  had the tab back, was judged as one of its files (refused, never let through); it is now
  judged as a page. Test builds take a read size, a held-bytes limit and a start-up
  removal delay (`src/testHooks.ts`); release builds carry none of them. The browser
  harness waits until Chromium has written its DevTools port file whole (a soak run read
  it half-written once). Both extension manifests at 0.21.0.
- **Tests 574 → 587.** **Browser checks 44 → 47** in Firefox and **46 → 49** in
  Chromium and Chrome for Testing.

## v0.20.0-draft
Preloading in Chromium, and fixes from review round 4 (not an audit) of v0.19.0-draft and
its two follow-up passes (`SECURITY_REVIEW.md`, "Preloading, and review round 4").
- **Preloading (Chromium).** A page's speculation rules could have Chromium prefetch a
  changed page of an enrolled site outside the debugger, and a link then showed it without
  it being read. The `Speculation-Rules` header is now taken off what an enrolled site
  sends, and a tab is let through only to the origin of the page it shows, decided on that
  page's response before any of it reaches the tab. Tested in Chromium 144 and Chrome for
  Testing 156; on v0.19.0-draft both changed pages ran (Chrome for Testing 156).
- **A restart that cannot read the sites (Chromium).** A response already paused in a tab
  the extension was attached to is refused if the block rule, as the browser kept it,
  names its host. Before, it was passed on as an unknown site's.
- **An enrolment that cannot be saved, or that Chromium cannot block, is undone**, the
  site's earlier record restored, and the settings page says so. An allow-rule update
  Chromium refuses removes every allow rule (tabs blocked, not let through) until the next
  one works.
- **Damaged saved sites.** A stored site is checked field by field (an origin as an
  enrolment writes it, keys as text, a log state with a whole-number size and a 32-byte
  root); one that is not makes the list damaged. Damaged data
  (not a failed read) can be set aside from the settings page, after confirming; it is kept
  under its own key, and every site is enrolled again.
- **Service workers that could not be removed.** The site's pages that reach the
  extension are refused (`workers_remain`), and removing the workers is tried again on
  each, until it works; Firefox also tries as a page is requested, and stops it if they
  are still there.
- **The popup's status follows each navigation**, within a site too; a page whose response
  arrived before a newer navigation started no longer sets the tab's status or badge, nor
  takes a notice waiting for the newer load.
- **Release builds contain no test code** (the build puts `src/testHooks.release.ts` in
  place of the test hooks), checked by `tests/extensionBuild.test.ts`.
- **Smaller:** Chromium's reads give up on a stream that never opens or closes; the build
  refuses to empty an `--out` folder holding anything a build does not write; `npm run
  preflight` (its history check) also walks every commit's files: their names, sizes and
  contents, each version under every path it had; `scripts/verify-release.ts --min-witnesses`; both
  extension manifests at 0.20.0.
- How the code and its reviews were done is stated once, in `GOVERNANCE.md` ("How this is
  built"); the reviews are numbered as rounds.
- `README.md` and `GOVERNANCE.md` say where the project comes from: it is part of the
  FadeLink platform, its verifiable-delivery core extracted and published for public use;
  it works on its own, and the rest of the platform stays proprietary.
- **`ROADMAP.md` rewritten** around what it takes for others to depend on this: project
  health first (CI that has run, a versioned spec with a compatibility promise, logged
  releases, a second maintainer, an independent review, a neutral home), then adoption
  tooling, reusable pieces, other operators, the browser path and the known limits. Each
  item says when it is done.
- **Tests 561 → 574.** **Browser checks 40 → 44** in Firefox and **41 → 46** in Chromium and
  Chrome for Testing.

## v0.19.0-draft
Fixes from review round 3 (not an audit), of v0.18.0-draft (`SECURITY_REVIEW.md`,
"Review round 3"). Each of its four issues was first shown on v0.18.0-draft's code and is now
checked in Firefox and Chromium.
- **Unreadable saved sites no longer turn checking off.** If the extension cannot read its
  enrolled sites at start, it judges nothing, saves nothing and enrols nothing (before, it
  went on with an empty list: the sites ran unchecked, Chromium dropped its block rule,
  and the next enrolment saved over the stored list). It retries every 30 seconds and
  from the settings page, and says so in the toolbar, popup and settings page. Chromium
  keeps blocking the sites enrolled before; Firefox, which keeps no other record of them,
  holds every page until the sites can be read (`docs/BROWSERS.md`). Firefox also no
  longer answers the settings page before the sites are loaded.
- **The popup describes only the page a tab shows now.** It sends the tab's address, and
  a result is shown only for that origin while the site is still enrolled; navigating to
  another origin, or forgetting the site, clears the result and the badge. A file withheld
  from another site's page no longer badges or reloads that tab.
- **Read deadlines.** A page or file that stops arriving (30 seconds; in Chromium, less
  than one 64 KiB read in that time) or is not complete within 5 minutes is given up: a
  page gets a notice (`too_slow`, "could not be read whole", not tampering), a file is
  withheld. `VERIFY_LIMITS.responseIdleMs` and `responseTotalMs`.
- **Two cosignatures by default in the settings page.** "Cosignatures required" starts at
  2; 1 must be chosen. A number the enrolled witness keys could never give (counted as
  SPEC §10 counts witnesses) is refused at enrolment. `docs/RUN_A_WITNESS.md` now says
  what makes witnesses independent and how log and witness keys reach visitors and are
  rotated. The library default (`MIN_WITNESSES = 1`) is unchanged: it decides the verdict
  for sites already enrolled and for the vectors.
- **Found by the new checks, fixed:** in Chromium the settings page and popup used the
  browser's own `browser` when it provides one (Chromium 144 and Chrome for Testing 156
  both do), which returns the worker's errors as values: a refused enrolment read "Added"
  and nothing was enrolled. They now always use the build's own shim.
- **Found by the new checks, known, left for a later version:** after a crash of the
  Chromium worker, a file refused while the restart's own reload of the tab is under way
  can leave no notice: that load takes the waiting notice, then the reload the refusal
  asked for replaces it. The file is still refused and nothing runs; the person may not
  be told. v0.18 behaves the same (`SECURITY_REVIEW.md`).
- **Test builds** (`build.mjs --test '<json>'`): shorter read deadlines and a switch
  that makes loading the saved sites fail, for the browser suite. A
  release build never turns them on (`TEST` is null there).

## v0.18.0-draft
Witnesses use C2SP's post-quantum cosignature, the extension runs in Chromium too, and
the whole open core had a red team.
- **ML-DSA-44 witness cosignatures** (C2SP tlog-cosignature, registry byte `0x06`;
  SPEC v0.6-draft §6a). FIPS 204 ML-DSA-44, pure with an empty context, over the
  `CosignedSubtree` bytes: label, cosigner name, timestamp, origin, `0`, tree size, root.
  It replaces this project's own `0xc4` (Ed25519 + ML-DSA-65 over `cosignature/v1`),
  which no longer parses; `waict-witness new-key` makes ML-DSA-44 keys by default, and
  `--alg hybrid` stops with what replaced it.
- **The pairing rule** (SPEC §10 step 2, both implementations). A witness may hold an
  ML-DSA-44 key alone or paired with an Ed25519 key under the same name. A name with an
  ML-DSA-44 key enrolled counts only on a fresh `0x06` line, and also needs a fresh `0x04`
  line if Ed25519 is enrolled too; neither line alone stands in, and the pair is one
  witness. The witness CLI takes `--key` and `--witness-key` more than once, answers with
  every line, and `submit` fails unless every key's line is valid.
- **Checked against OpenSSL.** `npm run check:openssl` (OpenSSL 3.5 or later): OpenSSL
  derives the same key from the vector's seed, verifies our signature, refuses a one-bit
  change, and signs a line both of our implementations accept. That checks the ML-DSA
  encoding; the `CosignedSubtree` layout is from the spec text, and C2SP publishes no
  vectors. New frozen vector `vectors/cosignature-mldsa44/` replaces
  `vectors/cosignature-hybrid/`.
- **"Private-use" was wrong.** The signed-note registry has no private-use range, so
  `0xc0` and `0xc6` are now described as self-assigned and unregistered. Moving them to
  `0xff` plus an identifier is on the roadmap.
- **`0x06` has two meanings**, C2SP's ML-DSA-44 and WAICT's Ed25519
  `waict-cosignature/v1`. A test each way shows neither is accepted as the other, and the
  question is clarification 12 in `proposals/waict-proofs-clarifications.md`. The
  post-quantum profile proposal now suggests C2SP's form for WAICT's witness cosignature.
- **A witness key counts when any of its lines is valid and fresh** (SPEC §10 step 2). The
  two implementations disagreed when one key had a stale line before a fresh one.
- **A red team of the whole open core** (`SECURITY_REVIEW.md`, "Red team (v0.18)"), with
  differential fuzzing of the two §10 implementations (`scripts/fuzz-policy.ts`, 1,500
  mutants in the suite) and timing of every parser at its input cap. Fixed:
  - `entries` that are not a list of strings are `log_mismatch` (they threw, or read as an
    unreachable log);
  - `verify-release` caps each response's decoded bytes and its time, and follows no
    redirects (a 1 MiB gzip bomb reached 3.2 GiB);
  - the witness server cuts off slow clients;
  - the HTML scanner is linear (it went quadratic in V8 once optimised: 78 s for 512 KiB)
    and finds the exact script body after "İ" (it was off by one per "İ");
  - a valid leaf is at most 65,535 bytes of UTF-8 (SPEC §8), the most an entry bundle
    carries, so both ways of reading a log agree, and the bound is checked before parsing.
- **Chromium.** The extension also runs in desktop Chromium (it needs 125 or later;
  tested in 144 and 156), through `chrome.debugger` (`src/chromium.ts`), with the same
  decisions as in Firefox, which now live in `src/engine.ts`. A `declarativeNetRequest`
  rule blocks the enrolled sites in every tab the debugger is not attached to; in
  attached tabs every response is paused and read before the page gets it. The rule
  matches the hosts with their subdomains, on any scheme or port; a tab navigating to
  any of those is attached, and what is not of an enrolled origin loads unread. It shows
  a debugging bar while it runs. Build it with
  `npm run build:verify:chromium`, test it with `npm run test:browser:chromium` (36
  checks in Chromium 144 and Chrome for Testing 156). `docs/BROWSERS.md` covers every
  browser: Safari, the browsers on iOS and Chrome on Android cannot run it.
- **A cached copy no longer keeps a site blocked** (red team R8). A script's address
  fetched passively, answered with tampered bytes and a long cache life, kept the site
  blocked after its server sent the right bytes again (the tampered bytes never ran).
  After refusing a file the extension now clears the cache before reloading; Firefox can
  only clear every site's.
- The browser harness is `tests/browser/extension.ts` (was `firefox-extension.ts`) and
  runs either browser. New checks: a shared worker, which belongs to no tab, runs when
  listed and never runs when tampered; the cache, as above; a script from the same host
  on another port never loads; a subdomain of an enrolled host loads as an ordinary site;
  the enrolled origin written with a user name (`http://u:p@host/`) is checked; and in
  Chromium, the extension crashing while a checked page loads a tampered script. Firefox
  35 checks.
- Policy vectors 71 → 83 (the pairing rule, a key with a stale and a fresh line, entries
  that are not a list, the leaf size bound); ML-DSA-44 in the CBOM; Firefox with an
  ML-DSA-44 witness.

## v0.17.0-draft
A site can withdraw, witnesses work over the network, and the verify decision is written
twice.
- **Withdrawal** (WAICT's `emergency_opt_out` manifest; SPEC v0.5-draft §8, §10 step 8).
  `waict-log.ts withdraw` logs, as the site's newest release, a manifest that lists no
  code. A verifier judges it only after every other check passes, and only as the site's
  own newest current release: one logged as `generic`, or one that lists code, is
  `bad_manifest`; one replayed after the site logged a newer release is `outdated`. Even
  then it is a refusal, `withdrawn`, never an acceptance: no page runs, and the verifier
  never stops checking on its own. The extension shows its own notice, and its popup
  offers "Stop checking this site", which is the visitor's decision. A withdrawal does not
  revoke the releases before it. The whole-log and incremental paths share the decision,
  and the equivalence property test now generates withdrawals.
- **Witnesses over the network** (C2SP tlog-witness, editor's copy read 2026-12-09).
  `waict-witness.ts serve` answers `add-checkpoint` with a cosignature, or with 400 / 403
  / 404 / 409 / 422 as the spec says, and records what it signed durably before it
  answers; `GET <hex sha256(origin)>/checkpoint` serves the latest. `submit` is the log's
  side: it learns the witness's size from its 409, sends a consistency proof, verifies
  the answer and merges it. The rules live in the core (`witnessProtocol.ts`), pure. A
  composite-trusted log needs a composite signature here too.
- **§10 written twice.** `scripts/independent-verifier.mjs` now decides the whole policy
  (`evaluatePolicy`, no core imports). New `vectors/policy/` (71 cases, outcomes written
  by hand; the generator refuses to write unless the reference agrees). Seven deliberate
  mistakes in the second implementation are each caught. Writing it found SPEC silent or
  vaguer than the reference on eight points, now stated in SPEC v0.5-draft: malformed
  entries, what a valid leaf is, the *first* matching leaf (what keeps a revocation
  permanent), revocations from anywhere in the log for step 7, checkpoint grammar and
  canonical base64, key names in bytes, which key algorithms count where, and 43-character
  manifest hashes. **Reference changes:** a malformed entry is now reported before the
  manifest is judged (still `log_mismatch`); key names are limited to 256 *bytes*, as SPEC
  always said.
- **Tamper Lab:** 16 cards, 14 of them attacks (a *Withdrawal* group: a forged, a replayed and a real one).
  The README links the hosted page; `npm run lab` builds it and prints a `file://` link.
  Fixed a build break: the bundled script was inserted with `String.replace` as a
  replacement *string*, where `$&` means "the matched text", and this version's minified
  code contained one. A test now builds the real page and checks its script against the
  CSP hash, and the Firefox harness opens it from disk and checks every card.
- **Fixes:** `submit` sends only the log's own signature lines (other post-quantum
  cosignatures would have exceeded a witness's 64 KiB limit at about a dozen witnesses).
- **Publishing:** repository URLs in `package.json` and `CITATION.cff`; the Lab is first
  published as a prebuilt page, and `pages.yml` is manual until CI has run on GitHub.
- **Tests 423 → 527.** **Browser checks 26 → 30:** a withdrawal is
  refused as `withdrawn` with its notice; a replayed one is `outdated`; the release that
  replaced it runs; the Tamper Lab from `file://`. Removing the newest-only rule fails
  exactly the replay check; removing step 8 fails both withdrawal checks.

## v0.16.0-draft
Ready to launch: a demo anyone can run, and ways for others to take part.
- **Tamper Lab** (`site/lab`, `npm run build:lab`, published by `.github/workflows/pages.yml`):
  one self-contained page that runs 12 attacks and an honest server through the real verifier, on a demo log
  built with fresh hybrid keys, plus a free-play editor. Its own CSP forbids network
  requests. `tests/tamperLab.test.ts` pins every card's verdict.
- **Core:** `hybridSignatureHalves()`, a diagnostic that reports each half of a `0xc0`
  signature (never used for a decision).
- **Taking part:** `BREAK_IT.md`, `docs/RUN_A_WITNESS.md`, `docs/PORTING.md`, `ROADMAP.md`,
  `CITATION.cff`, issue and pull request templates; the README opens as a front page.
- **Publishing:** `npm run preflight` checks files and history for what must not go
  public; GOVERNANCE.md's checklist gains Pages, preflight and the BREAK_IT promise.
- **Tests 407 → 423.**
- **Browser checks 22 → 26:** a visitor more than 32 bundles behind reads the whole list
  once and is then back on bundles; a stored v0.14 `{size, root}` anchor upgrades to a
  view, and one that disagrees with the log is still refused (`forked`). Each fails with
  its guard removed.

## v0.15.0-draft
Closes what was still open in the open core after review round 2.
- **Log scaling (A4): a returning verifier reads only what is new.** The extension
  remembers a view (the tree's Merkle frontier, O(log N) hashes, plus its own site's
  leaves) and reads only the entry bundles appended since, in the C2SP tlog-tiles
  entry-bundle layout (hash tiles not served). Same decision as the whole-log check, by
  a property test; a fork that grew is named `log_mismatch` instead of `forked`. At 100k
  entries, 10 new: 42 KiB instead of 28.5 MiB. First contact is still O(N). The log CLI
  writes and prunes the bundles crash-safely; `recover` repairs them. **SPEC v0.4-draft**
  (§9 item 4, §10b); new vectors under `vectors/tiles/`, reproduced by the independent
  verifier. New core API: `checkCheckpoint`, `evaluateFull`, `evaluateIncremental`,
  `viewProblem`, the frontier and bundle helpers; `evaluate()` is unchanged. A log that
  serves no bundles yet (written before v0.15): the extension reads the whole list
  instead. **Operators:** run `waict-log.ts recover` once on an existing log to write
  its bundles; serve `entries.json` *as* `<logPath>/entries`, `checkpoint` and `tile/…`
  as they are, and nothing else from the log directory.
- **Report channel:** GitHub private vulnerability reporting (also for conduct reports);
  no address published. `GOVERNANCE.md` gains a *Before publishing* checklist.
- **`npm run ci:local`:** the CI workflow's steps in a clean, digest-pinned container.
- **Browser checks 18 → 22:** a log with no bundles falls back to the whole list; WebAssembly does not compile; a tampered `import()` module
  and a tampered module-worker import are blocked; a module worker's other-origin import
  is never fetched. (Plus 3 log-scaling checks: 15 → 18.)
- The options page warns on a site that needs only one witness.
- **Tests 377 → 407.**

## v0.14.0-draft
Fixes from review round 2 (B1–B7 in SECURITY_REVIEW). B1, B3, B4, B5 and B6 were
shown failing on the old code first; B2's await and B7 rest on code review (B7 also on a
Firefox probe). Several of its items were already fixed by v0.13.0 and are recorded as
such. None allows code execution or key compromise.
- **B3 (High, the most serious) — no other-origin code through frames or workers.**
  v0.13.0's `frame-src 'self'` was bypassed by one level of nesting; workers could
  `importScripts` another origin and `eval`; an SVG frame ran script (all shown in
  Firefox). Other-origin script/frame/object/xslt asked for by an enrolled page, frame
  or worker is now cancelled; listed same-origin frames get the CSP (non-HTML frames
  refused); enrolled-origin scripts carry the policy as a header (a worker's policy).
  **Behaviour change:** SVG/PDF/other non-HTML frames on an enrolled site are refused.
- **B1 (High) — a witness policy that would fail open is refused** (`bad_policy`, SPEC §10
  step 0): `minWitnesses` 0/NaN/fraction, an infinite age, a non-finite clock. Enrolment
  and `--preset` refuse them. SPEC: run ≥ 2 operationally independent witnesses.
- **B2 (High) — the log anchor is stored before the page is released**, through one
  serial save queue; `storage_failed` otherwise. Firefox: an older log is refused after a
  browser restart (fresh-profile control accepts it) — evidence of persistence; the await
  itself is code-review evidence.
- **B4 (Medium) — log and witness CLIs are crash-safe and single-writer**: lock file,
  atomic writes, entries before checkpoint, new `waict-log.ts recover`, witness state
  saved before its signature is published, merged cosignatures. (Old CLIs: six
  concurrent appends kept one leaf.)
- **B5 (Medium) — `--reproducible` needs a clean checkout at the commit**; new
  `--expect-manifest` to rebuild and compare against a logged leaf.
- **B6 (Low) — the manifest builder refuses symlinks and non-regular files** (a FIFO used
  to hang it).
- **B7 (Low) — nothing is judged before the enrolled sites load** (startup window).
- **Tests 355 → 377**; browser checks 7 → 15.

## v0.13.0-draft
Fixes from review round 1, of v0.12.0-draft; each claim was checked against the code
first. None allows code execution or key compromise. Recorded in SECURITY_REVIEW as
A1–A6 and (a)–(c).
- **A2 (Medium, the most serious) — one log check at a time per origin.** Two
  overlapping navigations could evaluate against the same old anchor and commit in
  either order, rolling the anchor back or forking it. New `logAnchor.ts`: `KeyedQueue`
  (per-origin critical section from reading the anchor to committing it) and
  `advanceAnchor` (never backwards: `rolled_back`; never sideways: `forked`).
- **A3 (Medium) — every read from an enrolled origin is bounded.** New `limits.ts`:
  `VERIFY_LIMITS` (15 s deadline; manifest 8 MiB, checkpoint 1 MiB, entries 32 MiB,
  document 16 MiB, resource 64 MiB), `fetchCapped`, `ByteBudget`. Over a cap fails closed;
  an oversized log refuses as `log_too_large`.
- **A1 (Low–Medium) — cross-origin frames refused.** The verified page's CSP now carries
  `frame-src 'self'`. **Behaviour change:** third-party iframes (players, maps, payment
  frames) do not load on an enrolled site.
- **A5 (compatibility) — WAICT manifest fields.** Unknown top-level fields are ignored
  (WAICT: they MUST be), `url_hashes` may be absent, and every WAICT-defined field is
  validated. SPEC §8. The independent verifier treats an absent hash map as empty too,
  and a cross-verifier test checks both agree.
- **A6 — real-browser tests.** `npm run test:browser` runs the built extension in
  headless Firefox over WebDriver BiDi (no new dependencies; skips without Firefox):
  7 checks, including V1, F1 and A1. **F2 is now confirmed in Firefox 140.7 ESR** — the
  `Service-Worker` header reaches `onBeforeSendHeaders` and the fetch is cancelled before
  it is sent. A negative control (that cancel disabled) lets the worker register and the
  check fail, so the header path is what blocks it.
- **A4 (design limit) — measured.** `scripts/bench-evaluate.ts`: 100k log entries =
  28.5 MiB and ~1.6–1.9 s per check. Redesign options are recorded for the maintainer; no
  protocol change.
- **(c) — what the log proves about a build.** Docs and CLI messages now say the leaf's
  `commit` and the stamp's `reproducible` are the builder's claims. Wording only.
- (a) stale hashes: already false (`check-sync` 79/79). (b) a private vulnerability-report
  channel: **still open — the maintainer's decision.**
- Stale counts corrected in README and SECURITY_REVIEW. **Tests 341 → 355**, plus 7
  browser checks.

## v0.12.0-draft
Three more review findings in the Verify extension and the CLIs; none allows code
execution or key compromise.
- **F1 (Low) — the manifest URL must stay on the site's origin.** The extension resolved
  the header's `manifest="…"` with `new URL(path, origin)`, so an absolute or `//host`
  value made it fetch any host the server chose. New `manifestUrl()` applies the log
  path's rule and also refuses absolute URLs outright (SPEC §9 says the value is a path);
  the extension refuses `bad_manifest_url` before any fetch, the CLI exits non-zero.
  **Behaviour change:** absolute manifest URLs are refused.
- **F2 (Medium) — service workers refused at any path, not only `/sw.js`.** What a worker
  serves never reaches the response filter (Bugzilla 1817450), so a worker at another
  path would have served pages the verifier never saw. Any fetch carrying the
  `Service-Worker` request header is now cancelled for an enrolled origin and its workers
  are purged. Type-checked and built, **not exercised in a browser**; it depends on
  Firefox exposing that header to `onBeforeSendHeaders`.
- **F3 — key roles checked where keys are entered** (`parseRoleKey`: logs `0x01`/`0xc0`,
  witnesses `0x04`/`0xc4`) at enrolment and in the CLIs. `evaluate()` and the frozen
  policy vectors are unchanged.
- Docs: SECURITY_REVIEW records F1–F3; `max-age` persistence is described as superseded
  by enrolment (an enrolled site is pinned until unenrolled), not missing; SPEC §9 states
  the verifier's manifest-URL rule.
- **Tests 332 → 341.**

## v0.11.0-draft
- **Document integrity enforced (review findings V1–V4).** **Behaviour change:** the
  navigated document must be the release's, and unlisted documents are refused.
  - **V1 (High)** — the Verify extension never hash-checked the main document, so a
    malicious server could change a page's HTML under a "verified" badge (not code
    execution: the CSP still blocked unapproved scripts). **V2 (High)** —
    `verify-release` only read the header from `/` and checked `/index.html`, so a
    server could serve honest bytes there and different HTML at `/`. **V3 (Medium)** —
    unlisted documents were accepted, though WAICT makes `mode-document` an active
    category. **V4 (Low)** — `fallback_hashes` was accepted unvalidated.
  - New `documentVerdict` (SPEC §10a), WAICT's order: `fallback_hashes` → exact
    `url_hashes` key → (only for a path ending `/` with no exact key) `path+index.html`
    → `missing_from_manifest`; failures named `no_manifest_match` /
    `missing_from_manifest`. The extension runs it on the raw bytes before decoding,
    before CSP injection, and before the log anchor or accept list can change; the CLI
    checks `/` and every listed directory index. WAICT's tombstone-manifest step is
    deliberately not applied. Per-request (server-rendered) HTML is now refused.
- **`0xc6` role-specific key salt** (`fadelink/hybrid-waict-cosignature/v1`): one seed
  now yields unrelated `0xc0`/`0xc4`/`0xc6` keys. The four frozen `0xc6` files were
  regenerated under the pinned `@noble/post-quantum` 0.2.0 (deterministic `0x06` lines
  came out byte-identical). Signing side only.
- **Canonical domain or refuse:** the CHWP verifier rejects a `policy.domain` that is not
  already the canonical WHATWG host as `bad_domain` (never rewrites it).
- **CI pinned** to commit SHAs (`actions/checkout`, `actions/setup-node` v4.4.0) with a
  read-only token — pinned, never executed (no remote).
- **SPEC:** §10 step 2 now states the connected-component witness count (it still
  described the superseded greedy rule); §8 lists and validates `fallback_hashes`;
  §10a is the normative document rule; §12 records the `0xc6` salt and `bad_domain`.
  WAICT_ALIGNMENT no longer says the `ChainHeadWithProof` layer is unimplemented.
- **§10a conformance vectors:** `vectors/document/` — 13 deterministic SHA-256 cases whose
  expected verdicts are written from the SPEC; both the reference and the from-scratch
  `independent-verifier.mjs` (new `documentVerdict`, no core imports) must match them.
- `inline.ts` header no longer claims pages are rendered per request: the template and
  flight-data rules now apply only inside a listed, byte-exact document.
- **Tests 308 → 332.**

## v0.10.1-draft
- **Mixed-enrollment witness counting — fixed on BOTH trust paths (found in review).**
  No-downgrade had only been enforced for a hybrid-*only* enrollment. A witness enrolled
  as both classical and hybrid could be **downgraded** (a forged classical line counts)
  or **double-counted** (its two keys count twice toward `minWitnesses`); the greedy count
  was also order-dependent and over-counted `[A/K1, A/K2, B/K2]`.
  - New `witnessCount.ts`: `distinctWitnessCount` counts **connected components** of the
    name↔key graph (union-find) — a rotation (one name, two keys), an alias (one key, two
    names), or a chain of both is one witness; order-independent.
  - `policy.ts` (`0x04`/`0xc4`) and `chainProof.ts` (`0x06`/`0xc6`) both now apply the
    no-downgrade filter (drop a name's classical entries when it has a hybrid one) and
    count components. SPEC §10 / §12 and SECURITY_REVIEW already claimed this on the WAICT
    path; it is now actually enforced there.
- **Frozen `0xc4` vector** (`vectors/cosignature-hybrid/`, self-generated, verify-only) +
  an independent check (`verifyOwnLogCosigHybrid`, no core imports) so §6a is evidenced
  against `@noble` drift, not only by in-process round-trips.
- **Tests 299 → 308** (`witnessCount.test.ts` + mixed-enrollment cases + the `0xc4` vector).

## v0.10.0-draft
- **Post-quantum witness cosignatures (`0xc4`) on the own RFC-6962 log.** Owner-authorised
  **open-core fork** of the shared crypto (`note.ts`/`cosignature.ts`/`policy.ts`), closing
  the "own-log witnesses are classical" gap. Main keeps Ed25519 witnesses by design; a
  main→open-core port must preserve `0xc4`.
  - `0xc4` is the hybrid (Ed25519 + ML-DSA-65, both-must-verify) counterpart of `0x04`,
    over the same `cosignature/v1` statement, with a **role-specific** HKDF salt
    (`fadelink/hybrid-cosignature/v1`) and ML-DSA context (`fadelink/cosignature-hybrid/v1`)
    — domain-separated from `0xc0`/`0xc6`. Role-separated: `0xc4` is a witness only, never
    a log signer; `0xc0` is never a witness.
  - **Mixed-enrollment policy:** a **witness no-downgrade** rule (a name enrolled `0xc4`
    ignores its `0x04` entries, so a stripped-to-Ed25519 line can't satisfy it) and
    **distinct-witness counting** (a cosignature counts only if neither its name nor its
    key was already counted — one key under two names, or one name under two keys, counts
    once). The anti-split-view guarantee is post-quantum only when every counted witness
    is `0xc4`.
  - **Runnable:** `waict-witness --alg hybrid` mints/cosigns; a hybrid-witness end-to-end
    case (mint → cosign → verify) in `waictEndToEnd.test.ts`.
- **Tests 289 → 299** (`tests/pqWitnessCosign.test.ts` + the e2e hybrid case). `0xc4` is
  private-use, unregistered, with no external vectors; SPEC §4/§6/§10 updated.

## v0.9.0-draft
- **Honest-gaps pass + conformance vectors for the vector-less layers.** Addressed the
  documented gaps directly, fixing what is fixable in scope and reframing the rest
  accurately rather than faking closure:
  - **WAICT integrity coverage** reframed: the synthesised CSP (no `unsafe-eval`,
    `wasm-unsafe-eval`, `unsafe-hashes`, or `unsafe-inline` in `script-src`; `object-src
    'none'`; `base-uri 'none'`) makes eval, wasm, inline handlers, objects and
    external/other-origin scripts **fail-closed**, and service workers *are* unregistered
    and sub-frames *are* filtered. The gap is **compatibility** with WAICT's extra hash
    *categories*, not a security hole. (Corrected an earlier list that wrongly called
    SW/iframes unimplemented.)
  - **Larger-`N` fork**: documented the witness quorum as the *designed* defence and
    filed **Q10** (does WAICT define a cross-version consistency proof; what must a
    witness check?).
  - **Vectors (gap with real code leverage)**: promoted the frozen `ChainHeadWithProof`
    and `waict-cosignature` fixtures to `vectors/waict-chwp/` and
    `vectors/waict-cosignature/` with provenance (self-generated, NOT upstream); the
    from-scratch `independent-verifier.mjs` (no core imports) now re-verifies the
    `0x06`/`0xc6` cosignature vectors. Filed **Q11** requesting official vectors and
    offering these. Honest framing: consistency evidence, not cross-implementation interop.
  - Not fixable in scope and left documented: independent third-party audit (roadmap);
    the own-log `0x04` witness cosignatures (closing it needed crypto shared with the product; done in v0.10.0);
    no live WAICT service.
- **Tests 286 → 289** (independent cosignature-vector checks). check-sync 63 → 67 files.

## v0.8.0-draft
- **Second red-team round, by the author, with AI help — equivocation detection +
  hardening.** An automated scan by a local language model produced **20 leads, 0
  confirmed** (each checked by hand). All code changes below came from review and touch
  only `chainProof.ts` and `waictCosignature.ts`.
  - **Equivocation now detected (same-`N` gap from v0.7.0 closed).**
    `ChwpPolicy.lastAccepted` now carries `{tdomain, treeSize, root?}`; a
    **fully-verified** head **from that same log** at an already-accepted `treeSize`
    committing to a **different** root returns `status: 'equivocation'`. Checked only
    *after* inclusion + cosignatures, so the alarm is not attacker-forgeable (a forged
    conflicting root is `rejected`, not `equivocation`). The anchor is **bound to its
    `tdomain`** so an honest *different* trusted log at the same `N` is not cross-flagged,
    and `ok`/`tombstone` now **return the verified `root`** for the next anchor. (A fork
    at a *larger* `N` is still only caught by the witness quorum — see `SECURITY_REVIEW`.)
  - **Exact composite-key length guard** in `verifyWaictCosignatureHybrid` (rejects any
    key not exactly `32 + 1952 = 1984` bytes before slicing).
  - **Cross-protocol replay test:** a real `0xc0` hybrid *note* signature is rejected by
    the `0xc6` cosignature verifier (four independent separations confirmed end-to-end).
- **Supply-chain sweep:** `npm audit --omit=dev` 0 vulnerabilities; `semgrep`
  (`p/javascript` + `p/secrets`) 0 findings; commit authorship is the neutral
  `dev@fadelink.local` (no personal email in tree or history).
- **Tests 279 → 286.** See `SECURITY_REVIEW.md` for the full round.

## v0.7.0-draft
- **Red-team hardening + a security review**, by the author, with AI help. It found and
  fixed real bugs in the v0.6.0 `chainProof.ts` verifier:
  - **CRITICAL — tombstone kill switch:** `verifyChainHeadWithProof` returned
    `tombstone` *before* inclusion/cosignature checks, so a forged all-zero CHWP
    disabled WAICT for a target. Now honoured **only after** inclusion + cosignatures
    + freshness. **Not** filed publicly: this is routed as a **private** responsible
    disclosure to Mozilla first, not added to the public clarifications file.
  - **Freshness + rollback:** `ChwpPolicy` now takes `now`, `maxCosignatureAgeSeconds`,
    a future-slack, and optional `lastAccepted.treeSize` (stale/rolled-back → rejected).
  - **Malleability:** strict note-text parse (no `"07"`/`"0x7"`/`""` tree sizes, exact
    first line); witness threshold now counts **distinct keys**, not names; the MPT leaf
    is hashed over the **received** head bytes; `parseChainHeadWithProof` raises only
    `ChwpMalformedError`.
  - **API note:** `ChwpPolicy` gained required `now` + `maxCosignatureAgeSeconds` (breaking).
- **Strict Ed25519 now tested** (`tests/ed25519Strict.test.ts`): a vendored 77-vector
  Wycheproof subset (`vectors/wycheproof-ed25519-strict/`, Apache-2.0) — all 8
  `SmallOrderPublicKey` forgeries rejected, every invalid rejected, valids accepted;
  plus a constructive non-canonical-`S` check. `verifyInclusion` now enforces 32-byte
  key/value/root.
- **Reliability:** seeded mutation **fuzzing** of the parsers/verifiers
  (`tests/waictFuzz.test.ts`) — no crafted input verifies, no raw exception escapes.
- **Cross-version check:** the `0xc6` ML-DSA half verifies under @noble 0.2.1's native
  `verify(pk,M,sig,ctx)` → confirmed standard FIPS-204 external.
- Added `SECURITY_REVIEW.md` (honest self-review, not an independent audit). 279 tests,
  typecheck clean, full clone-verify. Main FadeLink untouched.

## v0.6.0-draft
- **A complete, runnable WAICT transparency verifier — post-quantum — and the first
  CHWP test vector.** New, additive modules (RFC-6962 log and `0xc0` note unchanged):
  - `packages/core/src/waict/chainProof.ts` — WAICT's `ChainNode`/`Entry` hashing and
    serialization ("Hash Computations", `waict-apis.md`) and an **end-to-end
    `ChainHeadWithProof` verifier** (`waict-proofs.md` steps 1–5): parse → extract root
    from `signed_prefix_root` → trusted-tdomain → tombstone → resource-hash → MPT
    inclusion → cosignatures. **Enforces the witness trust policy** (≥ `minWitnesses`
    distinct trusted cosigners; a hybrid-enrolled witness satisfied ONLY by `0xc6` —
    no-downgrade now enforced, closing v0.5.0's caller-contract caveat).
  - `tests/waictChainProof.test.ts` (11): end-to-end accept + wrong-resource,
    untrusted-tdomain, tampered-head, tampered-proof, insufficient-witnesses,
    stripped-cosignature, bare-`0x06`-under-hybrid, truncated, trailing-bytes, tombstone.
  - `tests/fixtures/waict-chwp.json` + `tests/waictChwpFixture.test.ts` — a frozen CHWP
    (carrying a `0xc6` cosignature) that fails if the ML-DSA library interface drifts;
    the first end-to-end CHWP vector, which WAICT ships none of.
  - `tests/waictMptProperty.test.ts` — seeded randomized reliability test: over random
    key/value sets every leaf proves + verifies, and any single-bit tamper is rejected.
- **Spec-ambiguity contribution**: `proposals/waict-proofs-clarifications.md` — 9
  file:line-referenced clarification questions found while implementing (proof system,
  leaf value, note-vs-cosigned-message, transport, serialization widths, normalisation).
  Needs no published repo to file.
- **Reading of an in-flux spec** stated honestly: the WAICT proofs draft is internally
  inconsistent; `chainProof.ts` implements the self-consistent reading, labelled. No
  upstream KATs for CHWP. MANIFEST regenerated. Full clone-verify green.

## v0.5.0-draft
- **Implements WAICT's MPT primitive + cosignature format, with the post-quantum
  layer WAICT lacks** — new, additive modules (the open core's RFC-6962 log and `0xc0`
  note are unchanged):
  - `packages/core/src/waict/mpt.ts` — WAICT's Merkle Patricia prefix tree **primitive**
    (root / prove / verify). **Passes WAICT's own known-answer tests**: 24 root + 36
    inclusion (byte-identical proofs) + 5 adversarial negatives (`tests/waictMpt.test.ts`).
    Vectors vendored CC0 under `vectors/waict-mpt/`, pinned to upstream commit `174a2d5`.
    Cross-implementation interop, not a self-check. The `ChainNode` / key-derivation /
    `ChainHeadWithProof` layer above the primitive is not implemented.
  - `packages/core/src/waict/waictCosignature.ts` — WAICT's `0x06`
    `waict-cosignature/v1` and a private-use post-quantum **`0xc6`** hybrid profile
    (Ed25519 + ML-DSA-65, valid iff both verify, no-downgrade). Round-trip +
    adversarial tests (`tests/waictCosignature.test.ts`); no upstream KATs exist for
    this format, so it is spec-text-only.
- **MANIFEST coverage is now enforced** (`tests/manifestCoverage.test.ts`): every file
  under `packages/`, `tests/`, `scripts/`, `extensions/`, `vectors/` must be listed, so
  new code can't ship unprotected. MANIFEST regenerated to 52 files.
- Docs updated (`WAICT_ALIGNMENT.md`, `PROTOCOL.md`, `SPEC.md` §12, the proposal) to
  cite the runnable interop. 169/169, typecheck clean, check-sync 52/52.

## v0.4.1-draft
- **WAICT alignment, verified against the real `waict-wg` drafts** (read 2026-12-08).
  Added `WAICT_ALIGNMENT.md`: a term-by-term map (same / differs / extends) of this
  project's wire format against the WAICT integrity draft (v2) and transparency
  draft. Findings: the integrity header + manifest are closely aligned; the
  transparency layer **differs** (this project uses an RFC-6962 log + `0x04`/`0xc0`
  checkpoints where WAICT uses a domain-keyed Merkle Patricia prefix tree + a `0x06`
  `waict-cosignature`); and **WAICT names no post-quantum algorithm anywhere**, which
  is this project's one genuine extension.
- **Post-quantum profile proposal** for the WAICT WG drafted as
  `proposals/waict-pq-signature-profile.md` (ready to file; posting is the maintainer's call).
- **Honesty fix in `PROTOCOL.md`**: replaced "a reference implementation of WAICT"
  with the exact scope above. No wire-format, code, or vector changes this round
  (89/89 unchanged).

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
