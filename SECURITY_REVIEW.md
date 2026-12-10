# Security review — FadeLink Open Core (v0.20.0-draft)

**What this is, and is not.** This is an **advisor-guided self-review by the author**,
backed by the test batteries below, plus **two local-model adversarial passes** run on
the author's own machine — Ollama `gemma3:4b` (digest `68ceab7e468a`) and the larger
**uncensored Qwen3.6-35B-A3B** (abliterated, IQ3_XXS) via `llama.cpp` — and a
**CodeQL** security-extended analysis. Those passes produced **zero confirmed
findings** (every lead reproduced-or-refuted by hand; see the triage sections). The v0.18
red team by the author, with a second AI model reviewing, found eight problems and
fixed them (*Red team (v0.18)*); it is not an audit either. Four reports by another AI
model (an AI coding agent the author ran on this repository) are recorded below with what
was fixed; they are not outside or human reviews either. An
earlier independent *cloud* AI-reviewer pass was started but **did not complete** (it
hit the account's 5-hour API limit); this round, per the owner's instruction, **no
cloud subagent was launched** — the local models stood in for it. None of this is the
independent third-party cryptographic audit the project still needs (that is the
fellowship roadmap item in `PROTOCOL.md` / the LOI's Q4). Local models and a SAST tool
are a cheap extra sweep, **not** an audit, and "ran a local red-team" must never become
"passed a red-team" in the README or LOI. First dated 2026-12-08; updated 2026-12-09
for v0.17.0 and v0.18.0; 2026-12-10 for v0.19.0 and v0.20.0. Against the `waict-wg` drafts at upstream commit `174a2d5` (still the latest
on 2026-12-09).

## Threat model

A malicious or coerced web server / CDN controls the bytes delivered to a browser
(manifest, transparency proof, cosignatures). Attacker goals: (1) make the verifier
accept code not in the log; (2) turn verification off (forge a tombstone/unenroll);
(3) replay a stale or rolled-back state; (4) downgrade a post-quantum guarantee to
classical; (5) crash the verifier on crafted input. The open core has **no
encryption** — only hashes and signatures — so confidentiality/E2EE is out of scope
(that lives in the separate product).

## What was run

- **561 tests** (v0.19.0; 551 at v0.18.0, 527 at v0.17.0, 407 at v0.15.0), including: 83 hand-written
  §10 decision vectors that the reference and a second implementation (same author, no
  shared code) both satisfy;
  the C2SP tlog-witness status rules and a witness over real HTTP; the withdrawal rules
  on both verification paths; an equivalence property test of incremental vs whole-log
  verification (generating withdrawals since v0.17), entry-bundle/frontier vectors that the second verifier reproduces;
  WAICT's own 65 Merkle-Patricia KATs; a 77-vector
  **Wycheproof strict-Ed25519** subset (all 8 `SmallOrderPublicKey` forgeries
  rejected); the conformance vectors + the from-scratch second verifier; an
  end-to-end `ChainHeadWithProof` battery with the full negative set (now including
  **equivocation** and **cross-protocol replay**); frozen `0xc6` / CHWP fixtures; a
  seeded **randomized MPT property test**; and seeded **mutation fuzzing** of the
  parsers and verifiers.
- **Cross-version ML-DSA check:** the `0xc6` hybrid's ML-DSA half, signed under the
  pinned `@noble` 0.2.0, verifies under 0.2.1's *native* `verify(pk, M, sig, ctx)` —
  independent evidence the hand-built message is **standard FIPS-204 external**.
- **`npm audit --omit=dev`:** 0 vulnerabilities. **`semgrep`** (`p/javascript` +
  `p/secrets`) over `packages/core/src/waict/`: 0 findings. **Secret/PII sweep:** the
  tree and all commit author/committer fields are the neutral `dev@fadelink.local`
  identity (the personal email appears nowhere); the only pre-publish item is the
  `Claude-Session` trailer on every commit (see Documented gaps).
- **Two local-model red-team passes**, run on the author's own hardware (no code or
  prompt left the machine): Ollama `gemma3:4b`, and the uncensored **Qwen3.6-35B-A3B**
  (IQ3_XXS) served by `llama.cpp` with the streamed-MoE config (`-cmoe`, hot-expert GPU
  cache, flash-attention, 8-bit KV cache, Qwen3 sampling). One focused bug-finding
  prompt per security file; the whole file was in context (verified via token counts).
  See the two triage sections below.
- **CodeQL** `javascript-security-extended` (CLI 2.27.6) over the whole repo: 6 results,
  **0 real defects** after triage (see "CodeQL"). 
- **Real-browser harness** (`npm run test:browser`, v0.13.0; 30 checks since v0.17.0): the
  built extension in headless Firefox 140.7 ESR, repeated runs; one-off negative controls
  for F2 (header cancel disabled → the worker registers), for B3 (the v0.13.0 extension
  fails the three new frame/worker checks), for the log-scaling checks (the v0.14.0
  extension fails all three) and for WebAssembly / dynamic `import()` / module workers
  (each fails with its guard disabled), for the far-behind cap and the v0.14 anchor
  upgrade (each fails with its guard disabled), for the withdrawal (without the newest-only
  rule exactly the replay check fails, 28/29; without step 8 both withdrawal checks fail,
  27/29); and an in-harness fresh-profile control for B2. Since v0.17 it also opens the
  built Tamper Lab from `file://` and checks every card's verdict. 40 checks since v0.19
  (35 at v0.18), in Firefox 140.7.0 ESR.
- **The same harness in Chromium** (`npm run test:browser:chromium`, v0.18): 41 checks since v0.19
  (36 at v0.18), all passing, in Chromium 144.0.7559.96 and Chrome for Testing 156.0.8078.4, headless.
  See *Chromium (v0.18)*.
- **Scaling benchmark** (`scripts/bench-evaluate.ts`, v0.13.0; returning-visitor column
  since v0.15.0) — see *Log scaling*.
- **Clean-container CI run** (`npm run ci:local`, v0.15.0): the workflow's five `run:`
  steps, read from the `ci.yml` of the commit under test, pass in `node:22-bookworm`
  (pinned by digest) as a non-root user on a fresh clone — 407/407 at v0.15.0, 527/527 at v0.17.0, 0 skipped. Shown to
  fail too: a throwaway commit whose `ci.yml` adds `run: "false"` stops there, exit 1. That is not "CI green": the workflow itself
  has never run on GitHub.
- **Full clone-verify** from a clean clone (`npm ci`, typecheck, check-sync, tests,
  extension build).

## Findings — fixed in v0.7.0

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | **Critical** | **Tombstone kill switch.** `verifyChainHeadWithProof` returned `tombstone` *before* inclusion/cosignature checks, so a forged all-zero-resource CHWP with junk proof + junk signature disabled WAICT for a target. | Tombstone is now honoured **only after** inclusion + cosignatures + freshness all pass. Regression test added; prepared for **private** disclosure to Mozilla, not the public clarifications file. |
| 2 | High | **No freshness / rollback protection.** Cosignature timestamps were ignored; `treeSize` could go backwards → old manifest + old proof replays. | `ChwpPolicy` now takes `now`, `maxCosignatureAgeSeconds`, a 600 s future slack, and optional `lastAccepted.treeSize`. |
| 3 | Medium | **Note-text malleability.** `N` as `"07"`/`"0x7"`/`""` (`Number("")===0`) and a first line like `a/junk/prefix-tree` all parsed. | Strict parse: exactly 3 lines, `line0 === tdomain+"/prefix-tree"`, `N` matches `^(0|[1-9]\d*)$`. |
| 4 | Medium | **Witness threshold counted distinct *names*, not keys.** One key under two names satisfied `min=2`. | Count distinct public-key bytes. |
| 5 | Low | **`chainHash` re-serialized the head; `u64→Number` lossy > 2^53.** Failed closed, but fragile. | The MPT leaf value is now hashed over the **received** 112 head bytes. |
| 6 | Low | **`parseChainHeadWithProof` could throw a raw `TypeError`** from the strict UTF-8 decoder on junk input. | Wrapped as `ChwpMalformedError`; fuzzing confirms only domain errors escape. |
| 7 | Gap→closed | **Strict Ed25519 was untested here** though `note.ts` relies on `zip215:false`. | Vendored a 77-vector Wycheproof subset (`vectors/wycheproof-ed25519-strict/`); 8/8 small-order forgeries rejected, every invalid rejected, valids accepted; plus a constructive non-canonical-`S` test. |

## Hardening — v0.8.0 (this round)

All three are in agent-owned files (`chainProof.ts`, `waictCosignature.ts`) and are
backward-compatible; no main-upstream file was touched.

| # | Kind | Change | Why |
|---|---|---|---|
| 8 | **Gap→closed** (same-N only) | **Equivocation detection.** `ChwpPolicy.lastAccepted` now carries `{tdomain, treeSize, root?}`; a **fully-verified** head **from that same log** at a `treeSize` already accepted but committing to a **different root** returns a distinct `status: 'equivocation'`. The `ok` (and `tombstone`) result now returns the verified `root`, so a caller can fill the next anchor without re-parsing. | Closes the v0.7.0 documented gap for a split view at the *same* `N`. The check is placed **after** inclusion + cosignatures verify, so the alarm is not attacker-forgeable (same ordering lesson as the tombstone). The anchor is **bound to its `tdomain`** — an honest *different* trusted log at the same `N` is **not** flagged (regression test); and a forged conflicting root with no valid cosignature is `rejected`, not `equivocation`. **A fork at a *larger* `N` is NOT detected here** — the witness quorum is the only defense there (see Documented gaps). |
| 9 | Hardening | **Exact composite-key length guard.** `verifyWaictCosignatureHybrid` now rejects any witness key that is not exactly `32 + 1952 = 1984` bytes before slicing. | Defense-in-depth. Not attacker-reachable (the key is caller-supplied, and a wrong-length key already failed the keyHash binding), but it makes the sub-slicing provably safe. |
| 10 | Confirmation | **Cross-protocol replay test.** A real `0xc0` hybrid **note** signature (built via `note.ts`) is rejected by the `0xc6` cosignature verifier. | Confirms the four independent separations (body length, keyHash alg byte, signed message, ML-DSA context) actually hold end-to-end, not just by inspection. |

## Found by review this session (not by the tools)

Every real defect this session came from the advisor-guided **review**, not from the
local models or CodeQL (which found 0 each). Recorded here so the story stays honest:

| # | Severity | Finding | Fix |
|---|---|---|---|
| R1 | Medium | **Equivocation anchor not bound to a log.** A fresh `lastAccepted` without a `tdomain` raised a false `equivocation` against an honest *different* trusted log at the same `N`. | Anchor bound to its `tdomain`; `ok`/`tombstone` return the verified `root` (v0.9.0). |
| R2 | Medium | **Mixed-enrollment witness counting (both trust paths).** No-downgrade was enforced only for a hybrid-*only* enrollment. A witness enrolled as both classical and hybrid could be **downgraded** (a forged classical line counts) or **double-counted** (its two keys count twice toward `minWitnesses`). The greedy count was also order-dependent and over-counted `[A/K1, A/K2, B/K2]`. | Both `policy.ts` (`0x04`/`0xc4`) and `chainProof.ts` (`0x06`/`0xc6`) now drop a name's classical entries when it has a hybrid one, and count **connected components** of the name↔key graph (`witnessCount.ts`, union-find). Tests: `witnessCount.test.ts` + mixed-enrollment cases. (v0.10.1) |
| V1 | **High** | **The Verify extension never hash-checked the main document.** It verified the log/manifest and classified inline scripts, but accepted any HTML at the navigated URL. A malicious server could change the page — inject a form, a cross-origin frame, or DOM-clobbering markup against the verified app — under a "verified" badge. *Not* code execution: the synthesised CSP still blocked unapproved scripts. | `documentVerdict` (§10a) on the **raw** bytes, before decoding, before CSP injection, and before the page can advance the log anchor or the accept list. (v0.11.0) |
| V2 | **High** | **`verify-release` never checked the bytes at `/`.** It read only the header from `/`, then checked `/index.html`. A server could serve the honest bytes at `/index.html` and different HTML at `/` — the URL users load — and the CLI printed "all served files are the release's bytes". | The CLI now checks `/` (the body already fetched) and every listed directory index with the same rule; e2e test watched failing first. (v0.11.0) |
| V3 | Medium | **Unlisted documents were accepted.** WAICT makes `mode-document` an *active* category, but a page at any path missing from the manifest was accepted if its inline scripts classified — e.g. a phishing page at `/login-help` on a verified static site. | Refused as `missing_from_manifest`. Per-request (server-rendered) HTML is therefore refused by this verifier; an explicit opt-in may come later. (v0.11.0) |
| V4 | Low | **`fallback_hashes` was accepted by the parser without validation.** Latent — nothing read it. | Typed, validated like every other hash list, and now enforced for documents (WAICT order). (v0.11.0) |
| F1 | Low | **The manifest URL in the server's header was not origin-guarded.** The extension resolved `manifest="…"` with `new URL(path, origin)`, so an absolute or `//host` value made it fetch any host the server chose, including internal-network addresses. Not a trust bypass (the manifest must still be logged), but a server-driven cross-origin request the log path was already guarded against. | `manifestUrl()` — same rule as the log path; absolute URLs refused outright. Extension refuses `bad_manifest_url` before any fetch; the CLI exits non-zero. (v0.12.0) |
| F2 | Medium | **Service workers were refused only at the literal path `/sw.js`.** A release listing a worker elsewhere would register it, and Firefox does not fire the response events for pages a worker serves ([Bugzilla 1817450](https://bugzilla.mozilla.org/show_bug.cgi?id=1817450)), so those pages would skip the document check, the sub-resource hashes and revocation until the next restart. | Any request carrying the `Service-Worker` header (the W3C update algorithm adds it to every worker-script fetch) is cancelled for an enrolled origin and the origin's workers are purged; `/sw.js` stays as belt-and-braces. Generalised in v0.12.0. **Confirmed in Firefox 140.7 ESR in v0.13.0** (`test:browser`): Firefox sends `Service-Worker: script`, the extension sees it in `onBeforeSendHeaders` and cancels the fetch before it is sent (the site's server got no request), while the same worker registers on a non-enrolled origin. **Negative control:** a build with only the header cancel disabled lets the worker register on the enrolled origin (the server gets the request) and the check fails — so the header path is what blocks it. Other Firefox versions are untested. (v0.12.0) |
| F3 | Usability | **Key roles were not checked where keys are entered.** A witness key pasted as a log key (or vice versa) was accepted and surfaced later as a confusing refusal (fail-closed). | `parseRoleKey` at enrolment and in the CLIs, naming the likely mix-up; `evaluate()` and the frozen policy vectors are unchanged. (v0.12.0) |

So "no exploitable defect in the verifier/trust path" holds for the open core **after**
these review fixes. Nothing found this session amounts to code execution or key
compromise; the worst (V1/V2) let a malicious server change a page's HTML while it still
showed "verified". The scanners corroborated but did not find any of these.

## First review by another AI model, of v0.12.0-draft (fixed in v0.13.0)

A review by another AI model (an AI coding agent the author ran on this repository: not a
human review, not an outside one, not an audit) listed three release
blockers and six findings. Each was checked
against the code before acting; one blocker was already stale. Nothing found amounts to
code execution, key compromise or a way past an honest log and its witnesses. The most
serious (A2) let a malicious server, by racing two navigations, roll back or fork the
log anchor the extension keeps for a site.

| # | Severity | Finding | Status |
|---|---|---|---|
| (a) | — (stale) | Release-file hashes were said to be stale. | Already false when checked (`check-sync` 79/79 at v0.12.0). No change. |
| (b) | Release blocker | **No private vulnerability-report channel** — `SECURITY.md` has a placeholder. | **Decided (v0.15.0):** GitHub private vulnerability reporting, also for conduct reports; no address published. It works only once the repository is public and the setting is on — the first item of the `GOVERNANCE.md` publish checklist. |
| (c) | Low (docs) | The build stamp's `reproducible` is a flag the builder sets, but the docs read as if the log proved the served bytes were built from the named commit. | Reworded (README, SPEC §8, `waict-manifest`, `waict-log`): the log binds the served bytes to a logged manifest and to the commit the builder **claims**; `reproducible` is an attestation. Leaf format and vectors unchanged. |
| A1 | Low–Medium | **Cross-origin frames.** The injected CSP had no frame directive, so a release's own cross-origin iframe ran code no log vouches for (a path-only manifest cannot list it). | `frame-src 'self'`. Same-origin frames load and are hash-checked; cross-origin frames are refused. Cost, by design: third-party players, maps and payment iframes do not load on an enrolled site. Browser-tested. **Incomplete until v0.14.0:** a listed same-origin frame could still nest another origin's frame or script (B3). |
| A2 | **Medium** (most serious) | **Log-anchor race.** Two overlapping navigations to one origin could each evaluate against the same old anchor and commit in either order: an older result could overwrite a newer anchor (re-opening rollback), or two results could fork from each other. | A per-origin critical section (`KeyedQueue`) from reading the anchor to committing it, and `advanceAnchor` refuses to move the anchor backwards (`rolled_back`) or sideways (`forked`). Deterministic tests, including the audit's interleaving. |
| A3 | Medium | **Unbounded reads.** Manifest, checkpoint and entries were read with no deadline or size cap, and whole documents and resources were buffered: an enrolled origin could exhaust memory or stall navigation. | `VERIFY_LIMITS`, `fetchCapped` (deadline over headers and body; streaming cap) and `ByteBudget`. Over a cap fails closed: `log_too_large`, the block notice, or the resource closed unwritten. Tested against a real local server. |
| A4 | Design limit | **O(N) per page load.** Every check downloads the whole entries list and re-hashes it. | Measured, not redesigned — see *Log scaling* under Documented gaps. |
| A5 | Compatibility | **Unknown top-level manifest fields were rejected**, though WAICT says they MUST be ignored. | Ignored; every WAICT-defined field is validated (32-byte base64url hash lists, `resource_delimiter` a string). Safe because every WAICT field is an allowlist: one this verifier does not act on grants nothing. |
| A6 | Test gap | **No browser-level tests.** | `npm run test:browser`: the extension in headless Firefox 140.7 ESR over WebDriver BiDi, seven checks (V1, F1, F2, A1, a tampered script, an honest page, and a non-enrolled control). It confirmed F2's premise. |

## Second review by another AI model (fixed in v0.14.0)

A second report by another AI model (again run by the author; not an audit) was written against an older snapshot:
several of its items were already fixed by v0.13.0 (listed below, with the evidence). Each
remaining claim was checked against the code first. B1, B3, B4, B5 and B6 were shown
failing on the old code before the fix was trusted; B2's await and B7 rest on code review
(B7 also on a Firefox probe). Nothing found is code execution or key compromise.
The most serious was B3: a page the extension showed as verified could still run another
origin's code through a nested frame or a worker.

| # | Severity | Finding | Status |
|---|---|---|---|
| B1 | **High** | **A witness policy could fail open.** The core accepted `minWitnesses: 0` — an unwitnessed checkpoint verified. Also, found while fixing it: NaN (`count < NaN` is false), fractions, an age limit of Infinity, and in the CHWP verifier a non-finite clock or slack. | `witnessPolicyProblem()`; both trust layers refuse `bad_policy` before reading evidence (SPEC §10 step 0); enrolment and `--preset` builds refuse such values; a stored bad value keeps the site enrolled and refuses its pages. 5 tests, failing on the old code. `MIN_WITNESSES = 1` is documented as a floor: run ≥ 2 operationally independent witnesses (`verify-release` notes a single one). |
| B2 | **High** | **The accepted log anchor was saved without waiting** (`void saveSites()`), so a page could show as verified with its anchor never stored, and a restart would forget it. (The concurrent-check half of this item was already A2.) | Awaited before the page is released (`storage_failed` on error); saves run through one serial queue that snapshots when it runs. Firefox: replaying an older log is refused in-session and **after a browser restart**, with a fresh-profile control that accepts it. Proves persistence, not crash durability: the await itself is code-review evidence, and these checks would very likely pass on the old code too (a graceful quit lets an unawaited write finish). |
| B3 | **High** (most serious) | **Other-origin code via frames and workers.** v0.13.0's `frame-src 'self'` covered the top-level page only — a frame does not inherit its parent's CSP. Shown in Firefox against v0.13.0: a listed same-origin frame loaded another origin's script **and nested another origin's frame**; a listed worker ran `importScripts` from another origin and `eval`; a listed SVG frame ran its script. | Other-origin script/frame/object/xslt requested by any enrolled page, frame (any `frameAncestor`) or worker is cancelled; listed same-origin frame documents get the page's CSP (non-HTML frames refused, `bad_document`); every enrolled-origin script response carries the policy as a header, which is a worker's policy. 3 Firefox checks, failing on v0.13.0. |
| B4 | Medium | **Log and witness CLIs: no lock, non-atomic writes, witness state saved after its signature.** On the old CLIs six concurrent appends kept **one** leaf, two concurrent witnesses kept one cosignature, and a crash after signing left a witness that would cosign a fork of the tree it had signed. | Per-directory O_EXCL lock (pid+host; dead holders on this host broken, never on age), atomic temp+fsync+rename writes, entries before checkpoint (a crash leaves a fail-closed `log_mismatch` until the next append or `recover`), corruption refused, witness state durable **before** publishing, merged publication. 8 tests, all failing on the old CLIs. |
| B5 | Medium | **`--reproducible` was only a flag** — a modified build could be labelled reproducible. | Refused unless the git checkout is clean and at exactly the named commit; new `--expect-manifest` lets anyone rebuild and compare against a leaf. Still an attestation until someone rebuilds (SPEC §8). |
| B6 | Low | **The manifest builder followed symlinks** (files from outside `--dir`; cycles). | Symlinks and non-regular files refused; on the old builder a FIFO hung the build. 4 tests. |
| B7 | Low (found here) | **Startup window**: listeners run before the enrolled sites load, so an early request to an enrolled site (a restored tab) passed unchecked. | Listeners wait for the load (a blocking listener may return a Promise; `filterResponseData` after an await was probed working in Firefox 140). Not reproducible on demand, so no browser check. |

**Already fixed when the report was read** (its snapshot predates them): the manifest URL
from the header (F1, v0.12.0 — plus `credentials: 'omit'` and `redirect: 'error'` on every
verifier fetch); concurrent checks per origin (A2); a top-level `frame-src` (A1 — now
completed by B3); unbounded reads (A3); WAICT field compatibility (A5); CI actions pinned to
commit SHAs (v0.11.0); and the release checks — at v0.13.0 `check-sync` was 85/85 and the
suite 355/355 with **0 skipped** from a clean clone, not "stale hashes" or "306 passed, 1
failed, 9 skipped".

**Still open, and not fixable in code:** CI has never run (there is no remote); the private
report channel exists only once the repository is published with the setting on (v0.15.0
chose GitHub private vulnerability reporting); an independent security review and
external interoperability vectors are still needed before "audited" or "standards-ready".
**Option, not taken:** narrowing the extension's host permissions to per-origin optional
grants. Cost: B3's request rule must see requests *to* other origins to cancel them, so the
CSP would then be the only guard against them.

## Closing the open items (v0.15.0)

The owner asked for everything still open in the open core to be fixed. Done in v0.15.0:

| Item | Before | Now |
|---|---|---|
| Log scaling (A4) | every check read the whole log (28.5 MiB at 100k) | a returning verifier reads only new entry bundles (42 KiB at 100k, 10 new); SPEC v0.4-draft §9 item 4, §10b — see *Log scaling* below |
| Report channel (second AI-model review (b)) | a placeholder | GitHub private vulnerability reporting, switched on at publication (`GOVERNANCE.md` checklist); no address published |
| CI never run | no evidence beyond local runs | `npm run ci:local`: the workflow's steps pass in a clean, digest-pinned container; still never run on GitHub |
| WASM / `import()` / module workers | "not exhaustively enumerated" | three Firefox checks, each failing with its guard disabled; no product change was needed |
| One witness | documented as a floor | the options page also warns on every site that needs only one |

**Left as they are, on purpose:** narrowing host permissions (the cost is recorded
under the second AI-model review); WAICT's `event_handler`/`style_attr`/`inline_url`
hash categories (they need `'unsafe-hashes'`, which loosens the CSP, and both WAICT's
hash definition and Firefox 140's support are unconfirmed, while today's behaviour
fails closed); and the history rewrite, which waits for publication (`GOVERNANCE.md`).
**Not fixable in code:** first contact with a log is still O(N) (needs a verifiable
per-origin map); CI on GitHub; an independent review; external interoperability vectors.

## Launch readiness (v0.16.0)

| Item | Now |
|---|---|
| Two paths not shown in a browser | the far-behind fallback and the v0.14 anchor upgrade are Firefox checks (26 at v0.16), each failing with its guard removed |
| A demo for people who will not install an extension | the Tamper Lab (`site/lab`): 16 attacks since v0.17 (13 at v0.16) through the real `evaluate()` and the extension's document/file checks, on a log built at page-build time with fresh hybrid keys; `tests/tamperLab.test.ts` pins every card's verdict. Its page CSP forbids every network request |
| Showing which signature half failed | `hybridSignatureHalves()`, diagnostic only, tested to agree with `verifyHybrid()` on valid, Ed25519-corrupted, ML-DSA-corrupted and truncated signatures |
| Ways for others to take part | `BREAK_IT.md` (scope, private reporting, credit, a good-faith promise the owner should confirm), `docs/RUN_A_WITNESS.md`, `docs/PORTING.md`, issue templates, `ROADMAP.md` |
| Publishing hygiene | `npm run preflight`: home paths, non-placeholder addresses, stray private keys, secret-looking files, unfilled markers, session trailers in history, MANIFEST integrity. Today it blocks on exactly one thing: the session trailers, which wait for the owner's history rewrite |

The Tamper Lab demonstrates decisions, not enforcement: it runs the same decision code as
the extension, but nothing in a web page can stop another page's scripts. It says so on
the page.

## Withdrawal, network witnesses, §10 written twice (v0.17.0)

| Item | What was done | Evidence |
|---|---|---|
| A site's public withdrawal (WAICT's opt-out manifest) | SPEC §10 step 8, in the decision both verification paths share: judged only after steps 0–7 pass, so a withdrawal that is forged, unlogged, unsigned, unwitnessed, stale, rolled back or forked is refused by those steps first; honoured only as the site's own newest current release (a `generic` one, or one listing code, is `bad_manifest`; a replayed older one is `outdated`, so it cannot even show the withdrawal notice); and even then a refusal, `withdrawn`. No document is accepted under it (§10a). The extension never stops checking by itself: its popup offers "Stop checking this site", and the person decides. A withdrawal revokes nothing before it | `tests/withdrawal.test.ts` (12), 11 policy vectors, the equivalence property test, the CLI end to end, 3 Firefox checks with guard-removal controls, 3 Tamper Lab cards |
| Witnesses over the network | C2SP tlog-witness `add-checkpoint` (`witnessProtocol.ts`, `waict-witness.ts serve`/`submit`): every status rule; the old-size check and the new state are one step under the state lock, written durably before the answer; a composite-trusted log needs a composite signature | `tests/witnessProtocol.test.ts` (13): each rule, a forked log refused over HTTP with nothing merged; removing the composite rule, the consistency check or the 409 check each fails tests |
| The §10 decision, written twice | `scripts/independent-verifier.mjs` `evaluatePolicy` (no core imports) against 71 hand-written cases; eight SPEC clarifications it forced (`vectors/policy/PROVENANCE.md`) | both implementations pass all 71 and the 13 older policy vectors; seven deliberate mistakes in the second implementation are each caught |
| A build break in the Tamper Lab | `String.replace` with the bundled script as a replacement string: `$&` in minified code re-inserted the template marker, and the build stopped (the script would also have missed its CSP hash). Replacer functions, and an assertion that the script is inserted byte for byte | a test that builds the real page and checks its one script against the CSP hash (fails without the fix); Firefox opens the built page from `file://` |
| A busy checkpoint | `submit` posted every cosignature; at about a dozen post-quantum witnesses the request would pass a witness's 64 KiB limit. It now sends only the log's own signature lines | a test with 16 post-quantum cosignatures (fails without the fix) |

**Limits of these items.** The network witness has no authentication or rate limit of
its own: run it behind a reverse proxy that adds them. The most a client can make it do is
cosign the log's real, consistent checkpoints, which is its job. `0xc4` witness
cosignatures predate C2SP's post-quantum witness cosignature (ML-DSA-44 over a subtree
statement, editor's copy read 2026-12-09) and differ from it; alignment is on the roadmap.
*(Superseded in v0.18: `0xc4` was replaced by C2SP's ML-DSA-44; see the next section.)*
One person wrote both §10 implementations, so their agreement shows the spec is complete
enough to implement, not that two teams read it the same way.

## C2SP's ML-DSA-44 witness cosignature (v0.18)

`0xc4`, this project's own post-quantum witness cosignature, is gone. Witnesses sign
with C2SP tlog-cosignature's ML-DSA-44 (`0x06`), alone or paired with Ed25519 (`0x04`)
under one name.

| Item | What changed | Evidence |
|---|---|---|
| The signed bytes | FIPS 204 ML-DSA-44, pure, empty context, over C2SP's `CosignedSubtree` (label, cosigner name, timestamp, origin, `0`, size, root). It commits to the cosigner's name, so a relabelled line fails | a byte-layout test; a frozen vector both implementations verify; the name, timestamp, signature and checkpoint each tampered and refused |
| Third-party check | OpenSSL 3.5.4 derives the same public key from the vector's seed, verifies our signature, refuses a one-bit change, and signs a line that both of our implementations accept | `npm run check:openssl` (exits 2 without OpenSSL 3.5) |
| The pairing rule | A name with an ML-DSA-44 key enrolled counts only on a fresh `0x06` line, and also needs a fresh `0x04` line if Ed25519 is enrolled too. Neither line alone stands in for a paired witness; the pair is one witness | six policy tests and four new hand-written policy vectors, both implementations |
| Two meanings of `0x06` | C2SP gives `0x06` to ML-DSA-44; WAICT's draft uses `0x06` for its Ed25519 cosignature. Each path checks key and body lengths | a test each way: neither is accepted as the other |
| Extension lines | An ML-DSA-44 cosignature covers only origin, size and root, not extension lines (C2SP's choice). Nothing in §10 reads an extension line, and the log's signature covers the whole text | SPEC §6a |
| The CLI | `waict-witness` takes several `--key`/`--witness-key`, returns or merges every line, and `submit` fails unless every key's line is valid; `--alg hybrid` stops with what replaced it | the network and end-to-end tests run a paired witness; Firefox 30/30 with an ML-DSA-44 witness |

**Limits.** C2SP publishes no vectors for `CosignedSubtree`, so the signed bytes rest on
our reading of the spec text: OpenSSL checks the ML-DSA encoding, not that layout. A key
made with `--alg hybrid` before v0.18 no longer parses; its witness makes an ML-DSA-44 key.

## Red team (v0.18)

An attack pass over the whole open core: the two §10 implementations against each other,
every parser against hostile input, the CLIs against hostile servers and clients, and the
extension against paths and workers it had not been tested on. Each finding below came
with a failing case first and has a regression test now. R7, and the error in R6's
first fix, were caught by a second AI model reviewing this pass (the project discloses its
AI help); the rest came from the fuzzers, timings and live runs described here.

| # | Found | Impact | Fix | Evidence |
|---|---|---|---|---|
| R1 | The two §10 implementations disagreed when one witness key had a stale line before a fresh one: the reference refused, the second implementation accepted | a client could refuse a valid checkpoint (no unsafe acceptance) | a key counts when any of its lines is valid and fresh (SPEC §10 step 2) | differential fuzzing; 4 new vectors |
| R2 | `entries` that are not a list of strings: the reference threw a `TypeError`, the extension reported the log as unreachable, `verify-release` crashed | wrong refusal reason, a crash | refused as `log_mismatch` before anything reads them | 2 new vectors |
| R3 | `verify-release` read hostile responses with no limit: 1 MiB of gzip took it to 3.2 GiB of memory, and an endless response hung it | a hostile server could exhaust the machine running the check | every response goes through a byte budget counted after decompression, with a 15 s limit and no redirects; the bomb is now refused in 1.1 s at 126 MiB | `tests/verifyReleaseHostile.test.ts` |
| R4 | The witness server kept Node's defaults: a client sending headers or a body slowly held a connection for minutes | a few slow clients could tie the witness up | headers within 10 s, the whole request within 30 s; measured cut-offs 10.8 s (408) and 30.8 s | a live run against the server |
| R5 | The HTML scanner's search loop (`indexOf` + `startsWith`) became quadratic in V8 once optimised: after one large script tag, 512 KiB of `</<</scrip` took 78 s, and a page may be 16 MiB | a hostile page stalled the extension's background for minutes; the page was held, not let through | one linear regex scan for the next comment, script or style; 16 MiB now takes about 50 ms, with the same output as before on 30,000 random documents | `tests/parserTiming.test.ts` (fails without the fix) |
| R6 | A leaf had no size bound: 16 MiB of nested brackets took 5.8 s to reject, and a leaf over 65,535 bytes was valid when the whole log was read but could not be put in an entry bundle | only through entries that already hash to a signed, cosigned root (both paths parse leaves after that check), so it needs the log's key | SPEC §8 now bounds a valid leaf at 65,535 bytes of UTF-8, the most an entry bundle carries, in both implementations, checked before parsing. A first cap of 4,096 characters was wrong (leaves may carry extra members) and was replaced before release | 2 boundary vectors (83 in all); a negative control: without the bound in the second implementation, exactly the over-limit vector fails |
| R7 | The HTML scanner found tags in a lower-cased copy and sliced the original with those indexes, but "İ" (U+0130, the one such code point) lower-cases to two code units: each one before a script shifted its body by a character | the builder and the verifier computed the same wrong hash, so the browser blocked the site's own inline scripts (fails closed); any page with "İ" before an inline script, Turkish text for one | case-insensitive search on the text itself, folding ASCII letters only, as the HTML tokenizer does | `tests/parserTiming.test.ts`; unchanged output on 30,000 random documents |
| R8 | A plain `fetch()` of a script's address is passive, so the extension does not read it. A server that answered one with tampered bytes and a long cache life got them cached. Firefox's response filter sees cache hits too, so the script element that followed was refused and the bytes never ran, but the copy stayed cached: the site stayed blocked after its server sent the right bytes again | availability only: one tampered response kept a site blocked for as long as the server let it be cached; no unlisted code ran | after refusing a file the extension clears the cache before reloading: in Firefox the whole HTTP cache (it cannot clear one site's), in Chromium the site's | the cache check in both browsers, which now has a trace for a run and a recovery step; a negative control: without the cache clear, Firefox fails it and the seven checks after it (25/33) |

**Checked and found solid this round.**

- **Differential fuzzing of §10.** Each mutant of a vector (signature lines,
  checkpoint text, entries, manifest, the last-seen state, time and policy numbers, and
  wrong types) goes to both implementations. After R1 and R2: 0 disagreements in 60,000
  mutants of the 81 vectors then (seeds 1 to 3), and 0 in 20,000 more of all 83 after R6
  (seed 4). Of the 1,593 accepted in seeds 1 to 3, none had a changed checkpoint
  text, entry list or manifest. 1,500 mutants run in the suite (`tests/policyDifferential.test.ts`);
  `scripts/fuzz-policy.ts` runs more.
- **Parsers under pathological input.** 24 parsers and scanners, timed at 256 KiB and
  1 MiB on input built to hurt them (thousands of near-miss tags, deep nesting, long
  escapes, 100,000 lines, lone surrogates); then again after R5 to R7, warmed up, at each
  input's real cap (16 MiB for a page, 8 MiB for a manifest, 1 MiB for a checkpoint or
  bundle, 32 MiB for the entries). Nothing grows faster than its output. The slowest at
  the caps: a page of 930,000 tiny scripts (1.3 s, about 1.3 µs per script found), an
  8 MiB manifest of 140,000 paths (0.6 s), and a note with one 1 MiB signature line (0.2 s).
- **Forced signature checks.** A note may carry at most 100 signature lines. Junk lines
  that copy a trusted key's name and hash force a real verification each: 97 junk hybrid
  log lines cost 183 ms, 96 junk ML-DSA-44 witness lines 133 ms, against 19 ms for an
  honest checkpoint. Bounded, and the result is unchanged.
- **The witness server's input.** 20,000 mutated `add-checkpoint` bodies: no exception,
  slowest 59 ms. The one mutant answered 200 had a valid log signature line duplicated,
  so the same checkpoint was cosigned. A 70 KiB body gets 413; path tricks get 404 or 405.
  Key files are created exclusively, mode 0600.
- **Request paths.** `..`, `%2e%2e`, encoded slashes, `;` parameters, `%00`, a stray
  `%`, a leading `//`, backslashes, case changes and query strings: each request maps
  either to no manifest key, which is refused for code and documents, or to a key whose
  listed hash the bytes must still match. A server that reads a path differently can
  cause a refusal; it cannot get unlisted bytes accepted. Pinned in `tests/waictPolicy.test.ts`.
- **Shared workers** belong to no tab, so the extension must judge them by the script's
  origin, which it does. A listed shared worker runs; tampered, it never runs. Firefox
  31/31; with the check switched off for that script, the tampered worker runs and the
  check fails.
- **`npm audit`**: 0 vulnerabilities.

**Limits.** One author wrote both implementations and ran this pass; no outside red team
has looked at v0.18. The fuzzer mutates the 83 vectors and does not invent new trust
policies or logs from scratch. The many-scripts page above is linear but not cheap;
a page is capped at 16 MiB, which caps it.

## Chromium (v0.18)

The extension also runs in desktop Chromium (`extensions/fadelink-verify/src/chromium.ts`;
the design, its costs and what is not tested are in `docs/BROWSERS.md`). Firefox and
Chromium share every decision (`src/engine.ts`); only the reading of responses differs.
In Manifest V3 only the debugger lets an extension read a response's bytes, so the
Chromium version attaches `chrome.debugger` to each tab showing an enrolled site, pauses
every response there with the DevTools `Fetch` domain, and replaces it with what the
engine decides. A persistent `declarativeNetRequest` rule blocks the enrolled hosts
wherever it is not attached, so what it cannot read is blocked, not let through.

**Found while building it**, each fixed before any release (the last in the final check
before publishing):

| Found | Impact | Fix | Evidence |
|---|---|---|---|
| The `Fetch` domain's request headers lack `Sec-Fetch-Dest` (the network stack adds it later), so passive loads could not be told from code | a site's favicon was refused as an unlisted file (fails closed) | the destination comes from the `Network` domain's report of the headers sent; one still unknown counts as code | the honest-page check |
| Holding a tab's service workers until their interception was on stalled every service-worker registration in the tab, any site's | another site's service worker never started in an attached tab | service workers run at once, without interception: their requests come from no tab, so the block rule stops any to an enrolled site, and attached tabs do not use site workers | the control: another site's worker registers |
| On a restart the worker detached every tab, then attached again. An attachment outlives a crashed worker, and a response it held paused at that moment could have reached the page unread | a window, after a crash of the extension, in which a tampered file might have reached a page. Not seen in three runs (the restarted worker read and refused the file first); whether Chromium lets a paused response through on detach was not tested | attachments that outlived the worker are kept, with interception on again; the allow rule goes back only to tabs with interception on | the crash check: the attachment kept, the tampered file read and refused, no trace of it running |
| The block rule matches enrolled hosts with their subdomains, on any scheme or port, but only tabs navigating to an enrolled origin were attached. A subdomain that is not enrolled was never attached, so it stayed blocked | enrolling `https://example.com` made `https://www.example.com` unreachable in Chromium, in every tab not already attached; no integrity impact | the rule is kept (wider than the enrolled origins, never narrower); a tab navigating to anything it blocks is attached, and what is not of an enrolled origin passes unread. A first fix narrowed the rule to one exact rule per origin instead, and missed the origin written with a user name (`http://u:p@host/`): a tampered page there ran before it was blocked. It was caught in the same check and never released | two new checks in both browsers: a subdomain loads in a new tab as an ordinary site (the old version fails it: "sub.localhost is blocked"); the origin written with a user name is checked, its tampered page blocked with no trace of it running (the narrowed rule fails it) |

The third was raised by the second AI model reviewing this work, together with a flaw in
the first version of the crash check: it read "the script did not run" from the page
after the extension had reloaded it, which erases any sign. The crash and cache checks
now look for a request the tampered script would send to another server, and a control
shows such a request gets through from a checked page.

**Limits.** The checks run headless, where Chromium shows no debugging bar, and were not
each re-run with their guard removed, as Firefox's were; the controls are the ones named
above. Not tested: an update of the extension (an extension loaded with
`--load-extension` does not come back from `chrome.runtime.reload()` in headless Chrome
for Testing), prerendering, tabs restored after a browser restart, an attach that fails,
the bar's cancel button, and branded Chrome, Edge or Brave.

## Third review by another AI model (fixed in v0.19.0)

A third report by another AI model (again run by the author; not an audit), on v0.18.0-draft, listed three issues
and a deployment default to change, then what it still found needed for readiness. Each issue was first shown on
v0.18.0-draft's own code, in Firefox and in Chromium, by the steps the new check runs, in a
scratch copy that printed what happened (the old adapters given only the test build's
storage switch); that output is in the Evidence column. Firefox answering before the sites
were loaded (part of O1) rests on code review. Nothing found lets a tampered file run on a page that was checked;
O1 let a site's pages run *unchecked*.

| # | Found | Impact | Fix | Evidence |
|---|---|---|---|---|
| O1 (high) | If reading the saved sites failed at start, the engine logged it and went on with an empty list. Firefox then passed every request; Chromium rewrote its block rule from the empty list, removing it. The next enrolment or forget saved the short list over the stored one. Separately, Firefox answered the settings page before the sites were loaded | one failed read and an enrolled site's pages ran unchecked until a restart that read storage, and any change made meanwhile lost the other sites for good | an unhealthy state: nothing judged, saved or enrolled until the sites are read (retried every 30 s and from the settings page), and the person told in the toolbar, popup and settings page. Chromium keeps the rule as the browser kept it, so the sites enrolled before stay blocked; Firefox, with no other record of them, holds every http(s) page. Firefox's messages wait for the load | a check in both browsers: a site enrolled through the settings page, then a restart with the read failing; then recovery. On v0.18.0-draft: that site's page ran (its trace reached the other server) in both, Chromium's rule no longer named it, and an enrolment during the failure left storage without it |
| O2 (medium) | The popup asked about a tab by its id only, and the engine returned its last result for that tab; nothing reported top-level navigations | after a tab moved to another site, the popup still said the previous site was verified | the popup sends the tab's address; a result is given only for that origin, while the site is enrolled. The adapters report each navigation: another origin's result, badge and waiting notice are cleared; forgetting a site clears its results. A file withheld from another site's page no longer badges or reloads that tab | a check in both browsers (moved to another origin: no result, even asked with the old address; moved to a refused page of the same site: "tampered"); unit tests. On v0.18.0-draft: "verified" for the old site after the move, in both |
| O3 (medium) | Neither adapter had a deadline for reading a response, which it holds whole before passing on | a response that stopped half-way held a page or file with no end and no explanation (availability; nothing passed unread) | 30 s idle and 5 min in all, then a `too_slow` notice for a page ("could not be read whole", not tampering) or the file withheld. Chromium answers a read only once it has the size asked for or the end, so it reads 64 KiB at a time and its idle limit means less than 64 KiB in 30 s | a check in both browsers with test deadlines (4 s, 10 s), Chromium reading 64 KiB at a time as released: a stalled file and page, a trickling file, each by the right deadline, and a slow file within both that still runs. On v0.18.0-draft: 13 s after a file stalled, nothing had been given up, in both |
| O4 (deployment) | The settings form sent no minimum, so a site enrolled there needed one witness | one compromised witness could show a first-time visitor a private history | "Cosignatures required" starts at 2; 1 must be chosen. A number the witness keys could never give (counted as SPEC §10 counts witnesses) is refused. `docs/RUN_A_WITNESS.md` explains independence, out-of-band key distribution and rotation. The library default stays 1: it decides verdicts for sites already enrolled and for the vectors | a check in both browsers (2 is offered, refused with one witness key, 1 chosen enrols); unit tests. On v0.18.0-draft, in both: the form had no such field, and a site added with one witness key was stored with no minimum (so 1) |

**Found by the new checks**, fixed in the same version:

| Found | Impact | Fix | Evidence |
|---|---|---|---|
| The Chromium build's popup and settings page used the browser's own `browser` when there was one (Chromium 144 and Chrome for Testing 156 both have it), and that returns the worker's errors as values, not as failures | in Chromium, an enrolment the engine refused (a bad key, a policy that would fail open, a threshold the keys cannot meet) read "Added" while nothing was enrolled; other errors were lost | they always use the build's own shim, which turns those errors back into failures | the settings check in Chromium. On v0.18.0-draft, in both: an `ftp://` origin submitted in the settings page read "Added. Reload the site's tabs.", the worker's reply was the error as a value, and the site list was unchanged |
| The first cut of O3's Chromium reader asked for 1 MiB per read | an honest file arriving slower than about 280 kbit/s would have been given up as stopped | 64 KiB reads | the slow-file control failed; fixed before any release |

**Found by the new checks, known, left for a later version.** After a crash of the
Chromium worker, the restart reloads every tab showing an enrolled site, and a file
refused from the page loaded before the crash asks for a reload too. When the two loads
overlap, the first can take the waiting notice and then be replaced by the second, which
is checked as usual: the file is still refused and never runs, but the page comes back
without saying that a file was withheld. v0.18.0-draft also removed the notice on its
first use. How often depends on how long the refused file takes to read: under load the
crash check hit it 2 times in 6 (and once in a single full run) while a test build read 4
bytes at a time (a 100-byte file took about 25 reads), and 0 times in 18 with the release's 64 KiB reads, as
v0.18.0-draft did (0 in 18). Because this version asks for 64 KiB per read where v0.18
asked for 1 MiB, a refused file between 64 KiB and 1 MiB now takes several reads, which
widens the window a little for such files. Removing the notice only once a load that was
given it has committed (the browser's navigation events) would close it; that is on the
roadmap. A first attempt in this round, removing it only after the requested reload had
started, did not help (3 failures in 6) and was taken out.

**Still needed for readiness, as the report listed: documented, not closed.** A first visit still reads
the whole log (`ROADMAP.md`, "Bounded first contact", with measurements); no independent
security review has been done (below, and `SECURITY.md`); the extension covers desktop
Firefox and Chromium only, through the debugger in Chromium (`docs/BROWSERS.md`). Trust
operations, the fourth, are now written down in `docs/RUN_A_WITNESS.md`: what makes
witnesses independent (which the verifier cannot check), getting keys to visitors by a
route the site's server does not control, and rotating them. They remain the operators'
work, not something the code can do.

**Limits.** The storage failure is injected by a test build's switch, after a real
enrolment, not by a real storage fault. The release's deadlines (30 s, 5 min) are not
what the browser checks run with (4 s and 10 s); its read size is. Firefox holding every
page while it cannot read its sites is a real cost, chosen over letting enrolled sites
through.

## Preloading, and a fourth review by another AI model (fixed in v0.20.0)

**Preloading** was found by the author while widening the Chromium checks, not by the
review. A page's speculation rules make Chromium prefetch another page in the background,
outside any debugger session, and a navigation to it then uses the prefetched bytes
without asking the network again: a preloaded page that was not read.

| # | Found | Impact | Fix | Evidence |
|---|---|---|---|---|
| P1 (high) | A `Speculation-Rules` header on a checked page of an enrolled site, or inline rules on another site's page in a tab the extension was attached to (the tab was let through to every enrolled host), made Chromium prefetch a page of the site, unread | following a link showed that page as the server sent it: a changed page ran in Chromium | the header is taken off everything an enrolled site sends (its pages cannot carry inline rules: the verifier's policy refuses them); a tab is let through only to the origin of the page it shows (if the block rule matches it) or nowhere, decided on that page's response before any of it reaches the tab, and again when a navigation commits or fails | two checks in Chromium 144 and Chrome for Testing 156; Firefox runs the same pages and refuses them. On v0.19.0-draft, in Chrome for Testing 156, both changed pages ran: their trace reached the other server, and the server saw both prefetched (`sec-purpose: prefetch`). Not run on v0.19.0-draft in Chromium 144 |

**The fourth report**, by another AI model (run by the author; not an audit), was on
v0.19.0-draft. It found five problems it rated high or medium and a list of smaller ones.
Each was checked against the code first. Where a browser could show one, a check was
written and seen to fail before the fix (column Evidence).

| # | Found | Impact | Fix | Evidence |
|---|---|---|---|---|
| Q1 (high) | Chromium: when the extension started again (a crash) unable to read its sites, a response already paused in a tab it had attached before was passed on, as an unknown site's | a tampered file of an enrolled site, asked for while the extension was down, ran | the hosts the block rule names, as the browser kept it, are read as the extension starts; while it cannot read its sites, a paused response for one of them is refused (everything paused is refused if the rule cannot be read either) | a check in Chromium 144 and Chrome for Testing 156: a page open when the extension stops asks for a tampered script, the extension starts unable to read its sites, and the script is refused. On v0.19.0-draft, in Chrome for Testing 156, the script ran (its trace reached the other server); so it did with a first cut of the fix, which read the rule too late. With the fix it passed in each of three rounds of the three browsers run at once, in both Chromium builds |
| Q2 (high) | Chromium saved an enrolment before adding the site to the block rule; if the rule could not be updated, the site stayed enrolled | a site listed as checked that loads unread wherever the debugger is not attached | the enrolment is undone (an earlier record of the site restored, with the log state as it is now, which only grows) and the settings page says so | unit tests, one shown failing with a restore that winds the log state back. Not in a browser: the rule update cannot be made to fail on demand |
| Q3 (high) | A stored site was checked only loosely: an origin that is not canonical (`""`, upper case, a trailing slash) loaded as a healthy list | that site would never match a page, so it went unchecked, while the extension said it was healthy | each field is checked as an enrolment writes it (canonical origin, keys as text, typed optional fields); otherwise the list is damaged (below) | unit tests (four malformed records). The report showed `origin: ""` loading as healthy in memory |
| Q4 (high) | If removing a site's service workers failed (at enrolment or start), the failure was only recorded | in Firefox, whose response filter cannot read a page a worker serves, a worker left behind could serve the site's pages unread | the site's pages that reach the extension are refused (`workers_remain`), with a notice saying why, and removal is tried again on each, until it works | a unit test. The impact rests on code review: a removal cannot be made to fail on demand in either browser |
| Q5 (medium) | The popup's status was cleared only by a navigation to another origin, and a page check that finished late still set it | a tampered page's status stayed on after a navigation within the site; a slow check could describe a page the tab no longer showed | each navigation that starts clears it, and counts; a check that finishes after a newer navigation started is recorded but sets no status, badge or block (its own page still gets its notice) | unit tests. The report showed the stale status in memory |
| Q6 (low) | Chromium raced each read of a response against the deadlines, but not opening the stream or closing it | a stream that never opened or closed could hold a response past the deadline | both are raced too; a stream that opens late is closed | bounded by the code; not covered by a test |
| Q7 (tooling) | The extension build emptied whatever `--out` named; the publish preflight scanned the history's commit messages but not its files; the release CLI could not ask for more than one cosignature; both extension manifests said 0.1.0 | a mistyped `--out` deleted a folder; a private file removed in a later commit would still be published | `--out` is emptied only if everything in it is a file the build writes (R8 below); the preflight scans every file as it was in every commit (R7); `--min-witnesses`; 0.20.0 | tests for the build (a folder holding a file of someone's is left alone, even beside the build's own files; an earlier build is rebuilt); the history scan shown in a scratch clone (R7) |

**From v0.19's own list.** B: release builds no longer contain the test hooks; the build
puts `src/testHooks.release.ts` in their place, and `tests/extensionBuild.test.ts` checks
that neither browser's release build has any of their names while a test build has them.
C: damaged saved sites can be set aside from the settings page, after confirming, kept
under a key of their own (`docs/BROWSERS.md`); tested in both browsers, with the popup
refused. A failed read is never offered this.

**Looked at and left, with the reason.** The report's other points, checked:
- *A stored view edited to drop a revocation* would pass, because the view's leaves are
  not bound to its root. Only someone who can write the browser profile can do that, and
  they can as easily remove the site: outside the threat model above. The checks in Q3
  catch damage, not a well-formed edit.
- *Many large responses at once* are not limited together, only each on its own. A site
  could make the browser hold several at a time (availability). On the roadmap.
- *Firefox's deadline starts with the response*, so a server that never answers is not
  given up by the extension: the browser's own wait applies, and the extension holds
  nothing meanwhile.
- *check-sync* does not ask whether every file is listed; `tests/manifestCoverage.test.ts`
  does.
- *The library's default of one cosignature* stays (it decides verdicts for sites
  already enrolled and for the vectors); the settings page asks for two, and the CLI now
  takes `--min-witnesses`.
- *A first visit reads the whole log*: still so (`ROADMAP.md`, "Bounded first contact").
- *The notice after a restart* (v0.19, "Found by the new checks, known") can still be
  lost when two reloads overlap; the file is still refused. A load known to be replaced no
  longer takes the notice (R5 below), but whether that closes it is not known: it has not
  been reproduced on demand, so it stays listed.

**Not covered.** Preloading Chromium starts on its own (address-bar predictions,
bookmarks, the new-tab page) and another site's page restored from the back/forward cache
in a tab that was let through are not tested. While Chromium's extension cannot read its
sites, a service worker the site registered before it was enrolled, if removing it never
worked, could answer for the site: the block rule does not see what a worker serves.

**A second pass by the same model, on these changes**, found eight more points in them,
four rated high. Each was checked against the code; it also confirmed the unhealthy
refusal (Q1), the allow rules' origin patterns, the read races (Q6), the release build's
hooks, `--min-witnesses` and the set-aside flow.

| # | Found | Fix | Evidence |
|---|---|---|---|
| R1 (high) | Firefox: the `workers_remain` refusal sat in the page check, which a page a worker serves from its own cache never reaches | Firefox also tries removing the workers again as a page or frame of the site is requested, and stops the request if they are still there | code review. Whether a request a worker would answer is stopped there is not tested: removal cannot be made to fail in a browser |
| R2 (high) | A stored log state was checked only as "an object": a `size` of `"0"` would compare as 0, an anchor that anchors nothing | the state must have a whole-number size and a 32-byte root, or be absent; a view's other fields are checked where it is used, and one that fails is read as that anchor alone | unit tests (three malformed states refused, two good ones kept) |
| R3 (high) | An enrolment whose save failed stayed in memory: enrolled, with no rule added | undone in memory too. A failed save of an undo is recorded; storage then still holds the enrolment, which the next start reads and blocks (enrolled and blocked, never one without the other). The moments between saving an enrolment and adding its rule are left: the enrolment is not complete until then | unit test |
| R4 (high) | Chromium: an allow-rule update that failed left the old, wider rule in place while the extension believed the narrow one, and the same request was then skipped | a failed update removes every allow rule (tabs blocked, not let through) and the next change writes them again; the start removes old allow rules before anything else | code review: the rule update cannot be made to fail on demand |
| R5 (medium) | The navigation count was taken when the page check began, after the body had been read; the reload notice and the too-large and too-slow paths did not use it | taken as the request starts (Firefox) or the response pauses (Chromium), and checked on every path, refused files included (after the third pass, below); a load known to be replaced leaves a waiting notice for the load that replaced it | unit tests, each written first and seen to fail (a replaced load set "checking"; a file a page had left reloaded the tab) |
| R6 (medium) | A page restored from the back/forward cache is not checked again, so the popup has no status for it | left: no status is better than one about another page. Firefox, within one site, can still show what it said about the page before (the third pass) | documented (`docs/BROWSERS.md`) |
| R7 (tooling) | The history scan judged file contents but not old file names or sizes, and each version under one path only | every commit's tree is walked: names, sizes and contents, each version under every path it had | a scratch clone: a deleted `.env`, a deleted file with an address, and a fixture's keys copied to a new path, each found only with `--history` |
| R8 (tooling) | The `--out` guard took a folder holding the build's three main files and anything else for an earlier build | emptied only if everything in it is a file the build writes, and a file, not a folder of that name (after the third pass) | test |

**A third pass, on those fixes**, judged R2 and R7 closed and the rest partly closed. Two
more were fixed from it: a file refused for a page the tab has since left no longer marks
or reloads the tab (R5), and a folder named like a file the build writes stops the build
(R8). Its one new finding, allow rules left behind after a failed update if their ids
passed 1,099, needs over a thousand neighbour origins let through at the same moment (the
ids are numbered afresh on each update, not one after another over time). Still, the ids
are now capped at 900, and the fallback also removes any it finds. What it found still
open is left, and documented: in Firefox, a page requested in the moments after a start,
before the site's workers are removed again; the moments between saving an enrolment and
adding its rule; and R6 in Firefox. The three browsers passed every check after the second
pass's fixes and again after the third's.

## Documented gaps — NOT fixed here (by design)

- **Legacy vs post-quantum (own-log witnesses) — now closable, with caveats.** The
  own RFC-6962 log can now take **post-quantum witness cosignatures** (`0xc4`, the hybrid
  counterpart of `0x04`; `note.ts`/`cosignature.ts`/`policy.ts`, v0.10.0). Its
  anti-split-view guarantee is post-quantum **only when every counted witness is enrolled
  `0xc4`**; `0x04` is still accepted (mixed enrollment is the migration path, with a
  witness no-downgrade + distinct-count rule). Caveats: `0xc4` is **unregistered** and has
  **no external vectors**; and this was an **owner-authorised open-core fork** of the
  shared crypto (2026-12-08) — main keeps Ed25519 witnesses by design, so a main→open-core
  port must preserve `0xc4`. (The checkpoint's own signature was already `0xc0` hybrid.)
  *(Superseded in v0.18: the post-quantum witness algorithm is now C2SP's ML-DSA-44,
  `0x06`, with the pairing rule in SPEC §10 step 2. The guarantee is post-quantum only
  when every counted witness has an ML-DSA-44 key enrolled.)*
- **WAICT integrity coverage — security is fail-closed; compatibility is partial.**
  The CSP synthesised for a verified page is `script-src 'self' <approved-hashes>;
  style-src 'self' <hashes>; style-src-attr 'unsafe-inline'; worker-src 'self';
  frame-src 'self'; object-src 'none'; base-uri 'none'` — with **no** `unsafe-eval`, `wasm-unsafe-eval`,
  `unsafe-hashes`, or `unsafe-inline` in `script-src`. So `eval`/`new Function`,
  WebAssembly compilation, inline event handlers, `<object>`/plugins, `<base>`
  injection and external/other-origin scripts are **blocked**; same-origin script bytes
  (including dynamic `import()`) are SHA-256-filtered against the manifest; the enrolled
  site's **service workers are purged** and a worker-script fetch at any path is refused
  (F2 — confirmed in Firefox 140.7 ESR, and since v0.18 in Chromium 144 and Chrome for
  Testing 156); listed same-origin **frames are hash-checked and
  get the same CSP** (non-HTML frames refused), other-origin code asked for by any enrolled
  page, frame or worker is cancelled, and workers carry the policy as a header (A1, B3). (SW invalidation and iframes *are* implemented — an earlier draft of
  this list wrongly said otherwise.) **The navigated document itself is now enforced**
  (§10a, V1–V3) and `fallback_hashes` with it. What is still *partial* is
  **compatibility** with WAICT's other hash **categories**
  (`event_handler_hashes`/`eval_hashes`/`wasm_hashes`/`inline_url_hashes`/`style_attr_hashes`):
  they are parsed and validated (v0.13.0) but the extension does not act on them, so a page that depends on them
  **breaks (is refused) rather than running** — a feature-coverage gap, not a security
  hole. WAICT's opt-out manifest (`emergency_opt_out`) is implemented as a **withdrawal**
  (v0.17; see *Withdrawal, network witnesses, §10 written twice*). **`max-age` persistence is superseded, not missing:** an
  enrolled site is pinned until the user unenrols it — a page that drops the header is
  refused (`no_policy`) — which is stronger than WAICT's time-bounded `max-age`. Discovering
  WAICT on sites that are *not* enrolled is out of scope, because the trust anchors (log
  and witness keys) come from enrolment.
- **Domain separation of keys — closed (v0.11.0).** `0xc0`, `0xc4` and `0xc6` each derive
  their halves with their own HKDF salt, so one seed reused across roles yields unrelated
  keys (asserted by a test). The `0xc6` frozen vectors were regenerated accordingly.
  *(v0.18: `0xc4` is gone; the ML-DSA-44 witness key comes straight from its seed, as
  FIPS 204 specifies, and its signed message names it as a cosignature, so it cannot be
  replayed as a note or WAICT-root signature.)*
- **CHWP layer above the primitive.** `ChainNode` key-derivation transport, and the
  `asset_hosts_hash` serialization widths, rest on assumptions (filed as clarifications).
- **Fork at a *larger* tree size.** Equivocation detection (finding #8) covers a conflict
  at the *same* `N`. Catching a fork to a *larger* `N` on an incompatible history needs a
  **consistency proof** between the anchored head and the new one — a format WAICT's
  prefix-tree draft does not define (filed as a clarification, Q10). Absent that, the
  **witness quorum is the designed defense**, exactly as in any witnessed transparency
  log: a split view can only be presented if a quorum of trusted witnesses cosigned the
  conflicting head. §10's own-log `forked` reason is broader than this WAICT-path check.
- **Domain normalization — canonical-or-refuse (v0.11.0).** The CHWP verifier no
  longer keys a hand-typed domain silently: `policy.domain` must already be the canonical
  WHATWG host (lower-case, punycode, normalised IPv4, no userinfo/port/path), else
  `bad_domain`. Still open: whether WAICT keys on that form, and the trailing dot (Q8).
- **Supply chain — partly closed.** CI actions are **pinned to commit SHAs** with a
  read-only token (v0.11.0) — pinned but **never executed**, because there is still no
  remote. **Every commit** carries a `Claude-Session` trailer; scrubbing it
  rewrites history and every tag, so it waits for the owner's explicit decision before
  publishing.
- **Log scaling (A4) — a returning verifier is bounded since v0.15.0; first contact is not.**
  Until v0.14 every page check downloaded the whole `entries` list and re-hashed it: O(N)
  network, memory and CPU per navigation. Since v0.15 the extension remembers a **view**
  (the tree's Merkle frontier, O(log N) hashes, plus its own site's leaves) and reads only
  the **entry bundles** appended since (C2SP tlog-tiles layout; SPEC §9 item 4, §10b).
  The frontier plus the new entries must give the signed root, which also proves the new
  tree extends the remembered one. `scripts/bench-evaluate.ts`, one laptop under load
  (same run for every column; absolute times about 1.7× the earlier recording):

  | Entries | First contact | Returning, `{size, root}` anchor (≤ v0.14) | Returning with a view, 10 new |
  |---|---|---|---|
  | 1k | 0.3 MiB, 45 ms | 0.3 MiB, 62 ms | 60 KiB (1 bundle), 14 ms |
  | 10k | 2.8 MiB, 295 ms | 2.8 MiB, 380 ms | 4 KiB (1 bundle), 13 ms |
  | 100k | 28.5 MiB, 3.0 s | 28.5 MiB, 3.5 s | 42 KiB (1 bundle), 13 ms |

  (The bundle size depends on where the new entries fall in a 256-entry bundle, not on N.)
  Equivalence is tested, not assumed: a property test runs random multi-site logs —
  releases, revokes, re-releases, other sites, `generic`, malformed entries — at random
  sizes across bundle boundaries, and requires the incremental and whole-log decisions to
  match (it catches an off-by-one index and a dropped remembered leaf when they are planted).
  The one difference, by name only: a log that rewrote the past and grew is refused as
  `log_mismatch` rather than `forked`. In Firefox, a returning visitor read one bundle and
  never the whole list; a tampered bundle was refused; and the view survived a restart.
  The v0.14 extension fails all three checks. A log that serves no bundles (one written
  before v0.15) answers 404; the extension then reads the whole list, which is §10 itself
  (a fourth Firefox check; without that fallback, every return visit to such a log was
  refused as `unreachable`, which the advisor's review caught before the tag). A malformed
  bundle or a redirect is still refused. Since v0.16, two more Firefox checks: a stored
  v0.14 `{size, root}` anchor upgrades to a view (whole list once, checked against the old
  anchor, then bundles only), and a v0.14 anchor that disagrees with the log is still
  refused (`forked`); and a visitor more than 32 bundles behind (the harness appends 8,392
  other-site entries) reads the whole list once, then is back on bundles. With the cap
  lifted, or the old anchor ignored, exactly those checks fail. **Still O(N):** first
  contact (and a verifier more than 32 bundles, 8,192 entries, behind), capped at 32 MiB
  (`log_too_large`). A bounded first contact needs a verifiable per-origin map (WAICT's
  prefix tree; `chainProof.ts` verifies it but is not wired into the extension).
- **No upstream CHWP/cosignature vectors; no live service.** WAICT ships KATs only for
  the Merkle-Patricia tree (which we pass cross-implementation). For
  `ChainHeadWithProof` and `waict-cosignature` there are none, so we publish frozen,
  self-generated verify-only vectors (`vectors/waict-chwp/`, `vectors/waict-cosignature/`,
  with provenance) under the documented reading. The cosignature vectors are re-verified
  by a from-scratch verifier that shares no code with the reference
  (`tests/independentConsumer.test.ts`) — **consistency** evidence, not interop; official
  vectors are requested from the WG (clarifications Q11). No live WAICT transparency
  service was exercised (none exists to test against).

## Checked and found solid

- **`fromBase64` is strict/canonical.** It rejects wrong length, the URL alphabet,
  stray characters, missing padding, and non-canonical trailing bits (it re-encodes and
  compares). The dead agent's "lenient base64" lead does not hold.
- **The Verify extension enforces by blocking, not report-only.** It reads only the
  `manifest=` URL from the header and blocks regardless of the header's `mode-*` value;
  each script / stylesheet / object / subframe is filtered by SHA-256
  (`filterResponseData`), service workers are purged and refused (see F2 for what is
  browser-verified), and a synthesized CSP
  admits exactly the manifest's inline hashes — so inline, `eval`, and other-origin
  script cannot run. **WebAssembly, dynamic `import()` and module workers are exercised
  in Firefox 140.7 ESR (v0.15.0):** WebAssembly does not compile (both
  `new WebAssembly.Module` and `WebAssembly.compile` throw `CompileError`); a listed module
  loaded with `import()` runs, and the same module served tampered blocks the page
  (`modified_file`) without running; a module worker's listed static import runs,
  tampered it blocks the page, and its import from another origin is never fetched. Each
  check fails with its guard disabled (`wasm-unsafe-eval` added; hash mismatches let
  through; the other-origin cancel and the worker policy header removed).

## Local-model red-team pass (Ollama `gemma3:4b`)

Run on the author's own machine (`http://localhost:11434`), model digest
`68ceab7e468a`, `temperature 0`, `seed 42`, `num_ctx 16384`, `stream:false`. One
focused bug-finding prompt per attack class per file; `prompt_eval_count` confirmed the
**whole file** was in context each time (no silent truncation). Raw transcripts are kept
in the author's scratchpad.

| File | Attack class | prompt_eval | Raw leads | Confirmed |
|---|---|---|---|---|
| `chainProof.ts` | parsing / malleability / trailing bytes | 4264 | 7 | **0** |
| `chainProof.ts` | verify ordering / trust policy | 4532 | 5 | **0** |
| `mpt.ts` | proof parsing / malleability | 2507 | 4 | **0** |
| `waictCosignature.ts` | domain separation / length | 3178 | 4 | **0** |

**Result: 20 leads, 0 confirmed.** Each was reproduced-or-refuted by hand. The failure
modes were characteristic of a 3.9 B model: most leads flagged a **correct fail-closed
rejection** as a "bug" (e.g. "an out-of-range `inc_proof` length throws" — that is the
intended refusal); several misread deterministic design (the total-order byte sort in
`assetHostsHash`, the intentional segment reversal in `proveInclusion` that passes
WAICT's 36 inclusion KATs); one **hallucinated line numbers** (333, 253–273) that do not
exist in a 191-line file; and one claimed a bare `0x06` line "will return the timestamp"
under a hybrid key, which the no-downgrade test directly disproves. Two leads usefully
**corroborated** this round's work rather than finding anything new: the same-size/
different-root equivocation scenario (now detected, finding #8) and the composite-key
length guard (now added, finding #9 — the model itself labelled it "a defensive check,
not a vulnerability"). The model's one legitimate observation — that `domainKey` does no
case/IDNA normalization — is a **documented** fail-closed interop caveat, not a verifier
bug. Net: the local pass raised confidence but found no defect; it is not a substitute
for an independent human audit.

### Second pass — uncensored Qwen3.6-35B-A3B (IQ3_XXS)

The owner asked to re-run with the larger local model. A first attempt used a naive
config (whole-layer GPU offload, no chat-template, default reasoning) and produced
**truncated, self-contradicting** output — all three completions hit the token cap; it
was discarded, not triaged. The pass reported here used the launcher's measured-optimal
**streamed-MoE** config — experts on CPU, a 1.1 GiB hot-expert cache on the 4 GB GPU,
flash-attention, 8-bit KV cache, `--temp 0.6 --top-p 0.95 --top-k 20` — with `/no_think`
and a strict "list only" instruction, the whole file in context, and the **raw JSON
saved and checked**: `reasoning_content` was empty on all three (so the text is the
model's actual answer, not stray chain-of-thought).

| File | finish | Concrete leads | Confirmed |
|---|---|---|---|
| `chainProof.ts` | stop (953 tok) | 10 | **0** |
| `waictCosignature.ts` | length (2000 tok) | 5, then a repetition loop | **0** |
| `mpt.ts` | stop (288 tok) | 3 | **0** |

**~18 concrete leads, 0 confirmed.** With the right config the leads were well-formed
and checkable, and every one was refuted by reading the code. Representative:
- *"`seenKeys` double-counts a witness"* — false; the loop is per-witness, `break`s on
  the first valid signature, and the set is keyed by `pub`.
- *"the DataView uses a fixed offset, wrong for a subarray"* — false; it uses
  `bytes.byteOffset`.
- *"a truncated ML-DSA / Ed25519 signature is accepted"* — cannot happen; the body
  length is checked `=== HYBRID_BODY_LEN`/`ED_BODY_LEN` **exactly** before slicing, and
  `verifyEd25519` re-checks `len === 64`.
- *"the MPT proof isn't bound to the key's path"* — the leaf is `H(key‖value)` and the
  recomputed root must equal the committed root, so a mismatched `r`-sequence needs a
  SHA-256 collision (what WAICT's 5 adversarial MPT KATs test).

Honest characterisation: at IQ3_XXS (≈3-bit) the model is **capable of clean, specific
output** (the `chainProof` list) but **unstable** — the `waictCosignature` run
degenerated into a repetition loop ("Hybrid Body Confidentiality / Availability /
Scalability …") after five real leads. It surfaced no defect; it is corroboration, not
an audit.

## CodeQL (javascript-security-extended, CLI 2.27.6)

A database was built over the whole repo and analysed with the `security-extended`
suite (105 queries). Six results landed in non-`node_modules` paths; **none is a real
defect in the verifier or its trust path**:

| Result | Where | Verdict |
|---|---|---|
| `js/biased-cryptographic-random` | `dist/verify/background.js:143` | **False positive** — it is `@noble/hashes` hex→bytes decoding (`n1*16+n2`), not RNG; and `dist/` is git-ignored **build output**, not source and not in the MANIFEST. |
| `js/path-injection` | `tests/waictEndToEnd.test.ts:99` | **Test-only** — the e2e harness builds a throwaway server directory from test-controlled data; not a library code path. |
| `js/file-system-race` ×4 | `scripts/waict-{manifest,log,witness}.ts` | **Operator CLIs** — offline release-authoring tools that run on the operator's own files; a TOCTOU there is not attacker-facing under the threat model (attacker = malicious server → browser). Informational hardening only. |

So the SAST pass agrees with the test batteries and both local models: no exploitable
defect in the security-critical path. (The four CLI TOCTOU notes are candidate
defensive hardening, not vulnerabilities.)

### On "GitHub / Cloudflare / cybersecurity red-team skills"

Searched for an official downloadable one that fits a client-side hash-and-signature
verifier. **There is no single official Cloudflare/GitHub checklist** that combines
repo review + cryptography + JavaScript static analysis. What the public secure-code-
review checklists (Endor Labs, Snyk, GitGuardian, HackTheBox) actually recommend is a
toolchain and a scope, both of which were applied here:

- **Tools.** `semgrep` + `CodeQL` in CI, plus secrets scanning. All were run this
  round: `semgrep` (`p/javascript` + `p/secrets`) 0, `npm audit --omit=dev` 0, and the
  CodeQL `security-extended` suite 6 results → **0 real defects** after triage (above).
- **Scope, applied by hand to this verifier:** cryptographic operations (strict
  Ed25519 `zip215:false`; hybrid both-must-verify + no-downgrade; `0xc0`/`0xc6` domain
  separation; canonical base64 and canonical MPT); untrusted-input handling (every
  parser length-checks, rejects trailing bytes, and fails closed — fuzzed); trust /
  authorization (witness quorum of distinct keys over a trusted `tdomain`);
  verify-before-act ordering (tombstone and equivocation only post-verification); and
  secrets (none in tree; authorship neutral). No gap was found by this pass.

No third-party "red-team" repositories were cloned or executed: running an unaudited
repo's scripts is itself a supply-chain risk, and nothing in the public checklists
required it. (Cloudflare has recently published an AI *security-audit skill* — a
six-phase adversarial code review; it is not installed in this session, but its method
— adversarial review followed by independent verification — is what the advisor-guided
pass above did by hand.)

## Independent AI reviewer (not re-run this round)

An earlier cloud reviewer was started over the same files but **terminated early** on the
account's 5-hour API limit before producing a report; its transcript is unreviewed and was
**not** acted on. The two leads named in its final status line — lenient base64, and
external-script enforcement — were each checked by hand above and did not hold. **This
round the owner instructed that no cloud subagent be launched**, so it was not resumed;
the local `gemma3:4b` pass above stood in for it. A genuinely independent review remains
available on demand via `/code-review ultra` from a session rooted in this repo.
