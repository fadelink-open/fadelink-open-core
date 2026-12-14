# FadeLink Open Core

**Make a web app prove it runs the code it published.**

A server that is hacked, seized or quietly ordered to can send one person a backdoored
version of a web app, and nobody else would ever see it. FadeLink Verify, a browser
extension for Firefox and for desktop Chromium, refuses to run a page's code unless
those exact bytes are in a public, append-only transparency log, signed with Ed25519
**and** ML-DSA-65 (both must verify) and cosigned by independent witnesses (with
ML-DSA-44, C2SP's post-quantum witness cosignature). To backdoor one visitor, an
attacker first has to publish the backdoor where anyone can see it.

**Try to break it in your browser, with nothing to install: the [Tamper Lab](https://fadelink-open.github.io/fadelink-open-core/).**
Fourteen attacks, from two extra lines in a script to a forged signature or a replayed
withdrawal, each run through the real verifier, with an honest server and a real withdrawal
to compare, plus an editor for your own. It is one
self-contained page that makes no network requests. To run it from this checkout,
offline: `npm run lab`, then open the `file://` link it prints.

> **Status: early, pre-1.0.** It works end to end and is tested by 591 tests and in real
> browsers (Firefox, 47 checks; Chromium and Chrome for Testing, 51 each), but it has not
> had an independent security review, no site depends on it yet, and no public log or
> witness is running yet. It is built with
> AI-assisted development ([`GOVERNANCE.md`](./GOVERNANCE.md#how-this-is-built)). In
> Chromium it works through the browser's debugger, which shows a bar while it runs;
> Safari and the browsers on iOS cannot run it. [`docs/BROWSERS.md`](./docs/BROWSERS.md) has each browser.
>
> **Where it comes from.** FadeLink Open Core is part of the FadeLink platform: its
> verifiable-delivery core, extracted and published for public use. It works on its own,
> for any site. The licence (MPL-2.0) covers this repository only; the rest of the
> platform (chat, file transfer, calling and the relay server) stays proprietary
> ([`GOVERNANCE.md`](./GOVERNANCE.md#relationship-to-the-fadelink-product--the-fork-rule)).

## Start here

| If you are… | Go to |
|---|---|
| curious | the Tamper Lab, then *What a pass proves* on that page |
| a security researcher | [`BREAK_IT.md`](./BREAK_IT.md): what counts as a break, how to report it, credit |
| running a site | [Run the whole chain](#show-us-the-thing--run-it-yourself): manifest, log, witness, verify |
| willing to watch a log | [`docs/RUN_A_WITNESS.md`](./docs/RUN_A_WITNESS.md): the most useful thing you can run |
| an implementer | [`docs/PORTING.md`](./docs/PORTING.md) and [`SPEC.md`](./SPEC.md): write a verifier, prove it agrees |
| deciding whether to trust it | [`SECURITY_REVIEW.md`](./SECURITY_REVIEW.md): every finding, fix and limit |

Where it is going, and what it needs before others can depend on it (each item says
when it is done): [`ROADMAP.md`](./ROADMAP.md).

> **Relationship to WAICT.** This implements the **WAICT** integrity draft's header
> and manifest closely (the `waict-wg` drafts, targeting W3C WebAppSec), and adds a
> **post-quantum** signature the WAICT drafts do not have anywhere. It also implements
> WAICT's transparency **Merkle Patricia tree primitive** — and passes WAICT's own
> test vectors — plus a post-quantum profile of WAICT's witness cosignature. Its own release
> log is not interoperable with WAICT's end to end yet: it uses an RFC 6962 tree where WAICT's
> transparency draft uses a domain-keyed prefix tree ([`PROTOCOL.md`](./PROTOCOL.md)). For a term-by-term map
> (same / differs / extends) against the real `waict-wg` specs — and the ready-to-file
> PQ profile proposal — see [`WAICT_ALIGNMENT.md`](./WAICT_ALIGNMENT.md).

## The one idea

Everyone will soon *claim* post-quantum encryption. The hard part is giving a user
a way to **check the claim** — and to keep that check valid against a future
quantum computer. FadeLink Open Core is that chain:

```
release manifest  ->  publicly logged  ->  hybrid PQ-signed  ->  crypto-inventoried  ->  browser-verifiable
```

What the log proves, precisely: that the bytes a site serves are the ones listed in a
manifest that a signed, witnessed log entry names, together with the commit the
**builder claims** they came from. It does **not** prove those bytes were built from that
commit: the stamp's `reproducible` flag is the builder's attestation, not a rebuild.

Concretely, a browser extension (`extensions/fadelink-verify/`) can refuse to run
web app code unless that exact code appears in a public, append-only transparency
log, whose checkpoints are signed with a **hybrid Ed25519 + ML-DSA-65** signature
that is valid only if **both** halves verify — so the record of what-code-ran
stays checkable even against a future quantum computer. It trusts **nothing** by
default; an operator enrols the log and witness keys they choose.

## What's in here (and what isn't)

| In scope (MPL-2.0) | What it is |
|---|---|
| `packages/core/src/waict/` | The transparency core: RFC 6962 Merkle tree, C2SP signed-note format, checkpoints, witness cosignatures, inclusion proofs, the trust-policy evaluator, and the hybrid PQ signer/verifier (`note.ts`, alg `0xc0`). |
| `packages/core/src/waict/mpt.ts` | WAICT's **Merkle Patricia tree** primitive (root / prove / verify), passing WAICT's own KATs. |
| `packages/core/src/waict/waictCosignature.ts` | WAICT's `0x06` witness cosignature + a post-quantum `0xc6` hybrid profile of it. |
| `packages/core/src/waict/chainProof.ts` | WAICT `ChainNode` hashing + an end-to-end **`ChainHeadWithProof` verifier** (enforces the witness trust policy, tombstone-after-verification). |
| `packages/core/src/waict/witnessProtocol.ts` | The witness side of C2SP **tlog-witness** `add-checkpoint`: every status rule (400/403/404/409/422), pure, so `waict-witness.ts serve` can run a witness over HTTP. |
| `packages/core/src/crypto/encoding.ts` | Base64 / byte helpers the above depends on. |
| `packages/core/src/crypto/inventory.ts` | The **Cryptographic Bill of Materials** (CBOM): the five primitives this core uses (Ed25519, ML-DSA-65, ML-DSA-44, HKDF, SHA-256) and their FIPS standing — scoped to the open core and machine-checked by `tests/cryptoInventory.test.ts`. |
| `packages/core/src/workspace/canonical.ts` | Canonical JSON used when hashing a note body. |
| `extensions/fadelink-verify/` | The `Integrity-Policy-WAICT-v1` verifier, a browser extension: Firefox reads responses with `webRequest.filterResponseData`, desktop Chromium with `chrome.debugger` (`src/chromium.ts`), and both share the decisions (`src/engine.ts`); see [`docs/BROWSERS.md`](./docs/BROWSERS.md). **Origin- and path-generic:** it watches all sites, a release build bakes in **no** trusted sites, and each enrolled site brings its own log keys and (optionally) its own `logPath` — the default is the neutral `/.well-known/transparency/v1`; nothing vendor-specific is hard-coded. Maintained by FadeLink (hence the name), but **not** FadeLink-locked. `PROTOCOL.md` lists the remaining conformance gap (aligning the composite-signature id with the IETF LAMPS draft). |
| `scripts/` | The **whole chain, as CLIs**: `waict-manifest.ts` (build a manifest + build stamp from *any* directory of static files — framework-agnostic), `waict-log.ts` (mint a log key, append a release, revoke one, or publicly withdraw a site), `waict-witness.ts` (independent witness cosignatures, C2SP's post-quantum ML-DSA-44 `0x06` by default or classical Ed25519 `0x04` with `--alg ed25519`, one key or both under one name, from the log directory or over HTTP: `serve` is a C2SP tlog-witness endpoint, `submit` asks one), `verify-release.ts` (check a live site from outside, the way the browser extension does), `check-sync.mjs` (integrity), `gen-vectors.ts` and `gen-policy-vectors.ts` (the conformance vectors; the policy cases' outcomes are written by hand and checked against the reference), `build-lab.ts` (the Tamper Lab), and `independent-verifier.mjs` (a second implementation of the verifier, by the same author, that imports **no** core code and decides the whole §10 policy itself), and `check-openssl-mldsa44.ts` (`npm run check:openssl`: our ML-DSA-44 witness signatures against OpenSSL's). |
| `SPEC.md` + `vectors/` | The **normative wire-format spec** (keys, signed notes, the `0xc0` hybrid signature, checkpoints, cosignatures, the Merkle tree, the manifest, the serving contract, and the verify algorithm) and **language-neutral conformance vectors** any implementation can check itself against. |
| `tests/` | The WAICT, trust-policy, hybrid-signature, CBOM, log-path, **conformance-vector** and **second-verifier** (`scripts/independent-verifier.mjs`) suites **and a full end-to-end test** (`waictEndToEnd.test.ts`: build → mint → log → cosign → serve → verify, plus its refusal cases) — 591 tests in all — with the known-good composite checkpoint fixture; and `tests/browser/` (the extension in real Firefox and Chromium, opt-in). |

**Deliberately not here:** the FadeLink chat/file-transfer/calling product, the
relay server, the business/workspace edition, monetisation, and anything that is
a *product feature* rather than *verifiable-delivery mechanism*. Those stay
proprietary. Open-sourcing the verifier and the log format loses nothing
competitive — a verifier everyone can run and a log anyone can audit are supposed
to be public — and it is what lets the claim be independently checked.

## Show us the thing — run it yourself

```bash
npm ci                 # reproducible install from the pinned lockfile

npm test               # 1. all suites, incl. the end-to-end chain and the Tamper Lab's 16 cards — 591/591
npm run typecheck      # 2. the core type-checks on its own
npm run build:verify   # 3. build the verifier extension for Firefox (load via about:debugging);
                       #    build:verify:chromium for Chromium (chrome://extensions, developer mode)
npm run check-sync     # 4. release-file integrity: files match MANIFEST.json
npm run test:browser   # 5. opt-in: the extension in a real headless Firefox (skips if none);
                       #    test:browser:chromium in Chromium or Chrome for Testing (CHROMIUM=…)
npm run ci:local       # 6. opt-in: CI's steps in a clean, digest-pinned container (needs Docker)
npm run lab            # 7. the Tamper Lab: one self-contained page; prints a file:// link to open
```

Steps 1 to 4, and the Lab's build, also run on GitHub for every push and pull request; the
results are at
https://github.com/fadelink-open/fadelink-open-core/actions/workflows/ci.yml.

**Or run the whole chain by hand, for any directory of static files:**

```bash
node --import tsx scripts/waict-manifest.ts --dir ./my-site --out build        # build a manifest (+ stamp) for any site
node --import tsx scripts/waict-log.ts     new-key --name log.example/releases --out log-key
node --import tsx scripts/waict-witness.ts new-key --name witness.example       --out witness-key
node --import tsx scripts/waict-log.ts     append --key log-key --origin https://my-site.example --dist build --log logdir --allow-unreproducible
node --import tsx scripts/waict-witness.ts cosign --key witness-key --log-key <log vkey> --state wstate --log logdir
# serve ./my-site, the manifest, and the log: logdir/entries.json AS <logPath>/entries,
# checkpoint and tile/ as they are, nothing else from logdir (PROTOCOL.md). Then:
node --import tsx scripts/verify-release.ts https://my-site.example --log-key <log vkey> --witness-key <witness vkey>
```

A witness on another machine, over HTTP ([C2SP tlog-witness](https://c2sp.org/tlog-witness)):
it needs no copy of the log, only consistency proofs, and it remembers what it signed.

```bash
node --import tsx scripts/waict-witness.ts serve  --key witness-key --log-key <log vkey> --state-dir wstate --port 7380
node --import tsx scripts/waict-witness.ts submit --log logdir --witness http://witness.example:7380/ --witness-key <witness vkey>
```

A site that stops using this can say so publicly, in its own log:
`waict-log.ts withdraw --key log-key --origin https://my-site.example --dist build --log logdir`.
Verifiers then refuse its pages as `withdrawn`: they never run, and never stop checking on
their own. Turning checking off is the visitor's choice (the extension offers it). An old
withdrawal replayed after the site logs a new release is refused as `outdated`.

That is the point: mint a key, build a manifest for *any* site, log it, have an
independent witness cosign it, and let anyone verify it — no FadeLink product
required. The end-to-end test runs exactly this chain and proves it also *refuses*
a tampered file, the wrong key, a missing witness, an unlogged manifest and a
revoked release.

Dependencies are pinned to exact versions, because ML-DSA-65 key derivation is
version-sensitive: a floating `@noble/post-quantum` range derives a *different*
keypair from the same seed, which the regression test (`tests/waictHybrid.test.ts`)
exists to catch. `npm ci` reproduces the exact tree that signed the committed
fixture.

What the tests actually prove, among other things:
- a hybrid checkpoint round-trips, and is rejected if **either** the Ed25519 or
  the ML-DSA-65 half is forged or stripped (`tests/waictHybrid.test.ts`);
- the trust-policy evaluator will **not** accept a downgrade to a classical-only
  signature once a composite key is trusted for an origin (`tests/waictPolicy.test.ts`);
- the C2SP note / checkpoint / cosignature round-trips and strict-Ed25519
  (zip215:false) rejections hold (`tests/waictCore.test.ts`);
- a second implementation of the whole §10 decision, which imports no core code, gives
  the same answer as the reference on 83 cases whose outcomes were written by hand
  (`tests/policyVectors.test.ts`, `vectors/policy/`);
- a withdrawal is honoured only after every other check, only as the site's newest
  release, and never runs a page (`tests/withdrawal.test.ts`);
- a network witness refuses a forked log (422) and signs nothing
  (`tests/witnessProtocol.test.ts`);
- a witness enrolled with ML-DSA-44 is never satisfied by an Ed25519 line alone, and one
  enrolled with both needs both (`tests/pqWitnessCosign.test.ts`); OpenSSL 3.5 derives
  the same ML-DSA-44 keys and accepts our signatures, and we accept its
  (`npm run check:openssl`).

The ML-DSA-65 half uses the **FIPS 204 external** signing interface (context
`fadelink/hybrid-note/v1`), so a conforming independent ML-DSA verifier accepts
it; the FadeLink platform's crypto test suite checks it against NIST ACVP
vectors (that suite is not part of this repository).

## Licence and the commercial path

Licensed under the **Mozilla Public License 2.0** (`LICENSE`), chosen because it
is Mozilla's own licence and its file-level copyleft fits an open-core model: the
open files stay open, while a proprietary product may incorporate them as a
*Larger Work*. The author retains copyright and the right to ship a proprietary
commercial edition built on this core. Contributions use the DCO today; whether to
add a CLA later is the maintainer's open choice (see `CONTRIBUTING.md`). MPL-2.0 is
the proposal: under a standards or funding body, the open licence is settled with that
body.

Trademark note: "FadeLink" names are used here only to identify provenance. This
project is independent and is **not** affiliated with or endorsed by Mozilla; no
Mozilla marks are used.

## Integrity

`MANIFEST.json` records the SHA-256 of every source, test and extension file, and
`scripts/check-sync.mjs` re-verifies them — so a published copy can be checked for
tampering against the manifest. The transparency core, the `crypto/` helpers, the
CBOM and the tests began as verbatim extractions from the FadeLink monorepo; the
extension has since diverged (see `PROTOCOL.md` §roadmap). The source carries no
per-file licence header; MPL-2.0 applies via this project's `LICENSE`.
