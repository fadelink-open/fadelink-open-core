# FadeLink Open Core

**A verifiable, post-quantum transparency core — and a browser extension that
checks it.** This is the reusable mechanism underneath FadeLink: the part whose
whole point is that *you don't have to trust us*, so it is the part that should
be open.

> **Status: DRAFT, not yet published.** This is an independent reference project,
> extracted from FadeLink's (proprietary) monorepo and now maintained on its own —
> dependencies are pinned for reproducible crypto (see `package-lock.json`), and it
> has begun to diverge from the product (e.g. a neutral, configurable log path —
> see `PROTOCOL.md`). Nothing here has been pushed to a public host; publishing is
> the owner's decision. The licence below covers this project only; the wider
> FadeLink product stays proprietary.

## The one idea

Everyone will soon *claim* post-quantum encryption. The thing almost no one ships
is a way to **check the claim**. FadeLink Open Core is that chain:

```
reproducible release  ->  publicly logged  ->  hybrid PQ-signed  ->  crypto-inventoried  ->  browser-verifiable
```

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
| `packages/core/src/crypto/encoding.ts` | Base64 / byte helpers the above depends on. |
| `packages/core/src/crypto/inventory.ts` | The **Cryptographic Bill of Materials** (CBOM): the four primitives this core uses (Ed25519, ML-DSA-65, HKDF, SHA-256) and their FIPS standing — scoped to the open core and machine-checked by `tests/cryptoInventory.test.ts`. |
| `packages/core/src/workspace/canonical.ts` | Canonical JSON used when hashing a note body. |
| `extensions/fadelink-verify/` | The `Integrity-Policy-WAICT-v1` verifier (Firefox extension). **Origin- and path-generic:** it watches all sites, a release build bakes in **no** trusted sites, and each enrolled site brings its own log keys and (optionally) its own `logPath` — the default is the neutral `/.well-known/transparency/v1`; nothing vendor-specific is hard-coded. Maintained by FadeLink (hence the name), but **not** FadeLink-locked. `PROTOCOL.md` lists the remaining conformance gap (aligning the composite-signature id with the IETF LAMPS draft). |
| `tests/` | The WAICT, trust-policy, hybrid-signature, CBOM and log-path suites (60 tests), plus the known-good composite checkpoint fixture. |

**Deliberately not here:** the FadeLink chat/file-transfer/calling product, the
relay server, the business/workspace edition, monetisation, and anything that is
a *product feature* rather than *verifiable-delivery mechanism*. Those stay
proprietary. Open-sourcing the verifier and the log format loses nothing
competitive — a verifier everyone can run and a log anyone can audit are supposed
to be public — and it is what lets the claim be independently checked.

## Show us the thing — run it yourself

```bash
npm ci                 # reproducible install from the pinned lockfile

npm test               # 1. transparency + hybrid-PQ-signature suites — 53/53
npm run typecheck      # 2. the core type-checks on its own
npm run build:verify   # 3. build the verifier extension (load via about:debugging)
npm run check-sync     # 4. release-file integrity: files match MANIFEST.json
```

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
  (zip215:false) rejections hold (`tests/waictCore.test.ts`).

The ML-DSA-65 half uses the **FIPS 204 external** signing interface (context
`fadelink/hybrid-note/v1`), so a conforming independent ML-DSA verifier accepts
it; this is validated against NIST ACVP vectors in the upstream crypto-KAT suite.

## Licence and the commercial path

Licensed under the **Mozilla Public License 2.0** (`LICENSE`), chosen because it
is Mozilla's own licence and its file-level copyleft fits an open-core model: the
open files stay open, while a proprietary product may incorporate them as a
*Larger Work*. The author retains copyright and the right to ship a proprietary
commercial edition built on this core. Contributions use the DCO today; whether to
add a CLA later is the maintainer's open choice (see `CONTRIBUTING.md`). Under a
Mozilla fellowship the open licence is determined *with* Mozilla; MPL-2.0 is the
proposal.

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
