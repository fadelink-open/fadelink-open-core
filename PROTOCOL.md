# The verifiable-delivery mechanism — what it is, and the road to a standard

This project is a **reference implementation**, not a new protocol invented here.
It implements three things that already exist in draft and combines them with one
post-quantum extension:

| Layer | Basis | Status here |
|---|---|---|
| Browser enforcement | `Integrity-Policy-WAICT-v1` response header (WAICT draft) | implemented in the Verify extension |
| Transparency log | RFC 6962 Merkle tree + C2SP signed notes / checkpoints / witness cosignatures | implemented in `waict/` |
| Signature on long-lived checkpoints | **hybrid Ed25519 + ML-DSA-65 composite** (this project's extension) | implemented; see below |
| Crypto inventory | CycloneDX-style CBOM | `crypto/inventory.ts` |
| Build + log + verify tooling | generic manifest builder, log, witness, verify CLIs | `scripts/*` |

The honest claim is therefore: *a complete, runnable reference implementation of
WAICT + C2SP + RFC 6962 — build a manifest for any site, log it, cosign it, verify
it — plus a candidate post-quantum extension.* The whole chain runs end to end in
`tests/waictEndToEnd.test.ts`, including five refusal cases. It is **not yet
conformant to a single neutral standard end to end**, and the gaps below say where.

## Serving contract — what a site must publish

Any server, on any framework, becomes verifiable by publishing three things; a
browser (or `verify-release`) then checks them. This is the most protocol-like
piece, and it is defined in `packages/core/src/waict/wellknown.ts`:

1. **A header on every page:** `Integrity-Policy-WAICT-v1: max-age=300,
   mode-script=report, mode-worker=report, mode-wasm=report, manifest="<url>"`,
   where `<url>` is `/.well-known/waict/m/<id>` and `<id>` is the first 22 base64url
   chars of SHA-256 of the manifest response body (`manifestUrlId`).
2. **The manifest response**, served at that URL and produced by the core's
   `manifestResponse()`: **line 0** is the manifest JSON (`url_hashes` of every
   served file, plus `inline_js_hashes`/`inline_css_hashes`); **line 1** is a
   base64url JSON bundle `{v, leafIndex, leaf, inclusion, checkpoint}` carrying the
   leaf's RFC 6962 inclusion proof; a **trailing newline is required** (verifiers
   split on `\n` and expect ≥3 lines). Verifiers read line 0 and recompute
   inclusion from the log's entries, so the bundle is advisory.
3. **The transparency log**, at `<origin><logPath>/checkpoint` and
   `<origin><logPath>/entries`, where `logPath` defaults to the neutral
   `/.well-known/transparency/v1` and must be origin-relative (the verifier refuses
   a `logPath` that would point at another origin).

`waict-manifest.ts` produces (1); `waict-log.ts`/`waict-witness.ts` produce (3);
`verify-release.ts` and the Verify extension consume all three. The reference
server in the end-to-end test is ~40 lines — any stack can serve the same.

## The hybrid signed note (algorithm id `0xc0`)

A checkpoint is a C2SP signed note. In addition to the existing algorithm ids
(`0x01` Ed25519, `0x04` cosignature/v1), this project defines:

- **`0xc0` — hybrid Ed25519 + ML-DSA-65.** The public key is
  `ed25519_pub(32) || mldsa65_pub(1952)`; the signature is
  `ed25519_sig(64) || mldsa65_sig(3309)`. A line is valid **iff both halves
  verify** — there is no fallback, so an attacker who breaks one primitive cannot
  strip the other (verified by `tests/waictHybrid.test.ts`, and enforced against
  downgrade in `tests/waictPolicy.test.ts`).
- The ML-DSA-65 half signs the **FIPS 204 external** message
  `M' = 0x00 || len(ctx) || ctx || M` with context `fadelink/hybrid-note/v1`, so a
  conforming independent ML-DSA verifier accepts it. (Validated upstream against
  NIST ACVP sigVer vectors.)

**`0xc0` is a private-use id, not a registered one.** It is documented here so it
is unambiguous, not claimed as standard.

## Reproducibility and the pinned ML-DSA dependency

ML-DSA key derivation is deterministic but **library-version-sensitive**, so the
`@noble/*` dependencies are pinned to exact versions with a committed lockfile;
`npm ci` reproduces the exact tree that signed the committed test fixture.

What was verified, and what any conformance claim should say:

- **KeyGen conformance.** `@noble/post-quantum` **0.2.0 and 0.2.1 both** reproduce
  NIST ACVP `ML-DSA-keyGen-FIPS204` exactly (25/25 ML-DSA-65 cases each), and
  `ml_dsa65.keygen` is a pure function identical across the two. Pinning 0.2.0
  sacrifices no conformance.
- **Why 0.2.0 specifically (verified, not inferred).** The external message
  `M' = 0x00 || len(ctx) || ctx || M` is built *by hand* to match 0.2.0's
  internal-only ML-DSA interface. 0.2.1 **added a native `ctx` parameter**
  (`sign(sk, m, ctx)`, `verify(pk, m, sig, ctx)`). A signature this code produces
  under 0.2.0 was confirmed to verify under 0.2.1's *native*
  `verify(pk, M, sig, "fadelink/hybrid-note/v1")` — an independent implementation
  accepting it, which also confirms the hand-built `M'` is **standard FIPS 204
  external ML-DSA**. But this code's manual path under 0.2.1
  (`verify(pk, M', sig)`, no ctx) double-wraps and the 0.2.0 fixture fails to
  verify; the regression test catches exactly this. **The pin is load-bearing:**
  run unpinned on 0.2.1, this code would mint keys fine and emit
  *self-consistent but non-standard* (double-wrapped) signatures that only the
  cross-version fixture detects — which is why the product's `^0.2.0` range should
  be pinned exact too.
- **Roadmap.** Migrating to a newer `@noble` native context interface (so the pin
  can float again) MUST regenerate the fixture and re-run the ACVP sigVer KAT, and
  — because it touches the shared core — is coordinated with the upstream product,
  not done here alone.

**Operational consequence:** whichever version is pinned when a **production** log
key is first minted fixes that log's key identity permanently (a key is stored as
a 32-byte master seed and re-derived on load). Pin before minting; never bump the
ML-DSA library under a live log without a re-key plan. The upstream product should
pin exactly too (its `^0.2.0` range is the same latent hazard).

## Conformance roadmap — from reference implementation toward protocol

Each item is a concrete rung. "Done" means in this repo; the rest are the work a
standardisation effort (e.g. a fellowship) would carry out in the open.

1. **Configurable, cross-origin-safe log path — DONE (this version).** The verifier
   no longer hard-codes a vendor path: the location is per-site configurable
   (`SiteProfile.logPath`), origin-relative, and cross-origin-guarded so it can
   never point the verifier at a *different* origin than the one it vouches for
   (`waict/wellknown.ts`, `tests/logUrl.test.ts`). No origin or key is built in; the default
   trust list is empty. The default `/.well-known/transparency/v1` is a **neutral
   placeholder** — it is *not* a registered (RFC 8615) or WAICT/C2SP-specified
   location; adopting a standard/registered well-known path is itself roadmap.
2. **Align the composite signature with `draft-ietf-lamps-pq-composite-sigs`
   — ROADMAP.** The IETF LAMPS working group is standardising composite
   (classical + PQ) signatures. Moving `0xc0`'s encoding to that structure, or
   registering an id, is the step that makes the signature interoperable beyond
   this project rather than private-use.
3. **Submit the note-format + CBOM binding to a standards venue — ROADMAP.**
   C2SP for the note extension; the WAICT WG (W3C) for the header/verifier
   behaviour.
4. **Independent review / formal model — ROADMAP.** The crypto core and the
   verifier's trust-policy evaluator want attack and review by people other than
   the author before the "checkable" claim is earned, not just self-asserted.
5. **Adoption by a project other than the first deployer — ROADMAP.** A format in
   a working group and running in more than one place is a protocol; a format in
   one repo is a feature.

## Deliberate non-goals of this repo

- It is **not** the FadeLink product (chat, file transfer, calling, the relay
  server). That is separate, proprietary software; nothing of it is here.
- It does **not** ship any production trust keys. The default trust list is empty;
  an operator enrols the logs and witnesses they choose.
