# The verifiable-delivery mechanism — what it is, and the road to a standard

> **The normative wire format is [SPEC.md](./SPEC.md)** (keys, signed notes, the
> `0xc0` hybrid signature, checkpoints, cosignatures, the Merkle tree, the manifest,
> the serving contract, and the verify algorithm), with conformance vectors in
> `vectors/vectors.json`. This document is positioning, rationale and roadmap.

This project is a **reference implementation**, not a new protocol invented here.
It implements three things that already exist in draft and combines them with one
post-quantum extension:

| Layer | Basis | Status here |
|---|---|---|
| Browser enforcement | `Integrity-Policy-WAICT-v1` response header (WAICT **integrity** draft, v2 2026-04-15) | implemented in the Verify extension |
| Transparency log | RFC 6962 Merkle tree + C2SP signed notes / checkpoints / witness cosignatures | implemented in `waict/` — **differs** from WAICT's prefix-tree transparency draft; see `WAICT_ALIGNMENT.md` |
| Signature on long-lived checkpoints | **hybrid Ed25519 + ML-DSA-65 composite** (this project's extension) | implemented; see below |
| Witness cosignatures | C2SP tlog-cosignature: Ed25519 (`0x04`) and **ML-DSA-44** (`0x06`) | implemented; ML-DSA-44 agrees with OpenSSL's (`npm run check:openssl`) |
| Crypto inventory | CycloneDX-style CBOM | `crypto/inventory.ts` |
| Build + log + verify tooling | generic manifest builder, log, witness, verify CLIs | `scripts/*` |

The honest claim is therefore: *a complete, runnable implementation of the WAICT
**integrity** draft's header and manifest, on an RFC-6962 + C2SP transparency log,
plus a post-quantum signature the WAICT drafts do not have anywhere.* The whole
chain runs end to end in `tests/waictEndToEnd.test.ts`, including five refusal
cases. It is **not** byte-conformant to WAICT end to end: it tracks the integrity
draft closely, but uses an RFC-6962 log where WAICT's *transparency* draft uses a
domain-keyed Merkle Patricia prefix tree, and a `0xc0` checkpoint with `0x04`/`0x06`
witness cosignatures where WAICT
uses a `0x06` `waict-cosignature` over a prefix-tree root. A term-by-term map —
same / differs / extends, against the real `waict-wg` drafts — is in
[`WAICT_ALIGNMENT.md`](./WAICT_ALIGNMENT.md).

## WAICT interop (this version)

Two additive modules implement WAICT's MPT **primitive** and its cosignature format,
alongside the open core's RFC-6962 log — so the post-quantum profile is runnable on
WAICT's format, not just described:

- **`packages/core/src/waict/mpt.ts`** — WAICT's Merkle Patricia prefix tree
  (`merkle-patricia-tree.md`). It **passes WAICT's own known-answer tests**: 24 root,
  36 inclusion (byte-identical proofs) and 5 adversarial negatives
  (`tests/waictMpt.test.ts`; vectors vendored CC0 under `vectors/waict-mpt/`, pinned to
  upstream commit `174a2d5`). This is cross-implementation interop, not a self-check.
  It implements the tree **primitive** (root / prove / verify); the layer above it —
  domain→key derivation, `ChainNode` hashing and an end-to-end `ChainHeadWithProof`
  verifier — is `packages/core/src/waict/chainProof.ts` (see `SPEC.md` §12).
- **`packages/core/src/waict/waictCosignature.ts`** — WAICT's `0x06`
  `waict-cosignature/v1`, and a post-quantum **`0xc6`** hybrid profile of it
  (Ed25519 + ML-DSA-65, valid iff both verify, no-downgrade). WAICT ships no KATs for
  this format, so it is validated by round-trip + adversarial tests against the spec
  text only (`tests/waictCosignature.test.ts`), not against another implementation.

- **`packages/core/src/waict/chainProof.ts`** — the layer above the MPT: WAICT's
  `ChainNode`/`Entry` hashing and serialization ("Hash Computations") and an
  **end-to-end `ChainHeadWithProof` verifier** (`waict-proofs.md` steps 1–5). It
  composes the MPT inclusion check and the cosignature verification, and **enforces
  the witness trust policy** (≥ `minWitnesses` distinct trusted cosigners; a
  hybrid-enrolled witness satisfied only by `0xc6` — no-downgrade). WAICT's proofs
  draft is internally inconsistent (proof system, leaf value); this implements the
  *self-consistent* reading and files the ambiguities as
  [`proposals/waict-proofs-clarifications.md`](./proposals/waict-proofs-clarifications.md).
  Tests in `tests/waictChainProof.test.ts` + a frozen CHWP fixture.

None of these modules change the open core's own RFC-6962 log or `0xc0` note.

## Serving contract

**Normative definition: [SPEC.md](./SPEC.md) §9.** In short, any server, on any
framework, becomes verifiable by publishing three things: a per-page
`Integrity-Policy-WAICT-v1` header naming the manifest URL; the manifest response
(line 0 = manifest JSON, line 1 = the inclusion-proof bundle — assembled by the
core's `manifestResponse()`); and the transparency log at
`<origin><logPath>/checkpoint|entries` (origin-relative, neutral default), plus the same
entries as entry bundles in the C2SP tlog-tiles layout at
`<logPath>/tile/entries/…`, so a returning verifier reads only what is new (§9 item 4,
§10b). The log CLI writes them into one directory; serve its `entries.json` **as**
`<logPath>/entries`, its `checkpoint` and `tile/…` under `<logPath>/` as they are, and
nothing else from it (it also holds a lock file and temporary files). A log written
before v0.15 has no bundles until its next append or `waict-log.ts recover`; until then
the extension reads the whole list, as it does on first contact.
`waict-manifest.ts` produces the manifest, `waict-log.ts`/`waict-witness.ts` the
log, and `verify-release.ts` + the Verify extension consume all three. The
reference server in the end-to-end test is ~40 lines.

**Witnesses** can cosign from the log directory (`waict-witness.ts cosign`) or over the
network: `waict-witness.ts serve` is a [C2SP tlog-witness](https://c2sp.org/tlog-witness)
`add-checkpoint` endpoint that needs no copy of the log (a consistency proof is the
evidence), and `waict-witness.ts submit` is the log's side (`docs/RUN_A_WITNESS.md`).

**Withdrawal.** A site that stops publishing releases logs a **withdrawal**, WAICT's
`emergency_opt_out` manifest listing no code, as its newest release (`waict-log.ts
withdraw`). A verifier refuses its pages as `withdrawn` only after every other check
passes, and only while that withdrawal is the site's newest release (an older one is
`outdated`). It never runs a page under a withdrawal and never stops checking on its own;
the extension offers "Stop checking this site", which is the visitor's decision (SPEC §10
step 8).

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
- **`0x06` — ML-DSA-44 witness cosignature (C2SP).** The post-quantum witness
  cosignature C2SP standardised in tlog-cosignature: FIPS 204 ML-DSA-44, pure, empty
  context, over the `CosignedSubtree` bytes (label, cosigner name, timestamp, origin,
  `0`, tree size, root). A witness may hold it alone, or paired with an Ed25519 `0x04`
  key under the same name; a paired witness counts only when both lines are valid and
  fresh, so an Ed25519 line alone never stands in for it (SPEC §10 step 2,
  `tests/pqWitnessCosign.test.ts`). The anti-split-view guarantee is post-quantum only
  when every counted witness has an ML-DSA-44 key enrolled. Until v0.17 this project
  used its own composite here (`0xc4`); v0.18 replaced it with C2SP's.

**`0xc0` is self-assigned and unregistered.** The signed-note registry has no
private-use range, so it could assign `0xc0` to something else; it is documented here so
it is unambiguous, not claimed as standard. The witness cosignatures (`0x04`, `0x06`)
are C2SP's own.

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
   (WAICT's integrity draft serves the manifest at `/.well-known/waict/manifests/<id>`
   and folds enforcement — `preload`, `report-to`, and the `Sec-CH-WAICT` client hint —
   into `Integrity-Policy-WAICT-v1`; an older `Sec-WAICT-v1-Enforce` signalling header
   appears superseded. Reconciling the manifest path is mapped in `WAICT_ALIGNMENT.md`.)
2. **Align the composite signature with `draft-ietf-lamps-pq-composite-sigs`
   — ROADMAP.** The IETF LAMPS working group is standardising composite
   (classical + PQ) signatures. Moving `0xc0`'s encoding to that structure, or
   registering an id, is the step that makes the signature interoperable beyond
   this project rather than self-assigned.
3. **Submit the post-quantum profile to the WAICT WG — ROADMAP.** The `waict-wg`
   drafts name **no** post-quantum algorithm anywhere (`ML-DSA`/`Dilithium`/
   `post-quantum` = 0 occurrences in the spec text on `main`, and no PQ issue or PR
   in either repo, as of 2026-12-08); every signature is Ed25519.
   The concrete contribution is a hybrid-signature *profile* for WAICT's
   `signed_prefix_root` and `waict-cosignature`. A ready-to-file draft is in
   [`proposals/waict-pq-signature-profile.md`](./proposals/waict-pq-signature-profile.md)
   (filing is the owner's call). Request a C2SP codepoint for the composite; take
   the header/verifier behaviour to the WAICT WG (W3C); and reconcile the
   transparency substrate (this project's RFC-6962 log vs WAICT's Merkle Patricia
   prefix tree) — all mapped in [`WAICT_ALIGNMENT.md`](./WAICT_ALIGNMENT.md).
4. **Independent review / formal model — ROADMAP.** The crypto core and the
   verifier's trust-policy evaluator want attack and review by people other than
   the author before the "checkable" claim is earned, not just self-asserted. A
   second implementation of the whole §10 decision exists (`scripts/independent-
   verifier.mjs`, 75 hand-written vectors in `vectors/policy/`); it was written by the
   same author, so it shows the spec is implementable, not that others read it alike.
5. **Witness cosignature alignment with C2SP — DONE in v0.18, one check open.** The
   witness protocol is C2SP tlog-witness and the post-quantum witness cosignature is now
   C2SP's ML-DSA-44 (`0x06`, editor's copy read 2026-12-09). OpenSSL 3.5's ML-DSA-44
   agrees with our keys and signatures (`npm run check:openssl`). Still open: C2SP
   publishes no vectors, so the `CosignedSubtree` layout rests on our reading of the
   spec text until another tlog-cosignature implementation is tested against ours.
6. **Adoption by a project other than the first deployer — ROADMAP.** A format in
   a working group and running in more than one place is a protocol; a format in
   one repo is a feature.

## Deliberate non-goals of this repo

- It is **not** the FadeLink product (chat, file transfer, calling, the relay
  server). That is separate, proprietary software; nothing of it is here.
- It does **not** ship any production trust keys. The default trust list is empty;
  an operator enrols the logs and witnesses they choose.
