# Alignment with WAICT — a field map, and where this project extends it

**Read 2026-12-08 from the `waict-wg` draft specs' `main` branch**
(<https://github.com/waict-wg/waict-integrity-spec>,
<https://github.com/waict-wg/waict-transparency-spec>). Integrity draft is
`draft-waict-integrity-v2` (2026-04-15). This document is a term-by-term map of the
open core's wire format against those drafts, so a WAICT working-group member can
act on it. It replaces the looser "a reference implementation of WAICT" phrasing
with the exact truth: **the open core tracks the WAICT *integrity* draft closely,
diverges from the WAICT *transparency* draft in structure, and adds one thing the
WAICT drafts do not have anywhere — post-quantum signatures.**

> **Why this matters for the objective.** WAICT is the mechanism the browser
> industry is actually building: the `waict-wg` drafts, targeting W3C WebAppSec,
> with a prototype in Firefox Nightly (Bugzilla
> [#2017652](https://bugzilla.mozilla.org/show_bug.cgi?id=2017652)). The way this
> project stays relevant is **not** to compete with WAICT but to become *the
> post-quantum profile of WAICT*. Government PQC-migration mandates (US OMB
> [M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf),
> June 2026) make that profile a question of *when*, not *if* — and the WAICT drafts
> currently name no post-quantum algorithm at all.

## Legend

- **same** — the open core matches the WAICT draft (modulo a cosmetic difference, noted).
- **differs** — the open core makes a different, incompatible choice; reconciling it is roadmap.
- **extends** — the open core adds something the WAICT drafts do not specify.

## Layer 1 — Integrity (header + manifest): close alignment

The open core was clearly implemented from the integrity draft; the match is near-exact.

| Element | WAICT integrity draft (v2, 2026-04-15) | Open core (`SPEC.md`) | Verdict |
|---|---|---|---|
| Enforcement header name | `Integrity-Policy-WAICT-v1` (RFC 9651 Dictionary), extending the W3C SRI `Integrity-Policy` header | `Integrity-Policy-WAICT-v1` | **same** |
| Header keys | `max-age`, per-category `mode-*` (document/frame/script/object/worker/style/image/font/media + inline-js/css, wasm, eval, event-handler), `preload`, `report-to`, `manifest` | `max-age`, `mode-script`, `mode-worker`, `mode-wasm`, `manifest` | **same** (open core implements a subset of categories) |
| Mode values | `enforce` / `warn` / `report`; active vs passive category classes | `report` | **same** (report-mode subset) |
| Manifest URL | `/.well-known/waict/manifests/<id>`, `<id> = base64url(SHA-256(body))` truncated to **22 chars**, response MUST be immutable | `/.well-known/waict/m/<id>`, same 22-char id (`manifestUrlId`) | **same scheme** (path segment `m` vs `manifests` — cosmetic) |
| Manifest response | content-type `application/waict-integrity-manifest`; body = `manifest ⏎ transparency_proof`; proof = `base64urlnopad(WaictInclusionProof)`; reject if < 2 newlines / bad UTF-8 / bad JSON | line 0 = manifest JSON, line 1 = base64url inclusion bundle, trailing `⏎`, ≥ 3 lines | **same shape** (field names of the proof bundle differ) |
| Manifest hashes | `url_hashes` (dict URL→hash) + `wasm_hashes`, `fallback_hashes`, `inline_js_hashes`, `eval_hashes`, … — all **SHA-256, base64urlnopad** | `url_hashes` keyed by served path (SHA-256, base64url) | **same** (open core implements `url_hashes` and `fallback_hashes`, and enforces the navigated **document** as WAICT's active `mode-document` category — SPEC §10a. Every WAICT field is parsed and validated and unknown top-level fields are ignored, as WAICT requires; the eval/wasm/event-handler/style-attr/inline-url families are not acted on, so what they would allow stays refused. Absolute-URL keys in `url_hashes` are refused — the verifier is path-only) |
| Unenrol / disable | `emergency_opt_out = true` → **tombstone** manifest (unenrols the whole origin) | the same manifest field, as a **withdrawal** logged as the site's newest release (v0.17, SPEC §10 step 8); a `revoke` leaf still revokes one release | **differs in effect** — the open core refuses a withdrawn site's pages (`withdrawn`); the visitor, not the verifier, decides whether to stop checking |
| Persistence vs algorithm no-downgrade | WAICT persists the **enforcement mode** HSTS-style (`max-age`, `preload`) so a stale client keeps checking | the open core's no-downgrade rule is about **signature algorithms** (a trusted hybrid key MUST NOT accept a bare Ed25519 line) | **differs** — different properties, not equivalent; the extension's persistence of `max-age` is not asserted here |

**Net:** on the integrity layer, converging to WAICT is small and mechanical —
rename one path segment, widen `mode-*` to the full category list, add the
inline/eval/wasm hash families. The opt-out field is adopted (v0.17, as a withdrawal; see
the row above). No cryptographic change. The rest are roadmap items.

## Layer 2 — Transparency (the log): structural divergence

Here the open core and the WAICT transparency draft make **different data-structure
choices**. Both use C2SP signed notes and witness cosignatures, so the *shape* is
familiar, but they are not interoperable as-is.

| Element | WAICT transparency draft | Open core | Verdict |
|---|---|---|---|
| Tree | **Merkle Patricia prefix tree keyed by domain**; per-domain `ChainNode` chain; a `signed_prefix_root` over the whole map | **RFC 6962 / 9162 binary Merkle tree** of release leaves; a `checkpoint` over `(origin, size, root)` | **differs** on the open core's *own* log — but the open core now implements WAICT's **MPT primitive** (`waict/mpt.ts`: root / prove / verify) and passes WAICT's own KATs (24 + 36 + 5). The layer **above** the primitive — domain→key derivation, `ChainNode` hashing, an end-to-end `ChainHeadWithProof` verifier — **is** implemented in `waict/chainProof.ts` (since v0.6.0), under the self-consistent reading in `proposals/waict-proofs-clarifications.md` |
| Inclusion proof | `ChainHeadWithProof` = latest `ChainNode` + proof in the prefix tree + `signed_prefix_root` | leaf inclusion path to the checkpoint root | **implemented** under the stated reading — `waict/chainProof.ts` parses + verifies `ChainHeadWithProof` end to end (Hash Computations + MPT inclusion + cosignatures); spec ambiguities filed in `proposals/waict-proofs-clarifications.md` |
| Signed note | C2SP signed-note | C2SP signed-note | **same** |
| Cosignature type | `0x06`, text `waict-cosignature/v1` (codepoint TODO from C2SP); identical to C2SP `tlog-cosignature/v1` but for text + id; key id `SHA-256(name ‖ 0x0a ‖ 0x06 ‖ ed25519_pub)[:4]` | `0x04`, text `tlog-cosignature/v1`; key id over `0x04` | **differs** — but the open core now **implements WAICT's `0x06`** *and* a post-quantum **`0xc6`** hybrid profile of it (`waict/waictCosignature.ts`) |
| Witness role | witness verifies the service transitioned the map correctly, then signs the map root | witness cosigns the checkpoint it has seen | **same** (spirit; different subject) |
| Client trust | client MAY choose the set of cosigner keys it trusts | trust policy: trusted log + witness keys, `minWitnesses`, `maxCosignatureAgeSeconds` | **same** (the open core's policy is a concrete instance) |
| Log API | `/append`, `/upload-cosignature/<N>`, batched tree events, a Static-CT-style asset-host endpoint | `<logPath>/checkpoint`, `<logPath>/entries` | **differs** |
| Enforcement signalling | **Current:** folded into `Integrity-Policy-WAICT-v1` — the integrity draft (last modified 2026-09-28) carries `preload` and `report-to` and solicits the `Sec-CH-WAICT` client hint. An older `Sec-WAICT-v1-Enforce` header in `waict-signalling.md` has not been touched since 2025-12-15 and appears **superseded**. | folded into `Integrity-Policy-WAICT-v1` | **same** (matches the current integrity-draft signalling) |
| Failure reasons | `manifest_unavailable`, `no_transparency_proof`, `invalid_transparency_proof`, `untrusted_transparency_proof`, `missing_from_manifest`, `no_manifest_match` | `bad_policy`, `bad_checkpoint`, `log_signature`, `witness`, `log_mismatch`, `rolled_back`, `forked`, `bad_manifest`, `not_logged`, `revoked`, `outdated`, `withdrawn` | **differs** (open core's taxonomy is finer; partially mappable) |

**Net:** the open core's RFC-6962 log is a *different* transparency substrate from
WAICT's domain-keyed prefix tree. Converging means either porting the open core's
PQ + policy work onto a prefix-tree log, or proposing the RFC-6962 substrate to the
WG as an alternative. Either is a standards conversation, not a patch. Recorded as
roadmap in `PROTOCOL.md` and `ROADMAP.md`; it has not changed.

## The contribution: post-quantum, which WAICT has nowhere

Searched the spec text on `main` on 2026-12-08: **`ML-DSA`, `post-quantum`,
`quantum`, `Dilithium` — zero occurrences** — and **no post-quantum issue or PR
exists** in either `waict-wg` repo (open or closed). Every signature in WAICT today
is **Ed25519** —
the `signed_prefix_root` and the `0x06` `waict-cosignature` alike. A transparency
record is long-lived by definition (it exists to be checkable years later), so it
is exactly the kind of signature a future quantum computer threatens, and exactly
what the OMB mandate is about.

The open core now demonstrates the missing piece **on WAICT's own structures** —
not as a paper proposal but as running code:

- **`waict/mpt.ts`** — WAICT's Merkle Patricia tree **primitive** (root / prove /
  verify), **passing WAICT's own KATs** (24 root + 36 inclusion + 5 adversarial;
  `tests/waictMpt.test.ts`). Interop against WAICT's generator, not a self-check. The
  `ChainNode` / key-derivation / `ChainHeadWithProof` layer above it is `chainProof.ts` (below).
- **`waict/waictCosignature.ts`** — WAICT's `0x06` cosignature *and* a post-quantum
  **`0xc6`** hybrid profile (Ed25519 + ML-DSA-65, valid iff **both** verify,
  no-downgrade) over the exact `waict-cosignature/v1` statement (`tests/waictCosignature.test.ts`).
- **`waict/chainProof.ts`** — the layer above: `ChainNode`/`Entry` hashing and
  serialization (WAICT "Hash Computations") and an **end-to-end `ChainHeadWithProof`
  verifier** (`waict-proofs.md` steps 1–5) that enforces the witness trust policy.
  This completes a runnable WAICT transparency *verifier* that is post-quantum
  (`tests/waictChainProof.test.ts`, + a frozen CHWP fixture).
- The underlying hybrid construction is the same as the `0xc0` signed note
  (`SPEC.md` §5, `tests/waictHybrid.test.ts`).

So the profile runs on WAICT's format, next to code that verifies WAICT's own test
vectors. The remaining move is to offer it to the WG — a draft (ready to file as a
`waict-wg` issue, posting is the maintainer's call) is in
[`proposals/waict-pq-signature-profile.md`](./proposals/waict-pq-signature-profile.md).

## Honest caveats

- **WAICT specifics are still open.** Several items above are marked TODO in the
  drafts themselves (the `0x06` codepoint, the manifest MIME type). Alignment is a
  moving target; this map is a 2026-12-08 snapshot.
- **The open core's names are provisional where WAICT has not settled.** The default
  log path `/.well-known/transparency/v1` is a neutral placeholder, not a registered
  or WAICT-specified location (`SPEC.md` §9 says so).
- **The extension is a bridge.** WAICT's stated goal is *native* browser support
  "without forcing users to install extensions," and it says extension APIs are
  insufficient for the strongest guarantees. `fadelink-verify` is therefore best
  understood as a reference/polyfill until browsers ship WAICT natively — valuable
  now, not a forever-product.
- **Unverified landscape claims are omitted on purpose.** Single-source press items
  (e.g. a specific browser distrusting P-256, a dated vendor roadmap statement) are
  left out of this document; only primary artifacts are cited.
- **Evidence base.** Every claim here rests on the `waict-wg` spec text on the `main`
  branch and the repos' issue/PR trackers, as of 2026-12-08. The RWC 2026 slides were
  not machine-readable in this environment and were not relied on; the repos carry
  several in-progress branches other than `main`, which were not surveyed.
- **Two tiers of evidence, stated honestly.** `mpt.ts` is verified **against WAICT's
  own KATs** — strong, cross-implementation interop. `waictCosignature.ts` is built
  **from WAICT's spec text only**: WAICT ships no cosignature KATs, so it is checked
  by round-trip and adversarial tests, not against another implementation. The `0xc6`
  hybrid is a self-assigned *profile*, not a registered codepoint. WAICT's `0x06` is not
  C2SP's `0x06` (ML-DSA-44, which this project's own log uses for witnesses since v0.18);
  see clarification question 12.
- **No-downgrade is now enforced for the WAICT format too.** `waict/chainProof.ts`'s
  `verifyChainHeadWithProof` runs the witness trust policy (≥ `minWitnesses` distinct
  trusted cosigners; a hybrid-enrolled witness is satisfied ONLY by a `0xc6` line,
  never a bare `0x06`). The lower-level `waictCosignature.ts` verifiers remain a caller
  contract only if used directly.

## Primary sources

- WAICT integrity draft — <https://github.com/waict-wg/waict-integrity-spec> (`waict-integrity.md`, `CHANGELOG.md`)
- WAICT transparency draft — <https://github.com/waict-wg/waict-transparency-spec> (`waict-apis.md`, `waict-proofs.md`, `waict-signalling.md`, `merkle-patricia-tree.md`)
- Firefox WAICT prototype — Bugzilla <https://bugzilla.mozilla.org/show_bug.cgi?id=2017652>
- C2SP signed-note / tlog-cosignature — <https://github.com/C2SP/C2SP>
- US OMB M-26-15, *Execution of the Migration to Post-Quantum Cryptography* (June 2026) — <https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf>
