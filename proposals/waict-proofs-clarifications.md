# Clarification questions on the WAICT transparency proofs

**Status:** draft for discussion — *not yet filed*. Intended as an issue against
`waict-wg/waict-transparency-spec`. Filing is the maintainer's decision and needs no
published repo.

These arose while building our own verifier of `ChainHeadWithProof` (CHWP)
from the drafts (see `WAICT_ALIGNMENT.md` and `packages/core/src/waict/chainProof.ts`).
These are **clarification questions, not bug reports.** (A separate potential security
issue found while implementing has been reported as
[waict-wg/waict-integrity-spec#80](https://github.com/waict-wg/waict-integrity-spec/issues/80).) The drafts are works in progress,
and several
points read as cross-file staleness between `merkle-patricia-tree.md` (updated
2026-11-28) and `waict-proofs.md` (2026-05-07). References are to upstream commit
`174a2d5` as of 2026-12-08.

1. **Which proof system is current?** `waict-proofs.md` §"Notation and Dependencies"
   says proofs use the key-transparency draft's **`PrefixProof`**, but the newer
   `merkle-patricia-tree.md` defines an **`mptproof`** (`"mptproof" ‖ 0x01 ‖ value ‖ …`).
   Is `PrefixProof` superseded by `mptproof`? (We implemented against `mptproof`.)

2. **What is the MPT leaf value?** `waict-proofs.md` step 3 verifies `inc_proof` "with
   respect to `entry` (serialized)" — 80 bytes — but the MPT requires 32-byte values,
   and `waict-apis.md` L105 says the value is "the chain hash of the given `ChainNode`".
   We read L105 as `value = SHA-256("waict-ch" ‖ TLS(head))` (32 bytes, binding the
   head's entry). Is that the intended value, and should step 3 be updated?

3. **`WaictInclusionProof` vs `ChainHeadWithProof`.** `waict-apis.md` L116 says `/append`
   returns a `WaictInclusionProof`, while L144 and `waict-proofs.md` say
   `ChainHeadWithProof`. Are these the same structure under two names?

4. **Proof transport.** `waict-proofs.md` L41 defines a `/.well-known/waict/v1/inclusion/<X>`
   GET endpoint, while `waict-integrity.md` (L176–180) carries the transparency proof
   as line 2 of the manifest response. Which is normative — or are both supported?

5. **`signed_prefix_root`: note text vs cosigned message.** `waict-apis.md`
   (`/upload-cosignature`) gives "The signed note text is `waict-cosignature/v1\ntime
   <time>\n<tdomain>/prefix-tree\n<N>\n<root>`". Is `waict-cosignature/v1\ntime <t>\n`
   part of the **note text**, or is it the `cosignature/v1`-style prefix the signature
   prepends (so the note text is just `<tdomain>/prefix-tree\n<N>\n<root>`)? We took the
   latter, since only then does proofs-step-4 ("domain = before the first `/`") apply to
   the note's first line.

6. **`chain_hash` wording (L97).** "let `ec` be the domain's previous `ChainNode`. Then
   the `chain_hash` … is `SHA-256("waict-ch" ‖ cn)`" — `ec` is introduced but `cn` is
   used. Please confirm `cn = ec` (the previous node, TLS-serialized).

7. **`asset_hosts_hash` serialization (L101–103).** The hash is over `AssetHost arr<1..N>`
   but `N` (the outer vector's length-prefix width) is unspecified; `AssetHost` is
   `opaque url<1..511>`. We assumed 2-byte prefixes for both. Please pin the widths.

8. **Domain normalisation.** `domainKey(d) = SHA-256("waict-kh" ‖ d)` (L105) does not say
   how `d` is normalised (case-folding, IDNA/punycode, trailing dot) before hashing.

9. **Resource bytes.** `resource_hash = SHA-256("waict-rh" ‖ r)` (L95) does not define,
   for a web app, what `r` is — e.g. the manifest bytes (line 0 of the manifest response)?

10. **Cross-version consistency and what a witness checks.** The prefix tree is a
    snapshot keyed by domain, not an append-only log, so two roots at tree sizes `N` and
    `N+k` have no defined relation. (a) Is there (or should there be) a **consistency
    proof** between prefix-tree roots at different sizes, so a monitor can detect a log
    that forks to a *larger* size on an incompatible history? (b) What MUST a **witness**
    verify before cosigning a prefix-tree root — append-only/consistency against the root
    it last cosigned, or only a signature over the current root? Today a client's only
    defence against a same-size split is the witness quorum (plus monotonicity on `N`);
    a larger-`N` fork is undetectable without (a).

11. **Test vectors.** The drafts publish known-answer tests for the Merkle-Patricia tree
    (which we pass, byte-for-byte) but none for `ChainHeadWithProof` or for
    `waict-cosignature/v1`. Could the WG publish KATs for those two? Until then we have
    frozen, self-generated verify-only vectors (`vectors/waict-chwp/`,
    `vectors/waict-cosignature/`) under the reading in (1)/(2)/(5), checked by both the
    reference and a from-scratch verifier that shares no code with it — **consistency**
    evidence, not cross-implementation interop. They are offered as a starting point.

12. **The cosignature byte `0x06`.** `waict-apis.md` (*Upload cosignature*) sets the
    signature type of `waict-cosignature/v1` to `0x06`, an Ed25519 signature, with "TODO:
    request this codepoint from C2SP". C2SP's signed-note registry now lists `0x06` as
    "Timestamped ML-DSA-44 checkpoint cosignatures" (tlog-checkpoint / tlog-cosignature).
    So the same byte names a 32-byte Ed25519 key in WAICT and a 1312-byte ML-DSA-44 key in
    C2SP, and a verifier that handles both tells them apart only by length. Will WAICT
    request a different codepoint for `waict-cosignature/v1`, or adopt C2SP's
    cosignature form? (Our implementation keeps the two on separate code paths and checks
    key and body lengths on each.)

A reference implementation of the CHWP verifier under our reading of (1), (2) and (5),
with the first end-to-end CHWP test vector, is available if useful.
