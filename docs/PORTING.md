# Port the verifier

A format that only one program can read is a feature. A format that several independent
programs agree on is a protocol. This project wants the second, and it is built so you
can write a verifier in your language in an afternoon and **prove** it agrees.

## What you get to check yourself against

| Vectors | What they pin down | Spec |
|---|---|---|
| `vectors/vectors.json` | keys, signed notes, the `0xc0` hybrid signature, checkpoints, cosignatures, Merkle roots and proofs, release leaves, the trust-policy decision | `SPEC.md` §3 to §10 |
| `vectors/policy/` | the whole §10 decision: 83 cases, expected outcomes written by hand, including witness counting, both no-downgrade rules, withdrawals and which refusal wins | §10 |
| `vectors/tiles/` | entry-bundle paths, bundle encoding and rejects, the Merkle frontier | §9 item 4, §10b |
| `vectors/document/` | the document integrity rule | §10a |
| `vectors/cosignature-mldsa44/` | the ML-DSA-44 witness cosignature (C2SP, `0x06`): the key from its seed, the exact signed bytes, a line to verify | §6a |
| `vectors/waict-mpt/`, `vectors/waict-chwp/`, `vectors/waict-cosignature/` | WAICT's Merkle prefix tree, chain-head proofs and cosignatures | `WAICT_ALIGNMENT.md` |
| `vectors/wycheproof-ed25519-strict/` | strict Ed25519 (no small-order keys, canonical encodings) | §4 |

Every vector file is plain JSON. None needs this repository's code to read.

## A worked example already exists

`scripts/independent-verifier.mjs` is a from-scratch verifier that imports **no** core
code: it re-derives the format from `SPEC.md` and must agree with the vectors it covers
(`tests/independentConsumer.test.ts`, `tests/policyVectors.test.ts`): notes, hybrid
signatures, checkpoints, Merkle roots, cosignatures (WAICT's too), the document rule, the
entry-bundle layout and the whole §10 decision. Writing that decision a second time found
eight places where the spec was silent or vaguer than the reference; SPEC v0.5 now states
them (`vectors/policy/PROVENANCE.md`). It does **not** implement WAICT's prefix tree. Read
it next to the spec; it is the shortest description of the wire format in code. The same
person wrote it and the reference, so a port by someone else is the stronger evidence.

## Suggested order

1. SHA-256 leaf and node hashes, then Merkle roots (RFC 6962 §2.1).
2. Signed notes: parse, then Ed25519 (`0x01`) signatures, strictly.
3. Checkpoints, then cosignatures: `0x04` (Ed25519) and `0x06` (ML-DSA-44, pure, empty
   context, over C2SP's `CosignedSubtree`). If your language has an ML-DSA library, check
   it against `vectors/cosignature-mldsa44/`; ours agrees with OpenSSL's.
4. The hybrid log signature `0xc0`: Ed25519 **and** ML-DSA-65 (FIPS 204, external
   interface with a context). Both halves must verify.
5. Release leaves and the decision procedure (§10): the order of the checks matters,
   because the reason a verifier gives is part of what the vectors check.

## Tell us

Open an issue with the *Port* template: language, repository, which vector files pass.
Ports that pass everything get listed here.

| Language | Repository | Passes | Maintainer |
|---|---|---|---|
| JavaScript (reference) | this repository, `packages/core` | all | the maintainer |
| JavaScript (second, same author) | `scripts/independent-verifier.mjs` | notes, hybrid signatures, checkpoints, Merkle roots, cosignatures (incl. WAICT's), document rule, tiles, the §10 decision (`vectors/policy/`); not WAICT's prefix tree | the maintainer |
| *Go, Rust, Python, …* | *yours* | | |
