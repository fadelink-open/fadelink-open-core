# WAICT Merkle Patricia Tree — vendored known-answer tests

These three `.jsonl` files are **copied verbatim** from the WAICT transparency draft
and are used read-only by `tests/waictMpt.test.ts` to prove this project's MPT
implementation (`packages/core/src/waict/mpt.ts`) agrees with WAICT's own vectors.

- **Upstream:** <https://github.com/waict-wg/waict-transparency-spec>
  (`merkle-patricia-tree-tests/`)
- **Commit pinned:** `174a2d5a2dc0930ec0fef7b87981f93e7e30ed36`
- **Upstream licence:** CC0 1.0 Universal (public-domain dedication) — vendoring and
  redistribution are unrestricted; this attribution is courtesy, not obligation.
- The MPT spec itself changed on 2026-11-28, so the commit pin above is the version
  these vectors correspond to. Re-pull and re-pin if upstream advances.

SHA-256 of each vendored file (as copied):

| file | sha256 |
|---|---|
| `mpt_root_kats.jsonl` | `861f16887d3f4683106f9414b73bd4396b7bfdd6b0c2c5123795a7b4a9b4437c` |
| `mpt_inclusion_kats.jsonl` | `3631cb00b21b980fc108a9f81dc5c6a7fe5ad29a4586bc2962a2ea68345c50d4` |
| `mpt_invalid_inclusion_kats.jsonl` | `e33f6d365a7273febd2b204589243f401b6e5684a25cdc40b3b1953f450618ca` |

The generator (`gen_merkle_patricia_test_vectors.py`) is **not** vendored and is
never run here; these vectors are treated as fixed inputs.
