# Security review — FadeLink Open Core (v0.7.0-draft)

**What this is, and is not.** This is a **self-review by the author plus one
independent AI reviewer**, backed by the test batteries below. It is **not** the
independent third-party cryptographic audit the project still needs (that is the
fellowship roadmap item in `PROTOCOL.md` / the LOI's Q4). Dated 2026-12-08,
against the `waict-wg` drafts at upstream commit `174a2d5`.

## Threat model

A malicious or coerced web server / CDN controls the bytes delivered to a browser
(manifest, transparency proof, cosignatures). Attacker goals: (1) make the verifier
accept code not in the log; (2) turn verification off (forge a tombstone/unenroll);
(3) replay a stale or rolled-back state; (4) downgrade a post-quantum guarantee to
classical; (5) crash the verifier on crafted input. The open core has **no
encryption** — only hashes and signatures — so confidentiality/E2EE is out of scope
(that lives in the separate product).

## What was run

- **279 tests**, including: WAICT's own 65 Merkle-Patricia KATs; a 77-vector
  **Wycheproof strict-Ed25519** subset (all 8 `SmallOrderPublicKey` forgeries
  rejected); the conformance vectors + from-scratch independent verifier; an
  end-to-end `ChainHeadWithProof` battery with the full negative set; frozen
  `0xc6` / CHWP fixtures; a seeded **randomized MPT property test**; and seeded
  **mutation fuzzing** of the parsers and verifiers.
- **Cross-version ML-DSA check:** the `0xc6` hybrid's ML-DSA half, signed under the
  pinned `@noble` 0.2.0, verifies under 0.2.1's *native* `verify(pk, M, sig, ctx)` —
  independent evidence the hand-built message is **standard FIPS-204 external**.
- **Full clone-verify** from a clean clone (`npm ci`, typecheck, check-sync, tests,
  extension build).

## Findings — fixed this round

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | **Critical** | **Tombstone kill switch.** `verifyChainHeadWithProof` returned `tombstone` *before* inclusion/cosignature checks, so a forged all-zero-resource CHWP with junk proof + junk signature disabled WAICT for a target. | Tombstone is now honoured **only after** inclusion + cosignatures + freshness all pass. Regression test added; filed as Q0 to the WG. |
| 2 | High | **No freshness / rollback protection.** Cosignature timestamps were ignored; `treeSize` could go backwards → old manifest + old proof replays. | `ChwpPolicy` now takes `now`, `maxCosignatureAgeSeconds`, a 600 s future slack, and optional `lastAccepted.treeSize`. |
| 3 | Medium | **Note-text malleability.** `N` as `"07"`/`"0x7"`/`""` (`Number("")===0`) and a first line like `a/junk/prefix-tree` all parsed. | Strict parse: exactly 3 lines, `line0 === tdomain+"/prefix-tree"`, `N` matches `^(0|[1-9]\d*)$`. |
| 4 | Medium | **Witness threshold counted distinct *names*, not keys.** One key under two names satisfied `min=2`. | Count distinct public-key bytes. |
| 5 | Low | **`chainHash` re-serialized the head; `u64→Number` lossy > 2^53.** Failed closed, but fragile. | The MPT leaf value is now hashed over the **received** 112 head bytes. |
| 6 | Low | **`parseChainHeadWithProof` could throw a raw `TypeError`** from the strict UTF-8 decoder on junk input. | Wrapped as `ChwpMalformedError`; fuzzing confirms only domain errors escape. |
| 7 | Gap→closed | **Strict Ed25519 was untested here** though `note.ts` relies on `zip215:false`. | Vendored a 77-vector Wycheproof subset (`vectors/wycheproof-ed25519-strict/`); 8/8 small-order forgeries rejected, every invalid rejected, valids accepted; plus a constructive non-canonical-`S` test. |

## Documented gaps — NOT fixed here (by design)

- **Legacy vs post-quantum.** The open core's *own* RFC-6962 log still uses classical
  `0x04` witness cosignatures, so its anti-split-view guarantee is **not** yet
  post-quantum. The WAICT-format path (`0xc6`) is. Making the RFC-6962 path PQ would
  touch `cosignature.ts` / `policy.ts`, which are **main-upstream** (out of scope here).
- **WAICT integrity coverage.** `inline_js`/`eval`/`event_handler`/`wasm`/`fallback`
  hashes, Service-Worker invalidation, same-origin iframes, the tombstone *manifest*
  (integrity layer), and `max-age` enforcement-persistence are not implemented.
- **Domain separation of keys.** `0xc0` and `0xc6` derive their Ed25519 half from the
  same seed with the same HKDF salt. Recommend a distinct seed (or salt) per role.
- **CHWP layer above the primitive.** `ChainNode` key-derivation transport, and the
  `asset_hosts_hash` serialization widths, rest on assumptions (filed as clarifications).
- **Supply chain.** CI action SHAs are unpinned, CI has never run (no remote), and
  commit history carries a `Claude-Session` trailer — all to resolve before publishing.
- **Not covered.** No live WAICT transparency service was exercised; WAICT ships no
  upstream `ChainHeadWithProof` or cosignature test vectors, so those paths are
  spec-text-only.

## Independent AI reviewer

A separate, read-only reviewer (no access to the author's reasoning) was run over the
same files with this threat model. Its results are folded in here once complete; any
claim is treated as a lead and confirmed or dismissed against a test before it is
recorded as a finding above.
