# Provenance — SPEC §10 decision vectors

**Self-generated — NOT upstream.** 83 cases for the whole trust-policy decision of SPEC
§10: accept, and every refusal (`bad_policy`, `bad_checkpoint`, `log_signature`,
`witness`, `log_mismatch`, `rolled_back`, `forked`, `bad_manifest`, `not_logged`,
`revoked`, `outdated`, `withdrawn`), with boundaries (cosignature age exactly at the
limit, 600 and 601 seconds in the future), the witness-counting cases (`[A/K1, A/K2,
B/K2]`, an alias, a rotation), both no-downgrade rules, the pairing rule for a witness
enrolled with ML-DSA-44 and Ed25519 (v0.18: either line alone, a stale ML-DSA-44 line,
and the pair counting as one; a key with a stale line and a fresh one), entries that are
not a list of strings, the 65,535-byte leaf bound (at the limit, and one byte over in
two-byte characters), the withdrawal rules, and
precedence (which refusal wins when two things are wrong).

- `vectors.json`: each case is `{name, trust, evidence, last, now, expect}`. `trust.logs`
  and `trust.witnesses` are verifier-key strings (SPEC §3). Numbers JSON cannot hold are
  strings (`"NaN"`, `"Infinity"`): decode them with `Number()`. `expect` is `{ok:true}` or
  `{ok:false, reason}`.
- **The expected outcomes are written by hand** in `scripts/gen-policy-vectors.ts`, from
  SPEC §10, each case changing one thing. The generator runs the reference on every case
  and refuses to write the file if any decision differs. So the reference is tested
  against the spec's intent, not against itself.
- TEST-ONLY keys from fixed seeds. The default log key is Ed25519 (`0x01`) to keep the
  file small; the post-quantum cases use the `0xc0` log composite and an ML-DSA-44
  (`0x06`) witness, alone or paired with an Ed25519 key under the same name. (Until v0.17
  they used this project's `0xc4` witness; v0.18 replaced it, and the 71 earlier
  decisions are unchanged.)
  Signatures are frozen: regenerating changes their bytes (ML-DSA signing is hedged), never
  a decision.

Checked by the reference (`packages/core/src/waict/policy.ts`, `evaluate`) and by the
from-scratch `scripts/independent-verifier.mjs` (`evaluatePolicy`, no core imports) in
`tests/policyVectors.test.ts`, which also holds the independent verifier to the 13 policy
vectors in `vectors/vectors.json`.

## How discriminating they are
Seven deliberate mistakes in the independent verifier, each caught by at least one case:
the greedy witness count that §10 step 2 calls non-conforming; no witness no-downgrade;
no log no-downgrade; the last matching leaf instead of the first; step 7 counting only
later revocations; a withdrawal check that skips `fallback_hashes`; a future slack of
601 seconds.

## What writing a second implementation found
Writing §10 a second time, against the spec, found it silent, or vaguer than the
reference, on eight points. SPEC v0.5-draft now states each:
1. **Malformed entries.** The reference refused a log with an entry that is not a valid
   leaf as `log_mismatch`, but only after the manifest parsed. Now: every entry is a valid
   leaf, checked right after steps 3–4 and before any manifest is judged (the reference
   was changed to this order).
2. **What a valid leaf is:** the field limits, the canonical-bytes rule, and that other
   members are allowed (§8).
3. **Which leaf step 5 finds:** the *first* in log order. That is what makes a revocation
   permanent: logging a revoked manifest again cannot revive it.
4. **Step 7's revocations come from anywhere in the log,** so a release whose manifest was
   revoked before it was logged is `outdated`, not `revoked`.
5. **Checkpoint grammar:** no leading zero in the size, at most 16 digits, at most
   2^53 − 1; canonical base64 everywhere standard base64 is used (§1).
6. **Key names:** SPEC said at most 256 bytes; the reference counted UTF-16 code units.
   The reference now counts bytes. SPEC also says which white space and control
   characters are meant.
7. **Which key algorithms count where:** only `0x01`/`0xc0` keys sign checkpoints, and
   only `0x04`/`0x06` keys cosign them (`0x04`/`0xc4` until v0.18).
8. **Manifest hashes** are 43 characters of the base64url alphabet, trailing bits
   unchecked. A strict decoder would have refused manifests the reference accepts, so two
   conforming verifiers would have disagreed.

One person wrote both implementations, and wrote the second just after reading the
reference, so this is evidence that the spec is now complete enough to implement, not
proof of independence. A verifier written by someone else, in
another language, against these vectors is the test that would count. `docs/PORTING.md`
says how.
