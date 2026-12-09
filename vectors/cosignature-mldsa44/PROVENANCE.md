# Provenance: C2SP ML-DSA-44 checkpoint cosignature vector (`0x06`)

**Self-generated from the specification text, not upstream.** C2SP's
[tlog-cosignature](https://c2sp.org/tlog-cosignature) and
[tlog-checkpoint](https://c2sp.org/tlog-checkpoint) define the ML-DSA-44 checkpoint
cosignature (registry byte `0x06` in [signed-note](https://c2sp.org/signed-note)); they
publish no test vectors (checked 2026-12-09). This file is one frozen example, made with
`@noble/post-quantum` **0.2.0**, so that other implementations can check their encoding
against ours and tell us where we read the text differently.

- `seedHex`: FIPS 204's 32-byte key-generation seed ξ (TEST ONLY: it is public).
  `ML-DSA-44.KeyGen` from it must give `publicKeyBase64` (1312 bytes) exactly.
- `cosignedSubtreeHex`: the exact bytes signed, the `CosignedSubtree` structure:
  `"subtree/v1\n\0"` (12 bytes), a 1-byte length and the cosigner name, the 8-byte
  big-endian timestamp, a 1-byte length and the log origin, `start` = 0 and `end` = tree
  size (8 bytes each, big-endian), and the 32-byte root. This is deterministic: rebuild it
  from `name`, `timestamp` and `checkpointText` and compare.
- `line`: `— <name> base64(key ID ‖ timestamp (8 bytes) ‖ ML-DSA-44 signature (2420 bytes))`,
  key ID = `SHA-256(name ‖ "\n" ‖ 0x06 ‖ public key)[:4]`. The signature is FIPS 204
  ML-DSA-44, **pure, with an empty context** (tlog-cosignature says only "according to
  FIPS 204"; the default external interface has an empty context). Signing is hedged, so
  the line cannot be reproduced: **verify** it.

Checked by the reference (`tests/pqWitnessCosign.test.ts`) and by the second
implementation in `scripts/independent-verifier.mjs` (`verifyOwnLogCosigMlDsa44`, no core
imports; same author), via `tests/independentConsumer.test.ts`. That is consistency
evidence.

**Checked against a third party: OpenSSL.** `npm run check:openssl` (needs OpenSSL 3.5 or
later) shows, with OpenSSL 3.5.4 on 2026-12-09, that OpenSSL derives the same public key
from `seedHex`, verifies the frozen signature over `cosignedSubtreeHex` and refuses it
over a one-bit change, and that a line OpenSSL signs is accepted by both of our
implementations. So the key generation and the pure, empty-context signature agree with
OpenSSL's ML-DSA-44. It does **not** show that the `CosignedSubtree` layout is C2SP's:
OpenSSL signs whatever bytes it is given. That layout is from the spec text alone, and
agreeing with another implementation of tlog-cosignature would be the evidence for it.
