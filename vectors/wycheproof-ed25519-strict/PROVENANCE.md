# Wycheproof Ed25519 strict-verification subset

`vectors.json` is a **subset** of Project Wycheproof's `ed25519_test.json` (EDDSA),
used read-only by `tests/ed25519Strict.test.ts` to prove that this project's
`verifyEd25519` (which passes `zip215:false`) is strict — in particular that it
**rejects all 8 `SmallOrderPublicKey` forgeries** that a lax verifier would accept
(the C1 property), plus every `result:"invalid"` case, while still accepting valid
signatures.

- **Source:** Project Wycheproof, `ed25519_test.json` (EDDSA test group).
- **Upstream:** <https://github.com/C2SP/wycheproof> — **Apache-2.0**.
- **Vendored from:** the local crypto-kat cache (`~/.cache/fadelink-crypto-kat/ed25519_test.json`).
  Cross-check against the upstream repo if regenerating.
- **Subset rule:** every `result:"invalid"` case and all 8 `SmallOrderPublicKey`
  cases (→ must reject), plus 5 `Valid` positives (→ must verify). `MixedOrderPublicKey`
  `"acceptable"` cases are implementation-choice under RFC 8032 and are **excluded**.
- **Count:** 77 vectors (72 must-reject incl. 8 small-order; 5 valid).
- **SHA-256 of `vectors.json`:** `65b057c95ab43734455bdd0081bf365bc87140043f908023d8b47b942049a482`

Note: the full Wycheproof + NIST ACVP crypto KAT (1,283/0) runs in the FadeLink
product repo; this is the strict-Ed25519 slice the open core needs on its own.
