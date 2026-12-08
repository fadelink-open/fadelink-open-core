# Provenance — SPEC §10a document-integrity vectors

**Self-generated — NOT upstream.** WAICT's integrity draft defines the `mode-document`
check (fallback hashes, then the path hash, else `no_manifest_match` /
`missing_from_manifest`) but ships no vectors for it. These 13 cases pin this project's
§10a rule, including its one addition to WAICT: a path ending in `/` with no exact key
maps to `<path>index.html`, because this project's builder names documents by file.

- `vectors.json` — each case is a navigated `pathname`, the document body (`bodyUtf8`),
  a manifest fragment (`url_hashes`, optional `fallback_hashes`) and the expected verdict
  (`{ok:true, how}` or `{ok:false, reason}`).
- **Deterministic**: SHA-256 only (base64url, no padding), no signatures — anyone can
  regenerate the hashes.
- The **expected outcomes are written from SPEC §10a**, not produced by the reference
  implementation, so checking the reference against them is not circular.

Checked by the reference (`packages/core/src/waict/manifest.ts`, `documentVerdict`) and
by the from-scratch `scripts/independent-verifier.mjs` (`documentVerdict`, no core
imports) in `tests/independentConsumer.test.ts`.
