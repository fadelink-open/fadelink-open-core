# Verifiable-delivery format — specification (v0.6-draft)

This is the normative wire-format specification for the mechanism this project
implements: a browser (or an auditor) checks that the code a site serves is a
release its public transparency log vouches for, with a signature that stays valid
against a quantum computer. It is written to be implementable **from this document
and a crypto library alone** — the `scripts/independent-verifier.mjs` in this repo
is exactly that, and it is checked against the committed conformance vectors
(`vectors/vectors.json`, see §11).

**Status.** A *candidate* specification of this reference. It composes three
existing drafts — C2SP signed notes / tlog-checkpoint / tlog-cosignature (and the
entry-bundle layout of tlog-tiles), the RFC 6962 / RFC 9162 Merkle tree, and the WAICT
integrity-manifest draft — with one post-quantum extension of its own (algorithm `0xc0`,
§5), self-assigned and unregistered: the signed-note registry has no private-use range.
v0.4-draft added entry bundles (§9 item 4) and incremental verification
(§10b); a v0.3 verifier still works against a v0.4 log (it reads the whole list).
v0.5-draft adds the **withdrawal** (§8, §10 step 8: WAICT's tombstone, decided only after
every other check, and never an acceptance). A v0.4 verifier, which lacks step 8, accepts
a withdrawal at §10 but then refuses every document under it by §10a
(`missing_from_manifest`: a withdrawal lists none), so its page does not run there either. `0xc0` claims **no**
IETF-LAMPS-composite compatibility; aligning or registering it is roadmap.
v0.6-draft replaces this project's own post-quantum witness cosignature (`0xc4`) with
the one C2SP standardised: the ML-DSA-44 checkpoint cosignature, `0x06` (§6a), and
states how a witness enrolled with both an ML-DSA-44 and an Ed25519 key is counted (§10
step 2). A `0xc4` key no longer parses: a witness that used one makes an ML-DSA-44 key,
and verifiers enrol that.

Notation: `‖` is concatenation; `H` is SHA-256; byte values are hex. "base64" is
standard base64 (with `+/` and `=` padding); "base64url" is URL-safe, unpadded. A
base64 decoder MUST reject a non-canonical encoding (missing padding, characters outside
the alphabet, or bits set under the padding): it must re-encode to the same text.

## 1. Primitives
- **H** = SHA-256 (FIPS 180-4).
- **Ed25519** (FIPS 186-5), verified **strictly** (`zip215 = false`): the lenient
  rule accepts small-order keys under which any message can be forged.
- **ML-DSA-65** (FIPS 204).
- **HKDF**-SHA256 (SP 800-56C).

## 2. Canonical JSON
A value is serialized with object keys sorted at every depth (by UTF-16 code unit, as
JavaScript's default sort; the keys this format uses are ASCII), `undefined` members
omitted, and non-finite numbers refused. Scalars use the platform's JSON string/
number encoding. **This is not RFC 8785/JCS**; an implementation must reproduce the
exact escaping and number forms in the §11 `canonical_json` vectors (which include
non-ASCII, escapes and nesting). Canonical JSON is used only for leaf bytes (§7) and
the manifest (§8).

## 3. Verifier keys and private keys
- `keyHash(name, alg, pub) = H(utf8(name) ‖ 0x0A ‖ alg ‖ pub)[:4]`.
- **Verifier key** string: `"<name>+<keyHash as 8 hex>+<base64(alg ‖ pub)>"`.
  A name is non-empty, at most 256 bytes of UTF-8, with no `+`, no white space (Unicode
  White_Space or U+FEFF: what JavaScript's `\s` matches) and no C0 control character or DEL.
  Base64 may contain `+`, so only the first two `+` separate fields.
- **Private key** string (Go-note compatible):
  `"PRIVATE+KEY+<name>+<keyHash as 8 hex>+<base64(alg ‖ seed)>"`, `seed` = 32 bytes.
- Algorithm bytes: `0x01` Ed25519, `0x04` cosignature/v1 (§6), `0x06` ML-DSA-44
  cosignature (§6a), `0xc0` hybrid (§5, self-assigned). For `0x01`/`0x04`, `alg ‖ pub`
  is 33 bytes; for `0x06`, `1 + 1312`; for `0xc0`, `1 + 1984`. Any other byte, or any
  other length, is not a key. For `0x06` the private key's 32-byte seed is FIPS 204's
  key-generation seed ξ.

## 4. Signed notes (C2SP signed-note)
```
<text — every line ends in "\n", non-empty, no blank line, no control char but "\n">
"\n"
("— " <name> " " <base64(keyHash(4) ‖ body)> "\n")+        ; 1..100 lines
```
`"— "` is U+2014 U+0020. `<name>` is a key name (§3); the line's base64 decodes to at
least 5 bytes. A note that does not have this shape is malformed (§10: `bad_checkpoint`).
A verifier recomputes `H(text)` and, for each signature
line whose name and 4-byte keyHash match a trusted key, checks `body` per the key's
algorithm. `0x01`: `body` is a 64-byte Ed25519 signature over `utf8(text)`.

## 5. Hybrid signature `0xc0` (Ed25519 + ML-DSA-65) — the post-quantum extension
From a 32-byte master `seed`:
```
edSeed    = HKDF-SHA256(ikm=seed, salt="fadelink/hybrid-note/v1", info="ed25519",   L=32)
mldsaSeed = HKDF-SHA256(ikm=seed, salt="fadelink/hybrid-note/v1", info="ml-dsa-65", L=32)
pub = Ed25519.pub(edSeed)[32] ‖ ML-DSA-65.keygen(mldsaSeed).pub[1952]     ; 1984 bytes
```
The signature `body` over message `M = utf8(text)` is:
```
Ed25519.sign(M, edSeed)[64] ‖ ML-DSA-65.sign(mldsaSK, M')[3309]          ; 3373 bytes
M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M ,  ctx = "fadelink/hybrid-note/v1"  (≤255 bytes)
```
`M'` is the FIPS 204 **external** message; signing/verifying `M'` through ML-DSA's
internal interface is identical to the external `ML-DSA.{Sign,Verify}(…, ctx)` (NIST
ACVP external/pure vectors confirm this). A `0xc0` signature is **valid iff BOTH**
halves verify (Ed25519 strict). **No-downgrade rule (normative):** a verifier that
trusts a `0xc0` key for a name MUST require a valid `0xc0` line and MUST NOT accept a
`0x01` line in its place — otherwise a future classical forger forges the `0x01`
line, strips the composite, and the post-quantum half buys nothing.

## 6. Cosignatures (C2SP tlog-cosignature/v1, algorithm `0x04`)
```
signed message = utf8("cosignature/v1\ntime " <unix seconds> "\n" <checkpoint text>)
line body      = keyHash(4) ‖ timestamp(8, big-endian) ‖ Ed25519.sign(signed message)(64)
```
`body` after the keyHash is exactly 72 bytes. A witness promises it cosigns a
checkpoint only if its tree extends every tree the witness cosigned before.

### 6a. ML-DSA-44 cosignature (C2SP tlog-cosignature, algorithm `0x06`)
The post-quantum witness cosignature, as C2SP specifies it
([tlog-cosignature](https://c2sp.org/tlog-cosignature),
[tlog-checkpoint](https://c2sp.org/tlog-checkpoint)). The key is an ML-DSA-44 public key
(1312 bytes) from `ML-DSA-44.KeyGen(ξ)`. The signed message is the `CosignedSubtree`
structure for the whole tree:
```
signed message = "subtree/v1\n\0"                 ; 12 bytes, the last one 0x00
               ‖ len(name)(1) ‖ utf8(name)          ; the cosigner's key name, 1..255 bytes
               ‖ timestamp(8, BE)
               ‖ len(origin)(1) ‖ utf8(origin)      ; the checkpoint's origin, 1..255 bytes
               ‖ 0(8, BE) ‖ size(8, BE)             ; start = 0, end = tree size
               ‖ root(32)
line body      = keyHash(4) ‖ timestamp(8, BE) ‖ ML-DSA-44.Sign(sk, signed message)(2420)
```
ML-DSA-44 is used **pure, with an empty context** (FIPS 204's external interface with
`ctx` = empty, so the message given to the internal algorithm is `0x00 ‖ 0x00 ‖ signed
message`). `body` after the keyHash is exactly `8 + 2420 = 2428` bytes. A name or origin
longer than 255 bytes cannot be cosigned this way.

Unlike `0x04`, this signature covers only the checkpoint's first three lines (origin,
size, root), not its extension lines. That is harmless here: nothing in §10 reads an
extension line, and the log's own signature (§4, §5) still covers the whole text.

**Role separation (normative):** `0x04` and `0x06` are witness algorithms only, never
log signers; `0x01` and `0xc0` are never witnesses. WAICT's draft uses the byte `0x06`
for its own Ed25519 `waict-cosignature/v1` (§12); the two never meet, since the key
lengths (1312 vs 32 bytes) and body lengths differ and each is checked.

## 7. Merkle tree (RFC 6962 / RFC 9162)
```
leafHash(leaf) = H(0x00 ‖ leaf)          node(l,r) = H(0x01 ‖ l ‖ r)
root([])       = H("")                    MTH splits at the largest 2^k < n
```
Leaves here are `leafHash(utf8(canonicalJson(leaf)))`. Inclusion (RFC 9162 §2.1.3)
and consistency (§2.1.4) proofs are as in the RFCs; see the §11 vectors.

## 8. Release leaves, checkpoints, manifests
- **Leaf** (canonical JSON): `{v:1, kind:"release"|"revoke", origin, release, buildId,
  commit (40 hex), manifest (base64url H of the manifest JSON), time (unix)}`. An entry
  is a **valid leaf** iff it parses as a JSON object with `v` = 1; `kind` one of the two;
  `origin`, `release` and `buildId` non-empty strings of at most 200, 64 and 64 UTF-16
  code units; `commit` 40 lowercase hex digits; `manifest` 43 characters of the base64url
  alphabet; `time` an integer within ±(2^53 − 1); **and** the canonical JSON (§2) of the
  parsed object is the entry text, byte for byte (so key order, whitespace, number form and
  duplicate keys are all fixed); **and** the entry is at most 65,535 bytes of UTF-8, the
  most an entry bundle (§10b) can carry, so both ways of reading a log agree. Other members
  are allowed and carry no meaning; the leaf hash covers them. `commit` is
  the **builder's claim**: a logged leaf binds the served bytes (via the manifest hash) to
  that claim; it does not prove the bytes were built from that commit.
  Anyone can TEST the claim by rebuilding that commit and running the reference builder
  with `--expect-manifest <leaf.manifest>`, which succeeds only for a byte-identical
  manifest. The reference builder refuses `--reproducible` unless its source checkout
  is clean and at exactly that commit; even then it is an attestation until rebuilt.
- **Checkpoint text** (C2SP tlog-checkpoint): `"<origin>\n<size>\n<base64(root)>\n"`
  then zero or more non-empty extension lines; `origin` is non-empty; `size` is decimal
  with no leading zero (`0` itself is allowed), at most 16 digits and at most 2^53 − 1;
  `root` is the canonical base64 of 32 bytes. Any other text is malformed (`bad_checkpoint`).
- **Manifest** (WAICT draft, canonical JSON): `{url_hashes:{<served path>:<base64url
  H of bytes>}, inline_js_hashes?, fadelink_inline_js_templates?, inline_css_hashes?,
  fallback_hashes?, emergency_opt_out?}`, plus the other WAICT fields (`wasm_hashes`,
  `wildcard_hashes`, `event_handler_hashes`, `eval_hashes`, `style_attr_hashes`,
  `inline_url_hashes`, `resource_delimiter`). Every hash-list entry (and every
  `url_hashes` value) is 43 characters of the base64url alphabet, the unpadded encoding
  of 32 bytes; its trailing bits are not checked (a non-canonical entry can never equal a
  computed hash). `resource_delimiter` is a string, `emergency_opt_out` a boolean, and
  `fadelink_withdrawal` a non-empty string of at most 300 UTF-16 code units; a parser MUST reject a
  known field of the wrong shape. Per WAICT, a top-level field it does not define MUST
  be **ignored**, not rejected, and `url_hashes` is optional (absent = empty). This is
  safe because every WAICT field is an allowlist: a verifier that does not act on one
  (this one does not act on the `wasm`/`wildcard`/`event_handler`/`eval`/`style_attr`/
  `inline_url` families) simply keeps refusing what it would permit. `url_hashes` keys
  here MUST be origin-relative served paths; WAICT also allows absolute-URL keys, which
  this verifier rejects (a known compatibility limit). A served path matches
  `^/[A-Za-z0-9._~\-/@+\[\]()!,]*$`, no `.`/`..` segment, no `//`.
- **Withdrawal** (WAICT's tombstone manifest): a manifest with `emergency_opt_out: true`
  that lists no code (empty `url_hashes`, every hash list empty or absent), logged as a
  `release` leaf for one origin. The reference writes
  `{"emergency_opt_out":true,"fadelink_inline_js_templates":[],"fadelink_withdrawal":"<origin> <unix seconds>","inline_css_hashes":[],"inline_js_hashes":[],"url_hashes":{}}`;
  `fadelink_withdrawal` (a non-empty string of at most 300 characters; ignored by WAICT
  verifiers) makes each withdrawal's bytes, and so its hash, unique. Its leaf names the
  all-zero commit (it has no code).
- `manifestUrlId(body) = base64url(H(body))[:22]`.

## 9. Serving contract (normative)
A conforming site publishes:
1. **On every page**, the header
   `Integrity-Policy-WAICT-v1: max-age=300, mode-script=report, mode-worker=report, mode-wasm=report, manifest="<url>"`
   where `<url>` is `/.well-known/waict/m/<id>` and `<id> = manifestUrlId(responseBody)`.
   The header is the server's word, so a **verifier MUST refuse** (`bad_manifest_url`) a
   `<url>` that is not an origin-relative path beginning with a single `/` — an absolute
   URL (even same-origin), `//host`, a `\`, or a tab/CR/LF — and MUST NOT fetch it. The
   `/.well-known/waict/m/` prefix itself is not required of verifiers.
2. **The manifest response** at that URL: **line 0** is the manifest JSON; **line 1**
   is `base64url(utf8(JSON({v, leafIndex, leaf, inclusion, checkpoint})))` carrying
   the leaf's inclusion proof; a **trailing newline is required** (consumers split on
   `\n` and require ≥3 lines). Consumers read line 0 and recompute inclusion from the
   log entries, so the bundle is advisory.
3. **The transparency log** at `<origin><logPath>/checkpoint` and `.../entries`
   (a JSON array of leaf strings). `logPath` defaults to the neutral
   `/.well-known/transparency/v1` and MUST be origin-relative: a value beginning
   `//`, containing `\`, a tab/newline, or an absolute URL is rejected (it must not
   point the verifier at another origin).
4. **Entry bundles** at `<origin><logPath>/tile/entries/<N>[.p/<W>]` — the entry-bundle
   layout of C2SP tlog-tiles (https://c2sp.org/tlog-tiles; editor's copy read
   2026-12-09). Bundle `N` holds entries `256·N … 256·N+255`. `<N>` is written as
   zero-padded 3-digit groups, all but the last prefixed `x` (`0`→`000`,
   `1000`→`x001/000`, `1234067`→`x001/x234/067`). A partial bundle `<N>.p/<W>` (`W` =
   1…255, no leading zeros) holds the first `W` entries of bundle `N`. Each entry is a
   big-endian uint16 byte length followed by the leaf's UTF-8 bytes — exactly the bytes its
   leaf hash covers (so a leaf longer than 65,535 bytes cannot be logged, and §8 does not
   count one as valid; one with only the members §8 names is under 2.2 KB). A log MUST serve every full bundle and, for each
   checkpoint it serves, the partial bundle of that size, at least until a newer
   checkpoint is published (the reference CLI also keeps the previous one's, for a
   verifier mid-check). Bundles MUST NOT be redirects. **Hash tiles are not served**, so
   this is not a full tlog-tiles log. A verifier MUST check a checkpoint (§10 steps 0–2)
   before fetching any bundle, and MUST NOT fetch a partial bundle that no checkpoint it
   verified requires.

## 10. Verify algorithm (trust policy)
Given trusted log keys, trusted witness keys, `minWitnesses`, `maxCosignatureAgeSeconds`,
the site `origin`, the evidence `{manifest, checkpoint, entries}`, the last accepted
`{size, root}` (or none), and `now`, **accept iff all hold** (else the named refusal):
0. the policy cannot fail open: `minWitnesses` is a whole number ≥ 1, and
   `maxCosignatureAgeSeconds` and `now` are finite (the age > 0) — else `bad_policy`, before
   any evidence is read (a `minWitnesses` of 0 or NaN would accept an unwitnessed checkpoint);
1. the checkpoint is a well-formed note (§4) whose text is a checkpoint (§8) — else
   `bad_checkpoint`; and a trusted log key **named exactly the checkpoint's origin**, of
   algorithm `0x01` or `0xc0` (never a witness algorithm, §6a), validly signs it,
   honouring §5's no-downgrade rule (if any trusted log key with that name is `0xc0`, only
   a valid `0xc0` signature counts) — else `log_signature`;
2. ≥ `minWitnesses` **distinct** trusted witnesses cosigned it — else `witness`. A
   witness key here is a trusted key of algorithm `0x04` or `0x06`; keys of other
   algorithms are ignored. Three steps:
   - **Valid, fresh keys.** A trusted witness key is *good* when some cosignature line's
     name and keyHash match it, the line verifies per §6 or §6a, and its 8-byte timestamp
     `t` has `now − t ≤ maxCosignatureAgeSeconds` and `t ≤ now + 600`.
   - **Per name (the pairing rule).** If a name has an `0x06` key among the trusted
     keys, it counts only when it has a good `0x06` key **and**, if it also has a trusted
     `0x04` key, a good `0x04` key. A name with no trusted `0x06` key counts when it has
     a good `0x04` key. So a witness enrolled with ML-DSA-44 is never satisfied by an
     Ed25519 line alone (**witness no-downgrade**, §5's rule applied to witnesses), and a
     witness enrolled with both needs both.
   - **Distinct.** Draw one edge `(name, key)` for every good key whose name counts. The
     number of distinct witnesses is the number of **connected components** of the
     bipartite graph of names and keys with those edges: a rotation (one name, two keys),
     an alias (one key, two names), a paired witness (one name, an `0x04` and an `0x06`
     key), or any chain of these is ONE witness. This is order-independent; a greedy
     "neither name nor key already counted" scan is NOT conforming (it counts
     `[A/K1, A/K2, B/K2]` as 2).
   The anti-split-view guarantee is post-quantum only when every counted witness has an
   `0x06` key enrolled;
3. `entries` are that tree (same size and root) — else `log_mismatch`;
4. the tree extends the last accepted one (never smaller `rolled_back`, never a different
   prefix `forked`: the root of its first `last.size` entries is `last.root`); then every
   entry is a valid leaf (§8) — else `log_mismatch`, before any manifest is judged;
5. the manifest parses (§8) — else `bad_manifest`. With `h = base64url(H(manifest bytes))`,
   let **L** be the **first** leaf in log order with `kind` `release`, `manifest` = `h`, and
   `origin` exactly the site's origin string or `generic` — else `not_logged`. ("A leaf for
   the origin" below always means: origin exactly the site's, or `generic`.)
6. no `revoke` leaf for the origin with `manifest` = `h` comes after **L** — else `revoked`.
   Because **L** is the first, a manifest once revoked stays revoked: logging it again
   cannot revive it;
7. let **C** be the `release` leaves for the origin whose `manifest` no `revoke` leaf for the
   origin names (anywhere in the log), in log order, one per leaf: **L** is one of the last
   `KEEP_RELEASES = 2` of **C** — else `outdated` (so a release revoked *before* it was
   logged is `outdated`, not `revoked`);
8. it is not a **withdrawal** (§8). Only once 0–7 have all passed, a manifest with
   `emergency_opt_out: true` is judged as one: if its leaf's origin is `generic`, or it
   lists any code (a non-empty `url_hashes`, or any hash list of §8 non-empty, including
   `fallback_hashes`), refuse `bad_manifest`; if **L** is not the last of **C**, refuse
   `outdated` — so a withdrawal
   replayed after the site logged a newer release cannot even produce the withdrawal
   message; otherwise refuse **`withdrawn`**. A withdrawal is never an acceptance: no
   document or script is accepted under it (§10a), and a verifier MUST NOT stop checking
   the origin on its own account. Stopping is the user's decision; a verifier MAY offer it
   on a `withdrawn` refusal. A withdrawal does not revoke the releases before it.
Constants: `MIN_WITNESSES = 1`, `MAX_COSIGNATURE_AGE_SECONDS = 604800` (7 days),
future slack `= 600`, `KEEP_RELEASES = 2`. `MIN_WITNESSES = 1` is a **floor**, not a
recommendation: one witness that colludes with the log can present a split view unseen.
A deployment SHOULD run ≥ 2 witnesses held by **operationally independent** parties and
set `minWitnesses` ≥ 2; two keys held by one operator are not independent witnesses.
The `ChainHeadWithProof` verifier applies the same policy check (`bad_policy`).

### 10a. Document integrity (normative)
After §10 accepts, the **navigated document itself** — every top-level navigation to the
site, and in particular `/` — MUST be judged on its **raw bytes as received**, before any
rewriting (WAICT `mode-document`, an *active* category). With `h` = base64url(H(bytes))
and `p` = the request's served path, in this order (WAICT's, intentionally):
1. if `fallback_hashes` is non-empty and contains `h` → accept;
2. if `url_hashes` has the exact key `p` → accept iff it equals `h`, else refuse `no_manifest_match`;
3. only if `p` ends in `/` and the exact key is absent: this project names a document by
   its file, so `url_hashes[p + "index.html"]` must equal `h`, else `no_manifest_match`;
4. otherwise refuse `missing_from_manifest` — an **unlisted document is refused**.

A verifier MUST NOT accept a document because a *different* URL (e.g. `/index.html`)
serves the listed bytes: the browser loads `/`. WAICT's "tombstone manifest → accept"
step is deliberately not part of this rule: a withdrawal is decided by §10 step 8, and is
never an acceptance. Per-request (server-rendered) HTML cannot be
listed and is therefore refused by this verifier; an explicit opt-in may be specified
later.

### 10b. Incremental verification (optional; normative for verifiers that use it)
A verifier MAY remember, with the last tree it accepted, a **view**: the tree's
**frontier** — the roots of its perfect subtrees, largest first, one per set bit of its
size (in an RFC 6962 tree each is a node of every larger tree, and folding them
right-to-left, `H(f₀, H(f₁, …))`, gives the root) — and every leaf for its site or
`generic`, with its index in the log. On the next check it:
1. runs steps 0–2, learning the checkpoint's size `M` and root;
2. if `M` is smaller than the view's size → `rolled_back`; if equal and the root differs → `forked`;
3. otherwise reads entries `[size, M)` from the entry bundles (§9 item 4), appends their
   leaf hashes to the frontier, and requires the resulting root to be the checkpoint's —
   else `log_mismatch`. A malformed bundle (wrong entry count, truncated, bytes after
   its entries) is `log_mismatch`;
4. reads each new entry as strict UTF-8 that re-encodes to the same bytes, then by §8's
   leaf rules — an entry that fails either is malformed, and steps 5–7 refuse
   `log_mismatch` exactly as in §10 — and runs steps 5–7 over the remembered leaves plus
   the new ones.

It MUST reach the same decision as §10 over the whole log, with one difference in name
only: a log that rewrote the past and grew is refused as `log_mismatch`, not `forked`
(telling a fork from wrong entries needs the whole log). A verifier with no view, one it
cannot use (wrong shape, another site, a frontier that does not give its root), or more
than its bundle budget behind, reads the whole log as in §10 — keeping its last
`{size, root}` for step 4. **Cost:** first contact is still O(N); a returning verifier
reads only the bundles holding new entries (O(new), plus at most 255 entries it already
has) and keeps O(log N) hashes plus its site's leaves.

## 11. Conformance vectors
`vectors/vectors.json` (TEST-ONLY keys; `@noble/post-quantum` 0.2.0) holds byte-exact
deterministic outputs, frozen (verify-only) signatures with negatives, and pure
policy decisions. `tests/vectors.test.ts` checks the reference against them;
`tests/independentConsumer.test.ts` checks `scripts/independent-verifier.mjs` — which
imports no code from this project — against the note, checkpoint and Merkle vectors
(and `tests/policyVectors.test.ts` against these policy decisions).
`vectors/tiles/vectors.json` (deterministic; bundle paths — including C2SP tlog-tiles'
own `1234067` example — bundle bytes, malformed bundles, and frontiers up to 1000
leaves) pins §9 item 4 and §10b; both the reference and the second verifier
(`scripts/independent-verifier.mjs`: same author, no shared code) reproduce it, and its generator must reproduce the committed file.
`vectors/document/vectors.json` (13 deterministic SHA-256 cases, outcomes written from
§10a) pins the document-integrity rule; both the reference and the second verifier
must reproduce every expected verdict. `vectors/policy/vectors.json` (83 cases, outcomes
written by hand from §10, frozen signatures) pins the whole §10 decision, including the
witness count, both no-downgrade rules, the withdrawal and precedence; both the reference
and the second verifier must give every expected decision. Further self-generated, verify-only vectors for the
WAICT-path formats and the `0x06` ML-DSA-44 cosignature live under `vectors/` with their
provenance; `npm run check:openssl` checks the `0x06` vector against OpenSSL's ML-DSA-44.

## 12. WAICT interop modules (non-normative)
Sections 1–11 define this project's **own** format. Two further modules implement
WAICT's *own* transparency structures for interoperability; they are documented in
`WAICT_ALIGNMENT.md`, not normatively here:
- `packages/core/src/waict/mpt.ts` — WAICT's Merkle Patricia prefix tree **primitive**
  (root / prove / verify), verified against WAICT's own known-answer tests
  (`vectors/waict-mpt/`, `tests/waictMpt.test.ts`).
- `packages/core/src/waict/waictCosignature.ts` — WAICT's `0x06` `waict-cosignature/v1`
  and a self-assigned, unregistered post-quantum `0xc6` hybrid profile of it (built from WAICT spec
  text; no upstream KATs exist for this format). The `0xc6` key is derived with its own
  HKDF salt `fadelink/hybrid-waict-cosignature/v1` (ML-DSA context
  `fadelink/waict-cosignature-hybrid/v1`), so one seed yields unrelated `0xc0`
  and `0xc6` keys. Its `0x06` is WAICT's byte, not C2SP's ML-DSA-44 (§6a). Signing side only: verifiers use published keys.
- `packages/core/src/waict/chainProof.ts` — WAICT's `ChainNode` hashing/serialization
  and an end-to-end `ChainHeadWithProof` verifier (`waict-proofs.md`), under the
  self-consistent reading documented in `WAICT_ALIGNMENT.md`; open ambiguities are
  filed in `proposals/waict-proofs-clarifications.md`. `verifyChainHeadWithProof`
  returns `ok` / `tombstone` / `equivocation` / `rejected`. `equivocation` is a
  **narrower** cousin of §10's `forked`: it flags a fully-verified head **from the same
  log** at an already-accepted tree size but a **different root** (a same-`N` split view),
  whereas §10's `forked` covers any non-extension; a fork at a *larger* `N` is not
  detected here (the witness quorum is the defense there). Like `tombstone`,
  `equivocation` is only returned **after** inclusion + cosignatures verify, so it cannot
  be forged. `ok`/`tombstone` return the verified `root`, and the anchor (`lastAccepted`)
  is bound to its `tdomain`, so independent logs are never cross-flagged. The witness
  rule is §10's (classical entries dropped for a hybrid-enrolled name; connected-component
  counting). `policy.domain` must already be the canonical WHATWG host (lower-case,
  punycode, no userinfo/port/path) or the result is `rejected: bad_domain` — the domain is
  never rewritten; the trailing dot and WAICT's own canonical form are WG question 8.
Regenerate with `scripts/gen-vectors.ts`.
