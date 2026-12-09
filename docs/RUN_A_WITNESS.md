# Run a witness

A transparency log is only as honest as the people watching it. A **witness** is someone
other than the log operator who makes one promise: *I cosign a checkpoint only if it
extends every checkpoint I cosigned before.* A log that wanted to show one visitor a
private, backdoored history would need every witness that visitor's browser trusts to
break that promise.

That is why a witness is the single most useful thing you can run for this project. It
is small: a key, a state directory, and either a small HTTP service or a command run
whenever the log grows.

## What you need

- Node.js 22 and a clone of this repository (`npm ci`).
- A place to keep two secrets safe: your witness key and your **state** (a file, or a
  directory for the HTTP service). The state is your witness's memory. If you lose it,
  your witness can be tricked into cosigning a fork, so back it up.
- The log operator's **verifier key** (one line, from them).

## Set up once

```bash
# A post-quantum witness key: ML-DSA-44, C2SP's algorithm 0x06 (the default). Keep it secret.
node --import tsx scripts/waict-witness.ts new-key --name witness.example.org --out ~/witness-key
# Optional, under the SAME name: an Ed25519 key (0x04), which every C2SP verifier knows.
node --import tsx scripts/waict-witness.ts new-key --name witness.example.org --out ~/witness-key-ed --alg ed25519
```

Each command prints a **verifier key**. Send them to the log operator, and publish them
where site owners can find them: sites list the witness keys they trust. With both keys,
your witness signs every checkpoint twice, and a site that enrols both counts you only
when both signatures are there and fresh. Pass every key file below with one `--key`
each.

## As a service (recommended)

Your witness runs on your machine; the log asks it to cosign over HTTP, following the
[C2SP tlog-witness](https://c2sp.org/tlog-witness) protocol. It needs no copy of the log:
each request carries the checkpoint and a consistency proof from the tree you last
cosigned, and the proof is the evidence.

```bash
node --import tsx scripts/waict-witness.ts serve \
  --key ~/witness-key --key ~/witness-key-ed \
  --log-key "<the log's verifier key>" \
  --state-dir ~/witness-state \
  --host 127.0.0.1 --port 7380
```

Give `--log-key` once per log you watch. It answers `POST /add-checkpoint` with one
cosignature line per key, or refuses: `409` (the log is not starting from the size you last
cosigned; the answer says which), `422` (not a consistent extension: a fork, or a bad
proof; nothing is signed), `403` (not signed by the log key you trust), `404` (a log you
do not watch). It records the new size and root on disk **before** it answers. Anyone
can read the latest checkpoint you cosigned for a log at
`GET /<hex SHA-256 of the log's name>/checkpoint`.

Put it behind a reverse proxy with TLS, authentication if you want it, and a rate limit:
the service has none of its own. The most a stranger can make it do is cosign the log's
real, consistent checkpoints, which is its job.

The log operator then runs, whenever the log grows:

```bash
node --import tsx scripts/waict-witness.ts submit --log <log directory> \
  --witness https://witness.example.org/ \
  --witness-key "<your ML-DSA-44 verifier key>" --witness-key "<your Ed25519 verifier key>"
```

which checks that your answer has a valid line for every key it was given, and merges
them into the log's checkpoint. An ML-DSA-44 line is about 3.3 KB.

## Or: each time the log grows, by hand

If you can read the log's directory, you can cosign there instead:

```bash
node --import tsx scripts/waict-witness.ts cosign \
  --key ~/witness-key --key ~/witness-key-ed \
  --log-key "<the log's verifier key>" \
  --state ~/witness-state \
  --log <log directory>
```

Before it signs anything, the witness checks the log's signature, that the entries are
exactly the signed tree, and that the first entries are the tree it saw last time. A
rollback or a fork is refused, loudly, and nothing is signed. It records the new tree
**before** it publishes its cosignature, so a crash cannot make it forget.

## Today's limits, honestly

- **The protocol and both signatures are C2SP's.** ML-DSA-44 (`0x06`) and Ed25519
  (`0x04`), from tlog-cosignature. Our ML-DSA-44 keys and signatures agree with OpenSSL's
  (`npm run check:openssl`), but C2SP publishes no test vectors, so the exact signed
  bytes rest on our reading of the spec until another implementation is tested against
  ours. A key made before v0.18 with `--alg hybrid` no longer works: make an ML-DSA-44
  key.
- **No authentication or rate limit in the service** (see above).
- **Independence is the whole point.** A witness run by the log operator proves nothing
  about that log. Say who runs yours.

## What site owners should do with witnesses

Require **two or more independent witnesses** (`minWitnesses` ≥ 2). With one, a first-time
visitor can be shown a private history if that single witness is compromised. The
extension's options page warns about this; the Tamper Lab shows it happening.
