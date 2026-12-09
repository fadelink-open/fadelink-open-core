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
# A post-quantum witness key (Ed25519 + ML-DSA-65, algorithm 0xc4). Keep the file secret.
node --import tsx scripts/waict-witness.ts new-key --name witness.example.org --out ~/witness-key --alg hybrid
```

The command prints your **verifier key**. Send it to the log operator, and publish it
where site owners can find it: sites list the witness keys they trust.

## As a service (recommended)

Your witness runs on your machine; the log asks it to cosign over HTTP, following the
[C2SP tlog-witness](https://c2sp.org/tlog-witness) protocol. It needs no copy of the log:
each request carries the checkpoint and a consistency proof from the tree you last
cosigned, and the proof is the evidence.

```bash
node --import tsx scripts/waict-witness.ts serve \
  --key ~/witness-key \
  --log-key "<the log's verifier key>" \
  --state-dir ~/witness-state \
  --host 127.0.0.1 --port 7380
```

Give `--log-key` once per log you watch. It answers `POST /add-checkpoint` with a
cosignature line, or refuses: `409` (the log is not starting from the size you last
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
  --witness https://witness.example.org/ --witness-key "<your verifier key>"
```

which checks your answer against your verifier key and merges your line into the log's
checkpoint.

## Or: each time the log grows, by hand

If you can read the log's directory, you can cosign there instead:

```bash
node --import tsx scripts/waict-witness.ts cosign \
  --key ~/witness-key \
  --log-key "<the log's verifier key>" \
  --state ~/witness-state \
  --log <log directory>
```

Before it signs anything, the witness checks the log's signature, that the entries are
exactly the signed tree, and that the first entries are the tree it saw last time. A
rollback or a fork is refused, loudly, and nothing is signed. It records the new tree
**before** it publishes its cosignature, so a crash cannot make it forget.

## Today's limits, honestly

- **The protocol is C2SP's; the post-quantum cosignature is not yet.** A `--alg hybrid`
  witness signs with this project's `0xc4` (Ed25519 and ML-DSA-65, both required). C2SP
  now specifies its own post-quantum witness cosignature (ML-DSA-44); aligning the two is
  on the roadmap. A classical witness (`0x04`) is C2SP's `cosignature/v1`.
- **No authentication or rate limit in the service** (see above).
- **Independence is the whole point.** A witness run by the log operator proves nothing
  about that log. Say who runs yours.

## What site owners should do with witnesses

Require **two or more independent witnesses** (`minWitnesses` ≥ 2). With one, a first-time
visitor can be shown a private history if that single witness is compromised. The
extension's options page warns about this; the Tamper Lab shows it happening.
