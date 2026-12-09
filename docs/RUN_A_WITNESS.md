# Run a witness

A transparency log is only as honest as the people watching it. A **witness** is someone
other than the log operator who makes one promise: *I cosign a checkpoint only if it
extends every checkpoint I cosigned before.* A log that wanted to show one visitor a
private, backdoored history would need every witness that visitor's browser trusts to
break that promise.

That is why a witness is the single most useful thing you can run for this project. It
is small: a key, a state file, and a command run whenever the log grows.

## What you need

- Node.js 22 and a clone of this repository (`npm ci`).
- A place to keep two secrets safe: your witness key and your **state file**. The state
  file is your witness's memory. If you lose it, your witness can be tricked into
  cosigning a fork, so back it up.
- The log operator's **verifier key** (one line, from them) and read access to their log
  directory or its published copy.

## Set up once

```bash
# A post-quantum witness key (Ed25519 + ML-DSA-65, algorithm 0xc4). Keep the file secret.
node --import tsx scripts/waict-witness.ts new-key --name witness.example.org --out ~/witness-key --alg hybrid
```

The command prints your **verifier key**. Send it to the log operator, and publish it
where site owners can find it: sites list the witness keys they trust.

## Each time the log grows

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

- **The witness works on a log directory.** A witness on another machine fetches a copy
  (`checkpoint` and `entries` from the log's URL), cosigns that copy, and sends the
  cosigned checkpoint back to the log operator, who merges the line into theirs. There is
  no network protocol or merge command yet. Both are open issues, and good first
  contributions: an `add-checkpoint` endpoint in the style of the C2SP `tlog-witness`
  spec, and a `waict-log.ts` command that merges a cosignature line.
- **Independence is the whole point.** A witness run by the log operator proves nothing
  about that log. Say who runs yours.

## What site owners should do with witnesses

Require **two or more independent witnesses** (`minWitnesses` ≥ 2). With one, a first-time
visitor can be shown a private history if that single witness is compromised. The
extension's options page warns about this; the Tamper Lab shows it happening.
