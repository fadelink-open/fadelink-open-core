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
extension's settings page asks for 2 cosignatures unless the person chooses otherwise,
refuses a number the enrolled witness keys could never give, and warns about any site
enrolled with 1; the Tamper Lab shows the attack it is about.

### What "independent" means in practice

The verifier counts distinct witnesses by their names and keys (SPEC §10). It cannot see
who holds a key, so two keys held by one party pass as two witnesses. Independence has to
come from how the witnesses are run:

- **Different operators.** Each witness is run by a different person or organisation,
  none of them the log's operator, and none answerable to the same party. Ask who runs
  each one, and publish it.
- **Separate infrastructure.** Different hosting accounts (better: different providers),
  so one compromised account or one order to one provider does not reach two witnesses.
- **Own keys, made by the operator.** Each operator generates its witness key on its own
  machine and never shares the secret, with the log operator or anyone else. A witness
  key generated by the site and handed over is not independent.
- **Keys published by the operator.** Each operator publishes its own verifier key on a
  channel it controls (its own website, a signed release, a public profile), not only
  through the site it witnesses: a visitor can then compare the key the site hands out
  with the one the operator published.

### Getting keys to visitors, and changing them

Every guarantee here starts from the log and witness keys a visitor enrols, so those keys
must reach visitors by a route the site's server does not control, and stay checkable:

- **Distribute out of band.** Publish the keys where a compromised web server could not
  change them for one visitor: in the site's source repository, a signed release, printed
  material, or a page on another domain, with each witness operator publishing its own key
  as well. A visitor who enrols keys the server itself showed them gains little.
- **Rotating a witness key.** The operator generates the new key, publishes it next to the
  old one, and visitors add it under the same name (a name with two keys is still one
  witness, SPEC §10). Once the witness cosigns with the new key and visitors have it, the
  old key is removed. In the extension, enrolling the site again with the new list of keys
  replaces the old list and keeps what the browser saw before. Moving a witness from
  Ed25519 to ML-DSA-44 is the exception: once an ML-DSA-44 key is enrolled under a name,
  an Ed25519 line alone no longer counts for it (SPEC §10 step 2), so the witness must
  already cosign with the new key.
- **Rotating a log key.** The same, under the log's name: a checkpoint is accepted when a
  trusted log key with that name signs it. Keep the log signing with the key visitors have
  until they have the new one. One exception: once a hybrid (`0xc0`) key with that name is
  enrolled, only hybrid signatures count (no downgrade, SPEC §5), so the log must already
  sign with it.
- **A compromised key** is removed from every enrolment as soon as it is known. Until then,
  a compromised witness is why more than one is required.
