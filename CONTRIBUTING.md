# Contributing to FadeLink Open Core

This repository is the open core of FadeLink, licensed under the **Mozilla Public
License 2.0** (`LICENSE`). Contributions are welcome under the same licence.

**Ways in that need no permission:** try to break it (`BREAK_IT.md`), run a witness
(`docs/RUN_A_WITNESS.md`), write a verifier in another language (`docs/PORTING.md`), or
pick an item from `ROADMAP.md` and say in an issue that you are taking it.

## Developer Certificate of Origin (DCO)

Every commit must be signed off, certifying the [DCO](https://developercertificate.org/):

```
git commit -s -m "your message"
```

which appends `Signed-off-by: Your Name <you@example.com>`. This records that you
wrote the change (or have the right to submit it) and agree to contribute it
under MPL-2.0. We use the DCO, not a CLA, so the barrier to contributing is a
single line.

## Licence, copyleft, and the commercial edition — read this

MPL-2.0 is **file-level** (weak) copyleft, which is what makes an open-core model
honest and durable:

- **For you, the contributor:** your changes to the files here stay open under
  MPL-2.0. Anyone — including a competitor — who ships a modified version of
  *these files* must make *those files'* source available. The commons cannot be
  quietly closed.
- **For the maintainer's product:** MPL explicitly permits combining these files
  into a *Larger Work* that also contains proprietary files, as long as the MPL
  files themselves stay under MPL with their source available. So the maintainer
  can continue to ship — and later incorporate this core into — a proprietary
  commercial product, **without** relicensing this open core and **without**
  asking contributors to sign away rights.

A CLA is therefore **not required** for that commercial path to work. Whether to
stay DCO-only (simplest; a contributor's changes to the open files stay MPL
permanently) or to add a CLA later (which would also let the maintainer offer
*contributors'* changes under other licences) is the **maintainer's choice and is
not yet decided** — this project uses DCO today.

Two honest limits either way: a version already **published** under MPL stays MPL,
and so do **others' accepted contributions**. What stays flexible is building a
proprietary product on top and re-licensing *future* versions of the maintainer's
own code. (MPL is also only this project's **proposed** licence; under a standards or
funding body, the open licence is settled with that body.)

## What belongs here

Only the verifiable-delivery / post-quantum **mechanism**: the WAICT transparency
core, the hybrid-PQ signed-note format, the crypto inventory (CBOM), and the
generic `Integrity-Policy-WAICT-v1` verifier. Product, server, and business code
do not belong here and are not part of this licence.

## Before you open a change

```
npm run check-sync   # files must stay byte-identical to the recorded snapshot
npm test             # the WAICT + hybrid-signature suites must pass
npm run typecheck
```

See `MANIFEST.json` for the provenance of every file and `README.md` for how the
snapshot relates to the upstream monorepo.
