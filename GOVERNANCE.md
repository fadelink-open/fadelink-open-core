# Governance

**Honest and small.** This project is early and has a **bus factor of 1** — a single
maintainer. That is a real risk for anyone depending on it, stated plainly rather
than dressed up.

## Maintainer
One maintainer (the FadeLink author) reviews and merges changes and cuts the
`v0.x-draft` tags. Contributions are welcome under the DCO — see `CONTRIBUTING.md`.

## How this is built
**AI-assisted development.** The code, its tests and its documentation were written with
heavy help from AI coding assistants, under the maintainer's architecture, direction and
review. The security work was done the same way: the review rounds and the red team in
`SECURITY_REVIEW.md` were run by the maintainer with AI tools, including a coding agent
from a second vendor used as a reviewer. None was a human, outside or independent review,
and none was an audit. The cryptographic design choices (the no-fallback composite
signature, FIPS 204 conformance, the no-downgrade trust rule) are the maintainer's to
defend. This is stated here once, because anyone deciding whether to depend on the
project deserves to know, and because an independent review has not yet happened (it is
on the roadmap). Commits carry a `Co-Authored-By` line for the assistant.

## Relationship to the FadeLink product — the fork rule
This open core is part of the FadeLink platform: its verifiable-delivery core, extracted
from FadeLink's proprietary product and published for public use. It works on its own
and shares its transparency/crypto code with the product. **The product is upstream** for that shared code: a change
to `packages/core/src/waict/*` or the crypto helpers is made in one place and ported
to the other **by hand, with a note** — nothing syncs them automatically.

## Decisions that are not the maintainer's alone
- The open licence is **proposed** as MPL-2.0; under a standards or funding body it is
  settled with that body.
- Algorithm id `0xc0` is **self-assigned and unregistered** (the signed-note registry has
  no private-use range); registering it, moving it to `0xff` plus an identifier, or aligning it with
  `draft-ietf-lamps-pq-composite-sigs` is a standards-venue decision (`SPEC.md` §5,
  `PROTOCOL.md` roadmap).

## Before publishing
The repository is not public yet. Before it is:
- [ ] Turn on GitHub **private vulnerability reporting** (Settings → Code security →
      Private vulnerability reporting). `SECURITY.md` and `CODE_OF_CONDUCT.md` point to it.
- [ ] Decide on the history rewrite: every commit carries a `Claude-Session` trailer,
      and removing it rewrites every commit and tag (`SECURITY_REVIEW.md`, *Supply chain*).
- [ ] Let CI (`.github/workflows/ci.yml`) run once on the remote and record the result.
      Until then the claim is only that its steps pass in a clean container
      (`npm run ci:local`).
- [ ] Publish the Tamper Lab at the README's address (`https://fadelink-open.github.io/fadelink-open-core/`): build it
      with `npm run lab`, put `dist/lab/index.html` and an empty `.nojekyll` on a `gh-pages`
      branch, set Settings → Pages → Deploy from a branch → `gh-pages` / root, and check
      that the address answers 200 and every card gives its expected verdict before the
      link is announced. (`.github/workflows/pages.yml` can take over once CI has run.)
      The org and repository names appear in `README.md`, `package.json`, `CITATION.cff`
      and the `lab` script; if they change, change all four.
- [ ] `npm run preflight` passes: no home paths, private addresses, stray keys, unfilled
      markers or session trailers; MANIFEST.json matches.
- [ ] `BREAK_IT.md` makes a good-faith promise in the maintainer's name: keep it, or
      change it, knowingly.

## Growing up
This file changes by the same review as code. As the project gains more maintainers,
a public issue tracker and independent review, this document should grow with it.
`ROADMAP.md`, "Safe to depend on", lists what that takes and when each step is done.
