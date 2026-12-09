# Governance

**Honest and small.** This project is early and has a **bus factor of 1** — a single
maintainer. That is a real risk for anyone depending on it, stated plainly rather
than dressed up.

## Maintainer
One maintainer (the FadeLink author) reviews and merges changes and cuts the
`v0.x-draft` tags. Contributions are welcome under the DCO — see `CONTRIBUTING.md`.

## How the code was built
The code was written with heavy **AI-coding-assistant** help, under the maintainer's
architecture, direction and review. The cryptographic design choices — the
no-fallback composite signature, FIPS 204 conformance, the no-downgrade trust rule —
are the maintainer's to defend. This is disclosed because anyone deciding whether to
depend on the project deserves to know, and because an independent review has not yet
happened (it is on the roadmap).

## Relationship to the FadeLink product — the fork rule
This open core was extracted from FadeLink's proprietary product and shares its
transparency/crypto code. **The product is upstream** for that shared code: a change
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
