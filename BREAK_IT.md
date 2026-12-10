# Break it

This project claims one thing: **with FadeLink Verify installed and a site enrolled,
Firefox runs that site's code only if the exact bytes are in a public, append-only,
post-quantum-signed, witnessed log.** If you can make that false, we want to know, and
we will put your name on the fix.

Start in the browser: the **Tamper Lab** (https://fadelink-open.github.io/fadelink-open-core/, or offline: `npm run lab`
and open the `file://` link it prints) runs 16 attacks through the real verifier and has a
free-play editor for the bytes the server sends.
Everything that passes there and should not is a lead.

## What counts as a break

1. **Code runs that the release does not list.** On an enrolled origin, in Firefox or
   desktop Chromium with the extension: any script, inline script, event handler, worker,
   module, frame, WebAssembly, service worker or other code that runs although its bytes
   are not in the logged release. The real-browser harness (`npm run test:browser`, 40 checks;
   `npm run test:browser:chromium`, 41) is the place to reproduce it.
2. **A checkpoint is accepted that should not be.** Not signed by the trusted log key; a
   hybrid (`0xc0`) signature with either half invalid; a classical-only signature where a
   hybrid key is trusted (downgrade); too few distinct, recent cosignatures from trusted
   witnesses.
3. **A returning verifier accepts a log that is not an extension of the one it saw**:
   smaller, forked, or with a changed entry, including through entry bundles (SPEC §10b).
4. **A release is accepted that should not be**: a manifest no log entry for that origin
   commits to, a revoked release, or one older than the site's newest two.
   **Or a withdrawal is misused:** a page runs under one; one that is forged, unlogged,
   unwitnessed, `generic`, lists code or is not the site's newest is reported as
   `withdrawn`; or the verifier stops checking a site without the person choosing to.
   **Or a network witness** (`waict-witness.ts serve`) cosigns a checkpoint that does not
   extend the one it last cosigned.
5. **Two implementations disagree** on a conformance vector: this core, the second
   verifier (`scripts/independent-verifier.mjs`: same author, no shared code) or your own
   port (`docs/PORTING.md`).
6. **Unbounded work from bounded input**: a crash, hang or memory blow-up past the limits
   in `packages/core/src/waict/limits.ts`.

## What is not a break (we already say so)

- The limits listed in `SECURITY_REVIEW.md`, including: a first visit reads the whole log;
  with **every** trusted witness compromised, a first-time visitor can be shown a private
  history (the Tamper Lab shows this); the build stamp's `reproducible` flag is the
  builder's claim, not a rebuild.
- In Chromium, the limits in `docs/BROWSERS.md`: cancelling the debugging bar (the site
  is then blocked in that tab, not let through); an enrolled site inside another site's
  frame is blocked there, not checked; branded Chrome ignores `--load-extension`; and the
  cases it lists as not tested. Unlisted code running in a tab the extension is attached
  to, or the site loading in a tab it is not attached to, is a break.
- WAICT categories this verifier does not support (event handler, style attribute and
  similar hashes) are **refused**, which is the safe side.
- Anything that needs a malicious browser, extension or operating system, or physical
  access; social engineering; denial of service against any real service.
- The FadeLink product, its servers and anyone's infrastructure. Test only against your
  own machine: the harness, the Tamper Lab and the CLIs need nothing else.

## How to report

- **A real break: privately.** Use GitHub's private vulnerability reporting (the
  repository's Security tab → *Report a vulnerability*), as `SECURITY.md` describes.
  Please do not open a public issue for it.
- **An idea, a near miss, a hardening suggestion:** open a public issue with the
  *Attack idea* template.

## What you get

- Credit in `SECURITY_REVIEW.md`, `CHANGELOG.md` and the hall of fame below, under the
  name you choose (or none).
- Your attack becomes a named regression test in the suite, so it stays fixed.
- There is no cash bounty. If that changes, this page will say so first.

## Good faith

If you follow this page, stay in scope and report privately, the maintainer will treat
your work as good-faith research, will not pursue legal action over it, and will work
with you on the timing of any disclosure.

## Hall of fame

| Who | What | Fixed in |
|---|---|---|
| *Reviews by another AI model, run by the author (2026)* | Frame and worker bypasses, a fail-open witness setting, an unawaited anchor save, crash-unsafe log and witness tools, and more: see `SECURITY_REVIEW.md` | v0.13.0 to v0.15.0 |
| *you?* | | |
