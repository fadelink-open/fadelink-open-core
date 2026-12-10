# Security policy

> **Latest review:** see [`SECURITY_REVIEW.md`](./SECURITY_REVIEW.md) — review rounds
> and a red team by the author, with AI help (v0.21.0-draft, 2026-12-10), backed by 587
> tests, a real-browser harness (Firefox, 47 checks; Chromium and Chrome for Testing, 49
> each), fixes from five review rounds (the fourth followed by two passes over its
> fixes) and for the items the fourth left,
> and earlier automated scans (on v0.8's code, not run again since) that produced **0
> confirmed findings**. How the project is built is in `GOVERNANCE.md`. It is **not** an independent third-party cryptographic audit; that remains
> on the roadmap.

**Scope.** This policy covers **FadeLink Open Core** (this repository): the
verifiable-delivery / post-quantum transparency core, the `Integrity-Policy-WAICT-v1`
Verify extension, the CLIs, and the conformance vectors. It does **not** cover the
separate, proprietary FadeLink product.

## Reporting a vulnerability
Report it privately through GitHub's **private vulnerability reporting** for this
repository: the **Security** tab → **Report a vulnerability**. Only you and the
maintainers can see the report and the discussion that follows. (The repository is not
public yet; that channel is switched on when it is published — `GOVERNANCE.md`,
*Before publishing*.) Please do not open a public issue for a suspected
vulnerability. Include steps to reproduce and, where possible, a failing conformance
vector (`vectors/vectors.json`).

A **specification or implementation disagreement is in scope**: if
`scripts/independent-verifier.mjs` (or your own independent implementation built from
`SPEC.md`) disagrees with the reference on a vector — or if a signature that should be
rejected verifies, or one that should verify is rejected — that is worth reporting,
with the vector.

## What a report should prove
The security claim is: *a browser runs only code the public log vouches for, with a
signature durable against a quantum computer.* The highest-value reports break that:
- a forged, stripped or truncated signature that verifies (SPEC §4–5);
- a **downgrade** past the no-fallback rule — a `0x01` line accepted where a `0xc0`
  key is trusted (SPEC §5);
- a log fork or rollback the trust policy accepts (SPEC §10);
- a cross-origin `logPath` that slips the guard (SPEC §9).

## Supported versions
Pre-1.0 draft software: only the latest `v0.x-draft` tag is supported.
