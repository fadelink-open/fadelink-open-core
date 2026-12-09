<!-- Thank you. Security breaks go to the Security tab, not a pull request. -->

**What this changes, and why**

**Checks**
- [ ] Commits are signed off (`git commit -s`, see CONTRIBUTING.md)
- [ ] `npm test`, `npm run typecheck` and `npm run check-sync` pass (new or changed files are in MANIFEST.json)
- [ ] A change to what a verifier accepts or refuses names its SPEC.md section, updates the vectors if the wire format moves, and adds a test that fails without it
- [ ] CHANGELOG.md has a line under the version in progress
