# Browsers

FadeLink Verify has to read every script's bytes before the page can run it, and refuse
the wrong ones. Whether a browser lets an extension do that decides where it can work.
The decisions themselves (`extensions/fadelink-verify/src/engine.ts`) are the same in
every browser; only the way the bytes are read differs.

| Browser | Can an extension enforce it? | Status |
|---|---|---|
| Firefox desktop, 128 or later | Yes. `webRequest.filterResponseData` hands an extension each response's bytes before the page gets them | Tested: Firefox 140.7.0 ESR, headless, 47 checks (`npm run test:browser`) |
| Firefox for Android | The same API exists there | Not tested |
| Chromium-based desktop browsers, 125 or later: Chromium, Chrome, Edge, Brave, Opera, Vivaldi | Yes, through the debugger. `chrome.debugger` with the DevTools `Fetch` domain pauses each response, and a `declarativeNetRequest` rule blocks the site wherever the debugger is not attached | Tested: Chromium 144.0.7559.96 and Chrome for Testing 156.0.8078.4, headless, 51 checks (`npm run test:browser:chromium`). Branded Chrome, Edge and the others: not tested |
| Safari on macOS, iOS and iPadOS | No. Safari's extension APIs cannot read or replace a response body; its `declarativeNetRequest` blocks by address, not by content | Not possible as an extension |
| Other browsers on iOS and iPadOS | No, in practice. They use WebKit, with Safari's extension model (since iOS 17.4 the EU allows other engines, but we know of none that ships one with extensions that could do this) | Not possible today |
| Chrome on Android | No. It has no extensions | Not possible |

Where an extension cannot enforce, only the browser itself can: that is what WAICT is for.

## How the Chromium version works

`extensions/fadelink-verify/src/chromium.ts`, a Manifest V3 service worker:

- **Blocked first.** A persistent `declarativeNetRequest` rule blocks every request to an
  enrolled site's host, in every tab and in none. It matches the host with its
  subdomains, on any scheme or port: wider than the enrolled origins, never narrower. A
  tab is let through only while the debugger is attached to it with interception on, and
  only while its page is an enrolled site's. A tab showing another page the rule matches
  (a subdomain, another port) is let through to that page's own origin alone. A request
  this cannot read is blocked, not let through.
- **Read in between.** In an attached tab every response is paused, in the tab's own
  session and in each frame's and worker's session; a frame or worker stays paused until
  its own interception is on. A response from an enrolled site is read within the
  verifier's byte limit and its deadlines (below) and replaced by what the engine decides.
- **First navigation.** The rule blocks it; the extension attaches to the tab and loads
  the address again, now under interception. The same for any address the rule blocks:
  one that is not of an enrolled origin (a subdomain, another port) then loads unread,
  instead of staying blocked. A form posted to an enrolled site from a tab
  that is not attached yet is loaded again as a plain page: what was posted is lost.
- **Preloading.** A page's speculation rules make Chromium prefetch another page in the
  background, outside any debugger session. A navigation to that page then uses the
  prefetched bytes without asking the network again, so the extension would never read
  them. Two things stop that. The `Speculation-Rules` header is taken off everything an
  enrolled site sends; its pages cannot carry rules inline, because the verifier's policy
  refuses them. And once a tab's page becomes another site's, the tab is let through only
  to that page's own origin (if the rule matches it) or nowhere. That is decided on the
  page's response, before any of it reaches the tab. A prefetch of an enrolled site asked
  for there is then blocked, and following the link loads the page through the extension.
  Going back to the site loads it again under interception. Chromium does not prerender
  while a debugger is attached (it reports `PrerenderingDisabledByDevTools`); Chrome for
  Testing 156 then prefetches instead. Tested in Chromium 144 and Chrome for Testing 156:
  the site's own header naming a changed page of the site, and another site's page in an
  attached tab with inline rules naming one. Each changed page is refused and never runs;
  before v0.20 both ran. `Link: rel=prefetch` and `rel=prerender` headers, inline rules in
  a checked page, and a tab never attached were already safe. Firefox does not act on
  speculation rules (tested: the same pages are refused there).
- **The browser's own preloading** is turned off. As its worker starts, before reading the
  sites, the extension turns off Chromium's network prediction setting
  (`chrome.privacy.network.networkPredictionEnabled`, for which it asks the `privacy`
  permission) and keeps it off while it is installed. This is for all browsing in that
  profile, not only enrolled sites. Tested in Chromium 144 and Chrome for Testing 156: the
  setting reads as off and held by this extension, and another site's speculation rules,
  in a tab the extension never attached, prefetch nothing (with the setting on, they
  prefetched). Whether the setting also stops what the address bar, bookmarks and the
  new-tab page would preload is not tested. If another extension holds the setting, this
  one cannot turn it off, and its settings page says so.
- **Going back or forward.** Chromium can show a page again from its back/forward cache
  without a request, so no response is read; in the tests it did so even for a page sent
  with `Cache-Control: no-store`. When a page of an enrolled site comes back that way and
  the extension did not read it for that navigation, the tab is reloaded once, under
  interception (`restored_reloaded` in the evidence). Firefox does not keep a page sent
  with `no-store` in its back/forward cache, so it sends an enrolled site's pages on with
  that header, and going back loads them again through the response filter. In both,
  going back or forward on an enrolled site loads the page again rather than at once.
  Tested in the three browsers: a verified page, then a refused one, then back: the first
  page is asked for again, checked, and the popup says it is verified.
- **Restart.** When its service worker starts (browser start, install or update, a crash),
  it removes the allow rule and gives it back only to tabs it is attached to with
  interception on. An attachment made before a crash outlives the worker and still pauses
  every response, so it is kept, not detached: detaching would let a response paused at
  that moment through unread. Every tab showing an enrolled site is then reloaded. Until
  then the new worker does not know what the page was checked against, so it refuses the
  page's files, whatever their bytes; a page that loads one in that moment shows as
  blocked until it is loaded again. The restart's own reload of the tab does not take that
  notice away: a notice already shown is shown again by it, and one still waiting is kept
  until a load given it is the tab's page, for 30 seconds from the refusal at most (before v0.21 it could be lost, though the file
  was still refused: in 3 of 24 rounds of a probe, against none of 119 now;
  `SECURITY_REVIEW.md`, S5). A notice waiting for its reload, or shown less than 30
  seconds before, is also kept in the browser's session storage (only the extension can
  read it; the browser empties it when it closes), so a worker that starts again after a
  crash, or after Chromium stopped it, shows it with its own reload; before v0.21.1 it went
  with the worker that stopped (`SECURITY_REVIEW.md`, U1). An update, reload or disabling
  of the extension empties that storage too, so a notice waiting then is still lost (the
  file is still refused). Tested by stopping the worker while a checked page is
  open and having the page load a tampered script at once: the script is read and refused
  and never runs, and the attachment is kept. And by stopping it with a notice waiting
  (the test build holds its reload back) or just shown, the tampered bytes sent once: the
  next worker's reload shows the notice. An update is not tested: an extension loaded
  with `--load-extension` does not come back from `chrome.runtime.reload()` in headless
  Chrome for Testing.

## If the extension cannot read its saved sites

The enrolled sites, their keys and what each browser saw before are kept in the
extension's storage. If reading them fails at start (a few tries, then every 30 seconds,
or when the settings page asks), the extension does not know which sites to check, so it
judges nothing and saves nothing: a save would write a list without the sites it could
not read. Enrolling or forgetting a site is refused, and the toolbar button, the popup and
the settings page say what happened. Each browser fails closed in its own way:

- **Chromium** keeps the block rule as the browser kept it. It still names the sites
  enrolled before, so they stay blocked in every tab (the allow rule is not given back and
  no tab is attached). Other sites load as usual. A response already paused in a tab the
  extension was attached to before it stopped (a crash) is refused if the kept rule names
  its host: the extension cannot tell which of those sites it is, so it judges none.
  Tested: a page open when the extension stops asks for a tampered script, which waits,
  paused, for the restart; it is refused and never runs (before v0.20 it ran). Not
  covered: a service worker the site registered before it was enrolled, if removing it has
  never worked (below), could answer for the site meanwhile; the rule does not see what a
  worker serves.
- **Firefox** keeps no other record of which sites were enrolled, so it holds **every**
  http(s) page behind a notice and refuses code, until the sites can be read. Tabs already
  open are reloaded into that state, as an enrolled site's tabs are at a normal start. To
  browse without it meanwhile, turn the extension off: the enrolled sites are then not
  checked at all.

If what is stored was read but is damaged (not a list of sites, or a site whose origin is
not written as an enrolment writes it, or whose keys are not text), trying again does not
help. The settings page then offers to set it aside, after asking the person to confirm.
The damaged data is kept in the extension's storage under a key of its own
(`sites-set-aside-<time>`), and the extension starts with no sites saved. Every site must
then be enrolled again, and in Chromium the block rule changes only once that is done.
What the browser saw of each site's log goes with the data: the first visit to each site
starts afresh, as a first visit does, and would not notice an older log shown to it then. The
offer is never made after a failed *read*, whose data may be whole, and the popup cannot ask
for it. Tested in both browsers: damaged data written on purpose, a restart, the offer
refused from the popup, then accepted from the settings page.

Once the sites are read, the extension starts as it would have: the tabs held back and
the enrolled sites' tabs are loaded again. Both browsers are tested with a failure
injected on a restart, after a real enrolment (a test build's switch; `npm run
test:browser`, `test:browser:chromium`).

## Slow responses

Both versions read a page or a file whole before passing any of it on. A response that
stops or trickles is given up: a page gets a notice saying it could not be read whole
(`too_slow`), and a file is withheld.

- **Stops:** in Firefox, no new bytes for 30 seconds. In Chromium, less than 64 KiB
  within 30 seconds (about 17 kbit/s): Chromium answers a read of the body only once it
  has the size asked for or the end, so the extension asks for 64 KiB at a time and can
  only see whole reads arrive.
- **Trickles:** not complete within 5 minutes, in both. That still lets a 16 MiB page or a
  64 MiB file arrive at under 0.5 Mbit/s or 1.8 Mbit/s.

This is about failing clearly rather than waiting for ever, not about integrity: a server
can always stall its own page, and nothing is passed on unread either way. Tested in both
browsers with shorter test deadlines (4 and 10 seconds), Chromium reading 64 KiB at a time
as released: a 512 KiB file that stops half-way and a page that stops (given up as
stopped), the same file trickling in (given up as not complete in time), and, as the
control, the same file slow but within both, which still runs.

**Many at once.** Each response is read within its own byte limit, and the bytes received
for every response being read, in every tab, are limited together: 256 MiB, at least the
largest single limit, each response counted once. Checking a response and passing it on
copies it (the joined bytes, and what is passed on; in Chromium an encoded copy sent back
to the browser), and those copies are not counted, so the memory used can reach a few
times the limit. A response that would take the total past it is not read whole. A page gets a notice saying so (`too_much_at_once`, not
tampering), a file is withheld. Tested in both browsers with a test build's limit of
768 KiB: of two 512 KiB files loaded at once, at least one is withheld for this reason;
then one alone runs.

## What it costs, and what is not covered

- **The debugging bar.** While attached, Chromium shows "started debugging this
  browser" (not in headless mode, where the tests run). Cancelling it detaches: the site
  is then blocked in that tab until a navigation attaches again, which shows the bar again.
  The tab's allow rule goes with the next rule update, so for the moment the browser takes
  to drop it, a navigation in that tab is not blocked; an update that fails is tried again
  until it works.
- **The `debugger` permission** is a strong one: an install warning, and review by the
  Chrome Web Store. The extension has not been submitted.
- **Installing it.** Branded Chrome ignores `--load-extension` since version 137, so the
  tests use Chromium and Chrome for Testing. In Chrome itself it can be loaded unpacked
  in developer mode.
- **Speed.** In attached tabs the browser's cache is off and site service workers are not
  used (if Chromium refuses either, the tab is not let through), and every response is paused, other sites' included (those are passed on at
  once).
- **Firefox empties its whole cache after a refusal.** When a file of an enrolled site is
  refused, the site's cached copies are dropped before the page is reloaded (see below).
  Firefox cannot drop one site's, so it empties the HTTP cache of every site; Chromium
  drops only that site's.
- **Tabs only.** An enrolled site embedded as a frame in another site's page is blocked
  there, not checked.
- **Its neighbours.** A tab showing a subdomain of an enrolled host, or the host on
  another port or scheme, is attached too, with the debugging bar, though nothing there
  is checked. A request to them from a tab that is not attached (another site's page
  embedding them) stays blocked.
- **Shared workers** are checked: a tampered shared-worker script is refused (tested).
  **Service workers** of an enrolled site never start: their script request belongs to no
  tab, so the rule blocks it (tested, with another site's worker registering as a control).
- **Service workers that cannot be removed.** Enrolling a site, and each start of the
  extension, removes the site's service workers (Firefox's response filter cannot read a
  page a worker serves). If that fails, each of the site's pages that reaches the
  extension is refused with a notice saying why, and removing the workers is tried again
  on each, until it works. In Chromium that is every page of the site (attached tabs do not
  use service workers). In Firefox a page a worker serves from its own cache never reaches
  the response filter, so Firefox also tries again as a page or frame of the site is
  requested, and stops the request if the workers are still there; whether that stops a
  request a worker would answer is not tested. Unit-tested, not in a browser (the
  browsers' removal cannot be made to fail on demand).
- **Before the workers are removed.** At each start, every enrolled site's workers count as
  not known to be gone until removing them has worked, and a site being enrolled counts so
  from the moment it is added. In Firefox a page or frame of such a site that is requested
  meanwhile waits for the removal before it goes on, so a worker cannot answer it. Tested
  in Firefox: a worker the site registered while the extension was not installed, and a
  start whose removal a test build holds back 8 seconds; a page opened at once is read and
  checked, and the worker answers nothing. The enrolment's moment is unit-tested.
  (Chromium's attached tabs do not use service workers.)
- **An enrolment Chromium cannot block.** A new site is added to the block rule before its
  enrolment is saved, so there is no moment when it is saved and not blocked. If the rule
  cannot be updated, nothing is saved and the settings page says so: a site enrolled but
  not blocked would load unread wherever the debugger is not attached. If the save fails
  after the rule was updated, the site is taken off the rule again. Unit-tested, not in a
  browser.
- **Preloading and the back/forward cache cost something.** The browser's own preloading
  is off for all browsing in Chromium (above), which takes one more permission
  (`privacy`), and going back or forward on an enrolled
  site loads the page again, in both browsers. Another site's page restored from the
  back/forward cache in a tab that was let through is narrowed once the navigation
  commits, not on a response; not tested.
- **Not tested:** the debugging bar and its cancel button; an attach that fails (the tab stays
  blocked); an update of the extension; tabs restored after a browser restart; Local
  Network Access on public sites (the tests turn the check off, because their sites are
  on loopback).

## A difference worth knowing

A plain `fetch()` of a script's address is passive, so neither version reads it. If the
server answers it with tampered bytes and a long cache lifetime, the script element that
follows could come from the cache. Neither browser runs those bytes: Firefox's response
filter also sees cache hits and refuses the copy; Chromium has the cache off in attached
tabs and fetches the script again. After refusing a file, both clear the cache before
reloading, so a copy the server no longer sends cannot keep the site blocked (it did,
before v0.18: the red team's R8).
