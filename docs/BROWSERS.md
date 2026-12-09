# Browsers

FadeLink Verify has to read every script's bytes before the page can run it, and refuse
the wrong ones. Whether a browser lets an extension do that decides where it can work.
The decisions themselves (`extensions/fadelink-verify/src/engine.ts`) are the same in
every browser; only the way the bytes are read differs.

| Browser | Can an extension enforce it? | Status |
|---|---|---|
| Firefox desktop, 128 or later | Yes. `webRequest.filterResponseData` hands an extension each response's bytes before the page gets them | Tested: Firefox 140.7.0 ESR, headless, 40 checks (`npm run test:browser`) |
| Firefox for Android | The same API exists there | Not tested |
| Chromium-based desktop browsers, 125 or later: Chromium, Chrome, Edge, Brave, Opera, Vivaldi | Yes, through the debugger. `chrome.debugger` with the DevTools `Fetch` domain pauses each response, and a `declarativeNetRequest` rule blocks the site wherever the debugger is not attached | Tested: Chromium 144.0.7559.96 and Chrome for Testing 156.0.8078.4, headless, 41 checks (`npm run test:browser:chromium`). Branded Chrome, Edge and the others: not tested |
| Safari on macOS, iOS and iPadOS | No. Safari's extension APIs cannot read or replace a response body; its `declarativeNetRequest` blocks by address, not by content | Not possible as an extension |
| Other browsers on iOS and iPadOS | No, in practice. They use WebKit, with Safari's extension model (since iOS 17.4 the EU allows other engines, but we know of none that ships one with extensions that could do this) | Not possible today |
| Chrome on Android | No. It has no extensions | Not possible |

Where an extension cannot enforce, only the browser itself can: that is what WAICT is for.

## How the Chromium version works

`extensions/fadelink-verify/src/chromium.ts`, a Manifest V3 service worker:

- **Blocked first.** A persistent `declarativeNetRequest` rule blocks every request to an
  enrolled site's host, in every tab and in none. It matches the host with its
  subdomains, on any scheme or port: wider than the enrolled origins, never narrower. A
  tab is let through only while the debugger is attached to it with interception on. A
  request this cannot read is blocked, not let through.
- **Read in between.** In an attached tab every response is paused, in the tab's own
  session and in each frame's and worker's session; a frame or worker stays paused until
  its own interception is on. A response from an enrolled site is read within the
  verifier's byte limit and its deadlines (below) and replaced by what the engine decides.
- **First navigation.** The rule blocks it; the extension attaches to the tab and loads
  the address again, now under interception. The same for any address the rule blocks:
  one that is not of an enrolled origin (a subdomain, another port) then loads unread,
  instead of staying blocked. A form posted to an enrolled site from a tab
  that is not attached yet is loaded again as a plain page: what was posted is lost.
- **Restart.** When its service worker starts (browser start, install or update, a crash),
  it removes the allow rule and gives it back only to tabs it is attached to with
  interception on. An attachment made before a crash outlives the worker and still pauses
  every response, so it is kept, not detached: detaching would let a response paused at
  that moment through unread. Every tab showing an enrolled site is then reloaded. Until
  then the new worker does not know what the page was checked against, so it refuses the
  page's files, whatever their bytes; a page that loads one in that moment shows as
  blocked until it is loaded again. If that refusal and the restart's own reload of the
  tab overlap, the notice can be lost: the file is still refused and never runs, but the
  reloaded page does not say so (`SECURITY_REVIEW.md`, "Third outside review"). Tested by stopping the worker while a checked page is
  open and having the page load a tampered script at once: the script is read and refused
  and never runs, and the attachment is kept. An update is not tested: an extension loaded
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
  no tab is attached). Other sites load as usual.
- **Firefox** keeps no other record of which sites were enrolled, so it holds **every**
  http(s) page behind a notice and refuses code, until the sites can be read. Tabs already
  open are reloaded into that state, as an enrolled site's tabs are at a normal start. To
  browse without it meanwhile, turn the extension off: the enrolled sites are then not
  checked at all.

If what is stored is damaged rather than unreadable, trying again does not help. The person
can then turn the extension off (its sites are not checked at all) or remove it, which
deletes the saved sites; they have to be enrolled again.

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

## What it costs, and what is not covered

- **The debugging bar.** While attached, Chromium shows "started debugging this
  browser" (not in headless mode, where the tests run). Cancelling it detaches: the site
  is then blocked in that tab until a navigation attaches again, which shows the bar again.
- **The `debugger` permission** is a strong one: an install warning, and review by the
  Chrome Web Store. The extension has not been submitted.
- **Installing it.** Branded Chrome ignores `--load-extension` since version 137, so the
  tests use Chromium and Chrome for Testing. In Chrome itself it can be loaded unpacked
  in developer mode.
- **Speed.** In attached tabs the browser's cache is off and site service workers are not
  used, and every response is paused, other sites' included (those are passed on at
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
- **Not tested:** prerendering (requests from a context with no tab are blocked by the
  rule); the debugging bar and its cancel button; an attach that fails (the tab stays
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
