/** The toolbar popup: what Verify decided about this tab. */
declare const browser: any;

const el = (id: string) => document.getElementById(id)!;

void (async () => {
  const [tab] = (await browser.tabs.query({ active: true, currentWindow: true })) as { id: number }[];
  const r = await browser.runtime.sendMessage({ type: 'status', tabId: tab?.id ?? -1 });
  const t = r?.tab;
  if (!t) {
    el('state').textContent = 'Not a site FadeLink Verify checks.';
    el('state').className = 'none';
    return;
  }
  if (t.status === 'verified') {
    el('state').textContent = 'Verified — this is a release the public log vouches for.';
    el('state').className = 'ok';
    el('detail').textContent = `Release ${t.release} (commit ${String(t.commit).slice(0, 12)}), log size ${t.logSize}, witnessed by ${t.witnesses.join(', ')}.`;
  } else if (t.status === 'tampered' && t.reason === 'withdrawn') {
    // A verified withdrawal: the site publicly stopped offering releases. The verifier never
    // stops checking by itself; the person decides, here.
    el('state').textContent = 'This site has publicly withdrawn from verification.';
    el('state').className = 'none';
    el('detail').textContent = `${t.detail} Its pages are blocked until you choose to stop checking it.`;
    const stop = el('stop') as HTMLButtonElement;
    stop.hidden = false;
    stop.onclick = async () => {
      await browser.runtime.sendMessage({ type: 'forget', origin: t.origin });
      el('state').textContent = `No longer checking ${t.origin}.`;
      el('detail').textContent = 'You can add it again from the settings page.';
      stop.hidden = true;
      if (tab) browser.tabs.reload(tab.id).catch(() => {});
    };
  } else if (t.status === 'tampered') {
    el('state').textContent = 'Blocked — this site sent code that is not a logged release.';
    el('state').className = 'bad';
    el('detail').textContent = `${t.reason}: ${t.detail}${t.blocked.length ? ` (${t.blocked.length} file(s) withheld)` : ''}`;
  } else {
    el('state').textContent = 'Checking…';
    el('state').className = 'none';
  }
})();
