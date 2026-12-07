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
  } else if (t.status === 'tampered') {
    el('state').textContent = 'Blocked — this site sent code that is not a logged release.';
    el('state').className = 'bad';
    el('detail').textContent = `${t.reason}: ${t.detail}${t.blocked.length ? ` (${t.blocked.length} file(s) withheld)` : ''}`;
  } else {
    el('state').textContent = 'Checking…';
    el('state').className = 'none';
  }
})();
