/** The options page: the sites this browser checks, and adding one. */
import { TRUSTED_LOG_KEYS, TRUSTED_WITNESS_KEYS } from '../../../packages/core/src/waict/trusted';
import { profileFromForm } from './enrolForm';

declare const browser: any;
const el = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

/** The sites could not be read from storage: say so first, with a way to try again. */
async function renderHealth(): Promise<void> {
  const h = (await browser.runtime.sendMessage({ type: 'health' })) as { ok: boolean; error?: string; since?: string; damaged?: boolean };
  el('health').hidden = h.ok;
  el('damaged').hidden = h.ok || !h.damaged;
  if (!h.ok)
    el('healthText').textContent = `FadeLink Verify could not read its saved sites (${h.error}), so it cannot tell which sites to check, and holds pages back until it can. It tries again every 30 seconds. Nothing can be added or removed until then.`;
}

el('setAside').onclick = async () => {
  if (!confirm("Set the damaged saved sites aside? They are kept under a key of their own, and every site you added must be added again. What this browser saw of each site's log goes with them: the first visit to each starts afresh, and would not notice an older log shown to it then.")) return;
  try {
    const r = (await browser.runtime.sendMessage({ type: 'setAside', confirmed: true })) as { ok: boolean; key: string };
    el('msg').textContent = r.ok ? `Set aside (kept as "${r.key}"). Add your sites again.` : `Set aside (kept as "${r.key}"), but the sites still cannot be read.`;
  } catch (err) {
    el('msg').textContent = `Not set aside: ${(err as Error).message}`;
  }
  await renderHealth();
  await render();
};

el('retry').onclick = async () => {
  await browser.runtime.sendMessage({ type: 'retry' });
  await renderHealth();
  await render();
};

async function render(): Promise<void> {
  const list = (await browser.runtime.sendMessage({ type: 'sites' })) as { origin: string; logKeys: string[]; witnessKeys: string[]; minWitnesses?: number; logSize: number | null }[];
  const ul = el<HTMLUListElement>('sites');
  ul.replaceChildren(
    ...list.map((s) => {
      const li = document.createElement('li');
      li.textContent = `${s.origin} — log ${s.logKeys.map((k) => k.split('+')[0]).join(', ')}, ${s.witnessKeys.length} witness(es), last log size ${s.logSize ?? 'none yet'} `;
      // SPEC §10: one witness that colludes with the log can show this browser a split view unseen.
      if ((s.minWitnesses ?? 1) < 2) {
        const warn = document.createElement('strong');
        warn.textContent = 'Needs only one witness: a log and that witness together could show you a different log than everyone else. Ask the site to run at least two independent witnesses. ';
        li.append(warn);
      }
      const b = document.createElement('button');
      b.textContent = 'Forget';
      b.onclick = async () => {
        await browser.runtime.sendMessage({ type: 'forget', origin: s.origin });
        await render();
      };
      li.append(b);
      return li;
    }),
  );
}

el<HTMLFormElement>('add').onsubmit = async (e) => {
  e.preventDefault();
  const value = (id: string) => el<HTMLInputElement | HTMLTextAreaElement>(id).value;
  try {
    const profile = profileFromForm(
      { origin: value('origin'), logKeys: value('logKeys'), witnessKeys: value('witnessKeys'), logPath: value('logPath'), minWitnesses: value('minWitnesses') },
      { logKeys: TRUSTED_LOG_KEYS, witnessKeys: TRUSTED_WITNESS_KEYS },
    );
    await browser.runtime.sendMessage({ type: 'enrol', profile });
    el('msg').textContent = 'Added. Reload the site’s tabs.';
  } catch (err) {
    el('msg').textContent = `Not added: ${(err as Error).message}`;
  }
  await render();
};

el('export').onclick = async () => {
  const log = await browser.runtime.sendMessage({ type: 'evidence' });
  el('evidence').textContent = JSON.stringify(log, null, 2);
};

/**
 * Chromium: the browser's page preloading could not be turned off (another extension holds
 * the setting). Firefox answers nothing here: it does not preload pages past this check.
 */
async function renderPreloading(): Promise<void> {
  const p = (await browser.runtime.sendMessage({ type: 'preloading' }).catch(() => null)) as { off: boolean; control: string } | null;
  el('preloading').hidden = !p || p.off;
  if (p && !p.off)
    el('preloading').textContent = `FadeLink Verify could not turn off the browser's page preloading (${p.control}): another extension may control it. A page the browser preloads is not read by this verifier. Turn preloading off in the browser's settings, or remove the other extension.`;
}

void renderHealth();
void renderPreloading();
void render();
