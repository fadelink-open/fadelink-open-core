/** The options page: the sites this browser checks, and adding one. */
import { TRUSTED_LOG_KEYS, TRUSTED_WITNESS_KEYS } from '../../../packages/core/src/waict/trusted';

declare const browser: any;
const el = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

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
  const lines = (id: string) =>
    el<HTMLTextAreaElement>(id)
      .value.split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
  const logKeys = lines('logKeys').length ? lines('logKeys') : [...TRUSTED_LOG_KEYS];
  const witnessKeys = lines('witnessKeys').length ? lines('witnessKeys') : [...TRUSTED_WITNESS_KEYS];
  try {
    const logPath = el<HTMLInputElement>('logPath').value.trim();
    await browser.runtime.sendMessage({ type: 'enrol', profile: { origin: el<HTMLInputElement>('origin').value.trim(), logKeys, witnessKeys, ...(logPath ? { logPath } : {}) } });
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

void render();
