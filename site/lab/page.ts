/**
 * The Tamper Lab page. Reads the evidence the build embedded, and for each attack (or
 * the visitor's own edit) runs `judge()` — the real verifier — and draws where it stopped.
 * Everything here is display; every decision is `judge()`'s.
 */
import { STATIONS, judge, type LabResult, type StationId } from './judge';
import type { LabData, LabScenario, Served } from './scenarios';

{
  const data = JSON.parse(document.getElementById('lab-data')!.textContent!) as LabData;
  const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
  const byId = new Map(data.scenarios.map((s) => [s.id, s]));
  const honest = byId.get('honest')!;
  const remembered = byId.get('rollback')!.last; // the 7-entry log the visitor saw "yesterday"
  let current: LabScenario = honest;

  const when = new Date(data.generated * 1000);
  $('prov').append(` Built ${when.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}.`);

  // Attack list, grouped.
  const groups = [...new Set(data.scenarios.map((s) => s.group))];
  const nav = $('attacks');
  for (const g of groups) {
    const box = document.createElement('div');
    box.className = 'group';
    const h = document.createElement('h3');
    h.textContent = g;
    const ul = document.createElement('ul');
    for (const s of data.scenarios.filter((x) => x.group === g)) {
      const li = document.createElement('li');
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'atk';
      b.id = `atk-${s.id}`;
      b.setAttribute('aria-pressed', 'false');
      const t = document.createElement('span');
      t.textContent = s.title;
      const tag = document.createElement('span');
      tag.className = 'tag';
      tag.textContent = s.expect === 'runs' ? 'runs' : s.expect === 'withdrawn' ? 'withdrawn' : 'refused';
      b.append(t, tag);
      b.addEventListener('click', () => {
        history.replaceState(null, '', `#${s.id}`);
        show(s);
      });
      li.append(b);
      ul.append(li);
    }
    box.append(h, ul);
    nav.append(box);
  }

  // The route: six seals and the end.
  const route = $('route');
  const stops = [...STATIONS.map((s) => ({ id: s.id as string, label: s.label })), { id: 'runs', label: 'The page runs' }];
  route.innerHTML = stops
    .map((s, i) => `<div class="st${s.id === 'runs' ? ' end' : ''}" id="st-${s.id}" style="--i:${i}"><div class="seal" aria-hidden="true"></div><div class="lbl"></div></div>`)
    .join('');
  stops.forEach((s) => {
    route.querySelector(`#st-${s.id} .lbl`)!.textContent = s.label;
  });
  const page = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  page.setAttribute('viewBox', '0 0 22 28');
  page.setAttribute('class', 'page');
  page.setAttribute('aria-hidden', 'true');
  page.innerHTML = '<path d="M2 1h12l6 6v20H2z" fill="var(--bg)" stroke="var(--ink)" stroke-width="2"/><path d="M14 1v6h6" fill="none" stroke="var(--ink)" stroke-width="2"/><path d="M6 13h10M6 17h10M6 21h7" stroke="var(--ink)" stroke-width="2"/>';

  const age = (s: number) => (s < 3600 ? `${Math.round(s / 60)} min` : s < 2 * 86400 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 86400)} days`);

  function draw(r: LabResult, story: string, lesson: string): void {
    const stopAt = r.station ?? 'runs';
    const idx = stops.findIndex((s) => s.id === stopAt);
    stops.forEach((s, i) => {
      const el = $(`st-${s.id}`);
      el.className = `st${s.id === 'runs' ? ' end' : ''}${i < idx ? ' pass' : i === idx ? (r.station ? ' fail' : ' pass') : ' skip'}`;
      el.querySelector('.seal')!.textContent = i < idx || (i === idx && !r.station) ? '✓' : i === idx ? '✕' : '';
    });
    $(`st-${stopAt}`).append(page);
    for (const li of $('legend').querySelectorAll('li')) li.classList.toggle('hit', li.id === `lg-${r.station}`);

    const runs = r.outcome === 'runs';
    $('verdict').className = `verdict ${runs ? 'runs' : 'refused'}`;
    $('vword').textContent = runs ? 'Runs' : r.outcome === 'withdrawn' ? 'Withdrawn' : 'Refused';
    $('vcode').textContent = r.outcome;
    $('vstory').textContent = story;
    $('vdetail').textContent = `The verifier: ${r.detail}.`;
    $('vlesson').textContent = lesson;

    const facts: [string, string, 'ok' | 'bad' | ''][] = [];
    if (r.halves) {
      facts.push(['Log signature, classical half', r.halves.ed25519 ? 'Ed25519 verifies' : 'Ed25519 fails', r.halves.ed25519 ? 'ok' : 'bad']);
      facts.push(['Log signature, post-quantum half', r.halves.mlDsa65 ? 'ML-DSA-65 verifies' : 'ML-DSA-65 fails', r.halves.mlDsa65 ? 'ok' : 'bad']);
    } else {
      facts.push(['Log signature', 'No signature from the trusted hybrid key', 'bad']);
    }
    // The witness counts only when BOTH of its lines (ML-DSA-44 and Ed25519) are valid and recent.
    const fresh = new Set(r.cosignatures.filter((c) => c.ageSeconds <= data.maxCosignatureAgeSeconds).map((c) => c.alg));
    facts.push([
      'Witness cosignatures',
      r.cosignatures.length === 0 ? 'None valid for this checkpoint' : r.cosignatures.map((c) => `${c.alg}, ${age(c.ageSeconds)} old`).join('; ') + ' (both needed, limit 7 days)',
      fresh.has('ML-DSA-44') && fresh.has('Ed25519') ? 'ok' : 'bad',
    ]);
    facts.push(['Your browser remembered', currentLast ? `A ${currentLast.size}-entry log` : 'Nothing: a first visit', '']);
    nodeFacts(facts);
  }

  function nodeFacts(facts: [string, string, 'ok' | 'bad' | ''][]): void {
    const ul = $('facts');
    ul.replaceChildren(
      ...facts.map(([k, v, c]) => {
        const li = document.createElement('li');
        const b = document.createElement('b');
        b.textContent = k;
        const span = document.createElement('span');
        span.textContent = v;
        if (c) span.className = c;
        li.append(b, span);
        return li;
      }),
    );
  }

  let currentLast = honest.last;
  const edApp = $<HTMLTextAreaElement>('ed-app');
  const edManifest = $<HTMLTextAreaElement>('ed-manifest');
  const edCp = $<HTMLTextAreaElement>('ed-cp');
  const edMemory = $<HTMLSelectElement>('ed-memory');
  const edClock = $<HTMLSelectElement>('ed-clock');

  function fill(s: LabScenario): void {
    edApp.value = s.served.appJs;
    edManifest.value = JSON.stringify(JSON.parse(s.served.manifest), null, 1);
    edCp.value = s.served.checkpoint;
    edMemory.value = s.last ? 'seen' : 'none';
    edClock.value = String(s.clockOffset === 0 ? 0 : 691200);
  }

  function show(s: LabScenario): void {
    current = s;
    for (const b of nav.querySelectorAll('.atk')) b.setAttribute('aria-pressed', String(b.id === `atk-${s.id}`));
    currentLast = s.last;
    draw(judge(data, s.served, s.last, data.generated + s.clockOffset), s.story, s.lesson);
    fill(s);
  }

  /** The manifest box holds pretty JSON for reading; the bytes judged are its compact form when it parses, else exactly what was typed. */
  function manifestBytes(text: string): string {
    try {
      return JSON.stringify(JSON.parse(text));
    } catch {
      return text;
    }
  }

  $('run').addEventListener('click', () => {
    const served: Served = { ...current.served, appJs: edApp.value, manifest: manifestBytes(edManifest.value), checkpoint: edCp.value };
    currentLast = edMemory.value === 'seen' ? remembered : null;
    let r: LabResult;
    try {
      r = judge(data, served, currentLast, data.generated + Number(edClock.value));
    } catch (e) {
      r = { outcome: 'bad_checkpoint', station: 'signature', detail: String((e as Error).message ?? e), halves: null, cosignatures: [], release: null, logSize: null };
    }
    const changed = served.appJs !== current.served.appJs || served.manifest !== current.served.manifest || served.checkpoint !== current.served.checkpoint;
    draw(
      r,
      changed ? 'Your edit of what the server sends.' : current.story,
      r.outcome === 'runs' ? 'It passed every check. If you changed something and it still runs, you found something: please report it.' : 'Refused, by the same code the extension runs.',
    );
    if (window.matchMedia('(max-width: 900px)').matches) $('verdict').scrollIntoView({ behavior: 'smooth', block: 'center' });
  });
  $('reset').addEventListener('click', () => show(current));
  $('copy').addEventListener('click', () => {
    navigator.clipboard?.writeText($('cmds').textContent ?? '').then(
      () => ($('copy').textContent = 'Copied'),
      () => ($('copy').textContent = 'Select the text to copy'),
    );
  });

  const repo = document.querySelector('meta[name="fadelink-repo"]')?.getAttribute('content');
  if (repo && /^https:\/\//.test(repo)) {
    const a = document.createElement('a');
    a.href = repo;
    a.textContent = 'Source, spec and test vectors';
    $('repo').append(a);
  }

  const fromHash = () => byId.get(location.hash.slice(1)) ?? honest;
  window.addEventListener('hashchange', () => show(fromHash()));
  show(fromHash());
}
