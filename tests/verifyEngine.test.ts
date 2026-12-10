/**
 * The FadeLink Verify engine (extensions/fadelink-verify/src/engine.ts) with a fake browser:
 * what it does when the enrolled sites cannot be read, what the popup is told about a tab,
 * what a block does to a tab showing another site, a response too slow to read, and the
 * settings form's enrolment. The browsers themselves: tests/browser/extension.ts.
 *
 * The engine keeps its state in its module, so each test loads a fresh copy.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { ALG_COSIGNATURE_MLDSA44, ALG_COSIGNATURE_V1, formatVerifierKey, signerFromSeed } from '@fadelink/core/waict';
import type { Platform, SiteRecord, Status } from '../extensions/fadelink-verify/src/engine';
import { DEFAULT_MIN_WITNESSES, profileFromForm } from '../extensions/fadelink-verify/src/enrolForm';

const key = (name: string, fill: number, alg?: number) => formatVerifierKey(signerFromSeed(name, new Uint8Array(32).fill(fill), alg as never));
const LOG = key('log.example', 1);
const W1 = key('w1.example', 2, ALG_COSIGNATURE_MLDSA44);
const W1_ED = key('w1.example', 3, ALG_COSIGNATURE_V1); // the same witness's Ed25519 key: one witness
const W2 = key('w2.example', 4, ALG_COSIGNATURE_MLDSA44);
const A = 'https://a.example';
const B = 'https://b.example';
const stored: SiteRecord[] = [{ origin: A, logKeys: [LOG], witnessKeys: [W1, W2], minWitnesses: 2, state: null }];

function fake(loadSites: Platform['loadSites']) {
  const calls = { saves: [] as SiteRecord[][], badges: [] as [number, Status | null][], reloads: [] as number[], recovered: 0, setAside: 0 };
  const platform: Platform = {
    loadSites,
    saveSites: async (s) => {
      calls.saves.push(s);
    },
    setBadge: (t, s) => calls.badges.push([t, s]),
    reloadTab: (t) => calls.reloads.push(t),
    purgeWorkers: async () => {},
    clearCache: async () => {},
    recovered: () => {
      calls.recovered++;
    },
    setAsideSites: async () => {
      calls.setAside++;
      return 'sites-set-aside-test';
    },
  };
  return { platform, calls };
}
const fresh = async () => {
  vi.resetModules();
  return import('../extensions/fadelink-verify/src/engine');
};

beforeEach(() => {
  vi.useRealTimers();
});

describe('the enrolled sites cannot be read (storage)', () => {
  it('stays unhealthy, judges nothing, saves nothing, refuses to enrol or forget; a retry recovers', async () => {
    const E = await fresh();
    let broken = true;
    const { platform, calls } = fake(async () => {
      if (broken) throw new Error('IndexedDB is corrupt');
      return stored;
    });
    await E.start(platform); // settles: nothing waits for ever
    expect(E.loaded).toBe(true);
    expect(E.health.ok).toBe(false);
    expect(E.health.ok ? '' : E.health.error).toMatch(/IndexedDB is corrupt/);
    expect(E.sites.size).toBe(0);
    await expect(E.onMessage({ type: 'enrol', profile: { origin: B, logKeys: [LOG], witnessKeys: [W1, W2] } })).rejects.toThrow(/could not read its saved sites/);
    await expect(E.onMessage({ type: 'forget', origin: A })).rejects.toThrow(/could not read its saved sites/);
    expect(calls.saves).toEqual([]); // the list it could not read is never overwritten
    const st = (await E.onMessage({ type: 'status', tabId: 1, url: `${A}/` })) as { health: { ok: boolean }; tab: unknown };
    expect(st.health.ok).toBe(false);
    expect(st.tab).toBeNull();
    // the engine refuses on its own too, whatever an adapter does
    expect(new TextDecoder().decode(await E.onDocument({ url: `${A}/`, tabId: 1 }, null, new Uint8Array()))).toContain('storage_unavailable');
    expect(await E.onResponse({ url: `${A}/app.js`, tabId: 1, kind: 'code' }, new Uint8Array([1]))).toBeNull();
    // storage works again: a retry reads it, and the adapter's start runs once
    broken = false;
    expect(((await E.onMessage({ type: 'retry' })) as { ok: boolean }).ok).toBe(true);
    expect(E.health.ok).toBe(true);
    expect([...E.sites.keys()]).toEqual([A]);
    expect(calls.recovered).toBe(1);
    expect(((await E.onMessage({ type: 'retry' })) as { ok: boolean }).ok).toBe(true);
    expect(calls.recovered).toBe(1);
  });

  it('a stored value that is not a list of sites is a failure to read, not an empty list', async () => {
    const E = await fresh();
    await E.start(fake(async () => ({ origin: A }) as never).platform);
    expect(E.health.ok).toBe(false);
  });

  it('a stored site whose origin is not in its canonical form, or whose keys are not strings, makes the list damaged', async () => {
    const root = Buffer.alloc(32, 1).toString('base64');
    for (const bad of [
      { ...stored[0], origin: '' },
      { ...stored[0], origin: 'https://A.example/' },
      { ...stored[0], witnessKeys: [7] },
      { ...stored[0], minWitnesses: '2' },
      { ...stored[0], state: { size: '0', root } }, // would compare as 0: an anchor that anchors nothing
      { ...stored[0], state: { size: 3, root: 'AAAA' } },
      { ...stored[0], state: { size: -1, root } },
    ]) {
      const E = await fresh();
      await E.start(fake(async () => [bad] as never).platform);
      expect(E.health).toMatchObject({ ok: false, damaged: true });
    }
    // a log state as written (a legacy anchor, or a view, whose other fields are checked where it is used)
    for (const good of [{ size: 3, root }, { size: 0, root, origin: A, frontier: [], siteLeaves: [] }]) {
      const E = await fresh();
      await E.start(fake(async () => [{ ...stored[0], state: good }] as never).platform);
      expect(E.health.ok).toBe(true);
    }
  });

  const OPTIONS = 'moz-extension://3c1e0f6a-0000-4000-8000-000000000000/options.html';
  it('damaged sites (read, not a list) can be set aside from the settings page, confirmed: kept under a key, and the verifier starts with none', async () => {
    const E = await fresh();
    let value: unknown = 'not a list of sites';
    const { platform, calls } = fake(async () => value as never);
    platform.setAsideSites = async () => {
      calls.setAside++;
      value = undefined; // moved to its own key
      return 'sites-set-aside-test';
    };
    await E.start(platform);
    expect(E.health).toMatchObject({ ok: false, damaged: true });
    // not without the confirmation, and not from another page (the popup)
    await expect(E.onMessage({ type: 'setAside' }, undefined, OPTIONS)).rejects.toThrow(/settings page, after confirming/);
    await expect(E.onMessage({ type: 'setAside', confirmed: true }, undefined, OPTIONS.replace('options', 'popup'))).rejects.toThrow(/settings page/);
    expect(calls.setAside).toBe(0);
    const r = (await E.onMessage({ type: 'setAside', confirmed: true }, undefined, OPTIONS)) as { ok: boolean; key: string };
    expect(r).toMatchObject({ ok: true, key: 'sites-set-aside-test' });
    expect(calls.setAside).toBe(1);
    expect(E.health.ok).toBe(true);
    expect(E.sites.size).toBe(0);
    expect(calls.recovered).toBe(1);
  });

  it('sites that could not be READ are never set aside (they may be whole): only trying again', async () => {
    const E = await fresh();
    const { platform, calls } = fake(async () => {
      throw new Error('IndexedDB is corrupt');
    });
    await E.start(platform);
    expect(E.health).toMatchObject({ ok: false, damaged: false });
    await expect(E.onMessage({ type: 'setAside', confirmed: true }, undefined, OPTIONS)).rejects.toThrow(/could not be read, so try again/);
    expect(calls.setAside).toBe(0);
  });

  it('a read that fails once and works the next time is not a failure', async () => {
    const E = await fresh();
    let n = 0;
    await E.start(
      fake(async () => {
        if (n++ === 0) throw new Error('busy');
        return stored;
      }).platform,
    );
    expect(E.health.ok).toBe(true);
    expect(E.sites.has(A)).toBe(true);
  });
});

describe('what the popup is told about a tab', () => {
  const ready = async () => {
    const E = await fresh();
    const f = fake(async () => stored);
    await E.start(f.platform);
    return { E, ...f };
  };
  const status = async (E: Awaited<ReturnType<typeof fresh>>, url: string) =>
    ((await E.onMessage({ type: 'status', tabId: 7, url })) as { tab: { origin: string } | null }).tab;

  it('only a status for the origin the tab shows now, and only while that site is enrolled', async () => {
    const { E, calls } = await ready();
    E.navigated(7, `${A}/`);
    E.block(7, A, 'no_manifest_match', 'the page is not the release'); // a status for A
    expect((await status(E, `${A}/x`))?.origin).toBe(A);
    expect(await status(E, `${B}/`)).toBeNull(); // asked with another address: none
    // navigating away clears it, and the badge
    E.navigated(7, `${B}/`);
    expect(await status(E, `${A}/`)).toBeNull();
    expect(calls.badges.at(-1)).toEqual([7, null]);
  });

  it('a navigation that starts clears the status, within the origin too; the address changing as it commits does not', async () => {
    const { E } = await ready();
    E.navigated(7, `${A}/`);
    E.block(7, A, 'no_manifest_match', 'x');
    E.navigated(7, `${A}/`, false); // the same navigation, committing
    expect((await status(E, `${A}/`))?.origin).toBe(A);
    E.navigated(7, `${A}/other`); // a new one, same origin
    expect(await status(E, `${A}/other`)).toBeNull();
  });

  it('a page check that finishes after a newer navigation started says nothing about the tab', async () => {
    const { E, platform, calls } = await ready();
    // a site whose workers could not be removed: the next check waits on removing them
    platform.purgeWorkers = async () => {
      throw new Error('busy');
    };
    expect(await E.purgeWorkers(A)).toBe(false);
    let release!: () => void;
    platform.purgeWorkers = () => new Promise<void>((r) => (release = r));
    E.navigated(7, `${A}/`);
    const check = E.onDocument({ url: `${A}/`, tabId: 7 }, null, new Uint8Array());
    await new Promise((r) => setTimeout(r, 0));
    E.navigated(7, `${A}/next`); // the person moved on
    release();
    expect(new TextDecoder().decode(await check)).toContain('no_policy'); // its own page still gets the notice
    expect(await status(E, `${A}/next`)).toBeNull(); // but the tab is not said to be tampered
    expect(calls.badges.at(-1)).toEqual([7, null]);
  });

  it('a response first seen before a newer navigation started (its body still being read) says nothing about the tab, whatever the outcome', async () => {
    const { E, calls } = await ready();
    E.navigated(7, `${A}/`);
    const seq = E.navOf(7); // the adapter takes it as the response arrives
    E.navigated(7, `${A}/next`); // the person moves on while the body is read
    const req = { url: `${A}/`, tabId: 7, kind: 'document' as const, seq };
    expect(new TextDecoder().decode(await E.onDocument(req, null, new Uint8Array()))).toContain('no_policy');
    expect(new TextDecoder().decode(E.onTooSlow(req, 'idle')!)).toContain('too_slow');
    expect(new TextDecoder().decode(E.onTooLarge(req, 10)!)).toContain('too_large');
    // a file the page left behind asked for: still withheld, but the tab is not told, nor reloaded
    expect(E.onTooLarge({ url: `${A}/app.js`, tabId: 7, kind: 'code', seq }, 10)).toBeNull();
    expect(E.onTooSlow({ url: `${A}/app.js`, tabId: 7, kind: 'code', seq }, 'total')).toBeNull();
    await new Promise((r) => setTimeout(r, 10));
    expect(calls.reloads).toEqual([]);
    expect(await status(E, `${A}/next`)).toBeNull();
    expect(calls.badges.filter(([t, b]) => t === 7 && b !== null && b !== 'checking')).toEqual([]);
    // the same file asked for by the page the tab shows now is told, as before
    E.onTooLarge({ url: `${A}/app.js`, tabId: 7, kind: 'code', seq: E.navOf(7) }, 10);
    expect((await status(E, `${A}/next`))?.origin).toBe(A);
  });

  it('forgetting a site clears what was said about its tabs', async () => {
    const { E, calls } = await ready();
    E.navigated(7, `${A}/`);
    E.block(7, A, 'no_manifest_match', 'x');
    await E.onMessage({ type: 'forget', origin: A });
    expect(await status(E, `${A}/`)).toBeNull();
    expect(calls.badges.at(-1)).toEqual([7, null]);
  });
});

describe('service workers that could not be removed', () => {
  it("the site's pages are refused (workers_remain), and removing them is tried again on each, until it works", async () => {
    const E = await fresh();
    const { platform } = fake(async () => stored);
    let fail = true;
    platform.purgeWorkers = async () => {
      if (fail) throw new Error('browsingData refused');
    };
    await E.start(platform);
    await E.purgeAll();
    expect(new TextDecoder().decode(await E.onDocument({ url: `${A}/`, tabId: 1 }, 'x', new Uint8Array()))).toContain('data-fadelink-verify-blocked="workers_remain"');
    fail = false;
    // removed now: the page is judged as any other (here: no policy header)
    expect(new TextDecoder().decode(await E.onDocument({ url: `${A}/`, tabId: 1 }, null, new Uint8Array()))).toContain('data-fadelink-verify-blocked="no_policy"');
  });
});

describe('enrolling when the browser cannot be set up for the site', () => {
  it('is undone: a site enrolled but not blocked (Chromium) would load unread', async () => {
    const E = await fresh();
    const { platform, calls } = fake(async () => stored);
    await E.start(platform);
    const failing = async () => {
      throw new Error('rule update failed');
    };
    await expect(E.onMessage({ type: 'enrol', profile: { origin: B, logKeys: [LOG], witnessKeys: [W1, W2] } }, failing)).rejects.toThrow(/could not be set to check https:\/\/b\.example .*not added/);
    expect(E.sites.has(B)).toBe(false);
    expect(calls.saves.at(-1)?.map((x) => x.origin)).toEqual([A]);
    // a site enrolled before keeps its record when its re-enrolment is undone, with the log
    // state as a page checked meanwhile left it (never wound back)
    const moved = { size: 9, root: 'r' };
    const failingAfterACheck = async (event: string) => {
      if (event === 'enrolled') E.sites.get(A)!.state = moved as never; // a page checked meanwhile
      throw new Error('rule update failed');
    };
    await expect(E.onMessage({ type: 'enrol', profile: { origin: A, logKeys: [LOG], witnessKeys: [W1] } }, failingAfterACheck)).rejects.toThrow(/not added/);
    expect(E.sites.get(A)?.witnessKeys).toEqual([W1, W2]);
    expect(E.sites.get(A)?.minWitnesses).toBe(2);
    expect(E.sites.get(A)?.state).toEqual(moved);
    expect(calls.saves.at(-1)?.find((x) => x.origin === A)?.state).toEqual(moved);
  });

  it('an enrolment that cannot be saved is not kept in memory either (so no rule is left to add)', async () => {
    const E = await fresh();
    const { platform } = fake(async () => stored);
    await E.start(platform);
    platform.saveSites = async () => {
      throw new Error('quota');
    };
    let hooked = false;
    await expect(E.onMessage({ type: 'enrol', profile: { origin: B, logKeys: [LOG], witnessKeys: [W1, W2] } }, async () => void (hooked = true))).rejects.toThrow(/quota/);
    expect(E.sites.has(B)).toBe(false);
    expect(hooked).toBe(false);
    await expect(E.onMessage({ type: 'enrol', profile: { origin: A, logKeys: [LOG], witnessKeys: [W1] } })).rejects.toThrow(/quota/);
    expect(E.sites.get(A)?.witnessKeys).toEqual([W1, W2]);
  });
});

describe('a file withheld from a tab', () => {
  it('reloads a tab showing that site once; another site’s page that loads the file is not reloaded', async () => {
    const E = await fresh();
    const { platform, calls } = fake(async () => stored);
    await E.start(platform);
    E.navigated(1, `${A}/`);
    E.block(1, A, 'modified_file', 'x', `${A}/app.js`);
    E.block(1, A, 'modified_file', 'x', `${A}/app.js`); // the notice already waits: no second reload
    E.navigated(2, `${B}/page`); // B's page loads A's script
    E.block(2, A, 'modified_file', 'x', `${A}/app.js`);
    await new Promise((r) => setTimeout(r, 10));
    expect(calls.reloads).toEqual([1]);
    expect(calls.badges.filter(([t]) => t === 2)).toEqual([]); // B's tab gets no badge from A
    // the reload of A shows the notice; a notice never shows on another origin's page
    expect(new TextDecoder().decode(await E.onDocument({ url: `${A}/`, tabId: 1 }, null, new Uint8Array()))).toContain('data-fadelink-verify-blocked="modified_file"');
  });

  it('a tab this has seen no navigation in (opened before it started) is still reloaded once', async () => {
    const E = await fresh();
    const { platform, calls } = fake(async () => stored);
    await E.start(platform);
    E.block(3, A, 'unlisted_file', 'x', `${A}/app.js`);
    await new Promise((r) => setTimeout(r, 10));
    expect(calls.reloads).toEqual([3]);
  });
});

describe('a response too slow to read', () => {
  it('a page gets the notice (not called tampering); a file is withheld', async () => {
    const E = await fresh();
    await E.start(fake(async () => stored).platform);
    const page = new TextDecoder().decode(E.onTooSlow({ url: `${A}/`, tabId: 1, kind: 'document' }, 'idle')!);
    expect(page).toContain('data-fadelink-verify-blocked="too_slow"');
    expect(page).toContain('could not read whole');
    expect(page).not.toContain('not a release its public log vouches for');
    E.navigated(2, `${A}/`);
    expect(E.onTooSlow({ url: `${A}/app.js`, tabId: 2, kind: 'code' }, 'total')).toBeNull();
    expect(E.readDeadlines()).toEqual({ idleMs: 30_000, totalMs: 300_000 });
  });
});

describe('enrolling: how many cosignatures', () => {
  const engine = async () => {
    const E = await fresh();
    await E.start(fake(async () => []).platform);
    return E;
  };
  const enrol = (E: Awaited<ReturnType<typeof fresh>>, witnessKeys: string[], minWitnesses?: number) =>
    E.onMessage({ type: 'enrol', profile: { origin: B, logKeys: [LOG], witnessKeys, ...(minWitnesses ? { minWitnesses } : {}) } });

  it('refuses a number the keys can never meet, counting witnesses as SPEC §10 does', async () => {
    const E = await engine();
    await expect(enrol(E, [W1, W1_ED], 2)).rejects.toThrow(/2 cosignatures required, but these witness keys belong to 1 witness/);
    await expect(enrol(E, [W1, W2], 3)).rejects.toThrow(/belong to 2 witnesses/);
    await expect(enrol(E, [W1, W2], 2)).resolves.toEqual({ ok: true });
    await expect(enrol(E, [W1], 1)).resolves.toEqual({ ok: true }); // one witness, chosen explicitly
  });

  it('the settings form asks for 2 unless the person chooses otherwise', () => {
    const builtIn = { logKeys: [], witnessKeys: [] };
    const f = { origin: ` ${B} `, logKeys: `${LOG}\n`, witnessKeys: `${W1}\n\n${W2}`, logPath: '', minWitnesses: '' };
    expect(profileFromForm(f, builtIn)).toEqual({ origin: B, logKeys: [LOG], witnessKeys: [W1, W2], minWitnesses: DEFAULT_MIN_WITNESSES });
    expect(DEFAULT_MIN_WITNESSES).toBe(2);
    expect(profileFromForm({ ...f, minWitnesses: '1', logPath: ' /tl ' }, builtIn)).toMatchObject({ minWitnesses: 1, logPath: '/tl' });
    for (const bad of ['0', '-1', '1.5', 'two', '2e1']) expect(() => profileFromForm({ ...f, minWitnesses: bad }, builtIn)).toThrow(/whole number, 1 or more/);
  });
});
