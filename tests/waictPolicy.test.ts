/**
 * The manifest, the inline-script rules and the decision to trust a release
 * (v5.28) — packages/core/src/waict/{manifest,inline,leaf,policy}.ts.
 */
import { describe, expect, it } from 'vitest';
import {
  ALG_COSIGNATURE_V1,
  ALG_HYBRID_ED25519_MLDSA65,
  addCosignatures,
  buildManifest,
  hybridSignerFromSeed,
  classifyInline,
  cosignLine,
  cspHashOf,
  evaluate,
  formatCheckpoint,
  hashB64u,
  isFlightData,
  leafHashOf,
  manifestUrlId,
  parseLeaf,
  parseManifest,
  parseVerifierKey,
  formatVerifierKey,
  rootHash,
  serializeLeaf,
  serializeManifest,
  servedPathOf,
  signNote,
  signerFromSeed,
  templateOf,
  toBase64,
  utf8ToBytes,
  validServedPath,
  verifyPolicy,
  type Evidence,
  type ReleaseLeaf,
  type Trust,
} from '@fadelink/core/waict';
import { createHash, randomBytes } from 'node:crypto';
import { concatBytes } from '@fadelink/core/waict';

const enc = (s: string) => utf8ToBytes(s);

describe('the manifest', () => {
  const m = buildManifest({
    files: [
      ['/_next/static/chunks/main-abc.js', enc('console.log(1)')],
      ['/sw.js', enc('self.x=1')],
    ],
    inlineScripts: ['(self.__next_f=self.__next_f||[]).push([0])'],
    inlineTemplates: ['$RC("\u0000","\u0000")'],
  });

  it('lists every served file by its SHA-256, in the draft’s encoding', () => {
    expect(m.url_hashes['/sw.js']).toBe(createHash('sha256').update('self.x=1').digest('base64url'));
    expect(m.inline_js_hashes).toHaveLength(1);
    expect(m.emergency_opt_out).toBe(false);
  });

  it('serialises canonically, and parses back what it serialised', () => {
    const text = serializeManifest(m);
    expect(text).toBe(serializeManifest(parseManifest(text)));
    expect(text.startsWith('{"emergency_opt_out":false,"fadelink_inline_js_templates":[')).toBe(true);
  });

  it('takes the paths Next.js names chunks with, and the request path decoded to its key', () => {
    for (const ok of ['/_next/static/chunks/app/w/[slug]/page-1.js', '/_next/static/chunks/app/(group)/[...all]/page.js', '/_next/static/css/a.css']) expect(validServedPath(ok), ok).toBe(true);
    expect(servedPathOf('/_next/static/chunks/app/w/%5Bslug%5D/page-1.js')).toBe('/_next/static/chunks/app/w/[slug]/page-1.js');
    expect(servedPathOf('/_next/static/chunks/app/w/[slug]/page-1.js')).toBe('/_next/static/chunks/app/w/[slug]/page-1.js');
    expect(servedPathOf('/a/%2e%2e/b')).toBeNull(); // traversal, encoded
    expect(servedPathOf('/a/%25')).toBeNull(); // a literal percent sign
    expect(servedPathOf('/a/%E0%A4%A')).toBeNull(); // undecodable
    // Red team: whatever a server makes of these, a request maps to no key (refused for
    // code and documents) or to a key whose listed hash the bytes must still match.
    for (const hostile of ['/a.js%2f..%2fevil.js', '/a.js;jsessionid=1', '/a.js%00.png', '/a.js%3fx', '///evil.example/a.js', '/a.js%', '/%2Fa.js']) {
      expect(servedPathOf(hostile), hostile).toBeNull();
    }
    expect(servedPathOf('/%61.js')).toBe('/a.js'); // decoded: the bytes must match /a.js's hash
    expect(servedPathOf('/A.JS')).toBe('/A.JS'); // case kept: unlisted, so refused, even on a case-blind server
  });

  it('refuses a path a URL would rewrite, an unknown field, or a malformed hash', () => {
    for (const bad of ['sw.js', '/a/../b', '/a//b', '/a?x', '/a#x', '/./a']) expect(validServedPath(bad), bad).toBe(false);
    // WAICT: an unknown top-level field is IGNORED (not an error) — every WAICT field is an allowlist.
    expect(() => parseManifest('{"url_hashes":{},"surprise":1}')).not.toThrow();
    expect(() => parseManifest('{"url_hashes":{"/a":"short"}}')).toThrow();
    expect(() => parseManifest('{"url_hashes":{"/a/../b":"' + 'A'.repeat(43) + '"}}')).toThrow();
  });

  it('accepts every WAICT-defined field (validated), still rejects a bad hash in one', () => {
    const h = 'A'.repeat(43);
    const full = JSON.stringify({
      url_hashes: { '/a.js': h }, wasm_hashes: [h], fallback_hashes: [h], wildcard_hashes: [h],
      inline_js_hashes: [h], event_handler_hashes: [h], eval_hashes: [h], inline_css_hashes: [h],
      style_attr_hashes: [h], inline_url_hashes: [h], resource_delimiter: '/* DELIM */', emergency_opt_out: false,
    });
    expect(parseManifest(full).event_handler_hashes).toEqual([h]);
    for (const k of ['event_handler_hashes', 'wildcard_hashes', 'style_attr_hashes', 'inline_url_hashes', 'eval_hashes']) {
      expect(() => parseManifest(JSON.stringify({ url_hashes: {}, [k]: ['short'] })), k).toThrow(new RegExp(k));
    }
    expect(() => parseManifest('{"url_hashes":{},"resource_delimiter":5}')).toThrow(/resource_delimiter/);
    expect(parseManifest('{}').url_hashes).toEqual({}); // url_hashes is optional in WAICT
    // WAICT allows absolute-URL keys; this path-only verifier refuses them (documented limit).
    for (const key of ['https://x.example/a.js', '//x.example/a.js'])
      expect(() => parseManifest(JSON.stringify({ url_hashes: { [key]: h } })), key).toThrow(/bad entry/);
  });

  it('the manifest URL’s id is 22 characters of the body’s hash', () => {
    expect(manifestUrlId('x\n')).toBe(hashB64u(enc('x\n')).slice(0, 22));
  });
});

describe('inline scripts', () => {
  const bootstrap = '(self.__next_f=self.__next_f||[]).push([0])';
  const runtime = '$RB=[];$RV=function(a){};$RC=function(b,c){}';
  const m = {
    inline_js_hashes: [hashB64u(enc(bootstrap))],
    fadelink_inline_js_templates: [hashB64u(enc(templateOf(`${runtime};$RC("B:0","S:0")`)!)), hashB64u(enc(templateOf('$RC("B:0","S:0")')!))],
  };

  it('approves a listed script by its exact hash, and nothing a byte away', () => {
    expect(classifyInline(bootstrap, m)).toMatchObject({ ok: true, how: 'listed' });
    expect(classifyInline(bootstrap + ';', m).ok).toBe(false);
  });

  it('approves React’s boundary calls whatever their element ids', () => {
    expect(classifyInline('$RC("B:1a","S:1a")', m)).toMatchObject({ ok: true, how: 'template' });
    expect(classifyInline(`${runtime};$RC("B:7","S:9")`, m)).toMatchObject({ ok: true, how: 'template' });
  });

  it('ATTACK: a boundary call whose arguments are not element ids is refused', () => {
    expect(classifyInline('$RC("alert(1)","S:0")', m).ok).toBe(false);
    expect(classifyInline('$RC("B:0","document.cookie")', m).ok).toBe(false);
  });

  it('ATTACK: code before a flight script, with the flight text smuggled into a string, is refused', () => {
    // 19 characters of code, then something that ends like flight data.
    const smuggled = 'alert(1)//abcdefghi[1,"self.__next_f.push("])';
    expect(smuggled.slice(0, 19)).toBe('alert(1)//abcdefghi');
    expect(isFlightData(smuggled)).toBe(false);
    expect(classifyInline(smuggled, m).ok).toBe(false);
  });

  it('ATTACK: code hidden in a boundary call’s arguments is refused', () => {
    expect(templateOf('$RC("B:0","S:0");alert(1)')).not.toBe(templateOf('$RC("B:0","S:0")'));
    expect(classifyInline('$RC("B:0","S:0");alert(1)', m).ok).toBe(false);
    expect(classifyInline('$RC("x\\");alert(1);//","S:0")', m).ok).toBe(false);
    expect(templateOf('$RC("B:0","S:0" + alert(1))')).toBeNull();
  });

  it('approves flight data exactly as Next writes it', () => {
    const chunk = '0:{"a":"<b>&</b>"}\n';
    const body = `self.__next_f.push(${JSON.stringify([1, chunk]).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026')})`;
    expect(isFlightData(body)).toBe(true);
    expect(classifyInline(body, m)).toMatchObject({ ok: true, how: 'flight' });
    expect(isFlightData('self.__next_f.push([3,"QUJD"])')).toBe(true);
  });

  it('ATTACK: anything that is not exactly flight data is refused', () => {
    expect(isFlightData('self.__next_f.push([1,"x"]);alert(1)')).toBe(false);
    expect(isFlightData('self.__next_f.push([1,"x"]),alert(1)')).toBe(false);
    expect(isFlightData('self.__next_f.push([1,"<script>"])')).toBe(false); // Next escapes "<"
    expect(isFlightData('self.__next_f.push([2,"form"])')).toBe(false); // form state: not used here
    expect(isFlightData('self.__next_f.push([1,"x",1])')).toBe(false);
    expect(isFlightData('self.__next_f.push([1, "x"])')).toBe(false); // not Next's serialisation
    expect(isFlightData('self.__next_f.push([3,"not base64!"])')).toBe(false);
    expect(isFlightData('self.__next_f.push([1,{"x":1}])')).toBe(false);
  });

  it('gives the CSP hash a browser computes, and a policy that allows only those', () => {
    expect(cspHashOf('alert(1)')).toBe(`'sha256-${createHash('sha256').update('alert(1)').digest('base64')}'`);
    const p = verifyPolicy([cspHashOf('a'), cspHashOf('a')]);
    expect(p).toContain(`script-src 'self' ${cspHashOf('a')};`);
    expect(p).not.toMatch(/unsafe-inline'[^;]*script|unsafe-eval|strict-dynamic|\*/);
    expect(p).toContain("object-src 'none'");
    expect(p).toContain("base-uri 'none'");
    expect(p).toContain("frame-src 'self'"); // a cross-origin frame runs code no log vouches for
    expect(p).not.toMatch(/frame-src[^;]*(\*|https?:)/);
  });
});

// ── the decision ──────────────────────────────────────────────────────────────

const LOG = 'log.fadelink.example/releases';
const logKey = signerFromSeed(LOG, new Uint8Array(32).fill(11));
const witness = signerFromSeed('witness.example', new Uint8Array(32).fill(22), ALG_COSIGNATURE_V1);
const SITE = 'https://fadelink.example';
const NOW = 1_795_000_000;
const trust: Trust = {
  origin: SITE,
  logs: [parseVerifierKey(formatVerifierKey(logKey))],
  witnesses: [parseVerifierKey(formatVerifierKey(witness))],
  minWitnesses: 1,
  maxCosignatureAgeSeconds: 7 * 86400,
};
const manifestText = (n: number) => serializeManifest(buildManifest({ files: [[`/_next/static/chunks/main-${n}.js`, enc(`build ${n}`)]] }));
const leaf = (n: number, o: Partial<ReleaseLeaf> = {}): string =>
  serializeLeaf({ v: 1, kind: 'release', origin: SITE, release: `v5.${n}`, buildId: `build${n}`, commit: String(n % 10).repeat(40), manifest: hashB64u(enc(manifestText(n))), time: NOW - 1000 + n, ...o });

function checkpointFor(entries: string[], o: { witnessAt?: number | null; signer?: typeof logKey; origin?: string } = {}): string {
  const body = formatCheckpoint({ origin: o.origin ?? LOG, size: entries.length, root: rootHash(entries.map(leafHashOf)) });
  const signed = signNote(body, [o.signer ?? logKey]);
  return o.witnessAt === null ? signed : addCosignatures(signed, [cosignLine(witness, body, o.witnessAt ?? NOW - 60)]);
}
const ev = (manifest: string, entries: string[], o: Parameters<typeof checkpointFor>[1] = {}): Evidence => ({ manifest, entries, checkpoint: checkpointFor(entries, o) });

describe('trusting a release', () => {
  const entries = [leaf(1), leaf(2), leaf(3)];

  it('accepts the newest release, logged, signed and witnessed — and remembers the tree', () => {
    const d = evaluate(trust, ev(manifestText(3), entries), null, NOW);
    expect(d).toMatchObject({ ok: true, leafIndex: 2, witnesses: ['witness.example'] });
    if (d.ok) expect(d.state).toEqual({ size: 3, root: toBase64(rootHash(entries.map(leafHashOf))) });
  });

  it('accepts the release before it too — a rolling deploy serves both', () => {
    expect(evaluate(trust, ev(manifestText(2), entries), null, NOW).ok).toBe(true);
  });

  it('ATTACK: an older release, served back to someone, is refused', () => {
    expect(evaluate(trust, ev(manifestText(1), entries), null, NOW)).toMatchObject({ ok: false, reason: 'outdated' });
  });

  it('ATTACK: a manifest no release commits to — a modified build — is refused', () => {
    expect(evaluate(trust, ev(manifestText(9), entries), null, NOW)).toMatchObject({ ok: false, reason: 'not_logged' });
    // ...even one byte away from a logged one.
    expect(evaluate(trust, ev(manifestText(3) + ' ', entries), null, NOW).ok).toBe(false);
  });

  it('ATTACK: another site’s release does not vouch for this one; the vendor’s generic image does', () => {
    const theirs = [leaf(1), leaf(2), leaf(3, { origin: 'https://other.example' })];
    expect(evaluate(trust, ev(manifestText(3), theirs), null, NOW)).toMatchObject({ ok: false, reason: 'not_logged' });
    const generic = [leaf(1), leaf(2), leaf(3, { origin: 'generic' })];
    expect(evaluate(trust, ev(manifestText(3), generic), null, NOW).ok).toBe(true);
  });

  it('ATTACK: a revoked release is refused, and stops counting as one of the newest', () => {
    const revoked = [...entries, leaf(3, { kind: 'revoke', time: NOW })];
    expect(evaluate(trust, ev(manifestText(3), revoked), null, NOW)).toMatchObject({ ok: false, reason: 'revoked' });
    // With 3 revoked, 1 and 2 are the newest two again.
    expect(evaluate(trust, ev(manifestText(1), revoked), null, NOW).ok).toBe(true);
  });

  it('ATTACK: a checkpoint no trusted log key signed, or signed for another log, is refused', () => {
    const mallory = signerFromSeed(LOG, new Uint8Array(32).fill(99));
    expect(evaluate(trust, ev(manifestText(3), entries, { signer: mallory }), null, NOW)).toMatchObject({ ok: false, reason: 'log_signature' });
    expect(evaluate(trust, ev(manifestText(3), entries, { origin: 'other.log/x' }), null, NOW)).toMatchObject({ ok: false, reason: 'log_signature' });
  });

  // ── post-quantum: a hybrid (Ed25519 + ML-DSA-65) log key, end to end ──
  const hybridLogKey = hybridSignerFromSeed(LOG, new Uint8Array(32).fill(33));
  const hybridTrust: Trust = { ...trust, logs: [parseVerifierKey(formatVerifierKey(hybridLogKey))] };

  it('PQ: accepts a checkpoint signed with a hybrid composite log key', () => {
    expect(hybridTrust.logs[0]!.alg).toBe(ALG_HYBRID_ED25519_MLDSA65);
    const d = evaluate(hybridTrust, ev(manifestText(3), entries, { signer: hybridLogKey }), null, NOW);
    expect(d).toMatchObject({ ok: true, leafIndex: 2, witnesses: ['witness.example'] });
  });

  it('PQ ATTACK (the real one): a genuine composite line with a VALID Ed25519 half but a forged ML-DSA half is refused', () => {
    // Models "Ed25519 broken, ML-DSA not": the forger produces a real Ed25519 half over
    // the checkpoint but cannot forge the ML-DSA half. valid-iff-BOTH must reject it.
    const forger = {
      ...hybridLogKey,
      sign: (m: Uint8Array) => concatBytes(hybridLogKey.sign(m).slice(0, 64), new Uint8Array(randomBytes(3309))),
    };
    expect(evaluate(hybridTrust, ev(manifestText(3), entries, { signer: forger }), null, NOW))
      .toMatchObject({ ok: false, reason: 'log_signature' });
  });

  it('PQ ATTACK (bare Ed25519 line) is refused by the composite-pinned verifier', () => {
    const edForger = signerFromSeed(LOG, new Uint8Array(32).fill(44));
    expect(evaluate(hybridTrust, ev(manifestText(3), entries, { signer: edForger }), null, NOW))
      .toMatchObject({ ok: false, reason: 'log_signature' });
  });

  it('PQ ATTACK (mixed trust list, no downgrade): with BOTH an Ed25519 and a composite key trusted for the log, an Ed25519-only checkpoint is still refused', () => {
    const edKey = signerFromSeed(LOG, new Uint8Array(32).fill(55));
    const mixedTrust: Trust = { ...trust, logs: [parseVerifierKey(formatVerifierKey(edKey)), hybridTrust.logs[0]!] };
    // An Ed25519-only checkpoint, even signed by a trusted Ed25519 key, must not pass
    // while a composite key is also trusted for the origin.
    expect(evaluate(mixedTrust, ev(manifestText(3), entries, { signer: edKey }), null, NOW))
      .toMatchObject({ ok: false, reason: 'log_signature' });
    // The composite checkpoint still passes under the same mixed list.
    expect(evaluate(mixedTrust, ev(manifestText(3), entries, { signer: hybridLogKey }), null, NOW).ok).toBe(true);
  });

  it('ATTACK: no witness, a stale witness, or one dated in the future is refused', () => {
    expect(evaluate(trust, ev(manifestText(3), entries, { witnessAt: null }), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
    expect(evaluate(trust, ev(manifestText(3), entries, { witnessAt: NOW - 8 * 86400 }), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
    expect(evaluate(trust, ev(manifestText(3), entries, { witnessAt: NOW + 3600 }), null, NOW)).toMatchObject({ ok: false, reason: 'witness' });
    // Within the window, and within the slack for a clock a little ahead:
    expect(evaluate(trust, ev(manifestText(3), entries, { witnessAt: NOW - 6 * 86400 }), null, NOW).ok).toBe(true);
    expect(evaluate(trust, ev(manifestText(3), entries, { witnessAt: NOW + 300 }), null, NOW).ok).toBe(true);
  });

  it('ATTACK: entries that are not the signed tree are refused', () => {
    const e = ev(manifestText(3), entries);
    expect(evaluate(trust, { ...e, entries: entries.slice(0, 2) }, null, NOW)).toMatchObject({ ok: false, reason: 'log_mismatch' });
    expect(evaluate(trust, { ...e, entries: [leaf(1), leaf(5), leaf(3)] }, null, NOW)).toMatchObject({ ok: false, reason: 'log_mismatch' });
  });

  it('ATTACK: a log smaller than one this client saw (rolled back) is refused', () => {
    const later = [...entries, leaf(4)];
    const seen = evaluate(trust, ev(manifestText(4), later), null, NOW);
    if (!seen.ok) throw new Error(seen.reason);
    expect(evaluate(trust, ev(manifestText(3), entries), seen.state, NOW)).toMatchObject({ ok: false, reason: 'rolled_back' });
  });

  it('ATTACK: a log whose past differs from the one this client saw (a fork, a split view) is refused', () => {
    const seen = evaluate(trust, ev(manifestText(3), entries), null, NOW);
    if (!seen.ok) throw new Error(seen.reason);
    const forked = [leaf(1), leaf(2, { release: 'v5.2-evil' }), leaf(3), leaf(4)];
    expect(evaluate(trust, ev(manifestText(4), forked), seen.state, NOW)).toMatchObject({ ok: false, reason: 'forked' });
    // The honest continuation is accepted.
    expect(evaluate(trust, ev(manifestText(4), [...entries, leaf(4)]), seen.state, NOW).ok).toBe(true);
  });

  it('a manifest that appears only in a revocation was never released', () => {
    const onlyRevoked = [...entries, leaf(7, { kind: 'revoke', time: NOW })];
    expect(evaluate(trust, ev(manifestText(7), onlyRevoked), null, NOW)).toMatchObject({ ok: false, reason: 'not_logged' });
  });

  it('refuses a malformed checkpoint, manifest or leaf', () => {
    expect(evaluate(trust, { ...ev(manifestText(3), entries), checkpoint: 'garbage' }, null, NOW)).toMatchObject({ ok: false, reason: 'bad_checkpoint' });
    expect(evaluate(trust, ev('{"url_hashes":5}', entries), null, NOW)).toMatchObject({ ok: false, reason: 'bad_manifest' });
    expect(() => parseLeaf(leaf(1).replace('{"buildId"', '{ "buildId"'))).toThrow(); // not canonical
  });
});
