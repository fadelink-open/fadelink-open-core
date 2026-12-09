/**
 * Cross-check the ML-DSA-44 witness cosignature (C2SP tlog-cosignature, 0x06) against
 * OpenSSL, a third party's ML-DSA implementation. Needs OpenSSL 3.5 or later.
 *
 *   npm run check:openssl
 *
 * Four checks on vectors/cosignature-mldsa44/vectors.json:
 *   1. OpenSSL derives the same 1312-byte public key from the 32-byte seed (FIPS 204 ξ).
 *   2. OpenSSL verifies the frozen line's signature over the CosignedSubtree bytes
 *      (pure ML-DSA, empty context: OpenSSL's default).
 *   3. OpenSSL refuses it over a message changed by one bit.
 *   4. OpenSSL signs the same bytes; the reference and the second implementation
 *      (scripts/independent-verifier.mjs) both accept the resulting line.
 *
 * What this shows: our key generation and signature encoding match OpenSSL's ML-DSA-44.
 * What it does not show: that our CosignedSubtree layout is C2SP's. OpenSSL signs any
 * bytes it is given; the layout is from the spec text, and C2SP publishes no vectors.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { concatBytes, parseVerifierKey, toBase64, fromBase64, verifiedCosignatures } from '../packages/core/src/waict/index';
// @ts-expect-error — plain .mjs with no type declarations, by design (it imports no core code)
import * as iv from './independent-verifier.mjs';

const V = JSON.parse(readFileSync(new URL('../vectors/cosignature-mldsa44/vectors.json', import.meta.url), 'utf8'));
const ossl = (args: string[]) => spawnSync('openssl', args, { encoding: 'utf8' });

const probe = ossl(['list', '-signature-algorithms']);
if (probe.status !== 0 || !/ML-DSA-44/.test(probe.stdout)) {
  console.error('check-openssl: this OpenSSL has no ML-DSA-44 (it needs 3.5 or later); nothing was checked');
  process.exit(2);
}
console.log(ossl(['version']).stdout.trim());

const dir = mkdtempSync(join(tmpdir(), 'mldsa44-'));
const f = (n: string) => join(dir, n);
let failed = 0;
const check = (what: string, ok: boolean) => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`);
  if (!ok) failed++;
};

try {
  const key = parseVerifierKey(V.vkey);
  // SubjectPublicKeyInfo: AlgorithmIdentifier { id-ml-dsa-44 } (no parameters), BIT STRING.
  const alg = Buffer.from('300b0609608648016503040311', 'hex');
  const bits = Buffer.concat([Buffer.from([0x03, 0x82, (key.pub.length + 1) >> 8, (key.pub.length + 1) & 0xff, 0x00]), key.pub]);
  const inner = Buffer.concat([alg, bits]);
  writeFileSync(f('pub.der'), Buffer.concat([Buffer.from([0x30, 0x82, inner.length >> 8, inner.length & 0xff]), inner]));
  const msg = Buffer.from(V.cosignedSubtreeHex, 'hex');
  writeFileSync(f('msg.bin'), msg);
  const bad = Buffer.from(msg);
  bad[bad.length - 1]! ^= 1;
  writeFileSync(f('bad.bin'), bad);
  const body = fromBase64(V.line.split(' ')[2]!.trim());
  writeFileSync(f('sig.bin'), body.subarray(12));

  const gen = ossl(['genpkey', '-algorithm', 'ML-DSA-44', '-pkeyopt', `hexseed:${V.seedHex}`, '-out', f('priv.pem')]);
  const pub = gen.status === 0 ? ossl(['pkey', '-in', f('priv.pem'), '-pubout', '-outform', 'DER', '-out', f('seed-pub.der')]) : gen;
  check('1. OpenSSL derives the same public key from the seed', pub.status === 0 && readFileSync(f('seed-pub.der')).equals(readFileSync(f('pub.der'))));

  const verify = (m: string) => ossl(['pkeyutl', '-verify', '-pubin', '-inkey', f('pub.der'), '-keyform', 'DER', '-rawin', '-in', f(m), '-sigfile', f('sig.bin')]);
  check('2. OpenSSL verifies the frozen signature over the CosignedSubtree bytes', verify('msg.bin').status === 0);
  check('3. OpenSSL refuses it over a one-bit-different message', verify('bad.bin').status !== 0);

  const sign = ossl(['pkeyutl', '-sign', '-inkey', f('priv.pem'), '-rawin', '-in', f('msg.bin'), '-out', f('ossl-sig.bin')]);
  const ts = new Uint8Array(8);
  new DataView(ts.buffer).setBigUint64(0, BigInt(V.timestamp));
  const line = sign.status === 0 ? `— ${V.name} ${toBase64(concatBytes(key.keyHash, ts, new Uint8Array(readFileSync(f('ossl-sig.bin')))))}\n` : '';
  check('4a. the reference accepts a line OpenSSL signed', sign.status === 0 && verifiedCosignatures(`${V.checkpointText}\n${line}`, [key]).length === 1);
  check('4b. the second implementation accepts it', sign.status === 0 && iv.verifyOwnLogCosigMlDsa44(line, { name: V.name, pub: key.pub }, V.checkpointText) === true);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
if (failed) {
  console.error(`check-openssl: ${failed} check(s) failed`);
  process.exit(1);
}
console.log('check-openssl: all checks agree with OpenSSL');
