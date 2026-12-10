#!/usr/bin/env -S node --import tsx
/**
 * Check, from outside, that a site serves a release its transparency log vouches
 * for — what the Verify extension does in the browser, for one moment, from a
 * terminal. See PROTOCOL.md.
 *
 *   node --import tsx scripts/verify-release.ts https://site.example
 *   node --import tsx scripts/verify-release.ts http://localhost:3000 \
 *        --log-key <vkey> --witness-key <vkey> [--log-path /.well-known/transparency/v1]
 *        [--min-witnesses <n>]
 *
 * --min-witnesses: how many witnesses must have cosigned (default MIN_WITNESSES, 1, the
 * protocol's floor). With one, a log and that witness together could show a split view;
 * a deployment with two independent witnesses should pass 2 (docs/RUN_A_WITNESS.md).
 *
 * 1. reads the site's Integrity-Policy-WAICT-v1 header and fetches its manifest;
 * 2. fetches the log's checkpoint and entries, and decides with the same code as
 *    the extension (packages/core/src/waict/policy.ts): signed, witnessed,
 *    consistent, logged for this site, not revoked, current;
 * 3. fetches EVERY file the manifest lists and checks its SHA-256;
 * 4. checks the DOCUMENTS a browser actually navigates to — "/" (the body already
 *    fetched) and every directory URL whose index.html is listed — with the same
 *    rule as the extension (`documentVerdict`): a server must not be able to serve
 *    the honest bytes at /index.html and different HTML at "/".
 * Exit 0 only when all four hold. The built-in trust list is empty — pass
 * --log-key and --witness-key.
 */
import { createHash } from 'node:crypto';
import {
  ByteBudget,
  documentVerdict,
  evaluate,
  manifestUrl,
  MAX_COSIGNATURE_AGE_SECONDS,
  MIN_WITNESSES,
  normalizeLogPath,
  parseRoleKey,
  TRUSTED_LOG_KEYS,
  TRUSTED_WITNESS_KEYS,
  type VerifierKey,
  VERIFY_LIMITS,
} from '../packages/core/src/waict/index';

const args = process.argv.slice(2);
const origin = (args[0] ?? '').replace(/\/+$/, '');
if (!/^https?:\/\/[^/]+$/.test(origin)) {
  console.error('usage: verify-release.ts <origin> [--log-key <vkey>]… [--witness-key <vkey>]… [--min-witnesses <n>]');
  process.exit(2);
}
const many = (name: string) => args.flatMap((a, i) => (a === `--${name}` && args[i + 1] ? [args[i + 1]!] : []));
let logs: VerifierKey[];
let witnesses: VerifierKey[];
try {
  logs = (many('log-key').length ? many('log-key') : [...TRUSTED_LOG_KEYS]).map((k) => parseRoleKey(k, 'log'));
  witnesses = (many('witness-key').length ? many('witness-key') : [...TRUSTED_WITNESS_KEYS]).map((k) => parseRoleKey(k, 'witness'));
} catch (err) {
  console.error(`✗ ${(err as Error).message}`);
  process.exit(2);
}
const minWitnesses = args.includes('--min-witnesses') ? Number(args[args.indexOf('--min-witnesses') + 1]) : MIN_WITNESSES;
if (!Number.isSafeInteger(minWitnesses) || minWitnesses < 1) {
  console.error('✗ --min-witnesses must be a whole number ≥ 1');
  process.exit(2);
}
const site = args.includes('--as') ? args[args.indexOf('--as') + 1]! : origin;
const logPath = normalizeLogPath(args.includes('--log-path') ? args[args.indexOf('--log-path') + 1] : undefined);

/**
 * One GET from the site under test, which may be hostile: no redirects followed, a time
 * limit for the whole answer, and a cap on the DECODED bytes (a small gzip response can
 * inflate to gigabytes), with the extension's limits (VERIFY_LIMITS).
 */
async function get(path: string, maxBytes: number = VERIFY_LIMITS.resourceBytes): Promise<{ status: number; headers: Headers; body: Buffer }> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), VERIFY_LIMITS.fetchTimeoutMs);
  try {
    const r = await fetch(origin + path, { cache: 'no-store', redirect: 'manual', signal: ac.signal });
    const budget = new ByteBudget(maxBytes);
    if (r.body) {
      const reader = r.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!budget.push(value)) {
          ac.abort();
          throw new Error(`${path}: over the ${maxBytes}-byte limit`);
        }
      }
    }
    return { status: r.status, headers: r.headers, body: Buffer.from(budget.bytes()) };
  } catch (err) {
    if (ac.signal.aborted && !(err as Error).message.includes('byte limit')) throw new Error(`${path}: no complete answer within ${VERIFY_LIMITS.fetchTimeoutMs} ms`);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * One listed file's SHA-256, hashed as it arrives under the same limits as `get`: nothing
 * is held but the hash, so the files checked at once cannot add up in memory.
 */
async function hashOf(path: string, maxBytes: number = VERIFY_LIMITS.resourceBytes): Promise<{ status: number; digest: string }> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), VERIFY_LIMITS.fetchTimeoutMs);
  try {
    const r = await fetch(origin + path, { cache: 'no-store', redirect: 'manual', signal: ac.signal });
    const h = createHash('sha256');
    let n = 0;
    if (r.body) {
      const reader = r.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        n += value.byteLength;
        if (n > maxBytes) {
          ac.abort();
          throw new Error(`${path}: over the ${maxBytes}-byte limit`);
        }
        h.update(value);
      }
    }
    return { status: r.status, digest: h.digest('base64url') };
  } catch (err) {
    if (ac.signal.aborted && !(err as Error).message.includes('byte limit')) throw new Error(`${path}: no complete answer within ${VERIFY_LIMITS.fetchTimeoutMs} ms`);
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

/** Text as the extension reads it: UTF-8 or refused (a malformed byte is not replaced). */
const utf8 = new TextDecoder('utf-8', { fatal: true });
function textOf(body: Buffer, what: string): string {
  try {
    return utf8.decode(body);
  } catch {
    console.log(`✗ the ${what} is not valid UTF-8`);
    process.exit(1);
  }
}

async function main(): Promise<void> {
  const page = await get('/', VERIFY_LIMITS.documentBytes);
  const header = page.headers.get('integrity-policy-waict-v1');
  const m = header && /manifest="([^"]+)"/.exec(header);
  if (!m) {
    console.log(`✗ ${origin} sends no Integrity-Policy-WAICT-v1 header with a manifest`);
    process.exit(1);
  }
  try {
    manifestUrl(origin, m[1]!); // the server's header must not point us at another origin
  } catch (err) {
    console.log(`✗ ${(err as Error).message}: ${m[1]}`);
    process.exit(1);
  }
  const res = await get(m[1]!, VERIFY_LIMITS.manifestBytes);
  const lines = textOf(res.body, `manifest at ${m[1]}`).split('\n');
  if (res.status !== 200 || lines.length < 3) {
    console.log(`✗ the manifest at ${m[1]} did not load (${res.status})`);
    process.exit(1);
  }
  const manifestText = lines[0]!;
  const checkpoint = textOf((await get(`${logPath}/checkpoint`, VERIFY_LIMITS.checkpointBytes)).body, 'checkpoint');
  const entries = JSON.parse(textOf((await get(`${logPath}/entries`, VERIFY_LIMITS.entriesBytes)).body, 'log entries')) as string[];
  const d = evaluate(
    { origin: site, logs, witnesses, minWitnesses, maxCosignatureAgeSeconds: MAX_COSIGNATURE_AGE_SECONDS },
    { manifest: manifestText, checkpoint, entries },
    null,
    Math.floor(Date.now() / 1000),
  );
  if (!d.ok) {
    console.log(`✗ the log does not vouch for what ${origin} serves: ${d.reason} — ${d.detail}`);
    process.exit(1);
  }
  console.log(`✓ release ${d.leaf.release} (${d.leaf.commit.slice(0, 12)}), leaf ${d.leafIndex} of ${d.state.size}, witnessed by ${d.witnesses.join(', ')}`);
  if (d.witnesses.length < 2)
    console.log('  note: one witness is a single point of failure — if it colludes with the log, a split view goes unseen. Run ≥2 witnesses held by independent operators.');

  const paths = Object.entries(d.manifest.url_hashes);
  let bad = 0;
  for (let i = 0; i < paths.length; i += 8) {
    await Promise.all(
      paths.slice(i, i + 8).map(async ([path, want]) => {
        const r = await hashOf(encodeURI(path));
        const got = r.digest;
        if (r.status !== 200 || got !== want) {
          bad++;
          console.log(`✗ ${path}: ${r.status !== 200 ? `status ${r.status}` : 'not the bytes the manifest lists'}`);
        }
      }),
    );
  }
  console.log(bad ? `✗ ${bad} of ${paths.length} served files differ from the release` : `✓ all ${paths.length} served files are the release's bytes`);

  // 4. The documents a browser navigates to: "/" and every listed directory index.
  const dirs = new Set<string>(['/']);
  for (const key of Object.keys(d.manifest.url_hashes)) if (key.endsWith('/index.html')) dirs.add(key.slice(0, -'index.html'.length));
  let badDocs = 0;
  for (const dir of dirs) {
    const r = dir === '/' ? page : await get(encodeURI(dir));
    const v = documentVerdict(new Uint8Array(r.body), dir, d.manifest);
    if (r.status !== 200 || !v.ok) {
      badDocs++;
      console.log(`✗ document ${dir}: ${r.status !== 200 ? `status ${r.status}` : `${v.ok ? '' : v.reason} — not the document the release lists`}`);
    }
  }
  console.log(badDocs ? `✗ ${badDocs} of ${dirs.size} navigated documents differ from the release` : `✓ all ${dirs.size} navigated documents are the release's`);
  process.exit(bad || badDocs ? 1 : 0);
}

main().catch((err: Error) => {
  console.log(`✗ could not check ${origin}: ${err.message}`);
  process.exit(1);
});
