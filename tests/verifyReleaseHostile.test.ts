/**
 * Red team: `verify-release` checks a site that may be hostile. A gzip response that
 * inflates past the limit must be refused without reading it all (it used to inflate the
 * whole body: 1 MiB of gzip reached 3.2 GiB of memory). The per-request time limit
 * (15 s) was checked by hand with a server that never finishes; it is not run here.
 */
import { describe, it, expect } from 'vitest';
import { createServer } from 'node:http';
import { gzipSync } from 'node:zlib';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { formatVerifierKey, signerFromSeed, ALG_COSIGNATURE_V1 } from '@fadelink/core/waict';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

describe('verify-release against a hostile server', () => {
  it('refuses a gzip bomb at the document limit, quickly and without inflating it all', async () => {
    const bomb = gzipSync(Buffer.alloc(64 * 1024 * 1024)); // 64 MiB of zeros, ~64 KiB on the wire
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-encoding': 'gzip', 'content-type': 'text/html', 'content-length': bomb.length });
      res.end(bomb);
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address() as { port: number };
    const logKey = formatVerifierKey(signerFromSeed('log.x/releases', new Uint8Array(32).fill(1)));
    const witnessKey = formatVerifierKey(signerFromSeed('w.x', new Uint8Array(32).fill(2), ALG_COSIGNATURE_V1));
    try {
      const out = await new Promise<{ code: number | null; text: string }>((resolve) => {
        const p = spawn('node', ['--import', 'tsx', 'scripts/verify-release.ts', `http://127.0.0.1:${port}`, '--log-key', logKey, '--witness-key', witnessKey], { cwd: ROOT });
        let text = '';
        p.stdout.on('data', (d) => (text += d));
        p.stderr.on('data', (d) => (text += d));
        p.on('exit', (code) => resolve({ code, text }));
      });
      expect(out.code).toBe(1);
      expect(out.text).toMatch(/over the 16777216-byte limit/);
    } finally {
      server.close();
    }
  }, 60_000);
});
