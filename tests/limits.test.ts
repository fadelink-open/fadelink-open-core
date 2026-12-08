/**
 * fetchCapped / ByteBudget — bounded reads from an untrusted origin (audit finding 3).
 * Exercised against a real local HTTP server; deadlines are short and injected, so the
 * tests are deterministic and fast.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { ByteBudget, CappedFetchError, fetchCapped } from '@fadelink/core/waict';

let server: Server;
let base = '';
beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.url === '/small') return res.end('hello');
    if (req.url === '/big-stream') {
      // No Content-Length: the cap must be enforced while streaming.
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const chunk = Buffer.alloc(64 * 1024, 0x61);
      for (let i = 0; i < 40; i++) res.write(chunk); // 2.5 MiB
      return res.end();
    }
    if (req.url === '/big-declared') {
      res.writeHead(200, { 'content-length': String(10 * 1024 * 1024) });
      return res.write('x'); // never sends the rest
    }
    if (req.url === '/hang') {
      res.writeHead(200);
      return res.write('partial'); // never ends
    }
    res.writeHead(404);
    res.end('nope');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => {
  server.closeAllConnections?.();
  server.close();
});

const kindOf = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
    return 'ok';
  } catch (e) {
    return e instanceof CappedFetchError ? e.kind : `other:${String(e)}`;
  }
};

describe('fetchCapped', () => {
  it('returns a body under the cap', async () => {
    const b = await fetchCapped(`${base}/small`, { maxBytes: 100, timeoutMs: 2000 });
    expect(Buffer.from(b).toString()).toBe('hello');
  });

  it('stops a streamed body at the cap (no Content-Length) — too_large', async () => {
    expect(await kindOf(fetchCapped(`${base}/big-stream`, { maxBytes: 1024 * 1024, timeoutMs: 5000 }))).toBe('too_large');
  });

  it('refuses a declared Content-Length over the cap before reading — too_large', async () => {
    expect(await kindOf(fetchCapped(`${base}/big-declared`, { maxBytes: 1024, timeoutMs: 5000 }))).toBe('too_large');
  });

  it('a body that never finishes hits the deadline — timeout', async () => {
    const t0 = Date.now();
    expect(await kindOf(fetchCapped(`${base}/hang`, { maxBytes: 1024, timeoutMs: 300 }))).toBe('timeout');
    expect(Date.now() - t0).toBeLessThan(3000);
  });

  it('a non-2xx answer is refused — status', async () => {
    expect(await kindOf(fetchCapped(`${base}/missing`, { maxBytes: 1024, timeoutMs: 2000 }))).toBe('status');
  });
});

describe('ByteBudget', () => {
  it('keeps chunks up to the budget, then drops everything and stays over', () => {
    const b = new ByteBudget(5);
    expect(b.push(new Uint8Array([1, 2]))).toBe(true);
    expect(b.push(new Uint8Array([3, 4, 5]))).toBe(true);
    expect(Array.from(b.bytes())).toEqual([1, 2, 3, 4, 5]);
    expect(b.push(new Uint8Array([6]))).toBe(false);
    expect(b.overflowed).toBe(true);
    expect(b.size).toBe(0);
    expect(b.push(new Uint8Array([]))).toBe(false);
    expect(() => b.bytes()).toThrow();
  });
});
