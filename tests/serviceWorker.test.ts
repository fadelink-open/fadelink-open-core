/**
 * isServiceWorkerScript — the verifier refuses a service worker at ANY path, not only
 * /sw.js (review finding F2). The W3C Service Workers update algorithm appends a
 * `Service-Worker` request header to the worker-script fetch; this matches its presence.
 * (The extension glue around it is type-checked and built, not exercised in a browser.)
 */
import { describe, it, expect } from 'vitest';
import { isServiceWorkerScript } from '@fadelink/core/waict';

describe('isServiceWorkerScript', () => {
  it('matches the Service-Worker header at any path, any case, by presence', () => {
    expect(isServiceWorkerScript([{ name: 'Service-Worker', value: 'script' }])).toBe(true);
    expect(isServiceWorkerScript([{ name: 'service-worker', value: 'script' }])).toBe(true);
    expect(isServiceWorkerScript([{ name: 'SERVICE-WORKER' }])).toBe(true); // presence, not value
    expect(isServiceWorkerScript([{ name: 'Accept', value: '*/*' }, { name: 'Service-Worker', value: 'script' }])).toBe(true);
  });

  it('does not match other requests or look-alike headers', () => {
    expect(isServiceWorkerScript([{ name: 'Accept', value: '*/*' }])).toBe(false);
    expect(isServiceWorkerScript([{ name: 'Service-Worker-Navigation-Preload', value: 'true' }])).toBe(false);
    expect(isServiceWorkerScript([{ name: 'X-Service-Worker', value: 'script' }])).toBe(false);
    expect(isServiceWorkerScript([])).toBe(false);
    expect(isServiceWorkerScript(undefined)).toBe(false);
  });
});
