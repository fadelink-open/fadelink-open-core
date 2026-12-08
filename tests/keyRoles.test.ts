/**
 * parseRoleKey — key roles checked at the edges (review finding F3). A log key must be
 * 0x01/0xc0; a witness key 0x04/0xc4. evaluate() is unchanged, so the frozen policy
 * vectors are too.
 */
import { describe, it, expect } from 'vitest';
import {
  ALG_COSIGNATURE_HYBRID,
  ALG_COSIGNATURE_V1,
  ALG_HYBRID_ED25519_MLDSA65,
  formatVerifierKey,
  parseRoleKey,
  signerFromSeed,
} from '@fadelink/core/waict';

const seed = new Uint8Array(32).fill(5);
const vk = (alg?: number) => formatVerifierKey(signerFromSeed('k.example', seed, alg as never));
const LOG_ED = vk();
const LOG_HY = vk(ALG_HYBRID_ED25519_MLDSA65);
const WIT_ED = vk(ALG_COSIGNATURE_V1);
const WIT_HY = vk(ALG_COSIGNATURE_HYBRID);

describe('parseRoleKey', () => {
  it('accepts log keys (0x01, 0xc0) as logs and witness keys (0x04, 0xc4) as witnesses', () => {
    expect(parseRoleKey(LOG_ED, 'log').alg).toBe(0x01);
    expect(parseRoleKey(LOG_HY, 'log').alg).toBe(0xc0);
    expect(parseRoleKey(WIT_ED, 'witness').alg).toBe(0x04);
    expect(parseRoleKey(WIT_HY, 'witness').alg).toBe(0xc4);
  });

  it('names the mistake when a key is used in the wrong role', () => {
    expect(() => parseRoleKey(WIT_ED, 'log')).toThrow(/a log key must be .* not 0x04 — it looks like a witness key/);
    expect(() => parseRoleKey(WIT_HY, 'log')).toThrow(/not 0xc4 — it looks like a witness key/);
    expect(() => parseRoleKey(LOG_ED, 'witness')).toThrow(/a witness key must be .* not 0x01 — it looks like a log key/);
    expect(() => parseRoleKey(LOG_HY, 'witness')).toThrow(/not 0xc0 — it looks like a log key/);
  });

  it('still rejects a malformed key as before', () => {
    expect(() => parseRoleKey('not-a-key', 'log')).toThrow();
  });
});
