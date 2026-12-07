import { defineConfig } from 'vitest/config';
import { resolve } from 'node:path';

// Standalone test config. The @fadelink/core alias points at this project's own
// source, so the suites run against the open code. @noble/* and the test runner
// resolve from this project's node_modules after `npm ci`. The end-to-end suite
// spawns the CLIs (each a fresh tsx process doing ML-DSA work), so the timeouts
// are generous ceilings, not waits.
export default defineConfig({
  esbuild: { tsconfigRaw: '{}', jsx: 'automatic' },
  resolve: {
    alias: [
      { find: /^@fadelink\/core\/(.*)$/, replacement: resolve(__dirname, './packages/core/src/$1') },
      { find: '@fadelink/core', replacement: resolve(__dirname, './packages/core/src/index.ts') },
    ],
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    globals: true,
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
