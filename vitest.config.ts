import { defineConfig } from 'vitest/config';
import { resolve } from 'node:path';

// Standalone test config for the open-core snapshot. The @fadelink/core alias
// points at this folder's mirrored copy (not the proprietary monorepo), so the
// byte-identical test files resolve against the open code and prove the core
// stands on its own. @noble/* resolves via normal node resolution, which walks
// up to the monorepo's node_modules when this folder lives inside it, or to this
// folder's own node_modules after a standalone `npm install`.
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
    testTimeout: 15_000,
    hookTimeout: 15_000,
  },
});
