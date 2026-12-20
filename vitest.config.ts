import { defineConfig } from 'vitest/config';
import path from 'node:path';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: { reporter: ['text', 'html'] },
  },
  resolve: {
    alias: {
      '@frostwatch/schema': path.resolve(__dirname, 'packages/schema/src/index.ts'),
      '@frostwatch/parsers': path.resolve(__dirname, 'packages/parsers/src/index.ts'),
      '@frostwatch/detection': path.resolve(__dirname, 'packages/detection/src/index.ts'),
      '@frostwatch/correlation': path.resolve(__dirname, 'packages/correlation/src/index.ts'),
      '@frostwatch/intelligence': path.resolve(__dirname, 'packages/intelligence/src/index.ts'),
    },
  },
});
