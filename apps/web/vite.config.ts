import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  plugins: [react()],
  resolve: {
    dedupe: ['react', 'react-dom'],
    alias: {
      '@frostwatch/schema': path.resolve(__dirname, '../../packages/schema/src/index.ts'),
      '@frostwatch/parsers': path.resolve(__dirname, '../../packages/parsers/src/index.ts'),
      '@frostwatch/detection': path.resolve(__dirname, '../../packages/detection/src/index.ts'),
      '@frostwatch/correlation': path.resolve(__dirname, '../../packages/correlation/src/index.ts'),
      '@frostwatch/intelligence': path.resolve(__dirname, '../../packages/intelligence/src/index.ts'),
      '@frostwatch/analysis': path.resolve(__dirname, '../../packages/analysis/src/index.ts'),
    },
  },
  server: { host: 'localhost', port: 5173, strictPort: true },
});
