import { defineConfig } from 'vitest/config';
import path from 'node:path';

export default defineConfig({
  resolve: {
    alias: {
      '@shared': path.resolve('src/shared'),
      '@main': path.resolve('src/main'),
      '@renderer': path.resolve('src/renderer/src')
    }
  },
  test: { environment: 'node', include: ['tests/**/*.test.ts'] }
});
