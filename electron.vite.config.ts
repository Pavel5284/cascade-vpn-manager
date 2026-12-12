import { defineConfig, externalizeDepsPlugin } from 'electron-vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  main: {
    plugins: [externalizeDepsPlugin()],
    resolve: { alias: { '@shared': path.resolve('src/shared'), '@main': path.resolve('src/main') } },
    build: { rollupOptions: { input: { index: path.resolve('src/main/index.ts') } } }
  },
  preload: {
    plugins: [externalizeDepsPlugin()],
    resolve: { alias: { '@shared': path.resolve('src/shared') } },
    build: { rollupOptions: { input: { index: path.resolve('src/preload/index.ts') } } }
  },
  renderer: {
    root: path.resolve('src/renderer'),
    plugins: [react()],
    resolve: { alias: { '@shared': path.resolve('src/shared'), '@renderer': path.resolve('src/renderer/src') } },
    // Bind only to IPv4 loopback. On some Windows setups `localhost` resolves
    // to ::1 while Chromium/Electron attempts 127.0.0.1 (or vice versa),
    // causing ERR_CONNECTION_REFUSED despite Vite reporting a ready server.
    server: {
      host: '127.0.0.1',
      port: 5173,
      strictPort: true,
      cors: true
    },
    build: { rollupOptions: { input: path.resolve('src/renderer/index.html') } }
  }
});
