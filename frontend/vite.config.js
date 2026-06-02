import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev server proxies API/WS/media to the FastAPI backend so the SPA can use
// same-origin relative paths (matching the nginx prod config). Production build
// is static; nginx handles the proxying there.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy: {
      '/api': { target: 'http://localhost:8000', changeOrigin: true },
      '/media': { target: 'http://localhost:8000', changeOrigin: true },
      '/ws': { target: 'ws://localhost:8000', ws: true },
    },
  },
  build: {
    outDir: 'build',
    // Split vendor and per-tab chunks so the initial load only ships the
    // scanner view; manager tabs are fetched on demand via React.lazy.
    rollupOptions: {
      output: {
        manualChunks: {
          'react-vendor': ['react', 'react-dom'],
        },
      },
    },
  },
});
