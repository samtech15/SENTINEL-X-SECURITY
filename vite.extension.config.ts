import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import { defineConfig } from 'vite';

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss()],
  publicDir: 'public',
  define: {
    'import.meta.env.VITE_EXTENSION_API_URL': JSON.stringify(
      process.env.APP_URL || 'https://ais-dev-6expr4bun3cbzo42ml7yjv-349216314581.europe-west2.run.app'
    ),
  },
  build: {
    outDir: 'dist-extension',
    emptyOutDir: true,
    sourcemap: false,
    minify: 'esbuild',
    rollupOptions: {
      input: {
        index: path.resolve(__dirname, 'index.html'),
        popup: path.resolve(__dirname, 'popup.html'),
        background: path.resolve(__dirname, 'src/background/serviceWorker.ts'),
        content: path.resolve(__dirname, 'src/content/pageMonitor.ts'),
      },
      output: {
        entryFileNames: (chunkInfo) => {
          if (chunkInfo.name === 'background') return 'background.js';
          if (chunkInfo.name === 'content') return 'content.js';
          return 'assets/[name]-[hash].js';
        },
      },
    },
  },
});
