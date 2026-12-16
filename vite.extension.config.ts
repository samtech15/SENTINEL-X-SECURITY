import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import { defineConfig } from 'vite';
import { verifyExtensionDist } from './scripts/verify-extension.mjs';

export default defineConfig({
  base: './',
  plugins: [
    react(),
    tailwindcss(),
    {
      name: 'copy-and-verify-mv3-manifest',
      apply: 'build',
      closeBundle(error?: Error): void {
        if (error) return;
        const srcManifest = path.resolve(__dirname, 'public/manifest.json');
        const outDir = path.resolve(__dirname, 'dist-extension');
        const destManifest = path.join(outDir, 'manifest.json');
        if (!fs.existsSync(srcManifest)) {
          throw new Error(`Missing source extension manifest at ${srcManifest}`);
        }
        const parsed = JSON.parse(fs.readFileSync(srcManifest, 'utf8'));
        fs.mkdirSync(outDir, { recursive: true });
        fs.writeFileSync(destManifest, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
        verifyExtensionDist(outDir);
      },
    },
  ],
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
