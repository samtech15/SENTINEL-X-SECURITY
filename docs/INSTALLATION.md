# Installation Guide — SENTINEL X SECURITY

## 1. Running the Full-Stack SOC Web Platform

1. Install dependencies:
   ```bash
   npm install
   ```
2. Configure optional server-side environment variables in your environment secrets (see `docs/API_CONFIGURATION.md`).
3. Start the development server:
   ```bash
   npm run dev
   ```
   The application listens on `http://localhost:3000`.

## 2. Building & Loading the Chromium Extension (Chrome / Edge / Brave)

1. Build the Manifest V3 bundle:
   ```bash
   npm run build:extension
   ```
   This compiles `manifest.json`, `background.js`, `content.js`, `popup.html`, `index.html`, and all PNG icons (`16x16`, `32x32`, `48x48`, `128x128`) into `dist-extension/`.
2. Open Chrome or Microsoft Edge and navigate to `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode**.
4. Click **Load unpacked** and select the `dist-extension/` directory.
5. Pin **SENTINEL X SECURITY** to your browser toolbar to use the popup, context menu URL scanner, download monitor, and full dashboard.
