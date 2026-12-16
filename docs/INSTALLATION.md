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

## 2. Building & Loading the Chromium Extension (Chrome / Microsoft Edge / Brave)

1. Build and verify the Manifest V3 bundle (or run `npm run build` to build both the web app and extension):
   ```bash
   npm run build:extension
   npm run verify:extension
   ```
   This writes a clean zero-BOM `manifest.json` at the root of `dist-extension/` alongside `background.js`, `content.js`, `popup.html`, `index.html`, `assets/`, and all PNG icons (`16x16`, `32x32`, `48x48`, `128x128`), and validates every manifest resource path.
2. Open Google Chrome or Microsoft Edge and navigate to `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode** (top-right in Chrome, bottom-left or left sidebar in Edge).
4. Click **Load unpacked** and select the **`dist-extension/`** folder specifically.
   > **Important:** Do **not** select the top-level `SENTINEL-X-SECURITY/` repository folder or the `dist/` web-only folder. `dist-extension/` is the self-contained Chromium extension root containing `manifest.json`.
5. Pin **SENTINEL X SECURITY** to your browser toolbar to use the popup, context menu URL scanner, download monitor, and full dashboard.

### Troubleshooting: `Error: Manifest file is missing or unreadable`

- **Wrong folder selected:** Make sure you chose `SENTINEL-X-SECURITY/dist-extension` (where `manifest.json` lives at the folder root), not the repository root or `dist/`.
- **Extension bundle not built or incomplete:** Run `npm install && npm run build:extension && npm run verify:extension` from the repository root, then click **Load unpacked** again and pick `dist-extension/`.
- **Extracted ZIP nesting:** If you downloaded a ZIP from GitHub (`SENTINEL-X-SECURITY-main.zip`), extract it first and browse inside to select the inner `dist-extension/` folder.

