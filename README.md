<p align="center">
  <img src="docs/assets/sentinel-x-banner.jpg" alt="SENTINEL X SECURITY — Enterprise Cyber Defense & SOC Platform" width="100%" />
</p>

# SENTINEL X SECURITY — Advanced Intelligence Edition

**Developer & Creator:** SamAbdennourTECH ([GitHub Profile](https://github.com/samtech15))  
**Repository:** [https://github.com/samtech15/SENTINEL-X-SECURITY](https://github.com/samtech15/SENTINEL-X-SECURITY)  
**Tagline:** DETECT. ANALYZE. PROTECT.  
**License:** Proprietary — All Rights Reserved (`© 2026 SamAbdennourTECH`)

SENTINEL X SECURITY is a privacy-first Chromium Manifest V3 browser extension and enterprise SOC intelligence workspace combining real-time URL inspection, website protection, Download Guard, network-level Privacy Shield (`declarativeNetRequest`), Global Threat Radar, Digital Forensics Lab, and an AI-assisted defensive analyst.

---

## Key Capabilities

1. **Control Center & Web Intelligence**: URL normalization, domain/subdomain/TLD extraction, IDN/Punycode & mixed-script homograph checks, lookalike brand detection, IP literal alerts, and live DOM/resource signal analysis.
2. **Digital Forensics Lab**: SSRF-hardened redirect chain tracing, TLS X.509 certificate inspection, DNS & RDAP domain registration lookups, HTTP security header checks, observed-fact vs analytical-conclusion separation, and PDF/JSON/CSV report export.
3. **Download Guard**: Local Web Crypto SHA-256 hashing (zero automatic file uploads), risky executable & double-extension spoofing detection, and consent-gated VirusTotal hash lookup.
4. **Privacy Shield**: Real Chromium MV3 network-level tracker blocking (`declarativeNetRequest`) aligned with Disconnect rules plus configurable per-site exceptions.
5. **Global Threat Radar**: Interactive vector world map powered by D3 + TopoJSON (`world-atlas`) displaying verified public feed indicators with explicit geographic precision labeling and zero fabricated markers.
6. **Zero-Key Public Threat Intelligence**: Built-in live phishing and botnet feeds via OpenPhish, PhishStats REST API, Phishing.Database, PhishTank public CSV, URLhaus, and Feodo Tracker.
7. **Sentinel AI**: Server-side `@google/genai` (`gemini-4-hydrogen`) analyst protected against prompt injection using strict `<untrusted_evidence_data>` delimiters and explicit user consent.
8. **SOC Command Center, Security Archive & Developer Portal**: Real-time data-driven analytics, deduplicated security event triage, IndexedDB local history, Master Power Switch in the extension popup, and live GitHub repository integration.
9. **Localization & Themes**: Full support for English, French, and Arabic (including RTL layout) plus Dark Intelligence and Light modes.

---

## Project Structure

- `src/background/` — Manifest V3 service worker (tab monitoring, network tracker rules, downloads, context menu, master power switch)
- `src/content/` — Passive DOM, SPA & `PerformanceResourceTiming` page signal monitor
- `src/popup/` — Browser action popup UI with Master Power On/Off control & EN/FR/AR RTL support
- `src/pages/` — All 11 dashboard modules (including Developer & GitHub integration)
- `src/scanners/` & `src/intelligence/` — URL engine, calibrated risk scoring, unified correlation engine
- `src/downloads/` & `src/privacy/` — Download Guard & Privacy Shield
- `src/storage/` — IndexedDB & safe settings persistence
- `backend/` — Express proxy, SSRF guard, threat provider integrations, forensics inspector, Sentinel AI
- `tests/` & `backend/tests/` — Automated Vitest unit and integration suites
- `docs/` — Installation (`INSTALLATION.md`), Owner Setup Guide (`ENVIRONMENT_SETUP_GUIDE.md`), API configuration, and Privacy Policy documentation

---

## Commands & Extension Installation

```bash
npm install
npm run dev               # Starts full-stack Express + Vite server on port 3000
npm run test              # Runs automated Vitest suite
npm run lint              # Runs TypeScript type-checking
npm run build             # Builds web platform (dist/) and Manifest V3 extension (dist-extension/)
npm run build:web         # Builds web platform only into dist/ (sourcemaps disabled)
npm run build:extension   # Builds & verifies Manifest V3 extension into dist-extension/
npm run verify:extension  # Validates dist-extension/manifest.json and all referenced extension assets
```

To install the extension via **Load unpacked** in Chrome (`chrome://extensions`) or Microsoft Edge (`edge://extensions`), enable **Developer mode** and select the **`dist-extension/`** folder (not the repository root or `dist/`). See [`docs/INSTALLATION.md`](docs/INSTALLATION.md) for details.

---

## Intellectual Property & Anti-Cloning Notice

All source code, UI designs, custom emblem/banner artwork, Manifest V3 builds, and documentation are the exclusive property of **SamAbdennourTECH** (`© 2026 SamAbdennourTECH. All Rights Reserved.`).  
Cloning, rebranding, redistributing, or publishing derivative copies without prior written authorization is strictly prohibited. See [`LICENSE`](LICENSE) and [`COPYRIGHT.md`](COPYRIGHT.md) for full terms.
