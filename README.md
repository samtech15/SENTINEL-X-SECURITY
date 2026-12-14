# SENTINEL X SECURITY — Advanced Intelligence Edition

**Developer & Creator:** SamAbdennourTECH  
**Tagline:** DETECT. ANALYZE. PROTECT.

SENTINEL X SECURITY is a privacy-first Chromium Manifest V3 browser extension and enterprise SOC intelligence workspace combining real-time URL inspection, website protection, Download Guard, Privacy Shield, Global Threat Radar, Digital Forensics Lab, and an AI-assisted defensive analyst.

## Key Capabilities

1. **Control Center & Web Intelligence**: URL normalization, domain/subdomain/TLD extraction, IDN/Punycode & mixed-script homograph checks, lookalike brand detection, IP literal alerts, and live DOM security signal analysis.
2. **Digital Forensics Lab**: SSRF-hardened redirect chain tracing, TLS X.509 certificate inspection, DNS & RDAP domain registration lookups, HTTP security header checks, observed-fact vs analytical-conclusion separation, and PDF/JSON/CSV report export.
3. **Download Guard**: Local Web Crypto SHA-256 hashing (zero automatic file uploads), risky executable & double-extension spoofing detection, and consent-gated VirusTotal hash lookup.
4. **Privacy Shield**: Disconnect-aligned advertising, analytics, social, and fingerprinting-script classification with configurable per-site/domain exceptions.
5. **Global Threat Radar**: Interactive vector world map powered by D3 + TopoJSON (`world-atlas`) displaying verified public feed indicators with explicit geographic precision labeling and zero fabricated markers.
6. **Sentinel AI**: Server-side `@google/genai` (`gemini-4-hydrogen`) analyst protected against prompt injection using strict `<untrusted_evidence_data>` delimiters and explicit user consent.
7. **SOC Command Center & Security Archive**: Real-time data-driven analytics, deduplicated security event triage (`NEW`, `INVESTIGATING`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`), notification center, local audit trail, and IndexedDB history with JSON/CSV export.
8. **Localization & Themes**: Full support for English, French, and Arabic (including RTL layout) plus Dark Intelligence and Light modes.

## Project Structure

- `src/background/` — Manifest V3 service worker (tab monitoring, context menu, downloads, notifications)
- `src/content/` — Passive page signal monitor
- `src/popup/` — Browser action popup UI
- `src/pages/` — All 10 dashboard modules
- `src/scanners/` & `src/intelligence/` — URL engine, calibrated risk scoring, unified correlation engine
- `src/downloads/` & `src/privacy/` — Download Guard & Privacy Shield
- `src/storage/` — IndexedDB & safe settings persistence
- `backend/` — Express proxy, SSRF guard, threat provider integrations, forensics inspector, Sentinel AI
- `tests/` & `backend/tests/` — Automated Vitest unit and integration suites
- `docs/` — Installation (`INSTALL_EXTENSION.md`), Owner Setup Guide (`ENVIRONMENT_SETUP_GUIDE.md`), API configuration, and Privacy Policy documentation

## Commands

```bash
npm install
npm run dev              # Starts full-stack Express + Vite server on port 3000
npm run test             # Runs automated Vitest suite
npm run lint             # Runs TypeScript type-checking
npm run build            # Builds web platform into dist/
npm run build:extension  # Builds Manifest V3 extension into dist-extension/
```
