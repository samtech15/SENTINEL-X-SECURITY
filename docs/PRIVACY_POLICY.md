# Privacy Policy — SENTINEL X SECURITY

**Product Owner:** SamAbdennourTECH  
**Principle:** Local-First, Privacy-by-Design

## 1. Local Data Processing
- URL normalization, IDN/Punycode checks, lookalike detection, and Disconnect-aligned tracker classification run locally in the browser.
- Scan history, download inspection records, privacy reports, SOC events, and audit logs are stored locally in IndexedDB and browser extension storage.

## 2. Explicit Consent Controls
- **External Threat Lookups:** No URL or SHA-256 file hash is transmitted to external reputation APIs unless the user explicitly enables *External Threat Lookups Consent* in Settings.
- **Sentinel AI Analysis:** Scan context is never sent to AI services without explicit user consent.
- **Zero Automatic File Uploads:** Download Guard computes SHA-256 digests locally using Web Crypto and never uploads user files automatically.

## 3. Data Minimization & Deletion
- Sentinel X does not collect hidden browsing history, visitor IP analytics, or telemetry.
- Users can configure retention windows (7, 30, or 90 days) or erase all local records immediately via **Security Archive > Clear Local History**.
