# SENTINEL X SECURITY — Owner Configuration Guide (No Coding Required)

**Developer:** SamAbdennourTECH  
**Last Updated:** 2026

You do **not** need programming skills, terminal commands, or manual source-code edits to run **SENTINEL X SECURITY**. Everything sensitive stays securely on the server, and all core security tools plus free public threat feeds work out of the box.

---

## 1. What Works Automatically With Zero Setup

As soon as SENTINEL X SECURITY starts, these protections are already active:

- **URL Intelligence Engine**: URL normalization, domain/TLD analysis, IDN homograph & Punycode detection, lookalike brand detection, IP-literal checks, and credential phishing heuristics.
- **Free Public Threat Feeds (Zero API Key Needed)**:
  - **OpenPhish Community Feed**: Live phishing URL matching.
  - **abuse.ch URLhaus Public Feed**: Recent malware distribution URL checks and Global Threat Radar indicators.
  - **abuse.ch Feodo Tracker**: Active botnet command-and-control (C2) IP blocklist.
  - **DNS, RDAP & TLS Inspection**: Domain registration age, DNS resolution, redirect chain tracing, HTTP security headers, and SSL/TLS certificate inspection.
- **Download Guard**: Local SHA-256 checksum calculation in your browser, risky extension alerts, and double-extension detection (your files are never uploaded automatically).
- **Privacy Shield**: Disconnect-aligned ad, analytics, social, and fingerprinting tracker blocking.
- **Local Security Archive**: IndexedDB scan log, SOC event triage, and JSON/CSV/PDF report exports.

---

## 2. How to Add Optional Keys Without Touching Code

In AI Studio, secrets are stored safely in **Settings > Secrets** (never inside the browser extension or frontend UI).

1. Open **Settings > Secrets** in the AI Studio interface.
2. Click **Add Secret**.
3. Copy the **Exact Secret Name** from the table below and paste the key you created on the service's official website.
4. Inside the SENTINEL X SECURITY web app, open **Settings** and click **Verify Live Connections** to confirm everything is green.

---

## 3. Supported Services, Free vs. Paid Tiers & Official Links

| Feature | Exact Secret Name | Cost / Tier | Required? | Official Registration Link |
| :--- | :--- | :--- | :--- | :--- |
| **Sentinel AI Assistant** | `GEMINI_API_KEY` | **Free tier** + Paid pay-as-you-go | Optional *(needed only for AI Chat)* | [Get Gemini API Key (Google AI Studio)](https://aistudio.google.com/apikey) |
| **Google Safe Browsing (v4)** | `GOOGLE_SAFE_BROWSING_API_KEY` | **Free** (up to 10,000 checks/day) | Optional | 1. [Enable Safe Browsing API](https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com) → 2. [Create API Key under Credentials](https://console.cloud.google.com/apis/credentials) |
| **VirusTotal URL & File Hash Lookup** | `VIRUSTOTAL_API_KEY` | **Free public tier** (4 req/min) + Paid Enterprise | Optional | [Register at VirusTotal](https://www.virustotal.com/gui/join-us) |
| **AbuseIPDB Server IP Reputation** | `ABUSEIPDB_API_KEY` | **Free tier** (1,000 checks/day) + Paid plans | Optional | [Register at AbuseIPDB](https://www.abuseipdb.com/register) |
| **abuse.ch URLhaus Auth-Key** | `URLHAUS_AUTH_KEY` | **Free** (optional upgrade over public feed) | Optional | [abuse.ch Auth Portal](https://auth.abuse.ch/) |
| **Phishing Feeds (PhishStats, Phishing.Database, OpenPhish, PhishTank Public)** | *None Needed* | **Free (Zero Registration / Zero Key)** | **Automatic** | Built-in automatically (replaces PhishTank account registration) |

> **Important Honesty Guarantee:** If an optional API key is missing or a third-party feed is temporarily offline, SENTINEL X SECURITY will clearly tell you that the provider is **unconfigured** or **unavailable**—it will never fake a "safe" or "clean" result.

---

## 4. Built-In Readiness Check Inside the App

1. Open **Settings** from the left navigation rail.
2. Look at **Service Readiness & Automatic Configuration Check** at the top of the page.
3. Click **Verify Live Connections** to test OpenPhish, Feodo Tracker, URLhaus, RDAP, and confirm whether `GEMINI_API_KEY` is connected on the server.
4. Any missing optional key displays a plain-English explanation and a direct **Official Portal** button.
