# API & Threat Provider Configuration Guide

SENTINEL X SECURITY protects all API credentials strictly on the backend server. Secrets are never bundled into the browser extension or client JavaScript.

## Environment Variables (Server-Side Only)

| Variable | Provider | Purpose | Required |
| --- | --- | --- | --- |
| `GEMINI_API_KEY` | Gemini API (`@google/genai`) | Powers Sentinel AI Assistant (`gemini-4-hydrogen`) | Required for Sentinel AI |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing v4 | Known unsafe URL & phishing checks | Optional |
| `VIRUSTOTAL_API_KEY` | VirusTotal v3 | URL reputation & SHA-256 download hash lookups | Optional |
| `URLHAUS_AUTH_KEY` | URLhaus (abuse.ch) | Authenticated malware URL lookups & radar feed | Optional |
| `ABUSEIPDB_API_KEY` | AbuseIPDB v2 | IP abuse confidence scoring | Optional |
| `PHISHTANK_APP_KEY` | PhishTank | Community phishing verification | Optional |

## Rate Limiting, Caching & Failure Handling

- All `/api/*` endpoints enforce sliding-window rate limits and upstream request timeouts (4s–6s).
- Provider lookup results are cached in memory with a 5–10 minute TTL to respect upstream quotas.
- If any provider is unconfigured, rate-limited, or unreachable, the scanner reports its exact status (`unavailable`, `rate_limited`, or `error`) without failing the overall local inspection or fabricating results.
