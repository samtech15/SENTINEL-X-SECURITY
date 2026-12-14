import type { ConfigurationAuditReport, ServiceConfigAuditItem } from '../../src/types/security';
import { getFeodoTrackerFeed, getOpenPhishFeed, getPhishingDatabaseDomains } from './publicFeeds';
import { fetchWithTimeout } from '../middleware/rateLimitAndCache';

export function buildConfigurationAudit(): ConfigurationAuditReport {
  const hasGemini = Boolean(process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY');
  const hasGsb = Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim());
  const hasVt = Boolean(process.env.VIRUSTOTAL_API_KEY?.trim());
  const hasAbuse = Boolean(process.env.ABUSEIPDB_API_KEY?.trim());
  const hasUrlhausKey = Boolean(process.env.URLHAUS_AUTH_KEY?.trim());
  const hasPhishTank = Boolean(process.env.PHISHTANK_APP_KEY?.trim());

  const services: ServiceConfigAuditItem[] = [
    {
      id: 'local_core',
      displayName: 'Core URL, Download & Privacy Engine',
      envVar: null,
      required: true,
      tier: 'Free (Built-In)',
      configured: true,
      statusLabel: 'Active Automatically',
      plainExplanation:
        'Runs directly inside SENTINEL X with zero external accounts needed: URL normalization, IDN homograph checks, lookalike detection, local SHA-256 hashing, and Disconnect tracker rules.',
      registrationUrl: null,
      setupInstruction: 'No action needed — works automatically.',
    },
    {
      id: 'free_public_feeds',
      displayName: 'Free Public Threat Feeds (URLhaus, OpenPhish, Feodo Tracker, DNS/RDAP)',
      envVar: null,
      required: false,
      tier: 'Free (No Key Needed)',
      configured: true,
      statusLabel: 'Active Automatically',
      plainExplanation:
        'Provides live malware URL, phishing feed, botnet C2 IP, TLS certificate, and domain registration intelligence without requiring any paid subscription or API key.',
      registrationUrl: null,
      setupInstruction: 'No action needed — works automatically when external lookup consent is turned on in Settings.',
    },
    {
      id: 'gemini_ai',
      displayName: 'Sentinel AI Security Assistant (Gemini)',
      envVar: 'GEMINI_API_KEY',
      required: false,
      tier: 'Free Tier & Paid Plans',
      configured: hasGemini,
      statusLabel: hasGemini ? 'Connected on Server' : 'Not Connected (Needed Only for AI Chat)',
      plainExplanation: hasGemini
        ? 'Sentinel AI is connected and ready to explain scan evidence and security risks.'
        : 'All scanners, Forensics Lab, Threat Radar, and Download Guard work normally without this key. Only the Sentinel AI chat assistant needs it.',
      registrationUrl: 'https://aistudio.google.com/apikey',
      setupInstruction:
        'Open Google AI Studio, click "Create API key", copy it, and paste it into Settings > Secrets as GEMINI_API_KEY.',
    },
    {
      id: 'google_safe_browsing',
      displayName: 'Google Safe Browsing (v4)',
      envVar: 'GOOGLE_SAFE_BROWSING_API_KEY',
      required: false,
      tier: 'Free Tier (10,000 checks/day)',
      configured: hasGsb,
      statusLabel: hasGsb ? 'Connected on Server' : 'Optional — Not Connected',
      plainExplanation:
        'Adds Google’s known unsafe website and social engineering database as an extra check alongside OpenPhish, PhishTank public feed, and URLhaus.',
      registrationUrl: 'https://console.cloud.google.com/apis/credentials',
      setupInstruction:
        '1) Enable Safe Browsing API in Google Cloud Library, 2) Open APIs & Services > Credentials, click "+ Create Credentials > API key", 3) Add it in Settings > Secrets as GOOGLE_SAFE_BROWSING_API_KEY (100% optional).',
    },
    {
      id: 'virustotal',
      displayName: 'VirusTotal Reputation & File Hash Lookup',
      envVar: 'VIRUSTOTAL_API_KEY',
      required: false,
      tier: 'Free Tier (4/min) & Paid Enterprise',
      configured: hasVt,
      statusLabel: hasVt ? 'Connected on Server' : 'Optional — Not Connected',
      plainExplanation:
        'Enables multi-engine URL reputation and Download Guard SHA-256 hash lookups (files are never uploaded automatically).',
      registrationUrl: 'https://www.virustotal.com/gui/join-us',
      setupInstruction:
        'Create a free VirusTotal account, copy your API key from your profile menu, and add it to Settings > Secrets as VIRUSTOTAL_API_KEY.',
    },
    {
      id: 'abuseipdb',
      displayName: 'AbuseIPDB IP Reputation',
      envVar: 'ABUSEIPDB_API_KEY',
      required: false,
      tier: 'Free Tier (1,000/day) & Paid Plans',
      configured: hasAbuse,
      statusLabel: hasAbuse ? 'Connected on Server' : 'Optional — Not Connected',
      plainExplanation:
        'Adds IP abuse confidence scores for resolved website servers alongside the free Feodo Tracker botnet list.',
      registrationUrl: 'https://www.abuseipdb.com/register',
      setupInstruction:
        'Register for a free AbuseIPDB account, generate an APIv2 key, and add it to Settings > Secrets as ABUSEIPDB_API_KEY.',
    },
    {
      id: 'urlhaus_auth',
      displayName: 'URLhaus Authenticated Key (abuse.ch)',
      envVar: 'URLHAUS_AUTH_KEY',
      required: false,
      tier: 'Free (Registration Optional)',
      configured: hasUrlhausKey,
      statusLabel: hasUrlhausKey ? 'Connected on Server' : 'Optional — Public Feed Already Active',
      plainExplanation:
        'URLhaus already works for free without a key. Adding an Auth-Key increases reliability for higher lookup volumes.',
      registrationUrl: 'https://auth.abuse.ch/',
      setupInstruction:
        'Sign in at auth.abuse.ch to generate a free Auth-Key and add it to Settings > Secrets as URLHAUS_AUTH_KEY.',
    },
    {
      id: 'phishtank',
      displayName: 'Multi-Source Zero-Key Phishing Feeds (PhishStats, Phishing.Database & PhishTank Public)',
      envVar: null,
      required: false,
      tier: 'Free Public Feeds (No Key / No Account Needed)',
      configured: true,
      statusLabel: hasPhishTank ? 'Active + Legacy Key' : 'Active Automatically (Zero Account)',
      plainExplanation:
        'Replaces the closed PhishTank registration system with three zero-key sources automatically: PhishStats REST API, Phishing.Database active domains list, and PhishTank hourly public CSV.',
      registrationUrl: null,
      setupInstruction:
        'No account or API key required — active automatically alongside OpenPhish.',
    },
  ];

  const optionalKeysConnected = [hasGemini, hasGsb, hasVt, hasAbuse, hasUrlhausKey].filter(Boolean).length;
  const overallReadiness =
    optionalKeysConnected === 5
      ? 'fully_configured'
      : hasGemini
        ? 'ready_with_ai'
        : 'ready_core_and_free_feeds';

  const headline =
    overallReadiness === 'fully_configured'
      ? 'All built-in protections, free public threat feeds, Sentinel AI, and optional reputation providers are connected.'
      : overallReadiness === 'ready_with_ai'
        ? 'Built-in protection, free public threat feeds, and Sentinel AI are active. Optional reputation APIs can be added anytime.'
        : 'Built-in protection and free public threat feeds are active automatically. Add GEMINI_API_KEY in Settings > Secrets if you want to enable Sentinel AI.';

  return {
    checkedAt: new Date().toISOString(),
    overallReadiness,
    headline,
    missingOptionalCount: 5 - optionalKeysConnected,
    services,
  };
}

export async function verifyLiveServiceConnections(): Promise<{
  checkedAt: string;
  results: Array<{
    service: string;
    ok: boolean;
    message: string;
  }>;
}> {
  const checkedAt = new Date().toISOString();
  const [openPhish, phishingDb, phishStatsCheck, feodo, urlhausCheck, rdapCheck] = await Promise.all([
    getOpenPhishFeed().then((f) => ({
      service: 'OpenPhish Community Feed (Free · No Key)',
      ok: !f.unavailableReason && f.urls.size > 0,
      message: f.unavailableReason
        ? `Unreachable: ${f.unavailableReason}`
        : `Connected (${f.urls.size} active phishing URLs cached).`,
    })),
    getPhishingDatabaseDomains().then((f) => ({
      service: 'Phishing.Database Active Domains (Free · No Key)',
      ok: !f.unavailableReason && f.domains.size > 0,
      message: f.unavailableReason
        ? `Unreachable: ${f.unavailableReason}`
        : `Connected (${f.domains.size.toLocaleString()} active phishing domains cached).`,
    })),
    fetchWithTimeout(
      'https://api.phishstats.info/api/phishing?_size=1',
      { method: 'GET', headers: { Accept: 'application/json', 'User-Agent': 'sentinel-x-security/1.0' } },
      5000
    )
      .then((r) => ({
        service: 'PhishStats Public REST API (Free · No Key)',
        ok: r.ok,
        message: r.ok ? 'Connected and responding normally.' : `Returned HTTP ${r.status}.`,
      }))
      .catch((err) => ({
        service: 'PhishStats Public REST API (Free · No Key)',
        ok: false,
        message: `Unreachable (${err instanceof Error ? err.message : 'network error'}).`,
      })),
    getFeodoTrackerFeed().then((f) => ({
      service: 'Feodo Tracker Botnet Feed (Free · No Key)',
      ok: !f.unavailableReason && f.byIp.size > 0,
      message: f.unavailableReason
        ? `Unreachable: ${f.unavailableReason}`
        : `Connected (${f.byIp.size} active C2 IPs cached).`,
    })),
    fetchWithTimeout(
      'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/5/',
      { method: 'GET' },
      5000
    )
      .then((r) => ({
        service: 'URLhaus Public API (Free · No Key)',
        ok: r.ok,
        message: r.ok ? 'Connected and responding normally.' : `Returned HTTP ${r.status}.`,
      }))
      .catch((err) => ({
        service: 'URLhaus Public API (Free · No Key)',
        ok: false,
        message: `Unreachable (${err instanceof Error ? err.message : 'network error'}).`,
      })),
    fetchWithTimeout('https://rdap.org/domain/example.org', { method: 'GET' }, 4500)
      .then((r) => ({
        service: 'RDAP Public Domain Registry (Free · No Key)',
        ok: r.ok,
        message: r.ok ? 'Connected and responding normally.' : `Returned HTTP ${r.status}.`,
      }))
      .catch((err) => ({
        service: 'RDAP Public Domain Registry (Free · No Key)',
        ok: false,
        message: `Unreachable (${err instanceof Error ? err.message : 'network error'}).`,
      })),
  ]);

  const geminiConfigured = Boolean(
    process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
  );

  return {
    checkedAt,
    results: [
      openPhish,
      phishingDb,
      phishStatsCheck,
      feodo,
      urlhausCheck,
      rdapCheck,
      {
        service: 'Sentinel AI (Gemini API)',
        ok: geminiConfigured,
        message: geminiConfigured
          ? 'API key is configured on the server.'
          : 'GEMINI_API_KEY is not set in Settings > Secrets yet (optional unless using AI Chat).',
      },
    ],
  };
}
