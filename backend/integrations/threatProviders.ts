import crypto from 'crypto';
import type {
  ProviderId,
  ProviderStatusInfo,
  UnifiedEvidenceItem,
} from '../../src/types/security';
import { TtlCache, fetchWithTimeout } from '../middleware/rateLimitAndCache';
import {
  checkFeodoBotnetIp,
  checkOpenPhishUrl,
  checkPhishStatsUrl,
  checkPhishTankPublicUrl,
  checkPhishingDatabaseUrl,
} from './publicFeeds';

export interface ProviderCheckResult {
  provider: ProviderId;
  name: string;
  status: 'ok' | 'unavailable' | 'skipped_no_consent' | 'rate_limited' | 'error';
  verdict: string;
  checkedAt: string;
  evidence: UnifiedEvidenceItem[];
}

const providerCache = new TtlCache<ProviderCheckResult>();

export function getProvidersHealth(): ProviderStatusInfo[] {
  const now = new Date().toISOString();
  const hasGsb = Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim());
  const hasVt = Boolean(process.env.VIRUSTOTAL_API_KEY?.trim());
  const hasUrlhausKey = Boolean(process.env.URLHAUS_AUTH_KEY?.trim());
  const hasAbuse = Boolean(process.env.ABUSEIPDB_API_KEY?.trim());
  const hasPhishTank = Boolean(process.env.PHISHTANK_APP_KEY?.trim());

  return [
    {
      id: 'local_heuristics',
      name: 'Sentinel X Local Heuristics',
      purpose: 'URL normalization, IDN/Punycode, lookalike, and structural risk inspection',
      requiresKey: false,
      configured: true,
      health: 'configured',
      lastCheckedAt: now,
      note: 'Runs locally with zero external data transmission.',
    },
    {
      id: 'dns_rdap_tls',
      name: 'DNS / RDAP / TLS Inspector',
      purpose: 'Live DNS resolution, RDAP domain registration metadata, and TLS certificate validation',
      requiresKey: false,
      configured: true,
      health: 'public_feed',
      lastCheckedAt: now,
      note: 'Queries public DNS/RDAP and performs direct TLS handshakes with SSRF protection.',
    },
    {
      id: 'google_safe_browsing',
      name: 'Google Safe Browsing (v4)',
      purpose: 'Known unsafe URL, malware, and social engineering detection',
      requiresKey: true,
      configured: hasGsb,
      health: hasGsb ? 'configured' : 'unconfigured',
      lastCheckedAt: now,
      note: hasGsb
        ? 'Server-side API key active.'
        : 'Server key not set (GOOGLE_SAFE_BROWSING_API_KEY).',
    },
    {
      id: 'virustotal',
      name: 'VirusTotal (v3)',
      purpose: 'URL, domain, IP, and file SHA-256 hash reputation intelligence',
      requiresKey: true,
      configured: hasVt,
      health: hasVt ? 'configured' : 'unconfigured',
      lastCheckedAt: now,
      note: hasVt
        ? 'Server-side API key active. File hash lookups only; files are never auto-uploaded.'
        : 'Server key not set (VIRUSTOTAL_API_KEY).',
    },
    {
      id: 'urlhaus',
      name: 'URLhaus (abuse.ch)',
      purpose: 'Malware distribution URL and host intelligence',
      requiresKey: false,
      configured: true,
      health: hasUrlhausKey ? 'configured' : 'public_feed',
      lastCheckedAt: now,
      note: hasUrlhausKey
        ? 'Authenticated URLhaus feed active.'
        : 'Uses public URLhaus v1 lookup endpoint when consent is granted.',
    },
    {
      id: 'phishtank',
      name: 'PhishTank',
      purpose: 'Community-verified phishing URL verification',
      requiresKey: false,
      configured: true,
      health: hasPhishTank ? 'configured' : 'public_feed',
      lastCheckedAt: now,
      note: hasPhishTank
        ? 'Legacy PhishTank app key configured on server.'
        : 'Uses free PhishTank hourly public feed automatically (new API key registrations are closed by PhishTank).',
    },
    {
      id: 'abuseipdb',
      name: 'AbuseIPDB (v2)',
      purpose: 'IP address abuse confidence scoring and report freshness',
      requiresKey: true,
      configured: hasAbuse,
      health: hasAbuse ? 'configured' : 'unconfigured',
      lastCheckedAt: now,
      note: hasAbuse
        ? 'Server-side API key active.'
        : 'Server key not set (ABUSEIPDB_API_KEY).',
    },
    {
      id: 'openphish_feed',
      name: 'OpenPhish Community Feed',
      purpose: 'Free zero-key public phishing URL feed',
      requiresKey: false,
      configured: true,
      health: 'public_feed',
      lastCheckedAt: now,
      note: 'Free public feed — works automatically when external lookup consent is active.',
    },
    {
      id: 'phishstats',
      name: 'PhishStats REST API',
      purpose: 'Free zero-key real-time phishing intelligence API (replaces PhishTank key)',
      requiresKey: false,
      configured: true,
      health: 'public_feed',
      lastCheckedAt: now,
      note: 'Works with zero registration or API key (50 anonymous queries/day cached 15m).',
    },
    {
      id: 'phishing_database',
      name: 'Phishing.Database (GitHub Active Feed)',
      purpose: 'Free zero-key continuously updated active phishing domain feed',
      requiresKey: false,
      configured: true,
      health: 'public_feed',
      lastCheckedAt: now,
      note: 'Works with zero registration, zero API key, and zero daily quota limits.',
    },
    {
      id: 'feodo_tracker',
      name: 'Feodo Tracker (abuse.ch)',
      purpose: 'Free zero-key botnet C2 IP blocklist',
      requiresKey: false,
      configured: true,
      health: 'public_feed',
      lastCheckedAt: now,
      note: 'Free public botnet C2 IP feed — works automatically when external lookup consent is active.',
    },
    {
      id: 'disconnect_lists',
      name: 'Disconnect Tracker Intelligence',
      purpose: 'Advertising, analytics, and social tracker domain classification',
      requiresKey: false,
      configured: true,
      health: 'configured',
      lastCheckedAt: now,
      note: 'Embedded local Disconnect-aligned rule list.',
    },
  ];
}

async function queryGoogleSafeBrowsing(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'google_safe_browsing',
      name: 'Google Safe Browsing',
      status: 'unavailable',
      verdict: 'Provider key not configured on server',
      checkedAt,
      evidence: [],
    };
  }

  try {
    const resp = await fetchWithTimeout(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'sentinel-x-security', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: targetUrl }],
          },
        }),
      },
      5500
    );

    if (resp.status === 429) {
      return {
        provider: 'google_safe_browsing',
        name: 'Google Safe Browsing',
        status: 'rate_limited',
        verdict: 'API rate limit reached',
        checkedAt,
        evidence: [],
      };
    }
    if (!resp.ok) {
      return {
        provider: 'google_safe_browsing',
        name: 'Google Safe Browsing',
        status: 'error',
        verdict: `Upstream HTTP ${resp.status}`,
        checkedAt,
        evidence: [],
      };
    }

    const data = (await resp.json()) as { matches?: Array<{ threatType: string; platformType: string }> };
    const matches = data.matches ?? [];
    if (matches.length === 0) {
      return {
        provider: 'google_safe_browsing',
        name: 'Google Safe Browsing',
        status: 'ok',
        verdict: 'No threat matches returned',
        checkedAt,
        evidence: [],
      };
    }

    const evidence: UnifiedEvidenceItem[] = matches.map((m, idx) => ({
      id: `gsb-${Date.now()}-${idx}`,
      dedupeKey: `gsb:${m.threatType}:${targetUrl}`,
      source: 'google_safe_browsing',
      sourceLabel: 'Google Safe Browsing',
      category: m.threatType === 'SOCIAL_ENGINEERING' ? 'phishing' : 'malware',
      severity: 'CRITICAL_RISK',
      confidence: 95,
      title: `Google Safe Browsing: ${m.threatType}`,
      evidence: `Matched ${m.threatType} on platform ${m.platformType}`,
      observedFact: `Safe Browsing API v4 returned match ${m.threatType}.`,
      timestamp: checkedAt,
      providerStatus: 'ok',
      independent: true,
    }));

    return {
      provider: 'google_safe_browsing',
      name: 'Google Safe Browsing',
      status: 'ok',
      verdict: `${matches.length} threat match(es) detected`,
      checkedAt,
      evidence,
    };
  } catch (err) {
    return {
      provider: 'google_safe_browsing',
      name: 'Google Safe Browsing',
      status: 'error',
      verdict: err instanceof Error ? err.message : 'Request failed',
      checkedAt,
      evidence: [],
    };
  }
}

async function queryVirusTotalUrl(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'virustotal',
      name: 'VirusTotal',
      status: 'unavailable',
      verdict: 'Provider key not configured on server',
      checkedAt,
      evidence: [],
    };
  }

  try {
    const urlId = Buffer.from(targetUrl).toString('base64url');
    const resp = await fetchWithTimeout(
      `https://www.virustotal.com/api/v3/urls/${urlId}`,
      {
        method: 'GET',
        headers: { 'x-apikey': apiKey },
      },
      6000
    );

    if (resp.status === 404) {
      return {
        provider: 'virustotal',
        name: 'VirusTotal',
        status: 'ok',
        verdict: 'No prior VirusTotal report for exact URL',
        checkedAt,
        evidence: [],
      };
    }
    if (resp.status === 429) {
      return {
        provider: 'virustotal',
        name: 'VirusTotal',
        status: 'rate_limited',
        verdict: 'VirusTotal quota limit reached',
        checkedAt,
        evidence: [],
      };
    }
    if (!resp.ok) {
      return {
        provider: 'virustotal',
        name: 'VirusTotal',
        status: 'error',
        verdict: `Upstream HTTP ${resp.status}`,
        checkedAt,
        evidence: [],
      };
    }

    const data = (await resp.json()) as {
      data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number } } };
    };
    const stats = data.data?.attributes?.last_analysis_stats;
    const malicious = stats?.malicious ?? 0;
    const suspicious = stats?.suspicious ?? 0;

    if (malicious === 0 && suspicious === 0) {
      return {
        provider: 'virustotal',
        name: 'VirusTotal',
        status: 'ok',
        verdict: `0 malicious / 0 suspicious (${stats?.harmless ?? 0} harmless)`,
        checkedAt,
        evidence: [],
      };
    }

    const severity = malicious >= 3 ? 'CRITICAL_RISK' : malicious >= 1 ? 'HIGH_RISK' : 'MEDIUM_RISK';
    const evidence: UnifiedEvidenceItem[] = [
      {
        id: `vt-url-${Date.now()}`,
        dedupeKey: `virustotal:${targetUrl}`,
        source: 'virustotal',
        sourceLabel: 'VirusTotal',
        category: 'malware',
        severity,
        confidence: malicious >= 3 ? 92 : 76,
        title: `VirusTotal flagged URL (${malicious} malicious, ${suspicious} suspicious)`,
        evidence: `Engine breakdown: ${malicious} malicious, ${suspicious} suspicious, ${stats?.harmless ?? 0} harmless.`,
        observedFact: `VirusTotal v3 report lists ${malicious} malicious and ${suspicious} suspicious engine verdicts.`,
        timestamp: checkedAt,
        providerStatus: 'ok',
        independent: true,
      },
    ];

    return {
      provider: 'virustotal',
      name: 'VirusTotal',
      status: 'ok',
      verdict: `${malicious} malicious / ${suspicious} suspicious`,
      checkedAt,
      evidence,
    };
  } catch (err) {
    return {
      provider: 'virustotal',
      name: 'VirusTotal',
      status: 'error',
      verdict: err instanceof Error ? err.message : 'Request failed',
      checkedAt,
      evidence: [],
    };
  }
}

async function queryUrlhaus(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  try {
    const body = new URLSearchParams({ url: targetUrl });
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
    };
    const authKey = process.env.URLHAUS_AUTH_KEY?.trim();
    if (authKey) headers['Auth-Key'] = authKey;

    const resp = await fetchWithTimeout(
      'https://urlhaus-api.abuse.ch/v1/url/',
      {
        method: 'POST',
        headers,
        body: body.toString(),
      },
      5500
    );

    if (!resp.ok) {
      return {
        provider: 'urlhaus',
        name: 'URLhaus',
        status: 'error',
        verdict: `Upstream HTTP ${resp.status}`,
        checkedAt,
        evidence: [],
      };
    }

    const data = (await resp.json()) as {
      query_status?: string;
      threat?: string;
      url_status?: string;
      tags?: string[];
    };

    if (data.query_status === 'no_results') {
      return {
        provider: 'urlhaus',
        name: 'URLhaus',
        status: 'ok',
        verdict: 'Not listed in URLhaus malware database',
        checkedAt,
        evidence: [],
      };
    }

    if (data.query_status === 'ok') {
      const evidence: UnifiedEvidenceItem[] = [
        {
          id: `urlhaus-${Date.now()}`,
          dedupeKey: `urlhaus:${targetUrl}`,
          source: 'urlhaus',
          sourceLabel: 'URLhaus (abuse.ch)',
          category: 'malware',
          severity: 'CRITICAL_RISK',
          confidence: 93,
          title: `URLhaus malware record (${data.threat ?? 'malware_download'})`,
          evidence: `Status: ${data.url_status ?? 'unknown'} | Tags: ${(data.tags ?? []).join(', ') || 'none'}`,
          observedFact: `URLhaus matched exact URL with status ${data.url_status ?? 'unknown'}.`,
          timestamp: checkedAt,
          providerStatus: 'ok',
          independent: true,
        },
      ];
      return {
        provider: 'urlhaus',
        name: 'URLhaus',
        status: 'ok',
        verdict: `Listed as ${data.threat ?? 'malware'} (${data.url_status ?? 'unknown'})`,
        checkedAt,
        evidence,
      };
    }

    return {
      provider: 'urlhaus',
      name: 'URLhaus',
      status: 'unavailable',
      verdict: `Query status: ${data.query_status ?? 'unknown'}`,
      checkedAt,
      evidence: [],
    };
  } catch (err) {
    return {
      provider: 'urlhaus',
      name: 'URLhaus',
      status: 'error',
      verdict: err instanceof Error ? err.message : 'Network error',
      checkedAt,
      evidence: [],
    };
  }
}

async function queryPhishTank(targetUrl: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const appKey = process.env.PHISHTANK_APP_KEY?.trim();
  if (!appKey) {
    const pub = await checkPhishTankPublicUrl(targetUrl);
    return {
      provider: 'phishtank',
      name: 'PhishTank (Public Feed)',
      status: pub.status,
      verdict: pub.verdict,
      checkedAt,
      evidence: pub.evidence,
    };
  }

  try {
    const params = new URLSearchParams({
      url: targetUrl,
      format: 'json',
      app_key: appKey,
    });
    const resp = await fetchWithTimeout(
      'https://checkurl.phishtank.com/checkurl/',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'phishtank/sentinel-x-security',
        },
        body: params.toString(),
      },
      5500
    );

    if (!resp.ok) {
      return {
        provider: 'phishtank',
        name: 'PhishTank',
        status: resp.status === 429 ? 'rate_limited' : 'error',
        verdict: `Upstream HTTP ${resp.status}`,
        checkedAt,
        evidence: [],
      };
    }

    const data = (await resp.json()) as {
      results?: { in_database?: boolean; valid?: boolean; verified?: boolean; phish_id?: string };
    };
    if (data.results?.in_database && data.results?.valid) {
      return {
        provider: 'phishtank',
        name: 'PhishTank',
        status: 'ok',
        verdict: `Verified phishing entry #${data.results.phish_id ?? 'unknown'}`,
        checkedAt,
        evidence: [
          {
            id: `phishtank-${Date.now()}`,
            dedupeKey: `phishtank:${targetUrl}`,
            source: 'phishtank',
            sourceLabel: 'PhishTank',
            category: 'phishing',
            severity: 'CRITICAL_RISK',
            confidence: data.results.verified ? 95 : 80,
            title: 'PhishTank verified phishing URL',
            evidence: `Phish ID: ${data.results.phish_id ?? 'N/A'} | Verified: ${String(Boolean(data.results.verified))}`,
            observedFact: 'PhishTank returned in_database=true and valid=true.',
            timestamp: checkedAt,
            providerStatus: 'ok',
            independent: true,
          },
        ],
      };
    }

    return {
      provider: 'phishtank',
      name: 'PhishTank',
      status: 'ok',
      verdict: 'Not present in active PhishTank verified list',
      checkedAt,
      evidence: [],
    };
  } catch (err) {
    return {
      provider: 'phishtank',
      name: 'PhishTank',
      status: 'error',
      verdict: err instanceof Error ? err.message : 'Request failed',
      checkedAt,
      evidence: [],
    };
  }
}

async function queryAbuseIpDb(ipAddress: string): Promise<ProviderCheckResult> {
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.ABUSEIPDB_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'abuseipdb',
      name: 'AbuseIPDB',
      status: 'unavailable',
      verdict: 'Provider key not configured on server',
      checkedAt,
      evidence: [],
    };
  }

  try {
    const resp = await fetchWithTimeout(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ipAddress)}&maxAgeInDays=90`,
      {
        method: 'GET',
        headers: {
          Key: apiKey,
          Accept: 'application/json',
        },
      },
      5500
    );

    if (resp.status === 429) {
      return {
        provider: 'abuseipdb',
        name: 'AbuseIPDB',
        status: 'rate_limited',
        verdict: 'Rate limit reached',
        checkedAt,
        evidence: [],
      };
    }
    if (!resp.ok) {
      return {
        provider: 'abuseipdb',
        name: 'AbuseIPDB',
        status: 'error',
        verdict: `Upstream HTTP ${resp.status}`,
        checkedAt,
        evidence: [],
      };
    }

    const data = (await resp.json()) as {
      data?: { abuseConfidenceScore?: number; totalReports?: number; lastReportedAt?: string };
    };
    const score = data.data?.abuseConfidenceScore ?? 0;
    const reports = data.data?.totalReports ?? 0;

    if (score < 25) {
      return {
        provider: 'abuseipdb',
        name: 'AbuseIPDB',
        status: 'ok',
        verdict: `Abuse confidence ${score}% (${reports} reports)`,
        checkedAt,
        evidence: [],
      };
    }

    return {
      provider: 'abuseipdb',
      name: 'AbuseIPDB',
      status: 'ok',
      verdict: `Abuse confidence ${score}% (${reports} reports)`,
      checkedAt,
      evidence: [
        {
          id: `abuseipdb-${Date.now()}`,
          dedupeKey: `abuseipdb:${ipAddress}`,
          source: 'abuseipdb',
          sourceLabel: 'AbuseIPDB',
          category: 'malicious_ip',
          severity: score >= 75 ? 'HIGH_RISK' : 'MEDIUM_RISK',
          confidence: Math.min(95, Math.max(50, score)),
          title: `AbuseIPDB reported host IP (${score}% abuse confidence)`,
          evidence: `IP ${ipAddress} has ${reports} report(s). Last reported: ${data.data?.lastReportedAt ?? 'N/A'}`,
          observedFact: `AbuseIPDB returned abuseConfidenceScore=${score} for resolved IP ${ipAddress}.`,
          timestamp: checkedAt,
          providerStatus: 'ok',
          independent: true,
        },
      ],
    };
  } catch (err) {
    return {
      provider: 'abuseipdb',
      name: 'AbuseIPDB',
      status: 'error',
      verdict: err instanceof Error ? err.message : 'Request failed',
      checkedAt,
      evidence: [],
    };
  }
}

export async function runExternalUrlProviders(options: {
  targetUrl: string;
  resolvedIp?: string;
  enabledProviders: Partial<Record<ProviderId, boolean>>;
  consentGranted: boolean;
}): Promise<ProviderCheckResult[]> {
  const { targetUrl, resolvedIp, enabledProviders, consentGranted } = options;
  const externalIds: Array<{ id: ProviderId; name: string }> = [
    { id: 'openphish_feed', name: 'OpenPhish Community Feed (Free)' },
    { id: 'phishstats', name: 'PhishStats REST API (Free · Zero-Key)' },
    { id: 'phishing_database', name: 'Phishing.Database Active Domains (Free · Zero-Key)' },
    { id: 'phishtank', name: 'PhishTank Public Feed (Free · Zero-Key)' },
    { id: 'feodo_tracker', name: 'Feodo Tracker Botnet C2 (Free)' },
    { id: 'urlhaus', name: 'URLhaus (Free Public API)' },
    { id: 'google_safe_browsing', name: 'Google Safe Browsing' },
    { id: 'virustotal', name: 'VirusTotal' },
    { id: 'abuseipdb', name: 'AbuseIPDB' },
  ];

  if (!consentGranted) {
    const now = new Date().toISOString();
    return externalIds.map((p) => ({
      provider: p.id,
      name: p.name,
      status: 'skipped_no_consent',
      verdict: 'Skipped (explicit external lookup consent not granted)',
      checkedAt: now,
      evidence: [],
    }));
  }

  const tasks = externalIds.map(async ({ id, name }): Promise<ProviderCheckResult> => {
    if (enabledProviders[id] === false) {
      return {
        provider: id,
        name,
        status: 'unavailable',
        verdict: 'Disabled in user settings',
        checkedAt: new Date().toISOString(),
        evidence: [],
      };
    }

    const useIpKey = id === 'abuseipdb' || id === 'feodo_tracker';
    const cacheKey = `${id}:${useIpKey ? resolvedIp ?? targetUrl : targetUrl}`;
    const cached = providerCache.get(cacheKey);
    if (cached) return cached;

    let res: ProviderCheckResult;
    if (id === 'openphish_feed') {
      const op = await checkOpenPhishUrl(targetUrl);
      res = {
        provider: 'openphish_feed',
        name,
        status: op.status,
        verdict: op.verdict,
        checkedAt: new Date().toISOString(),
        evidence: op.evidence,
      };
    } else if (id === 'feodo_tracker') {
      if (!resolvedIp) {
        res = {
          provider: 'feodo_tracker',
          name,
          status: 'unavailable',
          verdict: 'No public IP resolved for target',
          checkedAt: new Date().toISOString(),
          evidence: [],
        };
      } else {
        const feodo = await checkFeodoBotnetIp(resolvedIp);
        res = {
          provider: 'feodo_tracker',
          name,
          status: feodo.status,
          verdict: feodo.verdict,
          checkedAt: new Date().toISOString(),
          evidence: feodo.evidence,
        };
      }
    } else if (id === 'phishstats') {
      const ps = await checkPhishStatsUrl(targetUrl);
      res = {
        provider: 'phishstats',
        name,
        status: ps.status,
        verdict: ps.verdict,
        checkedAt: new Date().toISOString(),
        evidence: ps.evidence,
      };
    } else if (id === 'phishing_database') {
      const pdb = await checkPhishingDatabaseUrl(targetUrl);
      res = {
        provider: 'phishing_database',
        name,
        status: pdb.status,
        verdict: pdb.verdict,
        checkedAt: new Date().toISOString(),
        evidence: pdb.evidence,
      };
    } else if (id === 'google_safe_browsing') res = await queryGoogleSafeBrowsing(targetUrl);
    else if (id === 'virustotal') res = await queryVirusTotalUrl(targetUrl);
    else if (id === 'urlhaus') res = await queryUrlhaus(targetUrl);
    else if (id === 'phishtank') res = await queryPhishTank(targetUrl);
    else if (id === 'abuseipdb') {
      if (!resolvedIp) {
        res = {
          provider: 'abuseipdb',
          name: 'AbuseIPDB',
          status: 'unavailable',
          verdict: 'No public IP resolved for target',
          checkedAt: new Date().toISOString(),
          evidence: [],
        };
      } else {
        res = await queryAbuseIpDb(resolvedIp);
      }
    } else {
      res = {
        provider: id,
        name,
        status: 'unavailable',
        verdict: 'Unsupported',
        checkedAt: new Date().toISOString(),
        evidence: [],
      };
    }

    providerCache.set(cacheKey, res, 5 * 60 * 1000);
    return res;
  });

  return Promise.all(tasks);
}

export async function lookupVirusTotalFileHash(sha256: string): Promise<{
  status: 'ok' | 'unavailable' | 'rate_limited' | 'error';
  verdict: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
}> {
  const cleanHash = sha256.trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanHash)) {
    throw new Error('Invalid SHA-256 hash format');
  }
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      status: 'unavailable',
      verdict: 'VirusTotal API key not configured on server (VIRUSTOTAL_API_KEY). Local inspection only.',
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
    };
  }

  const hashHash = crypto.createHash('sha256').update(cleanHash).digest('hex');
  const cached = providerCache.get(`vt-hash:${hashHash}`);
  if (cached && cached.status === 'ok') {
    return {
      status: 'ok',
      verdict: cached.verdict,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
    };
  }

  const resp = await fetchWithTimeout(
    `https://www.virustotal.com/api/v3/files/${cleanHash}`,
    {
      method: 'GET',
      headers: { 'x-apikey': apiKey },
    },
    6000
  );

  if (resp.status === 404) {
    return {
      status: 'ok',
      verdict: 'Hash not previously indexed in VirusTotal (file was not uploaded).',
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
    };
  }
  if (resp.status === 429) {
    return {
      status: 'rate_limited',
      verdict: 'VirusTotal API quota exceeded.',
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
    };
  }
  if (!resp.ok) {
    return {
      status: 'error',
      verdict: `VirusTotal returned HTTP ${resp.status}`,
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
    };
  }

  const data = (await resp.json()) as {
    data?: {
      attributes?: {
        last_analysis_stats?: {
          malicious?: number;
          suspicious?: number;
          harmless?: number;
          undetected?: number;
        };
      };
    };
  };
  const stats = data.data?.attributes?.last_analysis_stats ?? {};
  const malicious = stats.malicious ?? 0;
  const suspicious = stats.suspicious ?? 0;
  const harmless = stats.harmless ?? 0;
  const undetected = stats.undetected ?? 0;

  return {
    status: 'ok',
    verdict: `${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless, ${undetected} undetected`,
    malicious,
    suspicious,
    harmless,
    undetected,
  };
}
