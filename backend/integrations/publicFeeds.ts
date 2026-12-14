import type { ThreatRadarIndicator, UnifiedEvidenceItem } from '../../src/types/security';
import { TtlCache, fetchWithTimeout } from '../middleware/rateLimitAndCache';

interface OpenPhishCache {
  urls: Set<string>;
  fetchedAt: string;
  unavailableReason?: string;
}

interface FeodoEntry {
  ip_address?: string;
  port?: number;
  status?: string;
  hostname?: string | null;
  as_number?: number;
  as_name?: string;
  country?: string;
  first_seen?: string;
  last_online?: string;
  malware?: string;
}

interface FeodoCache {
  byIp: Map<string, FeodoEntry>;
  indicators: ThreatRadarIndicator[];
  fetchedAt: string;
  unavailableReason?: string;
}

interface PhishTankPublicCache {
  urls: Map<string, string>; // normalized url -> phish_id
  fetchedAt: string;
  unavailableReason?: string;
}

interface PhishingDbCache {
  domains: Set<string>;
  fetchedAt: string;
  unavailableReason?: string;
}

interface PhishStatsCheckCache {
  status: 'ok' | 'unavailable' | 'rate_limited';
  verdict: string;
  evidence: UnifiedEvidenceItem[];
}

const openPhishCache = new TtlCache<OpenPhishCache>();
const feodoCache = new TtlCache<FeodoCache>();
const phishTankCache = new TtlCache<PhishTankPublicCache>();
const phishingDbCache = new TtlCache<PhishingDbCache>();
const phishStatsCache = new TtlCache<PhishStatsCheckCache>();

const COUNTRY_CENTROIDS: Record<string, { name: string; coords: [number, number] }> = {
  US: { name: 'United States', coords: [-98.5, 39.8] },
  DE: { name: 'Germany', coords: [10.4, 51.1] },
  NL: { name: 'Netherlands', coords: [5.3, 52.1] },
  FR: { name: 'France', coords: [2.2, 46.2] },
  GB: { name: 'United Kingdom', coords: [-2.5, 54.0] },
  RU: { name: 'Russia', coords: [94.0, 61.5] },
  CN: { name: 'China', coords: [104.1, 35.8] },
  BR: { name: 'Brazil', coords: [-51.9, -14.2] },
  IN: { name: 'India', coords: [78.9, 20.6] },
  SG: { name: 'Singapore', coords: [103.8, 1.35] },
  JP: { name: 'Japan', coords: [138.2, 36.2] },
  KR: { name: 'South Korea', coords: [127.7, 35.9] },
  CA: { name: 'Canada', coords: [-106.3, 56.1] },
  AU: { name: 'Australia', coords: [133.7, -25.2] },
  UA: { name: 'Ukraine', coords: [31.1, 48.3] },
  PL: { name: 'Poland', coords: [19.1, 51.9] },
  TR: { name: 'Turkey', coords: [35.2, 38.9] },
  HK: { name: 'Hong Kong', coords: [114.1, 22.3] },
};

export async function getOpenPhishFeed(): Promise<OpenPhishCache> {
  const cached = openPhishCache.get('openphish');
  if (cached) return cached;

  const fetchedAt = new Date().toISOString();
  try {
    const resp = await fetchWithTimeout(
      'https://openphish.com/feed.txt',
      { method: 'GET', headers: { Accept: 'text/plain' } },
      5500
    );
    if (!resp.ok) {
      return {
        urls: new Set(),
        fetchedAt,
        unavailableReason: `OpenPhish returned HTTP ${resp.status}`,
      };
    }
    const text = await resp.text();
    const urls = new Set(
      text
        .split(/\r?\n/)
        .map((line) => line.trim().toLowerCase())
        .filter((line) => line.startsWith('http://') || line.startsWith('https://'))
    );
    const data: OpenPhishCache = { urls, fetchedAt };
    openPhishCache.set('openphish', data, 15 * 60 * 1000);
    return data;
  } catch (err) {
    return {
      urls: new Set(),
      fetchedAt,
      unavailableReason: err instanceof Error ? err.message : 'OpenPhish network error',
    };
  }
}

export async function checkOpenPhishUrl(targetUrl: string): Promise<{
  status: 'ok' | 'unavailable' | 'error';
  verdict: string;
  evidence: UnifiedEvidenceItem[];
}> {
  const feed = await getOpenPhishFeed();
  if (feed.unavailableReason) {
    return {
      status: 'unavailable',
      verdict: `Public OpenPhish feed unavailable (${feed.unavailableReason})`,
      evidence: [],
    };
  }

  const normalized = targetUrl.trim().toLowerCase();
  const matched = feed.urls.has(normalized) || feed.urls.has(normalized.replace(/\/$/, ''));
  if (!matched) {
    return {
      status: 'ok',
      verdict: `Checked against ${feed.urls.size} active OpenPhish URLs (no match)`,
      evidence: [],
    };
  }

  return {
    status: 'ok',
    verdict: 'Matched active phishing URL in OpenPhish community feed',
    evidence: [
      {
        id: `openphish-${Date.now()}`,
        dedupeKey: `openphish:${normalized}`,
        source: 'urlhaus', // grouped under public threat feed intelligence
        sourceLabel: 'OpenPhish Community Feed (Free)',
        category: 'phishing',
        severity: 'CRITICAL_RISK',
        confidence: 92,
        title: 'Active phishing URL listed in OpenPhish',
        evidence: `Exact URL matched OpenPhish community feed (${feed.urls.size} active entries).`,
        observedFact: `OpenPhish feed listed ${normalized}.`,
        timestamp: feed.fetchedAt,
        providerStatus: 'ok',
        independent: true,
      },
    ],
  };
}

export async function getFeodoTrackerFeed(): Promise<FeodoCache> {
  const cached = feodoCache.get('feodo');
  if (cached) return cached;

  const fetchedAt = new Date().toISOString();
  try {
    const resp = await fetchWithTimeout(
      'https://feodotracker.abuse.ch/downloads/ipblocklist.json',
      { method: 'GET', headers: { Accept: 'application/json' } },
      5500
    );
    if (!resp.ok) {
      return {
        byIp: new Map(),
        indicators: [],
        fetchedAt,
        unavailableReason: `Feodo Tracker returned HTTP ${resp.status}`,
      };
    }

    const entries = (await resp.json()) as FeodoEntry[];
    const byIp = new Map<string, FeodoEntry>();
    const indicators: ThreatRadarIndicator[] = [];

    for (const [idx, entry] of (Array.isArray(entries) ? entries.slice(0, 60) : []).entries()) {
      if (!entry.ip_address) continue;
      byIp.set(entry.ip_address, entry);
      const cc = entry.country?.toUpperCase() || null;
      const centroid = cc ? COUNTRY_CENTROIDS[cc] : undefined;
      const ts = entry.last_online || entry.first_seen || fetchedAt;
      const parsedMs = Date.parse(ts);
      const validIso = Number.isNaN(parsedMs) ? fetchedAt : new Date(parsedMs).toISOString();
      const freshnessMinutes = Number.isNaN(parsedMs)
        ? 0
        : Math.max(0, Math.round((Date.now() - parsedMs) / 60000));

      indicators.push({
        id: `feodo-${idx}-${entry.ip_address}`,
        indicator: entry.ip_address,
        indicatorType: 'ip',
        category: 'botnet',
        countryCode: cc,
        countryName: centroid?.name ?? (cc || 'Unknown Geographic Origin'),
        coordinates: centroid?.coords ?? null,
        geoPrecision: centroid ? 'IP_GEOLOCATION_ESTIMATE' : 'UNKNOWN_ORIGIN',
        source: 'Feodo Tracker (abuse.ch)',
        confidence: entry.status === 'online' ? 92 : 76,
        timestamp: validIso,
        freshnessMinutes,
        summary: `Botnet C2 (${entry.malware ?? 'unknown'}) · Port ${entry.port ?? '?'} · ${entry.as_name ?? 'ASN unknown'}`,
      });
    }

    const data: FeodoCache = { byIp, indicators, fetchedAt };
    feodoCache.set('feodo', data, 15 * 60 * 1000);
    return data;
  } catch (err) {
    return {
      byIp: new Map(),
      indicators: [],
      fetchedAt,
      unavailableReason: err instanceof Error ? err.message : 'Feodo Tracker network error',
    };
  }
}

export async function checkFeodoBotnetIp(ipAddress: string): Promise<{
  status: 'ok' | 'unavailable';
  verdict: string;
  evidence: UnifiedEvidenceItem[];
}> {
  const feed = await getFeodoTrackerFeed();
  if (feed.unavailableReason) {
    return {
      status: 'unavailable',
      verdict: `Feodo Tracker unavailable (${feed.unavailableReason})`,
      evidence: [],
    };
  }

  const hit = feed.byIp.get(ipAddress);
  if (!hit) {
    return {
      status: 'ok',
      verdict: `IP not listed in Feodo Tracker botnet C2 feed (${feed.byIp.size} active C2 IPs)`,
      evidence: [],
    };
  }

  return {
    status: 'ok',
    verdict: `Matched Feodo Tracker botnet C2 (${hit.malware ?? 'botnet'})`,
    evidence: [
      {
        id: `feodo-ip-${Date.now()}`,
        dedupeKey: `feodo:${ipAddress}`,
        source: 'abuseipdb',
        sourceLabel: 'Feodo Tracker (abuse.ch · Free)',
        category: 'botnet',
        severity: 'CRITICAL_RISK',
        confidence: 94,
        title: `Resolved IP linked to ${hit.malware ?? 'Botnet'} C2`,
        evidence: `IP ${ipAddress}:${hit.port ?? '?'} (${hit.as_name ?? 'ASN unknown'}) listed as ${hit.status ?? 'active'} C2.`,
        observedFact: `abuse.ch Feodo Tracker JSON feed lists ${ipAddress}.`,
        timestamp: feed.fetchedAt,
        providerStatus: 'ok',
        independent: true,
      },
    ],
  };
}

function extractCsvField(line: string, index: number): string {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current);
      current = '';
      if (fields.length > index) return fields[index] ?? '';
    } else {
      current += ch;
    }
  }
  fields.push(current);
  return fields[index] ?? '';
}

export async function getPhishTankPublicFeed(): Promise<PhishTankPublicCache> {
  const cached = phishTankCache.get('phishtank_csv');
  if (cached) return cached;

  const fetchedAt = new Date().toISOString();
  try {
    const resp = await fetchWithTimeout(
      'https://data.phishtank.com/data/online-valid.csv',
      {
        method: 'GET',
        headers: {
          Accept: 'text/csv,text/plain',
          'User-Agent': 'phishtank/sentinel-x-security',
        },
      },
      7500
    );

    if (!resp.ok) {
      return {
        urls: new Map(),
        fetchedAt,
        unavailableReason: `PhishTank public feed returned HTTP ${resp.status}`,
      };
    }

    const csvText = await resp.text();
    const lines = csvText.split(/\r?\n/);
    const urls = new Map<string, string>();
    // CSV header: phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
    for (let i = 1; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line) continue;
      const phishId = extractCsvField(line, 0).trim();
      const rawUrl = extractCsvField(line, 1).trim().toLowerCase();
      if (rawUrl.startsWith('http://') || rawUrl.startsWith('https://')) {
        urls.set(rawUrl, phishId || 'listed');
      }
    }

    const data: PhishTankPublicCache = { urls, fetchedAt };
    // PhishTank public data feed updates hourly
    phishTankCache.set('phishtank_csv', data, 60 * 60 * 1000);
    return data;
  } catch (err) {
    return {
      urls: new Map(),
      fetchedAt,
      unavailableReason: err instanceof Error ? err.message : 'PhishTank public feed network error',
    };
  }
}

export async function checkPhishTankPublicUrl(targetUrl: string): Promise<{
  status: 'ok' | 'unavailable';
  verdict: string;
  evidence: UnifiedEvidenceItem[];
}> {
  const feed = await getPhishTankPublicFeed();
  if (feed.unavailableReason) {
    return {
      status: 'unavailable',
      verdict: `PhishTank public feed unavailable (${feed.unavailableReason})`,
      evidence: [],
    };
  }

  const normalized = targetUrl.trim().toLowerCase();
  const phishId = feed.urls.get(normalized) ?? feed.urls.get(normalized.replace(/\/$/, ''));
  if (!phishId) {
    return {
      status: 'ok',
      verdict: `Checked against ${feed.urls.size} active PhishTank public entries (no match)`,
      evidence: [],
    };
  }

  return {
    status: 'ok',
    verdict: `Matched PhishTank verified phishing entry #${phishId}`,
    evidence: [
      {
        id: `phishtank-pub-${Date.now()}`,
        dedupeKey: `phishtank:${normalized}`,
        source: 'phishtank',
        sourceLabel: 'PhishTank Public Feed (Free)',
        category: 'phishing',
        severity: 'CRITICAL_RISK',
        confidence: 94,
        title: 'PhishTank verified phishing URL',
        evidence: `Matched PhishTank hourly verified database (Phish ID: ${phishId}).`,
        observedFact: `PhishTank online-valid feed lists ${normalized}.`,
        timestamp: feed.fetchedAt,
        providerStatus: 'ok',
        independent: true,
      },
    ],
  };
}

export async function getPhishingDatabaseDomains(): Promise<PhishingDbCache> {
  const cached = phishingDbCache.get('phishing_db_domains');
  if (cached) return cached;

  const fetchedAt = new Date().toISOString();
  try {
    const resp = await fetchWithTimeout(
      'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt',
      { method: 'GET', headers: { Accept: 'text/plain' } },
      7500
    );
    if (!resp.ok) {
      return {
        domains: new Set(),
        fetchedAt,
        unavailableReason: `Phishing.Database returned HTTP ${resp.status}`,
      };
    }

    const text = await resp.text();
    const domains = new Set<string>();
    for (const line of text.split(/\r?\n/)) {
      const clean = line.trim().toLowerCase();
      if (clean && !clean.startsWith('#')) {
        domains.add(clean);
      }
    }

    const data: PhishingDbCache = { domains, fetchedAt };
    phishingDbCache.set('phishing_db_domains', data, 30 * 60 * 1000);
    return data;
  } catch (err) {
    return {
      domains: new Set(),
      fetchedAt,
      unavailableReason: err instanceof Error ? err.message : 'Phishing.Database network error',
    };
  }
}

export async function checkPhishingDatabaseUrl(targetUrl: string): Promise<{
  status: 'ok' | 'unavailable';
  verdict: string;
  evidence: UnifiedEvidenceItem[];
}> {
  const feed = await getPhishingDatabaseDomains();
  if (feed.unavailableReason) {
    return {
      status: 'unavailable',
      verdict: `Phishing.Database unavailable (${feed.unavailableReason})`,
      evidence: [],
    };
  }

  let hostname = '';
  try {
    hostname = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    return {
      status: 'unavailable',
      verdict: 'Unable to parse target hostname for Phishing.Database lookup',
      evidence: [],
    };
  }

  const normalizedHost = hostname.replace(/^www\./, '');
  const matched = feed.domains.has(hostname) || feed.domains.has(normalizedHost);
  if (!matched) {
    return {
      status: 'ok',
      verdict: `Checked against ${feed.domains.size.toLocaleString()} active Phishing.Database domains (no match)`,
      evidence: [],
    };
  }

  return {
    status: 'ok',
    verdict: `Domain listed in Phishing.Database active feed (${hostname})`,
    evidence: [
      {
        id: `phishing-db-${Date.now()}`,
        dedupeKey: `phishing_database:${normalizedHost}`,
        source: 'phishing_database',
        sourceLabel: 'Phishing.Database (Free · Zero-Key)',
        category: 'phishing',
        severity: 'CRITICAL_RISK',
        confidence: 90,
        title: 'Domain flagged in Phishing.Database active list',
        evidence: `Hostname ${hostname} matched Phishing.Database active phishing domains list (${feed.domains.size.toLocaleString()} domains).`,
        observedFact: `Phishing.Database GitHub feed lists ${normalizedHost}.`,
        timestamp: feed.fetchedAt,
        providerStatus: 'ok',
        independent: true,
      },
    ],
  };
}

export async function checkPhishStatsUrl(targetUrl: string): Promise<PhishStatsCheckCache> {
  const normalized = targetUrl.trim().toLowerCase();
  const cached = phishStatsCache.get(`ps:${normalized}`);
  if (cached) return cached;

  let hostname = '';
  try {
    hostname = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    return {
      status: 'unavailable',
      verdict: 'Invalid URL for PhishStats lookup',
      evidence: [],
    };
  }

  try {
    const queryUrl = `https://api.phishstats.info/api/phishing?_where=(url,like,~${encodeURIComponent(hostname)}~)&_size=5&_sort=-id`;
    const resp = await fetchWithTimeout(
      queryUrl,
      {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'User-Agent': 'sentinel-x-security/1.0',
        },
      },
      6000
    );

    if (resp.status === 429) {
      return {
        status: 'rate_limited',
        verdict: 'PhishStats anonymous daily limit reached (50/day without key)',
        evidence: [],
      };
    }

    if (!resp.ok) {
      return {
        status: 'unavailable',
        verdict: `PhishStats API returned HTTP ${resp.status}`,
        evidence: [],
      };
    }

    const rows = (await resp.json()) as Array<{
      id?: number;
      url?: string;
      score?: number;
      title?: string | null;
      date?: string;
    }>;

    const matching = (Array.isArray(rows) ? rows : []).filter((row) => {
      if (!row.url) return false;
      try {
        const rowHost = new URL(row.url).hostname.toLowerCase();
        return rowHost === hostname || rowHost === `www.${hostname}` || `www.${rowHost}` === hostname;
      } catch {
        return false;
      }
    });

    if (matching.length === 0) {
      const result: PhishStatsCheckCache = {
        status: 'ok',
        verdict: 'No matching phishing records found in PhishStats',
        evidence: [],
      };
      phishStatsCache.set(`ps:${normalized}`, result, 15 * 60 * 1000);
      return result;
    }

    const latest = matching[0];
    const score = typeof latest.score === 'number' ? latest.score : 5;
    const result: PhishStatsCheckCache = {
      status: 'ok',
      verdict: `PhishStats matched ${matching.length} report(s) for host ${hostname}`,
      evidence: [
        {
          id: `phishstats-${Date.now()}`,
          dedupeKey: `phishstats:${hostname}`,
          source: 'phishstats',
          sourceLabel: 'PhishStats API (Free · Zero-Key)',
          category: 'phishing',
          severity: score >= 6 ? 'CRITICAL_RISK' : 'HIGH_RISK',
          confidence: Math.min(93, Math.max(72, Math.round(score * 10))),
          title: 'PhishStats reported phishing activity on host',
          evidence: `Matched PhishStats record #${latest.id ?? 'N/A'} (${latest.url ?? hostname}) · Score: ${score}/10.`,
          observedFact: `PhishStats public REST API returned ${matching.length} matching phishing URL record(s) for ${hostname}.`,
          timestamp: latest.date || new Date().toISOString(),
          providerStatus: 'ok',
          independent: true,
        },
      ],
    };
    phishStatsCache.set(`ps:${normalized}`, result, 15 * 60 * 1000);
    return result;
  } catch (err) {
    return {
      status: 'unavailable',
      verdict: err instanceof Error ? err.message : 'PhishStats network error',
      evidence: [],
    };
  }
}
