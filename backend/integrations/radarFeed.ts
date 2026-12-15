import type { RadarFeedHealth, ThreatCategory, ThreatRadarIndicator } from '../../src/types/security';
import { TtlCache, fetchWithTimeout } from '../middleware/rateLimitAndCache';
import { getFeodoTrackerFeed } from './publicFeeds';

interface RadarFeedResponse {
  indicators: ThreatRadarIndicator[];
  sourceAttribution: string[];
  feedHealth: RadarFeedHealth[];
  dataFreshness: 'live' | 'cached';
  deduplicatedCount: number;
  fetchedAt: string;
  unavailableReason?: string;
}

const radarCache = new TtlCache<RadarFeedResponse>();
let lastKnownGoodRadar: RadarFeedResponse | null = null;

// Country centroid lookup ONLY used when a feed explicitly provides an ISO country code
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

function mapTagsToCategory(tags: string[] | undefined, threat: string | undefined): ThreatCategory {
  const joined = `${(tags ?? []).join(' ')} ${threat ?? ''}`.toLowerCase();
  if (joined.includes('ransom')) return 'ransomware';
  if (joined.includes('botnet') || joined.includes('mirai') || joined.includes('mozi')) return 'botnet';
  if (joined.includes('c2') || joined.includes('cobalt') || joined.includes('beacon')) return 'command_and_control';
  if (joined.includes('phish')) return 'phishing';
  return 'malware';
}

export async function fetchPublicThreatRadarFeed(): Promise<RadarFeedResponse> {
  const cached = radarCache.get('public-radar');
  if (cached) {
    return {
      ...cached,
      dataFreshness: 'cached',
      feedHealth: cached.feedHealth.map((h) => ({
        ...h,
        status: h.status === 'live' ? 'cached' : h.status,
      })),
    };
  }

  const fetchedAt = new Date().toISOString();
  const headers: Record<string, string> = { Accept: 'application/json' };
  const urlhausKey = process.env.URLHAUS_AUTH_KEY?.trim();
  if (urlhausKey) headers['Auth-Key'] = urlhausKey;

  const sources: string[] = [];
  const issues: string[] = [];
  const feedHealth: RadarFeedHealth[] = [];

  const [urlhausRes, feodoRes] = await Promise.all([
    fetchWithTimeout(
      'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/30/',
      { method: 'GET', headers },
      5500
    )
      .then(async (resp) => {
        if (!resp.ok) {
          const msg = `URLhaus returned HTTP ${resp.status}`;
          issues.push(msg);
          feedHealth.push({
            name: 'URLhaus (abuse.ch)',
            status: 'unavailable',
            indicatorCount: 0,
            updatedAt: fetchedAt,
            note: msg,
          });
          return [];
        }
        const data = (await resp.json()) as {
          urls?: Array<{
            id?: string;
            url?: string;
            host?: string;
            threat?: string;
            tags?: string[] | null;
            date_added?: string;
            url_status?: string;
            country?: string;
          }>;
        };
        sources.push('URLhaus (abuse.ch)');
        const rows = (data.urls ?? []).slice(0, 30).map((row, idx): ThreatRadarIndicator => {
          const cc = row.country?.toUpperCase() || null;
          const countryEntry = cc ? COUNTRY_CENTROIDS[cc] : undefined;
          const ts = row.date_added ? new Date(row.date_added.replace(' ', 'T') + 'Z') : new Date();
          const validTs = Number.isNaN(ts.getTime()) ? new Date() : ts;
          const freshnessMinutes = Math.max(0, Math.round((Date.now() - validTs.getTime()) / 60000));
          return {
            id: `urlhaus-feed-${row.id ?? idx}`,
            indicator: row.host || row.url || 'unknown',
            indicatorType: 'url',
            category: mapTagsToCategory(row.tags ?? undefined, row.threat),
            countryCode: cc,
            countryName: countryEntry?.name ?? (cc || 'Unknown Geographic Origin'),
            coordinates: countryEntry?.coords ?? null,
            geoPrecision: countryEntry ? 'SOURCE_REPORTED' : 'UNKNOWN_ORIGIN',
            source: 'URLhaus (abuse.ch)',
            confidence: row.url_status === 'online' ? 92 : 78,
            timestamp: validTs.toISOString(),
            freshnessMinutes,
            summary: `${row.threat ?? 'malware_download'} · Status: ${row.url_status ?? 'unknown'}${row.tags?.length ? ` · Tags: ${row.tags.join(', ')}` : ''}`,
          };
        });
        feedHealth.push({
          name: 'URLhaus (abuse.ch)',
          status: 'live',
          indicatorCount: rows.length,
          updatedAt: fetchedAt,
        });
        return rows;
      })
      .catch((err) => {
        const msg = `URLhaus unreachable (${err instanceof Error ? err.message : 'network error'})`;
        issues.push(msg);
        feedHealth.push({
          name: 'URLhaus (abuse.ch)',
          status: 'unavailable',
          indicatorCount: 0,
          updatedAt: fetchedAt,
          note: msg,
        });
        return [];
      }),
    getFeodoTrackerFeed().then((feodo) => {
      if (feodo.unavailableReason) {
        issues.push(feodo.unavailableReason);
        feedHealth.push({
          name: 'Feodo Tracker (abuse.ch)',
          status: 'unavailable',
          indicatorCount: 0,
          updatedAt: feodo.fetchedAt,
          note: feodo.unavailableReason,
        });
        return [];
      }
      if (feodo.indicators.length > 0) sources.push('Feodo Tracker (abuse.ch)');
      const sliced = feodo.indicators.slice(0, 30);
      feedHealth.push({
        name: 'Feodo Tracker (abuse.ch)',
        status: 'live',
        indicatorCount: sliced.length,
        updatedAt: feodo.fetchedAt,
      });
      return sliced;
    }),
  ]);

  const rawCombined = [...urlhausRes, ...feodoRes];
  const seenIndicators = new Set<string>();
  const combined: ThreatRadarIndicator[] = [];
  let deduplicatedCount = 0;
  for (const ind of rawCombined) {
    const key = `${ind.indicatorType}:${ind.indicator.toLowerCase()}`;
    if (seenIndicators.has(key)) {
      deduplicatedCount += 1;
      continue;
    }
    seenIndicators.add(key);
    combined.push(ind);
  }

  if (combined.length === 0 && lastKnownGoodRadar) {
    return {
      ...lastKnownGoodRadar,
      dataFreshness: 'cached',
      feedHealth: lastKnownGoodRadar.feedHealth.map((h) => ({ ...h, status: 'cached' })),
      unavailableReason: `Showing last cached public snapshot (${issues.join(' · ') || 'upstream timeout'}).`,
    };
  }

  const result: RadarFeedResponse = {
    indicators: combined,
    sourceAttribution: sources.length ? sources : ['URLhaus (abuse.ch)', 'Feodo Tracker (abuse.ch)'],
    feedHealth,
    dataFreshness: 'live',
    deduplicatedCount,
    fetchedAt,
    unavailableReason:
      combined.length === 0
        ? `${issues.join(' · ') || 'Public feeds unavailable.'} Sentinel X never fabricates threat markers.`
        : undefined,
  };

  if (combined.length > 0) {
    radarCache.set('public-radar', result, 10 * 60 * 1000);
    lastKnownGoodRadar = result;
  }
  return result;
}
