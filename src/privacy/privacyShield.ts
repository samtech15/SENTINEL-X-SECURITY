import { extractDomainParts } from '../scanners/urlIntelligence';
import type {
  BrowserPermissionsSummary,
  PrivacySiteReport,
  TrackerCategory,
  TrackerDetection,
  WebsiteStorageIndicators,
} from '../types/security';

export const DISCONNECT_TRACKER_RULES: Array<{ domain: string; category: TrackerCategory }> = [
  // Advertising
  { domain: 'doubleclick.net', category: 'advertising' },
  { domain: 'googlesyndication.com', category: 'advertising' },
  { domain: 'googleadservices.com', category: 'advertising' },
  { domain: 'adnxs.com', category: 'advertising' },
  { domain: 'criteo.com', category: 'advertising' },
  { domain: 'pubmatic.com', category: 'advertising' },
  { domain: 'taboola.com', category: 'advertising' },
  { domain: 'outbrain.com', category: 'advertising' },
  { domain: 'rubiconproject.com', category: 'advertising' },
  { domain: 'openx.net', category: 'advertising' },
  { domain: 'adsrvr.org', category: 'advertising' },
  { domain: 'amazon-adsystem.com', category: 'advertising' },
  // Analytics
  { domain: 'google-analytics.com', category: 'analytics' },
  { domain: 'googletagmanager.com', category: 'analytics' },
  { domain: 'mixpanel.com', category: 'analytics' },
  { domain: 'segment.io', category: 'analytics' },
  { domain: 'segment.com', category: 'analytics' },
  { domain: 'hotjar.com', category: 'analytics' },
  { domain: 'amplitude.com', category: 'analytics' },
  { domain: 'heap.io', category: 'analytics' },
  { domain: 'clarity.ms', category: 'analytics' },
  { domain: 'newrelic.com', category: 'analytics' },
  { domain: 'matomo.org', category: 'analytics' },
  // Social
  { domain: 'connect.facebook.net', category: 'social' },
  { domain: 'facebook.com', category: 'social' },
  { domain: 'platform.twitter.com', category: 'social' },
  { domain: 'ads-twitter.com', category: 'social' },
  { domain: 'snap.licdn.com', category: 'social' },
  { domain: 'px.ads.linkedin.com', category: 'social' },
  { domain: 'analytics.tiktok.com', category: 'social' },
  { domain: 'ct.pinterest.com', category: 'social' },
  // Known fingerprinting script providers
  { domain: 'fpjs.io', category: 'fingerprinting_indicator' },
  { domain: 'fingerprintjs.com', category: 'fingerprinting_indicator' },
];

export function classifyTrackerHost(hostname: string): {
  isKnownTracker: boolean;
  category: TrackerCategory;
  source: 'Disconnect List' | 'Heuristic Request Monitor';
} {
  const cleanHost = hostname.toLowerCase().trim();
  const baseDomain = extractDomainParts(cleanHost).domain;

  for (const rule of DISCONNECT_TRACKER_RULES) {
    if (cleanHost === rule.domain || cleanHost.endsWith(`.${rule.domain}`) || baseDomain === rule.domain) {
      return {
        isKnownTracker: true,
        category: rule.category,
        source: 'Disconnect List',
      };
    }
  }

  return {
    isKnownTracker: false,
    category: 'third_party',
    source: 'Heuristic Request Monitor',
  };
}

export function buildPrivacySiteReport(params: {
  siteDomain: string;
  thirdPartyHosts: string[];
  trackerExceptions: string[];
  trackerProtectionEnabled: boolean;
  thirdPartyCookiesCount?: number | null;
  storageIndicators?: WebsiteStorageIndicators;
  browserPermissions?: BrowserPermissionsSummary;
}): PrivacySiteReport {
  const now = new Date().toISOString();
  const exceptionSet = new Set(params.trackerExceptions.map((d) => d.toLowerCase().trim()));
  const siteExempt = exceptionSet.has(params.siteDomain.toLowerCase());

  const hostCounts = new Map<string, number>();
  for (const rawHost of params.thirdPartyHosts) {
    const h = rawHost.toLowerCase().trim();
    if (!h) continue;
    hostCounts.set(h, (hostCounts.get(h) ?? 0) + 1);
  }

  const trackers: TrackerDetection[] = [];
  const suspiciousExternalScripts: string[] = [];
  const externalDomains = Array.from(
    new Set(Array.from(hostCounts.keys()).map((h) => extractDomainParts(h).domain || h))
  );
  let blockedRequests = 0;

  for (const [host, count] of hostCounts.entries()) {
    const classification = classifyTrackerHost(host);
    const trackerExempt = siteExempt || exceptionSet.has(host) || exceptionSet.has(extractDomainParts(host).domain);
    const blocked = params.trackerProtectionEnabled && classification.isKnownTracker && !trackerExempt;
    if (blocked) blockedRequests += count;

    if (classification.category === 'fingerprinting_indicator' || host.includes('pixel') || host.includes('track')) {
      suspiciousExternalScripts.push(host);
    }

    trackers.push({
      id: `trk-${params.siteDomain}-${host}`,
      siteDomain: params.siteDomain,
      trackerDomain: host,
      category: classification.category,
      blocked,
      source: classification.source,
      timestamp: now,
      requestCount: count,
    });
  }

  return {
    siteDomain: params.siteDomain,
    lastUpdated: now,
    totalThirdPartyRequests: params.thirdPartyHosts.length,
    blockedRequests,
    thirdPartyCookiesCount: params.thirdPartyCookiesCount ?? null,
    cookiesNote:
      params.thirdPartyCookiesCount !== undefined && params.thirdPartyCookiesCount !== null
        ? 'Observed via browser cookies permission.'
        : 'Third-party cookie count requires extension cookies permission on the active tab.',
    trackers,
    suspiciousExternalScripts,
    externalDomains,
    storageIndicators: params.storageIndicators,
    browserPermissions: params.browserPermissions,
  };
}
