import { inspectDownloadItem } from '../downloads/downloadGuard';
import { correlateThreatIntelligence } from '../intelligence/correlationEngine';
import { buildPrivacySiteReport } from '../privacy/privacyShield';
import { extractDomainParts } from '../scanners/urlIntelligence';
import { loadSettings } from '../storage/settingsStore';
import type { SecurityScanResult, WebsiteSignals } from '../types/security';

const CONTEXT_MENU_SCAN_LINK = 'sentinelx-scan-link';
const CONTEXT_MENU_SCAN_PAGE = 'sentinelx-scan-page';
const TAB_SCAN_CACHE_KEY = 'sentinelx_tab_scans';

async function saveTabScan(tabId: number, result: SecurityScanResult): Promise<void> {
  const existing = (await chrome.storage.local.get(TAB_SCAN_CACHE_KEY))[TAB_SCAN_CACHE_KEY] as
    | Record<string, SecurityScanResult>
    | undefined;
  const updated = { ...(existing ?? {}), [String(tabId)]: result };
  await chrome.storage.local.set({ [TAB_SCAN_CACHE_KEY]: updated });
}

function badgeForRisk(level: SecurityScanResult['riskLevel']): { text: string; color: string } {
  switch (level) {
    case 'CRITICAL_RISK':
      return { text: 'CRIT', color: '#FF4D65' };
    case 'HIGH_RISK':
      return { text: 'HIGH', color: '#FF4D65' };
    case 'MEDIUM_RISK':
      return { text: 'MED', color: '#FFB547' };
    case 'LOW_RISK':
      return { text: 'LOW', color: '#20CFFF' };
    default:
      return { text: '', color: '#23D69A' };
  }
}

async function evaluateTabUrl(tabId: number, url: string, signals?: WebsiteSignals): Promise<SecurityScanResult | null> {
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    return null;
  }
  const settings = await loadSettings();
  if (!settings.realTimeProtection) return null;

  const scan = correlateThreatIntelligence({
    targetUrl: url,
    sensitivity: settings.scanSensitivity,
    whitelist: settings.whitelist,
    blacklist: settings.blacklist,
    externalProviders: [],
    websiteSignals: signals,
  });

  await saveTabScan(tabId, scan);

  const badge = badgeForRisk(scan.riskLevel);
  await chrome.action.setBadgeText({ tabId, text: badge.text });
  await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });

  if (
    settings.notificationsEnabled &&
    (scan.riskLevel === 'CRITICAL_RISK' || scan.riskLevel === 'HIGH_RISK')
  ) {
    chrome.notifications.create(`sx-tab-${tabId}-${Date.now()}`, {
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: `SENTINEL X: ${scan.riskLevel.replace('_', ' ')}`,
      message: `${scan.domain} — ${scan.recommendedAction}`,
    });
  }

  return scan;
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_MENU_SCAN_LINK,
      title: 'Scan link with SENTINEL X',
      contexts: ['link'],
    });
    chrome.contextMenus.create({
      id: CONTEXT_MENU_SCAN_PAGE,
      title: 'Inspect current page with SENTINEL X',
      contexts: ['page'],
    });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const target = info.menuItemId === CONTEXT_MENU_SCAN_LINK ? info.linkUrl : info.pageUrl;
  if (!target) return;
  const settings = await loadSettings();
  const scan = correlateThreatIntelligence({
    targetUrl: target,
    sensitivity: settings.scanSensitivity,
    whitelist: settings.whitelist,
    blacklist: settings.blacklist,
    externalProviders: [],
  });
  if (tab?.id !== undefined) {
    await saveTabScan(tab.id, scan);
  }
  chrome.notifications.create(`sx-ctx-${Date.now()}`, {
    type: 'basic',
    iconUrl: 'icons/icon-128.png',
    title: `SENTINEL X Scan: ${scan.riskLevel.replace('_', ' ')}`,
    message: `${scan.domain} (Risk Index ${scan.riskScore}/100): ${scan.recommendedAction}`,
  });
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url) {
    void evaluateTabUrl(tabId, tab.url);
  }
});

chrome.downloads.onCreated.addListener(async (item) => {
  const settings = await loadSettings();
  if (!settings.downloadProtection) return;

  const record = await inspectDownloadItem({
    filename: item.filename || item.url,
    url: item.finalUrl || item.url,
    mimeType: item.mime || 'application/octet-stream',
    sizeBytes: item.totalBytes > 0 ? item.totalBytes : 0,
  });

  const existing = (await chrome.storage.local.get('sentinelx_downloads')).sentinelx_downloads as
    | unknown[]
    | undefined;
  await chrome.storage.local.set({
    sentinelx_downloads: [record, ...(existing ?? []).slice(0, 49)],
  });

  if (settings.notificationsEnabled && (record.riskyExtension || record.doubleExtensionDetected)) {
    chrome.notifications.create(`sx-dl-${item.id}`, {
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: 'SENTINEL X Download Warning',
      message: `${record.filename}: ${record.indicators[0] ?? record.recommendedAction}`,
    });
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === 'PAGE_SIGNALS' && sender.tab?.id !== undefined && sender.tab.url) {
    const { signals, thirdPartyHosts } = message as {
      signals: WebsiteSignals;
      thirdPartyHosts: string[];
    };
    const tabId = sender.tab.id;
    const tabUrl = sender.tab.url;

    (async () => {
      const settings = await loadSettings();
      const scan = await evaluateTabUrl(tabId, tabUrl, signals);

      const host = new URL(tabUrl).hostname;
      const siteDomain = extractDomainParts(host).domain || host;
      const privacyReport = buildPrivacySiteReport({
        siteDomain,
        thirdPartyHosts: thirdPartyHosts ?? [],
        trackerExceptions: settings.trackerExceptions,
        trackerProtectionEnabled: settings.trackerProtection,
        thirdPartyCookiesCount: null,
      });

      const prevPrivacy = (await chrome.storage.local.get('sentinelx_privacy')).sentinelx_privacy as
        | Record<string, unknown>
        | undefined;
      await chrome.storage.local.set({
        sentinelx_privacy: { ...(prevPrivacy ?? {}), [siteDomain]: privacyReport },
      });

      sendResponse({ ok: true, scan });
    })();
    return true;
  }
  return false;
});
