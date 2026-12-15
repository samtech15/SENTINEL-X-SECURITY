import { inspectDownloadItem } from '../downloads/downloadGuard';
import { correlateThreatIntelligence, type ExternalProviderHit } from '../intelligence/correlationEngine';
import { DISCONNECT_TRACKER_RULES, buildPrivacySiteReport } from '../privacy/privacyShield';
import { extractDomainParts } from '../scanners/urlIntelligence';
import { activateEmergencyLockdown, restoreFromEmergencyLockdown } from '../security/emergencyLockdown';
import { buildNotification, buildSocEventFromScan, createAuditEntry } from '../security/socManager';
import { apiScanUrl } from '../services/apiClient';
import { getAllRecords, putRecord } from '../storage/indexedDb';
import { loadSettings, saveSettings } from '../storage/settingsStore';
import type {
  BrowserPermissionsSummary,
  DownloadInspectionRecord,
  PrivacySiteReport,
  SecurityScanResult,
  SocSecurityEvent,
  WebsiteSignals,
  WebsiteStorageIndicators,
} from '../types/security';

const CONTEXT_MENU_SCAN_LINK = 'sentinelx-scan-link';
const CONTEXT_MENU_SCAN_PAGE = 'sentinelx-scan-page';
const TAB_SCAN_CACHE_KEY = 'sentinelx_tab_scans';
const PRIVACY_CACHE_KEY = 'sentinelx_privacy';
const DOWNLOAD_CACHE_KEY = 'sentinelx_downloads';
const TRACKER_RULE_BASE_ID = 1001;

// Deduplicate live backend scans per URL across rapid tab events (3 minute TTL)
const recentBackendScanByUrl = new Map<string, { scan: SecurityScanResult; ts: number }>();
// Track inspected download IDs so onChanged updates instead of duplicating
const inspectedDownloads = new Map<number, string>();

async function syncDeclarativeTrackerRules(): Promise<void> {
  if (!chrome.declarativeNetRequest?.updateDynamicRules) return;
  try {
    const settings = await loadSettings();
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((r) => r.id);

    if (!settings.extensionEnabled || !settings.trackerProtection) {
      if (removeRuleIds.length > 0) {
        await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds });
      }
      return;
    }

    const excludedDomains = settings.trackerExceptions
      .map((d) => d.trim().toLowerCase().replace(/^www\./, ''))
      .filter(Boolean);

    const addRules: chrome.declarativeNetRequest.Rule[] = DISCONNECT_TRACKER_RULES.map((rule, idx) => ({
      id: TRACKER_RULE_BASE_ID + idx,
      priority: 1,
      action: { type: chrome.declarativeNetRequest.RuleActionType.BLOCK },
      condition: {
        urlFilter: `||${rule.domain}^`,
        domainType: chrome.declarativeNetRequest.DomainType.THIRD_PARTY,
        resourceTypes: [
          chrome.declarativeNetRequest.ResourceType.SCRIPT,
          chrome.declarativeNetRequest.ResourceType.IMAGE,
          chrome.declarativeNetRequest.ResourceType.XMLHTTPREQUEST,
          chrome.declarativeNetRequest.ResourceType.SUB_FRAME,
          chrome.declarativeNetRequest.ResourceType.PING,
          chrome.declarativeNetRequest.ResourceType.OTHER,
        ],
        ...(excludedDomains.length > 0 ? { excludedInitiatorDomains: excludedDomains } : {}),
      },
    }));

    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules,
    });
  } catch {
    // Ignore if declarativeNetRequest API is unavailable in constrained environment
  }
}

async function saveTabScan(tabId: number, result: SecurityScanResult): Promise<void> {
  const existing = (await chrome.storage.local.get(TAB_SCAN_CACHE_KEY))[TAB_SCAN_CACHE_KEY] as
    | Record<string, SecurityScanResult>
    | undefined;
  const updated = { ...(existing ?? {}), [String(tabId)]: result };
  await chrome.storage.local.set({ [TAB_SCAN_CACHE_KEY]: updated });
  await putRecord('scan_history', result as unknown as Record<string, unknown>);
}

async function recordSocAndAlerts(
  scan: SecurityScanResult,
  notifyEnabled: boolean,
  notifyCriticalOnly: boolean,
  notifySilent: boolean
): Promise<void> {
  const existingEvents = await getAllRecords<SocSecurityEvent>('soc_events');
  const socEvent = buildSocEventFromScan(scan, existingEvents);
  if (socEvent) {
    await putRecord('soc_events', socEvent as unknown as Record<string, unknown>);
  }

  const audit = createAuditEntry({
    action: 'SCAN_COMPLETED',
    summary: `Extension inspected ${scan.domain}: ${scan.riskLevel} (Index ${scan.riskScore}/100)`,
    target: scan.normalizedUrl,
  });
  await putRecord('audit_trail', audit as unknown as Record<string, unknown>);

  const shouldNotify =
    notifyEnabled &&
    (scan.riskLevel === 'CRITICAL_RISK' ||
      scan.riskLevel === 'HIGH_RISK' ||
      (!notifyCriticalOnly && scan.riskLevel === 'MEDIUM_RISK'));

  if (shouldNotify) {
    const notif = buildNotification({
      category:
        scan.riskLevel === 'CRITICAL_RISK'
          ? 'Critical Threat'
          : scan.riskLevel === 'HIGH_RISK'
            ? 'High Risk'
            : 'Suspicious Website',
      severity: scan.riskLevel,
      title: `SENTINEL X: ${scan.domain}`,
      message: scan.recommendedAction,
      target: scan.normalizedUrl,
    });
    await putRecord('notifications', notif as unknown as Record<string, unknown>);
    chrome.notifications.create(`sx-tab-${scan.domain}-${Date.now()}`, {
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: `SENTINEL X: ${scan.riskLevel.replace('_', ' ')}`,
      message: `${scan.domain} — ${scan.recommendedAction}`,
      silent: notifySilent,
    });
  }
}

function badgeForRisk(
  level: SecurityScanResult['riskLevel'],
  riskScore: number
): { text: string; color: string } {
  const safetyPct = Math.max(0, Math.min(100, 100 - Math.round(riskScore)));
  const text = `${safetyPct}%`;
  switch (level) {
    case 'CRITICAL_RISK':
      return { text, color: '#FF4D65' };
    case 'HIGH_RISK':
      return { text, color: '#FF4D65' };
    case 'MEDIUM_RISK':
      return { text, color: '#FFB547' };
    case 'LOW_RISK':
      return { text, color: '#20CFFF' };
    default:
      return { text, color: '#23D69A' };
  }
}

function toExternalProviderHits(remoteScan: SecurityScanResult): ExternalProviderHit[] {
  return remoteScan.providerSummaries.map((summary) => ({
    provider: summary.provider,
    name: summary.name,
    status: summary.status,
    verdict: summary.verdict,
    checkedAt: summary.checkedAt,
    evidence: remoteScan.evidence.filter((ev) => ev.source === summary.provider),
  }));
}

async function evaluateTabUrl(
  tabId: number,
  url: string,
  signals?: WebsiteSignals,
  forceDeepRemote = false
): Promise<SecurityScanResult | null> {
  if (!url.startsWith('http://') && !url.startsWith('https://')) {
    return null;
  }
  const settings = await loadSettings();
  if (!settings.extensionEnabled) {
    try {
      await chrome.action.setBadgeText({ tabId, text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#475569' });
      await chrome.action.setTitle({
        tabId,
        title: 'SENTINEL X SECURITY — Extension Turned Off (Standby)',
      });
    } catch {
      // Ignore closed tab
    }
    return null;
  }
  if (!settings.realTimeProtection && !forceDeepRemote) return null;

  let externalProviders: ExternalProviderHit[] = [];
  const shouldQueryRemote =
    (settings.externalThreatLookupsConsent || forceDeepRemote) && settings.phishingDetection;

  if (shouldQueryRemote) {
    const cachedRemote = recentBackendScanByUrl.get(url);
    if (!forceDeepRemote && cachedRemote && Date.now() - cachedRemote.ts < 3 * 60 * 1000) {
      externalProviders = toExternalProviderHits(cachedRemote.scan);
    } else {
      try {
        const remoteScan = await apiScanUrl({
          url,
          sensitivity: settings.scanSensitivity,
          whitelist: settings.whitelist,
          blacklist: settings.blacklist,
          enabledProviders: settings.enabledProviders,
          consentGranted: settings.externalThreatLookupsConsent || forceDeepRemote,
          inspectWebsite: false,
        });
        recentBackendScanByUrl.set(url, { scan: remoteScan, ts: Date.now() });
        externalProviders = toExternalProviderHits(remoteScan);
      } catch {
        // Backend offline or unreachable — local correlation continues cleanly without faking results
      }
    }
  }

  const scan = correlateThreatIntelligence({
    targetUrl: url,
    sensitivity: settings.scanSensitivity,
    whitelist: settings.whitelist,
    blacklist: settings.blacklist,
    externalProviders,
    websiteSignals: signals,
  });

  await saveTabScan(tabId, scan);
  await recordSocAndAlerts(
    scan,
    settings.notificationsEnabled,
    settings.notifyCriticalOnly,
    settings.notificationsSilent
  );

  const safetyScore = Math.max(0, Math.min(100, 100 - Math.round(scan.riskScore)));
  const badge = badgeForRisk(scan.riskLevel, scan.riskScore);
  try {
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
    await chrome.action.setTitle({
      tabId,
      title: `SENTINEL X: ${safetyScore}% Safety (${scan.riskScore}% Risk · ${scan.riskLevel.replace('_', ' ')}) — Click to verify with Deep Scan`,
    });
  } catch {
    // Tab may have closed mid-scan
  }

  return scan;
}

async function handleDownloadInspection(item: chrome.downloads.DownloadItem): Promise<void> {
  const settings = await loadSettings();
  if (!settings.extensionEnabled || !settings.downloadProtection) return;

  const resolvedFilename = item.filename || item.url;
  if (!resolvedFilename) return;

  const existingId = inspectedDownloads.get(item.id);
  const record: DownloadInspectionRecord = await inspectDownloadItem({
    filename: resolvedFilename,
    url: item.finalUrl || item.url,
    mimeType: item.mime || 'application/octet-stream',
    sizeBytes: item.totalBytes > 0 ? item.totalBytes : Math.max(0, item.bytesReceived || 0),
  });
  if (existingId) {
    record.id = existingId;
  } else {
    inspectedDownloads.set(item.id, record.id);
  }

  const existingList = ((await chrome.storage.local.get(DOWNLOAD_CACHE_KEY))[DOWNLOAD_CACHE_KEY] ??
    []) as DownloadInspectionRecord[];
  const merged = [record, ...existingList.filter((d) => d.id !== record.id)].slice(0, 50);
  await chrome.storage.local.set({ [DOWNLOAD_CACHE_KEY]: merged });
  await putRecord('download_history', record as unknown as Record<string, unknown>);

  if (
    settings.notificationsEnabled &&
    !existingId &&
    (record.riskyExtension || record.doubleExtensionDetected)
  ) {
    const notif = buildNotification({
      category: 'Download Warning',
      severity: record.riskLevel,
      title: `Suspicious download: ${record.filename}`,
      message: record.indicators[0] ?? record.recommendedAction,
      target: record.url,
    });
    await putRecord('notifications', notif as unknown as Record<string, unknown>);
    chrome.notifications.create(`sx-dl-${item.id}`, {
      type: 'basic',
      iconUrl: 'icons/icon-128.png',
      title: 'SENTINEL X Download Warning',
      message: `${record.filename}: ${record.indicators[0] ?? record.recommendedAction}`,
      silent: settings.notificationsSilent,
    });
  }
}

async function countThirdPartyCookiesForDomain(siteDomain: string, pageUrl: string): Promise<number | null> {
  try {
    if (!chrome.cookies?.getAll || !chrome.permissions?.contains) return null;
    const granted = await chrome.permissions.contains({ permissions: ['cookies'] });
    if (!granted) return null;
    const cookies = await chrome.cookies.getAll({ url: pageUrl });
    const thirdParty = cookies.filter((c) => {
      const cDom = c.domain.replace(/^\./, '').toLowerCase();
      return cDom !== siteDomain && !cDom.endsWith(`.${siteDomain}`);
    });
    return thirdParty.length;
  } catch {
    return null;
  }
}

async function evaluateAllOpenTabsOnStartup(): Promise<void> {
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (activeTab?.id !== undefined && activeTab.url) {
      await evaluateTabUrl(activeTab.id, activeTab.url);
    }
  } catch {
    // Ignore restricted/no-tab contexts
  }
}

chrome.runtime.onInstalled.addListener(() => {
  void syncDeclarativeTrackerRules();
  void evaluateAllOpenTabsOnStartup();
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

chrome.runtime.onStartup.addListener(() => {
  void syncDeclarativeTrackerRules();
  void evaluateAllOpenTabsOnStartup();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'local' && changes.sentinel_x_settings_v1) {
    void syncDeclarativeTrackerRules();
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const target = info.menuItemId === CONTEXT_MENU_SCAN_LINK ? info.linkUrl : info.pageUrl;
  if (!target) return;
  const settings = await loadSettings();
  if (!settings.extensionEnabled) return;

  let externalProviders: ExternalProviderHit[] = [];
  if (settings.externalThreatLookupsConsent) {
    try {
      const remote = await apiScanUrl({
        url: target,
        sensitivity: settings.scanSensitivity,
        whitelist: settings.whitelist,
        blacklist: settings.blacklist,
        enabledProviders: settings.enabledProviders,
        consentGranted: true,
        inspectWebsite: false,
      });
      externalProviders = toExternalProviderHits(remote);
    } catch {
      // Fallback safely to local correlation
    }
  }

  const scan = correlateThreatIntelligence({
    targetUrl: target,
    sensitivity: settings.scanSensitivity,
    whitelist: settings.whitelist,
    blacklist: settings.blacklist,
    externalProviders,
  });
  if (tab?.id !== undefined) {
    await saveTabScan(tab.id, scan);
  }
  await recordSocAndAlerts(
    scan,
    settings.notificationsEnabled,
    settings.notifyCriticalOnly,
    settings.notificationsSilent
  );

  chrome.notifications.create(`sx-ctx-${Date.now()}`, {
    type: 'basic',
    iconUrl: 'icons/icon-128.png',
    title: `SENTINEL X Scan: ${scan.riskLevel.replace('_', ' ')}`,
    message: `${scan.domain} (Risk Index ${scan.riskScore}/100): ${scan.recommendedAction}`,
    silent: settings.notificationsSilent,
  });
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const targetUrl = changeInfo.url || (changeInfo.status === 'complete' ? tab.url : undefined);
  if (targetUrl) {
    void evaluateTabUrl(tabId, targetUrl);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab.url || (!tab.url.startsWith('http://') && !tab.url.startsWith('https://'))) {
      return;
    }
    const settings = await loadSettings();
    if (!settings.extensionEnabled) {
      await chrome.action.setBadgeText({ tabId, text: 'OFF' });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#475569' });
      return;
    }
    const existing = (await chrome.storage.local.get(TAB_SCAN_CACHE_KEY))[TAB_SCAN_CACHE_KEY] as
      | Record<string, SecurityScanResult>
      | undefined;
    const cached = existing?.[String(tabId)];
    if (cached && cached.target === tab.url) {
      const safetyScore = Math.max(0, Math.min(100, 100 - Math.round(cached.riskScore)));
      const badge = badgeForRisk(cached.riskLevel, cached.riskScore);
      await chrome.action.setBadgeText({ tabId, text: badge.text });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
      await chrome.action.setTitle({
        tabId,
        title: `SENTINEL X: ${safetyScore}% Safety (${cached.riskScore}% Risk · ${cached.riskLevel.replace('_', ' ')}) — Click to verify with Deep Scan`,
      });
    } else {
      void evaluateTabUrl(tabId, tab.url);
    }
  } catch {
    // Ignore restricted/closed tab
  }
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  try {
    const existing = (await chrome.storage.local.get(TAB_SCAN_CACHE_KEY))[TAB_SCAN_CACHE_KEY] as
      | Record<string, SecurityScanResult>
      | undefined;
    if (existing && existing[String(tabId)]) {
      const copy = { ...existing };
      delete copy[String(tabId)];
      await chrome.storage.local.set({ [TAB_SCAN_CACHE_KEY]: copy });
    }
  } catch {
    // Ignore storage cleanup error
  }
});

chrome.downloads.onCreated.addListener((item) => {
  void handleDownloadInspection(item);
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (!delta.filename?.current && delta.state?.current !== 'complete') return;
  try {
    const matches = await chrome.downloads.search({ id: delta.id });
    if (matches[0]) {
      await handleDownloadInspection(matches[0]);
    }
  } catch {
    // Ignore search errors
  }
});

async function persistPrivacyForTab(
  tabUrl: string,
  thirdPartyHosts: string[],
  storageIndicators?: WebsiteStorageIndicators,
  browserPermissions?: BrowserPermissionsSummary
): Promise<PrivacySiteReport | null> {
  try {
    const settings = await loadSettings();
    const host = new URL(tabUrl).hostname;
    const siteDomain = extractDomainParts(host).domain || host;
    const cookieCount = await countThirdPartyCookiesForDomain(siteDomain, tabUrl);

    const privacyReport = buildPrivacySiteReport({
      siteDomain,
      thirdPartyHosts,
      trackerExceptions: settings.trackerExceptions,
      trackerProtectionEnabled: settings.extensionEnabled && settings.trackerProtection,
      thirdPartyCookiesCount: cookieCount,
      storageIndicators,
      browserPermissions,
    });

    const prevPrivacy = (await chrome.storage.local.get(PRIVACY_CACHE_KEY))[PRIVACY_CACHE_KEY] as
      | Record<string, PrivacySiteReport>
      | undefined;
    await chrome.storage.local.set({
      [PRIVACY_CACHE_KEY]: { ...(prevPrivacy ?? {}), [siteDomain]: privacyReport },
    });
    await putRecord('privacy_reports', privacyReport as unknown as Record<string, unknown>);
    return privacyReport;
  } catch {
    return null;
  }
}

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
      const scan = await evaluateTabUrl(tabId, tabUrl, signals, false);
      const privacyReport = settings.extensionEnabled
        ? await persistPrivacyForTab(
            tabUrl,
            thirdPartyHosts ?? [],
            signals?.storageIndicators,
            signals?.permissionsSummary
          )
        : null;
      sendResponse({
        ok: true,
        scan,
        privacyReport,
        extensionEnabled: settings.extensionEnabled,
        showOnPageHud: settings.extensionEnabled && settings.realTimeProtection,
        language: settings.language,
      });
    })();
    return true;
  }

  if (message?.type === 'SCAN_ACTIVE_TAB_DEEP' && sender.tab?.id !== undefined && sender.tab.url) {
    const { signals, thirdPartyHosts } = message as {
      signals?: WebsiteSignals;
      thirdPartyHosts?: string[];
    };
    const tabId = sender.tab.id;
    const tabUrl = sender.tab.url;

    (async () => {
      const settings = await loadSettings();
      const scan = await evaluateTabUrl(tabId, tabUrl, signals, true);
      const privacyReport = settings.extensionEnabled
        ? await persistPrivacyForTab(
            tabUrl,
            thirdPartyHosts ?? [],
            signals?.storageIndicators,
            signals?.permissionsSummary
          )
        : null;
      sendResponse({
        ok: Boolean(scan),
        scan,
        privacyReport,
        extensionEnabled: settings.extensionEnabled,
        language: settings.language,
      });
    })();
    return true;
  }

  if (message?.type === 'SCAN_TAB_NOW') {
    const { tabId, url, deepRemote } = message as {
      tabId: number;
      url: string;
      deepRemote?: boolean;
    };
    (async () => {
      let signals: WebsiteSignals | undefined;
      let thirdPartyHosts: string[] = [];
      try {
        const livePage = (await chrome.tabs.sendMessage(tabId, {
          type: 'REQUEST_PAGE_SIGNALS',
        })) as { signals?: WebsiteSignals; thirdPartyHosts?: string[] } | undefined;
        signals = livePage?.signals;
        thirdPartyHosts = livePage?.thirdPartyHosts ?? [];
      } catch {
        // Page might not allow content script injection (e.g. chrome:// or Web Store)
      }
      const scan = await evaluateTabUrl(tabId, url, signals, Boolean(deepRemote));
      const privacyReport =
        thirdPartyHosts.length > 0 || signals?.storageIndicators
          ? await persistPrivacyForTab(
              url,
              thirdPartyHosts,
              signals?.storageIndicators,
              signals?.permissionsSummary
            )
          : null;
      sendResponse({ ok: Boolean(scan), scan, privacyReport });
    })();
    return true;
  }

  if (message?.type === 'REPORT_FALSE_POSITIVE') {
    const { domain, url } = message as { domain?: string; url?: string };
    (async () => {
      const cleanDomain = extractDomainParts((domain || '').trim().toLowerCase()).domain || (domain || '').trim().toLowerCase();
      if (!cleanDomain) {
        sendResponse({ ok: false });
        return;
      }
      const settings = await loadSettings();
      if (!settings.whitelist.includes(cleanDomain)) {
        const updated = { ...settings, whitelist: [...settings.whitelist, cleanDomain] };
        await saveSettings(updated);
      }
      const audit = createAuditEntry({
        action: 'DOMAIN_WHITELISTED',
        summary: `User reported false positive warning and trusted domain ${cleanDomain}.`,
        target: url || cleanDomain,
      });
      await putRecord('audit_trail', audit as unknown as Record<string, unknown>);

      let scan: SecurityScanResult | null = null;
      if (sender.tab?.id !== undefined && sender.tab.url) {
        scan = await evaluateTabUrl(sender.tab.id, sender.tab.url, undefined, false);
      }
      sendResponse({ ok: true, scan });
    })();
    return true;
  }

  if (message?.type === 'SET_EMERGENCY_LOCKDOWN') {
    const { active } = message as { active: boolean };
    (async () => {
      const current = await loadSettings();
      const updated = active
        ? activateEmergencyLockdown(current)
        : restoreFromEmergencyLockdown(current);
      await saveSettings(updated);
      await syncDeclarativeTrackerRules();
      const audit = createAuditEntry({
        action: 'CONFIG_CHANGED',
        summary: active
          ? 'Emergency Lockdown activated: strict privacy, tracker blocking, and local-only posture enabled.'
          : 'Emergency Lockdown deactivated: restored previous protection settings.',
      });
      await putRecord('audit_trail', audit as unknown as Record<string, unknown>);
      sendResponse({ ok: true, settings: updated });
    })();
    return true;
  }

  if (message?.type === 'SYNC_TRACKER_RULES') {
    (async () => {
      await syncDeclarativeTrackerRules();
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message?.type === 'SET_EXTENSION_POWER') {
    const { enabled } = message as { enabled: boolean };
    (async () => {
      const current = await loadSettings();
      const updated = { ...current, extensionEnabled: Boolean(enabled) };
      await saveSettings(updated);
      await syncDeclarativeTrackerRules();

      const audit = createAuditEntry({
        action: 'CONFIG_CHANGED',
        summary: enabled
          ? 'Master extension protection turned ON by user.'
          : 'Master extension protection turned OFF (Standby) by user.',
      });
      await putRecord('audit_trail', audit as unknown as Record<string, unknown>);

      try {
        const tabs = await chrome.tabs.query({});
        if (!enabled) {
          await Promise.all(
            tabs
              .filter((t) => t.id !== undefined)
              .map(async (t) => {
                try {
                  await chrome.action.setBadgeText({ tabId: t.id!, text: 'OFF' });
                  await chrome.action.setBadgeBackgroundColor({ tabId: t.id!, color: '#475569' });
                  await chrome.action.setTitle({
                    tabId: t.id!,
                    title: 'SENTINEL X SECURITY — Extension Turned Off (Standby)',
                  });
                  await chrome.tabs.sendMessage(t.id!, {
                    type: 'EXTENSION_POWER_CHANGED',
                    enabled: false,
                  });
                } catch {
                  // Ignore closed/protected tabs
                }
              })
          );
          sendResponse({ ok: true, enabled: false, scan: null });
        } else {
          const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
          let activeScan: SecurityScanResult | null = null;
          if (activeTab?.id !== undefined && activeTab.url) {
            let signals: WebsiteSignals | undefined;
            try {
              const livePage = (await chrome.tabs.sendMessage(activeTab.id, {
                type: 'REQUEST_PAGE_SIGNALS',
              })) as { signals?: WebsiteSignals } | undefined;
              signals = livePage?.signals;
            } catch {
              // Ignore pages without content script
            }
            activeScan = await evaluateTabUrl(activeTab.id, activeTab.url, signals, false);
            try {
              await chrome.tabs.sendMessage(activeTab.id, {
                type: 'EXTENSION_POWER_CHANGED',
                enabled: true,
                scan: activeScan,
              });
            } catch {
              // Ignore
            }
          }
          sendResponse({ ok: true, enabled: true, scan: activeScan });
        }
      } catch {
        sendResponse({ ok: true, enabled: Boolean(enabled), scan: null });
      }
    })();
    return true;
  }

  return false;
});
