import type { ProviderId, SentinelSettings } from '../types/security';

const SETTINGS_STORAGE_KEY = 'sentinel_x_settings_v1';

export const DEFAULT_ENABLED_PROVIDERS: Record<ProviderId, boolean> = {
  local_heuristics: true,
  google_safe_browsing: true,
  virustotal: true,
  urlhaus: true,
  phishtank: true,
  phishstats: true,
  phishing_database: true,
  abuseipdb: true,
  openphish_feed: true,
  feodo_tracker: true,
  disconnect_lists: true,
  dns_rdap_tls: true,
};

export const DEFAULT_SETTINGS: SentinelSettings = {
  extensionEnabled: true,
  realTimeProtection: true,
  downloadProtection: true,
  trackerProtection: true,
  phishingDetection: true,
  aiAnalysisEnabled: true,
  aiConsentGranted: false,
  externalThreatLookupsConsent: false,
  notificationsEnabled: true,
  notifyCriticalOnly: false,
  notificationsSilent: false,
  scanSensitivity: 'balanced',
  retentionDays: 30,
  language: 'en',
  theme: 'dark',
  whitelist: [],
  blacklist: [],
  trackerExceptions: [],
  enabledProviders: { ...DEFAULT_ENABLED_PROVIDERS },
};

export async function loadSettings(): Promise<SentinelSettings> {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const result = await chrome.storage.local.get(SETTINGS_STORAGE_KEY);
      if (result && result[SETTINGS_STORAGE_KEY]) {
        return {
          ...DEFAULT_SETTINGS,
          ...(result[SETTINGS_STORAGE_KEY] as Partial<SentinelSettings>),
          enabledProviders: {
            ...DEFAULT_ENABLED_PROVIDERS,
            ...((result[SETTINGS_STORAGE_KEY] as Partial<SentinelSettings>).enabledProviders ?? {}),
          },
        };
      }
    }
    if (typeof localStorage !== 'undefined') {
      const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<SentinelSettings>;
        return {
          ...DEFAULT_SETTINGS,
          ...parsed,
          enabledProviders: {
            ...DEFAULT_ENABLED_PROVIDERS,
            ...(parsed.enabledProviders ?? {}),
          },
        };
      }
    }
  } catch {
    // Fallback safely to defaults
  }
  return { ...DEFAULT_SETTINGS };
}

export async function saveSettings(settings: SentinelSettings): Promise<void> {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: settings });
    }
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
    }
  } catch {
    // Ignore storage quota errors cleanly
  }
}
