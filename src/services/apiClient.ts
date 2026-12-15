import type {
  AiAnalysisStructuredResponse,
  AppLanguage,
  ConfigurationAuditReport,
  ForensicInvestigation,
  ProviderId,
  ProviderStatusInfo,
  ScanSensitivity,
  SecurityScanResult,
  ThreatRadarIndicator,
} from '../types/security';

const EXTENSION_BACKEND_KEY = 'sentinelx_backend_url';
const DEFAULT_HOSTED_API_BASE =
  (typeof import.meta !== 'undefined' &&
    (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_EXTENSION_API_URL) ||
  'https://ais-dev-6expr4bun3cbzo42ml7yjv-349216314581.europe-west2.run.app';

export function isExtensionEnvironment(): boolean {
  try {
    return typeof location !== 'undefined' && location.protocol === 'chrome-extension:';
  } catch {
    return false;
  }
}

export async function getExtensionBackendUrl(): Promise<string> {
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      const stored = await chrome.storage.local.get(EXTENSION_BACKEND_KEY);
      const val = stored?.[EXTENSION_BACKEND_KEY];
      if (typeof val === 'string' && val.trim()) {
        return val.trim().replace(/\/+$/, '');
      }
    }
    if (typeof localStorage !== 'undefined') {
      const val = localStorage.getItem(EXTENSION_BACKEND_KEY);
      if (val && val.trim()) return val.trim().replace(/\/+$/, '');
    }
  } catch {
    // Ignore storage read error
  }
  return DEFAULT_HOSTED_API_BASE.replace(/\/+$/, '');
}

export async function setExtensionBackendUrl(url: string): Promise<string> {
  const clean = url.trim().replace(/\/+$/, '') || DEFAULT_HOSTED_API_BASE;
  try {
    if (typeof chrome !== 'undefined' && chrome.storage?.local) {
      await chrome.storage.local.set({ [EXTENSION_BACKEND_KEY]: clean });
    }
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(EXTENSION_BACKEND_KEY, clean);
    }
  } catch {
    // Ignore storage write error
  }
  return clean;
}

async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  if (!isExtensionEnvironment()) {
    return fetch(path, init);
  }

  const primaryBase = await getExtensionBackendUrl();
  try {
    return await fetch(`${primaryBase}${path}`, init);
  } catch (primaryErr) {
    if (primaryBase !== 'http://localhost:3000') {
      try {
        return await fetch(`http://localhost:3000${path}`, init);
      } catch {
        throw primaryErr;
      }
    }
    throw primaryErr;
  }
}

export async function apiFetchProvidersStatus(): Promise<{
  providers: ProviderStatusInfo[];
  aiConfigured: boolean;
  timestamp: string;
}> {
  const resp = await apiFetch('/api/providers/status');
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiFetchConfigAudit(): Promise<ConfigurationAuditReport> {
  const resp = await apiFetch('/api/config/audit');
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiVerifyLiveConnections(): Promise<{
  checkedAt: string;
  results: Array<{ service: string; ok: boolean; message: string }>;
}> {
  const resp = await apiFetch('/api/providers/verify', { method: 'POST' });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiScanUrl(payload: {
  url: string;
  sensitivity: ScanSensitivity;
  whitelist: string[];
  blacklist: string[];
  enabledProviders: Partial<Record<ProviderId, boolean>>;
  consentGranted: boolean;
  inspectWebsite?: boolean;
}): Promise<SecurityScanResult> {
  const resp = await apiFetch('/api/scan/url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = (await resp.json()) as { scanResult?: SecurityScanResult; error?: string };
  if (!resp.ok || !data.scanResult) {
    throw new Error(data.error || `Scan failed (HTTP ${resp.status})`);
  }
  return data.scanResult;
}

export async function apiInspectForensics(payload: {
  url: string;
  sensitivity: ScanSensitivity;
  whitelist: string[];
  blacklist: string[];
  enabledProviders: Partial<Record<ProviderId, boolean>>;
  consentGranted: boolean;
  analysisNotes?: string;
}): Promise<ForensicInvestigation> {
  const resp = await apiFetch('/api/forensics/inspect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = (await resp.json()) as { investigation?: ForensicInvestigation; error?: string };
  if (!resp.ok || !data.investigation) {
    throw new Error(data.error || `Forensic inspection failed (HTTP ${resp.status})`);
  }
  return data.investigation;
}

export async function apiLookupDownloadHash(payload: {
  sha256: string;
  consentGranted: boolean;
}): Promise<{
  status: 'ok' | 'unavailable' | 'rate_limited' | 'error';
  verdict: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
}> {
  const resp = await apiFetch('/api/downloads/hash-lookup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || `Hash lookup failed (HTTP ${resp.status})`);
  }
  return data;
}

export async function apiFetchRadarIndicators(): Promise<{
  indicators: ThreatRadarIndicator[];
  sourceAttribution: string[];
  feedHealth?: import('../types/security').RadarFeedHealth[];
  dataFreshness?: 'live' | 'cached';
  deduplicatedCount?: number;
  fetchedAt: string;
  unavailableReason?: string;
}> {
  const resp = await apiFetch('/api/radar/indicators');
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiAnalyzeWithAi(payload: {
  question: string;
  language: AppLanguage;
  consentGranted: boolean;
  mode?: import('../types/security').AiAnalystMode;
  scanContext?: unknown;
}): Promise<AiAnalysisStructuredResponse> {
  const resp = await apiFetch('/api/ai/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = (await resp.json()) as { analysis?: AiAnalysisStructuredResponse; error?: string };
  if (!resp.ok || !data.analysis) {
    throw new Error(data.error || `Sentinel AI request failed (HTTP ${resp.status})`);
  }
  return data.analysis;
}
