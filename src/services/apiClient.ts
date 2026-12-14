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

export async function apiFetchProvidersStatus(): Promise<{
  providers: ProviderStatusInfo[];
  aiConfigured: boolean;
  timestamp: string;
}> {
  const resp = await fetch('/api/providers/status');
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiFetchConfigAudit(): Promise<ConfigurationAuditReport> {
  const resp = await fetch('/api/config/audit');
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiVerifyLiveConnections(): Promise<{
  checkedAt: string;
  results: Array<{ service: string; ok: boolean; message: string }>;
}> {
  const resp = await fetch('/api/providers/verify', { method: 'POST' });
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
  const resp = await fetch('/api/scan/url', {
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
  const resp = await fetch('/api/forensics/inspect', {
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
  const resp = await fetch('/api/downloads/hash-lookup', {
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
  fetchedAt: string;
  unavailableReason?: string;
}> {
  const resp = await fetch('/api/radar/indicators');
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return resp.json();
}

export async function apiAnalyzeWithAi(payload: {
  question: string;
  language: AppLanguage;
  consentGranted: boolean;
  scanContext?: unknown;
}): Promise<AiAnalysisStructuredResponse> {
  const resp = await fetch('/api/ai/analyze', {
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
