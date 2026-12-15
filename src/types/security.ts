export type RiskLevel =
  | 'SAFE_SIGNALS'
  | 'LOW_RISK'
  | 'MEDIUM_RISK'
  | 'HIGH_RISK'
  | 'CRITICAL_RISK';

export type ScanStatus =
  | 'NO_KNOWN_THREAT'
  | 'VERIFIED_MALICIOUS'
  | 'INCONCLUSIVE'
  | 'UNAVAILABLE';

export type ProviderId =
  | 'local_heuristics'
  | 'google_safe_browsing'
  | 'virustotal'
  | 'urlhaus'
  | 'phishtank'
  | 'phishstats'
  | 'phishing_database'
  | 'abuseipdb'
  | 'openphish_feed'
  | 'feodo_tracker'
  | 'disconnect_lists'
  | 'dns_rdap_tls';

export type ThreatCategory =
  | 'phishing'
  | 'malware'
  | 'malicious_ip'
  | 'suspicious_domain'
  | 'botnet'
  | 'ransomware'
  | 'command_and_control'
  | 'public_incident'
  | 'tracker'
  | 'insecure_transport'
  | 'suspicious_download';

export type ProviderHealth = 'configured' | 'public_feed' | 'unconfigured' | 'error' | 'rate_limited';

export interface ProviderStatusInfo {
  id: ProviderId;
  name: string;
  purpose: string;
  requiresKey: boolean;
  configured: boolean;
  health: ProviderHealth;
  lastCheckedAt: string;
  note: string;
}

export interface UnifiedEvidenceItem {
  id: string;
  dedupeKey: string;
  source: ProviderId;
  sourceLabel: string;
  category: ThreatCategory;
  severity: RiskLevel;
  confidence: number; // 0..100
  title: string;
  evidence: string;
  observedFact: string;
  timestamp: string;
  providerStatus: 'ok' | 'unavailable' | 'rate_limited' | 'error';
  independent: boolean;
  repeatedCount?: number;
}

export interface UrlNormalizationResult {
  originalUrl: string;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  asciiHostname: string;
  unicodeHostname: string;
  domain: string;
  subdomain: string;
  tld: string;
  port: string;
  path: string;
  queryParams: Array<{ key: string; value: string; suspicious: boolean }>;
  isIpAddress: boolean;
  isHttps: boolean;
  hasPunycode: boolean;
  hasMixedScripts: boolean;
  isShortener: boolean;
  lookalikeTarget: string | null;
  hasCredentialsInUrl: boolean;
  valid: boolean;
  error?: string;
}

export interface RedirectHop {
  step: number;
  url: string;
  statusCode: number | null;
  domain: string;
  isExternalTransition: boolean;
  suspiciousIndicators: string[];
}

export interface TlsCertificateInfo {
  available: boolean;
  protocol?: string;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  expired?: boolean;
  note: string;
}

export interface DnsRdapInfo {
  available: boolean;
  aRecords: string[];
  aaaaRecords: string[];
  mxRecords: string[];
  nsRecords: string[];
  txtSummary: string[];
  rdapRegistrar?: string;
  rdapCreatedDate?: string;
  domainAgeDays?: number;
  note: string;
}

export interface SecurityHeadersInspection {
  available: boolean;
  strictTransportSecurity: string | null;
  contentSecurityPolicy: string | null;
  xFrameOptions: string | null;
  xContentTypeOptions: string | null;
  referrerPolicy: string | null;
  missingRecommended: string[];
}

export interface WebsiteStorageIndicators {
  documentCookiesCount: number;
  localStorageKeys: number;
  sessionStorageKeys: number;
}

export interface BrowserPermissionsSummary {
  camera: string;
  microphone: string;
  geolocation: string;
  notifications: string;
}

export interface WebsiteSignals {
  url: string;
  mixedContentItems: string[];
  insecureForms: Array<{ action: string; method: string; hasPasswordInput: boolean }>;
  thirdPartyScripts: string[];
  suspiciousIframes: Array<{ src: string; reason: string }>;
  riskyExternalLinks: Array<{ href: string; reason: string }>;
  pageTitle?: string;
  brandImpersonationHint?: string | null;
  deceptivePopupDetected?: boolean;
  paymentHarvestingRisk?: boolean;
  authRedirectMismatch?: boolean;
  storageIndicators?: WebsiteStorageIndicators;
  permissionsSummary?: BrowserPermissionsSummary;
}

export interface SecurityScanResult {
  id: string;
  target: string;
  normalizedUrl: string;
  domain: string;
  timestamp: string;
  riskLevel: RiskLevel;
  riskScore: number; // 0..100 calibrated risk index (NOT inverted safety score)
  confidence: number; // 0..100
  status: ScanStatus;
  detectionSource: string;
  recommendedAction: string;
  urlAnalysis: UrlNormalizationResult;
  evidence: UnifiedEvidenceItem[];
  providerSummaries: Array<{
    provider: ProviderId;
    name: string;
    status: 'ok' | 'unavailable' | 'skipped_no_consent' | 'rate_limited' | 'error';
    verdict: string;
    checkedAt: string;
  }>;
  websiteSignals?: WebsiteSignals;
  disclaimer: string;
}

export interface ForensicInvestigation {
  id: string;
  timestamp: string;
  originalUrl: string;
  normalizedUrl: string;
  domain: string;
  scanResult: SecurityScanResult;
  redirectChain: RedirectHop[];
  redirectCount: number;
  finalDestination: string;
  tlsInfo: TlsCertificateInfo;
  dnsRdap: DnsRdapInfo;
  securityHeaders: SecurityHeadersInspection;
  websiteSignals?: WebsiteSignals;
  observedFacts: string[];
  analyticalConclusions: string[];
  analysisNotes: string;
}

export interface DownloadInspectionRecord {
  id: string;
  filename: string;
  url: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string | null;
  timestamp: string;
  riskLevel: RiskLevel;
  riskScore?: number;
  status: ScanStatus;
  indicators: string[];
  doubleExtensionDetected: boolean;
  riskyExtension: boolean;
  detectedSignature?: string | null;
  signatureMismatch?: boolean;
  vtHashChecked: boolean;
  vtDetectionSummary?: string;
  recommendedAction: string;
  limitationNotice: string;
}

export type TrackerCategory = 'advertising' | 'analytics' | 'social' | 'fingerprinting_indicator' | 'third_party';

export interface TrackerDetection {
  id: string;
  siteDomain: string;
  trackerDomain: string;
  category: TrackerCategory;
  blocked: boolean;
  source: 'Disconnect List' | 'Heuristic Request Monitor';
  timestamp: string;
  requestCount: number;
}

export interface PrivacySiteReport {
  siteDomain: string;
  lastUpdated: string;
  totalThirdPartyRequests: number;
  blockedRequests: number;
  thirdPartyCookiesCount: number | null;
  cookiesNote: string;
  trackers: TrackerDetection[];
  suspiciousExternalScripts: string[];
  externalDomains?: string[];
  storageIndicators?: WebsiteStorageIndicators;
  browserPermissions?: BrowserPermissionsSummary;
}

export type GeoPrecision =
  | 'SOURCE_REPORTED'
  | 'IP_GEOLOCATION_ESTIMATE'
  | 'DOMAIN_REGISTRATION'
  | 'UNKNOWN_ORIGIN';

export interface ThreatRadarIndicator {
  id: string;
  indicator: string;
  indicatorType: 'url' | 'domain' | 'ip';
  category: ThreatCategory;
  countryCode: string | null;
  countryName: string;
  coordinates: [number, number] | null; // [lon, lat]
  geoPrecision: GeoPrecision;
  source: string;
  confidence: number;
  timestamp: string;
  freshnessMinutes: number;
  summary: string;
}

export interface RadarFeedHealth {
  name: string;
  status: 'live' | 'cached' | 'unavailable';
  indicatorCount: number;
  updatedAt: string;
  note?: string;
}

export type SocEventStatus = 'NEW' | 'INVESTIGATING' | 'CONFIRMED' | 'FALSE_POSITIVE' | 'RESOLVED';

export interface SocSecurityEvent {
  id: string;
  dedupeKey: string;
  eventType: string;
  severity: RiskLevel;
  detectionSource: string;
  timestamp: string;
  target: string;
  evidenceSummary: string;
  status: SocEventStatus;
  investigationId?: string;
}

export type NotificationCategory =
  | 'Critical Threat'
  | 'High Risk'
  | 'Suspicious Website'
  | 'Download Warning'
  | 'Privacy Alert'
  | 'Intelligence Update'
  | 'System Warning';

export interface SecurityNotification {
  id: string;
  category: NotificationCategory;
  severity: RiskLevel;
  title: string;
  message: string;
  target?: string;
  timestamp: string;
  read: boolean;
}

export interface AuditTrailEntry {
  id: string;
  action:
    | 'SCAN_INITIATED'
    | 'SCAN_COMPLETED'
    | 'CONFIG_CHANGED'
    | 'DOMAIN_BLOCKED'
    | 'DOMAIN_WHITELISTED'
    | 'EXTERNAL_API_SUBMISSION'
    | 'REPORT_EXPORTED'
    | 'HISTORY_CLEARED';
  actor: 'USER' | 'EXTENSION_POLICY';
  timestamp: string;
  summary: string;
  target?: string;
}

export type AiAnalystMode = 'beginner' | 'expert';

export interface AiAnalysisStructuredResponse {
  executiveSummary: string;
  detectedIndicators: string[];
  evidence: string[];
  riskClassification: string;
  confidenceAssessment: string;
  possibleImpact: string;
  recommendedDefensiveActions: string[];
  uncertaintyNotice: string;
  mode?: AiAnalystMode;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  mode?: AiAnalystMode;
  structured?: AiAnalysisStructuredResponse;
  contextRef?: string;
  timestamp: string;
}

export type AppLanguage = 'en' | 'fr' | 'ar';
export type AppTheme = 'dark' | 'light';
export type ScanSensitivity = 'balanced' | 'strict' | 'paranoid';

export interface EmergencyLockdownSnapshot {
  active: boolean;
  activatedAt: string;
  previousSettings: {
    extensionEnabled: boolean;
    realTimeProtection: boolean;
    downloadProtection: boolean;
    trackerProtection: boolean;
    phishingDetection: boolean;
    externalThreatLookupsConsent: boolean;
    scanSensitivity: ScanSensitivity;
    notifyCriticalOnly: boolean;
  };
}

export interface SentinelSettings {
  extensionEnabled: boolean;
  realTimeProtection: boolean;
  downloadProtection: boolean;
  trackerProtection: boolean;
  phishingDetection: boolean;
  aiAnalysisEnabled: boolean;
  aiConsentGranted: boolean;
  externalThreatLookupsConsent: boolean;
  notificationsEnabled: boolean;
  notifyCriticalOnly: boolean;
  notificationsSilent: boolean;
  scanSensitivity: ScanSensitivity;
  retentionDays: number;
  language: AppLanguage;
  theme: AppTheme;
  whitelist: string[];
  blacklist: string[];
  trackerExceptions: string[];
  enabledProviders: Record<ProviderId, boolean>;
  emergencyLockdown?: EmergencyLockdownSnapshot | null;
}

export type NavSection =
  | 'control_center'
  | 'web_intelligence'
  | 'url_forensics'
  | 'download_guard'
  | 'privacy_shield'
  | 'extension_auditor'
  | 'global_threat_radar'
  | 'sentinel_ai'
  | 'soc_command_center'
  | 'security_archive'
  | 'settings'
  | 'developer_github';

export interface ExtensionPermissionFinding {
  permission: string;
  severity: RiskLevel;
  category: 'host_access' | 'browser_api' | 'data_access' | 'network';
  explanation: string;
}

export interface AuditedExtensionRecord {
  id: string;
  name: string;
  version: string;
  enabled: boolean;
  installType: string;
  permissions: string[];
  hostPermissions: string[];
  riskScore: number;
  riskLevel: RiskLevel;
  broadHostAccess: boolean;
  permissionChangesSinceLastAudit: string[];
  findings: ExtensionPermissionFinding[];
}

export interface ServiceConfigAuditItem {
  id: string;
  displayName: string;
  envVar: string | null;
  required: boolean;
  tier: string;
  configured: boolean;
  statusLabel: string;
  plainExplanation: string;
  registrationUrl: string | null;
  setupInstruction: string;
}

export interface ConfigurationAuditReport {
  checkedAt: string;
  overallReadiness: 'fully_configured' | 'ready_with_ai' | 'ready_core_and_free_feeds';
  headline: string;
  missingOptionalCount: number;
  services: ServiceConfigAuditItem[];
}


