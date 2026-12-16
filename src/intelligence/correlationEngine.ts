import { calibrateRiskClassification } from '../scanners/riskEngine';
import { evaluateLocalUrlIndicators, normalizeAndAnalyzeUrl } from '../scanners/urlIntelligence';
import type {
  DnsRdapInfo,
  ProviderId,
  RedirectHop,
  ScanSensitivity,
  SecurityHeadersInspection,
  SecurityScanResult,
  TlsCertificateInfo,
  UnifiedEvidenceItem,
  WebsiteSignals,
} from '../types/security';

export interface ExternalProviderHit {
  provider: ProviderId;
  name: string;
  status: 'ok' | 'unavailable' | 'skipped_no_consent' | 'rate_limited' | 'error';
  verdict: string;
  checkedAt: string;
  evidence: UnifiedEvidenceItem[];
}

export interface ForensicRiskSignals {
  redirectChain?: RedirectHop[];
  tlsInfo?: TlsCertificateInfo;
  dnsRdap?: DnsRdapInfo;
  securityHeaders?: SecurityHeadersInspection;
}

export interface CorrelationInput {
  targetUrl: string;
  sensitivity: ScanSensitivity;
  whitelist: string[];
  blacklist: string[];
  externalProviders: ExternalProviderHit[];
  websiteSignals?: WebsiteSignals;
  forensicSignals?: ForensicRiskSignals;
}

export function correlateThreatIntelligence(input: CorrelationInput): SecurityScanResult {
  const urlAnalysis = normalizeAndAnalyzeUrl(input.targetUrl);
  const localEvidence = evaluateLocalUrlIndicators(urlAnalysis, input.whitelist, input.blacklist);

  const websiteEvidence: UnifiedEvidenceItem[] = [];
  const forensicEvidence: UnifiedEvidenceItem[] = [];
  const now = new Date().toISOString();

  if (input.websiteSignals) {
    if (input.websiteSignals.mixedContentItems.length > 0) {
      websiteEvidence.push({
        id: `web-mixed-${Date.now()}`,
        dedupeKey: `mixed-content:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Website DOM Monitor',
        category: 'insecure_transport',
        severity: 'MEDIUM_RISK',
        confidence: 95,
        title: 'Mixed content detected on HTTPS page',
        evidence: `${input.websiteSignals.mixedContentItems.length} insecure HTTP resource(s) loaded on HTTPS page.`,
        observedFact: `DOM contains ${input.websiteSignals.mixedContentItems.length} HTTP subresource references.`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (input.websiteSignals.insecureForms.length > 0) {
      websiteEvidence.push({
        id: `web-forms-${Date.now()}`,
        dedupeKey: `insecure-forms:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Live Anti-Phishing DOM Monitor',
        category: 'phishing',
        severity: 'HIGH_RISK',
        confidence: 94,
        title: 'Insecure login or credential form submission',
        evidence: `${input.websiteSignals.insecureForms.length} form(s) transmit over HTTP or to an unverified external action.`,
        observedFact: `Form action uses unencrypted or cross-origin credential submission.`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (input.websiteSignals.brandImpersonationHint) {
      const hint = input.websiteSignals.brandImpersonationHint;
      const isSentence = hint.length > 32;
      websiteEvidence.push({
        id: `web-brand-${Date.now()}`,
        dedupeKey: `dom-brand-impersonation:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Live Anti-Phishing DOM Monitor',
        category: 'phishing',
        severity: 'HIGH_RISK',
        confidence: 90,
        title: isSentence
          ? 'Credential form mimics protected brand'
          : `Credential form mimics protected brand (${hint})`,
        evidence: isSentence
          ? hint
          : `Page requests sensitive credentials while referencing "${hint}" on non-official domain "${urlAnalysis.domain || urlAnalysis.hostname}".`,
        observedFact: `DOM credential form paired with brand mismatch.`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (input.websiteSignals.paymentHarvestingRisk) {
      websiteEvidence.push({
        id: `web-pay-${Date.now()}`,
        dedupeKey: `payment-harvesting:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Live Anti-Phishing DOM Monitor',
        category: 'phishing',
        severity: 'HIGH_RISK',
        confidence: 86,
        title: 'Suspicious payment or seed-phrase harvesting form signals',
        evidence: 'Detected unverified payment card, banking PIN, or wallet seed-phrase prompt indicators on a suspicious or unencrypted origin.',
        observedFact: 'DOM contains sensitive financial/wallet input fields on unverified host.',
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (input.websiteSignals.deceptivePopupDetected) {
      websiteEvidence.push({
        id: `web-popup-${Date.now()}`,
        dedupeKey: `deceptive-popup:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Live Anti-Phishing DOM Monitor',
        category: 'phishing',
        severity: 'MEDIUM_RISK',
        confidence: 80,
        title: 'Deceptive modal or overlay authentication prompt detected',
        evidence: 'Full-viewport overlay modal presents a password or urgent security verification prompt.',
        observedFact: 'High-z-index overlay contains credential prompt.',
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (input.websiteSignals.authRedirectMismatch) {
      websiteEvidence.push({
        id: `web-auth-redir-${Date.now()}`,
        dedupeKey: `auth-redirect-mismatch:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Live Anti-Phishing DOM Monitor',
        category: 'phishing',
        severity: 'MEDIUM_RISK',
        confidence: 82,
        title: 'Suspicious external authentication redirect parameter',
        evidence: 'Login page contains external redirect_uri / next destination differing from the current domain.',
        observedFact: 'Credential page pairs password input with cross-domain redirect target.',
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (input.websiteSignals.suspiciousIframes.length > 0) {
      websiteEvidence.push({
        id: `web-iframe-${Date.now()}`,
        dedupeKey: `suspicious-iframes:${urlAnalysis.hostname}`,
        source: 'local_heuristics',
        sourceLabel: 'Website DOM Monitor',
        category: 'suspicious_domain',
        severity: 'MEDIUM_RISK',
        confidence: 80,
        title: 'Suspicious iframe embedding behavior',
        evidence: input.websiteSignals.suspiciousIframes.map((f) => `${f.src}: ${f.reason}`).join('; '),
        observedFact: `Detected ${input.websiteSignals.suspiciousIframes.length} suspicious iframe element(s).`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
  }

  if (input.forensicSignals) {
    const { tlsInfo, dnsRdap, redirectChain, securityHeaders } = input.forensicSignals;
    if (tlsInfo?.available && tlsInfo.expired) {
      forensicEvidence.push({
        id: `tls-expired-${Date.now()}`,
        dedupeKey: `tls-expired:${urlAnalysis.hostname}`,
        source: 'dns_rdap_tls',
        sourceLabel: 'TLS Certificate Inspector',
        category: 'insecure_transport',
        severity: 'HIGH_RISK',
        confidence: 96,
        title: 'Expired TLS certificate detected',
        evidence: `Certificate expired on ${tlsInfo.validTo ?? 'unknown date'} (Issuer: ${tlsInfo.issuer ?? 'unknown'}).`,
        observedFact: `TLS handshake returned expired X.509 certificate.`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (dnsRdap?.domainAgeDays !== undefined && dnsRdap.domainAgeDays <= 30) {
      forensicEvidence.push({
        id: `rdap-young-${Date.now()}`,
        dedupeKey: `newly-registered:${urlAnalysis.domain}`,
        source: 'dns_rdap_tls',
        sourceLabel: 'RDAP Domain Age Inspector',
        category: 'suspicious_domain',
        severity: dnsRdap.domainAgeDays <= 7 ? 'HIGH_RISK' : 'MEDIUM_RISK',
        confidence: 84,
        title: `Newly registered domain (${dnsRdap.domainAgeDays} days old)`,
        evidence: `RDAP registration date ${dnsRdap.rdapCreatedDate ?? 'recent'} (${dnsRdap.rdapRegistrar ?? 'registrar unknown'}).`,
        observedFact: `Domain age verified at ${dnsRdap.domainAgeDays} days via RDAP.`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    const crossRedirects = (redirectChain ?? []).filter((h) => h.isExternalTransition);
    if (crossRedirects.length > 0) {
      forensicEvidence.push({
        id: `redir-cross-${Date.now()}`,
        dedupeKey: `cross-domain-redirects:${urlAnalysis.hostname}`,
        source: 'dns_rdap_tls',
        sourceLabel: 'Redirect Chain Analyzer',
        category: 'phishing',
        severity: crossRedirects.length >= 2 ? 'MEDIUM_RISK' : 'LOW_RISK',
        confidence: 82,
        title: `Cross-domain redirect transition(s) (${crossRedirects.length})`,
        evidence: crossRedirects.map((h) => `Hop ${h.step} -> ${h.domain}`).join(', '),
        observedFact: `Observed ${crossRedirects.length} external domain redirect hop(s).`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
    if (securityHeaders?.available && urlAnalysis.isHttps && securityHeaders.missingRecommended.length >= 4) {
      forensicEvidence.push({
        id: `hdr-missing-${Date.now()}`,
        dedupeKey: `missing-sec-headers:${urlAnalysis.hostname}`,
        source: 'dns_rdap_tls',
        sourceLabel: 'HTTP Security Headers Inspector',
        category: 'insecure_transport',
        severity: 'LOW_RISK',
        confidence: 76,
        title: 'Multiple recommended browser security headers missing',
        evidence: `Missing: ${securityHeaders.missingRecommended.join(', ')}`,
        observedFact: `${securityHeaders.missingRecommended.length} recommended security header(s) absent.`,
        timestamp: now,
        providerStatus: 'ok',
        independent: true,
      });
    }
  }

  const externalEvidence = input.externalProviders.flatMap((p) => p.evidence);
  const allEvidence = [...localEvidence, ...websiteEvidence, ...forensicEvidence, ...externalEvidence];

  const hasExternalProviderSuccess = input.externalProviders.some((p) => p.status === 'ok');
  const allProvidersFailed =
    input.externalProviders.length > 0 &&
    input.externalProviders.every((p) => p.status === 'error' || p.status === 'unavailable');

  const evaluated = calibrateRiskClassification(allEvidence, input.sensitivity, {
    hasExternalProviderSuccess,
    allProvidersFailed,
    urlValid: urlAnalysis.valid,
  });

  const activeSources = new Set(
    evaluated.deduplicatedEvidence.map((e) => e.sourceLabel)
  );
  const detectionSource =
    activeSources.size > 0
      ? Array.from(activeSources).join(' + ')
      : hasExternalProviderSuccess
        ? 'Sentinel X Local + External Intelligence'
        : 'Sentinel X Local Intelligence';

  return {
    id: `scan-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    target: input.targetUrl,
    normalizedUrl: urlAnalysis.normalizedUrl || input.targetUrl,
    domain: urlAnalysis.domain || urlAnalysis.hostname || 'unknown',
    timestamp: now,
    riskLevel: evaluated.riskLevel,
    riskScore: evaluated.riskScore,
    confidence: evaluated.confidence,
    status: evaluated.status,
    detectionSource,
    recommendedAction: evaluated.recommendedAction,
    urlAnalysis,
    evidence: evaluated.deduplicatedEvidence,
    providerSummaries: input.externalProviders.map((p) => ({
      provider: p.provider,
      name: p.name,
      status: p.status,
      verdict: p.verdict,
      checkedAt: p.checkedAt,
    })),
    websiteSignals: input.websiteSignals,
    disclaimer:
      'Absence of known threat indicators does not guarantee absolute safety. Results distinguish verified threats, suspicious indicators, and unknown checks.',
  };
}
