import { calibrateRiskClassification } from '../scanners/riskEngine';
import { evaluateLocalUrlIndicators, normalizeAndAnalyzeUrl } from '../scanners/urlIntelligence';
import type {
  ProviderId,
  ScanSensitivity,
  SecurityScanResult,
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

export interface CorrelationInput {
  targetUrl: string;
  sensitivity: ScanSensitivity;
  whitelist: string[];
  blacklist: string[];
  externalProviders: ExternalProviderHit[];
  websiteSignals?: WebsiteSignals;
}

export function correlateThreatIntelligence(input: CorrelationInput): SecurityScanResult {
  const urlAnalysis = normalizeAndAnalyzeUrl(input.targetUrl);
  const localEvidence = evaluateLocalUrlIndicators(urlAnalysis, input.whitelist, input.blacklist);

  const websiteEvidence: UnifiedEvidenceItem[] = [];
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
        sourceLabel: 'Website DOM Monitor',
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

  const externalEvidence = input.externalProviders.flatMap((p) => p.evidence);
  const allEvidence = [...localEvidence, ...websiteEvidence, ...externalEvidence];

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
      'Absence of known threat indicators does not guarantee absolute safety. Results reflect active checks at the scan timestamp.',
  };
}
