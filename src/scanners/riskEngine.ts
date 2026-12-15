import type {
  RiskLevel,
  ScanSensitivity,
  ScanStatus,
  UnifiedEvidenceItem,
} from '../types/security';

export interface RiskEvaluationSummary {
  riskLevel: RiskLevel;
  riskScore: number; // Calibrated 0..100 risk index (higher = higher risk)
  confidence: number; // 0..100
  status: ScanStatus;
  recommendedAction: string;
  deduplicatedEvidence: UnifiedEvidenceItem[];
}

const SEVERITY_BASE: Record<RiskLevel, number> = {
  SAFE_SIGNALS: 0,
  LOW_RISK: 16,
  MEDIUM_RISK: 42,
  HIGH_RISK: 72,
  CRITICAL_RISK: 92,
};

export function deduplicateEvidence(items: UnifiedEvidenceItem[]): UnifiedEvidenceItem[] {
  const map = new Map<string, UnifiedEvidenceItem>();
  for (const item of items) {
    const existing = map.get(item.dedupeKey);
    if (!existing) {
      map.set(item.dedupeKey, { ...item, repeatedCount: 1 });
    } else {
      const keepNew = item.confidence > existing.confidence || SEVERITY_BASE[item.severity] > SEVERITY_BASE[existing.severity];
      const merged = keepNew ? { ...item } : { ...existing };
      merged.repeatedCount = (existing.repeatedCount ?? 1) + 1;
      merged.independent = existing.source !== item.source ? true : existing.independent;
      map.set(item.dedupeKey, merged);
    }
  }
  return Array.from(map.values()).sort(
    (a, b) => SEVERITY_BASE[b.severity] - SEVERITY_BASE[a.severity] || b.confidence - a.confidence
  );
}

export function calibrateRiskClassification(
  rawEvidence: UnifiedEvidenceItem[],
  sensitivity: ScanSensitivity = 'balanced',
  options?: {
    hasExternalProviderSuccess?: boolean;
    allProvidersFailed?: boolean;
    urlValid?: boolean;
  }
): RiskEvaluationSummary {
  const deduplicatedEvidence = deduplicateEvidence(rawEvidence);

  if (options?.urlValid === false) {
    return {
      riskLevel: 'HIGH_RISK',
      riskScore: 80,
      confidence: 95,
      status: 'INCONCLUSIVE',
      recommendedAction: 'Do not navigate to malformed or blocked URI schemes. Verify the source manually.',
      deduplicatedEvidence,
    };
  }

  if (options?.allProvidersFailed && deduplicatedEvidence.length === 0) {
    return {
      riskLevel: 'SAFE_SIGNALS',
      riskScore: 0,
      confidence: 20,
      status: 'UNAVAILABLE',
      recommendedAction:
        'Local inspection found no threat indicators (100% local safety), though external threat intelligence providers were unavailable.',
      deduplicatedEvidence,
    };
  }

  if (deduplicatedEvidence.length === 0) {
    return {
      riskLevel: 'SAFE_SIGNALS',
      riskScore: 0,
      confidence: options?.hasExternalProviderSuccess ? 82 : 58,
      status: options?.hasExternalProviderSuccess ? 'NO_KNOWN_THREAT' : 'INCONCLUSIVE',
      recommendedAction: options?.hasExternalProviderSuccess
        ? 'No known threat indicators observed across active checks. Continue standard browsing caution.'
        : 'Local checks found no known indicators, but external reputation lookup was not run or unavailable.',
      deduplicatedEvidence,
    };
  }

  // Calibrated scoring: takes max independent severity + diminishing bonus for corroborating independent detections
  const sorted = [...deduplicatedEvidence];
  const highest = sorted[0];
  let score = SEVERITY_BASE[highest.severity] * (highest.confidence / 100);

  const independentSources = new Set<string>([highest.source]);
  let corroborationBonus = 0;

  for (let i = 1; i < sorted.length; i++) {
    const item = sorted[i];
    const weight = item.source !== highest.source && !independentSources.has(item.source) ? 0.32 : 0.14;
    independentSources.add(item.source);
    corroborationBonus += (SEVERITY_BASE[item.severity] * (item.confidence / 100)) * weight;
  }

  score = Math.min(100, Math.round(score + Math.min(24, corroborationBonus)));

  // Sensitivity adjustment (only adjusts border thresholds slightly, never fabricates verified malware)
  const sensitivityOffset = sensitivity === 'paranoid' ? 8 : sensitivity === 'strict' ? 4 : 0;
  const calibratedScore = Math.min(100, score + sensitivityOffset);

  const hasVerifiedExternalHit = deduplicatedEvidence.some(
    (e) =>
      e.source !== 'local_heuristics' &&
      (e.severity === 'HIGH_RISK' || e.severity === 'CRITICAL_RISK') &&
      e.confidence >= 80
  );

  let riskLevel: RiskLevel = 'SAFE_SIGNALS';
  if (calibratedScore >= 85 || deduplicatedEvidence.some((e) => e.severity === 'CRITICAL_RISK')) {
    riskLevel = 'CRITICAL_RISK';
  } else if (calibratedScore >= 65 || deduplicatedEvidence.some((e) => e.severity === 'HIGH_RISK')) {
    riskLevel = 'HIGH_RISK';
  } else if (calibratedScore >= 36) {
    riskLevel = 'MEDIUM_RISK';
  } else if (calibratedScore >= 10) {
    riskLevel = 'LOW_RISK';
  }

  const avgConfidence = Math.round(
    deduplicatedEvidence.reduce((acc, item) => acc + item.confidence, 0) / deduplicatedEvidence.length
  );

  const status: ScanStatus = hasVerifiedExternalHit
    ? 'VERIFIED_MALICIOUS'
    : riskLevel === 'SAFE_SIGNALS'
      ? 'NO_KNOWN_THREAT'
      : 'INCONCLUSIVE';

  const recommendedAction =
    riskLevel === 'CRITICAL_RISK'
      ? 'Block access immediately. Do not enter credentials, download files, or proceed past browser warnings.'
      : riskLevel === 'HIGH_RISK'
        ? 'Avoid interacting with this resource. Inspect redirect chain and domain ownership in URL Forensics before trusting.'
        : riskLevel === 'MEDIUM_RISK'
          ? 'Proceed with caution. Verify domain authenticity independently and avoid submitting sensitive credentials.'
          : 'Review noted low-severity indicators. Absence of critical detections does not guarantee safety.';

  return {
    riskLevel,
    riskScore: calibratedScore,
    confidence: avgConfidence,
    status,
    recommendedAction,
    deduplicatedEvidence,
  };
}
