import type {
  AuditTrailEntry,
  NotificationCategory,
  RiskLevel,
  SecurityNotification,
  SecurityScanResult,
  SocSecurityEvent,
} from '../types/security';

export function buildSocEventFromScan(
  scan: SecurityScanResult,
  existingEvents: SocSecurityEvent[]
): SocSecurityEvent | null {
  if (scan.riskLevel === 'SAFE_SIGNALS') {
    return null;
  }

  const dedupeKey = `scan-event:${scan.domain}:${scan.riskLevel}`;
  const duplicate = existingEvents.find(
    (ev) => ev.dedupeKey === dedupeKey && ev.status !== 'RESOLVED' && ev.status !== 'FALSE_POSITIVE'
  );
  if (duplicate) {
    return null;
  }

  return {
    id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    dedupeKey,
    eventType: scan.evidence[0]?.category ? `URL ${scan.evidence[0].category.replace(/_/g, ' ')}` : 'URL Risk Alert',
    severity: scan.riskLevel,
    detectionSource: scan.detectionSource,
    timestamp: scan.timestamp,
    target: scan.normalizedUrl,
    evidenceSummary:
      scan.evidence.map((e) => e.title).slice(0, 3).join(' · ') || scan.recommendedAction,
    status: 'NEW',
  };
}

export function buildNotification(params: {
  category: NotificationCategory;
  severity: RiskLevel;
  title: string;
  message: string;
  target?: string;
}): SecurityNotification {
  return {
    id: `ntf-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    category: params.category,
    severity: params.severity,
    title: params.title,
    message: params.message,
    target: params.target,
    timestamp: new Date().toISOString(),
    read: false,
  };
}

export function createAuditEntry(params: {
  action: AuditTrailEntry['action'];
  summary: string;
  target?: string;
  actor?: AuditTrailEntry['actor'];
}): AuditTrailEntry {
  return {
    id: `aud-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    action: params.action,
    actor: params.actor ?? 'USER',
    timestamp: new Date().toISOString(),
    summary: params.summary,
    target: params.target,
  };
}
