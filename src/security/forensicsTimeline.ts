import { jsPDF } from 'jspdf';
import type {
  AuditTrailEntry,
  DownloadInspectionRecord,
  ForensicInvestigation,
  PrivacySiteReport,
  RiskLevel,
  SecurityNotification,
  SecurityScanResult,
  SocSecurityEvent,
} from '../types/security';

export type TimelineCategory =
  | 'url_scan'
  | 'forensic_investigation'
  | 'threat_event'
  | 'file_scan'
  | 'privacy_event'
  | 'security_warning'
  | 'audit_action';

export interface ForensicsTimelineEntry {
  id: string;
  timestamp: string;
  category: TimelineCategory;
  severity: RiskLevel;
  title: string;
  target: string;
  source: string;
  summary: string;
  evidenceDetails: string[];
}

export function buildForensicsTimeline(params: {
  scans: SecurityScanResult[];
  investigations: ForensicInvestigation[];
  downloads: DownloadInspectionRecord[];
  privacyReports: PrivacySiteReport[];
  socEvents: SocSecurityEvent[];
  notifications: SecurityNotification[];
  auditTrail: AuditTrailEntry[];
}): ForensicsTimelineEntry[] {
  const entries: ForensicsTimelineEntry[] = [];

  for (const s of params.scans) {
    entries.push({
      id: `tl-scan-${s.id}`,
      timestamp: s.timestamp,
      category: 'url_scan',
      severity: s.riskLevel,
      title: `Website Analysis · ${s.domain}`,
      target: s.normalizedUrl,
      source: s.detectionSource,
      summary: `Risk ${s.riskScore}/100 (Confidence ${s.confidence}%) · ${s.recommendedAction}`,
      evidenceDetails: s.evidence.map((e) => `[${e.sourceLabel}] ${e.title}: ${e.evidence}`),
    });
  }

  for (const inv of params.investigations) {
    entries.push({
      id: `tl-inv-${inv.id}`,
      timestamp: inv.timestamp,
      category: 'forensic_investigation',
      severity: inv.scanResult.riskLevel,
      title: `Forensic Investigation · ${inv.domain}`,
      target: inv.finalDestination || inv.normalizedUrl,
      source: 'URL Forensics Lab',
      summary: `${inv.redirectCount} redirect hop(s) · TLS ${inv.tlsInfo.available ? inv.tlsInfo.issuer : 'unavailable'}`,
      evidenceDetails: [...inv.observedFacts, ...inv.analyticalConclusions],
    });
  }

  for (const dl of params.downloads) {
    entries.push({
      id: `tl-dl-${dl.id}`,
      timestamp: dl.timestamp,
      category: 'file_scan',
      severity: dl.riskLevel,
      title: `File Inspection · ${dl.filename}`,
      target: dl.url,
      source: 'Advanced File Inspector',
      summary: `${dl.detectedSignature || dl.mimeType}${dl.sha256 ? ` · SHA-256 ${dl.sha256.slice(0, 12)}...` : ''}`,
      evidenceDetails: [
        ...dl.indicators,
        dl.vtDetectionSummary ? `VirusTotal: ${dl.vtDetectionSummary}` : 'VirusTotal hash not queried',
      ],
    });
  }

  for (const priv of params.privacyReports) {
    entries.push({
      id: `tl-priv-${priv.siteDomain}-${priv.lastUpdated}`,
      timestamp: priv.lastUpdated,
      category: 'privacy_event',
      severity: priv.blockedRequests > 0 ? 'LOW_RISK' : 'SAFE_SIGNALS',
      title: `Privacy Shield Telemetry · ${priv.siteDomain}`,
      target: priv.siteDomain,
      source: 'Privacy Shield',
      summary: `${priv.blockedRequests} blocked / ${priv.totalThirdPartyRequests} third-party request(s)`,
      evidenceDetails: priv.trackers.slice(0, 12).map((t) => `${t.trackerDomain} (${t.category}) -> ${t.blocked ? 'Blocked' : 'Observed'}`),
    });
  }

  for (const ev of params.socEvents) {
    entries.push({
      id: `tl-soc-${ev.id}`,
      timestamp: ev.timestamp,
      category: 'threat_event',
      severity: ev.severity,
      title: `Threat Detection · ${ev.eventType}`,
      target: ev.target,
      source: ev.detectionSource,
      summary: `[${ev.status}] ${ev.evidenceSummary}`,
      evidenceDetails: [ev.evidenceSummary, `Event Status: ${ev.status}`],
    });
  }

  for (const notif of params.notifications) {
    entries.push({
      id: `tl-notif-${notif.id}`,
      timestamp: notif.timestamp,
      category: 'security_warning',
      severity: notif.severity,
      title: notif.title,
      target: notif.target || 'browser',
      source: notif.category,
      summary: notif.message,
      evidenceDetails: [notif.message],
    });
  }

  for (const aud of params.auditTrail) {
    entries.push({
      id: `tl-aud-${aud.id}`,
      timestamp: aud.timestamp,
      category: 'audit_action',
      severity: 'SAFE_SIGNALS',
      title: `Audit · ${aud.action.replace(/_/g, ' ')}`,
      target: aud.target || aud.actor,
      source: aud.actor,
      summary: aud.summary,
      evidenceDetails: [aud.summary],
    });
  }

  return entries.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
}

export function filterForensicsTimeline(
  entries: ForensicsTimelineEntry[],
  filters: {
    query?: string;
    category?: 'all' | TimelineCategory;
    severity?: 'all' | RiskLevel;
    dateFrom?: string;
    dateTo?: string;
  }
): ForensicsTimelineEntry[] {
  const q = (filters.query ?? '').trim().toLowerCase();
  const fromMs = filters.dateFrom ? Date.parse(`${filters.dateFrom}T00:00:00.000Z`) : null;
  const toMs = filters.dateTo ? Date.parse(`${filters.dateTo}T23:59:59.999Z`) : null;

  return entries.filter((item) => {
    if (filters.category && filters.category !== 'all' && item.category !== filters.category) {
      return false;
    }
    if (filters.severity && filters.severity !== 'all' && item.severity !== filters.severity) {
      return false;
    }
    const ts = Date.parse(item.timestamp);
    if (fromMs !== null && !Number.isNaN(fromMs) && ts < fromMs) return false;
    if (toMs !== null && !Number.isNaN(toMs) && ts > toMs) return false;

    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      item.target.toLowerCase().includes(q) ||
      item.summary.toLowerCase().includes(q) ||
      item.source.toLowerCase().includes(q) ||
      item.evidenceDetails.some((d) => d.toLowerCase().includes(q))
    );
  });
}

export function downloadTimelinePdf(entries: ForensicsTimelineEntry[]): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  let y = 48;
  const lineHeight = 14;
  const maxWidth = 510;

  const ensureSpace = (needed = 40) => {
    if (y + needed > 780) {
      doc.addPage();
      y = 48;
    }
  };

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.text('SENTINEL X SECURITY — Digital Forensics Timeline', 42, y);
  y += 20;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.text(`Generated: ${new Date().toISOString()} · Total Events: ${entries.length} · Local Storage Archive`, 42, y);
  y += 20;

  for (const item of entries.slice(0, 120)) {
    ensureSpace(48);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10);
    doc.text(`[${item.severity}] ${item.title} (${new Date(item.timestamp).toISOString()})`, 42, y);
    y += lineHeight;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    const wrappedTarget = doc.splitTextToSize(`Target: ${item.target} · Source: ${item.source}`, maxWidth);
    doc.text(wrappedTarget, 42, y);
    y += wrappedTarget.length * 12;

    const wrappedSummary = doc.splitTextToSize(item.summary, maxWidth);
    doc.text(wrappedSummary, 42, y);
    y += wrappedSummary.length * 12 + 8;
  }

  doc.save(`sentinel-x-forensics-timeline-${Date.now()}.pdf`);
}
