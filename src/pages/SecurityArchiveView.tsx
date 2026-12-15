import React, { useMemo, useState } from 'react';
import { Archive, ChevronDown, ChevronRight, Clock, Download, FileText, Trash2 } from 'lucide-react';
import { RiskIndicator } from '../components/RiskIndicator';
import type { TranslationBundle } from '../locales/translations';
import { calculateSafetyScore, getRiskVisualPalette } from '../scanners/safetyScore';
import {
  buildForensicsTimeline,
  downloadTimelinePdf,
  filterForensicsTimeline,
  type TimelineCategory,
} from '../security/forensicsTimeline';
import { exportRecordsToCsv } from '../storage/indexedDb';
import type {
  AuditTrailEntry,
  DownloadInspectionRecord,
  ForensicInvestigation,
  PrivacySiteReport,
  RiskLevel,
  SecurityNotification,
  SecurityScanResult,
  SentinelSettings,
  SocSecurityEvent,
} from '../types/security';

interface SecurityArchiveViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  scanHistory: SecurityScanResult[];
  downloadHistory: DownloadInspectionRecord[];
  privacyReports: PrivacySiteReport[];
  socEvents: SocSecurityEvent[];
  investigations?: ForensicInvestigation[];
  notifications?: SecurityNotification[];
  auditTrail?: AuditTrailEntry[];
  onClearAllHistory: () => Promise<void>;
  onRecordExportAudit: (format: 'JSON' | 'CSV' | 'PDF') => Promise<void>;
}

type ArchiveTab = 'timeline' | 'scans' | 'downloads' | 'privacy' | 'events' | 'lists';

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const SecurityArchiveView: React.FC<SecurityArchiveViewProps> = ({
  t,
  settings,
  scanHistory,
  downloadHistory,
  privacyReports,
  socEvents,
  investigations = [],
  notifications = [],
  auditTrail = [],
  onClearAllHistory,
  onRecordExportAudit,
}) => {
  const [tab, setTab] = useState<ArchiveTab>('timeline');
  const [query, setQuery] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | TimelineCategory>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | RiskLevel>('all');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [expandedTimelineId, setExpandedTimelineId] = useState<string | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);

  const timelineEvents = useMemo(
    () =>
      buildForensicsTimeline({
        scans: scanHistory,
        investigations,
        downloads: downloadHistory,
        privacyReports,
        socEvents,
        notifications,
        auditTrail,
      }),
    [scanHistory, investigations, downloadHistory, privacyReports, socEvents, notifications, auditTrail]
  );

  const filteredTimeline = useMemo(
    () =>
      filterForensicsTimeline(timelineEvents, {
        query,
        category: categoryFilter,
        severity: severityFilter,
        dateFrom,
        dateTo,
      }),
    [timelineEvents, query, categoryFilter, severityFilter, dateFrom, dateTo]
  );

  const handleExportJson = async () => {
    const bundle = {
      exportedAt: new Date().toISOString(),
      product: 'SENTINEL X SECURITY',
      timeline: filteredTimeline,
      scans: scanHistory,
      downloads: downloadHistory,
      privacyReports,
      socEvents,
      whitelist: settings.whitelist,
      blacklist: settings.blacklist,
    };
    downloadText(`sentinel-x-archive-${Date.now()}.json`, JSON.stringify(bundle, null, 2), 'application/json');
    await onRecordExportAudit('JSON');
  };

  const handleExportCsv = async () => {
    if (tab === 'timeline') {
      const csv = exportRecordsToCsv(
        filteredTimeline.map((e) => ({
          id: e.id,
          timestamp: e.timestamp,
          category: e.category,
          severity: e.severity,
          title: e.title,
          target: e.target,
          summary: e.summary,
          source: e.source,
        })),
        [
          { key: 'id', label: 'Event ID' },
          { key: 'timestamp', label: 'Timestamp' },
          { key: 'category', label: 'Category' },
          { key: 'severity', label: 'Severity' },
          { key: 'title', label: 'Title' },
          { key: 'target', label: 'Target' },
          { key: 'summary', label: 'Summary' },
          { key: 'source', label: 'Source' },
        ]
      );
      downloadText(`sentinel-x-forensics-timeline-${Date.now()}.csv`, csv, 'text/csv');
    } else {
      const csv = exportRecordsToCsv(
        scanHistory.map((s) => ({
          id: s.id,
          timestamp: s.timestamp,
          domain: s.domain,
          normalizedUrl: s.normalizedUrl,
          riskLevel: s.riskLevel,
          safetyScore: `${calculateSafetyScore(s.riskScore)}%`,
          riskScore: s.riskScore,
          confidence: s.confidence,
          status: s.status,
        })),
        [
          { key: 'id', label: 'Scan ID' },
          { key: 'timestamp', label: 'Timestamp' },
          { key: 'domain', label: 'Domain' },
          { key: 'normalizedUrl', label: 'Normalized URL' },
          { key: 'riskLevel', label: 'Risk Level' },
          { key: 'safetyScore', label: 'Safety %' },
          { key: 'riskScore', label: 'Risk Index' },
          { key: 'confidence', label: 'Confidence' },
          { key: 'status', label: 'Verdict Status' },
        ]
      );
      downloadText(`sentinel-x-scans-${Date.now()}.csv`, csv, 'text/csv');
    }
    await onRecordExportAudit('CSV');
  };

  const handleExportPdf = async () => {
    downloadTimelinePdf(filteredTimeline);
    await onRecordExportAudit('PDF');
  };

  const q = query.trim().toLowerCase();

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-1.5">
            {[
              { id: 'timeline' as const, label: `Forensics Timeline (${timelineEvents.length})` },
              { id: 'scans' as const, label: `Scans (${scanHistory.length})` },
              { id: 'downloads' as const, label: `Downloads (${downloadHistory.length})` },
              { id: 'privacy' as const, label: `Privacy (${privacyReports.length})` },
              { id: 'events' as const, label: `Events (${socEvents.length})` },
              { id: 'lists' as const, label: 'Blocked & Whitelisted' },
            ].map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap ${
                  tab === item.id
                    ? 'bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18]'
                    : 'bg-slate-100 dark:bg-[#15243A] text-slate-600 dark:text-[#8CA1BC]'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={t.common.searchPlaceholder}
              className="px-3 py-1.5 text-xs rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <button
              type="button"
              onClick={handleExportJson}
              className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-slate-800 dark:text-[#F2F6FC] inline-flex items-center gap-1"
            >
              <Download className="w-3.5 h-3.5" />
              <span>JSON</span>
            </button>
            <button
              type="button"
              onClick={handleExportCsv}
              className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-slate-800 dark:text-[#F2F6FC] inline-flex items-center gap-1"
            >
              <Download className="w-3.5 h-3.5" />
              <span>CSV</span>
            </button>
            <button
              type="button"
              onClick={handleExportPdf}
              className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-slate-800 dark:text-[#F2F6FC] inline-flex items-center gap-1"
            >
              <FileText className="w-3.5 h-3.5" />
              <span>PDF</span>
            </button>
            {confirmClearOpen ? (
              <div className="inline-flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={async () => {
                    await onClearAllHistory();
                    setConfirmClearOpen(false);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-[#D92D47] dark:bg-[#FF4D65] text-white text-xs font-semibold"
                >
                  Confirm Clear
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClearOpen(false)}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs text-slate-600 dark:text-[#8CA1BC]"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClearOpen(true)}
                className="px-3 py-1.5 rounded-lg border border-[#D92D47]/35 text-xs font-medium text-[#D92D47] dark:text-[#FF4D65] inline-flex items-center gap-1"
              >
                <Trash2 className="w-3.5 h-3.5" />
                <span>{t.common.clearHistory}</span>
              </button>
            )}
          </div>
        </div>

        {tab === 'timeline' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-3 border-t border-slate-200 dark:border-[#8CA1BC]/12 text-xs">
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as 'all' | TimelineCategory)}
              aria-label="Filter timeline by category"
              className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            >
              <option value="all">All Event Categories</option>
              <option value="url_scan">Website Scans</option>
              <option value="threat_event">Threat Detections</option>
              <option value="forensic_investigation">Forensic Investigations</option>
              <option value="file_scan">File Scans</option>
              <option value="privacy_event">Privacy Reports</option>
              <option value="security_warning">Security Warnings</option>
              <option value="audit_action">Audit Actions</option>
            </select>

            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as 'all' | RiskLevel)}
              aria-label="Filter timeline by severity"
              className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            >
              <option value="all">All Severities</option>
              <option value="CRITICAL_RISK">Critical Risk</option>
              <option value="HIGH_RISK">High Risk</option>
              <option value="MEDIUM_RISK">Medium Risk</option>
              <option value="LOW_RISK">Low Risk</option>
              <option value="SAFE_SIGNALS">Safe Signals</option>
            </select>

            <input
              type="date"
              value={dateFrom}
              onChange={(e) => setDateFrom(e.target.value)}
              aria-label="From date"
              className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />

            <input
              type="date"
              value={dateTo}
              onChange={(e) => setDateTo(e.target.value)}
              aria-label="To date"
              className="px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
        {tab === 'timeline' && (
          <div>
            {filteredTimeline.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500 dark:text-[#8CA1BC]">
                <Clock className="w-6 h-6 mx-auto mb-2 opacity-60" />
                {t.common.emptyStateTitle}
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10">
                {filteredTimeline.map((ev) => {
                  const isOpen = expandedTimelineId === ev.id;
                  return (
                    <div key={ev.id} className="p-4 text-xs space-y-2">
                      <button
                        type="button"
                        onClick={() => setExpandedTimelineId(isOpen ? null : ev.id)}
                        className="w-full flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-start"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {isOpen ? (
                            <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          )}
                          <RiskIndicator level={ev.severity} />
                          <span className="font-mono text-[11px] text-[#0099C7] dark:text-[#20CFFF] shrink-0">
                            {ev.category.replace(/_/g, ' ')}
                          </span>
                          <span className="font-semibold text-slate-900 dark:text-[#F2F6FC] truncate">
                            {ev.title}
                          </span>
                        </div>
                        <div className="flex items-center gap-3 font-mono text-[11px] text-slate-500 dark:text-[#8CA1BC] shrink-0">
                          <span>{ev.source}</span>
                          <span className="tabular-nums">{new Date(ev.timestamp).toLocaleString()}</span>
                        </div>
                      </button>

                      {isOpen && (
                        <div className="ps-6 space-y-1.5 text-xs">
                          <div className="font-mono text-slate-700 dark:text-[#F2F6FC] break-all">
                            Target: {ev.target}
                          </div>
                          <div className="text-slate-600 dark:text-[#8CA1BC]">{ev.summary}</div>
                          {ev.evidenceDetails.length > 0 && (
                            <ul className="list-disc pl-4 text-slate-600 dark:text-[#8CA1BC] space-y-0.5">
                              {ev.evidenceDetails.map((d, i) => (
                                <li key={i}>{d}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {tab === 'scans' && (
          <div className="overflow-x-auto">
            {scanHistory.filter((s) => !q || s.normalizedUrl.toLowerCase().includes(q)).length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500 dark:text-[#8CA1BC]">
                <Archive className="w-6 h-6 mx-auto mb-2 opacity-60" />
                {t.common.emptyStateTitle}
              </div>
            ) : (
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#8CA1BC]/12 text-slate-500 dark:text-[#8CA1BC]">
                    <th className="py-3 px-6 font-medium">URL</th>
                    <th className="py-3 px-4 font-medium">Classification</th>
                    <th className="py-3 px-4 font-medium text-right">Safety %</th>
                    <th className="py-3 px-4 font-medium text-right">Risk %</th>
                    <th className="py-3 px-4 font-medium">Status</th>
                    <th className="py-3 px-4 font-medium">Source</th>
                    <th className="py-3 px-6 font-medium text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10">
                  {scanHistory
                    .filter((s) => !q || s.normalizedUrl.toLowerCase().includes(q))
                    .map((s) => (
                      <tr key={s.id}>
                        <td className="py-3 px-6 font-mono text-slate-900 dark:text-[#F2F6FC] max-w-[260px] truncate">
                          {s.normalizedUrl}
                        </td>
                        <td className="py-3 px-4">
                          <RiskIndicator level={s.riskLevel} />
                        </td>
                        <td
                          className={`py-3 px-4 text-right font-mono font-bold tabular-nums ${
                            getRiskVisualPalette(s.riskLevel).textClass
                          }`}
                        >
                          {calculateSafetyScore(s.riskScore)}%
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-[#F2F6FC]">
                          {s.riskScore}/100
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-600 dark:text-[#8CA1BC]">{s.status}</td>
                        <td className="py-3 px-4 text-slate-500 dark:text-[#8CA1BC]">{s.detectionSource}</td>
                        <td className="py-3 px-6 text-right font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                          {new Date(s.timestamp).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {tab === 'downloads' && (
          <div className="p-6 divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 text-xs">
            {downloadHistory.length === 0 ? (
              <div className="py-8 text-center text-slate-500 dark:text-[#8CA1BC]">
                No download inspection reports archived.
              </div>
            ) : (
              downloadHistory.map((d) => (
                <div key={d.id} className="py-3 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-900 dark:text-[#F2F6FC] truncate">
                      {d.filename}
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 dark:text-[#8CA1BC] truncate">
                      {d.sha256 ? `SHA-256: ${d.sha256}` : 'No local hash'}
                    </div>
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    {typeof d.riskScore === 'number' && (
                      <span className="font-mono text-[11px] tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                        {calculateSafetyScore(d.riskScore)}% Safety · {d.riskScore}% Risk
                      </span>
                    )}
                    <RiskIndicator level={d.riskLevel} />
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'privacy' && (
          <div className="p-6 divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 text-xs">
            {privacyReports.length === 0 ? (
              <div className="py-8 text-center text-slate-500 dark:text-[#8CA1BC]">
                No privacy reports archived.
              </div>
            ) : (
              privacyReports.map((p) => (
                <div key={p.siteDomain} className="py-3 flex items-center justify-between">
                  <span className="font-mono text-slate-900 dark:text-[#F2F6FC]">{p.siteDomain}</span>
                  <span className="font-mono tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                    {p.blockedRequests} blocked / {p.totalThirdPartyRequests} third-party requests
                  </span>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'events' && (
          <div className="p-6 divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 text-xs">
            {socEvents.length === 0 ? (
              <div className="py-8 text-center text-slate-500 dark:text-[#8CA1BC]">
                No security events archived.
              </div>
            ) : (
              socEvents.map((e) => (
                <div key={e.id} className="py-3 flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="font-mono text-slate-900 dark:text-[#F2F6FC] truncate">{e.target}</div>
                    <div className="text-slate-500 dark:text-[#8CA1BC]">{e.evidenceSummary}</div>
                  </div>
                  <span className="font-mono text-slate-600 dark:text-[#8CA1BC] shrink-0">{e.status}</span>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'lists' && (
          <div className="p-6 grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
            <div>
              <h4 className="font-semibold text-slate-900 dark:text-[#F2F6FC] mb-2">
                Blocked Domains ({settings.blacklist.length})
              </h4>
              {settings.blacklist.length === 0 ? (
                <p className="text-slate-500 dark:text-[#8CA1BC]">No blocked domains configured.</p>
              ) : (
                <ul className="space-y-1 font-mono text-[#D92D47] dark:text-[#FF4D65]">
                  {settings.blacklist.map((d) => (
                    <li key={d}>{d}</li>
                  ))}
                </ul>
              )}
            </div>
            <div>
              <h4 className="font-semibold text-slate-900 dark:text-[#F2F6FC] mb-2">
                Whitelisted Domains ({settings.whitelist.length})
              </h4>
              {settings.whitelist.length === 0 ? (
                <p className="text-slate-500 dark:text-[#8CA1BC]">No whitelisted domains configured.</p>
              ) : (
                <ul className="space-y-1 font-mono text-[#15996C] dark:text-[#23D69A]">
                  {settings.whitelist.map((d) => (
                    <li key={d}>{d}</li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
