import React, { useState } from 'react';
import { Archive, Download, Trash2 } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { exportRecordsToCsv } from '../storage/indexedDb';
import type {
  DownloadInspectionRecord,
  PrivacySiteReport,
  SecurityScanResult,
  SentinelSettings,
  SocSecurityEvent,
} from '../types/security';
import { RiskIndicator } from '../components/RiskIndicator';

interface SecurityArchiveViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  scanHistory: SecurityScanResult[];
  downloadHistory: DownloadInspectionRecord[];
  privacyReports: PrivacySiteReport[];
  socEvents: SocSecurityEvent[];
  onClearAllHistory: () => Promise<void>;
  onRecordExportAudit: (format: 'JSON' | 'CSV') => Promise<void>;
}

type ArchiveTab = 'scans' | 'downloads' | 'privacy' | 'events' | 'lists';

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
  onClearAllHistory,
  onRecordExportAudit,
}) => {
  const [tab, setTab] = useState<ArchiveTab>('scans');
  const [query, setQuery] = useState('');

  const handleExportJson = async () => {
    const bundle = {
      exportedAt: new Date().toISOString(),
      product: 'SENTINEL X SECURITY',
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
    const csv = exportRecordsToCsv(
      scanHistory.map((s) => ({
        id: s.id,
        timestamp: s.timestamp,
        domain: s.domain,
        normalizedUrl: s.normalizedUrl,
        riskLevel: s.riskLevel,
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
        { key: 'riskScore', label: 'Risk Index' },
        { key: 'confidence', label: 'Confidence' },
        { key: 'status', label: 'Verdict Status' },
      ]
    );
    downloadText(`sentinel-x-scans-${Date.now()}.csv`, csv, 'text/csv');
    await onRecordExportAudit('CSV');
  };

  const q = query.trim().toLowerCase();

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1.5">
          {[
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
            onClick={onClearAllHistory}
            className="px-3 py-1.5 rounded-lg border border-[#D92D47]/35 text-xs font-medium text-[#D92D47] dark:text-[#FF4D65] inline-flex items-center gap-1"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t.common.clearHistory}</span>
          </button>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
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
                    <th className="py-3 px-4 font-medium">Risk</th>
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
                  <RiskIndicator level={d.riskLevel} />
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
