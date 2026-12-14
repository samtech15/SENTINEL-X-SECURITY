import React, { useMemo, useState } from 'react';
import { BarChart3, Bell, CheckCheck, ShieldAlert } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import type {
  AuditTrailEntry,
  DownloadInspectionRecord,
  PrivacySiteReport,
  ProviderStatusInfo,
  RiskLevel,
  SecurityNotification,
  SecurityScanResult,
  SocEventStatus,
  SocSecurityEvent,
} from '../types/security';
import { RiskIndicator } from '../components/RiskIndicator';

interface SocCommandCenterViewProps {
  t: TranslationBundle;
  scanHistory: SecurityScanResult[];
  downloadHistory: DownloadInspectionRecord[];
  privacyReports: PrivacySiteReport[];
  socEvents: SocSecurityEvent[];
  notifications: SecurityNotification[];
  auditTrail: AuditTrailEntry[];
  providers: ProviderStatusInfo[];
  onUpdateEventStatus: (eventId: string, status: SocEventStatus) => Promise<void>;
  onMarkAllNotificationsRead: () => Promise<void>;
}

const STATUS_OPTIONS: SocEventStatus[] = [
  'NEW',
  'INVESTIGATING',
  'CONFIRMED',
  'FALSE_POSITIVE',
  'RESOLVED',
];

export const SocCommandCenterView: React.FC<SocCommandCenterViewProps> = ({
  t,
  scanHistory,
  downloadHistory,
  privacyReports,
  socEvents,
  notifications,
  auditTrail,
  providers,
  onUpdateEventStatus,
  onMarkAllNotificationsRead,
}) => {
  const [statusFilter, setStatusFilter] = useState<'ALL' | SocEventStatus>('ALL');
  const [searchTerm, setSearchTerm] = useState('');

  const filteredEvents = useMemo(
    () =>
      socEvents.filter(
        (ev) =>
          (statusFilter === 'ALL' || ev.status === statusFilter) &&
          (!searchTerm.trim() ||
            ev.target.toLowerCase().includes(searchTerm.toLowerCase()) ||
            ev.eventType.toLowerCase().includes(searchTerm.toLowerCase()))
      ),
    [socEvents, statusFilter, searchTerm]
  );

  const riskDistribution = useMemo(() => {
    const counts: Record<RiskLevel, number> = {
      SAFE_SIGNALS: 0,
      LOW_RISK: 0,
      MEDIUM_RISK: 0,
      HIGH_RISK: 0,
      CRITICAL_RISK: 0,
    };
    for (const s of scanHistory) counts[s.riskLevel]++;
    return counts;
  }, [scanHistory]);

  const categoryBreakdown = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of scanHistory) {
      for (const e of s.evidence) {
        counts.set(e.category, (counts.get(e.category) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [scanHistory]);

  const maxRiskCount = Math.max(1, ...Object.values(riskDistribution));
  const maxCatCount = Math.max(1, ...categoryBreakdown.map(([, v]) => v));

  return (
    <div className="space-y-6">
      {/* Real Data-Driven Analytics Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Risk Distribution */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Risk Distribution
            </h3>
            <BarChart3 className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
          </div>
          {scanHistory.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC] py-6 text-center">
              No scan data recorded yet.
            </p>
          ) : (
            <div className="space-y-2.5 text-xs">
              {(Object.keys(riskDistribution) as RiskLevel[]).map((level) => {
                const count = riskDistribution[level];
                const pct = Math.round((count / maxRiskCount) * 100);
                return (
                  <div key={level} className="space-y-1">
                    <div className="flex items-center justify-between">
                      <RiskIndicator level={level} />
                      <span className="font-mono tabular-nums text-slate-700 dark:text-[#F2F6FC]">
                        {count}
                      </span>
                    </div>
                    <div className="h-1.5 rounded-full bg-slate-100 dark:bg-[#080E18] overflow-hidden">
                      <div
                        className="h-full bg-[#0099C7] dark:bg-[#20CFFF]"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Threat Categories */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Detected Threat Categories
          </h3>
          {categoryBreakdown.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC] py-6 text-center">
              No threat indicators recorded yet.
            </p>
          ) : (
            <div className="space-y-2.5 text-xs">
              {categoryBreakdown.slice(0, 5).map(([cat, count]) => (
                <div key={cat} className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="capitalize text-slate-700 dark:text-[#F2F6FC]">
                      {cat.replace(/_/g, ' ')}
                    </span>
                    <span className="font-mono tabular-nums text-slate-700 dark:text-[#F2F6FC]">
                      {count}
                    </span>
                  </div>
                  <div className="h-1.5 rounded-full bg-slate-100 dark:bg-[#080E18] overflow-hidden">
                    <div
                      className="h-full bg-[#B88B1E] dark:bg-[#D4AF37]"
                      style={{ width: `${Math.round((count / maxCatCount) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Intelligence Provider Availability & Download/Tracker Totals */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            System Health & Telemetry
          </h3>
          <div className="grid grid-cols-2 gap-3 text-xs font-mono tabular-nums">
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/12">
              <div className="text-slate-500 dark:text-[#8CA1BC]">Downloads</div>
              <div className="text-lg font-bold text-slate-900 dark:text-[#F2F6FC]">
                {downloadHistory.length}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/12">
              <div className="text-slate-500 dark:text-[#8CA1BC]">Privacy Sites</div>
              <div className="text-lg font-bold text-slate-900 dark:text-[#F2F6FC]">
                {privacyReports.length}
              </div>
            </div>
          </div>

          <div className="space-y-1.5 text-xs">
            <div className="text-slate-500 dark:text-[#8CA1BC] font-medium">
              Intelligence Providers ({providers.filter((p) => p.configured).length}/{providers.length} ready)
            </div>
            {providers.slice(0, 5).map((p) => (
              <div key={p.id} className="flex items-center justify-between">
                <span className="text-slate-700 dark:text-[#F2F6FC] truncate">{p.name}</span>
                <span
                  className={`font-mono text-[11px] ${
                    p.configured
                      ? 'text-[#15996C] dark:text-[#23D69A]'
                      : 'text-slate-500 dark:text-[#8CA1BC]'
                  }`}
                >
                  {p.health}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Security Event Management Table */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
        <div className="p-5 border-b border-slate-200 dark:border-[#8CA1BC]/15 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-[#C87B12] dark:text-[#FFB547]" />
            <span>Security Event Triage ({filteredEvents.length})</span>
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              placeholder={t.common.searchPlaceholder}
              className="px-3 py-1.5 text-xs rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'ALL' | SocEventStatus)}
              className="px-3 py-1.5 text-xs rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            >
              <option value="ALL">All Statuses</option>
              {STATUS_OPTIONS.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-500 dark:text-[#8CA1BC]">
            No SOC security events matching current filters. Events are automatically generated when scans detect risk indicators.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#8CA1BC]/12 text-slate-500 dark:text-[#8CA1BC]">
                  <th className="py-3 px-6 font-medium">Event ID</th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium">Target</th>
                  <th className="py-3 px-4 font-medium">Evidence</th>
                  <th className="py-3 px-4 font-medium">Timestamp</th>
                  <th className="py-3 px-6 font-medium text-right">Workflow Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10">
                {filteredEvents.map((ev) => (
                  <tr key={ev.id}>
                    <td className="py-3 px-6 font-mono text-slate-500 dark:text-[#8CA1BC]">
                      {ev.id.slice(0, 12)}
                    </td>
                    <td className="py-3 px-4">
                      <RiskIndicator level={ev.severity} />
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-900 dark:text-[#F2F6FC] max-w-[200px] truncate">
                      {ev.target}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-[#8CA1BC] max-w-[260px] truncate">
                      {ev.evidenceSummary}
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="py-3 px-6 text-right">
                      <select
                        value={ev.status}
                        onChange={(e) => onUpdateEventStatus(ev.id, e.target.value as SocEventStatus)}
                        aria-label={`Status for event ${ev.id}`}
                        className="px-2 py-1 text-xs font-mono rounded bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
                      >
                        {STATUS_OPTIONS.map((st) => (
                          <option key={st} value={st}>
                            {st}
                          </option>
                        ))}
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Notification Center & Audit Trail */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15 flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <Bell className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>Notification Center</span>
            </h3>
            {notifications.some((n) => !n.read) && (
              <button
                type="button"
                onClick={onMarkAllNotificationsRead}
                className="text-xs text-[#0099C7] dark:text-[#20CFFF] inline-flex items-center gap-1 hover:underline"
              >
                <CheckCheck className="w-3.5 h-3.5" />
                <span>Mark all read</span>
              </button>
            )}
          </div>
          {notifications.length === 0 ? (
            <p className="p-8 text-center text-xs text-slate-500 dark:text-[#8CA1BC]">
              No notifications recorded.
            </p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 max-h-72 overflow-y-auto">
              {notifications.slice(0, 15).map((n) => (
                <div key={n.id} className="px-6 py-3 text-xs space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className={`font-semibold ${n.read ? 'text-slate-600 dark:text-[#8CA1BC]' : 'text-slate-900 dark:text-[#F2F6FC]'}`}>
                      {n.title}
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {new Date(n.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="text-slate-500 dark:text-[#8CA1BC]">
                    {n.category} · {n.message}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Local Operation Audit Trail
            </h3>
          </div>
          {auditTrail.length === 0 ? (
            <p className="p-8 text-center text-xs text-slate-500 dark:text-[#8CA1BC]">
              No operations audited yet.
            </p>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 max-h-72 overflow-y-auto">
              {auditTrail.slice(0, 20).map((entry) => (
                <div key={entry.id} className="px-6 py-3 text-xs flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <div className="font-mono font-semibold text-slate-900 dark:text-[#F2F6FC]">
                      {entry.action}
                    </div>
                    <div className="text-slate-500 dark:text-[#8CA1BC] truncate">{entry.summary}</div>
                  </div>
                  <span className="font-mono tabular-nums text-[11px] text-slate-400 shrink-0">
                    {new Date(entry.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
