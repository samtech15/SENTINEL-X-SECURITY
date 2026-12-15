import React, { useState } from 'react';
import {
  Activity,
  ArrowUpRight,
  Bell,
  Download,
  EyeOff,
  FileSearch,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { calculateSafetyScore, getRiskVisualPalette } from '../scanners/safetyScore';
import type {
  DownloadInspectionRecord,
  NavSection,
  PrivacySiteReport,
  SecurityNotification,
  SecurityScanResult,
  SentinelSettings,
  SocSecurityEvent,
} from '../types/security';
import { RiskIndicator } from '../components/RiskIndicator';

interface ControlCenterViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  scanHistory: SecurityScanResult[];
  downloadHistory: DownloadInspectionRecord[];
  privacyReports: PrivacySiteReport[];
  socEvents: SocSecurityEvent[];
  notifications: SecurityNotification[];
  onRunScan: (url: string) => Promise<SecurityScanResult | null>;
  onOpenForensics: (url: string) => void;
  onNavigate: (section: NavSection) => void;
  onToggleProtection: (key: 'realTimeProtection' | 'downloadProtection' | 'trackerProtection' | 'phishingDetection') => void;
  onToggleEmergencyLockdown?: (active: boolean) => Promise<void>;
}

export const ControlCenterView: React.FC<ControlCenterViewProps> = ({
  t,
  settings,
  scanHistory,
  downloadHistory,
  privacyReports,
  socEvents,
  notifications,
  onRunScan,
  onOpenForensics,
  onNavigate,
  onToggleProtection,
  onToggleEmergencyLockdown,
}) => {
  const [quickUrl, setQuickUrl] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [lockdownConfirmOpen, setLockdownConfirmOpen] = useState(false);
  const [lockdownBusy, setLockdownBusy] = useState(false);

  const latestScan = scanHistory[0] ?? null;

  // Derived strictly from real local telemetry
  const activeModulesCount = [
    settings.realTimeProtection,
    settings.downloadProtection,
    settings.trackerProtection,
    settings.phishingDetection,
  ].filter(Boolean).length;

  const flaggedScansCount = scanHistory.filter(
    (s) => s.riskLevel === 'MEDIUM_RISK' || s.riskLevel === 'HIGH_RISK' || s.riskLevel === 'CRITICAL_RISK'
  ).length;

  const blockedTrackersTotal = privacyReports.reduce((sum, r) => sum + r.blockedRequests, 0);
  const openEventsCount = socEvents.filter((e) => e.status === 'NEW' || e.status === 'INVESTIGATING').length;
  const unreadNotifs = notifications.filter((n) => !n.read);

  const handleQuickScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickUrl.trim() || scanning) return;
    setScanError(null);
    setScanning(true);
    try {
      await onRunScan(quickUrl.trim());
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const lockdownActive = Boolean(settings.emergencyLockdown?.active);

  return (
    <div className="space-y-6">
      {/* Emergency Lockdown Posture Strip */}
      {onToggleEmergencyLockdown && (
        <div
          className={`rounded-xl border p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 ${
            lockdownActive
              ? 'border-[#FF4D65]/45 bg-[#FF4D65]/10'
              : 'border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B]'
          }`}
        >
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-[#F2F6FC]">
              <ShieldAlert
                className={`w-4 h-4 ${
                  lockdownActive ? 'text-[#D92D47] dark:text-[#FF4D65]' : 'text-[#0099C7] dark:text-[#20CFFF]'
                }`}
              />
              <span>
                {lockdownActive
                  ? 'Emergency Lockdown ACTIVE — Strict Privacy & Local-Only Posture'
                  : 'Emergency Lockdown Defense'}
              </span>
            </div>
            <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
              {lockdownActive
                ? `Activated ${new Date(settings.emergencyLockdown!.activatedAt).toLocaleTimeString()} · Tracker blocking strict, external lookups disabled, and all previous settings saved for 1-click restore.`
                : 'Immediately enforces strict tracker blocking, real-time web/download/phishing guards, and disables external lookup transmissions without deleting stored data.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {lockdownActive ? (
              <button
                type="button"
                disabled={lockdownBusy}
                onClick={async () => {
                  setLockdownBusy(true);
                  try {
                    await onToggleEmergencyLockdown(false);
                  } finally {
                    setLockdownBusy(false);
                  }
                }}
                className="px-4 py-2 rounded-lg bg-[#15996C] dark:bg-[#23D69A] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
              >
                {lockdownBusy ? 'Restoring...' : 'Restore Previous Settings'}
              </button>
            ) : lockdownConfirmOpen ? (
              <>
                <button
                  type="button"
                  disabled={lockdownBusy}
                  onClick={async () => {
                    setLockdownBusy(true);
                    try {
                      await onToggleEmergencyLockdown(true);
                      setLockdownConfirmOpen(false);
                    } finally {
                      setLockdownBusy(false);
                    }
                  }}
                  className="px-3.5 py-2 rounded-lg bg-[#D92D47] dark:bg-[#FF4D65] text-white text-xs font-semibold hover:opacity-90"
                >
                  Confirm Activate Lockdown
                </button>
                <button
                  type="button"
                  onClick={() => setLockdownConfirmOpen(false)}
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs text-slate-700 dark:text-[#8CA1BC]"
                >
                  Cancel
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => setLockdownConfirmOpen(true)}
                className="px-4 py-2 rounded-lg border border-[#D92D47]/45 text-[#D92D47] dark:text-[#FF4D65] hover:bg-[#FF4D65]/10 text-xs font-semibold transition-colors"
              >
                Emergency Lockdown
              </button>
            )}
          </div>
        </div>
      )}

      {/* Quick Scanner + Current Target Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 items-stretch">
        <div className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex items-center justify-between gap-4 mb-1">
              <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC]">
                Quick URL Intelligence Scan
              </h2>
              <span className="text-xs font-mono text-slate-500 dark:text-[#8CA1BC]">
                Sensitivity: {settings.scanSensitivity}
              </span>
            </div>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
              Normalize URLs, inspect Punycode/IDN homographs, check lookalike domains, and correlate threat feeds.
            </p>
          </div>

          <form onSubmit={handleQuickScan} className="space-y-3">
            <div className="flex flex-col sm:flex-row gap-3">
              <input
                type="text"
                value={quickUrl}
                onChange={(e) => setQuickUrl(e.target.value)}
                placeholder="Enter URL or domain (e.g. https://example.org or phish-sim.sentinelx.test)"
                aria-label="URL to scan"
                className="flex-1 min-w-0 px-4 py-2.5 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC] placeholder-slate-400 dark:placeholder-[#8CA1BC]/55 focus:outline-none focus:border-[#20CFFF]"
              />
              <button
                type="submit"
                disabled={scanning || !quickUrl.trim()}
                className="px-5 py-2.5 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-sm font-semibold hover:opacity-90 disabled:opacity-50 transition-opacity inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
              >
                <Search className="w-4 h-4" />
                <span>{scanning ? t.common.scanning : t.common.scanNow}</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-slate-500 dark:text-[#8CA1BC]">
              <span>Controlled test fixtures:</span>
              <button
                type="button"
                onClick={() => setQuickUrl('https://phish-sim.sentinelx.test/login/verify')}
                className="font-mono text-[#0099C7] dark:text-[#20CFFF] hover:underline"
              >
                phish-sim.sentinelx.test
              </button>
              <button
                type="button"
                onClick={() => setQuickUrl('https://xn--pple-43d.com/account')}
                className="font-mono text-[#0099C7] dark:text-[#20CFFF] hover:underline"
              >
                xn--pple-43d.com
              </button>
              <button
                type="button"
                onClick={() => setQuickUrl('https://github.com')}
                className="font-mono text-[#0099C7] dark:text-[#20CFFF] hover:underline"
              >
                github.com
              </button>
            </div>

            {scanError && (
              <div className="text-xs text-[#D92D47] dark:text-[#FF4D65] font-medium">
                {scanError}
              </div>
            )}
          </form>

          {latestScan && (
            <div className="pt-4 border-t border-slate-200 dark:border-[#8CA1BC]/15 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <RiskIndicator level={latestScan.riskLevel} label={t.riskLevels[latestScan.riskLevel]} />
                  <span aria-hidden="true" className="text-slate-400 dark:text-[#8CA1BC]">·</span>
                  <span
                    className={`text-xs font-mono font-bold tabular-nums ${
                      getRiskVisualPalette(latestScan.riskLevel).textClass
                    }`}
                  >
                    {calculateSafetyScore(latestScan.riskScore)}% Safety
                  </span>
                  <span aria-hidden="true" className="text-slate-400 dark:text-[#8CA1BC]">·</span>
                  <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                    Risk Index {latestScan.riskScore}/100 · Confidence {latestScan.confidence}%
                  </span>
                </div>
                <div className="font-mono text-xs text-slate-800 dark:text-[#F2F6FC] truncate">
                  Latest: {latestScan.normalizedUrl}
                </div>
              </div>
              <button
                type="button"
                onClick={() => onOpenForensics(latestScan.normalizedUrl)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-semibold text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF] transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
              >
                <FileSearch className="w-3.5 h-3.5 text-[#0099C7] dark:text-[#20CFFF]" />
                <span>{t.common.investigate}</span>
              </button>
            </div>
          )}
        </div>

        {/* Protection Posture Card */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 flex flex-col justify-between gap-4">
          <div className="space-y-1">
            <div className="text-xs font-medium text-slate-500 dark:text-[#8CA1BC]">
              Active Protection Posture
            </div>
            <div className="flex items-baseline justify-between">
              <div className="font-display text-2xl font-bold tabular-nums text-slate-900 dark:text-[#F2F6FC]">
                {activeModulesCount} / 4 Guards Active
              </div>
              <span
                className={`text-xs font-semibold ${
                  activeModulesCount === 4
                    ? 'text-[#15996C] dark:text-[#23D69A]'
                    : 'text-[#C87B12] dark:text-[#FFB547]'
                }`}
              >
                {activeModulesCount === 4 ? 'Nominal' : 'Partial'}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
              {settings.externalThreatLookupsConsent
                ? 'External reputation lookups enabled by user consent.'
                : 'Local-first mode active (external API lookups require opt-in consent).'}
            </p>
          </div>

          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 border-t border-slate-200 dark:border-[#8CA1BC]/12 pt-2">
            {[
              { key: 'realTimeProtection' as const, label: 'Real-Time Web Protection', val: settings.realTimeProtection },
              { key: 'phishingDetection' as const, label: 'Phishing & IDN Detection', val: settings.phishingDetection },
              { key: 'downloadProtection' as const, label: 'Download Guard', val: settings.downloadProtection },
              { key: 'trackerProtection' as const, label: 'Privacy Tracker Shield', val: settings.trackerProtection },
            ].map((row) => (
              <div key={row.key} className="flex items-center justify-between py-2.5 text-xs">
                <span className="text-slate-700 dark:text-[#F2F6FC] font-medium">{row.label}</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={row.val}
                  onClick={() => onToggleProtection(row.key)}
                  className={`font-mono font-semibold px-2 py-0.5 rounded transition-colors ${
                    row.val
                      ? 'text-[#15996C] dark:text-[#23D69A] hover:bg-[#23D69A]/10'
                      : 'text-slate-500 dark:text-[#8CA1BC] hover:bg-slate-100 dark:hover:bg-[#15243A]'
                  }`}
                >
                  {row.val ? 'ENABLED' : 'PAUSED'}
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Calculated Real Metrics Row (4 KPI blocks) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <button
          type="button"
          onClick={() => onNavigate('security_archive')}
          className="text-left rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 hover:border-[#20CFFF]/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-[#8CA1BC] mb-2">
            <span>Recorded URL Scans</span>
            <ShieldCheck className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
          </div>
          <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-[#F2F6FC]">
            {scanHistory.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-[#8CA1BC] mt-1 font-mono tabular-nums">
            {flaggedScansCount} flagged with risk indicators
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('download_guard')}
          className="text-left rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 hover:border-[#20CFFF]/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-[#8CA1BC] mb-2">
            <span>Download Guard</span>
            <Download className="w-4 h-4 text-[#B88B1E] dark:text-[#D4AF37]" />
          </div>
          <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-[#F2F6FC]">
            {downloadHistory.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-[#8CA1BC] mt-1 font-mono tabular-nums">
            {downloadHistory.filter((d) => d.riskyExtension || d.doubleExtensionDetected).length} risky executable alerts
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('privacy_shield')}
          className="text-left rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 hover:border-[#20CFFF]/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-[#8CA1BC] mb-2">
            <span>Privacy Shield</span>
            <EyeOff className="w-4 h-4 text-[#15996C] dark:text-[#23D69A]" />
          </div>
          <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-[#F2F6FC]">
            {blockedTrackersTotal}
          </div>
          <div className="text-xs text-slate-500 dark:text-[#8CA1BC] mt-1 font-mono tabular-nums">
            Blocked across {privacyReports.length} site report(s)
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('soc_command_center')}
          className="text-left rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 hover:border-[#20CFFF]/50 transition-colors"
        >
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-[#8CA1BC] mb-2">
            <span>Open SOC Events</span>
            <ShieldAlert className="w-4 h-4 text-[#C87B12] dark:text-[#FFB547]" />
          </div>
          <div className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-[#F2F6FC]">
            {openEventsCount}
          </div>
          <div className="text-xs text-slate-500 dark:text-[#8CA1BC] mt-1 font-mono tabular-nums">
            {unreadNotifs.length} unread alert(s)
          </div>
        </button>
      </div>

      {/* Recent Scans Table + Live Security Activity */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
          <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Recent Security Scans
            </h3>
            <button
              type="button"
              onClick={() => onNavigate('security_archive')}
              className="text-xs font-medium text-[#0099C7] dark:text-[#20CFFF] hover:underline inline-flex items-center gap-1"
            >
              <span>View Archive</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {scanHistory.length === 0 ? (
            <div className="p-8 text-center space-y-2">
              <Lock className="w-6 h-6 mx-auto text-slate-400 dark:text-[#8CA1BC]" />
              <div className="text-sm font-medium text-slate-800 dark:text-[#F2F6FC]">
                {t.common.emptyStateTitle}
              </div>
              <p className="text-xs text-slate-500 dark:text-[#8CA1BC] max-w-md mx-auto">
                {t.common.emptyStateHint}
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-[#8CA1BC]/12 text-xs text-slate-500 dark:text-[#8CA1BC]">
                    <th className="py-3 px-6 font-medium">Target</th>
                    <th className="py-3 px-4 font-medium">Classification</th>
                    <th className="py-3 px-4 font-medium text-right">Safety %</th>
                    <th className="py-3 px-4 font-medium text-right">Risk Index</th>
                    <th className="py-3 px-4 font-medium text-right">Scanned</th>
                    <th className="py-3 px-6 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 text-xs">
                  {scanHistory.slice(0, 6).map((scan) => (
                    <tr key={scan.id} className="hover:bg-slate-50 dark:hover:bg-[#15243A]/60 transition-colors">
                      <td className="py-3 px-6 font-mono text-slate-900 dark:text-[#F2F6FC] max-w-[260px] truncate">
                        {scan.normalizedUrl}
                      </td>
                      <td className="py-3 px-4">
                        <RiskIndicator level={scan.riskLevel} />
                      </td>
                      <td
                        className={`py-3 px-4 text-right font-mono font-bold tabular-nums ${
                          getRiskVisualPalette(scan.riskLevel).textClass
                        }`}
                      >
                        {calculateSafetyScore(scan.riskScore)}%
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-700 dark:text-[#F2F6FC]">
                        {scan.riskScore}/100
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                        {new Date(scan.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="py-3 px-6 text-right">
                        <button
                          type="button"
                          onClick={() => onOpenForensics(scan.normalizedUrl)}
                          className="text-[#0099C7] dark:text-[#20CFFF] font-medium hover:underline"
                        >
                          Forensics
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Live Security Activity & Notifications */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden flex flex-col">
          <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <Activity className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>Security Activity</span>
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
              {notifications.length} event(s)
            </span>
          </div>

          {notifications.length === 0 ? (
            <div className="p-8 text-center space-y-2 flex-1 flex flex-col justify-center">
              <Bell className="w-5 h-5 mx-auto text-slate-400 dark:text-[#8CA1BC]" />
              <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
                Security notifications from scans, downloads, and policy updates will appear here.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10 overflow-y-auto max-h-80">
              {notifications.slice(0, 8).map((n) => (
                <div key={n.id} className="px-6 py-3.5 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-900 dark:text-[#F2F6FC] truncate">
                      {n.title}
                    </span>
                    <span className="font-mono tabular-nums text-[11px] text-slate-500 dark:text-[#8CA1BC] shrink-0">
                      {new Date(n.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div className="text-xs text-slate-600 dark:text-[#8CA1BC]">
                    {n.category} · {n.message}
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="px-6 py-3 border-t border-slate-200 dark:border-[#8CA1BC]/12 bg-slate-50 dark:bg-[#080E18]/40 text-[11px] text-slate-500 dark:text-[#8CA1BC]">
            {t.common.noGuaranteeNotice}
          </div>
        </div>
      </div>
    </div>
  );
};
