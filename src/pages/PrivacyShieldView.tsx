import React, { useState } from 'react';
import { EyeOff, Plus, Shield, Trash2 } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { buildPrivacySiteReport } from '../privacy/privacyShield';
import type { PrivacySiteReport, SentinelSettings } from '../types/security';

interface PrivacyShieldViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  privacyReports: PrivacySiteReport[];
  onSavePrivacyReport: (report: PrivacySiteReport) => Promise<void>;
  onAddException: (domain: string) => void;
  onRemoveException: (domain: string) => void;
}

export const PrivacyShieldView: React.FC<PrivacyShieldViewProps> = ({
  t,
  settings,
  privacyReports,
  onSavePrivacyReport,
  onAddException,
  onRemoveException,
}) => {
  const [siteDomain, setSiteDomain] = useState('');
  const [thirdPartyText, setThirdPartyText] = useState(
    'www.google-analytics.com\ndoubleclick.net\nconnect.facebook.net\ncdn.example-assets.net'
  );
  const [exceptionInput, setExceptionInput] = useState('');

  const handleAnalyzeSite = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanSite = siteDomain.trim().replace(/^https?:\/\//i, '').split('/')[0];
    if (!cleanSite) return;
    const hosts = thirdPartyText
      .split(/[\n,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

    const report = buildPrivacySiteReport({
      siteDomain: cleanSite,
      thirdPartyHosts: hosts,
      trackerExceptions: settings.trackerExceptions,
      trackerProtectionEnabled: settings.trackerProtection,
      thirdPartyCookiesCount: null,
    });
    await onSavePrivacyReport(report);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Site Privacy Analyzer */}
        <form
          onSubmit={handleAnalyzeSite}
          className="lg:col-span-2 rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4"
        >
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Privacy Shield & Disconnect Tracker Classifier
            </h2>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
              Classify third-party requests against Disconnect-aligned advertising, analytics, social, and fingerprinting-script indicators.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              value={siteDomain}
              onChange={(e) => setSiteDomain(e.target.value)}
              placeholder="Site domain (e.g. news-portal.example)"
              className="px-3.5 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <button
              type="submit"
              disabled={!siteDomain.trim()}
              className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
            >
              Generate Site Privacy Report
            </button>
          </div>

          <div>
            <label className="block text-xs text-slate-500 dark:text-[#8CA1BC] mb-1.5">
              Observed Third-Party Request Hosts (one per line; populated automatically in the Chrome Extension via webRequest/content telemetry)
            </label>
            <textarea
              rows={3}
              value={thirdPartyText}
              onChange={(e) => setThirdPartyText(e.target.value)}
              className="w-full px-3.5 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
          </div>

          <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC]">
            Transparency notice: Disconnect-aligned rules classify known tracker domains and fingerprinting script hosts; Sentinel X does not claim to detect all browser fingerprinting techniques.
          </div>
        </form>

        {/* Tracker Exceptions Manager */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>Tracker Exceptions</span>
            </h3>
            <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
              {settings.trackerExceptions.length}
            </span>
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={exceptionInput}
              onChange={(e) => setExceptionInput(e.target.value)}
              placeholder="domain.tld"
              className="flex-1 min-w-0 px-3 py-1.5 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <button
              type="button"
              onClick={() => {
                if (!exceptionInput.trim()) return;
                onAddException(exceptionInput.trim().toLowerCase());
                setExceptionInput('');
              }}
              className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-[#15243A] text-white dark:text-[#F2F6FC] text-xs font-medium inline-flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{t.common.add}</span>
            </button>
          </div>

          {settings.trackerExceptions.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
              No exceptions configured. Known trackers are blocked when Tracker Protection is active.
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs font-mono">
              {settings.trackerExceptions.map((dom) => (
                <li key={dom} className="py-2 flex items-center justify-between">
                  <span className="text-slate-800 dark:text-[#F2F6FC]">{dom}</span>
                  <button
                    type="button"
                    onClick={() => onRemoveException(dom)}
                    className="text-slate-400 hover:text-[#D92D47] dark:hover:text-[#FF4D65]"
                    aria-label={`Remove ${dom} from tracker exceptions`}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Per-Site Privacy Reports */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Website Privacy Reports
          </h3>
        </div>

        {privacyReports.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <EyeOff className="w-6 h-6 mx-auto text-slate-400 dark:text-[#8CA1BC]" />
            <div className="text-sm font-medium text-slate-800 dark:text-[#F2F6FC]">
              {t.common.emptyStateTitle}
            </div>
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
              Analyze a site’s third-party hosts above or browse with the Sentinel X extension to record per-site tracker telemetry.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12">
            {privacyReports.map((report) => {
              const isSiteTrusted = settings.trackerExceptions.includes(report.siteDomain);
              return (
                <div key={report.siteDomain} className="p-6 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <div>
                      <div className="font-mono text-sm font-semibold text-slate-900 dark:text-[#F2F6FC]">
                        {report.siteDomain}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-[#8CA1BC]">
                        {report.cookiesNote}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums">
                      <span className="text-slate-600 dark:text-[#8CA1BC]">
                        3rd-Party Requests: {report.totalThirdPartyRequests}
                      </span>
                      <span className="text-[#15996C] dark:text-[#23D69A] font-semibold">
                        Blocked: {report.blockedRequests}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          isSiteTrusted
                            ? onRemoveException(report.siteDomain)
                            : onAddException(report.siteDomain)
                        }
                        className="px-2.5 py-1 rounded border border-slate-300 dark:border-[#8CA1BC]/25 font-sans font-medium text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF]"
                      >
                        {isSiteTrusted ? 'Enforce Tracker Blocking' : 'Allow Trackers on Site'}
                      </button>
                    </div>
                  </div>

                  {(report.storageIndicators || report.browserPermissions || (report.externalDomains && report.externalDomains.length > 0)) && (
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/12 p-3">
                      {report.storageIndicators && (
                        <div>
                          <div className="font-semibold text-slate-700 dark:text-[#F2F6FC] mb-1">
                            Cookies & Storage Counts
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 dark:text-[#8CA1BC] tabular-nums">
                            document.cookie: {report.storageIndicators.documentCookiesCount} · localStorage:{' '}
                            {report.storageIndicators.localStorageKeys} · sessionStorage:{' '}
                            {report.storageIndicators.sessionStorageKeys}
                          </div>
                        </div>
                      )}
                      {report.browserPermissions && (
                        <div>
                          <div className="font-semibold text-slate-700 dark:text-[#F2F6FC] mb-1">
                            Site Browser Permissions
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 dark:text-[#8CA1BC]">
                            Cam: {report.browserPermissions.camera} · Mic: {report.browserPermissions.microphone} · Geo:{' '}
                            {report.browserPermissions.geolocation} · Notify: {report.browserPermissions.notifications}
                          </div>
                        </div>
                      )}
                      {report.externalDomains && report.externalDomains.length > 0 && (
                        <div>
                          <div className="font-semibold text-slate-700 dark:text-[#F2F6FC] mb-1">
                            External Domains ({report.externalDomains.length})
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 dark:text-[#8CA1BC] truncate">
                            {report.externalDomains.slice(0, 5).join(', ')}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-[#8CA1BC]/12 text-slate-500 dark:text-[#8CA1BC]">
                          <th className="py-2 pr-4 font-medium">Host</th>
                          <th className="py-2 px-4 font-medium">Category</th>
                          <th className="py-2 px-4 font-medium">Source</th>
                          <th className="py-2 pl-4 font-medium text-right">Policy</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/10">
                        {report.trackers.map((trk) => (
                          <tr key={trk.id}>
                            <td className="py-2 pr-4 font-mono text-slate-900 dark:text-[#F2F6FC]">
                              {trk.trackerDomain}
                            </td>
                            <td className="py-2 px-4 text-slate-600 dark:text-[#8CA1BC]">
                              {trk.category.replace(/_/g, ' ')}
                            </td>
                            <td className="py-2 px-4 text-slate-500 dark:text-[#8CA1BC]">{trk.source}</td>
                            <td
                              className={`py-2 pl-4 text-right font-mono font-semibold ${
                                trk.blocked
                                  ? 'text-[#15996C] dark:text-[#23D69A]'
                                  : 'text-slate-500 dark:text-[#8CA1BC]'
                              }`}
                            >
                              {trk.blocked ? 'Blocked' : 'Observed'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
