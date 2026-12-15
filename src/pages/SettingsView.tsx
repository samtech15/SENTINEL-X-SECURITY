import React, { useEffect, useState } from 'react';
import { CheckCircle2, ExternalLink, Info, Plus, RefreshCw, Server, ShieldAlert, Trash2 } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import {
  apiVerifyLiveConnections,
  getExtensionBackendUrl,
  isExtensionEnvironment,
  setExtensionBackendUrl,
} from '../services/apiClient';
import type {
  AppLanguage,
  AppTheme,
  ConfigurationAuditReport,
  ProviderId,
  ProviderStatusInfo,
  ScanSensitivity,
  SentinelSettings,
} from '../types/security';

interface SettingsViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  providers: ProviderStatusInfo[];
  configAudit: ConfigurationAuditReport | null;
  onRefreshConfigAudit: () => Promise<void>;
  onUpdateSettings: (patch: Partial<SentinelSettings>) => Promise<void>;
  onToggleProvider: (id: ProviderId) => Promise<void>;
  onPurgeExpired: () => Promise<number>;
  onToggleEmergencyLockdown?: (active: boolean) => Promise<void>;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  settings,
  providers,
  configAudit,
  onRefreshConfigAudit,
  onUpdateSettings,
  onToggleProvider,
  onPurgeExpired,
  onToggleEmergencyLockdown,
}) => {
  const [lockdownConfirm, setLockdownConfirm] = useState(false);
  const [whitelistInput, setWhitelistInput] = useState('');
  const [blacklistInput, setBlacklistInput] = useState('');
  const [purgeMsg, setPurgeMsg] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [verifyResults, setVerifyResults] = useState<Array<{
    service: string;
    ok: boolean;
    message: string;
  }> | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const inExtension = isExtensionEnvironment();
  const [backendUrlInput, setBackendUrlInput] = useState('');
  const [backendSavedMsg, setBackendSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!inExtension) return;
    void getExtensionBackendUrl().then((u) => setBackendUrlInput(u));
  }, [inExtension]);

  const addDomain = async (listKey: 'whitelist' | 'blacklist', raw: string) => {
    const clean = raw.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0];
    if (!clean) return;
    const current = settings[listKey];
    if (!current.includes(clean)) {
      await onUpdateSettings({ [listKey]: [...current, clean] });
    }
  };

  const removeDomain = async (listKey: 'whitelist' | 'blacklist', domain: string) => {
    await onUpdateSettings({
      [listKey]: settings[listKey].filter((d) => d !== domain),
    });
  };

  const handleVerifyLive = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      await onRefreshConfigAudit();
      const res = await apiVerifyLiveConnections();
      setVerifyResults(res.results);
    } catch (err) {
      setVerifyError(
        err instanceof Error ? err.message : 'Unable to reach backend verification service.'
      );
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="space-y-6">
      {inExtension && (
        <div className="rounded-xl border border-[#20CFFF]/30 bg-white dark:bg-[#101B2B] p-6 space-y-3">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Extension Server Connection
          </h2>
          <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
            Connects the Chrome extension to your live SENTINEL X server for threat feeds, Forensics Lab, and Sentinel AI.
          </p>
          <div className="flex flex-col sm:flex-row gap-2 text-xs">
            <input
              type="url"
              value={backendUrlInput}
              onChange={(e) => setBackendUrlInput(e.target.value)}
              placeholder="https://..."
              dir="ltr"
              className="flex-1 px-3 py-2 font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <button
              type="button"
              onClick={async () => {
                const saved = await setExtensionBackendUrl(backendUrlInput);
                setBackendUrlInput(saved);
                setBackendSavedMsg('Saved! Testing connection...');
                await handleVerifyLive();
                setBackendSavedMsg('Connected & saved.');
              }}
              className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] font-semibold whitespace-nowrap"
            >
              Save & Test Connection
            </button>
          </div>
          {backendSavedMsg && (
            <div className="text-[11px] text-[#15996C] dark:text-[#23D69A]">{backendSavedMsg}</div>
          )}
        </div>
      )}

      {/* Owner-Friendly Service Readiness & Setup Audit */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-[#15996C] dark:text-[#23D69A]" />
              <span>Service Readiness & Automatic Configuration Check</span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
              {configAudit?.headline ||
                'Core security checks and free public feeds run automatically. Optional third-party APIs can be added via Settings > Secrets without editing code.'}
            </p>
          </div>
          <button
            type="button"
            onClick={handleVerifyLive}
            disabled={verifying}
            className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 self-start lg:self-center"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
            <span>{verifying ? 'Checking Connections...' : 'Verify Live Connections'}</span>
          </button>
        </div>

        {verifyError && (
          <div className="rounded-lg border border-[#FF4D65]/30 bg-[#FF4D65]/10 px-4 py-2.5 text-xs text-[#D92D47] dark:text-[#FF4D65]">
            {verifyError}
          </div>
        )}

        {verifyResults && (
          <div className="rounded-lg border border-slate-200 dark:border-[#8CA1BC]/15 bg-slate-50 dark:bg-[#080E18] p-4 space-y-2 text-xs">
            <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Live Connection Verification Results
            </div>
            <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12">
              {verifyResults.map((item) => (
                <div key={item.service} className="py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <span className="font-medium text-slate-800 dark:text-[#F2F6FC]">{item.service}</span>
                  <span
                    className={`font-mono ${
                      item.ok
                        ? 'text-[#15996C] dark:text-[#23D69A]'
                        : 'text-[#C87B12] dark:text-[#FFB547]'
                    }`}
                  >
                    {item.message}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {configAudit && (
          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs border-t border-slate-200 dark:border-[#8CA1BC]/12">
            {configAudit.services.map((svc) => (
              <div key={svc.id} className="py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div className="space-y-1 max-w-3xl">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-900 dark:text-[#F2F6FC]">
                      {svc.displayName}
                    </span>
                    <span aria-hidden="true" className="text-slate-400">·</span>
                    <span className="font-mono text-slate-500 dark:text-[#8CA1BC]">{svc.tier}</span>
                    {svc.envVar && (
                      <>
                        <span aria-hidden="true" className="text-slate-400">·</span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-[#8CA1BC]">
                          Secret: {svc.envVar}
                        </span>
                      </>
                    )}
                  </div>
                  <p className="text-slate-600 dark:text-[#8CA1BC]">{svc.plainExplanation}</p>
                  {!svc.configured && svc.envVar && (
                    <p className="text-[11px] text-slate-500 dark:text-[#8CA1BC] inline-flex items-center gap-1.5">
                      <Info className="w-3.5 h-3.5 text-[#0099C7] dark:text-[#20CFFF] shrink-0" />
                      <span>{svc.setupInstruction}</span>
                    </p>
                  )}
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  <span
                    className={`font-mono text-[11px] font-semibold ${
                      svc.configured
                        ? 'text-[#15996C] dark:text-[#23D69A]'
                        : 'text-[#C87B12] dark:text-[#FFB547]'
                    }`}
                  >
                    {svc.statusLabel}
                  </span>
                  {svc.registrationUrl && (
                    <a
                      href={svc.registrationUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="px-2.5 py-1.5 rounded border border-slate-300 dark:border-[#8CA1BC]/25 text-[11px] font-medium text-[#0099C7] dark:text-[#20CFFF] hover:border-[#20CFFF] inline-flex items-center gap-1 whitespace-nowrap"
                    >
                      <span>Official Portal</span>
                      <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {onToggleEmergencyLockdown && (
        <div
          className={`rounded-xl border p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${
            settings.emergencyLockdown?.active
              ? 'border-[#FF4D65]/45 bg-[#FF4D65]/10'
              : 'border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B]'
          }`}
        >
          <div className="space-y-1">
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-[#D92D47] dark:text-[#FF4D65]" />
              <span>
                {settings.emergencyLockdown?.active
                  ? 'Emergency Lockdown Active'
                  : 'Emergency Lockdown Posture'}
              </span>
            </h2>
            <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
              {settings.emergencyLockdown?.active
                ? 'Strict privacy, tracker blocking, and local-only mode are active. Restore anytime without losing saved settings.'
                : 'Enable strict tracker blocking and pause optional external requests with 1-click restoration.'}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {settings.emergencyLockdown?.active ? (
              <button
                type="button"
                onClick={() => void onToggleEmergencyLockdown(false)}
                className="px-4 py-2 rounded-lg bg-[#15996C] dark:bg-[#23D69A] text-white dark:text-[#080E18] text-xs font-semibold"
              >
                Restore Previous Settings
              </button>
            ) : lockdownConfirm ? (
              <>
                <button
                  type="button"
                  onClick={() => {
                    void onToggleEmergencyLockdown(true);
                    setLockdownConfirm(false);
                  }}
                  className="px-3.5 py-2 rounded-lg bg-[#D92D47] dark:bg-[#FF4D65] text-white text-xs font-semibold"
                >
                  Confirm Lockdown
                </button>
                <button
                  type="button"
                  onClick={() => setLockdownConfirm(false)}
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs text-slate-600 dark:text-[#8CA1BC]"
                >
                  Cancel
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => setLockdownConfirm(true)}
                className="px-4 py-2 rounded-lg border border-[#D92D47]/45 text-[#D92D47] dark:text-[#FF4D65] text-xs font-semibold"
              >
                Emergency Lockdown
              </button>
            )}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Core Protection & Consent Toggles */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Protection & Privacy Consent
          </h2>

          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs">
            {[
              { key: 'realTimeProtection' as const, label: 'Real-Time Website Protection', desc: 'Monitors navigation events and page security signals.' },
              { key: 'downloadProtection' as const, label: 'Download Guard', desc: 'Inspects file extensions, double extensions, and local SHA-256.' },
              { key: 'trackerProtection' as const, label: 'Privacy Tracker Shield', desc: 'Blocks known Disconnect-listed advertising and analytics trackers.' },
              { key: 'phishingDetection' as const, label: 'Phishing & IDN Homograph Detection', desc: 'Checks lookalike brands, Punycode, and credential URLs.' },
              { key: 'externalThreatLookupsConsent' as const, label: 'Consent: External Threat Lookups', desc: 'Opt-in before transmitting URLs or SHA-256 hashes to external feeds.' },
              { key: 'aiAnalysisEnabled' as const, label: 'Sentinel AI Module', desc: 'Enables AI-assisted threat explanation panel.' },
              { key: 'aiConsentGranted' as const, label: 'Consent: Send Scan Context to Sentinel AI', desc: 'Explicit user permission for server-side AI analysis.' },
              { key: 'notificationsEnabled' as const, label: 'Security Notifications', desc: 'Displays alerts for risky websites, downloads, and intelligence updates.' },
            ].map((item) => (
              <div key={item.key} className="py-3 flex items-center justify-between gap-4">
                <div>
                  <div className="font-medium text-slate-900 dark:text-[#F2F6FC]">{item.label}</div>
                  <div className="text-slate-500 dark:text-[#8CA1BC]">{item.desc}</div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings[item.key]}
                  onClick={() => onUpdateSettings({ [item.key]: !settings[item.key] })}
                  className={`px-3 py-1 rounded font-mono font-semibold shrink-0 transition-colors ${
                    settings[item.key]
                      ? 'bg-[#23D69A]/15 text-[#15996C] dark:text-[#23D69A]'
                      : 'bg-slate-100 dark:bg-[#080E18] text-slate-500 dark:text-[#8CA1BC]'
                  }`}
                >
                  {settings[item.key] ? 'ON' : 'OFF'}
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Localization, Theme, Sensitivity & Retention */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-5">
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Preferences, Localization & Data Retention
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-500 dark:text-[#8CA1BC] mb-1.5">Language (RTL for Arabic)</label>
              <select
                value={settings.language}
                onChange={(e) => onUpdateSettings({ language: e.target.value as AppLanguage })}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
              >
                <option value="en">English (LTR)</option>
                <option value="fr">Français (LTR)</option>
                <option value="ar">العربية (RTL)</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-500 dark:text-[#8CA1BC] mb-1.5">Interface Theme</label>
              <select
                value={settings.theme}
                onChange={(e) => onUpdateSettings({ theme: e.target.value as AppTheme })}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
              >
                <option value="dark">Dark Intelligence</option>
                <option value="light">Light Analyst Mode</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-500 dark:text-[#8CA1BC] mb-1.5">Scan Sensitivity</label>
              <select
                value={settings.scanSensitivity}
                onChange={(e) => onUpdateSettings({ scanSensitivity: e.target.value as ScanSensitivity })}
                className="w-full px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
              >
                <option value="balanced">Balanced (Recommended)</option>
                <option value="strict">Strict</option>
                <option value="paranoid">Paranoid</option>
              </select>
            </div>

            <div>
              <label className="block text-slate-500 dark:text-[#8CA1BC] mb-1.5">Local Data Retention</label>
              <div className="flex gap-2">
                <select
                  value={settings.retentionDays}
                  onChange={(e) => onUpdateSettings({ retentionDays: Number(e.target.value) })}
                  className="flex-1 px-3 py-2 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
                >
                  <option value={7}>7 days</option>
                  <option value={30}>30 days</option>
                  <option value={90}>90 days</option>
                  <option value={0}>Keep until cleared</option>
                </select>
                <button
                  type="button"
                  onClick={async () => {
                    const n = await onPurgeExpired();
                    setPurgeMsg(`Pruned ${n} expired record(s).`);
                  }}
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-700 dark:text-[#F2F6FC] whitespace-nowrap"
                >
                  Prune Now
                </button>
              </div>
              {purgeMsg && <div className="text-[11px] text-[#15996C] dark:text-[#23D69A] mt-1">{purgeMsg}</div>}
            </div>
          </div>

          {/* Whitelist & Blacklist */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-3 border-t border-slate-200 dark:border-[#8CA1BC]/12 text-xs">
            <div className="space-y-2">
              <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">Domain Whitelist</div>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={whitelistInput}
                  onChange={(e) => setWhitelistInput(e.target.value)}
                  placeholder="trusted.tld"
                  className="flex-1 min-w-0 px-2.5 py-1.5 font-mono rounded bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
                />
                <button
                  type="button"
                  onClick={() => {
                    void addDomain('whitelist', whitelistInput);
                    setWhitelistInput('');
                  }}
                  className="px-2.5 py-1.5 rounded bg-slate-900 dark:bg-[#15243A] text-white"
                  aria-label="Add to whitelist"
                >
                  <Plus className="w-3.5 h-3.5" />
                </button>
              </div>
              <ul className="space-y-1 font-mono">
                {settings.whitelist.map((d) => (
                  <li key={d} className="flex items-center justify-between text-slate-700 dark:text-[#8CA1BC]">
                    <span className="truncate">{d}</span>
                    <button type="button" onClick={() => removeDomain('whitelist', d)} aria-label={`Remove ${d}`}>
                      <Trash2 className="w-3 h-3 hover:text-[#FF4D65]" />
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-2">
              <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">Domain Blacklist</div>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  value={blacklistInput}
                  onChange={(e) => setBlacklistInput(e.target.value)}
                  placeholder="blocked.tld"
                  className="flex-1 min-w-0 px-2.5 py-1.5 font-mono rounded bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
                />
                <button
                  type="button"
                  onClick={() => {
                    void addDomain('blacklist', blacklistInput);
                    setBlacklistInput('');
                  }}
                  className="px-2.5 py-1.5 rounded bg-slate-900 dark:bg-[#15243A] text-white"
                  aria-label="Add to blacklist"
                >
                  <Plus className="w-3.5 h-3.5" />
                </button>
              </div>
              <ul className="space-y-1 font-mono">
                {settings.blacklist.map((d) => (
                  <li key={d} className="flex items-center justify-between text-[#D92D47] dark:text-[#FF4D65]">
                    <span className="truncate">{d}</span>
                    <button type="button" onClick={() => removeDomain('blacklist', d)} aria-label={`Remove ${d}`}>
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      </div>

      {/* Threat Intelligence Provider Toggle Controls */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <Server className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>Active Provider Controls</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
              Choose which configured or public intelligence sources participate during consented scans.
            </p>
          </div>
        </div>

        <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs">
          {providers.map((p) => {
            const enabled = settings.enabledProviders[p.id] !== false;
            return (
              <div key={p.id} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">
                    {p.name}{' '}
                    <span className="font-mono font-normal text-slate-500 dark:text-[#8CA1BC]">
                      · {p.health}
                    </span>
                  </div>
                  <div className="text-slate-500 dark:text-[#8CA1BC]">{p.purpose} — {p.note}</div>
                </div>
                <button
                  type="button"
                  onClick={() => onToggleProvider(p.id)}
                  className={`px-3 py-1 rounded font-mono font-semibold shrink-0 self-start sm:self-center ${
                    enabled
                      ? 'bg-[#20CFFF]/15 text-[#0099C7] dark:text-[#20CFFF]'
                      : 'bg-slate-100 dark:bg-[#080E18] text-slate-500 dark:text-[#8CA1BC]'
                  }`}
                >
                  {enabled ? 'Enabled' : 'Disabled'}
                </button>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
