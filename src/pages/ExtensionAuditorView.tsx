import React, { useState } from 'react';
import { AlertTriangle, FileCode2, Puzzle, RefreshCw, ShieldAlert, ShieldCheck, Upload } from 'lucide-react';
import { RiskIndicator } from '../components/RiskIndicator';
import type { TranslationBundle } from '../locales/translations';
import { auditExtensionEntry } from '../scanners/extensionAuditor';
import { isExtensionEnvironment } from '../services/apiClient';
import type { AuditedExtensionRecord } from '../types/security';

interface ExtensionAuditorViewProps {
  t: TranslationBundle;
}

const SNAPSHOT_STORAGE_KEY = 'sentinelx_extension_audit_snapshot_v1';

function loadSavedSnapshots(): Record<string, string[]> {
  try {
    const raw = localStorage.getItem(SNAPSHOT_STORAGE_KEY);
    if (!raw) return {};
    return JSON.parse(raw) as Record<string, string[]>;
  } catch {
    return {};
  }
}

function saveSnapshots(records: AuditedExtensionRecord[]): void {
  try {
    const map: Record<string, string[]> = {};
    for (const r of records) {
      map[r.id] = [...r.permissions, ...r.hostPermissions];
    }
    localStorage.setItem(SNAPSHOT_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage quota issues
  }
}

export const ExtensionAuditorView: React.FC<ExtensionAuditorViewProps> = ({ t }) => {
  const inExtension = isExtensionEnvironment();
  const [installedAudits, setInstalledAudits] = useState<AuditedExtensionRecord[]>([]);
  const [browserBusy, setBrowserBusy] = useState(false);
  const [browserError, setBrowserError] = useState<string | null>(null);
  const [browserInspected, setBrowserInspected] = useState(false);

  const [manifestText, setManifestText] = useState('');
  const [manifestAudit, setManifestAudit] = useState<AuditedExtensionRecord | null>(null);
  const [manifestError, setManifestError] = useState<string | null>(null);

  const handleInspectBrowserExtensions = async () => {
    setBrowserError(null);
    if (!inExtension || typeof chrome === 'undefined') {
      setBrowserError(
        'Direct installed-extension auditing requires running inside the Chromium Extension with explicit optional chrome.management permission. Use the local manifest.json auditor below in web dashboard mode.'
      );
      return;
    }

    setBrowserBusy(true);
    try {
      if (chrome.permissions?.request) {
        const granted = await new Promise<boolean>((resolve) => {
          chrome.permissions.request({ permissions: ['management'] }, (ok) => {
            if (chrome.runtime.lastError) {
              resolve(false);
              return;
            }
            resolve(Boolean(ok));
          });
        });
        if (!granted) {
          setBrowserError(
            'Optional "management" permission was not granted. Extension list remains private and unread.'
          );
          return;
        }
      }

      if (!chrome.management?.getAll) {
        setBrowserError('chrome.management API is not available in this browser context.');
        return;
      }

      const items = await new Promise<chrome.management.ExtensionInfo[]>((resolve) => {
        chrome.management.getAll((list) => resolve(list || []));
      });

      const previousSnapshots = loadSavedSnapshots();
      const audited = items
        .filter((ext) => ext.type === 'extension')
        .map((ext) =>
          auditExtensionEntry(
            {
              id: ext.id,
              name: ext.name,
              version: ext.version,
              enabled: ext.enabled,
              installType: ext.installType,
              permissions: ext.permissions || [],
              hostPermissions: ext.hostPermissions || [],
            },
            previousSnapshots[ext.id]
          )
        )
        .sort((a, b) => b.riskScore - a.riskScore);

      saveSnapshots(audited);
      setInstalledAudits(audited);
      setBrowserInspected(true);
    } catch (err) {
      setBrowserError(err instanceof Error ? err.message : 'Unable to audit installed extensions.');
    } finally {
      setBrowserBusy(false);
    }
  };

  const runManifestJsonAudit = (rawJson: string) => {
    setManifestError(null);
    try {
      const parsed = JSON.parse(rawJson) as {
        name?: string;
        version?: string;
        permissions?: string[];
        optional_permissions?: string[];
        host_permissions?: string[];
      };
      if (!parsed || typeof parsed !== 'object') {
        setManifestError('Invalid JSON manifest object.');
        return;
      }

      const rawPerms = [...(parsed.permissions || []), ...(parsed.optional_permissions || [])];
      const hostPermsFromV2 = rawPerms.filter(
        (p) => p.includes('://') || p === '<all_urls>' || p.startsWith('*://')
      );
      const apiPerms = rawPerms.filter((p) => !hostPermsFromV2.includes(p));
      const hostPermissions = Array.from(
        new Set([...(parsed.host_permissions || []), ...hostPermsFromV2])
      );

      const record = auditExtensionEntry({
        id: `manifest-${parsed.name || 'local'}`,
        name: parsed.name || 'Uploaded manifest.json',
        version: parsed.version || '0.0.0',
        enabled: true,
        installType: 'manifest_inspection',
        permissions: apiPerms,
        hostPermissions,
      });
      setManifestAudit(record);
    } catch (err) {
      setManifestError(err instanceof Error ? err.message : 'Unable to parse manifest.json.');
    }
  };

  const handleManifestFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setManifestText(text);
    runManifestJsonAudit(text);
    e.target.value = '';
  };

  return (
    <div className="space-y-6">
      {/* Chromium Browser Extension Auditor */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <Puzzle className="w-5 h-5 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>Installed Browser Extension Privilege Auditor</span>
            </h2>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
              Audits declared extension permissions, broad host wildcards (&lt;all_urls&gt;), and permission changes within Chromium API limits.
            </p>
          </div>
          <button
            type="button"
            onClick={handleInspectBrowserExtensions}
            disabled={browserBusy}
            className="px-4 py-2.5 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 self-start lg:self-center"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${browserBusy ? 'animate-spin' : ''}`} />
            <span>
              {browserBusy
                ? 'Requesting Permission...'
                : inExtension
                  ? 'Audit Installed Extensions'
                  : 'Inspect Browser Extensions (Extension Mode)'}
            </span>
          </button>
        </div>

        <div className="rounded-lg border border-slate-200 dark:border-[#8CA1BC]/15 bg-slate-50 dark:bg-[#080E18] px-4 py-3 text-xs text-slate-600 dark:text-[#8CA1BC]">
          Browser API Transparency: Chrome does not allow any extension to inspect another extension&apos;s private code, memory, or network payloads. This auditor inspects only declared metadata and permissions exposed by <span className="font-mono">chrome.management</span> when explicitly authorized, or locally uploaded <span className="font-mono">manifest.json</span> files.
        </div>

        {browserError && (
          <div className="rounded-lg border border-[#FFB547]/35 bg-[#FFB547]/10 px-4 py-3 text-xs text-[#C87B12] dark:text-[#FFB547]">
            {browserError}
          </div>
        )}

        {browserInspected && installedAudits.length === 0 && (
          <div className="text-xs text-slate-500 dark:text-[#8CA1BC]">
            No third-party browser extensions returned by chrome.management.
          </div>
        )}

        {installedAudits.length > 0 && (
          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 border-t border-slate-200 dark:border-[#8CA1BC]/12">
            {installedAudits.map((ext) => (
              <div key={ext.id} className="py-4 space-y-2.5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-semibold text-sm text-slate-900 dark:text-[#F2F6FC]">
                      {ext.name}
                    </span>
                    <span className="font-mono text-xs text-slate-500 dark:text-[#8CA1BC]">
                      v{ext.version} · {ext.installType}
                    </span>
                    <RiskIndicator level={ext.riskLevel} />
                    {ext.broadHostAccess && (
                      <span className="text-[11px] font-mono text-[#D92D47] dark:text-[#FF4D65] font-semibold">
                        Broad Host Access
                      </span>
                    )}
                  </div>
                  <div className="font-mono text-xs tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                    Privilege Risk {ext.riskScore}/100 · {ext.enabled ? 'Enabled' : 'Disabled'}
                  </div>
                </div>

                {ext.permissionChangesSinceLastAudit.length > 0 && (
                  <div className="text-xs text-[#C87B12] dark:text-[#FFB547] font-mono">
                    New permissions since last audit: {ext.permissionChangesSinceLastAudit.join(', ')}
                  </div>
                )}

                {ext.findings.length > 0 ? (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                    {ext.findings.map((f, idx) => (
                      <div
                        key={`${f.permission}-${idx}`}
                        className="p-2.5 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/12 space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-slate-900 dark:text-[#F2F6FC] truncate">
                            {f.permission}
                          </span>
                          <RiskIndicator level={f.severity} />
                        </div>
                        <p className="text-[11px] text-slate-600 dark:text-[#8CA1BC]">{f.explanation}</p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="text-xs text-[#15996C] dark:text-[#23D69A] inline-flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>Minimal privilege footprint observed in declared permissions.</span>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Offline manifest.json Permission Analyzer */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <FileCode2 className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>Local manifest.json Permission Inspector</span>
            </h3>
            <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
              Upload or paste any Chromium extension <span className="font-mono">manifest.json</span> to review permission explanations and host access scope locally.
            </p>
          </div>
          <label className="px-3.5 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-semibold text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF] cursor-pointer inline-flex items-center gap-1.5 self-start">
            <Upload className="w-3.5 h-3.5 text-[#0099C7] dark:text-[#20CFFF]" />
            <span>Load manifest.json</span>
            <input type="file" accept=".json,application/json" onChange={handleManifestFile} className="sr-only" />
          </label>
        </div>

        <textarea
          rows={5}
          value={manifestText}
          onChange={(e) => setManifestText(e.target.value)}
          placeholder='{"name": "Sample Extension", "version": "1.0.0", "permissions": ["storage", "tabs"], "host_permissions": ["<all_urls>"]}'
          className="w-full px-3.5 py-2.5 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
        />

        <div className="flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={() =>
              setManifestText(
                JSON.stringify(
                  {
                    name: 'SENTINEL X SECURITY',
                    manifest_version: 3,
                    version: '1.1.0',
                    permissions: [
                      'storage',
                      'tabs',
                      'downloads',
                      'contextMenus',
                      'notifications',
                      'activeTab',
                      'declarativeNetRequest',
                    ],
                    optional_permissions: ['cookies', 'management'],
                    host_permissions: ['http://*/*', 'https://*/*'],
                  },
                  null,
                  2
                )
              )
            }
            className="text-xs font-mono text-[#0099C7] dark:text-[#20CFFF] hover:underline"
          >
            Load SENTINEL X manifest sample
          </button>
          <button
            type="button"
            disabled={!manifestText.trim()}
            onClick={() => runManifestJsonAudit(manifestText)}
            className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            {t.common.scanNow}
          </button>
        </div>

        {manifestError && (
          <div className="text-xs text-[#D92D47] dark:text-[#FF4D65]">{manifestError}</div>
        )}

        {manifestAudit && (
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/15 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
                <span className="font-semibold text-sm text-slate-900 dark:text-[#F2F6FC]">
                  {manifestAudit.name} (v{manifestAudit.version})
                </span>
                <RiskIndicator level={manifestAudit.riskLevel} />
              </div>
              <span className="font-mono text-xs tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                Privilege Score {manifestAudit.riskScore}/100 · {manifestAudit.findings.length} finding(s)
              </span>
            </div>

            {manifestAudit.broadHostAccess && (
              <div className="flex items-center gap-2 text-xs text-[#D92D47] dark:text-[#FF4D65]">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span>Broad host permissions detected: review why this extension requires access across all websites.</span>
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
              {manifestAudit.findings.map((f, idx) => (
                <div
                  key={`${f.permission}-${idx}`}
                  className="p-3 rounded-lg bg-white dark:bg-[#101B2B] border border-slate-200 dark:border-[#8CA1BC]/15 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-slate-900 dark:text-[#F2F6FC]">
                      {f.permission}
                    </span>
                    <RiskIndicator level={f.severity} />
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-[#8CA1BC]">{f.explanation}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
