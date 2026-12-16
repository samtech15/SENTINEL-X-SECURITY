import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  EyeOff,
  FileCheck2,
  FileSearch,
  FileWarning,
  Lock,
  Power,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Upload,
  Volume1,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { GitHubIcon } from '../components/GitHubIcon';
import { RiskIndicator } from '../components/RiskIndicator';
import { SentinelLogo } from '../components/SentinelLogo';
import { inspectDownloadItem } from '../downloads/downloadGuard';
import { correlateThreatIntelligence } from '../intelligence/correlationEngine';
import { TRANSLATIONS } from '../locales/translations';
import { calculateSafetyScore, getRiskVisualPalette } from '../scanners/safetyScore';
import { extractDomainParts } from '../scanners/urlIntelligence';
import { activateEmergencyLockdown, restoreFromEmergencyLockdown } from '../security/emergencyLockdown';
import { apiLookupDownloadHash, apiScanUrl } from '../services/apiClient';
import { putRecord } from '../storage/indexedDb';
import { DEFAULT_SETTINGS, loadSettings, saveSettings } from '../storage/settingsStore';
import type {
  DownloadInspectionRecord,
  PrivacySiteReport,
  SecurityScanResult,
  SentinelSettings,
} from '../types/security';

const DOWNLOAD_CACHE_KEY = 'sentinelx_downloads';

export const PopupApp: React.FC = () => {
  const [settings, setSettings] = useState<SentinelSettings>(DEFAULT_SETTINGS);
  const [activeTabId, setActiveTabId] = useState<number | undefined>(undefined);
  const [activeUrl, setActiveUrl] = useState('');
  const [scanResult, setScanResult] = useState<SecurityScanResult | null>(null);
  const [privacyReport, setPrivacyReport] = useState<PrivacySiteReport | null>(null);
  const [latestDownload, setLatestDownload] = useState<DownloadInspectionRecord | null>(null);
  const [popupView, setPopupView] = useState<'site' | 'file'>('site');
  const [deepDetailsOpen, setDeepDetailsOpen] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const [fileBusy, setFileBusy] = useState(false);
  const [fileDragActive, setFileDragActive] = useState(false);
  const [inspectedFile, setInspectedFile] = useState<DownloadInspectionRecord | null>(null);
  const [vtBusy, setVtBusy] = useState(false);
  const [vtMessage, setVtMessage] = useState<string | null>(null);
  const [lockdownConfirm, setLockdownConfirm] = useState(false);

  const t = TRANSLATIONS[settings.language];
  const isAr = settings.language === 'ar';

  useEffect(() => {
    document.documentElement.dir = isAr ? 'rtl' : 'ltr';
    document.documentElement.lang = settings.language;
  }, [isAr, settings.language]);

  const activeTabIdRef = React.useRef<number | undefined>(undefined);

  useEffect(() => {
    (async () => {
      const s = await loadSettings();
      setSettings(s);

      if (typeof chrome !== 'undefined' && chrome.tabs?.query) {
        chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
          const tab = tabs[0];
          const tabUrl = tab?.url || '';
          activeTabIdRef.current = tab?.id;
          setActiveTabId(tab?.id);
          if (tabUrl) setActiveUrl(tabUrl);

          const stored = await chrome.storage.local.get([
            'sentinelx_tab_scans',
            'sentinelx_privacy',
            DOWNLOAD_CACHE_KEY,
          ]);

          const tabScans = stored.sentinelx_tab_scans as Record<string, SecurityScanResult> | undefined;
          const privMap = stored.sentinelx_privacy as Record<string, PrivacySiteReport> | undefined;
          const dls = stored[DOWNLOAD_CACHE_KEY] as DownloadInspectionRecord[] | undefined;

          if (dls && dls.length > 0) {
            setLatestDownload(dls[0]);
            setInspectedFile(dls[0]);
          }

          if (tabUrl.startsWith('http://') || tabUrl.startsWith('https://')) {
            try {
              const host = new URL(tabUrl).hostname;
              const siteDomain = extractDomainParts(host).domain || host;
              if (privMap?.[siteDomain]) {
                setPrivacyReport(privMap[siteDomain]);
              }
            } catch {
              // ignore
            }

            const cached = tab?.id !== undefined ? tabScans?.[String(tab.id)] : undefined;
            const isLegacyStale = Boolean(
              cached && cached.status === 'UNAVAILABLE' && cached.evidence.length === 0 && cached.riskScore > 0
            );
            if (cached && cached.target === tabUrl && !isLegacyStale) {
              setScanResult(cached);
              if (tab?.id !== undefined && s.extensionEnabled && chrome.runtime?.sendMessage) {
                chrome.runtime.sendMessage({ type: 'SYNC_TAB_SCAN', tabId: tab.id, scan: cached }, () => {
                  void chrome.runtime.lastError;
                });
              }
            } else {
              const localScan = correlateThreatIntelligence({
                targetUrl: tabUrl,
                sensitivity: s.scanSensitivity,
                whitelist: s.whitelist,
                blacklist: s.blacklist,
                externalProviders: [],
              });
              setScanResult(localScan);

              if (tab?.id !== undefined && s.extensionEnabled && chrome.runtime?.sendMessage) {
                chrome.runtime.sendMessage({ type: 'SYNC_TAB_SCAN', tabId: tab.id, scan: localScan }, () => {
                  void chrome.runtime.lastError;
                });
                chrome.runtime.sendMessage(
                  { type: 'SCAN_TAB_NOW', tabId: tab.id, url: tabUrl, deepRemote: false },
                  (resp) => {
                    if (!chrome.runtime.lastError && resp?.scan) {
                      setScanResult(resp.scan as SecurityScanResult);
                      if (resp.privacyReport) {
                        setPrivacyReport(resp.privacyReport as PrivacySiteReport);
                      }
                    }
                  }
                );
              }
            }
          }
        });
      }
    })();

    if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
      const listener = (
        changes: Record<string, chrome.storage.StorageChange>,
        areaName: string
      ) => {
        if (areaName !== 'local') return;
        const currentTabId = activeTabIdRef.current;
        if (changes.sentinelx_tab_scans?.newValue && currentTabId !== undefined) {
          const updatedMap = changes.sentinelx_tab_scans.newValue as Record<string, SecurityScanResult>;
          const nextScan = updatedMap[String(currentTabId)];
          if (nextScan) setScanResult(nextScan);
        }
        if (changes.sentinel_x_settings_v1?.newValue) {
          setSettings((prev) => ({
            ...prev,
            ...(changes.sentinel_x_settings_v1.newValue as Partial<SentinelSettings>),
          }));
        }
      };
      chrome.storage.onChanged.addListener(listener);
      return () => chrome.storage.onChanged.removeListener(listener);
    }
    return undefined;
  }, []);

  const syncScanToTabBadge = (tabId: number | undefined, scan: SecurityScanResult) => {
    if (tabId === undefined || typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
    chrome.runtime.sendMessage({ type: 'SYNC_TAB_SCAN', tabId, scan }, () => {
      void chrome.runtime.lastError;
    });
  };

  const runDeepScan = async (targetUrl: string, deepRemote = true) => {
    const clean = targetUrl.trim();
    if (!clean || scanning) return;
    setScanning(true);
    setScanError(null);
    setDeepDetailsOpen(true);

    try {
      if (
        typeof chrome !== 'undefined' &&
        chrome.runtime?.sendMessage &&
        activeTabId !== undefined &&
        clean === activeUrl &&
        (clean.startsWith('http://') || clean.startsWith('https://'))
      ) {
        const response = await new Promise<{
          ok?: boolean;
          scan?: SecurityScanResult;
          privacyReport?: PrivacySiteReport | null;
        }>((resolve) => {
          chrome.runtime.sendMessage(
            { type: 'SCAN_TAB_NOW', tabId: activeTabId, url: clean, deepRemote },
            (resp) => {
              if (chrome.runtime.lastError) {
                resolve({});
                return;
              }
              resolve(resp || {});
            }
          );
        });

        if (response.scan) {
          setScanResult(response.scan);
          if (response.privacyReport) setPrivacyReport(response.privacyReport);
          return;
        }
      }

      try {
        const remote = await apiScanUrl({
          url: clean,
          sensitivity: settings.scanSensitivity,
          whitelist: settings.whitelist,
          blacklist: settings.blacklist,
          enabledProviders: settings.enabledProviders,
          consentGranted: deepRemote || settings.externalThreatLookupsConsent,
          inspectWebsite: true,
        });
        setScanResult(remote);
        await putRecord('scan_history', remote as unknown as Record<string, unknown>);
        if (clean === activeUrl) {
          syncScanToTabBadge(activeTabId, remote);
        }
      } catch {
        const local = correlateThreatIntelligence({
          targetUrl: clean,
          sensitivity: settings.scanSensitivity,
          whitelist: settings.whitelist,
          blacklist: settings.blacklist,
          externalProviders: [],
        });
        setScanResult(local);
        await putRecord('scan_history', local as unknown as Record<string, unknown>);
        if (clean === activeUrl) {
          syncScanToTabBadge(activeTabId, local);
        }
        setScanError(
          isAr
            ? 'تعذر الاتصال بالخادم الحي، تم تنفيذ الفحص المحلي بنجاح.'
            : 'Live backend unreachable — completed full local heuristic inspection.'
        );
      }
    } finally {
      setScanning(false);
    }
  };

  const inspectPickedFile = async (file: File) => {
    setFileBusy(true);
    setVtMessage(null);
    try {
      const buffer = await file.arrayBuffer();
      const record = await inspectDownloadItem({
        filename: file.name,
        url: 'local-file-inspection://extension-popup',
        mimeType: file.type || 'application/octet-stream',
        sizeBytes: file.size,
        fileBuffer: buffer,
      });

      setInspectedFile(record);
      setLatestDownload(record);
      await putRecord('download_history', record as unknown as Record<string, unknown>);

      if (typeof chrome !== 'undefined' && chrome.storage?.local) {
        const stored = await chrome.storage.local.get(DOWNLOAD_CACHE_KEY);
        const existing = (stored[DOWNLOAD_CACHE_KEY] ?? []) as DownloadInspectionRecord[];
        const merged = [record, ...existing.filter((d) => d.id !== record.id)].slice(0, 50);
        await chrome.storage.local.set({ [DOWNLOAD_CACHE_KEY]: merged });
      }
    } finally {
      setFileBusy(false);
    }
  };

  const checkInspectedFileVt = async () => {
    if (!inspectedFile?.sha256 || vtBusy) return;
    setVtBusy(true);
    setVtMessage(null);
    try {
      const res = await apiLookupDownloadHash({
        sha256: inspectedFile.sha256,
        consentGranted: settings.externalThreatLookupsConsent,
      });
      const updated: DownloadInspectionRecord = {
        ...inspectedFile,
        vtHashChecked: true,
        vtDetectionSummary: res.verdict,
        riskLevel: res.malicious >= 2 ? 'CRITICAL_RISK' : res.malicious >= 1 ? 'HIGH_RISK' : inspectedFile.riskLevel,
        status: res.malicious >= 1 ? 'VERIFIED_MALICIOUS' : inspectedFile.status,
      };
      setInspectedFile(updated);
      setLatestDownload(updated);
      await putRecord('download_history', updated as unknown as Record<string, unknown>);
      setVtMessage(res.verdict);
    } catch (err) {
      setVtMessage(err instanceof Error ? err.message : 'Hash lookup unavailable.');
    } finally {
      setVtBusy(false);
    }
  };

  const toggleExtensionPower = async () => {
    const nextEnabled = !settings.extensionEnabled;
    const next = { ...settings, extensionEnabled: nextEnabled };
    setSettings(next);
    await saveSettings(next);

    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      const resp = await new Promise<{ scan?: SecurityScanResult | null }>((resolve) => {
        chrome.runtime.sendMessage(
          { type: 'SET_EXTENSION_POWER', enabled: nextEnabled },
          (res) => {
            if (chrome.runtime.lastError) {
              resolve({});
              return;
            }
            resolve(res || {});
          }
        );
      });
      if (nextEnabled && resp.scan) {
        setScanResult(resp.scan);
      }
    }
  };

  const toggleProtection = async (key: 'realTimeProtection' | 'downloadProtection' | 'trackerProtection') => {
    const next = { ...settings, [key]: !settings[key] };
    setSettings(next);
    await saveSettings(next);
    if (key === 'trackerProtection' && typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage({ type: 'SYNC_TRACKER_RULES' }, () => {
        void chrome.runtime.lastError;
      });
    }
  };

  const cycleNotificationSound = async () => {
    // Cycle: Normal Sound -> Critical Only (Quiet) -> Muted (Silent)
    let patch: Partial<SentinelSettings>;
    if (!settings.notificationsSilent && !settings.notifyCriticalOnly) {
      patch = { notifyCriticalOnly: true, notificationsSilent: false };
    } else if (!settings.notificationsSilent && settings.notifyCriticalOnly) {
      patch = { notificationsSilent: true };
    } else {
      patch = { notificationsSilent: false, notifyCriticalOnly: false };
    }
    const next = { ...settings, ...patch };
    setSettings(next);
    await saveSettings(next);
  };

  const toggleSiteTrackerException = async () => {
    if (!privacyReport) return;
    const dom = privacyReport.siteDomain;
    const exists = settings.trackerExceptions.includes(dom);
    const nextExceptions = exists
      ? settings.trackerExceptions.filter((d) => d !== dom)
      : [...settings.trackerExceptions, dom];
    const next = { ...settings, trackerExceptions: nextExceptions };
    setSettings(next);
    await saveSettings(next);
    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage({ type: 'SYNC_TRACKER_RULES' }, () => {
        void chrome.runtime.lastError;
      });
    }
  };

  const toggleEmergencyLockdown = async (active: boolean) => {
    const next = active ? activateEmergencyLockdown(settings) : restoreFromEmergencyLockdown(settings);
    setSettings(next);
    await saveSettings(next);
    setLockdownConfirm(false);
    if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
      chrome.runtime.sendMessage({ type: 'SET_EMERGENCY_LOCKDOWN', active }, (resp) => {
        if (!chrome.runtime.lastError && resp?.settings) {
          setSettings(resp.settings as SentinelSettings);
        }
      });
    }
  };

  const openDashboard = (hash?: string) => {
    if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
      const base = chrome.runtime.getURL('index.html');
      chrome.tabs.create({ url: hash ? `${base}${hash}` : base });
    }
  };

  const isHttps = activeUrl.startsWith('https://');
  const siteExceptionActive = privacyReport
    ? settings.trackerExceptions.includes(privacyReport.siteDomain)
    : false;
  const safetyScore = scanResult ? calculateSafetyScore(scanResult.riskScore) : null;
  const riskPctColor = scanResult ? getRiskVisualPalette(scanResult.riskLevel).hex : '#23D69A';

  return (
    <div className="w-[410px] max-h-[600px] overflow-y-auto bg-[#080E18] text-[#F2F6FC] p-4 space-y-3 text-xs">
      {/* Header */}
      <div className="flex items-center justify-between pb-3 border-b border-[#8CA1BC]/15">
        <div className="flex items-center gap-2.5 min-w-0">
          <SentinelLogo variant="dark" size={28} className="shrink-0" />
          <div className="min-w-0">
            <div className="font-display text-sm font-bold truncate">{t.brandName}</div>
            <div className="text-[10px] text-[#D4AF37] font-semibold truncate">{t.tagline}</div>
          </div>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            onClick={cycleNotificationSound}
            title={
              settings.notificationsSilent
                ? isAr
                  ? 'صوت الإشعارات: مكتوم (اضغط للتشغيل)'
                  : 'Notification Sound: Muted (Click to change)'
                : settings.notifyCriticalOnly
                  ? isAr
                    ? 'صوت الإشعارات: خفيف / حرجة فقط'
                    : 'Notification Sound: Quiet (Critical Only)'
                  : isAr
                    ? 'صوت الإشعارات: عادي (اضغط للإنقاص أو الكتم)'
                    : 'Notification Sound: Normal (Click to lower or mute)'
            }
            className={`px-2 py-1.5 rounded-lg border text-[11px] font-semibold inline-flex items-center gap-1 transition-colors ${
              settings.notificationsSilent
                ? 'bg-[#FF4D65]/12 border-[#FF4D65]/35 text-[#FF4D65]'
                : settings.notifyCriticalOnly
                  ? 'bg-[#FFB547]/12 border-[#FFB547]/35 text-[#FFB547]'
                  : 'bg-[#101B2B] border-[#8CA1BC]/25 text-[#20CFFF] hover:border-[#20CFFF]'
            }`}
          >
            {settings.notificationsSilent ? (
              <VolumeX className="w-3.5 h-3.5" />
            ) : settings.notifyCriticalOnly ? (
              <Volume1 className="w-3.5 h-3.5" />
            ) : (
              <Volume2 className="w-3.5 h-3.5" />
            )}
            <span>
              {settings.notificationsSilent
                ? isAr
                  ? 'مكتوم'
                  : 'Mute'
                : settings.notifyCriticalOnly
                  ? isAr
                    ? 'خفيف'
                    : 'Quiet'
                  : isAr
                    ? 'صوت'
                    : 'Sound'}
            </span>
          </button>
          <button
            type="button"
            onClick={toggleExtensionPower}
            role="switch"
            aria-checked={settings.extensionEnabled}
            title={
              settings.extensionEnabled
                ? isAr
                  ? 'إطفاء الإضافة'
                  : 'Turn Off Extension'
                : isAr
                  ? 'تشغيل الإضافة'
                  : 'Turn On Extension'
            }
            className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-semibold inline-flex items-center gap-1.5 transition-colors ${
              settings.extensionEnabled
                ? 'bg-[#23D69A]/12 border-[#23D69A]/40 text-[#23D69A] hover:bg-[#FF4D65]/15 hover:border-[#FF4D65]/40 hover:text-[#FF4D65]'
                : 'bg-[#FF4D65]/15 border-[#FF4D65]/40 text-[#FF4D65] hover:bg-[#23D69A]/15 hover:border-[#23D69A]/40 hover:text-[#23D69A]'
            }`}
          >
            <Power className="w-3.5 h-3.5" />
            <span>{settings.extensionEnabled ? (isAr ? 'مفعّلة' : 'ON') : (isAr ? 'متوقفة' : 'OFF')}</span>
          </button>
          <button
            type="button"
            onClick={() => openDashboard()}
            className="px-2 py-1.5 rounded-lg bg-[#101B2B] border border-[#8CA1BC]/25 text-[11px] font-medium inline-flex items-center gap-1 hover:border-[#20CFFF]"
            title={isAr ? 'لوحة التحكم' : 'Dashboard'}
          >
            <ExternalLink className="w-3.5 h-3.5 text-[#20CFFF]" />
          </button>
        </div>
      </div>

      {!settings.extensionEnabled ? (
        <div className="p-5 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/20 text-center space-y-3">
          <div className="w-11 h-11 rounded-full bg-[#FF4D65]/12 border border-[#FF4D65]/30 flex items-center justify-center mx-auto">
            <Power className="w-5 h-5 text-[#FF4D65]" />
          </div>
          <div className="space-y-1">
            <div className="font-display text-sm font-bold text-[#F2F6FC]">
              {isAr ? 'الإضافة متوقفة مؤقتاً (وضع السكون)' : 'Extension Turned Off (Standby)'}
            </div>
            <p className="text-[11px] text-[#8CA1BC] leading-relaxed">
              {isAr
                ? 'تم إيقاف الفحص الفوري للمواقع وحماية التنزيلات وحجب المتتبعات حتى تقوم بتشغيلها مرة أخرى.'
                : 'Real-time website monitoring, download guard, and network tracker blocking are paused until you turn protection back on.'}
            </p>
          </div>
          <button
            type="button"
            onClick={toggleExtensionPower}
            className="w-full py-2.5 rounded-lg bg-[#23D69A] text-[#080E18] font-semibold text-xs inline-flex items-center justify-center gap-2 hover:opacity-90 transition-opacity"
          >
            <Power className="w-4 h-4" />
            <span>{isAr ? 'تشغيل الإضافة الآن' : 'Turn On SENTINEL X'}</span>
          </button>
        </div>
      ) : (
        <>
          {/* Mode Switch: Site Guard vs. File Inspector */}
          <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-[#101B2B] border border-[#8CA1BC]/15">
            <button
              type="button"
              onClick={() => setPopupView('site')}
              className={`py-1.5 rounded-md text-[11px] font-semibold transition-colors inline-flex items-center justify-center gap-1.5 ${
                popupView === 'site'
                  ? 'bg-[#20CFFF] text-[#080E18]'
                  : 'text-[#8CA1BC] hover:text-[#F2F6FC]'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>{isAr ? 'فحص الموقع' : 'Web & Deep Scan'}</span>
            </button>
            <button
              type="button"
              onClick={() => setPopupView('file')}
              className={`py-1.5 rounded-md text-[11px] font-semibold transition-colors inline-flex items-center justify-center gap-1.5 ${
                popupView === 'file'
                  ? 'bg-[#20CFFF] text-[#080E18]'
                  : 'text-[#8CA1BC] hover:text-[#F2F6FC]'
              }`}
            >
              <Upload className="w-3.5 h-3.5" />
              <span>{isAr ? 'فحص الملفات File' : 'Inspect File'}</span>
            </button>
          </div>

          {popupView === 'file' ? (
            <div className="space-y-3">
              {/* Direct Local File Dropzone inside Extension Popup */}
              <label
                onDragOver={(e) => {
                  e.preventDefault();
                  setFileDragActive(true);
                }}
                onDragLeave={() => setFileDragActive(false)}
                onDrop={async (e) => {
                  e.preventDefault();
                  setFileDragActive(false);
                  const dropped = e.dataTransfer.files?.[0];
                  if (dropped) await inspectPickedFile(dropped);
                }}
                className={`flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed p-5 cursor-pointer transition-colors text-center ${
                  fileDragActive
                    ? 'border-[#20CFFF] bg-[#20CFFF]/10'
                    : 'border-[#8CA1BC]/30 bg-[#101B2B] hover:border-[#20CFFF]'
                }`}
              >
                <Upload className="w-6 h-6 text-[#20CFFF]" />
                <div className="font-semibold text-[#F2F6FC]">
                  {fileBusy
                    ? isAr
                      ? 'جارٍ فحص التوقيع الثنائي وحساب SHA-256...'
                      : 'Inspecting binary signature & SHA-256...'
                    : isAr
                      ? 'اسحب أي ملف هنا أو انقر لاختياره'
                      : 'Drop any file here or click to inspect'}
                </div>
                <div className="text-[11px] text-[#8CA1BC]">
                  {isAr
                    ? 'فحص محلي 100%: يكشف الملفات التنفيذية المموهة (MZ/ELF/Mach-O) والامتدادات المزدوجة بدون رفع الملف'
                    : '100% local inspection: catches disguised executables (MZ/ELF/Mach-O) & calculates SHA-256 without uploading'}
                </div>
                <input
                  type="file"
                  className="sr-only"
                  onChange={async (e) => {
                    const picked = e.target.files?.[0];
                    if (picked) await inspectPickedFile(picked);
                    e.target.value = '';
                  }}
                />
              </label>

              {inspectedFile && (
                <div className="p-3.5 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/18 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      {inspectedFile.signatureMismatch ||
                      inspectedFile.doubleExtensionDetected ||
                      inspectedFile.riskyExtension ? (
                        <FileWarning className="w-4 h-4 text-[#FF4D65] shrink-0" />
                      ) : (
                        <FileCheck2 className="w-4 h-4 text-[#23D69A] shrink-0" />
                      )}
                      <span className="font-mono font-semibold text-[#F2F6FC] truncate" dir="ltr">
                        {inspectedFile.filename}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {typeof inspectedFile.riskScore === 'number' && (
                        <span className="font-mono text-[10px] tabular-nums text-[#8CA1BC]">
                          {calculateSafetyScore(inspectedFile.riskScore)}% / {inspectedFile.riskScore}%
                        </span>
                      )}
                      <RiskIndicator level={inspectedFile.riskLevel} />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                    <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12">
                      <div className="text-[10px] text-[#8CA1BC]">
                        {isAr ? 'الحجم' : 'Size'}
                      </div>
                      <div className="text-[#F2F6FC] font-semibold mt-0.5">
                        {(inspectedFile.sizeBytes / 1024).toFixed(1)} KB
                      </div>
                    </div>
                    <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12">
                      <div className="text-[10px] text-[#8CA1BC]">
                        {isAr ? 'التوقيع الثنائي' : 'Binary Header'}
                      </div>
                      <div
                        className={`font-semibold truncate mt-0.5 ${
                          inspectedFile.signatureMismatch ? 'text-[#FF4D65]' : 'text-[#23D69A]'
                        }`}
                        title={inspectedFile.detectedSignature || 'Unknown / Plaintext'}
                      >
                        {inspectedFile.detectedSignature || (isAr ? 'غير ثنائي / نصي' : 'Plain / Unclassified')}
                      </div>
                    </div>
                  </div>

                  {inspectedFile.sha256 && (
                    <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12 space-y-1.5">
                      <div className="text-[10px] text-[#8CA1BC] font-mono break-all" dir="ltr">
                        SHA-256: {inspectedFile.sha256}
                      </div>
                      <button
                        type="button"
                        disabled={!settings.externalThreatLookupsConsent || vtBusy}
                        onClick={checkInspectedFileVt}
                        className="w-full py-1.5 rounded border border-[#8CA1BC]/25 text-[11px] font-semibold text-[#20CFFF] hover:border-[#20CFFF] disabled:opacity-45"
                      >
                        {vtBusy
                          ? isAr
                            ? 'جارٍ الفحص في VirusTotal...'
                            : 'Querying VirusTotal Hash...'
                          : settings.externalThreatLookupsConsent
                            ? isAr
                              ? 'فحص بصمة SHA-256 عبر VirusTotal'
                              : 'Verify SHA-256 on VirusTotal'
                            : isAr
                              ? 'فعّل الموافقة من الإعدادات لفحص VirusTotal'
                              : 'Enable External Consent in Settings for VT'}
                      </button>
                    </div>
                  )}

                  {vtMessage && (
                    <div className="text-[11px] font-mono text-[#20CFFF]">{vtMessage}</div>
                  )}

                  {inspectedFile.indicators.length > 0 && (
                    <div className="space-y-1 pt-1 border-t border-[#8CA1BC]/12">
                      {inspectedFile.indicators.map((ind, idx) => (
                        <div key={idx} className="flex items-start gap-1.5 text-[11px] text-[#FFB547]">
                          <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" />
                          <span>{ind}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="text-[11px] text-[#8CA1BC] leading-relaxed">
                    {inspectedFile.recommendedAction}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <>
              {/* URL Input & Deep Scan Action */}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void runDeepScan(activeUrl, true);
                }}
                className="flex gap-2"
              >
                <input
                  type="text"
                  value={activeUrl}
                  onChange={(e) => setActiveUrl(e.target.value)}
                  placeholder="https://url-to-inspect.tld"
                  dir="ltr"
                  className="flex-1 min-w-0 px-3 py-1.5 text-xs font-mono rounded-lg bg-[#101B2B] border border-[#8CA1BC]/25 text-[#F2F6FC] focus:outline-none focus:border-[#20CFFF]"
                />
                <button
                  type="submit"
                  disabled={scanning}
                  className="px-3 py-1.5 rounded-lg bg-[#20CFFF] text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
                >
                  {scanning ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Search className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {scanning ? (isAr ? 'جاري الفحص...' : 'Scanning...') : 'Deep Scan'}
                  </span>
                </button>
              </form>

              {scanError && (
                <div className="px-3 py-2 rounded-lg border border-[#FFB547]/30 bg-[#FFB547]/10 text-[11px] text-[#FFB547]">
                  {scanError}
                </div>
              )}

              {/* Active Site Safety % + Risk % + Toggleable Deep Scan Drawer */}
              {scanResult && safetyScore !== null ? (
                <div className="p-3.5 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/16 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0 flex-wrap">
                      <div
                        className="px-2.5 py-1 rounded-lg border font-mono text-base font-extrabold tabular-nums shrink-0 inline-flex items-baseline gap-1.5"
                        style={{
                          color: riskPctColor,
                          borderColor: `${riskPctColor}55`,
                          backgroundColor: `${riskPctColor}18`,
                        }}
                      >
                        <span>{safetyScore}%</span>
                        <span className="text-[10px] font-semibold opacity-90">
                          {isAr ? 'أمان' : 'Safety'}
                        </span>
                      </div>
                      <span className="text-[10px] font-mono tabular-nums text-[#8CA1BC]">
                        ({isAr ? `الخطر ${scanResult.riskScore}%` : `${scanResult.riskScore}% Risk`})
                      </span>
                      <RiskIndicator level={scanResult.riskLevel} />
                    </div>
                    <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#8CA1BC] shrink-0">
                      {isHttps ? (
                        <Lock className="w-3 h-3 text-[#23D69A]" />
                      ) : (
                        <Unlock className="w-3 h-3 text-[#FFB547]" />
                      )}
                      <span>{isHttps ? 'HTTPS' : 'HTTP'}</span>
                    </div>
                  </div>

                  {/* Safety Percentage Bar */}
                  <div className="h-1.5 w-full rounded-full bg-[#080E18] overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all duration-300"
                      style={{
                        width: `${Math.max(4, safetyScore)}%`,
                        backgroundColor: riskPctColor,
                      }}
                    />
                  </div>

                  <div className="font-mono text-[11px] truncate text-[#F2F6FC]" dir="ltr">
                    {scanResult.normalizedUrl}
                  </div>
                  <div className="text-[11px] text-[#8CA1BC] leading-relaxed">
                    {scanResult.recommendedAction}
                  </div>

                  <button
                    type="button"
                    onClick={() => setDeepDetailsOpen((v) => !v)}
                    className="w-full py-1.5 px-2.5 rounded-lg bg-[#080E18] border border-[#8CA1BC]/20 hover:border-[#20CFFF] text-[11px] font-semibold text-[#20CFFF] flex items-center justify-between"
                  >
                    <span>
                      {isAr
                        ? `تفاصيل الفحص العميق (${scanResult.evidence.length} مؤشر · ${scanResult.providerSummaries.length} مزود)`
                        : `Deep Scan Intelligence (${scanResult.evidence.length} indicator(s) · ${scanResult.providerSummaries.length} feeds)`}
                    </span>
                    {deepDetailsOpen ? (
                      <ChevronUp className="w-3.5 h-3.5" />
                    ) : (
                      <ChevronDown className="w-3.5 h-3.5" />
                    )}
                  </button>

                  {deepDetailsOpen && (
                    <div className="space-y-2.5 pt-2 border-t border-[#8CA1BC]/15">
                      {scanResult.websiteSignals && (
                        <div className="grid grid-cols-2 gap-1.5 text-[10px] font-mono">
                          <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12">
                            Mixed HTTP: {scanResult.websiteSignals.mixedContentItems.length}
                          </div>
                          <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12">
                            Insecure Forms: {scanResult.websiteSignals.insecureForms.length}
                          </div>
                          <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12">
                            Suspicious Iframes: {scanResult.websiteSignals.suspiciousIframes.length}
                          </div>
                          <div className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12">
                            3rd-Party Scripts: {scanResult.websiteSignals.thirdPartyScripts.length}
                          </div>
                        </div>
                      )}

                      {scanResult.evidence.length > 0 && (
                        <div className="space-y-1">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-[#8CA1BC]">
                            {isAr ? 'الأدلة المرصودة' : 'Observed Evidence'}
                          </div>
                          {scanResult.evidence.map((ev) => (
                            <div
                              key={ev.id}
                              className="p-2 rounded bg-[#080E18] border border-[#8CA1BC]/12 space-y-0.5 text-[11px]"
                            >
                              <div className="flex items-start gap-1.5 text-[#F2F6FC] font-medium">
                                <AlertTriangle className="w-3 h-3 text-[#FFB547] shrink-0 mt-0.5" />
                                <span>{ev.title}</span>
                              </div>
                              <div className="text-[10px] text-[#8CA1BC] ps-4">{ev.observedFact}</div>
                            </div>
                          ))}
                        </div>
                      )}

                      {scanResult.providerSummaries.length > 0 && (
                        <div className="space-y-1">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-[#8CA1BC]">
                            {isAr ? 'حالة مزودي الاستخبارات' : 'Threat Intelligence Feeds'}
                          </div>
                          <div className="rounded bg-[#080E18] border border-[#8CA1BC]/12 divide-y divide-[#8CA1BC]/10">
                            {scanResult.providerSummaries.map((p) => (
                              <div
                                key={p.provider}
                                className="px-2 py-1.5 flex items-center justify-between gap-2 text-[10px]"
                              >
                                <span className="text-[#F2F6FC] font-semibold truncate">{p.name}</span>
                                <span className="font-mono text-[#8CA1BC] truncate max-w-[175px]">
                                  {p.status === 'ok' ? p.verdict : p.status.replace(/_/g, ' ')}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ) : (
                <div className="p-3 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/15 text-[11px] text-[#8CA1BC]">
                  {isAr
                    ? 'افتح أي موقع ويب أو أدخل رابطاً أعلاه لبدء الفحص الفوري.'
                    : 'Open any website or enter a URL above to inspect threats and page signals.'}
                </div>
              )}

              {/* Real Privacy Shield Active Site Summary */}
              {privacyReport && (
                <div className="p-3 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/15 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <EyeOff className="w-4 h-4 text-[#20CFFF] shrink-0" />
                    <div className="min-w-0">
                      <div className="font-medium text-[#F2F6FC] truncate">
                        {privacyReport.siteDomain}
                      </div>
                      <div className="text-[11px] text-[#8CA1BC] font-mono">
                        {isAr
                          ? `${privacyReport.blockedRequests} متتبع محظور · ${privacyReport.trackers.length} نطاق طرف ثالث`
                          : `${privacyReport.blockedRequests} blocked · ${privacyReport.trackers.length} 3rd-party`}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={toggleSiteTrackerException}
                    className="px-2.5 py-1 rounded border border-[#8CA1BC]/25 text-[11px] font-medium hover:border-[#20CFFF] shrink-0"
                  >
                    {siteExceptionActive
                      ? isAr
                        ? 'تفعيل الحظر'
                        : 'Re-Enable'
                      : isAr
                        ? 'استثناء الموقع'
                        : 'Trust Site'}
                  </button>
                </div>
              )}

              {/* Latest Inspected Download */}
              {latestDownload && (
                <button
                  type="button"
                  onClick={() => setPopupView('file')}
                  className="w-full px-3 py-2 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/15 hover:border-[#20CFFF] flex items-center justify-between gap-2 text-[11px] text-start"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <Download className="w-3.5 h-3.5 text-[#20CFFF] shrink-0" />
                    <span className="truncate font-mono text-[#F2F6FC]" dir="ltr">
                      {latestDownload.filename}
                    </span>
                  </div>
                  <RiskIndicator level={latestDownload.riskLevel} />
                </button>
              )}

              {/* Quick Protection Switches */}
              <div className="divide-y divide-[#8CA1BC]/12 rounded-xl border border-[#8CA1BC]/15 bg-[#101B2B]">
                {[
                  {
                    key: 'realTimeProtection' as const,
                    label: isAr ? 'الحماية الفورية للمواقع' : 'Real-Time Web Guard',
                  },
                  {
                    key: 'downloadProtection' as const,
                    label: isAr ? 'حماية التحميلات' : 'Download Guard',
                  },
                  {
                    key: 'trackerProtection' as const,
                    label: isAr ? 'حجب المتتبعات بالشبكة' : 'Network Tracker Shield',
                  },
                ].map((item) => (
                  <div key={item.key} className="flex items-center justify-between px-3 py-2">
                    <span className="inline-flex items-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5 text-[#20CFFF]" />
                      {item.label}
                    </span>
                    <button
                      type="button"
                      onClick={() => toggleProtection(item.key)}
                      className={`font-mono text-[11px] font-semibold ${
                        settings[item.key] ? 'text-[#23D69A]' : 'text-[#8CA1BC]'
                      }`}
                    >
                      {settings[item.key] ? (isAr ? 'مفعّل' : 'ACTIVE') : isAr ? 'متوقف' : 'PAUSED'}
                    </button>
                  </div>
                ))}
                <div className="flex items-center justify-between px-3 py-2">
                  <span className="inline-flex items-center gap-1.5">
                    {settings.notificationsSilent ? (
                      <VolumeX className="w-3.5 h-3.5 text-[#FF4D65]" />
                    ) : settings.notifyCriticalOnly ? (
                      <Volume1 className="w-3.5 h-3.5 text-[#FFB547]" />
                    ) : (
                      <Volume2 className="w-3.5 h-3.5 text-[#20CFFF]" />
                    )}
                    {isAr ? 'صوت الإشعارات' : 'Notification Sound'}
                  </span>
                  <button
                    type="button"
                    onClick={cycleNotificationSound}
                    className={`font-mono text-[11px] font-semibold ${
                      settings.notificationsSilent
                        ? 'text-[#FF4D65]'
                        : settings.notifyCriticalOnly
                          ? 'text-[#FFB547]'
                          : 'text-[#23D69A]'
                    }`}
                  >
                    {settings.notificationsSilent
                      ? isAr
                        ? 'مكتوم'
                        : 'MUTED'
                      : settings.notifyCriticalOnly
                        ? isAr
                          ? 'خفيف (حرجة فقط)'
                          : 'QUIET'
                        : isAr
                          ? 'عادي'
                          : 'NORMAL'}
                  </button>
                </div>
              </div>
            </>
          )}

          {/* Emergency Lockdown Compact Bar */}
          <div
            className={`p-2.5 rounded-xl border flex items-center justify-between gap-2 text-[11px] ${
              settings.emergencyLockdown?.active
                ? 'bg-[#FF4D65]/12 border-[#FF4D65]/40'
                : 'bg-[#101B2B] border-[#8CA1BC]/15'
            }`}
          >
            <span className="inline-flex items-center gap-1.5 font-medium text-[#F2F6FC] truncate">
              <ShieldAlert className="w-3.5 h-3.5 text-[#FF4D65] shrink-0" />
              <span>
                {settings.emergencyLockdown?.active
                  ? isAr
                    ? 'الإغلاق الطارئ مفعّل'
                    : 'Lockdown ACTIVE'
                  : isAr
                    ? 'وضع الطوارئ'
                    : 'Emergency Lockdown'}
              </span>
            </span>
            {settings.emergencyLockdown?.active ? (
              <button
                type="button"
                onClick={() => void toggleEmergencyLockdown(false)}
                className="px-2 py-1 rounded bg-[#23D69A] text-[#080E18] font-semibold shrink-0"
              >
                {isAr ? 'استعادة' : 'Restore'}
              </button>
            ) : lockdownConfirm ? (
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => void toggleEmergencyLockdown(true)}
                  className="px-2 py-1 rounded bg-[#FF4D65] text-[#080E18] font-semibold"
                >
                  {isAr ? 'تأكيد' : 'Confirm'}
                </button>
                <button
                  type="button"
                  onClick={() => setLockdownConfirm(false)}
                  className="px-2 py-1 rounded border border-[#8CA1BC]/30 text-[#8CA1BC]"
                >
                  ×
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setLockdownConfirm(true)}
                className="px-2 py-1 rounded border border-[#FF4D65]/40 text-[#FF4D65] font-semibold hover:bg-[#FF4D65]/15 shrink-0"
              >
                {isAr ? 'تفعيل' : 'Lockdown'}
              </button>
            )}
          </div>

          {/* Direct Action Shortcuts */}
          <div className="grid grid-cols-3 gap-1.5">
            <button
              type="button"
              onClick={() =>
                openDashboard(`#nav=url_forensics&url=${encodeURIComponent(activeUrl)}`)
              }
              className="px-2 py-2 rounded-lg border border-[#8CA1BC]/25 bg-[#101B2B] hover:border-[#20CFFF] text-[11px] font-medium inline-flex items-center justify-center gap-1"
            >
              <FileSearch className="w-3.5 h-3.5 text-[#20CFFF] shrink-0" />
              <span className="truncate">{isAr ? 'التحقيق' : 'Forensics'}</span>
            </button>
            <button
              type="button"
              onClick={() => openDashboard('#nav=soc_command_center')}
              className="px-2 py-2 rounded-lg border border-[#8CA1BC]/25 bg-[#101B2B] hover:border-[#D4AF37] text-[11px] font-medium inline-flex items-center justify-center gap-1"
            >
              <Activity className="w-3.5 h-3.5 text-[#D4AF37] shrink-0" />
              <span className="truncate">{isAr ? 'SOC' : 'SOC'}</span>
            </button>
            <button
              type="button"
              onClick={() => openDashboard('#nav=developer_github')}
              className="px-2 py-2 rounded-lg border border-[#8CA1BC]/25 bg-[#101B2B] hover:border-[#20CFFF] text-[11px] font-medium inline-flex items-center justify-center gap-1"
            >
              <GitHubIcon className="w-3.5 h-3.5 text-[#20CFFF] shrink-0" />
              <span className="truncate">GitHub</span>
            </button>
          </div>
        </>
      )}

      <div className="text-[10px] text-center text-[#8CA1BC]">
        {t.developer} · {isAr ? 'حماية محلية ومباشرة' : 'Real-Time Chromium Protection'}
      </div>
    </div>
  );
};
