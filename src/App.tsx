import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Archive,
  Bot,
  Download,
  EyeOff,
  FileSearch,
  Globe,
  Menu,
  Puzzle,
  Radar,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import { ExtensionPopupPreview } from './components/ExtensionPopupPreview';
import { GitHubIcon } from './components/GitHubIcon';
import { SentinelLogo } from './components/SentinelLogo';
import { correlateThreatIntelligence } from './intelligence/correlationEngine';
import { TRANSLATIONS } from './locales/translations';
import { ControlCenterView } from './pages/ControlCenterView';
import { DeveloperGithubView } from './pages/DeveloperGithubView';
import { DownloadGuardView } from './pages/DownloadGuardView';
import { ExtensionAuditorView } from './pages/ExtensionAuditorView';
import { ForensicsLabView } from './pages/ForensicsLabView';
import { PrivacyShieldView } from './pages/PrivacyShieldView';
import { SecurityArchiveView } from './pages/SecurityArchiveView';
import { SentinelAiView } from './pages/SentinelAiView';
import { SettingsView } from './pages/SettingsView';
import { SocCommandCenterView } from './pages/SocCommandCenterView';
import { ThreatRadarView } from './pages/ThreatRadarView';
import { WebIntelligenceView } from './pages/WebIntelligenceView';
import { activateEmergencyLockdown, restoreFromEmergencyLockdown } from './security/emergencyLockdown';
import { buildNotification, buildSocEventFromScan, createAuditEntry } from './security/socManager';
import {
  apiFetchConfigAudit,
  apiFetchProvidersStatus,
  apiInspectForensics,
  apiScanUrl,
} from './services/apiClient';
import {
  clearAllStores,
  clearStore,
  getAllRecords,
  purgeExpiredRecords,
  putRecord,
} from './storage/indexedDb';
import { DEFAULT_SETTINGS, loadSettings, saveSettings } from './storage/settingsStore';
import type {
  AiChatMessage,
  AuditTrailEntry,
  ConfigurationAuditReport,
  DownloadInspectionRecord,
  ForensicInvestigation,
  NavSection,
  PrivacySiteReport,
  ProviderId,
  ProviderStatusInfo,
  SecurityNotification,
  SecurityScanResult,
  SentinelSettings,
  SocEventStatus,
  SocSecurityEvent,
} from './types/security';

const NAV_ITEMS: Array<{
  id: NavSection;
  Icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'control_center', Icon: ShieldCheck },
  { id: 'web_intelligence', Icon: Globe },
  { id: 'url_forensics', Icon: FileSearch },
  { id: 'download_guard', Icon: Download },
  { id: 'privacy_shield', Icon: EyeOff },
  { id: 'extension_auditor', Icon: Puzzle },
  { id: 'global_threat_radar', Icon: Radar },
  { id: 'sentinel_ai', Icon: Bot },
  { id: 'soc_command_center', Icon: Activity },
  { id: 'security_archive', Icon: Archive },
  { id: 'settings', Icon: SettingsIcon },
  { id: 'developer_github', Icon: GitHubIcon },
];

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('control_center');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [popupOpen, setPopupOpen] = useState(false);

  const [settings, setSettings] = useState<SentinelSettings>(DEFAULT_SETTINGS);
  const [providers, setProviders] = useState<ProviderStatusInfo[]>([]);
  const [configAudit, setConfigAudit] = useState<ConfigurationAuditReport | null>(null);
  const [scanHistory, setScanHistory] = useState<SecurityScanResult[]>([]);
  const [investigations, setInvestigations] = useState<ForensicInvestigation[]>([]);
  const [downloadHistory, setDownloadHistory] = useState<DownloadInspectionRecord[]>([]);
  const [privacyReports, setPrivacyReports] = useState<PrivacySiteReport[]>([]);
  const [socEvents, setSocEvents] = useState<SocSecurityEvent[]>([]);
  const [notifications, setNotifications] = useState<SecurityNotification[]>([]);
  const [auditTrail, setAuditTrail] = useState<AuditTrailEntry[]>([]);
  const [aiMessages, setAiMessages] = useState<AiChatMessage[]>([]);

  const [forensicsInitialUrl, setForensicsInitialUrl] = useState(() => {
    if (typeof window !== 'undefined' && window.location.hash.includes('url=')) {
      const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
      return params.get('url') || '';
    }
    return '';
  });
  const [aiInitialContextId, setAiInitialContextId] = useState<string | undefined>(undefined);

  useEffect(() => {
    if (typeof window !== 'undefined' && window.location.hash.includes('nav=')) {
      const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
      const requested = params.get('nav') as NavSection | null;
      if (requested && NAV_ITEMS.some((i) => i.id === requested)) {
        setActiveNav(requested);
      }
    }
  }, []);

  const t = TRANSLATIONS[settings.language];

  // Sync HTML dir (RTL for Arabic) and .dark class
  useEffect(() => {
    const html = document.documentElement;
    html.dir = settings.language === 'ar' ? 'rtl' : 'ltr';
    html.lang = settings.language;
    if (settings.theme === 'dark') {
      html.classList.add('dark');
    } else {
      html.classList.remove('dark');
    }
  }, [settings.language, settings.theme]);

  // Hydrate settings, IndexedDB stores, and server provider status on startup
  useEffect(() => {
    let mounted = true;
    (async () => {
      const loadedSettings = await loadSettings();
      if (!mounted) return;
      setSettings(loadedSettings);

      if (loadedSettings.retentionDays > 0) {
        await purgeExpiredRecords(loadedSettings.retentionDays);
      }

      const [scans, invs, dls, privs, evts, notifs, audits, msgs] = await Promise.all([
        getAllRecords<SecurityScanResult>('scan_history'),
        getAllRecords<ForensicInvestigation>('forensics_investigations'),
        getAllRecords<DownloadInspectionRecord>('download_history'),
        getAllRecords<PrivacySiteReport>('privacy_reports'),
        getAllRecords<SocSecurityEvent>('soc_events'),
        getAllRecords<SecurityNotification>('notifications'),
        getAllRecords<AuditTrailEntry>('audit_trail'),
        getAllRecords<AiChatMessage>('ai_conversations'),
      ]);

      if (!mounted) return;
      const byDesc = <T extends { timestamp: string }>(arr: T[]) =>
        [...arr].sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

      setScanHistory(byDesc(scans));
      setInvestigations(byDesc(invs));
      setDownloadHistory(byDesc(dls));
      setPrivacyReports(privs);
      setSocEvents(byDesc(evts));
      setNotifications(byDesc(notifs));
      setAuditTrail(byDesc(audits));
      setAiMessages(
        [...msgs].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))
      );

      try {
        const [provStatus, audit] = await Promise.all([
          apiFetchProvidersStatus(),
          apiFetchConfigAudit(),
        ]);
        if (mounted) {
          setProviders(provStatus.providers);
          setConfigAudit(audit);
        }
      } catch {
        // Backend status check failed silently without breaking offline local features
      }
    })();

    // Live-sync IndexedDB views when Chrome extension background worker logs new scans/downloads/privacy
    const handleStorageChange = async (
      _changes: Record<string, chrome.storage.StorageChange>,
      areaName: string
    ) => {
      if (areaName !== 'local' || !mounted) return;
      const [scans, dls, privs, evts, notifs, audits] = await Promise.all([
        getAllRecords<SecurityScanResult>('scan_history'),
        getAllRecords<DownloadInspectionRecord>('download_history'),
        getAllRecords<PrivacySiteReport>('privacy_reports'),
        getAllRecords<SocSecurityEvent>('soc_events'),
        getAllRecords<SecurityNotification>('notifications'),
        getAllRecords<AuditTrailEntry>('audit_trail'),
      ]);
      if (!mounted) return;
      const byDesc = <T extends { timestamp: string }>(arr: T[]) =>
        [...arr].sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
      setScanHistory(byDesc(scans));
      setDownloadHistory(byDesc(dls));
      setPrivacyReports(privs);
      setSocEvents(byDesc(evts));
      setNotifications(byDesc(notifs));
      setAuditTrail(byDesc(audits));
    };

    if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
      chrome.storage.onChanged.addListener(handleStorageChange);
    }

    return () => {
      mounted = false;
      if (typeof chrome !== 'undefined' && chrome.storage?.onChanged) {
        chrome.storage.onChanged.removeListener(handleStorageChange);
      }
    };
  }, []);

  const appendAudit = useCallback(
    async (action: AuditTrailEntry['action'], summary: string, target?: string) => {
      const entry = createAuditEntry({ action, summary, target });
      await putRecord('audit_trail', entry as unknown as Record<string, unknown>);
      setAuditTrail((prev) => [entry, ...prev]);
    },
    []
  );

  const appendNotification = useCallback(async (notif: SecurityNotification) => {
    await putRecord('notifications', notif as unknown as Record<string, unknown>);
    setNotifications((prev) => [notif, ...prev]);
  }, []);

  const updateSettings = useCallback(
    async (patch: Partial<SentinelSettings>) => {
      const next: SentinelSettings = { ...settings, ...patch };
      setSettings(next);
      await saveSettings(next);
      await appendAudit('CONFIG_CHANGED', `Updated settings: ${Object.keys(patch).join(', ')}`);
    },
    [settings, appendAudit]
  );

  const handleToggleEmergencyLockdown = useCallback(
    async (active: boolean) => {
      const next = active
        ? activateEmergencyLockdown(settings)
        : restoreFromEmergencyLockdown(settings);
      setSettings(next);
      await saveSettings(next);
      await appendAudit(
        'CONFIG_CHANGED',
        active
          ? 'Emergency Lockdown activated: strict tracker blocking & local-only posture.'
          : 'Emergency Lockdown deactivated: previous protection posture restored.'
      );
      if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
        chrome.runtime.sendMessage({ type: 'SYNC_TRACKER_RULES' }, () => {
          void chrome.runtime.lastError;
        });
      }
    },
    [settings, appendAudit]
  );

  const handleRunScan = useCallback(
    async (url: string, inspectWebsite = false): Promise<SecurityScanResult | null> => {
      await appendAudit('SCAN_INITIATED', `URL scan initiated for ${url}`, url);
      if (settings.externalThreatLookupsConsent) {
        await appendAudit('EXTERNAL_API_SUBMISSION', `Submitted normalized URL to consented providers`, url);
      }

      let scanResult: SecurityScanResult;
      try {
        scanResult = await apiScanUrl({
          url,
          sensitivity: settings.scanSensitivity,
          whitelist: settings.whitelist,
          blacklist: settings.blacklist,
          enabledProviders: settings.enabledProviders,
          consentGranted: settings.externalThreatLookupsConsent,
          inspectWebsite,
        });
      } catch {
        scanResult = correlateThreatIntelligence({
          targetUrl: url,
          sensitivity: settings.scanSensitivity,
          whitelist: settings.whitelist,
          blacklist: settings.blacklist,
          externalProviders: [],
        });
      }

      await putRecord('scan_history', scanResult as unknown as Record<string, unknown>);
      setScanHistory((prev) => [scanResult, ...prev]);
      await appendAudit(
        'SCAN_COMPLETED',
        `Result: ${scanResult.riskLevel} (Index ${scanResult.riskScore}/100)`,
        scanResult.normalizedUrl
      );

      const newEvent = buildSocEventFromScan(scanResult, socEvents);
      if (newEvent) {
        await putRecord('soc_events', newEvent as unknown as Record<string, unknown>);
        setSocEvents((prev) => [newEvent, ...prev]);
      }

      if (
        settings.notificationsEnabled &&
        (scanResult.riskLevel === 'CRITICAL_RISK' ||
          scanResult.riskLevel === 'HIGH_RISK' ||
          (!settings.notifyCriticalOnly && scanResult.riskLevel === 'MEDIUM_RISK'))
      ) {
        await appendNotification(
          buildNotification({
            category:
              scanResult.riskLevel === 'CRITICAL_RISK'
                ? 'Critical Threat'
                : scanResult.riskLevel === 'HIGH_RISK'
                  ? 'High Risk'
                  : 'Suspicious Website',
            severity: scanResult.riskLevel,
            title: `${scanResult.domain}: ${t.riskLevels[scanResult.riskLevel]}`,
            message: scanResult.recommendedAction,
            target: scanResult.normalizedUrl,
          })
        );
      }

      return scanResult;
    },
    [settings, socEvents, appendAudit, appendNotification, t.riskLevels]
  );

  const handleRunForensics = useCallback(
    async (url: string, notes: string): Promise<ForensicInvestigation> => {
      await appendAudit('SCAN_INITIATED', `Forensic inspection initiated for ${url}`, url);
      const investigation = await apiInspectForensics({
        url,
        sensitivity: settings.scanSensitivity,
        whitelist: settings.whitelist,
        blacklist: settings.blacklist,
        enabledProviders: settings.enabledProviders,
        consentGranted: settings.externalThreatLookupsConsent,
        analysisNotes: notes,
      });

      await putRecord('forensics_investigations', investigation as unknown as Record<string, unknown>);
      setInvestigations((prev) => [investigation, ...prev]);

      await putRecord('scan_history', investigation.scanResult as unknown as Record<string, unknown>);
      setScanHistory((prev) => [investigation.scanResult, ...prev]);

      const newEvent = buildSocEventFromScan(investigation.scanResult, socEvents);
      if (newEvent) {
        newEvent.investigationId = investigation.id;
        await putRecord('soc_events', newEvent as unknown as Record<string, unknown>);
        setSocEvents((prev) => [newEvent, ...prev]);
      }

      await appendAudit(
        'SCAN_COMPLETED',
        `Forensic investigation ${investigation.id} completed (${investigation.redirectCount} hop(s))`,
        investigation.normalizedUrl
      );

      return investigation;
    },
    [settings, socEvents, appendAudit]
  );

  const handleRecordDownload = useCallback(
    async (rec: DownloadInspectionRecord) => {
      await putRecord('download_history', rec as unknown as Record<string, unknown>);
      setDownloadHistory((prev) => [rec, ...prev]);
      if (settings.notificationsEnabled && (rec.riskyExtension || rec.doubleExtensionDetected)) {
        await appendNotification(
          buildNotification({
            category: 'Download Warning',
            severity: rec.riskLevel,
            title: `Suspicious download: ${rec.filename}`,
            message: rec.indicators[0] || rec.recommendedAction,
            target: rec.url,
          })
        );
      }
    },
    [settings.notificationsEnabled, appendNotification]
  );

  const handleUpdateDownload = useCallback(async (rec: DownloadInspectionRecord) => {
    await putRecord('download_history', rec as unknown as Record<string, unknown>);
    setDownloadHistory((prev) => prev.map((d) => (d.id === rec.id ? rec : d)));
  }, []);

  const handleSavePrivacyReport = useCallback(
    async (report: PrivacySiteReport) => {
      await putRecord('privacy_reports', report as unknown as Record<string, unknown>);
      setPrivacyReports((prev) => [
        report,
        ...prev.filter((r) => r.siteDomain !== report.siteDomain),
      ]);
      if (settings.notificationsEnabled && report.blockedRequests > 0) {
        await appendNotification(
          buildNotification({
            category: 'Privacy Alert',
            severity: 'LOW_RISK',
            title: `Trackers mitigated on ${report.siteDomain}`,
            message: `${report.blockedRequests} known tracker request(s) blocked by Privacy Shield.`,
            target: report.siteDomain,
          })
        );
      }
    },
    [settings.notificationsEnabled, appendNotification]
  );

  const handleUpdateEventStatus = useCallback(
    async (eventId: string, status: SocEventStatus) => {
      const targetEv = socEvents.find((e) => e.id === eventId);
      if (!targetEv) return;
      const updated = { ...targetEv, status };
      await putRecord('soc_events', updated as unknown as Record<string, unknown>);
      setSocEvents((prev) => prev.map((e) => (e.id === eventId ? updated : e)));
      await appendAudit('CONFIG_CHANGED', `SOC event ${eventId} moved to ${status}`, updated.target);
    },
    [socEvents, appendAudit]
  );

  const handleMarkAllNotificationsRead = useCallback(async () => {
    const updated = notifications.map((n) => ({ ...n, read: true }));
    setNotifications(updated);
    for (const n of updated) {
      await putRecord('notifications', n as unknown as Record<string, unknown>);
    }
  }, [notifications]);

  const handleClearAllHistory = useCallback(async () => {
    await clearAllStores();
    setScanHistory([]);
    setInvestigations([]);
    setDownloadHistory([]);
    setPrivacyReports([]);
    setSocEvents([]);
    setNotifications([]);
    setAiMessages([]);
    await appendAudit('HISTORY_CLEARED', 'User cleared all local IndexedDB security archives.');
  }, [appendAudit]);

  const activeSubtitle: Record<NavSection, string> = {
    control_center: t.sections.controlCenterSubtitle,
    web_intelligence: t.sections.webIntelligenceSubtitle,
    url_forensics: t.sections.forensicsSubtitle,
    download_guard: t.sections.downloadGuardSubtitle,
    privacy_shield: t.sections.privacyShieldSubtitle,
    extension_auditor: t.sections.extensionAuditorSubtitle,
    global_threat_radar: t.sections.radarSubtitle,
    sentinel_ai: t.sections.aiSubtitle,
    soc_command_center: t.sections.socSubtitle,
    security_archive: t.sections.archiveSubtitle,
    settings: t.sections.settingsSubtitle,
    developer_github: t.sections.developerGithubSubtitle,
  };

  return (
    <div className="min-h-screen flex bg-[#F4F7FB] dark:bg-[#080E18] text-[#0B1320] dark:text-[#F2F6FC]">
      {/* Desktop Sidebar (260px) + Mobile Drawer */}
      <aside
        className={`fixed inset-y-0 start-0 z-40 w-[260px] bg-white dark:bg-[#101B2B] border-e border-slate-200 dark:border-[#8CA1BC]/16 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : 'ltr:-translate-x-full rtl:translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
          <div className="flex items-center gap-3 min-w-0">
            <SentinelLogo variant={settings.theme} size={34} className="shrink-0" />
            <div className="min-w-0">
              <div className="font-display text-sm font-bold tracking-wide text-slate-900 dark:text-[#F2F6FC] truncate">
                {t.brandName}
              </div>
              <div className="text-[10px] tracking-wider text-[#B88B1E] dark:text-[#D4AF37] font-semibold truncate">
                {t.tagline}
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            className="lg:hidden p-1.5 text-slate-500 dark:text-[#8CA1BC]"
            aria-label="Close navigation drawer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto p-3 space-y-1" aria-label="Primary Security Modules">
          {NAV_ITEMS.map(({ id, Icon }) => {
            const isActive = activeNav === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setActiveNav(id);
                  setMobileMenuOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-lg text-xs font-medium transition-colors text-start whitespace-nowrap ${
                  isActive
                    ? 'bg-[#0099C7]/12 dark:bg-[#20CFFF]/14 text-[#0099C7] dark:text-[#20CFFF] font-semibold'
                    : 'text-slate-600 dark:text-[#8CA1BC] hover:bg-slate-100 dark:hover:bg-[#15243A] hover:text-slate-900 dark:hover:text-[#F2F6FC]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{t.nav[id]}</span>
              </button>
            );
          })}
        </nav>

        <button
          type="button"
          onClick={() => {
            setActiveNav('developer_github');
            setMobileMenuOpen(false);
          }}
          className="w-full p-4 border-t border-slate-200 dark:border-[#8CA1BC]/15 text-[11px] text-slate-500 dark:text-[#8CA1BC] hover:bg-slate-100 dark:hover:bg-[#15243A] transition-colors flex items-center justify-between gap-2 text-start"
        >
          <div className="space-y-0.5 min-w-0">
            <div className="font-semibold text-slate-800 dark:text-[#F2F6FC] truncate">SENTINEL X SECURITY</div>
            <div className="truncate">By {t.developer}</div>
          </div>
          <GitHubIcon className="w-5 h-5 shrink-0 text-slate-700 dark:text-[#20CFFF]" />
        </button>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Strict 3-Zone Top Bar */}
        <header className="sticky top-0 z-30 flex items-center justify-between gap-8 px-6 py-3.5 bg-white/95 dark:bg-[#101B2B]/95 backdrop-blur-xs border-b border-slate-200 dark:border-[#8CA1BC]/15">
          {/* Zone 1: Brand / Active Module */}
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-1.5 rounded-lg text-slate-600 dark:text-[#8CA1BC] hover:bg-slate-100 dark:hover:bg-[#15243A]"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="font-display text-base font-bold text-slate-900 dark:text-[#F2F6FC] whitespace-nowrap shrink-0">
              {t.nav[activeNav]}
            </span>
          </div>

          {/* Zone 2: Concise single-line navigation links */}
          <nav className="hidden md:flex items-center gap-6 text-xs font-medium text-slate-600 dark:text-[#8CA1BC]">
            {(
              [
                'web_intelligence',
                'url_forensics',
                'global_threat_radar',
                'sentinel_ai',
                'soc_command_center',
              ] as NavSection[]
            ).map((sec) => (
              <button
                key={sec}
                type="button"
                onClick={() => setActiveNav(sec)}
                className={`hover:text-slate-900 dark:hover:text-[#F2F6FC] transition-colors whitespace-nowrap shrink-0 ${
                  activeNav === sec ? 'text-[#0099C7] dark:text-[#20CFFF] font-semibold' : ''
                }`}
              >
                {t.nav[sec]}
              </button>
            ))}
          </nav>

          {/* Zone 3: Developer GitHub Portal + Primary Action */}
          <div className="shrink-0 flex items-center gap-2">
            <button
              type="button"
              onClick={() => setActiveNav('developer_github')}
              title={t.nav.developer_github}
              aria-label={t.nav.developer_github}
              className={`px-3 py-2 rounded-lg border text-xs font-semibold transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                activeNav === 'developer_github'
                  ? 'border-[#0099C7] dark:border-[#20CFFF] bg-[#0099C7]/12 dark:bg-[#20CFFF]/15 text-[#0099C7] dark:text-[#20CFFF]'
                  : 'border-slate-300 dark:border-[#8CA1BC]/25 bg-slate-50 dark:bg-[#15243A] text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF]'
              }`}
            >
              <GitHubIcon className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{t.nav.developer_github}</span>
            </button>
            <button
              type="button"
              onClick={() => setPopupOpen(true)}
              className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 transition-opacity inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Shield className="w-3.5 h-3.5" />
              <span>{t.common.popupPreview}</span>
            </button>
          </div>
        </header>

        {/* Active Module Viewport */}
        <main className="flex-1 p-6 max-w-[1440px] w-full mx-auto space-y-6">
          <div className="border-b border-slate-200 dark:border-[#8CA1BC]/12 pb-4">
            <h1 className="font-display text-2xl font-bold text-slate-900 dark:text-[#F2F6FC]">
              {t.nav[activeNav]}
            </h1>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC] mt-1">
              {activeSubtitle[activeNav]}
            </p>
          </div>

          {activeNav === 'control_center' && (
            <ControlCenterView
              t={t}
              settings={settings}
              scanHistory={scanHistory}
              downloadHistory={downloadHistory}
              privacyReports={privacyReports}
              socEvents={socEvents}
              notifications={notifications}
              onRunScan={(url) => handleRunScan(url, false)}
              onOpenForensics={(url) => {
                setForensicsInitialUrl(url);
                setActiveNav('url_forensics');
              }}
              onNavigate={setActiveNav}
              onToggleProtection={(key) => updateSettings({ [key]: !settings[key] })}
              onToggleEmergencyLockdown={handleToggleEmergencyLockdown}
            />
          )}

          {activeNav === 'web_intelligence' && (
            <WebIntelligenceView
              t={t}
              settings={settings}
              latestScan={scanHistory[0] ?? null}
              onRunScan={handleRunScan}
              onOpenForensics={(url) => {
                setForensicsInitialUrl(url);
                setActiveNav('url_forensics');
              }}
              onAskAi={(scan) => {
                setAiInitialContextId(`scan:${scan.id}`);
                setActiveNav('sentinel_ai');
              }}
            />
          )}

          {activeNav === 'url_forensics' && (
            <ForensicsLabView
              t={t}
              initialTargetUrl={forensicsInitialUrl}
              investigations={investigations}
              onRunForensics={handleRunForensics}
              onAskAi={(inv) => {
                setAiInitialContextId(`inv:${inv.id}`);
                setActiveNav('sentinel_ai');
              }}
            />
          )}

          {activeNav === 'download_guard' && (
            <DownloadGuardView
              t={t}
              settings={settings}
              downloadHistory={downloadHistory}
              onRecordDownload={handleRecordDownload}
              onUpdateDownload={handleUpdateDownload}
            />
          )}

          {activeNav === 'privacy_shield' && (
            <PrivacyShieldView
              t={t}
              settings={settings}
              privacyReports={privacyReports}
              onSavePrivacyReport={handleSavePrivacyReport}
              onAddException={(domain) =>
                updateSettings({
                  trackerExceptions: Array.from(new Set([...settings.trackerExceptions, domain])),
                })
              }
              onRemoveException={(domain) =>
                updateSettings({
                  trackerExceptions: settings.trackerExceptions.filter((d) => d !== domain),
                })
              }
            />
          )}

          {activeNav === 'extension_auditor' && <ExtensionAuditorView t={t} />}

          {activeNav === 'global_threat_radar' && <ThreatRadarView t={t} />}

          {activeNav === 'sentinel_ai' && (
            <SentinelAiView
              t={t}
              settings={settings}
              scanHistory={scanHistory}
              investigations={investigations}
              messages={aiMessages}
              initialContextId={aiInitialContextId}
              onAddMessage={async (msg) => {
                await putRecord('ai_conversations', msg as unknown as Record<string, unknown>);
                setAiMessages((prev) => [...prev, msg]);
              }}
              onClearMessages={async () => {
                await clearStore('ai_conversations');
                setAiMessages([]);
              }}
              onGrantAiConsent={() => updateSettings({ aiConsentGranted: true })}
            />
          )}

          {activeNav === 'soc_command_center' && (
            <SocCommandCenterView
              t={t}
              scanHistory={scanHistory}
              downloadHistory={downloadHistory}
              privacyReports={privacyReports}
              socEvents={socEvents}
              notifications={notifications}
              auditTrail={auditTrail}
              providers={providers}
              onUpdateEventStatus={handleUpdateEventStatus}
              onMarkAllNotificationsRead={handleMarkAllNotificationsRead}
            />
          )}

          {activeNav === 'security_archive' && (
            <SecurityArchiveView
              t={t}
              settings={settings}
              scanHistory={scanHistory}
              downloadHistory={downloadHistory}
              privacyReports={privacyReports}
              socEvents={socEvents}
              investigations={investigations}
              notifications={notifications}
              auditTrail={auditTrail}
              onClearAllHistory={handleClearAllHistory}
              onRecordExportAudit={async (fmt) => {
                await appendAudit('REPORT_EXPORTED', `Exported security archive as ${fmt}`);
              }}
            />
          )}

          {activeNav === 'settings' && (
            <SettingsView
              t={t}
              settings={settings}
              providers={providers}
              configAudit={configAudit}
              onRefreshConfigAudit={async () => {
                const audit = await apiFetchConfigAudit();
                setConfigAudit(audit);
                const prov = await apiFetchProvidersStatus();
                setProviders(prov.providers);
              }}
              onUpdateSettings={updateSettings}
              onToggleProvider={async (id: ProviderId) => {
                const next = {
                  ...settings.enabledProviders,
                  [id]: settings.enabledProviders[id] === false,
                };
                await updateSettings({ enabledProviders: next });
              }}
              onPurgeExpired={() => purgeExpiredRecords(settings.retentionDays)}
              onToggleEmergencyLockdown={handleToggleEmergencyLockdown}
            />
          )}

          {activeNav === 'developer_github' && (
            <DeveloperGithubView t={t} language={settings.language} theme={settings.theme} />
          )}
        </main>
      </div>

      <ExtensionPopupPreview
        open={popupOpen}
        onClose={() => setPopupOpen(false)}
        settings={settings}
        latestScan={scanHistory[0] ?? null}
        onQuickScan={async (url) => {
          await handleRunScan(url, false);
        }}
        onNavigateDashboard={(sec) => setActiveNav(sec)}
        onToggleSetting={(key) => updateSettings({ [key]: !settings[key] })}
        onUpdateSettings={updateSettings}
        onToggleEmergencyLockdown={handleToggleEmergencyLockdown}
      />
    </div>
  );
}
