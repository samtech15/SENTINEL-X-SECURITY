import React, { useState } from 'react';
import { ExternalLink, Lock, Power, Search, Shield, ShieldCheck, Volume2, VolumeX, X } from 'lucide-react';
import type { NavSection, SecurityScanResult, SentinelSettings } from '../types/security';
import { GitHubIcon } from './GitHubIcon';
import { RiskIndicator } from './RiskIndicator';
import { SentinelLogo } from './SentinelLogo';

interface ExtensionPopupPreviewProps {
  open: boolean;
  onClose: () => void;
  settings: SentinelSettings;
  latestScan: SecurityScanResult | null;
  onQuickScan: (url: string) => Promise<void>;
  onNavigateDashboard: (section: NavSection) => void;
  onToggleSetting: (
    key: 'extensionEnabled' | 'realTimeProtection' | 'downloadProtection' | 'trackerProtection' | 'notificationsSilent'
  ) => void;
}

export const ExtensionPopupPreview: React.FC<ExtensionPopupPreviewProps> = ({
  open,
  onClose,
  settings,
  latestScan,
  onQuickScan,
  onNavigateDashboard,
  onToggleSetting,
}) => {
  const [urlInput, setUrlInput] = useState(latestScan?.normalizedUrl || 'https://example.com');
  const [busy, setBusy] = useState(false);

  if (!open) return null;

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || busy) return;
    setBusy(true);
    try {
      await onQuickScan(urlInput.trim());
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Sentinel X Browser Action Popup Preview"
    >
      <div className="w-[380px] max-w-full rounded-xl border border-[#8CA1BC]/25 bg-[#080E18] text-[#F2F6FC] shadow-2xl overflow-hidden">
        {/* Extension Popup Header */}
        <div className="flex items-center justify-between px-4 py-3 bg-[#101B2B] border-b border-[#8CA1BC]/15">
          <div className="flex items-center gap-2.5">
            <SentinelLogo variant="dark" size={28} />
            <div>
              <div className="font-display text-sm font-bold tracking-wide text-[#F2F6FC]">
                SENTINEL X
              </div>
              <div className="text-[11px] text-[#8CA1BC]">Manifest V3 Extension Popup</div>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => onToggleSetting('extensionEnabled')}
              role="switch"
              aria-checked={settings.extensionEnabled}
              className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-semibold inline-flex items-center gap-1.5 transition-colors ${
                settings.extensionEnabled
                  ? 'bg-[#23D69A]/12 border-[#23D69A]/40 text-[#23D69A] hover:bg-[#FF4D65]/15 hover:border-[#FF4D65]/40 hover:text-[#FF4D65]'
                  : 'bg-[#FF4D65]/15 border-[#FF4D65]/40 text-[#FF4D65] hover:bg-[#23D69A]/15 hover:border-[#23D69A]/40 hover:text-[#23D69A]'
              }`}
            >
              <Power className="w-3.5 h-3.5" />
              <span>{settings.extensionEnabled ? 'ON' : 'OFF'}</span>
            </button>
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 rounded-lg text-[#8CA1BC] hover:text-[#F2F6FC] hover:bg-[#15243A] transition-colors"
              aria-label="Close extension popup preview"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Popup Body */}
        <div className="p-4 space-y-4">
          {!settings.extensionEnabled ? (
            <div className="p-5 rounded-xl bg-[#101B2B] border border-[#8CA1BC]/20 text-center space-y-3">
              <div className="w-11 h-11 rounded-full bg-[#FF4D65]/12 border border-[#FF4D65]/30 flex items-center justify-center mx-auto">
                <Power className="w-5 h-5 text-[#FF4D65]" />
              </div>
              <div className="space-y-1">
                <div className="font-display text-sm font-bold text-[#F2F6FC]">
                  Extension Turned Off (Standby)
                </div>
                <p className="text-[11px] text-[#8CA1BC] leading-relaxed">
                  Real-time website monitoring, download guard, and network tracker blocking are paused until turned back on.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onToggleSetting('extensionEnabled')}
                className="w-full py-2.5 rounded-lg bg-[#23D69A] text-[#080E18] font-semibold text-xs inline-flex items-center justify-center gap-2 hover:opacity-90"
              >
                <Power className="w-4 h-4" />
                <span>Turn On SENTINEL X</span>
              </button>
            </div>
          ) : (
            <>
          {/* Active Target Posture */}
          <div className="p-3.5 rounded-lg bg-[#101B2B] border border-[#8CA1BC]/15 space-y-2">
            <div className="flex items-center justify-between text-xs text-[#8CA1BC]">
              <span>Inspected Target</span>
              {latestScan ? (
                <RiskIndicator level={latestScan.riskLevel} />
              ) : (
                <span className="text-[#8CA1BC]">Ready to inspect</span>
              )}
            </div>
            <div className="font-mono text-xs text-[#F2F6FC] truncate">
              {latestScan ? latestScan.normalizedUrl : 'No target scanned in current session'}
            </div>
            {latestScan && (
              <div className="flex items-center gap-2 text-[11px] text-[#8CA1BC] font-mono tabular-nums">
                <span className="text-[#20CFFF] font-bold">{latestScan.riskScore}% Risk</span>
                <span aria-hidden="true">·</span>
                <span>Confidence {latestScan.confidence}%</span>
                <span aria-hidden="true">·</span>
                <span>{latestScan.evidence.length} indicator(s)</span>
              </div>
            )}
          </div>

          {/* Quick URL Check */}
          <form onSubmit={handleScan} className="flex gap-2">
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://domain-to-check.tld"
              className="flex-1 min-w-0 px-3 py-2 text-xs font-mono rounded-lg bg-[#15243A] border border-[#8CA1BC]/20 text-[#F2F6FC] placeholder-[#8CA1BC]/60 focus:outline-none focus:border-[#20CFFF]"
            />
            <button
              type="submit"
              disabled={busy}
              className="px-3 py-2 rounded-lg bg-[#20CFFF] text-[#080E18] text-xs font-semibold hover:bg-[#49DAFF] disabled:opacity-50 transition-colors inline-flex items-center gap-1.5 whitespace-nowrap shrink-0"
            >
              <Search className="w-3.5 h-3.5" />
              <span>{busy ? 'Scanning' : 'Deep Scan'}</span>
            </button>
          </form>

          {/* Module Toggles */}
          <div className="divide-y divide-[#8CA1BC]/10 border border-[#8CA1BC]/15 rounded-lg bg-[#101B2B]">
            {[
              {
                key: 'realTimeProtection' as const,
                label: 'Real-Time Web Guard',
                active: settings.realTimeProtection,
                Icon: ShieldCheck,
              },
              {
                key: 'downloadProtection' as const,
                label: 'Download Guard',
                active: settings.downloadProtection,
                Icon: Lock,
              },
              {
                key: 'trackerProtection' as const,
                label: 'Privacy Tracker Shield',
                active: settings.trackerProtection,
                Icon: Shield,
              },
            ].map((item) => (
              <div key={item.key} className="flex items-center justify-between px-3.5 py-2.5">
                <div className="flex items-center gap-2 text-xs text-[#F2F6FC]">
                  <item.Icon className="w-3.5 h-3.5 text-[#20CFFF]" />
                  <span>{item.label}</span>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={item.active}
                  onClick={() => onToggleSetting(item.key)}
                  className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors ${
                    item.active
                      ? 'bg-[#23D69A]/15 text-[#23D69A] border border-[#23D69A]/30'
                      : 'bg-[#15243A] text-[#8CA1BC] border border-[#8CA1BC]/20'
                  }`}
                >
                  {item.active ? 'Active' : 'Paused'}
                </button>
              </div>
            ))}
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <div className="flex items-center gap-2 text-xs text-[#F2F6FC]">
                {settings.notificationsSilent ? (
                  <VolumeX className="w-3.5 h-3.5 text-[#FFB547]" />
                ) : (
                  <Volume2 className="w-3.5 h-3.5 text-[#20CFFF]" />
                )}
                <span>Notification Sound</span>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={!settings.notificationsSilent}
                onClick={() => onToggleSetting('notificationsSilent')}
                className={`px-2.5 py-1 rounded text-[11px] font-semibold transition-colors ${
                  settings.notificationsSilent
                    ? 'bg-[#FFB547]/15 text-[#FFB547] border border-[#FFB547]/30'
                    : 'bg-[#23D69A]/15 text-[#23D69A] border border-[#23D69A]/30'
                }`}
              >
                {settings.notificationsSilent ? 'Muted' : 'Normal'}
              </button>
            </div>
          </div>

          {/* Navigation Shortcuts */}
          <div className="grid grid-cols-3 gap-2">
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigateDashboard('url_forensics');
              }}
              className="px-2.5 py-2 rounded-lg border border-[#8CA1BC]/20 bg-[#101B2B] hover:border-[#20CFFF]/50 text-xs font-medium text-[#F2F6FC] transition-colors inline-flex items-center justify-center gap-1.5"
            >
              <ExternalLink className="w-3.5 h-3.5 text-[#20CFFF]" />
              <span>Forensics</span>
            </button>
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigateDashboard('download_guard');
              }}
              className="px-2.5 py-2 rounded-lg border border-[#8CA1BC]/20 bg-[#101B2B] hover:border-[#20CFFF]/50 text-xs font-medium text-[#F2F6FC] transition-colors inline-flex items-center justify-center gap-1.5"
            >
              <Shield className="w-3.5 h-3.5 text-[#D4AF37]" />
              <span>File Scan</span>
            </button>
            <button
              type="button"
              onClick={() => {
                onClose();
                onNavigateDashboard('developer_github');
              }}
              className="px-2.5 py-2 rounded-lg border border-[#8CA1BC]/20 bg-[#101B2B] hover:border-[#20CFFF]/50 text-xs font-medium text-[#F2F6FC] transition-colors inline-flex items-center justify-center gap-1.5"
            >
              <GitHubIcon className="w-3.5 h-3.5 text-[#20CFFF]" />
              <span>GitHub</span>
            </button>
          </div>

            </>
          )}

          <div className="text-[11px] text-[#8CA1BC] text-center">
            SENTINEL X SECURITY · SamAbdennourTECH
          </div>
        </div>
      </div>
    </div>
  );
};
