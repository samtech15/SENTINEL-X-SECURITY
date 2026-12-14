import React, { useEffect, useState } from 'react';
import { ExternalLink, Search, ShieldCheck } from 'lucide-react';
import { RiskIndicator } from '../components/RiskIndicator';
import { SentinelLogo } from '../components/SentinelLogo';
import { correlateThreatIntelligence } from '../intelligence/correlationEngine';
import { DEFAULT_SETTINGS, loadSettings, saveSettings } from '../storage/settingsStore';
import type { SecurityScanResult, SentinelSettings } from '../types/security';

export const PopupApp: React.FC = () => {
  const [settings, setSettings] = useState<SentinelSettings>(DEFAULT_SETTINGS);
  const [activeUrl, setActiveUrl] = useState('');
  const [scanResult, setScanResult] = useState<SecurityScanResult | null>(null);

  useEffect(() => {
    (async () => {
      const s = await loadSettings();
      setSettings(s);

      if (typeof chrome !== 'undefined' && chrome.tabs?.query) {
        chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
          const tab = tabs[0];
          if (tab?.url) {
            setActiveUrl(tab.url);
            const cache = (await chrome.storage.local.get('sentinelx_tab_scans')).sentinelx_tab_scans as
              | Record<string, SecurityScanResult>
              | undefined;
            if (tab.id !== undefined && cache?.[String(tab.id)]) {
              setScanResult(cache[String(tab.id)]);
            } else if (tab.url.startsWith('http://') || tab.url.startsWith('https://')) {
              const localScan = correlateThreatIntelligence({
                targetUrl: tab.url,
                sensitivity: s.scanSensitivity,
                whitelist: s.whitelist,
                blacklist: s.blacklist,
                externalProviders: [],
              });
              setScanResult(localScan);
            }
          }
        });
      }
    })();
  }, []);

  const runQuickLocalScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeUrl.trim()) return;
    const res = correlateThreatIntelligence({
      targetUrl: activeUrl.trim(),
      sensitivity: settings.scanSensitivity,
      whitelist: settings.whitelist,
      blacklist: settings.blacklist,
      externalProviders: [],
    });
    setScanResult(res);
  };

  const toggleProtection = async (key: 'realTimeProtection' | 'downloadProtection' | 'trackerProtection') => {
    const next = { ...settings, [key]: !settings[key] };
    setSettings(next);
    await saveSettings(next);
  };

  return (
    <div className="w-[380px] bg-[#080E18] text-[#F2F6FC] p-4 space-y-4">
      <div className="flex items-center justify-between pb-3 border-b border-[#8CA1BC]/15">
        <div className="flex items-center gap-2.5">
          <SentinelLogo variant="dark" size={28} />
          <div>
            <div className="font-display text-sm font-bold">SENTINEL X</div>
            <div className="text-[10px] text-[#D4AF37]">DETECT. ANALYZE. PROTECT.</div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => {
            if (typeof chrome !== 'undefined' && chrome.tabs?.create) {
              chrome.tabs.create({ url: chrome.runtime.getURL('index.html') });
            }
          }}
          className="px-2.5 py-1.5 rounded bg-[#101B2B] border border-[#8CA1BC]/25 text-[11px] inline-flex items-center gap-1 hover:border-[#20CFFF]"
        >
          <span>Dashboard</span>
          <ExternalLink className="w-3 h-3 text-[#20CFFF]" />
        </button>
      </div>

      <form onSubmit={runQuickLocalScan} className="flex gap-2">
        <input
          type="text"
          value={activeUrl}
          onChange={(e) => setActiveUrl(e.target.value)}
          placeholder="https://url-to-inspect.tld"
          className="flex-1 min-w-0 px-3 py-1.5 text-xs font-mono rounded bg-[#101B2B] border border-[#8CA1BC]/25 text-[#F2F6FC]"
        />
        <button
          type="submit"
          className="px-3 py-1.5 rounded bg-[#20CFFF] text-[#080E18] text-xs font-semibold inline-flex items-center gap-1"
        >
          <Search className="w-3.5 h-3.5" />
          <span>Scan</span>
        </button>
      </form>

      {scanResult && (
        <div className="p-3 rounded-lg bg-[#101B2B] border border-[#8CA1BC]/15 space-y-1.5 text-xs">
          <div className="flex items-center justify-between">
            <RiskIndicator level={scanResult.riskLevel} />
            <span className="font-mono tabular-nums text-[#8CA1BC]">
              Index {scanResult.riskScore}/100
            </span>
          </div>
          <div className="font-mono text-[11px] truncate text-[#F2F6FC]">{scanResult.normalizedUrl}</div>
          <div className="text-[11px] text-[#8CA1BC]">{scanResult.recommendedAction}</div>
        </div>
      )}

      <div className="divide-y divide-[#8CA1BC]/12 rounded-lg border border-[#8CA1BC]/15 bg-[#101B2B] text-xs">
        {[
          { key: 'realTimeProtection' as const, label: 'Real-Time Web Guard' },
          { key: 'downloadProtection' as const, label: 'Download Guard' },
          { key: 'trackerProtection' as const, label: 'Privacy Shield' },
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
              {settings[item.key] ? 'ACTIVE' : 'PAUSED'}
            </button>
          </div>
        ))}
      </div>

      <div className="text-[10px] text-center text-[#8CA1BC]">
        SamAbdennourTECH · Local-First Protection
      </div>
    </div>
  );
};
