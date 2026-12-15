import React, { useState } from 'react';
import { FileSearch, Globe, Search, ShieldAlert } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { calculateSafetyScore, getRiskVisualPalette } from '../scanners/safetyScore';
import type { SecurityScanResult, SentinelSettings } from '../types/security';
import { RiskIndicator } from '../components/RiskIndicator';

interface WebIntelligenceViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  latestScan: SecurityScanResult | null;
  onRunScan: (url: string, inspectWebsite?: boolean) => Promise<SecurityScanResult | null>;
  onOpenForensics: (url: string) => void;
  onAskAi: (scan: SecurityScanResult) => void;
}

export const WebIntelligenceView: React.FC<WebIntelligenceViewProps> = ({
  t,
  settings,
  latestScan,
  onRunScan,
  onOpenForensics,
  onAskAi,
}) => {
  const [urlInput, setUrlInput] = useState(latestScan?.target || '');
  const [inspectDom, setInspectDom] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || busy) return;
    setError(null);
    setBusy(true);
    try {
      await onRunScan(urlInput.trim(), inspectDom && settings.externalThreatLookupsConsent);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC]">
              URL & Website Protection Scanner
            </h2>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
              Normalizes URLs, checks IDN/Punycode homographs, lookalike brands, IP literals, and inspects live page DOM signals when consent is enabled.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 dark:text-[#8CA1BC]">
            {settings.externalThreatLookupsConsent ? 'External Feeds: Opted-In' : 'Local Analysis Only'}
          </span>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/login or https://xn--pple-43d.com"
              className="flex-1 min-w-0 px-4 py-2.5 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC] focus:outline-none focus:border-[#20CFFF]"
            />
            <button
              type="submit"
              disabled={busy || !urlInput.trim()}
              className="px-5 py-2.5 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-sm font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0"
            >
              <Search className="w-4 h-4" />
              <span>{busy ? t.common.scanning : t.common.scanNow}</span>
            </button>
          </div>

          <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-[#8CA1BC] cursor-pointer">
            <input
              type="checkbox"
              checked={inspectDom}
              onChange={(e) => setInspectDom(e.target.checked)}
              disabled={!settings.externalThreatLookupsConsent}
              className="rounded border-slate-300 dark:border-[#8CA1BC]/30"
            />
            <span>
              Inspect live webpage DOM for mixed content, insecure forms, iframes, and third-party scripts (requires external lookup consent)
            </span>
          </label>

          {error && <div className="text-xs text-[#D92D47] dark:text-[#FF4D65]">{error}</div>}
        </form>
      </div>

      {!latestScan ? (
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-12 text-center space-y-2">
          <Globe className="w-7 h-7 mx-auto text-slate-400 dark:text-[#8CA1BC]" />
          <div className="text-sm font-medium text-slate-800 dark:text-[#F2F6FC]">{t.common.emptyStateTitle}</div>
          <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
            Submit a URL above to view normalized decomposition, evidence correlation, and website security signals.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Verdict Summary */}
          <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-2 min-w-0">
                <div className="flex flex-wrap items-center gap-3">
                  <RiskIndicator level={latestScan.riskLevel} label={t.riskLevels[latestScan.riskLevel]} />
                  <span aria-hidden="true" className="text-slate-400">·</span>
                  <span
                    className={`text-sm font-mono font-bold tabular-nums ${
                      getRiskVisualPalette(latestScan.riskLevel).textClass
                    }`}
                  >
                    {calculateSafetyScore(latestScan.riskScore)}% Safety
                  </span>
                  <span aria-hidden="true" className="text-slate-400">·</span>
                  <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                    Risk Index {latestScan.riskScore}/100 · Confidence {latestScan.confidence}%
                  </span>
                  <span aria-hidden="true" className="text-slate-400">·</span>
                  <span className="text-xs font-mono text-slate-600 dark:text-[#8CA1BC]">
                    {t.scanStatuses[latestScan.status]}
                  </span>
                </div>
                <div className="h-1.5 max-w-md rounded-full bg-slate-200 dark:bg-[#080E18] overflow-hidden">
                  <div
                    className="h-full rounded-full transition-all duration-300"
                    style={{
                      width: `${Math.max(4, calculateSafetyScore(latestScan.riskScore))}%`,
                      backgroundColor: getRiskVisualPalette(latestScan.riskLevel).hex,
                    }}
                  />
                </div>
                <div className="font-mono text-sm text-slate-900 dark:text-[#F2F6FC] break-all">
                  {latestScan.normalizedUrl}
                </div>
                <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
                  {latestScan.recommendedAction}
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => onOpenForensics(latestScan.normalizedUrl)}
                  className="px-3.5 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-semibold text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF] inline-flex items-center gap-1.5"
                >
                  <FileSearch className="w-3.5 h-3.5 text-[#0099C7] dark:text-[#20CFFF]" />
                  <span>{t.common.investigate}</span>
                </button>
                <button
                  type="button"
                  onClick={() => onAskAi(latestScan)}
                  className="px-3.5 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-semibold text-slate-800 dark:text-[#F2F6FC] hover:border-[#D4AF37] inline-flex items-center gap-1.5"
                >
                  <ShieldAlert className="w-3.5 h-3.5 text-[#B88B1E] dark:text-[#D4AF37]" />
                  <span>Explain with Sentinel AI</span>
                </button>
              </div>
            </div>

            {/* URL Structural Breakdown */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-4 border-t border-slate-200 dark:border-[#8CA1BC]/12 text-xs">
              <div>
                <div className="text-slate-500 dark:text-[#8CA1BC]">Domain (eTLD+1)</div>
                <div className="font-mono text-slate-900 dark:text-[#F2F6FC] mt-0.5 truncate">
                  {latestScan.urlAnalysis.domain || '—'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-[#8CA1BC]">Subdomain</div>
                <div className="font-mono text-slate-900 dark:text-[#F2F6FC] mt-0.5 truncate">
                  {latestScan.urlAnalysis.subdomain || '(none)'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-[#8CA1BC]">Transport / IDN</div>
                <div className="font-mono text-slate-900 dark:text-[#F2F6FC] mt-0.5">
                  {latestScan.urlAnalysis.isHttps ? 'HTTPS' : 'HTTP'} ·{' '}
                  {latestScan.urlAnalysis.hasPunycode ? 'Punycode' : 'ASCII'}
                </div>
              </div>
              <div>
                <div className="text-slate-500 dark:text-[#8CA1BC]">Lookalike / Shortener</div>
                <div className="font-mono text-slate-900 dark:text-[#F2F6FC] mt-0.5 truncate">
                  {latestScan.urlAnalysis.lookalikeTarget
                    ? `Matches ${latestScan.urlAnalysis.lookalikeTarget}`
                    : latestScan.urlAnalysis.isShortener
                      ? 'Shortener URL'
                      : 'None observed'}
                </div>
              </div>
            </div>
          </div>

          {/* Evidence + Provider Summaries */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-3">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
                Correlated Detection Evidence
              </h3>
              {latestScan.evidence.length === 0 ? (
                <p className="text-xs text-slate-600 dark:text-[#8CA1BC]">
                  No suspicious or malicious indicators were triggered for this target. {latestScan.disclaimer}
                </p>
              ) : (
                <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12">
                  {latestScan.evidence.map((item) => (
                    <div key={item.id} className="py-3 space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <RiskIndicator level={item.severity} label={item.title} />
                        <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                          {item.confidence}% conf.
                        </span>
                      </div>
                      <div className="text-xs text-slate-600 dark:text-[#8CA1BC]">{item.evidence}</div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-[#8CA1BC]">
                        Source: {item.sourceLabel} · Category: {item.category}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-3">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
                Threat Provider Status & Website Signals
              </h3>
              <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs">
                {latestScan.providerSummaries.map((p) => (
                  <div key={p.provider} className="py-2.5 flex items-center justify-between gap-4">
                    <div>
                      <div className="font-medium text-slate-900 dark:text-[#F2F6FC]">{p.name}</div>
                      <div className="text-slate-500 dark:text-[#8CA1BC]">{p.verdict}</div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-600 dark:text-[#8CA1BC] shrink-0">
                      {p.status}
                    </span>
                  </div>
                ))}
              </div>

              {latestScan.websiteSignals && (
                <div className="pt-3 border-t border-slate-200 dark:border-[#8CA1BC]/12 space-y-1.5 text-xs">
                  <div className="font-semibold text-slate-800 dark:text-[#F2F6FC]">
                    Observed Page Signals {latestScan.websiteSignals.pageTitle ? `(${latestScan.websiteSignals.pageTitle})` : ''}
                  </div>
                  <div className="grid grid-cols-2 gap-2 font-mono text-slate-600 dark:text-[#8CA1BC] tabular-nums">
                    <span>Mixed content: {latestScan.websiteSignals.mixedContentItems.length}</span>
                    <span>Insecure forms: {latestScan.websiteSignals.insecureForms.length}</span>
                    <span>3rd-party scripts: {latestScan.websiteSignals.thirdPartyScripts.length}</span>
                    <span>Suspicious iframes: {latestScan.websiteSignals.suspiciousIframes.length}</span>
                    {latestScan.websiteSignals.deceptivePopupDetected && (
                      <span className="text-[#FF4D65]">Deceptive overlay detected</span>
                    )}
                    {latestScan.websiteSignals.paymentHarvestingRisk && (
                      <span className="text-[#FF4D65]">Payment harvesting indicators</span>
                    )}
                    {latestScan.websiteSignals.authRedirectMismatch && (
                      <span className="text-[#FFB547]">External auth redirect mismatch</span>
                    )}
                    {latestScan.websiteSignals.brandImpersonationHint && (
                      <span className="col-span-2 text-[#FF4D65]">
                        {latestScan.websiteSignals.brandImpersonationHint}
                      </span>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
