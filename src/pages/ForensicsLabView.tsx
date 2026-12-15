import React, { useEffect, useState } from 'react';
import { ArrowRight, Download, FileSearch, FileText, Globe, Lock } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { calculateSafetyScore, getRiskVisualPalette } from '../scanners/safetyScore';
import {
  downloadForensicPdf,
  generateForensicCsv,
  generateForensicJson,
} from '../services/forensicsReportExport';
import type { ForensicInvestigation } from '../types/security';
import { RiskIndicator } from '../components/RiskIndicator';

interface ForensicsLabViewProps {
  t: TranslationBundle;
  initialTargetUrl: string;
  investigations: ForensicInvestigation[];
  onRunForensics: (url: string, notes: string) => Promise<ForensicInvestigation>;
  onAskAi: (inv: ForensicInvestigation) => void;
}

function triggerFileDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export const ForensicsLabView: React.FC<ForensicsLabViewProps> = ({
  t,
  initialTargetUrl,
  investigations,
  onRunForensics,
  onAskAi,
}) => {
  const [targetUrl, setTargetUrl] = useState(initialTargetUrl || '');
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string>(investigations[0]?.id ?? '');

  useEffect(() => {
    if (initialTargetUrl) setTargetUrl(initialTargetUrl);
  }, [initialTargetUrl]);

  const active =
    investigations.find((inv) => inv.id === selectedId) ?? investigations[0] ?? null;

  const handleInvestigate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetUrl.trim() || busy) return;
    setError(null);
    setBusy(true);
    try {
      const inv = await onRunForensics(targetUrl.trim(), notes.trim());
      setSelectedId(inv.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Forensic investigation failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Investigation Launcher */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Digital Forensics Investigation Workspace
          </h2>
          <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
            SSRF-hardened inspection of redirect chains, TLS certificates, DNS records, RDAP registration age, and HTTP security headers.
          </p>
        </div>

        <form onSubmit={handleInvestigate} className="space-y-3">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.org"
              className="lg:col-span-2 px-4 py-2.5 text-sm font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC] focus:outline-none focus:border-[#20CFFF]"
            />
            <button
              type="submit"
              disabled={busy || !targetUrl.trim()}
              className="px-5 py-2.5 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-sm font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center justify-center gap-2 whitespace-nowrap"
            >
              <FileSearch className="w-4 h-4" />
              <span>{busy ? 'Tracing & Inspecting...' : 'Run Forensic Investigation'}</span>
            </button>
          </div>

          <input
            type="text"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Optional analyst notes to embed in the forensic evidence record..."
            className="w-full px-4 py-2 text-xs rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/20 text-slate-900 dark:text-[#F2F6FC] focus:outline-none focus:border-[#20CFFF]"
          />

          {error && <div className="text-xs text-[#D92D47] dark:text-[#FF4D65]">{error}</div>}
        </form>
      </div>

      {/* Investigation Switcher + Active Report */}
      {!active ? (
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-12 text-center space-y-2">
          <Globe className="w-7 h-7 mx-auto text-slate-400 dark:text-[#8CA1BC]" />
          <div className="text-sm font-medium text-slate-800 dark:text-[#F2F6FC]">
            No forensic investigations recorded
          </div>
          <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
            Enter a public http/https URL above to trace redirects, TLS certificates, DNS/RDAP, and generate PDF/JSON/CSV reports.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {investigations.length > 1 && (
            <div className="flex items-center gap-2 overflow-x-auto pb-1">
              {investigations.slice(0, 6).map((inv) => (
                <button
                  key={inv.id}
                  type="button"
                  onClick={() => setSelectedId(inv.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono whitespace-nowrap shrink-0 border transition-colors ${
                    inv.id === active.id
                      ? 'bg-[#20CFFF]/15 border-[#20CFFF] text-[#0099C7] dark:text-[#20CFFF]'
                      : 'bg-white dark:bg-[#101B2B] border-slate-200 dark:border-[#8CA1BC]/20 text-slate-600 dark:text-[#8CA1BC]'
                  }`}
                >
                  {inv.domain} · {new Date(inv.timestamp).toLocaleTimeString()}
                </button>
              ))}
            </div>
          )}

          {/* Header & Export Toolbar */}
          <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2.5 text-xs">
                  <span className="font-mono text-slate-500 dark:text-[#8CA1BC]">ID: {active.id}</span>
                  <span aria-hidden="true">·</span>
                  <RiskIndicator level={active.scanResult.riskLevel} />
                  <span aria-hidden="true">·</span>
                  <span
                    className={`font-mono font-bold tabular-nums ${
                      getRiskVisualPalette(active.scanResult.riskLevel).textClass
                    }`}
                  >
                    {calculateSafetyScore(active.scanResult.riskScore)}% Safety
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                    Risk {active.scanResult.riskScore}/100 · Confidence {active.scanResult.confidence}%
                  </span>
                </div>
                <div className="font-mono text-sm text-slate-900 dark:text-[#F2F6FC] break-all">
                  {active.normalizedUrl}
                </div>
                <div className="text-xs text-slate-500 dark:text-[#8CA1BC] font-mono">
                  Final Destination: {active.finalDestination} ({active.redirectCount} redirect hop(s))
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => downloadForensicPdf(active)}
                  className="px-3.5 py-2 rounded-lg bg-[#B88B1E] dark:bg-[#D4AF37] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 inline-flex items-center gap-1.5 whitespace-nowrap"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>{t.common.exportPdf}</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    triggerFileDownload(
                      `sentinel-x-forensics-${active.domain}.json`,
                      generateForensicJson(active),
                      'application/json'
                    )
                  }
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF] inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>JSON</span>
                </button>
                <button
                  type="button"
                  onClick={() =>
                    triggerFileDownload(
                      `sentinel-x-forensics-${active.domain}.csv`,
                      generateForensicCsv(active),
                      'text/csv'
                    )
                  }
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF] inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>CSV</span>
                </button>
                <button
                  type="button"
                  onClick={() => onAskAi(active)}
                  className="px-3 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-[#0099C7] dark:text-[#20CFFF] hover:border-[#20CFFF]"
                >
                  Ask Sentinel AI
                </button>
              </div>
            </div>
          </div>

          {/* Redirect Chain Visualization */}
          <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-3">
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Redirect Chain Analysis
            </h3>
            {active.redirectChain.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">No HTTP hops recorded.</p>
            ) : (
              <div className="space-y-2.5">
                {active.redirectChain.map((hop) => (
                  <div
                    key={hop.step}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/12 text-xs"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="font-mono font-semibold text-[#0099C7] dark:text-[#20CFFF] shrink-0">
                        Hop {hop.step}
                      </span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                      <span className="font-mono text-slate-900 dark:text-[#F2F6FC] truncate">
                        {hop.url}
                      </span>
                    </div>
                    <div className="flex items-center gap-3 font-mono tabular-nums shrink-0">
                      <span className="text-slate-600 dark:text-[#8CA1BC]">
                        HTTP {hop.statusCode ?? 'ERR'}
                      </span>
                      {hop.isExternalTransition && (
                        <span className="text-[#C87B12] dark:text-[#FFB547] font-semibold">
                          External Domain Transition
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* TLS + DNS/RDAP + Security Headers */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-3">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
                <Lock className="w-4 h-4 text-[#15996C] dark:text-[#23D69A]" />
                <span>TLS Certificate</span>
              </h3>
              {active.tlsInfo.available ? (
                <dl className="space-y-2 text-xs">
                  <div>
                    <dt className="text-slate-500 dark:text-[#8CA1BC]">Issuer</dt>
                    <dd className="font-mono text-slate-900 dark:text-[#F2F6FC]">{active.tlsInfo.issuer}</dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-[#8CA1BC]">Protocol / Subject</dt>
                    <dd className="font-mono text-slate-900 dark:text-[#F2F6FC]">
                      {active.tlsInfo.protocol} · {active.tlsInfo.subject}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-500 dark:text-[#8CA1BC]">Expiration</dt>
                    <dd className="font-mono tabular-nums text-slate-900 dark:text-[#F2F6FC]">
                      {active.tlsInfo.validTo} ({active.tlsInfo.daysRemaining ?? '?'} days left)
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">{active.tlsInfo.note}</p>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-3">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
                DNS & RDAP Intelligence
              </h3>
              <dl className="space-y-2 text-xs">
                <div>
                  <dt className="text-slate-500 dark:text-[#8CA1BC]">A / AAAA Records</dt>
                  <dd className="font-mono text-slate-900 dark:text-[#F2F6FC] break-all">
                    {[...active.dnsRdap.aRecords, ...active.dnsRdap.aaaaRecords].join(', ') || 'None resolved'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-[#8CA1BC]">Nameservers</dt>
                  <dd className="font-mono text-slate-900 dark:text-[#F2F6FC] break-all">
                    {active.dnsRdap.nsRecords.join(', ') || 'None resolved'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-500 dark:text-[#8CA1BC]">RDAP Registrar & Age</dt>
                  <dd className="font-mono tabular-nums text-slate-900 dark:text-[#F2F6FC]">
                    {active.dnsRdap.rdapRegistrar || 'Unavailable'} ·{' '}
                    {active.dnsRdap.domainAgeDays !== undefined
                      ? `${active.dnsRdap.domainAgeDays} days old`
                      : 'Age unknown'}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-3">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
                Security Headers
              </h3>
              {active.securityHeaders.available ? (
                <div className="space-y-2 text-xs font-mono">
                  {[
                    { name: 'HSTS', val: active.securityHeaders.strictTransportSecurity },
                    { name: 'CSP', val: active.securityHeaders.contentSecurityPolicy },
                    { name: 'X-Frame-Options', val: active.securityHeaders.xFrameOptions },
                    { name: 'X-Content-Type-Options', val: active.securityHeaders.xContentTypeOptions },
                    { name: 'Referrer-Policy', val: active.securityHeaders.referrerPolicy },
                  ].map((h) => (
                    <div key={h.name} className="flex items-center justify-between gap-2">
                      <span className="text-slate-600 dark:text-[#8CA1BC]">{h.name}</span>
                      <span
                        className={
                          h.val
                            ? 'text-[#15996C] dark:text-[#23D69A] truncate max-w-[140px]'
                            : 'text-[#C87B12] dark:text-[#FFB547]'
                        }
                      >
                        {h.val ? 'Present' : 'Missing'}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
                  HTTP headers unavailable for this target.
                </p>
              )}
            </div>
          </div>

          {/* Observed Facts vs Analytical Conclusions */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-2.5">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
                Observed Facts (Direct Measurements)
              </h3>
              <ul className="space-y-2 text-xs text-slate-700 dark:text-[#F2F6FC] list-disc pl-4">
                {active.observedFacts.map((fact, idx) => (
                  <li key={idx}>{fact}</li>
                ))}
              </ul>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-2.5">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
                Analytical Conclusions & Uncertainty
              </h3>
              <ul className="space-y-2 text-xs text-slate-700 dark:text-[#F2F6FC] list-disc pl-4">
                {active.analyticalConclusions.map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
