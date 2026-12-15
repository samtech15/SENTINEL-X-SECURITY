import React, { useState } from 'react';
import { CheckCircle2, Download, FileWarning, ShieldCheck, Upload } from 'lucide-react';
import { buildDownloadAnalysisReport, inspectDownloadItem } from '../downloads/downloadGuard';
import type { TranslationBundle } from '../locales/translations';
import { calculateSafetyScore, getRiskVisualPalette } from '../scanners/safetyScore';
import { apiLookupDownloadHash } from '../services/apiClient';
import type { DownloadInspectionRecord, SentinelSettings } from '../types/security';
import { RiskIndicator } from '../components/RiskIndicator';

interface DownloadGuardViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  downloadHistory: DownloadInspectionRecord[];
  onRecordDownload: (rec: DownloadInspectionRecord) => Promise<void>;
  onUpdateDownload: (rec: DownloadInspectionRecord) => Promise<void>;
}

export const DownloadGuardView: React.FC<DownloadGuardViewProps> = ({
  t,
  settings,
  downloadHistory,
  onRecordDownload,
  onUpdateDownload,
}) => {
  const [filename, setFilename] = useState('');
  const [sourceUrl, setSourceUrl] = useState('https://downloads.example.org/package.zip');
  const [mimeType, setMimeType] = useState('application/octet-stream');
  const [sizeBytes, setSizeBytes] = useState(245760);
  const [busy, setBusy] = useState(false);
  const [vtBusyId, setVtBusyId] = useState<string | null>(null);
  const [vtFeedback, setVtFeedback] = useState<string | null>(null);

  const [dragActive, setDragActive] = useState(false);

  const inspectFileObject = async (file: File) => {
    setBusy(true);
    setVtFeedback(null);
    try {
      // Hash and magic-byte inspect strictly inside the browser — never uploads the file
      const buffer = await file.arrayBuffer();
      const rec = await inspectDownloadItem({
        filename: file.name,
        url: 'local-file-inspection://browser',
        mimeType: file.type || 'application/octet-stream',
        sizeBytes: file.size,
        fileBuffer: buffer,
      });
      await onRecordDownload(rec);
    } finally {
      setBusy(false);
    }
  };

  const handleLocalFilePick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await inspectFileObject(file);
    e.target.value = '';
  };

  const handleDropFile = async (e: React.DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await inspectFileObject(file);
    }
  };

  const handleMetadataInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!filename.trim() || busy) return;
    setBusy(true);
    setVtFeedback(null);
    try {
      const rec = await inspectDownloadItem({
        filename: filename.trim(),
        url: sourceUrl.trim() || 'https://unknown-source.local/file',
        mimeType,
        sizeBytes,
      });
      await onRecordDownload(rec);
      setFilename('');
    } finally {
      setBusy(false);
    }
  };

  const handleVtHashCheck = async (rec: DownloadInspectionRecord) => {
    if (!rec.sha256) return;
    setVtBusyId(rec.id);
    setVtFeedback(null);
    try {
      const res = await apiLookupDownloadHash({
        sha256: rec.sha256,
        consentGranted: settings.externalThreatLookupsConsent,
      });
      const updated: DownloadInspectionRecord = {
        ...rec,
        vtHashChecked: true,
        vtDetectionSummary: res.verdict,
        riskLevel: res.malicious >= 2 ? 'CRITICAL_RISK' : res.malicious >= 1 ? 'HIGH_RISK' : rec.riskLevel,
        status: res.malicious >= 1 ? 'VERIFIED_MALICIOUS' : rec.status,
      };
      await onUpdateDownload(updated);
      setVtFeedback(`Hash lookup result: ${res.verdict}`);
    } catch (err) {
      setVtFeedback(err instanceof Error ? err.message : 'VirusTotal hash lookup failed.');
    } finally {
      setVtBusyId(null);
    }
  };

  const handleExportFileReport = (rec: DownloadInspectionRecord) => {
    const content = buildDownloadAnalysisReport(rec);
    const blob = new Blob([content], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-x-file-report-${rec.filename.replace(/[^a-z0-9._-]+/gi, '_')}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Local File SHA-256 Hasher (Zero Upload) */}
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Local File SHA-256 & Extension Inspector
            </h2>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
              Select a downloaded file to calculate its SHA-256 digest locally in your browser and detect double-extension spoofing. Files are never uploaded.
            </p>
          </div>

          <label
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={handleDropFile}
            className={`flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed p-6 cursor-pointer transition-colors ${
              dragActive
                ? 'border-[#20CFFF] bg-[#20CFFF]/10'
                : 'border-slate-300 dark:border-[#8CA1BC]/30 bg-slate-50 dark:bg-[#080E18] hover:border-[#20CFFF]'
            }`}
          >
            <Upload className="w-6 h-6 text-[#0099C7] dark:text-[#20CFFF]" />
            <span className="text-xs font-semibold text-slate-800 dark:text-[#F2F6FC]">
              {busy ? 'Inspecting binary header & SHA-256...' : 'Drop a file here or click to inspect'}
            </span>
            <span className="text-[11px] text-slate-500 dark:text-[#8CA1BC] text-center">
              Zero uploads · Detects disguised executables (MZ/ELF/Mach-O) & computes local SHA-256
            </span>
            <input type="file" onChange={handleLocalFilePick} className="sr-only" />
          </label>
        </div>

        {/* Download Metadata Simulator / Chrome Downloads Policy Check */}
        <form
          onSubmit={handleMetadataInspect}
          className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4"
        >
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Download Metadata & Filename Classifier
            </h2>
            <p className="text-sm text-slate-600 dark:text-[#8CA1BC]">
              Test risky executable extensions, double extensions (e.g. <span className="font-mono">invoice.pdf.exe</span>), and transport downgrades.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              type="text"
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              placeholder="e.g. invoice.pdf.exe"
              className="px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <input
              type="text"
              value={sourceUrl}
              onChange={(e) => setSourceUrl(e.target.value)}
              placeholder="Download source URL"
              className="px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 text-xs">
              <button
                type="button"
                onClick={() => {
                  setFilename('Statement_2026.pdf.exe');
                  setSourceUrl('http://files-sim.sentinelx.test/Statement_2026.pdf.exe');
                  setMimeType('application/pdf');
                  setSizeBytes(492000);
                }}
                className="text-[#0099C7] dark:text-[#20CFFF] font-mono hover:underline"
              >
                Load safe double-extension test fixture
              </button>
            </div>
            <button
              type="submit"
              disabled={!filename.trim() || busy}
              className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Inspect Download</span>
            </button>
          </div>
        </form>
      </div>

      {vtFeedback && (
        <div className="rounded-lg border border-[#20CFFF]/30 bg-[#20CFFF]/10 px-4 py-3 text-xs text-slate-900 dark:text-[#F2F6FC]">
          {vtFeedback}
        </div>
      )}

      {/* Download History Table */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Download Guard Inspection History
          </h3>
          <span className="text-xs text-slate-500 dark:text-[#8CA1BC]">
            External hash lookup consent: {settings.externalThreatLookupsConsent ? 'Granted' : 'Disabled'}
          </span>
        </div>

        {downloadHistory.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <Download className="w-6 h-6 mx-auto text-slate-400 dark:text-[#8CA1BC]" />
            <div className="text-sm font-medium text-slate-800 dark:text-[#F2F6FC]">
              {t.common.emptyStateTitle}
            </div>
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
              Inspect a local file or download metadata above. Sentinel X does not perform full binary antivirus scanning.
            </p>
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12">
            {downloadHistory.map((rec) => (
              <div key={rec.id} className="p-6 space-y-2.5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-3 min-w-0">
                    {rec.doubleExtensionDetected || rec.riskyExtension || rec.signatureMismatch ? (
                      <FileWarning className="w-4 h-4 text-[#D92D47] dark:text-[#FF4D65] shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-4 h-4 text-[#15996C] dark:text-[#23D69A] shrink-0" />
                    )}
                    <span className="font-mono text-sm font-semibold text-slate-900 dark:text-[#F2F6FC] truncate">
                      {rec.filename}
                    </span>
                    <RiskIndicator level={rec.riskLevel} />
                    {typeof rec.riskScore === 'number' && (
                      <span className="text-xs font-mono tabular-nums text-slate-600 dark:text-[#8CA1BC]">
                        <span className={`font-bold ${getRiskVisualPalette(rec.riskLevel).textClass}`}>
                          {calculateSafetyScore(rec.riskScore)}% Safety
                        </span>{' '}
                        · Risk {rec.riskScore}/100
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-slate-500 dark:text-[#8CA1BC]">
                    <span>{(rec.sizeBytes / 1024).toFixed(1)} KB</span>
                    <span>{new Date(rec.timestamp).toLocaleString()}</span>
                    <button
                      type="button"
                      onClick={() => handleExportFileReport(rec)}
                      className="px-2.5 py-1 rounded border border-slate-300 dark:border-[#8CA1BC]/25 text-[11px] font-sans font-medium text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF]"
                    >
                      {t.common.exportJson}
                    </button>
                  </div>
                </div>

                {rec.detectedSignature && (
                  <div className="text-xs font-mono text-slate-700 dark:text-[#8CA1BC]">
                    Binary Header Signature:{' '}
                    <span className={rec.signatureMismatch ? 'text-[#FF4D65] font-semibold' : 'text-[#23D69A]'}>
                      {rec.detectedSignature}
                    </span>
                  </div>
                )}

                {rec.sha256 && (
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs bg-slate-50 dark:bg-[#080E18] px-3 py-2 rounded-lg border border-slate-200 dark:border-[#8CA1BC]/12">
                    <span className="font-mono text-slate-700 dark:text-[#8CA1BC] break-all">
                      SHA-256: {rec.sha256}
                    </span>
                    <button
                      type="button"
                      disabled={!settings.externalThreatLookupsConsent || vtBusyId === rec.id}
                      onClick={() => handleVtHashCheck(rec)}
                      className="px-3 py-1 rounded border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-medium text-[#0099C7] dark:text-[#20CFFF] disabled:opacity-45 whitespace-nowrap shrink-0"
                    >
                      {vtBusyId === rec.id
                        ? 'Checking VirusTotal...'
                        : settings.externalThreatLookupsConsent
                          ? 'Check SHA-256 on VirusTotal'
                          : 'Consent Required for VT Lookup'}
                    </button>
                  </div>
                )}

                {rec.indicators.length > 0 && (
                  <ul className="text-xs text-slate-700 dark:text-[#FFB547] list-disc pl-4 space-y-1">
                    {rec.indicators.map((ind, i) => (
                      <li key={i}>{ind}</li>
                    ))}
                  </ul>
                )}

                {rec.vtDetectionSummary && (
                  <div className="text-xs font-mono text-[#0099C7] dark:text-[#20CFFF]">
                    VirusTotal Hash Verdict: {rec.vtDetectionSummary}
                  </div>
                )}

                <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC]">
                  {rec.recommendedAction} · {rec.limitationNotice}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
