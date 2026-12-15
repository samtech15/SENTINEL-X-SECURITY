import React, { useState } from 'react';
import { Bot, Check, Copy, Send, ShieldAlert, Trash2 } from 'lucide-react';
import type { TranslationBundle } from '../locales/translations';
import { apiAnalyzeWithAi } from '../services/apiClient';
import type {
  AiAnalystMode,
  AiChatMessage,
  ForensicInvestigation,
  SecurityScanResult,
  SentinelSettings,
} from '../types/security';

interface SentinelAiViewProps {
  t: TranslationBundle;
  settings: SentinelSettings;
  scanHistory: SecurityScanResult[];
  investigations: ForensicInvestigation[];
  messages: AiChatMessage[];
  initialContextId?: string;
  onAddMessage: (msg: AiChatMessage) => Promise<void>;
  onClearMessages: () => Promise<void>;
  onGrantAiConsent: () => void;
}

export const SentinelAiView: React.FC<SentinelAiViewProps> = ({
  t,
  settings,
  scanHistory,
  investigations,
  messages,
  initialContextId,
  onAddMessage,
  onClearMessages,
  onGrantAiConsent,
}) => {
  const [prompt, setPrompt] = useState('');
  const [analystMode, setAnalystMode] = useState<AiAnalystMode>('beginner');
  const [selectedContextKey, setSelectedContextKey] = useState(
    initialContextId || (scanHistory[0] ? `scan:${scanHistory[0].id}` : 'none')
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const selectedContextObject = (() => {
    if (selectedContextKey.startsWith('scan:')) {
      const id = selectedContextKey.slice(5);
      return scanHistory.find((s) => s.id === id) ?? null;
    }
    if (selectedContextKey.startsWith('inv:')) {
      const id = selectedContextKey.slice(4);
      return investigations.find((i) => i.id === id) ?? null;
    }
    return null;
  })();

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!prompt.trim() || loading) return;
    setError(null);

    const userMsg: AiChatMessage = {
      id: `ai-u-${Date.now()}`,
      role: 'user',
      content: prompt.trim(),
      mode: analystMode,
      contextRef: selectedContextKey !== 'none' ? selectedContextKey : undefined,
      timestamp: new Date().toISOString(),
    };
    await onAddMessage(userMsg);
    setPrompt('');
    setLoading(true);

    try {
      const structured = await apiAnalyzeWithAi({
        question: userMsg.content,
        language: settings.language,
        mode: analystMode,
        consentGranted: settings.aiConsentGranted && settings.aiAnalysisEnabled,
        scanContext: selectedContextObject,
      });

      const assistantMsg: AiChatMessage = {
        id: `ai-a-${Date.now()}`,
        role: 'assistant',
        content: structured.executiveSummary,
        mode: structured.mode ?? analystMode,
        structured,
        contextRef: userMsg.contextRef,
        timestamp: new Date().toISOString(),
      };
      await onAddMessage(assistantMsg);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sentinel AI request failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleCopyReport = async (msg: AiChatMessage) => {
    const text = msg.structured
      ? [
          `SENTINEL X AI SECURITY BRIEF`,
          `Executive Summary: ${msg.structured.executiveSummary}`,
          `Risk Classification: ${msg.structured.riskClassification}`,
          `Confidence Assessment: ${msg.structured.confidenceAssessment}`,
          `Detected Indicators:\n- ${msg.structured.detectedIndicators.join('\n- ')}`,
          `Evidence:\n- ${msg.structured.evidence.join('\n- ')}`,
          `Possible Impact: ${msg.structured.possibleImpact}`,
          `Recommended Defensive Actions:\n- ${msg.structured.recommendedDefensiveActions.join('\n- ')}`,
          `Uncertainty Notice: ${msg.structured.uncertaintyNotice}`,
        ].join('\n\n')
      : msg.content;
    await navigator.clipboard.writeText(text);
    setCopiedId(msg.id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-4 gap-6 items-start">
      {/* Investigation Context Panel */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
            Evidence Context
          </h3>
          <Bot className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
        </div>

        <div className="space-y-2">
          <label className="block text-xs text-slate-500 dark:text-[#8CA1BC]">
            Attach verified scan or forensic record
          </label>
          <select
            value={selectedContextKey}
            onChange={(e) => setSelectedContextKey(e.target.value)}
            className="w-full px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
          >
            <option value="none">No scan context (General Q&A)</option>
            {scanHistory.slice(0, 8).map((s) => (
              <option key={s.id} value={`scan:${s.id}`}>
                Scan: {s.domain} ({s.riskLevel})
              </option>
            ))}
            {investigations.slice(0, 8).map((inv) => (
              <option key={inv.id} value={`inv:${inv.id}`}>
                Forensics: {inv.domain} ({inv.redirectCount} hops)
              </option>
            ))}
          </select>
        </div>

        <div className="space-y-2">
          <label className="block text-xs text-slate-500 dark:text-[#8CA1BC]">
            Explanation Mode
          </label>
          <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-slate-100 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/20 text-xs">
            <button
              type="button"
              onClick={() => setAnalystMode('beginner')}
              className={`py-1.5 rounded-md font-semibold transition-colors ${
                analystMode === 'beginner'
                  ? 'bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18]'
                  : 'text-slate-600 dark:text-[#8CA1BC]'
              }`}
            >
              Beginner
            </button>
            <button
              type="button"
              onClick={() => setAnalystMode('expert')}
              className={`py-1.5 rounded-md font-semibold transition-colors ${
                analystMode === 'expert'
                  ? 'bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18]'
                  : 'text-slate-600 dark:text-[#8CA1BC]'
              }`}
            >
              Expert
            </button>
          </div>
          <p className="text-[11px] text-slate-500 dark:text-[#8CA1BC]">
            {analystMode === 'beginner'
              ? 'Plain-language warnings and clear step-by-step safety advice.'
              : 'Technical IOC correlation, redirect/header forensics, and remediation detail.'}
          </p>
        </div>

        <div className="pt-3 border-t border-slate-200 dark:border-[#8CA1BC]/12 space-y-2 text-xs text-slate-600 dark:text-[#8CA1BC]">
          <div className="font-semibold text-slate-800 dark:text-[#F2F6FC]">
            Prompt-Injection Safeguards
          </div>
          <p>
            Inspected URLs and webpage titles are isolated inside untrusted data tags. Sentinel AI never executes instructions embedded in target websites, never guarantees clean verdicts, and never overrides scanner evidence.
          </p>
        </div>

        {!settings.aiConsentGranted && (
          <div className="p-3.5 rounded-lg bg-[#FFB547]/10 border border-[#FFB547]/30 space-y-2 text-xs">
            <div className="font-semibold text-[#C87B12] dark:text-[#FFB547]">
              {t.common.consentRequired}
            </div>
            <p className="text-slate-700 dark:text-[#F2F6FC]">
              Grant explicit consent before sending selected scan telemetry to the server-side AI analyst.
            </p>
            <button
              type="button"
              onClick={onGrantAiConsent}
              className="w-full py-1.5 px-3 rounded-lg bg-[#B88B1E] dark:bg-[#D4AF37] text-white dark:text-[#080E18] font-semibold"
            >
              {t.common.grantConsent}
            </button>
          </div>
        )}
      </div>

      {/* Chat Workspace */}
      <div className="xl:col-span-3 rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] flex flex-col min-h-[540px]">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 dark:border-[#8CA1BC]/15">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC]">
              Sentinel AI Security Analyst · {analystMode === 'expert' ? 'Expert Mode' : 'Beginner Mode'}
            </h2>
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC]">
              Explains detected threats, phishing signals, redirect chains, and defensive actions in {settings.language.toUpperCase()}.
            </p>
          </div>
          {messages.length > 0 && (
            <button
              type="button"
              onClick={onClearMessages}
              className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs text-slate-600 dark:text-[#8CA1BC] hover:text-[#D92D47] dark:hover:text-[#FF4D65] inline-flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>
          )}
        </div>

        <div className="flex-1 p-6 space-y-4 overflow-y-auto max-h-[520px]">
          {messages.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-12 space-y-3">
              <ShieldAlert className="w-7 h-7 text-[#0099C7] dark:text-[#20CFFF]" />
              <div className="text-sm font-medium text-slate-800 dark:text-[#F2F6FC]">
                Ask Sentinel AI to interpret scan evidence or explain security indicators
              </div>
              <div className="flex flex-wrap justify-center gap-2 max-w-xl">
                {[
                  'Explain the detected indicators and recommended defensive actions for the attached scan.',
                  'How do Punycode IDN homograph attacks deceive users?',
                  'Summarize the redirect chain risks and missing security headers.',
                ].map((sample) => (
                  <button
                    key={sample}
                    type="button"
                    onClick={() => setPrompt(sample)}
                    className="px-3 py-1.5 rounded-lg border border-slate-200 dark:border-[#8CA1BC]/20 bg-slate-50 dark:bg-[#080E18] text-xs text-slate-700 dark:text-[#8CA1BC] hover:border-[#20CFFF] text-left"
                  >
                    {sample}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                <div
                  className={`max-w-3xl rounded-xl px-4 py-3 text-xs space-y-3 border ${
                    msg.role === 'user'
                      ? 'bg-[#0099C7]/10 dark:bg-[#20CFFF]/12 border-[#20CFFF]/30 text-slate-900 dark:text-[#F2F6FC]'
                      : 'bg-slate-50 dark:bg-[#080E18] border-slate-200 dark:border-[#8CA1BC]/20 text-slate-800 dark:text-[#F2F6FC]'
                  }`}
                >
                  {msg.role === 'user' ? (
                    <p className="leading-relaxed">{msg.content}</p>
                  ) : msg.structured ? (
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-4 border-b border-slate-200 dark:border-[#8CA1BC]/15 pb-2">
                        <div className="flex items-center gap-2">
                          <span className="font-display text-sm font-semibold text-[#0099C7] dark:text-[#20CFFF]">
                            Structured Security Brief
                          </span>
                          <span className="font-mono text-[10px] uppercase text-slate-500 dark:text-[#8CA1BC]">
                            ({(msg.structured.mode ?? msg.mode ?? 'beginner')})
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => handleCopyReport(msg)}
                          className="inline-flex items-center gap-1 text-[11px] text-slate-500 dark:text-[#8CA1BC] hover:text-[#20CFFF]"
                        >
                          {copiedId === msg.id ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                          <span>{copiedId === msg.id ? 'Copied' : 'Copy Report'}</span>
                        </button>
                      </div>

                      <div>
                        <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">Executive Summary</div>
                        <p className="text-slate-600 dark:text-[#8CA1BC] mt-0.5 leading-relaxed">
                          {msg.structured.executiveSummary}
                        </p>
                      </div>

                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                          <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">Risk & Confidence</div>
                          <p className="text-slate-600 dark:text-[#8CA1BC] mt-0.5">
                            {msg.structured.riskClassification} · {msg.structured.confidenceAssessment}
                          </p>
                        </div>
                        <div>
                          <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">Possible Impact</div>
                          <p className="text-slate-600 dark:text-[#8CA1BC] mt-0.5">{msg.structured.possibleImpact}</p>
                        </div>
                      </div>

                      {msg.structured.detectedIndicators.length > 0 && (
                        <div>
                          <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">Detected Indicators</div>
                          <ul className="list-disc pl-4 text-slate-600 dark:text-[#8CA1BC] mt-0.5 space-y-0.5">
                            {msg.structured.detectedIndicators.map((ind, i) => (
                              <li key={i}>{ind}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {msg.structured.recommendedDefensiveActions.length > 0 && (
                        <div>
                          <div className="font-semibold text-[#15996C] dark:text-[#23D69A]">
                            Recommended Defensive Actions
                          </div>
                          <ul className="list-disc pl-4 text-slate-700 dark:text-[#F2F6FC] mt-0.5 space-y-0.5">
                            {msg.structured.recommendedDefensiveActions.map((act, i) => (
                              <li key={i}>{act}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC] pt-1 border-t border-slate-200 dark:border-[#8CA1BC]/12">
                        {msg.structured.uncertaintyNotice}
                      </div>
                    </div>
                  ) : (
                    <p>{msg.content}</p>
                  )}
                </div>
                <span className="text-[10px] font-mono text-slate-400 dark:text-[#8CA1BC]/70 mt-1">
                  {new Date(msg.timestamp).toLocaleTimeString()}
                </span>
              </div>
            ))
          )}
          {loading && (
            <div className="text-xs font-mono text-[#0099C7] dark:text-[#20CFFF]">
              Sentinel AI is analyzing verified evidence...
            </div>
          )}
        </div>

        {error && (
          <div className="mx-6 mb-3 px-4 py-2.5 rounded-lg bg-[#FF4D65]/10 border border-[#FF4D65]/30 text-xs text-[#D92D47] dark:text-[#FF4D65]">
            {error}
          </div>
        )}

        <form onSubmit={handleSend} className="p-4 border-t border-slate-200 dark:border-[#8CA1BC]/15 flex gap-3">
          <input
            type="text"
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder={
              settings.aiConsentGranted
                ? 'Ask Sentinel AI about the attached scan, phishing signals, or remediation...'
                : 'Enable AI consent in the left panel to query Sentinel AI...'
            }
            disabled={!settings.aiConsentGranted || !settings.aiAnalysisEnabled || loading}
            className="flex-1 min-w-0 px-4 py-2.5 text-xs rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC] focus:outline-none focus:border-[#20CFFF] disabled:opacity-50"
          />
          <button
            type="submit"
            disabled={!settings.aiConsentGranted || !settings.aiAnalysisEnabled || !prompt.trim() || loading}
            className="px-4 py-2.5 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 disabled:opacity-50 inline-flex items-center gap-1.5 whitespace-nowrap"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Analyze</span>
          </button>
        </form>
      </div>
    </div>
  );
};
