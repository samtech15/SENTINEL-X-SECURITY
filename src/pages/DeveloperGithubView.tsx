import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  ExternalLink,
  GitBranch,
  GitFork,
  Lock,
  RefreshCw,
  ShieldCheck,
  Star,
  Terminal,
} from 'lucide-react';
import { GitHubIcon } from '../components/GitHubIcon';
import { SentinelLogo } from '../components/SentinelLogo';
import type { TranslationBundle } from '../locales/translations';
import type { AppLanguage, AppTheme } from '../types/security';

interface DeveloperGithubViewProps {
  t: TranslationBundle;
  language: AppLanguage;
  theme: AppTheme;
}

interface GithubRepoInfo {
  full_name: string;
  html_url: string;
  description: string | null;
  stargazers_count: number;
  forks_count: number;
  open_issues_count: number;
  default_branch: string;
  language: string | null;
  license?: { spdx_id?: string; name?: string } | null;
  pushed_at: string;
}

interface GithubCommitSummary {
  sha: string;
  html_url: string;
  commit: {
    message: string;
    author: { name: string; date: string };
  };
}

const GITHUB_REPO_STORAGE_KEY = 'sentinelx_github_repo_slug';
const DEFAULT_REPO_SLUG = 'SamAbdennourTECH/sentinel-x-security';

export const DeveloperGithubView: React.FC<DeveloperGithubViewProps> = ({
  t,
  language,
  theme,
}) => {
  const isAr = language === 'ar';
  const [repoSlug, setRepoSlug] = useState<string>(() => {
    try {
      return localStorage.getItem(GITHUB_REPO_STORAGE_KEY) || DEFAULT_REPO_SLUG;
    } catch {
      return DEFAULT_REPO_SLUG;
    }
  });
  const [inputSlug, setInputSlug] = useState(repoSlug);
  const [loading, setLoading] = useState(false);
  const [repoInfo, setRepoInfo] = useState<GithubRepoInfo | null>(null);
  const [commits, setCommits] = useState<GithubCommitSummary[]>([]);
  const [repoError, setRepoError] = useState<string | null>(null);

  const cleanOwner = repoSlug.split('/')[0] || 'SamAbdennourTECH';
  const profileUrl = `https://github.com/${cleanOwner}`;
  const repoUrl = `https://github.com/${repoSlug}`;

  const fetchLiveGithub = async (slugToFetch: string) => {
    const clean = slugToFetch.trim().replace(/^https?:\/\/github\.com\//i, '').replace(/\/+$/, '');
    if (!clean.includes('/')) {
      setRepoError(
        isAr
          ? 'صيغة المستودع يجب أن تكون بالشكل: owner/repo'
          : 'Repository path must use owner/repo format.'
      );
      return;
    }

    setRepoSlug(clean);
    setInputSlug(clean);
    try {
      localStorage.setItem(GITHUB_REPO_STORAGE_KEY, clean);
    } catch {
      // Ignore storage failures
    }

    setLoading(true);
    setRepoError(null);
    setRepoInfo(null);
    setCommits([]);

    try {
      const repoResp = await fetch(`https://api.github.com/repos/${clean}`, {
        headers: { Accept: 'application/vnd.github+json' },
      });

      if (repoResp.status === 404) {
        setRepoError(
          isAr
            ? `المستودع ${clean} غير منشور للعامة على GitHub بعد (404). يمكنك إنشاؤه مباشرة وربطه هنا في أي وقت.`
            : `Repository "${clean}" is not publicly visible on GitHub yet (404). You can publish it directly on GitHub and sync anytime.`
        );
        return;
      }

      if (!repoResp.ok) {
        setRepoError(`GitHub API returned HTTP ${repoResp.status}.`);
        return;
      }

      const repoJson = (await repoResp.json()) as GithubRepoInfo;
      setRepoInfo(repoJson);

      const commitsResp = await fetch(`https://api.github.com/repos/${clean}/commits?per_page=5`, {
        headers: { Accept: 'application/vnd.github+json' },
      });
      if (commitsResp.ok) {
        const commitsJson = (await commitsResp.json()) as GithubCommitSummary[];
        setCommits(Array.isArray(commitsJson) ? commitsJson : []);
      }
    } catch (err) {
      setRepoError(
        err instanceof Error ? err.message : 'Unable to reach GitHub public API.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchLiveGithub(repoSlug);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const architectureLayers = [
    {
      module: isAr ? 'محرك تحليل الروابط والنطاقات' : 'URL Intelligence Engine',
      details: isAr
        ? 'فحص IDN/Punycode، النصوص المختلطة، النطاقات المنتحلة، عناوين IP، وتطبيع الروابط.'
        : 'URL normalization, IDN/Punycode inspection, mixed-script homograph & lookalike detection.',
    },
    {
      module: isAr ? 'المختبر الجنائي الرقمي' : 'SSRF-Hardened Forensics Lab',
      details: isAr
        ? 'تتبع التحويلات بأمان، فحص شهادات TLS X.509، سجلات DNS/RDAP وترويسات الأمان.'
        : 'SSRF-blocked redirect tracing, X.509 TLS inspection, DNS/RDAP lookups & security headers.',
    },
    {
      module: isAr ? 'حماية التنزيلات (Download Guard)' : 'Local SHA-256 Download Guard',
      details: isAr
        ? 'حساب بصمة SHA-256 محلياً دون رفع ملفات المستخدم وكشف الامتدادات المزدوجة والخطرة.'
        : 'Browser-local Web Crypto SHA-256 hashing (no auto-uploads) & double-extension detection.',
    },
    {
      module: isAr ? 'درع الخصوصية الشبكي' : 'MV3 Network Privacy Shield',
      details: isAr
        ? 'حجب فعلي للمتتبعات على مستوى الشبكة عبر declarativeNetRequest مع استثناءات المواقع.'
        : 'Real browser-level tracker blocking via declarativeNetRequest & per-site trust exceptions.',
    },
    {
      module: isAr ? 'مصادر التهديدات المجانية الحية' : 'Zero-Key Public Threat Feeds',
      details: isAr
        ? 'OpenPhish و PhishStats و Phishing.Database و PhishTank العام و URLhaus و Feodo Tracker.'
        : 'OpenPhish, PhishStats REST, Phishing.Database, PhishTank public CSV, URLhaus & Feodo Tracker.',
    },
    {
      module: isAr ? 'المساعد الأمني Sentinel AI' : 'Prompt-Hardened Sentinel AI',
      details: isAr
        ? 'تحليل دفاعي عبر الخادم فقط محصن بوسوم عزل البيانات غير الموثوقة وبموافقة صريحة.'
        : 'Server-side Gemini analyst isolated with untrusted-evidence delimiters & explicit user consent.',
    },
  ];

  const mv3Permissions = [
    { perm: 'declarativeNetRequest', purpose: isAr ? 'حجب نطاقات التتبع على مستوى الشبكة وفق قواعد Disconnect.' : 'Blocks known Disconnect-listed tracker requests natively at browser network layer.' },
    { perm: 'tabs & activeTab', purpose: isAr ? 'قراءة رابط التبويب النشط لتحديث شارة الخطر ونافذة الإضافة.' : 'Reads active tab URL to inspect risks and update the extension risk badge.' },
    { perm: 'downloads', purpose: isAr ? 'مراقبة التحميلات لكشف الملفات التنفيذية والامتدادات المزدوجة.' : 'Monitors download creation & completion for executable and double-extension checks.' },
    { perm: 'storage', purpose: isAr ? 'حفظ الإعدادات محلياً ومزامنة النتائج مع IndexedDB.' : 'Persists local settings and syncs real scan/privacy telemetry with IndexedDB.' },
    { perm: 'contextMenus & notifications', purpose: isAr ? 'فحص الروابط من قائمة الزر الأيمن وإرسال تنبيهات التهديد الحرجة.' : 'Adds right-click link/page inspection and high-risk security desktop notifications.' },
    { perm: 'cookies (optional)', purpose: isAr ? 'إذن اختياري لحساب ملفات تعريف الارتباط للطرف الثالث عند طلبه.' : 'Optional permission used only to count third-party cookies when granted.' },
  ];

  return (
    <div className="space-y-6">
      {/* Creator & Project Hero Card */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/18 bg-white dark:bg-[#101B2B] p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="flex items-start gap-4">
            <div className="p-3 rounded-2xl bg-[#080E18] border border-[#20CFFF]/25 shrink-0">
              <SentinelLogo variant={theme === 'light' ? 'dark' : 'dark'} size={52} />
            </div>
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2.5">
                <h2 className="font-display text-xl font-bold text-slate-900 dark:text-[#F2F6FC]">
                  {t.developer}
                </h2>
                <span className="font-mono text-[11px] font-semibold text-[#0099C7] dark:text-[#20CFFF]">
                  Creator & Security Architect
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-[#8CA1BC] max-w-2xl leading-relaxed">
                {isAr
                  ? 'المطور والمؤسس لمشروع SENTINEL X SECURITY — منصة استخبارات تهديدات وإضافة متصفح Chromium Manifest V3 مصممة للخصوصية الصفرية والدقة الواقعية بدون بيانات وهمية.'
                  : 'Creator and lead architect of SENTINEL X SECURITY — an enterprise-grade Chromium Manifest V3 extension and SOC threat intelligence platform built on zero-fabrication principles and local-first privacy.'}
              </p>
              <div className="flex flex-wrap items-center gap-4 pt-1 text-[11px] font-mono text-slate-500 dark:text-[#8CA1BC]">
                <span>Version 1.1.0 (MV3)</span>
                <span aria-hidden="true">·</span>
                <span>TypeScript + React + Express</span>
                <span aria-hidden="true">·</span>
                <span>{t.tagline}</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <a
              href={profileUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="px-4 py-2 rounded-lg border border-slate-300 dark:border-[#8CA1BC]/25 text-xs font-semibold text-slate-800 dark:text-[#F2F6FC] hover:border-[#20CFFF] inline-flex items-center gap-2 whitespace-nowrap"
            >
              <GitHubIcon className="w-4 h-4 text-slate-900 dark:text-[#20CFFF]" />
              <span>{isAr ? 'حساب المطور على GitHub' : 'GitHub Profile'}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
            <a
              href={repoUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="px-4 py-2 rounded-lg bg-[#0099C7] dark:bg-[#20CFFF] text-white dark:text-[#080E18] text-xs font-semibold hover:opacity-90 inline-flex items-center gap-2 whitespace-nowrap"
            >
              <GitHubIcon className="w-4 h-4" />
              <span>{isAr ? 'دخول المشروع على GitHub' : 'Open Project on GitHub'}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        </div>
      </div>

      {/* Live GitHub Repository Connector & Telemetry */}
      <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
              <GitBranch className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
              <span>{isAr ? 'ربط مستودع GitHub المباشر' : 'Live GitHub Repository Integration'}</span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-[#8CA1BC] mt-0.5">
              {isAr
                ? 'يتصل مباشرة بواجهة GitHub الرسمية لقراءة بيانات المستودع وآخر التعديلات دون أي أرقام مصطنعة.'
                : 'Queries the official GitHub REST API directly for live repository telemetry and recent commits.'}
            </p>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void fetchLiveGithub(inputSlug);
            }}
            className="flex flex-wrap sm:flex-nowrap gap-2"
          >
            <input
              type="text"
              value={inputSlug}
              onChange={(e) => setInputSlug(e.target.value)}
              placeholder="SamAbdennourTECH/sentinel-x-security"
              dir="ltr"
              className="w-full sm:w-72 px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-300 dark:border-[#8CA1BC]/25 text-slate-900 dark:text-[#F2F6FC]"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-slate-900 dark:bg-[#15243A] border border-slate-700 dark:border-[#8CA1BC]/25 text-white text-xs font-semibold hover:border-[#20CFFF] disabled:opacity-50 inline-flex items-center gap-1.5 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{isAr ? 'مزامنة من GitHub' : 'Sync GitHub'}</span>
            </button>
          </form>
        </div>

        {repoError && (
          <div className="rounded-lg border border-[#FFB547]/30 bg-[#FFB547]/10 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
            <span className="text-slate-700 dark:text-[#F2F6FC]">{repoError}</span>
            <a
              href={`https://github.com/new?name=${encodeURIComponent(repoSlug.split('/')[1] || 'sentinel-x-security')}`}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 rounded border border-[#FFB547]/40 text-[#C87B12] dark:text-[#FFB547] font-semibold inline-flex items-center gap-1.5 whitespace-nowrap self-start sm:self-center"
            >
              <span>{isAr ? 'إنشاء المستودع على GitHub' : 'Create Repository on GitHub'}</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </a>
          </div>
        )}

        {repoInfo && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/15">
                <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC] inline-flex items-center gap-1.5">
                  <Star className="w-3.5 h-3.5 text-[#D4AF37]" />
                  <span>Stars</span>
                </div>
                <div className="font-mono text-xl font-bold text-slate-900 dark:text-[#F2F6FC] mt-1 tabular-nums">
                  {repoInfo.stargazers_count.toLocaleString()}
                </div>
              </div>
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/15">
                <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC] inline-flex items-center gap-1.5">
                  <GitFork className="w-3.5 h-3.5 text-[#20CFFF]" />
                  <span>Forks</span>
                </div>
                <div className="font-mono text-xl font-bold text-slate-900 dark:text-[#F2F6FC] mt-1 tabular-nums">
                  {repoInfo.forks_count.toLocaleString()}
                </div>
              </div>
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/15">
                <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC] inline-flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-[#23D69A]" />
                  <span>Primary Stack</span>
                </div>
                <div className="font-mono text-lg font-bold text-slate-900 dark:text-[#F2F6FC] mt-1">
                  {repoInfo.language || 'TypeScript'}
                </div>
              </div>
              <div className="p-4 rounded-lg bg-slate-50 dark:bg-[#080E18] border border-slate-200 dark:border-[#8CA1BC]/15">
                <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC] inline-flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-[#8CA1BC]" />
                  <span>License / Branch</span>
                </div>
                <div className="font-mono text-sm font-semibold text-slate-900 dark:text-[#F2F6FC] mt-2">
                  {repoInfo.license?.spdx_id || 'Proprietary'} · {repoInfo.default_branch}
                </div>
              </div>
            </div>

            {commits.length > 0 && (
              <div className="rounded-lg border border-slate-200 dark:border-[#8CA1BC]/15 bg-slate-50 dark:bg-[#080E18] p-4 space-y-2 text-xs">
                <div className="font-semibold text-slate-900 dark:text-[#F2F6FC]">
                  {isAr ? 'أحدث التعديلات (Commits)' : 'Recent Repository Commits'}
                </div>
                <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12">
                  {commits.map((c) => (
                    <div key={c.sha} className="py-2 flex items-center justify-between gap-4">
                      <div className="min-w-0">
                        <div className="font-medium text-slate-800 dark:text-[#F2F6FC] truncate">
                          {c.commit.message.split('\n')[0]}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-[#8CA1BC]">
                          {c.commit.author.name} · {new Date(c.commit.author.date).toLocaleDateString()}
                        </div>
                      </div>
                      <a
                        href={c.html_url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-mono text-[11px] text-[#0099C7] dark:text-[#20CFFF] hover:underline shrink-0"
                        dir="ltr"
                      >
                        {c.sha.slice(0, 7)}
                      </a>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Engineering Architecture & MV3 Permission Transparency */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#15996C] dark:text-[#23D69A]" />
            <span>{isAr ? 'البنية الأمنية والتقنية للمشروع' : 'Core Security Architecture'}</span>
          </h3>
          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs">
            {architectureLayers.map((layer) => (
              <div key={layer.module} className="py-3 space-y-1">
                <div className="font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-1.5">
                  <CheckCircle2 className="w-3.5 h-3.5 text-[#15996C] dark:text-[#23D69A] shrink-0" />
                  <span>{layer.module}</span>
                </div>
                <p className="text-slate-600 dark:text-[#8CA1BC]">{layer.details}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-[#8CA1BC]/16 bg-white dark:bg-[#101B2B] p-6 space-y-4">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-[#F2F6FC] inline-flex items-center gap-2">
            <Lock className="w-4 h-4 text-[#0099C7] dark:text-[#20CFFF]" />
            <span>{isAr ? 'شفافية أذونات Manifest V3' : 'Chromium Manifest V3 Permissions'}</span>
          </h3>
          <div className="divide-y divide-slate-200 dark:divide-[#8CA1BC]/12 text-xs">
            {mv3Permissions.map((item) => (
              <div key={item.perm} className="py-3 space-y-1">
                <div className="font-mono font-semibold text-[#0099C7] dark:text-[#20CFFF]" dir="ltr">
                  {item.perm}
                </div>
                <p className="text-slate-600 dark:text-[#8CA1BC]">{item.purpose}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
