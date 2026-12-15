import type {
  AppLanguage,
  BrowserPermissionsSummary,
  PrivacySiteReport,
  RiskLevel,
  SecurityScanResult,
  WebsiteSignals,
  WebsiteStorageIndicators,
} from '../types/security';

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au',
  'org.au', 'co.jp', 'co.kr', 'com.br', 'com.fr', 'co.in',
]);

function getRegistrableDomain(hostname: string): string {
  const labels = hostname.toLowerCase().split('.').filter(Boolean);
  if (labels.length <= 2) return hostname.toLowerCase();
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (labels.length >= 3 && MULTI_PART_TLDS.has(lastTwo)) {
    return `${labels[labels.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

const BRAND_TITLE_HINTS: Array<{ brand: string; officialDomains: string[] }> = [
  { brand: 'paypal', officialDomains: ['paypal.com'] },
  { brand: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com'] },
  { brand: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'google', officialDomains: ['google.com', 'accounts.google.com', 'youtube.com'] },
  { brand: 'amazon', officialDomains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr'] },
  { brand: 'facebook', officialDomains: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', officialDomains: ['instagram.com'] },
  { brand: 'binance', officialDomains: ['binance.com'] },
  { brand: 'coinbase', officialDomains: ['coinbase.com'] },
  { brand: 'stripe', officialDomains: ['stripe.com'] },
  { brand: 'chase', officialDomains: ['chase.com'] },
  { brand: 'bank of america', officialDomains: ['bankofamerica.com'] },
  { brand: 'wells fargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'netflix', officialDomains: ['netflix.com'] },
  { brand: 'dhl', officialDomains: ['dhl.com'] },
];

let cachedPermissionsSummary: BrowserPermissionsSummary = {
  camera: 'unknown',
  microphone: 'unknown',
  geolocation: 'unknown',
  notifications: 'unknown',
};

function refreshBrowserPermissionsCache(): void {
  if (typeof navigator === 'undefined' || !navigator.permissions?.query) return;
  const targets: Array<{
    key: keyof BrowserPermissionsSummary;
    name: PermissionName;
  }> = [
    { key: 'camera', name: 'camera' as PermissionName },
    { key: 'microphone', name: 'microphone' as PermissionName },
    { key: 'geolocation', name: 'geolocation' },
    { key: 'notifications', name: 'notifications' },
  ];

  for (const t of targets) {
    try {
      navigator.permissions
        .query({ name: t.name })
        .then((status) => {
          cachedPermissionsSummary = {
            ...cachedPermissionsSummary,
            [t.key]: status.state,
          };
        })
        .catch(() => {
          // Permission name unsupported on this browser origin
        });
    } catch {
      // Ignore query failures
    }
  }
}

refreshBrowserPermissionsCache();

function collectStorageIndicatorsCounts(): WebsiteStorageIndicators {
  let documentCookiesCount = 0;
  let localStorageKeys = 0;
  let sessionStorageKeys = 0;
  try {
    documentCookiesCount = document.cookie
      ? document.cookie
          .split(';')
          .map((c) => c.trim())
          .filter(Boolean).length
      : 0;
  } catch {
    documentCookiesCount = 0;
  }
  try {
    localStorageKeys = window.localStorage.length;
  } catch {
    localStorageKeys = 0;
  }
  try {
    sessionStorageKeys = window.sessionStorage.length;
  } catch {
    sessionStorageKeys = 0;
  }
  return {
    documentCookiesCount,
    localStorageKeys,
    sessionStorageKeys,
  };
}

function collectPassivePageSignals(): { signals: WebsiteSignals; thirdPartyHosts: string[] } {
  const pageUrl = window.location.href;
  const isHttps = window.location.protocol === 'https:';
  const pageHost = window.location.hostname.toLowerCase();
  const pageDomain = getRegistrableDomain(pageHost);

  const mixedContentItems: string[] = [];
  const thirdPartyScripts = new Set<string>();
  const thirdPartyHosts: string[] = [];
  const suspiciousIframes: Array<{ src: string; reason: string }> = [];
  const insecureForms: Array<{ action: string; method: string; hasPasswordInput: boolean }> = [];
  const riskyExternalLinks: Array<{ href: string; reason: string }> = [];

  const recordThirdParty = (rawUrl: string, isScript = false) => {
    if (!rawUrl || rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) return;
    if (isHttps && rawUrl.toLowerCase().startsWith('http://')) {
      mixedContentItems.push(rawUrl);
    }
    try {
      const resolved = new URL(rawUrl, pageUrl);
      if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return;
      const d = getRegistrableDomain(resolved.hostname);
      if (d && d !== pageDomain) {
        thirdPartyHosts.push(resolved.hostname.toLowerCase());
        if (isScript) thirdPartyScripts.add(resolved.hostname.toLowerCase());
      }
    } catch {
      // Ignore malformed URIs
    }
  };

  document.querySelectorAll('script[src]').forEach((el) => {
    recordThirdParty(el.getAttribute('src') || '', true);
  });

  document.querySelectorAll('img[src], link[rel="stylesheet"][href]').forEach((el) => {
    const attr = el.tagName === 'LINK' ? el.getAttribute('href') : el.getAttribute('src');
    if (attr) recordThirdParty(attr, false);
  });

  try {
    const perfEntries = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
    for (const entry of perfEntries.slice(0, 250)) {
      const isScriptLike =
        entry.initiatorType === 'script' ||
        entry.initiatorType === 'fetch' ||
        entry.initiatorType === 'xmlhttprequest' ||
        entry.initiatorType === 'beacon';
      recordThirdParty(entry.name, isScriptLike);
    }
  } catch {
    // Ignore restricted performance timeline
  }

  document.querySelectorAll('iframe').forEach((el) => {
    const src = el.getAttribute('src') || '(inline)';
    if (src !== '(inline)') recordThirdParty(src, false);
    const style = window.getComputedStyle(el);
    const hidden =
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.opacity === '0' ||
      el.clientWidth <= 1 ||
      el.clientHeight <= 1;
    const hasSandbox = el.hasAttribute('sandbox');
    if (hidden || (!hasSandbox && src !== '(inline)')) {
      suspiciousIframes.push({
        src: src.slice(0, 120),
        reason: hidden ? 'Hidden or 1px iframe detected' : 'External iframe without sandbox attribute',
      });
    }
  });

  const hasAnyPasswordField = Boolean(document.querySelector('input[type="password"]'));
  const hasPaymentInputField = Boolean(
    document.querySelector(
      'input[autocomplete="cc-number"], input[autocomplete="cc-csc"], input[name*="cardnumber" i], input[name*="cvv" i], input[name*="cvc" i], input[placeholder*="seed phrase" i], input[placeholder*="recovery phrase" i]'
    )
  );

  document.querySelectorAll('form').forEach((form) => {
    const action = form.getAttribute('action') || pageUrl;
    const method = (form.getAttribute('method') || 'GET').toUpperCase();
    const hasPasswordInput = Boolean(form.querySelector('input[type="password"]'));
    if (!hasPasswordInput) return;

    try {
      const resolved = new URL(action, pageUrl);
      const actionDomain = getRegistrableDomain(resolved.hostname);
      if (resolved.protocol === 'http:' || (actionDomain && actionDomain !== pageDomain)) {
        insecureForms.push({ action: resolved.toString(), method, hasPasswordInput });
      }
    } catch {
      if (!isHttps) insecureForms.push({ action, method, hasPasswordInput });
    }
  });

  let brandImpersonationHint: string | null = null;
  if (hasAnyPasswordField || hasPaymentInputField) {
    const headingSample = Array.from(document.querySelectorAll('h1, h2'))
      .slice(0, 4)
      .map((el) => el.textContent || '')
      .join(' ');
    const textSample = `${document.title} ${headingSample}`.toLowerCase();
    for (const hint of BRAND_TITLE_HINTS) {
      if (
        textSample.includes(hint.brand) &&
        !hint.officialDomains.some((d) => pageHost === d || pageHost.endsWith(`.${d}`))
      ) {
        brandImpersonationHint = `Page requests credentials or payment details while referencing "${hint.brand}" on non-official domain "${pageDomain}".`;
        insecureForms.push({
          action: `${pageUrl} (page references "${hint.brand}" on non-official domain "${pageDomain}")`,
          method: 'DOM_CREDENTIAL_TRAP',
          hasPasswordInput: true,
        });
        break;
      }
    }
  }

  let deceptivePopupDetected = false;
  if (hasAnyPasswordField || hasPaymentInputField) {
    const overlays = document.querySelectorAll('div, section, aside, dialog');
    let checked = 0;
    for (const el of overlays) {
      if (checked >= 120) break;
      checked += 1;
      if ((el as HTMLElement).id === HUD_HOST_ID) continue;
      const st = window.getComputedStyle(el);
      const z = Number(st.zIndex);
      if (st.position === 'fixed' && Number.isFinite(z) && z >= 900) {
        const rect = el.getBoundingClientRect();
        const coversViewport =
          rect.width > window.innerWidth * 0.45 && rect.height > window.innerHeight * 0.35;
        if (
          coversViewport &&
          (el.querySelector('input[type="password"]') ||
            /verify your account|account suspended|urgent security check|confirm password/i.test(
              el.textContent || ''
            ))
        ) {
          deceptivePopupDetected = true;
          break;
        }
      }
    }
  }

  let authRedirectMismatch = false;
  if (hasAnyPasswordField) {
    try {
      const currentParsed = new URL(pageUrl);
      const redirectParamKeys = ['redirect', 'redirect_uri', 'next', 'return', 'returnurl', 'continue'];
      for (const [key, val] of currentParsed.searchParams.entries()) {
        if (!redirectParamKeys.includes(key.toLowerCase())) continue;
        if (/^https?:\/\//i.test(val)) {
          const targetHost = new URL(val).hostname;
          const targetDom = getRegistrableDomain(targetHost);
          if (targetDom && targetDom !== pageDomain) {
            authRedirectMismatch = true;
            break;
          }
        }
      }
    } catch {
      // Ignore query parsing failure
    }
  }

  const paymentHarvestingRisk = Boolean(
    hasPaymentInputField && (!isHttps || brandImpersonationHint || insecureForms.length > 0)
  );

  document.querySelectorAll('a[href]').forEach((a) => {
    if (riskyExternalLinks.length >= 20) return;
    const href = (a.getAttribute('href') || '').trim();
    const low = href.toLowerCase();
    if (low.startsWith('javascript:') || low.startsWith('data:')) {
      riskyExternalLinks.push({ href: href.slice(0, 80), reason: 'Executable URI scheme' });
    }
  });

  refreshBrowserPermissionsCache();

  return {
    signals: {
      url: pageUrl,
      pageTitle: document.title.slice(0, 120),
      mixedContentItems: Array.from(new Set(mixedContentItems)).slice(0, 20),
      insecureForms: insecureForms.slice(0, 10),
      thirdPartyScripts: Array.from(thirdPartyScripts).slice(0, 25),
      suspiciousIframes: suspiciousIframes.slice(0, 15),
      riskyExternalLinks,
      brandImpersonationHint,
      deceptivePopupDetected,
      paymentHarvestingRisk,
      authRedirectMismatch,
      storageIndicators: collectStorageIndicatorsCounts(),
      permissionsSummary: { ...cachedPermissionsSummary },
    },
    thirdPartyHosts,
  };
}

/* ---------- Isolated Shadow DOM Floating Cyber Shield, Live Anti-Phishing Alert & Deep Scan Drawer ---------- */
const HUD_HOST_ID = 'sentinelx-page-hud-host';
const HUD_DISMISS_KEY = 'sentinelx_hud_dismissed';
const PHISH_WARN_DISMISS_KEY = 'sentinelx_phish_dismissed';

let latestHudScan: SecurityScanResult | null = null;
let latestHudPrivacy: PrivacySiteReport | null = null;
let currentLang: AppLanguage = 'en';
let drawerOpen = false;
let deepScanning = false;
let falsePositiveReported = false;

function riskColorHex(level: RiskLevel): string {
  switch (level) {
    case 'CRITICAL_RISK':
    case 'HIGH_RISK':
      return '#FF4D65';
    case 'MEDIUM_RISK':
      return '#FFB547';
    case 'LOW_RISK':
      return '#20CFFF';
    default:
      return '#23D69A';
  }
}

function riskLabelText(level: RiskLevel, lang: AppLanguage): string {
  if (lang === 'ar') {
    switch (level) {
      case 'CRITICAL_RISK':
        return 'خطر حرج';
      case 'HIGH_RISK':
        return 'خطر مرتفع';
      case 'MEDIUM_RISK':
        return 'خطر متوسط';
      case 'LOW_RISK':
        return 'خطر منخفض';
      default:
        return 'مؤشرات آمنة';
    }
  }
  switch (level) {
    case 'CRITICAL_RISK':
      return 'Critical Risk';
    case 'HIGH_RISK':
      return 'High Risk';
    case 'MEDIUM_RISK':
      return 'Medium Risk';
    case 'LOW_RISK':
      return 'Low Risk';
    default:
      return 'Safe Signals';
  }
}

function removeHud(): void {
  const existing = document.getElementById(HUD_HOST_ID);
  if (existing) existing.remove();
}

function triggerDeepScanFromHud(): void {
  if (deepScanning || typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  deepScanning = true;
  drawerOpen = true;
  renderHud();

  const payload = collectPassivePageSignals();
  try {
    chrome.runtime.sendMessage({ type: 'SCAN_ACTIVE_TAB_DEEP', ...payload }, (resp) => {
      deepScanning = false;
      if (!chrome.runtime.lastError && resp?.scan) {
        latestHudScan = resp.scan as SecurityScanResult;
        if (resp.privacyReport) {
          latestHudPrivacy = resp.privacyReport as PrivacySiteReport;
        }
        if (resp.language) {
          currentLang = resp.language as AppLanguage;
        }
      }
      renderHud();
    });
  } catch {
    deepScanning = false;
    renderHud();
  }
}

function triggerReportFalsePositive(domain: string, url: string): void {
  if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  try {
    chrome.runtime.sendMessage(
      { type: 'REPORT_FALSE_POSITIVE', domain, url },
      (resp) => {
        if (!chrome.runtime.lastError && resp?.ok) {
          falsePositiveReported = true;
          if (resp.scan) {
            latestHudScan = resp.scan as SecurityScanResult;
          }
          try {
            sessionStorage.setItem(PHISH_WARN_DISMISS_KEY, '1');
          } catch {
            // Ignore
          }
          renderHud();
        }
      }
    );
  } catch {
    // Ignore extension context reload
  }
}

function renderHud(): void {
  if (window.location.protocol !== 'http:' && window.location.protocol !== 'https:') return;
  if (!latestHudScan) {
    removeHud();
    return;
  }
  try {
    if (sessionStorage.getItem(HUD_DISMISS_KEY) === '1') {
      removeHud();
      return;
    }
  } catch {
    // Ignore storage errors
  }

  let host = document.getElementById(HUD_HOST_ID);
  if (!host) {
    host = document.createElement('div');
    host.id = HUD_HOST_ID;
    host.style.cssText =
      'position:fixed;bottom:16px;right:16px;z-index:2147483647;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;';
    (document.body || document.documentElement).appendChild(host);
  }

  const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
  while (shadow.firstChild) {
    shadow.removeChild(shadow.firstChild);
  }

  const scan = latestHudScan;
  const accent = riskColorHex(scan.riskLevel);
  const isAr = currentLang === 'ar';

  let phishDismissed = falsePositiveReported;
  try {
    if (sessionStorage.getItem(PHISH_WARN_DISMISS_KEY) === '1') {
      phishDismissed = true;
    }
  } catch {
    // Ignore
  }
  const showPhishingWarning =
    !phishDismissed && (scan.riskLevel === 'HIGH_RISK' || scan.riskLevel === 'CRITICAL_RISK');

  const style = document.createElement('style');
  style.textContent = `
    * { box-sizing: border-box; font-family: system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }
    .sx-wrap { display: flex; flex-direction: column; align-items: flex-end; gap: 8px; direction: ${isAr ? 'rtl' : 'ltr'}; }
    .sx-pill {
      display: flex; align-items: center; gap: 10px;
      background: rgba(8, 14, 24, 0.96); color: #F2F6FC;
      border: 1px solid ${accent}66; border-radius: 999px;
      padding: 6px 10px 6px 12px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.48), 0 0 0 1px rgba(255,255,255,0.04) inset;
      font-size: 12px; line-height: 1.2;
    }
    .sx-dot { width: 8px; height: 8px; border-radius: 50%; background: ${accent}; box-shadow: 0 0 8px ${accent}; flex-shrink: 0; }
    .sx-pct { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 800; font-size: 13px; color: ${accent}; }
    .sx-label { font-weight: 600; color: #F2F6FC; white-space: nowrap; }
    .sx-meta { font-size: 11px; color: #8CA1BC; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; white-space: nowrap; }
    .sx-btn {
      background: #20CFFF; color: #080E18; border: none; border-radius: 999px;
      padding: 5px 11px; font-size: 11px; font-weight: 700; cursor: pointer; white-space: nowrap;
    }
    .sx-btn:hover { opacity: 0.9; }
    .sx-btn:disabled { opacity: 0.6; cursor: wait; }
    .sx-close {
      background: transparent; color: #8CA1BC; border: none; font-size: 15px; line-height: 1;
      cursor: pointer; padding: 2px 4px; border-radius: 4px;
    }
    .sx-close:hover { color: #F2F6FC; }
    .sx-warn {
      width: 360px; max-width: calc(100vw - 32px);
      background: rgba(8, 14, 24, 0.98); color: #F2F6FC;
      border: 1px solid #FF4D65; border-radius: 14px;
      padding: 13px; box-shadow: 0 18px 48px rgba(0,0,0,0.65);
      display: flex; flex-direction: column; gap: 8px; font-size: 12px;
    }
    .sx-warn-t { color: #FF4D65; font-weight: 800; font-size: 13px; display: flex; justify-content: space-between; align-items: center; }
    .sx-warn-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 2px; }
    .sx-btn-danger {
      background: #FF4D65; color: #080E18; border: none; border-radius: 8px;
      padding: 6px 10px; font-size: 11px; font-weight: 700; cursor: pointer;
    }
    .sx-btn-ghost {
      background: #101B2B; color: #F2F6FC; border: 1px solid rgba(140,161,188,0.3);
      border-radius: 8px; padding: 6px 10px; font-size: 11px; font-weight: 600; cursor: pointer;
    }
    .sx-drawer {
      width: 360px; max-width: calc(100vw - 32px); max-height: 70vh; overflow-y: auto;
      background: rgba(8, 14, 24, 0.98); color: #F2F6FC;
      border: 1px solid rgba(140, 161, 188, 0.28); border-radius: 14px;
      padding: 14px; box-shadow: 0 18px 48px rgba(0,0,0,0.58);
      font-size: 12px; display: flex; flex-direction: column; gap: 10px;
    }
    .sx-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; border-bottom: 1px solid rgba(140,161,188,0.16); padding-bottom: 8px; }
    .sx-title { font-weight: 800; font-size: 13px; color: #20CFFF; letter-spacing: 0.04em; }
    .sx-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; }
    .sx-stat { background: #101B2B; border: 1px solid rgba(140,161,188,0.16); border-radius: 8px; padding: 7px 8px; }
    .sx-stat-k { font-size: 10px; color: #8CA1BC; }
    .sx-stat-v { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 700; font-size: 13px; margin-top: 2px; color: #F2F6FC; }
    .sx-sec-t { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: #8CA1BC; margin-bottom: 4px; }
    .sx-box { background: #101B2B; border: 1px solid rgba(140,161,188,0.16); border-radius: 8px; padding: 8px 10px; display: flex; flex-direction: column; gap: 5px; }
    .sx-ev { font-size: 11px; color: #F2F6FC; line-height: 1.4; border-left: 2px solid ${accent}; padding-left: 7px; }
    .sx-prov { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 11px; }
    .sx-prov-n { color: #F2F6FC; font-weight: 600; }
    .sx-prov-s { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #8CA1BC; font-size: 10px; text-align: end; }
  `;
  shadow.appendChild(style);

  const wrap = document.createElement('div');
  wrap.className = 'sx-wrap';

  if (showPhishingWarning && !drawerOpen) {
    const warn = document.createElement('div');
    warn.className = 'sx-warn';

    const wt = document.createElement('div');
    wt.className = 'sx-warn-t';
    const wTitle = document.createElement('span');
    const warnSafety = Math.max(0, Math.min(100, 100 - Math.round(scan.riskScore)));
    wTitle.textContent = isAr
      ? `تحذير تصيد واختراق محتمل (الأمان ${warnSafety}% · الخطر ${scan.riskScore}%)`
      : `LIVE ANTI-PHISHING ALERT (Safety ${warnSafety}% · ${scan.riskScore}% Risk)`;

    const wDismiss = document.createElement('button');
    wDismiss.type = 'button';
    wDismiss.className = 'sx-close';
    wDismiss.textContent = '×';
    wDismiss.onclick = () => {
      try {
        sessionStorage.setItem(PHISH_WARN_DISMISS_KEY, '1');
      } catch {
        // Ignore
      }
      renderHud();
    };
    wt.append(wTitle, wDismiss);
    warn.appendChild(wt);

    const wSummary = document.createElement('div');
    wSummary.style.fontSize = '11px';
    wSummary.style.color = '#F2F6FC';
    wSummary.textContent =
      scan.evidence[0]?.title ||
      (isAr
        ? 'تم رصد مؤشرات انتحال أو تصيد أو اتصال غير آمن على هذه الصفحة.'
        : 'Suspicious phishing, impersonation, or credential-harvesting indicators detected.');
    warn.appendChild(wSummary);

    if (scan.evidence[0]?.observedFact) {
      const wFact = document.createElement('div');
      wFact.style.fontSize = '10px';
      wFact.style.color = '#8CA1BC';
      wFact.textContent = scan.evidence[0].observedFact;
      warn.appendChild(wFact);
    }

    const wActions = document.createElement('div');
    wActions.className = 'sx-warn-actions';

    const leaveBtn = document.createElement('button');
    leaveBtn.type = 'button';
    leaveBtn.className = 'sx-btn-danger';
    leaveBtn.textContent = isAr ? 'مغادرة الصفحة بأمان' : 'Leave Page Safely';
    leaveBtn.onclick = () => {
      window.location.replace('about:blank');
    };

    const fpBtn = document.createElement('button');
    fpBtn.type = 'button';
    fpBtn.className = 'sx-btn-ghost';
    fpBtn.textContent = isAr ? 'إبلاغ خطأ (الوثوق بالموقع)' : 'Report False Positive';
    fpBtn.onclick = () => {
      triggerReportFalsePositive(scan.domain, scan.normalizedUrl);
    };

    const inspectBtn = document.createElement('button');
    inspectBtn.type = 'button';
    inspectBtn.className = 'sx-btn-ghost';
    inspectBtn.textContent = isAr ? 'التفاصيل' : 'Inspect';
    inspectBtn.onclick = () => {
      drawerOpen = true;
      renderHud();
    };

    wActions.append(leaveBtn, fpBtn, inspectBtn);
    warn.appendChild(wActions);
    wrap.appendChild(warn);
  }

  if (drawerOpen) {
    const drawer = document.createElement('div');
    drawer.className = 'sx-drawer';

    const head = document.createElement('div');
    head.className = 'sx-head';
    const title = document.createElement('div');
    title.className = 'sx-title';
    title.textContent = isAr ? 'الفحص العميق · SENTINEL X' : 'DEEP SCAN · SENTINEL X';

    const closeDrawerBtn = document.createElement('button');
    closeDrawerBtn.type = 'button';
    closeDrawerBtn.className = 'sx-close';
    closeDrawerBtn.textContent = '×';
    closeDrawerBtn.title = isAr ? 'إغلاق التفاصيل' : 'Collapse details';
    closeDrawerBtn.onclick = () => {
      drawerOpen = false;
      renderHud();
    };
    head.append(title, closeDrawerBtn);
    drawer.appendChild(head);

    const grid = document.createElement('div');
    grid.className = 'sx-grid';

    const safetyScore = Math.max(0, Math.min(100, 100 - Math.round(scan.riskScore)));
    const stats: Array<{ k: string; v: string; color?: string }> = [
      { k: isAr ? 'نسبة الأمان' : 'Safety Rate', v: `${safetyScore}%`, color: accent },
      { k: isAr ? 'معدل الخطر' : 'Risk Score', v: `${scan.riskScore}%` },
      {
        k: isAr ? 'متتبعات محجوبة' : 'Blocked Trackers',
        v: String(latestHudPrivacy?.blockedRequests ?? 0),
        color: '#20CFFF',
      },
    ];
    for (const s of stats) {
      const cell = document.createElement('div');
      cell.className = 'sx-stat';
      const k = document.createElement('div');
      k.className = 'sx-stat-k';
      k.textContent = s.k;
      const v = document.createElement('div');
      v.className = 'sx-stat-v';
      v.textContent = s.v;
      if (s.color) v.style.color = s.color;
      cell.append(k, v);
      grid.appendChild(cell);
    }
    drawer.appendChild(grid);

    // Recommendation box
    const recBox = document.createElement('div');
    recBox.className = 'sx-box';
    const recTitle = document.createElement('div');
    recTitle.className = 'sx-sec-t';
    recTitle.textContent = isAr ? 'النتيجة والتوصية' : 'VERDICT & ACTION';
    const recBody = document.createElement('div');
    recBody.style.fontSize = '11px';
    recBody.style.color = '#F2F6FC';
    recBody.textContent = `${scan.domain} — ${scan.recommendedAction}`;
    recBox.append(recTitle, recBody);
    drawer.appendChild(recBox);

    // DOM Signals & Privacy Storage/Permissions breakdown
    if (scan.websiteSignals) {
      const domBox = document.createElement('div');
      domBox.className = 'sx-box';
      const domT = document.createElement('div');
      domT.className = 'sx-sec-t';
      domT.textContent = isAr ? 'تحليل بنية الصفحة والخصوصية' : 'LIVE DOM & PRIVACY TELEMETRY';
      domBox.appendChild(domT);

      const ws = scan.websiteSignals;
      const domRows: Array<[string, string]> = [
        [isAr ? 'محتوى مختلط (HTTP)' : 'Mixed Content (HTTP)', String(ws.mixedContentItems.length)],
        [isAr ? 'نماذج كلمة مرور غير آمنة' : 'Insecure Credential Forms', String(ws.insecureForms.length)],
        [isAr ? 'إطارات iframe مشبوهة' : 'Hidden/Unsandboxed Iframes', String(ws.suspiciousIframes.length)],
        [isAr ? 'سكربتات طرف ثالث' : '3rd-Party Scripts', String(ws.thirdPartyScripts.length)],
        [
          isAr ? 'ملفات تعريف/تخزين محلي' : 'Cookies / Storage Keys',
          `${ws.storageIndicators?.documentCookiesCount ?? 0} / ${(ws.storageIndicators?.localStorageKeys ?? 0) + (ws.storageIndicators?.sessionStorageKeys ?? 0)}`,
        ],
        [
          isAr ? 'كاميرا / موقع / إشعارات' : 'Cam / Geo / Notify',
          `${ws.permissionsSummary?.camera ?? 'unknown'} · ${ws.permissionsSummary?.geolocation ?? 'unknown'} · ${ws.permissionsSummary?.notifications ?? 'unknown'}`,
        ],
      ];
      for (const [label, value] of domRows) {
        const row = document.createElement('div');
        row.className = 'sx-prov';
        const lEl = document.createElement('span');
        lEl.style.color = '#8CA1BC';
        lEl.textContent = label;
        const cEl = document.createElement('span');
        cEl.className = 'sx-prov-s';
        cEl.textContent = value;
        row.append(lEl, cEl);
        domBox.appendChild(row);
      }
      drawer.appendChild(domBox);
    }

    // Detected Threat Evidence
    const evBox = document.createElement('div');
    evBox.className = 'sx-box';
    const evT = document.createElement('div');
    evT.className = 'sx-sec-t';
    evT.textContent = isAr
      ? `الأدلة والمخاطر المكتشفة (${scan.evidence.length})`
      : `DETECTED THREAT EVIDENCE (${scan.evidence.length})`;
    evBox.appendChild(evT);
    if (scan.evidence.length === 0) {
      const cleanMsg = document.createElement('div');
      cleanMsg.style.fontSize = '11px';
      cleanMsg.style.color = '#23D69A';
      cleanMsg.textContent = isAr
        ? 'لم يتم رصد مؤشرات خبيثة معروفة على هذا الرابط أو الصفحة.'
        : 'No known malicious indicators detected in current URL or DOM inspection.';
      evBox.appendChild(cleanMsg);
    } else {
      for (const ev of scan.evidence.slice(0, 6)) {
        const item = document.createElement('div');
        item.className = 'sx-ev';
        item.textContent = `${ev.title} — ${ev.observedFact}`;
        evBox.appendChild(item);
      }
    }
    drawer.appendChild(evBox);

    // Provider Verdicts
    if (scan.providerSummaries.length > 0) {
      const provBox = document.createElement('div');
      provBox.className = 'sx-box';
      const provT = document.createElement('div');
      provT.className = 'sx-sec-t';
      provT.textContent = isAr ? 'نتائج قواعد البيانات والمزودين' : 'THREAT FEED VERDICTS';
      provBox.appendChild(provT);
      for (const p of scan.providerSummaries.slice(0, 8)) {
        const row = document.createElement('div');
        row.className = 'sx-prov';
        const nm = document.createElement('span');
        nm.className = 'sx-prov-n';
        nm.textContent = p.name;
        const vr = document.createElement('span');
        vr.className = 'sx-prov-s';
        vr.textContent = p.status === 'ok' ? p.verdict : p.status.replace(/_/g, ' ');
        row.append(nm, vr);
        provBox.appendChild(row);
      }
      drawer.appendChild(provBox);
    }

    wrap.appendChild(drawer);
  }

  // Compact Pill Bar
  const pill = document.createElement('div');
  pill.className = 'sx-pill';

  const dot = document.createElement('span');
  dot.className = 'sx-dot';

  const safetyPct = Math.max(0, Math.min(100, 100 - Math.round(scan.riskScore)));
  const pct = document.createElement('span');
  pct.className = 'sx-pct';
  pct.textContent = isAr ? `الأمان ${safetyPct}%` : `Safety ${safetyPct}%`;

  const lbl = document.createElement('span');
  lbl.className = 'sx-label';
  lbl.textContent = riskLabelText(scan.riskLevel, currentLang);

  const meta = document.createElement('span');
  meta.className = 'sx-meta';
  meta.textContent = isAr
    ? `الخطر ${scan.riskScore}% · ${scan.evidence.length}`
    : `${scan.riskScore}% Risk · ${scan.evidence.length} ind`;

  const deepBtn = document.createElement('button');
  deepBtn.type = 'button';
  deepBtn.className = 'sx-btn';
  deepBtn.disabled = deepScanning;
  deepBtn.textContent = deepScanning
    ? (isAr ? 'جارٍ الفحص...' : 'Scanning...')
    : (isAr ? 'فحص عميق' : 'Deep Scan');
  deepBtn.onclick = () => {
    triggerDeepScanFromHud();
  };

  const dismissBtn = document.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.className = 'sx-close';
  dismissBtn.textContent = '×';
  dismissBtn.title = isAr ? 'إخفاء في هذا التبويب' : 'Hide on this tab';
  dismissBtn.onclick = () => {
    try {
      sessionStorage.setItem(HUD_DISMISS_KEY, '1');
    } catch {
      // Ignore
    }
    removeHud();
  };

  pill.append(dot, pct, lbl, meta, deepBtn, dismissBtn);
  wrap.appendChild(pill);
  shadow.appendChild(wrap);
}

function dispatchSignals(): void {
  if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  try {
    const payload = collectPassivePageSignals();
    chrome.runtime.sendMessage({ type: 'PAGE_SIGNALS', ...payload }, (resp) => {
      if (chrome.runtime.lastError || !resp) return;
      if (resp.language) currentLang = resp.language as AppLanguage;
      if (resp.extensionEnabled === false || resp.showOnPageHud === false) {
        latestHudScan = null;
        removeHud();
        return;
      }
      if (resp.scan) {
        latestHudScan = resp.scan as SecurityScanResult;
        latestHudPrivacy = (resp.privacyReport as PrivacySiteReport | null) ?? latestHudPrivacy;
        renderHud();
      }
    });
  } catch {
    // Ignore when extension context reloads
  }
}

dispatchSignals();

if (typeof MutationObserver !== 'undefined' && document.body) {
  let timer: number | undefined;
  let updates = 0;
  const observer = new MutationObserver(() => {
    if (updates >= 5) {
      observer.disconnect();
      return;
    }
    if (timer) window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      updates += 1;
      dispatchSignals();
    }, 1800);
  });
  observer.observe(document.body, { childList: true, subtree: true });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === 'REQUEST_PAGE_SIGNALS') {
      sendResponse(collectPassivePageSignals());
      return false;
    }
    if (message?.type === 'TAB_SCAN_UPDATED' && message.scan) {
      latestHudScan = message.scan as SecurityScanResult;
      renderHud();
      return false;
    }
    if (message?.type === 'EXTENSION_POWER_CHANGED') {
      if (!message.enabled) {
        latestHudScan = null;
        drawerOpen = false;
        removeHud();
      } else {
        if (message.scan) {
          latestHudScan = message.scan as SecurityScanResult;
          renderHud();
        } else {
          dispatchSignals();
        }
      }
      return false;
    }
    return false;
  });
}
