import type { WebsiteSignals } from '../types/security';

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
];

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

  // Inspect actual browser-loaded network resources (scripts, fetch/XHR, beacons, pixels)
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

  // Also detect brand-impersonation password page on non-official domain
  if (hasAnyPasswordField) {
    const titleLow = document.title.toLowerCase();
    for (const hint of BRAND_TITLE_HINTS) {
      if (
        titleLow.includes(hint.brand) &&
        !hint.officialDomains.some((d) => pageHost === d || pageHost.endsWith(`.${d}`))
      ) {
        insecureForms.push({
          action: `${pageUrl} (page title references "${hint.brand}" on non-official domain "${pageDomain}")`,
          method: 'DOM_CREDENTIAL_TRAP',
          hasPasswordInput: true,
        });
        break;
      }
    }
  }

  document.querySelectorAll('a[href]').forEach((a) => {
    if (riskyExternalLinks.length >= 20) return;
    const href = (a.getAttribute('href') || '').trim();
    const low = href.toLowerCase();
    if (low.startsWith('javascript:') || low.startsWith('data:')) {
      riskyExternalLinks.push({ href: href.slice(0, 80), reason: 'Executable URI scheme' });
    }
  });

  return {
    signals: {
      url: pageUrl,
      pageTitle: document.title.slice(0, 120),
      mixedContentItems: Array.from(new Set(mixedContentItems)).slice(0, 20),
      insecureForms: insecureForms.slice(0, 10),
      thirdPartyScripts: Array.from(thirdPartyScripts).slice(0, 25),
      suspiciousIframes: suspiciousIframes.slice(0, 15),
      riskyExternalLinks,
    },
    thirdPartyHosts,
  };
}

function dispatchSignals(): void {
  if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) return;
  try {
    const payload = collectPassivePageSignals();
    chrome.runtime.sendMessage({ type: 'PAGE_SIGNALS', ...payload }, () => {
      void chrome.runtime.lastError;
    });
  } catch {
    // Ignore when extension context reloads
  }
}

dispatchSignals();

// Re-inspect single-page apps (SPAs) smoothly if scripts, forms, or iframes change dynamically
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
    return false;
  });
}
