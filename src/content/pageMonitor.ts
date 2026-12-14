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

function collectPassivePageSignals(): { signals: WebsiteSignals; thirdPartyHosts: string[] } {
  const pageUrl = window.location.href;
  const isHttps = window.location.protocol === 'https:';
  const pageDomain = getRegistrableDomain(window.location.hostname);

  const mixedContentItems: string[] = [];
  const thirdPartyScripts = new Set<string>();
  const thirdPartyHosts: string[] = [];
  const suspiciousIframes: Array<{ src: string; reason: string }> = [];
  const insecureForms: Array<{ action: string; method: string; hasPasswordInput: boolean }> = [];
  const riskyExternalLinks: Array<{ href: string; reason: string }> = [];

  document.querySelectorAll('script[src]').forEach((el) => {
    const src = el.getAttribute('src') || '';
    if (isHttps && src.toLowerCase().startsWith('http://')) {
      mixedContentItems.push(src);
    }
    try {
      const resolved = new URL(src, pageUrl);
      const d = getRegistrableDomain(resolved.hostname);
      if (d && d !== pageDomain) {
        thirdPartyScripts.add(resolved.hostname);
        thirdPartyHosts.push(resolved.hostname);
      }
    } catch {
      // ignore invalid URLs
    }
  });

  document.querySelectorAll('iframe').forEach((el) => {
    const src = el.getAttribute('src') || '(inline)';
    if (isHttps && src.toLowerCase().startsWith('http://')) {
      mixedContentItems.push(src);
    }
    const style = window.getComputedStyle(el);
    const hidden =
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      el.clientWidth === 0 ||
      el.clientHeight === 0;
    const hasSandbox = el.hasAttribute('sandbox');
    if (hidden || !hasSandbox) {
      suspiciousIframes.push({
        src,
        reason: hidden ? 'Hidden or zero-dimension iframe' : 'Iframe without sandbox attribute',
      });
    }
  });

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
    thirdPartyHosts: Array.from(new Set(thirdPartyHosts)),
  };
}

if (typeof chrome !== 'undefined' && chrome.runtime?.sendMessage) {
  try {
    const payload = collectPassivePageSignals();
    chrome.runtime.sendMessage({ type: 'PAGE_SIGNALS', ...payload });
  } catch {
    // Ignore when extension context reloads
  }
}
