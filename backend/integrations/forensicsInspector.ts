import dns from 'dns/promises';
import tls from 'tls';
import type {
  DnsRdapInfo,
  RedirectHop,
  SecurityHeadersInspection,
  TlsCertificateInfo,
  WebsiteSignals,
} from '../../src/types/security';
import { extractDomainParts } from '../../src/scanners/urlIntelligence';
import { fetchWithTimeout } from '../middleware/rateLimitAndCache';
import { assertSafeExternalUrl } from '../security/ssrfGuard';

export interface ForensicNetworkResult {
  redirectChain: RedirectHop[];
  finalDestination: string;
  tlsInfo: TlsCertificateInfo;
  dnsRdap: DnsRdapInfo;
  securityHeaders: SecurityHeadersInspection;
  websiteSignals?: WebsiteSignals;
  resolvedIp?: string;
}

const MAX_REDIRECTS = 6;
const MAX_BODY_BYTES = 512 * 1024;

function extractWebsiteSignalsFromHtml(html: string, pageUrl: string): WebsiteSignals {
  let pageOrigin = '';
  let isHttps = false;
  let pageDomain = '';
  try {
    const parsed = new URL(pageUrl);
    pageOrigin = parsed.origin;
    isHttps = parsed.protocol === 'https:';
    pageDomain = extractDomainParts(parsed.hostname).domain;
  } catch {
    // ignore
  }

  const titleMatch = html.match(/<title[^>]*>([^<]{1,180})<\/title>/i);
  const pageTitle = titleMatch ? titleMatch[1].trim() : undefined;

  const mixedContentItems: string[] = [];
  const thirdPartyScripts: string[] = [];
  const suspiciousIframes: Array<{ src: string; reason: string }> = [];
  const insecureForms: Array<{ action: string; method: string; hasPasswordInput: boolean }> = [];
  const riskyExternalLinks: Array<{ href: string; reason: string }> = [];

  // Scripts
  const scriptRe = /<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = scriptRe.exec(html)) !== null) {
    const src = m[1].trim();
    if (isHttps && src.toLowerCase().startsWith('http://')) {
      mixedContentItems.push(src);
    }
    try {
      const resolved = new URL(src, pageOrigin || undefined);
      const srcDomain = extractDomainParts(resolved.hostname).domain;
      if (pageDomain && srcDomain && srcDomain !== pageDomain) {
        thirdPartyScripts.push(resolved.hostname);
      }
    } catch {
      // ignore relative invalid
    }
  }

  // Iframes
  const iframeRe = /<iframe\b([^>]*)>/gi;
  while ((m = iframeRe.exec(html)) !== null) {
    const attrs = m[1];
    const srcMatch = attrs.match(/\bsrc=["']([^"']+)["']/i);
    const src = srcMatch ? srcMatch[1].trim() : '(inline)';
    const hidden = /display\s*:\s*none|visibility\s*:\s*hidden|width\s*=\s*["']?0|height\s*=\s*["']?0/i.test(attrs);
    const hasSandbox = /\bsandbox\b/i.test(attrs);
    if (isHttps && src.toLowerCase().startsWith('http://')) {
      mixedContentItems.push(src);
    }
    if (hidden || !hasSandbox) {
      suspiciousIframes.push({
        src,
        reason: hidden ? 'Hidden or zero-dimension iframe' : 'External iframe without sandbox attribute',
      });
    }
  }

  // Forms
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((m = formRe.exec(html)) !== null) {
    const attrs = m[1];
    const inner = m[2];
    const actionMatch = attrs.match(/\baction=["']([^"']*)["']/i);
    const methodMatch = attrs.match(/\bmethod=["']([^"']*)["']/i);
    const action = actionMatch ? actionMatch[1].trim() : pageUrl;
    const method = (methodMatch ? methodMatch[1] : 'GET').toUpperCase();
    const hasPasswordInput = /type=["']password["']/i.test(inner);

    let actionInsecure = action.toLowerCase().startsWith('http://') || (!isHttps && !action.toLowerCase().startsWith('https://'));
    try {
      const resolvedAction = new URL(action, pageUrl);
      if (resolvedAction.protocol === 'http:') actionInsecure = true;
      const actionDomain = extractDomainParts(resolvedAction.hostname).domain;
      if (hasPasswordInput && pageDomain && actionDomain && actionDomain !== pageDomain) {
        insecureForms.push({ action: resolvedAction.toString(), method, hasPasswordInput });
        continue;
      }
    } catch {
      // ignore
    }

    if (hasPasswordInput && actionInsecure) {
      insecureForms.push({ action, method, hasPasswordInput });
    }
  }

  // Risky external links
  const linkRe = /<a\b[^>]*\bhref=["']([^"']+)["'][^>]*>/gi;
  while ((m = linkRe.exec(html)) !== null && riskyExternalLinks.length < 25) {
    const href = m[1].trim();
    const low = href.toLowerCase();
    if (low.startsWith('javascript:') || low.startsWith('data:')) {
      riskyExternalLinks.push({ href: href.slice(0, 80), reason: 'Executable URI scheme in anchor href' });
    } else if (low.startsWith('http://') && isHttps) {
      riskyExternalLinks.push({ href: href.slice(0, 120), reason: 'Downgrades to unencrypted HTTP' });
    }
  }

  return {
    url: pageUrl,
    pageTitle,
    mixedContentItems: Array.from(new Set(mixedContentItems)).slice(0, 20),
    insecureForms: insecureForms.slice(0, 10),
    thirdPartyScripts: Array.from(new Set(thirdPartyScripts)).slice(0, 25),
    suspiciousIframes: suspiciousIframes.slice(0, 15),
    riskyExternalLinks,
  };
}

async function inspectTlsCertificate(
  hostname: string,
  port = 443,
  pinnedIp?: string
): Promise<TlsCertificateInfo> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: pinnedIp || hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() ?? undefined;
          socket.end();

          if (!cert || !cert.valid_to) {
            resolve({ available: false, note: 'Server did not present an X.509 certificate.' });
            return;
          }

          const validToMs = Date.parse(cert.valid_to);
          const daysRemaining = Number.isNaN(validToMs)
            ? undefined
            : Math.floor((validToMs - Date.now()) / (1000 * 60 * 60 * 24));

          const asStr = (v: string | string[] | undefined): string | undefined =>
            Array.isArray(v) ? v[0] : v;

          resolve({
            available: true,
            protocol,
            issuer: asStr(cert.issuer?.O) || asStr(cert.issuer?.CN) || 'Unknown Issuer',
            subject: asStr(cert.subject?.CN) || hostname,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            expired: daysRemaining !== undefined ? daysRemaining < 0 : false,
            note: 'Observed directly via TLS handshake.',
          });
        } catch {
          socket.end();
          resolve({ available: false, note: 'Failed to parse peer TLS certificate.' });
        }
      }
    );

    socket.setTimeout(4000, () => {
      socket.destroy();
      resolve({ available: false, note: 'TLS inspection timed out after 4s.' });
    });

    socket.on('error', (err) => {
      resolve({ available: false, note: `TLS connection unavailable: ${err.message}` });
    });
  });
}

async function inspectDnsAndRdap(hostname: string, domain: string): Promise<DnsRdapInfo> {
  const [aRecords, aaaaRecords, mxRecords, nsRecords, txtRecords] = await Promise.all([
    dns.resolve4(hostname).catch(() => []),
    dns.resolve6(hostname).catch(() => []),
    dns.resolveMx(domain).then((r) => r.map((x) => `${x.priority} ${x.exchange}`)).catch(() => []),
    dns.resolveNs(domain).catch(() => []),
    dns.resolveTxt(domain).then((r) => r.map((parts) => parts.join('')).slice(0, 5)).catch(() => []),
  ]);

  let rdapRegistrar: string | undefined;
  let rdapCreatedDate: string | undefined;
  let domainAgeDays: number | undefined;
  let rdapNote = 'RDAP registration lookup unavailable.';

  if (domain && domain.includes('.')) {
    try {
      const resp = await fetchWithTimeout(
        `https://rdap.org/domain/${encodeURIComponent(domain)}`,
        { headers: { Accept: 'application/rdap+json, application/json' } },
        4000
      );
      if (resp.ok) {
        const rdap = (await resp.json()) as {
          events?: Array<{ eventAction?: string; eventDate?: string }>;
          entities?: Array<{ roles?: string[]; vcardArray?: [string, Array<[string, Record<string, unknown>, string, string]>] }>;
        };
        const regEvent = rdap.events?.find((e) => e.eventAction === 'registration');
        if (regEvent?.eventDate) {
          rdapCreatedDate = regEvent.eventDate;
          const createdMs = Date.parse(regEvent.eventDate);
          if (!Number.isNaN(createdMs)) {
            domainAgeDays = Math.max(0, Math.floor((Date.now() - createdMs) / (1000 * 60 * 60 * 24)));
          }
        }
        const registrarEntity = rdap.entities?.find((e) => e.roles?.includes('registrar'));
        const fnField = registrarEntity?.vcardArray?.[1]?.find((entry) => entry[0] === 'fn');
        if (fnField && typeof fnField[3] === 'string') {
          rdapRegistrar = fnField[3];
        }
        rdapNote = 'RDAP metadata retrieved from public registry.';
      }
    } catch {
      rdapNote = 'RDAP lookup timed out or registry did not respond.';
    }
  }

  return {
    available: aRecords.length > 0 || aaaaRecords.length > 0 || nsRecords.length > 0 || Boolean(rdapCreatedDate),
    aRecords,
    aaaaRecords,
    mxRecords,
    nsRecords,
    txtSummary: txtRecords,
    rdapRegistrar,
    rdapCreatedDate,
    domainAgeDays,
    note: rdapNote,
  };
}

export async function inspectUrlForensics(rawUrl: string): Promise<ForensicNetworkResult> {
  const { parsed: initialParsed, resolvedIps } = await assertSafeExternalUrl(rawUrl);
  const initialDomain = extractDomainParts(initialParsed.hostname).domain;

  const redirectChain: RedirectHop[] = [];
  let currentUrl = initialParsed.toString();
  let previousDomain = initialDomain;
  let finalResponseHeaders: Headers | null = null;
  let finalResolvedIp = resolvedIps[0];
  let bodySnippet = '';

  for (let step = 1; step <= MAX_REDIRECTS; step++) {
    const safeHop = await assertSafeExternalUrl(currentUrl);
    const { parsed } = safeHop;
    finalResolvedIp = safeHop.resolvedIps[0] ?? finalResolvedIp;
    const currentDomain = extractDomainParts(parsed.hostname).domain;
    const isExternalTransition = step > 1 && currentDomain !== previousDomain;

    let resp: globalThis.Response;
    try {
      resp = await fetchWithTimeout(
        currentUrl,
        {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'User-Agent': 'SentinelX-Forensics-Inspector/1.0',
            Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
          },
        },
        5500
      );
    } catch (err) {
      redirectChain.push({
        step,
        url: currentUrl,
        statusCode: null,
        domain: currentDomain,
        isExternalTransition,
        suspiciousIndicators: [
          `Request failed: ${err instanceof Error ? err.message : 'Timeout or network error'}`,
        ],
      });
      break;
    }

    const hopIndicators: string[] = [];
    if (isExternalTransition) {
      hopIndicators.push(`Cross-domain redirect (${previousDomain} -> ${currentDomain})`);
    }
    if (step > 1 && currentUrl.startsWith('http://') && initialParsed.protocol === 'https:') {
      hopIndicators.push('Protocol downgrade from HTTPS to HTTP');
    }

    redirectChain.push({
      step,
      url: currentUrl,
      statusCode: resp.status,
      domain: currentDomain,
      isExternalTransition,
      suspiciousIndicators: hopIndicators,
    });

    finalResponseHeaders = resp.headers;

    if (resp.status >= 300 && resp.status < 400) {
      const location = resp.headers.get('location');
      if (!location) break;
      const nextUrl = new URL(location, currentUrl).toString();
      previousDomain = currentDomain;
      currentUrl = nextUrl;
      continue;
    }

    const contentType = resp.headers.get('content-type') ?? '';
    if (contentType.includes('text/html') && resp.body) {
      const reader = resp.body.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (total < MAX_BODY_BYTES) {
        const { done, value } = await reader.read();
        if (done || !value) break;
        chunks.push(value);
        total += value.byteLength;
      }
      try {
        await reader.cancel();
      } catch {
        // ignore cancel error
      }
      bodySnippet = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
    }
    break;
  }

  const finalParsed = new URL(currentUrl);
  const finalDomain = extractDomainParts(finalParsed.hostname).domain;

  const [tlsInfo, dnsRdap] = await Promise.all([
    finalParsed.protocol === 'https:'
      ? inspectTlsCertificate(
          finalParsed.hostname,
          finalParsed.port ? Number(finalParsed.port) : 443,
          finalResolvedIp
        )
      : Promise.resolve<TlsCertificateInfo>({
          available: false,
          note: 'Target does not use HTTPS; no TLS certificate present.',
        }),
    inspectDnsAndRdap(finalParsed.hostname, finalDomain),
  ]);

  const hsts = finalResponseHeaders?.get('strict-transport-security') ?? null;
  const csp = finalResponseHeaders?.get('content-security-policy') ?? null;
  const xfo = finalResponseHeaders?.get('x-frame-options') ?? null;
  const xcto = finalResponseHeaders?.get('x-content-type-options') ?? null;
  const refPol = finalResponseHeaders?.get('referrer-policy') ?? null;

  const missingRecommended: string[] = [];
  if (!hsts && finalParsed.protocol === 'https:') missingRecommended.push('Strict-Transport-Security');
  if (!csp) missingRecommended.push('Content-Security-Policy');
  if (!xfo) missingRecommended.push('X-Frame-Options');
  if (!xcto) missingRecommended.push('X-Content-Type-Options');
  if (!refPol) missingRecommended.push('Referrer-Policy');

  const securityHeaders: SecurityHeadersInspection = {
    available: Boolean(finalResponseHeaders),
    strictTransportSecurity: hsts,
    contentSecurityPolicy: csp,
    xFrameOptions: xfo,
    xContentTypeOptions: xcto,
    referrerPolicy: refPol,
    missingRecommended,
  };

  const websiteSignals = bodySnippet ? extractWebsiteSignalsFromHtml(bodySnippet, currentUrl) : undefined;

  return {
    redirectChain,
    finalDestination: currentUrl,
    tlsInfo,
    dnsRdap,
    securityHeaders,
    websiteSignals,
    resolvedIp: resolvedIps[0],
  };
}
