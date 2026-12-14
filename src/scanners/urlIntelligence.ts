import type {
  RiskLevel,
  UnifiedEvidenceItem,
  UrlNormalizationResult,
} from '../types/security';

const SHORTENER_DOMAINS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'tiny.cc',
  'soo.gd',
  's.id',
]);

const PROTECTED_BRANDS = [
  'google.com',
  'microsoft.com',
  'apple.com',
  'paypal.com',
  'amazon.com',
  'github.com',
  'cloudflare.com',
  'openai.com',
  'facebook.com',
  'instagram.com',
  'netflix.com',
  'linkedin.com',
  'chase.com',
  'bankofamerica.com',
  'dropbox.com',
  'stripe.com',
];

const HIGH_RISK_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'top',
  'xyz',
  'click',
  'work',
  'rest',
  'cfd',
]);

const SUSPICIOUS_QUERY_KEYS = new Set([
  'redirect',
  'redirect_uri',
  'url',
  'next',
  'return',
  'returnto',
  'goto',
  'dest',
  'cmd',
  'exec',
  'token',
  'auth',
  'session',
  'callback',
]);

const PHISHING_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'verification',
  'secure',
  'account',
  'update',
  'confirm',
  'wallet',
  'password',
  'billing',
  'suspend',
  'unlock',
];

const MULTI_PART_TLDS = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'co.kr',
  'com.br',
  'com.fr',
  'co.in',
]);

const CONTROLLED_TEST_FIXTURES: Record<string, { category: 'phishing' | 'malware'; label: string }> = {
  'phish-sim.sentinelx.test': {
    category: 'phishing',
    label: 'Controlled Sentinel X simulated phishing test fixture (safe)',
  },
  'malware-sim.sentinelx.test': {
    category: 'malware',
    label: 'Controlled Sentinel X simulated malware URL test fixture (safe)',
  },
};

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function detectMixedScripts(hostname: string): boolean {
  let hasLatin = false;
  let hasCyrillic = false;
  let hasGreek = false;
  let hasNonAscii = false;
  for (const ch of hostname) {
    const code = ch.codePointAt(0) ?? 0;
    if (code > 127) hasNonAscii = true;
    if ((code >= 0x0041 && code <= 0x005a) || (code >= 0x0061 && code <= 0x007a)) {
      hasLatin = true;
    } else if (code >= 0x0400 && code <= 0x04ff) {
      hasCyrillic = true;
    } else if (code >= 0x0370 && code <= 0x03ff) {
      hasGreek = true;
    }
  }
  const scriptCount = [hasLatin, hasCyrillic, hasGreek].filter(Boolean).length;
  return scriptCount > 1 || (hasNonAscii && hasLatin);
}

function isIpHostname(hostname: string): boolean {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^\[?[0-9a-f:]+\]?$/i;
  if (ipv4.test(hostname)) {
    return hostname.split('.').every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
  }
  return hostname.includes(':') && ipv6.test(hostname);
}

export function extractDomainParts(hostname: string): { domain: string; subdomain: string; tld: string } {
  if (!hostname || isIpHostname(hostname)) {
    return { domain: hostname, subdomain: '', tld: '' };
  }
  const labels = hostname.toLowerCase().split('.').filter(Boolean);
  if (labels.length <= 1) {
    return { domain: hostname, subdomain: '', tld: '' };
  }
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (labels.length >= 3 && MULTI_PART_TLDS.has(lastTwo)) {
    const domain = `${labels[labels.length - 3]}.${lastTwo}`;
    const subdomain = labels.slice(0, labels.length - 3).join('.');
    return { domain, subdomain, tld: lastTwo };
  }
  const domain = lastTwo;
  const subdomain = labels.slice(0, labels.length - 2).join('.');
  const tld = labels[labels.length - 1];
  return { domain, subdomain, tld };
}

function detectBrandLookalike(domain: string, subdomain: string): string | null {
  const normalizedDomain = domain.toLowerCase();
  const domainLabel = normalizedDomain.split('.')[0] ?? '';
  const deobfuscated = domainLabel
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');

  for (const brand of PROTECTED_BRANDS) {
    if (normalizedDomain === brand) return null;
    const brandLabel = brand.split('.')[0];
    if (deobfuscated === brandLabel && domainLabel !== brandLabel) {
      return brand;
    }
    if (domainLabel.length >= 5 && levenshtein(domainLabel, brandLabel) <= 1) {
      return brand;
    }
    if (deobfuscated.length >= 5 && levenshtein(deobfuscated, brandLabel) <= 1) {
      return brand;
    }
    if (subdomain.toLowerCase().includes(brandLabel) && normalizedDomain !== brand) {
      return brand;
    }
  }
  return null;
}

export function normalizeAndAnalyzeUrl(rawInput: string): UrlNormalizationResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      originalUrl: rawInput,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      asciiHostname: '',
      unicodeHostname: '',
      domain: '',
      subdomain: '',
      tld: '',
      port: '',
      path: '',
      queryParams: [],
      isIpAddress: false,
      isHttps: false,
      hasPunycode: false,
      hasMixedScripts: false,
      isShortener: false,
      lookalikeTarget: null,
      hasCredentialsInUrl: false,
      valid: false,
      error: 'Empty URL input',
    };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:') ||
    lower.startsWith('file:')
  ) {
    return {
      originalUrl: rawInput,
      normalizedUrl: trimmed,
      protocol: lower.split(':')[0] + ':',
      hostname: '',
      asciiHostname: '',
      unicodeHostname: '',
      domain: '',
      subdomain: '',
      tld: '',
      port: '',
      path: '',
      queryParams: [],
      isIpAddress: false,
      isHttps: false,
      hasPunycode: false,
      hasMixedScripts: false,
      isShortener: false,
      lookalikeTarget: null,
      hasCredentialsInUrl: false,
      valid: false,
      error: `Blocked dangerous URI scheme (${lower.split(':')[0]}:)`,
    };
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        originalUrl: rawInput,
        normalizedUrl: trimmed,
        protocol: parsed.protocol,
        hostname: '',
        asciiHostname: '',
        unicodeHostname: '',
        domain: '',
        subdomain: '',
        tld: '',
        port: '',
        path: '',
        queryParams: [],
        isIpAddress: false,
        isHttps: false,
        hasPunycode: false,
        hasMixedScripts: false,
        isShortener: false,
        lookalikeTarget: null,
        hasCredentialsInUrl: false,
        valid: false,
        error: `Unsupported protocol: ${parsed.protocol}`,
      };
    }

    const asciiHostname = parsed.hostname.toLowerCase();
    // Extract raw hostname portion before punycode encoding when user typed Unicode IDN
    const rawAuthority = withScheme.replace(/^[a-zA-Z]+:\/\//, '').split('/')[0].split('?')[0].split('#')[0];
    const rawHostNoAuth = rawAuthority.includes('@') ? rawAuthority.split('@').slice(1).join('@') : rawAuthority;
    const unicodeHostname = rawHostNoAuth.replace(/:\d+$/, '').toLowerCase() || asciiHostname;

    const { domain, subdomain, tld } = extractDomainParts(asciiHostname);
    const hasPunycode = asciiHostname.split('.').some((label) => label.startsWith('xn--'));
    const hasMixedScripts = detectMixedScripts(unicodeHostname);
    const isIpAddress = isIpHostname(asciiHostname);
    const isHttps = parsed.protocol === 'https:';
    const isShortener = SHORTENER_DOMAINS.has(domain) || SHORTENER_DOMAINS.has(asciiHostname);
    const lookalikeTarget = detectBrandLookalike(domain, subdomain);
    const hasCredentialsInUrl = Boolean(parsed.username || parsed.password);

    const queryParams: Array<{ key: string; value: string; suspicious: boolean }> = [];
    parsed.searchParams.forEach((value, key) => {
      const k = key.toLowerCase();
      const v = value.toLowerCase();
      const suspicious =
        SUSPICIOUS_QUERY_KEYS.has(k) ||
        v.startsWith('http://') ||
        v.startsWith('https://') ||
        v.includes('javascript:');
      queryParams.push({ key, value, suspicious });
    });

    // Normalize URL (remove default ports, lowercase scheme/host)
    const cleanPort =
      (parsed.protocol === 'https:' && parsed.port === '443') ||
      (parsed.protocol === 'http:' && parsed.port === '80')
        ? ''
        : parsed.port;

    const normalizedUrl = `${parsed.protocol}//${asciiHostname}${cleanPort ? `:${cleanPort}` : ''}${parsed.pathname}${parsed.search}`;

    return {
      originalUrl: rawInput,
      normalizedUrl,
      protocol: parsed.protocol,
      hostname: asciiHostname,
      asciiHostname,
      unicodeHostname,
      domain,
      subdomain,
      tld,
      port: cleanPort,
      path: parsed.pathname,
      queryParams,
      isIpAddress,
      isHttps,
      hasPunycode,
      hasMixedScripts,
      isShortener,
      lookalikeTarget,
      hasCredentialsInUrl,
      valid: true,
    };
  } catch (err) {
    return {
      originalUrl: rawInput,
      normalizedUrl: trimmed,
      protocol: '',
      hostname: '',
      asciiHostname: '',
      unicodeHostname: '',
      domain: '',
      subdomain: '',
      tld: '',
      port: '',
      path: '',
      queryParams: [],
      isIpAddress: false,
      isHttps: false,
      hasPunycode: false,
      hasMixedScripts: false,
      isShortener: false,
      lookalikeTarget: null,
      hasCredentialsInUrl: false,
      valid: false,
      error: err instanceof Error ? err.message : 'Invalid URL format',
    };
  }
}

export function evaluateLocalUrlIndicators(
  analysis: UrlNormalizationResult,
  whitelist: string[],
  blacklist: string[]
): UnifiedEvidenceItem[] {
  const now = new Date().toISOString();
  const items: UnifiedEvidenceItem[] = [];

  if (!analysis.valid) {
    items.push({
      id: `loc-invalid-${Date.now()}`,
      dedupeKey: `invalid-url:${analysis.originalUrl}`,
      source: 'local_heuristics',
      sourceLabel: 'Sentinel X URL Parser',
      category: 'suspicious_domain',
      severity: 'HIGH_RISK',
      confidence: 95,
      title: 'Blocked or malformed URI syntax',
      evidence: analysis.error || 'Malformed URL structure',
      observedFact: `Input failed strict http/https URL validation: ${analysis.error}`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
    return items;
  }

  const normalizedBlacklist = new Set(blacklist.map((d) => d.toLowerCase().trim()));
  const normalizedWhitelist = new Set(whitelist.map((d) => d.toLowerCase().trim()));

  if (normalizedBlacklist.has(analysis.domain) || normalizedBlacklist.has(analysis.hostname)) {
    items.push({
      id: `loc-blacklist-${Date.now()}`,
      dedupeKey: `user-blacklist:${analysis.domain}`,
      source: 'local_heuristics',
      sourceLabel: 'Local Policy Blocklist',
      category: 'suspicious_domain',
      severity: 'CRITICAL_RISK',
      confidence: 100,
      title: 'Domain matches user blocklist policy',
      evidence: `${analysis.hostname} is explicitly listed in local Blacklist settings.`,
      observedFact: `Local policy match for ${analysis.domain}.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  const fixture = CONTROLLED_TEST_FIXTURES[analysis.hostname] ?? CONTROLLED_TEST_FIXTURES[analysis.domain];
  if (fixture) {
    items.push({
      id: `loc-fixture-${Date.now()}`,
      dedupeKey: `test-fixture:${analysis.domain}`,
      source: 'local_heuristics',
      sourceLabel: 'Sentinel X Test Fixture',
      category: fixture.category,
      severity: 'HIGH_RISK',
      confidence: 95,
      title: 'Simulated Threat Fixture Detected',
      evidence: fixture.label,
      observedFact: `Matched controlled safe test hostname ${analysis.hostname}.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (normalizedWhitelist.has(analysis.domain) || normalizedWhitelist.has(analysis.hostname)) {
    // Whitelist is respected as context note but does not hide verified critical indicators
    return items;
  }

  if (!analysis.isHttps) {
    items.push({
      id: `loc-http-${Date.now()}`,
      dedupeKey: `insecure-http:${analysis.hostname}`,
      source: 'local_heuristics',
      sourceLabel: 'Transport Security Inspector',
      category: 'insecure_transport',
      severity: 'MEDIUM_RISK',
      confidence: 98,
      title: 'Unencrypted HTTP connection',
      evidence: `Scheme is ${analysis.protocol} instead of https://`,
      observedFact: `Target uses unencrypted ${analysis.protocol} transport.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (analysis.hasCredentialsInUrl) {
    items.push({
      id: `loc-creds-${Date.now()}`,
      dedupeKey: `url-credentials:${analysis.hostname}`,
      source: 'local_heuristics',
      sourceLabel: 'URL Pattern Analyzer',
      category: 'phishing',
      severity: 'HIGH_RISK',
      confidence: 92,
      title: 'Embedded userinfo (@) obfuscation in URL',
      evidence: 'URL contains username/password authority segment often used to spoof destination hostnames.',
      observedFact: `URL authority includes '@' credential delimiter.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (analysis.hasPunycode || analysis.hasMixedScripts) {
    items.push({
      id: `loc-idn-${Date.now()}`,
      dedupeKey: `idn-homograph:${analysis.asciiHostname}`,
      source: 'local_heuristics',
      sourceLabel: 'IDN & Punycode Analyzer',
      category: 'phishing',
      severity: analysis.hasMixedScripts ? 'HIGH_RISK' : 'MEDIUM_RISK',
      confidence: analysis.hasMixedScripts ? 88 : 74,
      title: analysis.hasMixedScripts ? 'Mixed-script IDN homograph pattern' : 'Punycode (xn--) internationalized domain',
      evidence: `ASCII: ${analysis.asciiHostname} | Display: ${analysis.unicodeHostname}`,
      observedFact: `Hostname resolves to Punycode (${analysis.asciiHostname}).`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (analysis.isIpAddress) {
    items.push({
      id: `loc-ip-${Date.now()}`,
      dedupeKey: `ip-literal:${analysis.hostname}`,
      source: 'local_heuristics',
      sourceLabel: 'Domain Structure Analyzer',
      category: 'suspicious_domain',
      severity: 'MEDIUM_RISK',
      confidence: 85,
      title: 'Direct IP-based URL instead of domain name',
      evidence: `Host is literal IP ${analysis.hostname}, bypassing standard domain reputation and TLS hostname validation.`,
      observedFact: `URL host is an IP literal (${analysis.hostname}).`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (analysis.lookalikeTarget) {
    items.push({
      id: `loc-lookalike-${Date.now()}`,
      dedupeKey: `lookalike:${analysis.domain}->${analysis.lookalikeTarget}`,
      source: 'local_heuristics',
      sourceLabel: 'Lookalike Domain Engine',
      category: 'phishing',
      severity: 'HIGH_RISK',
      confidence: 86,
      title: `Possible brand impersonation (${analysis.lookalikeTarget})`,
      evidence: `Domain "${analysis.domain}" or subdomain "${analysis.subdomain}" closely resembles protected brand "${analysis.lookalikeTarget}".`,
      observedFact: `Structural similarity detected against ${analysis.lookalikeTarget}.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (analysis.isShortener) {
    items.push({
      id: `loc-shortener-${Date.now()}`,
      dedupeKey: `url-shortener:${analysis.domain}`,
      source: 'local_heuristics',
      sourceLabel: 'URL Pattern Analyzer',
      category: 'suspicious_domain',
      severity: 'LOW_RISK',
      confidence: 95,
      title: 'URL shortener obscures final destination',
      evidence: `${analysis.domain} redirects to an undisclosed target. Trace redirect chain in Forensics Lab before visiting.`,
      observedFact: `Hostname matches known URL shortener ${analysis.domain}.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  const subLabels = analysis.subdomain ? analysis.subdomain.split('.').filter(Boolean) : [];
  if (subLabels.length >= 3) {
    items.push({
      id: `loc-subdomains-${Date.now()}`,
      dedupeKey: `deep-subdomain:${analysis.hostname}`,
      source: 'local_heuristics',
      sourceLabel: 'Subdomain Depth Inspector',
      category: 'phishing',
      severity: 'LOW_RISK',
      confidence: 70,
      title: 'Excessive subdomain nesting',
      evidence: `${subLabels.length} nested subdomain levels detected (${analysis.subdomain}).`,
      observedFact: `Subdomain contains ${subLabels.length} labels.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  if (HIGH_RISK_TLDS.has(analysis.tld)) {
    items.push({
      id: `loc-tld-${Date.now()}`,
      dedupeKey: `abused-tld:${analysis.tld}:${analysis.domain}`,
      source: 'local_heuristics',
      sourceLabel: 'TLD Risk Classifier',
      category: 'suspicious_domain',
      severity: 'LOW_RISK',
      confidence: 65,
      title: `Elevated-abuse TLD (.${analysis.tld})`,
      evidence: `The .${analysis.tld} top-level domain has elevated statistical abuse in phishing campaigns, though legitimate sites exist.`,
      observedFact: `Domain uses .${analysis.tld} TLD.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  const pathAndSub = `${analysis.subdomain} ${analysis.path}`.toLowerCase();
  const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => pathAndSub.includes(kw));
  if (matchedKeywords.length >= 2) {
    items.push({
      id: `loc-keywords-${Date.now()}`,
      dedupeKey: `credential-keywords:${analysis.hostname}`,
      source: 'local_heuristics',
      sourceLabel: 'URL Pattern Analyzer',
      category: 'phishing',
      severity: 'LOW_RISK',
      confidence: 62,
      title: 'Multiple credential/account keywords in URL',
      evidence: `Matched terms: ${matchedKeywords.join(', ')}`,
      observedFact: `URL path/subdomain contains ${matchedKeywords.length} credential-related terms.`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  const suspiciousParams = analysis.queryParams.filter((p) => p.suspicious);
  if (suspiciousParams.length > 0) {
    items.push({
      id: `loc-params-${Date.now()}`,
      dedupeKey: `suspicious-params:${analysis.hostname}`,
      source: 'local_heuristics',
      sourceLabel: 'Query Parameter Analyzer',
      category: 'phishing',
      severity: 'LOW_RISK',
      confidence: 68,
      title: 'Open-redirect or sensitive query parameters detected',
      evidence: `Parameters: ${suspiciousParams.map((p) => p.key).join(', ')}`,
      observedFact: `Query string includes ${suspiciousParams.length} sensitive/redirect parameter(s).`,
      timestamp: now,
      providerStatus: 'ok',
      independent: true,
    });
  }

  return items;
}

export function severityWeight(level: RiskLevel): number {
  switch (level) {
    case 'CRITICAL_RISK':
      return 95;
    case 'HIGH_RISK':
      return 75;
    case 'MEDIUM_RISK':
      return 48;
    case 'LOW_RISK':
      return 20;
    default:
      return 0;
  }
}
