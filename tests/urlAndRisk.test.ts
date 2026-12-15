import { describe, expect, it } from 'vitest';
import { correlateThreatIntelligence } from '../src/intelligence/correlationEngine';
import { calibrateRiskClassification } from '../src/scanners/riskEngine';
import { calculateSafetyScore, formatToolbarBadge } from '../src/scanners/safetyScore';
import { extractDomainParts, normalizeAndAnalyzeUrl } from '../src/scanners/urlIntelligence';

describe('URL Intelligence & Normalization', () => {
  it('normalizes scheme, default ports, and extracts multi-part domains', () => {
    const res = normalizeAndAnalyzeUrl('HTTPS://Sub.Portal.Example.CO.UK:443/login?next=home');
    expect(res.valid).toBe(true);
    expect(res.protocol).toBe('https:');
    expect(res.domain).toBe('example.co.uk');
    expect(res.subdomain).toBe('sub.portal');
    expect(res.normalizedUrl).toBe('https://sub.portal.example.co.uk/login?next=home');
  });

  it('blocks dangerous javascript: and data: URI schemes', () => {
    const jsRes = normalizeAndAnalyzeUrl('javascript:alert(1)');
    expect(jsRes.valid).toBe(false);
    expect(jsRes.error).toContain('Blocked dangerous URI scheme');

    const dataRes = normalizeAndAnalyzeUrl('data:text/html,<script>alert(1)</script>');
    expect(dataRes.valid).toBe(false);
  });

  it('detects Punycode IDN and mixed-script homographs', () => {
    const puny = normalizeAndAnalyzeUrl('https://xn--pple-43d.com/signin');
    expect(puny.valid).toBe(true);
    expect(puny.hasPunycode).toBe(true);

    const mixed = normalizeAndAnalyzeUrl('https://аpple.com/login'); // Cyrillic 'а'
    expect(mixed.hasMixedScripts).toBe(true);
  });

  it('detects brand lookalikes and URL shorteners', () => {
    const lookalike = normalizeAndAnalyzeUrl('https://paypa1.com/verify');
    expect(lookalike.lookalikeTarget).toBe('paypal.com');

    const shortener = normalizeAndAnalyzeUrl('https://bit.ly/3xyzabc');
    expect(shortener.isShortener).toBe(true);
  });

  it('extracts IP literals cleanly', () => {
    const parts = extractDomainParts('198.51.100.42');
    expect(parts.domain).toBe('198.51.100.42');
  });
});

describe('Risk Classification & Correlation Engine', () => {
  it('shows 100% safety unless a local risk indicator fires and distinguishes unavailable vs inconclusive vs clean', () => {
    const unavailable = calibrateRiskClassification([], 'balanced', {
      allProvidersFailed: true,
      urlValid: true,
    });
    expect(unavailable.status).toBe('UNAVAILABLE');
    expect(unavailable.riskLevel).toBe('SAFE_SIGNALS');
    expect(unavailable.riskScore).toBe(0);
    expect(calculateSafetyScore(unavailable.riskScore)).toBe(100);

    const localOnly = calibrateRiskClassification([], 'balanced', {
      hasExternalProviderSuccess: false,
      urlValid: true,
    });
    expect(localOnly.status).toBe('INCONCLUSIVE');
    expect(localOnly.riskLevel).toBe('SAFE_SIGNALS');
    expect(calculateSafetyScore(localOnly.riskScore)).toBe(100);

    const checkedClean = calibrateRiskClassification([], 'balanced', {
      hasExternalProviderSuccess: true,
      urlValid: true,
    });
    expect(checkedClean.status).toBe('NO_KNOWN_THREAT');
    expect(calculateSafetyScore(checkedClean.riskScore)).toBe(100);

    const badgeSafe = formatToolbarBadge('SAFE_SIGNALS', 0);
    expect(badgeSafe.text).toBe('100%');
    expect(badgeSafe.safetyScore).toBe(100);

    const badgeCrit = formatToolbarBadge('CRITICAL_RISK', 92);
    expect(badgeCrit.text).toBe('8%');
    expect(badgeCrit.safetyScore).toBe(8);
  });

  it('deduplicates repeated indicators and handles provider errors gracefully', () => {
    const result = correlateThreatIntelligence({
      targetUrl: 'https://phish-sim.sentinelx.test/login',
      sensitivity: 'balanced',
      whitelist: [],
      blacklist: [],
      externalProviders: [
        {
          provider: 'virustotal',
          name: 'VirusTotal',
          status: 'error',
          verdict: 'Upstream timeout',
          checkedAt: new Date().toISOString(),
          evidence: [],
        },
      ],
    });

    expect(result.riskLevel).toBe('HIGH_RISK');
    expect(result.evidence.some((e) => e.dedupeKey.includes('test-fixture'))).toBe(true);
    expect(result.disclaimer).toContain('does not guarantee absolute safety');
  });

  it('correlates live DOM anti-phishing signals, expired TLS, and newly registered RDAP age into calibrated risk score', () => {
    const correlated = correlateThreatIntelligence({
      targetUrl: 'https://secure-auth-portal.example/login',
      sensitivity: 'balanced',
      whitelist: [],
      blacklist: [],
      externalProviders: [],
      websiteSignals: {
        url: 'https://secure-auth-portal.example/login',
        mixedContentItems: [],
        insecureForms: [],
        thirdPartyScripts: [],
        suspiciousIframes: [],
        riskyExternalLinks: [],
        brandImpersonationHint: 'References "paypal" on non-official domain',
        deceptivePopupDetected: true,
        paymentHarvestingRisk: true,
        authRedirectMismatch: true,
      },
      forensicSignals: {
        tlsInfo: { available: true, expired: true, daysRemaining: -5, note: 'Expired' },
        dnsRdap: {
          available: true,
          aRecords: ['93.184.216.34'],
          aaaaRecords: [],
          mxRecords: [],
          nsRecords: [],
          txtSummary: [],
          domainAgeDays: 4,
          note: '4 days old',
        },
        redirectChain: [
          {
            step: 1,
            url: 'https://secure-auth-portal.example/login',
            statusCode: 302,
            domain: 'other-domain.example',
            isExternalTransition: true,
            suspiciousIndicators: ['Cross-domain redirect'],
          },
        ],
        securityHeaders: {
          available: true,
          strictTransportSecurity: null,
          contentSecurityPolicy: null,
          xFrameOptions: null,
          xContentTypeOptions: null,
          referrerPolicy: null,
          missingRecommended: ['Strict-Transport-Security', 'Content-Security-Policy'],
        },
      },
    });

    expect(correlated.riskLevel).toBe('CRITICAL_RISK');
    expect(correlated.riskScore).toBeGreaterThanOrEqual(80);
    expect(correlated.evidence.some((e) => e.title.toLowerCase().includes('payment or seed-phrase harvesting'))).toBe(true);
    expect(correlated.evidence.some((e) => e.title.includes('Expired TLS'))).toBe(true);
    expect(correlated.evidence.some((e) => e.title.includes('Newly registered'))).toBe(true);
  });
});

