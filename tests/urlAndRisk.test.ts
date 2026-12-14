import { describe, expect, it } from 'vitest';
import { correlateThreatIntelligence } from '../src/intelligence/correlationEngine';
import { calibrateRiskClassification } from '../src/scanners/riskEngine';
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
  it('distinguishes inconclusive vs unavailable vs no known threat', () => {
    const unavailable = calibrateRiskClassification([], 'balanced', {
      allProvidersFailed: true,
      urlValid: true,
    });
    expect(unavailable.status).toBe('UNAVAILABLE');

    const localOnly = calibrateRiskClassification([], 'balanced', {
      hasExternalProviderSuccess: false,
      urlValid: true,
    });
    expect(localOnly.status).toBe('INCONCLUSIVE');
    expect(localOnly.riskLevel).toBe('SAFE_SIGNALS');

    const checkedClean = calibrateRiskClassification([], 'balanced', {
      hasExternalProviderSuccess: true,
      urlValid: true,
    });
    expect(checkedClean.status).toBe('NO_KNOWN_THREAT');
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
});
