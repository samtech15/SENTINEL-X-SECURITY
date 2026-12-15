import { describe, expect, it } from 'vitest';
import { analyzeWithSentinelAi } from '../integrations/sentinelAi';
import { getProvidersHealth } from '../integrations/threatProviders';
import { assertSafeExternalUrl, isPrivateOrReservedIp } from '../security/ssrfGuard';

describe('Backend SSRF & Security Guardrails', () => {
  it('blocks loopback, RFC1918 private, and cloud metadata IP addresses', async () => {
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('169.254.169.254')).toBe(true);
    expect(isPrivateOrReservedIp('10.0.0.5')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.10.2')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.1.1')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);

    await expect(assertSafeExternalUrl('http://127.0.0.1:3000/secret')).rejects.toThrow(/Blocked/);
    await expect(assertSafeExternalUrl('http://169.254.169.254/latest/meta-data')).rejects.toThrow(/Blocked/);
    await expect(assertSafeExternalUrl('http://localhost/admin')).rejects.toThrow(/Blocked/);
    await expect(assertSafeExternalUrl('file:///etc/passwd')).rejects.toThrow(/Blocked protocol/);
  });

  it('requires explicit user consent before invoking Sentinel AI', async () => {
    await expect(
      analyzeWithSentinelAi({
        question: 'Explain this URL',
        language: 'en',
        consentGranted: false,
      })
    ).rejects.toThrow(/consent/i);
  });

  it('never leaks raw API secrets in provider health status', () => {
    const status = getProvidersHealth();
    expect(status.length).toBeGreaterThanOrEqual(10);
    expect(status.find((p) => p.id === 'phishstats')?.configured).toBe(true);
    expect(status.find((p) => p.id === 'phishing_database')?.configured).toBe(true);
    const serialized = JSON.stringify(status);
    expect(serialized).not.toContain('AIza');
    expect(serialized).not.toContain('sk-');
  });

  it('audits configuration cleanly without exposing secret values', async () => {
    const { buildConfigurationAudit } = await import('../integrations/configAudit');
    const prevGemini = process.env.GEMINI_API_KEY;
    process.env.GEMINI_API_KEY = 'MY_GEMINI_API_KEY';

    try {
      const report = buildConfigurationAudit();
      expect(report.services.length).toBeGreaterThanOrEqual(7);
      const core = report.services.find((s) => s.id === 'local_core');
      const freeFeeds = report.services.find((s) => s.id === 'free_public_feeds');
      const gemini = report.services.find((s) => s.id === 'gemini_ai');
      const phishtank = report.services.find((s) => s.id === 'phishtank');

      expect(core?.configured).toBe(true);
      expect(freeFeeds?.configured).toBe(true);
      expect(phishtank?.configured).toBe(true);
      expect(gemini?.configured).toBe(false);
      expect(report.headline).toContain('free public threat feeds');
    } finally {
      if (prevGemini === undefined) delete process.env.GEMINI_API_KEY;
      else process.env.GEMINI_API_KEY = prevGemini;
    }
  });

  it('refuses to simulate Sentinel AI results when GEMINI_API_KEY is missing or placeholder in any mode', async () => {
    const prevGemini = process.env.GEMINI_API_KEY;
    process.env.GEMINI_API_KEY = 'MY_GEMINI_API_KEY';

    try {
      await expect(
        analyzeWithSentinelAi({
          question: 'Analyze example.com',
          language: 'en',
          mode: 'expert',
          consentGranted: true,
        })
      ).rejects.toThrow(/GEMINI_API_KEY/);
    } finally {
      if (prevGemini === undefined) delete process.env.GEMINI_API_KEY;
      else process.env.GEMINI_API_KEY = prevGemini;
    }
  });

  it('blocks extended IETF reserved, benchmark, documentation, and scoped IPv6 addresses', () => {
    expect(isPrivateOrReservedIp('192.0.2.1')).toBe(true);
    expect(isPrivateOrReservedIp('198.51.100.42')).toBe(true);
    expect(isPrivateOrReservedIp('203.0.113.99')).toBe(true);
    expect(isPrivateOrReservedIp('198.18.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('2001:db8::1')).toBe(true);
    expect(isPrivateOrReservedIp('fe80::1%eth0')).toBe(true);
  });
});

