import express from 'express';
import { correlateThreatIntelligence } from '../../src/intelligence/correlationEngine';
import { normalizeAndAnalyzeUrl } from '../../src/scanners/urlIntelligence';
import type {
  AppLanguage,
  ForensicInvestigation,
  ProviderId,
  ScanSensitivity,
} from '../../src/types/security';
import {
  buildConfigurationAudit,
  verifyLiveServiceConnections,
} from '../integrations/configAudit';
import { inspectUrlForensics } from '../integrations/forensicsInspector';
import { fetchPublicThreatRadarFeed } from '../integrations/radarFeed';
import { analyzeWithSentinelAi } from '../integrations/sentinelAi';
import {
  getProvidersHealth,
  lookupVirusTotalFileHash,
  runExternalUrlProviders,
} from '../integrations/threatProviders';
import { createRateLimiter } from '../middleware/rateLimitAndCache';
import { assertSafeExternalUrl } from '../security/ssrfGuard';

export const apiRouter = express.Router();

const scanLimiter = createRateLimiter(30, 60 * 1000);
const aiLimiter = createRateLimiter(20, 60 * 1000);

apiRouter.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'SENTINEL X SECURITY API',
    timestamp: new Date().toISOString(),
  });
});

apiRouter.get('/providers/status', (_req, res) => {
  res.json({
    providers: getProvidersHealth(),
    aiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
    timestamp: new Date().toISOString(),
  });
});

apiRouter.get('/config/audit', (_req, res) => {
  res.json(buildConfigurationAudit());
});

apiRouter.post('/providers/verify', scanLimiter, async (_req, res) => {
  try {
    const verification = await verifyLiveServiceConnections();
    res.json(verification);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Live verification failed.',
    });
  }
});

apiRouter.post('/scan/url', scanLimiter, async (req, res) => {
  try {
    const {
      url,
      sensitivity = 'balanced',
      whitelist = [],
      blacklist = [],
      enabledProviders = {},
      consentGranted = false,
      inspectWebsite = false,
    } = req.body as {
      url?: string;
      sensitivity?: ScanSensitivity;
      whitelist?: string[];
      blacklist?: string[];
      enabledProviders?: Partial<Record<ProviderId, boolean>>;
      consentGranted?: boolean;
      inspectWebsite?: boolean;
    };

    if (!url || typeof url !== 'string') {
      res.status(400).json({ error: 'A valid target URL string is required.' });
      return;
    }

    const analysis = normalizeAndAnalyzeUrl(url);
    if (!analysis.valid) {
      const scanResult = correlateThreatIntelligence({
        targetUrl: url,
        sensitivity,
        whitelist,
        blacklist,
        externalProviders: [],
      });
      res.json({ scanResult });
      return;
    }

    let resolvedIp: string | undefined;
    let websiteSignals = undefined;
    let forensicSignals = undefined;

    if (consentGranted) {
      try {
        const safeCheck = await assertSafeExternalUrl(analysis.normalizedUrl);
        resolvedIp = safeCheck.resolvedIps[0];
        if (inspectWebsite) {
          const forensics = await inspectUrlForensics(analysis.normalizedUrl);
          websiteSignals = forensics.websiteSignals;
          forensicSignals = {
            redirectChain: forensics.redirectChain,
            tlsInfo: forensics.tlsInfo,
            dnsRdap: forensics.dnsRdap,
            securityHeaders: forensics.securityHeaders,
          };
        }
      } catch {
        // SSRF check or unreachable host handled gracefully without crashing scanner
      }
    }

    const externalProviders = await runExternalUrlProviders({
      targetUrl: analysis.normalizedUrl,
      resolvedIp,
      enabledProviders,
      consentGranted,
    });

    const scanResult = correlateThreatIntelligence({
      targetUrl: url,
      sensitivity,
      whitelist,
      blacklist,
      externalProviders,
      websiteSignals,
      forensicSignals,
    });

    res.json({ scanResult });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Scan orchestration failed.',
    });
  }
});

apiRouter.post('/forensics/inspect', scanLimiter, async (req, res) => {
  try {
    const {
      url,
      sensitivity = 'balanced',
      whitelist = [],
      blacklist = [],
      enabledProviders = {},
      consentGranted = false,
      analysisNotes = '',
    } = req.body as {
      url?: string;
      sensitivity?: ScanSensitivity;
      whitelist?: string[];
      blacklist?: string[];
      enabledProviders?: Partial<Record<ProviderId, boolean>>;
      consentGranted?: boolean;
      analysisNotes?: string;
    };

    if (!url || typeof url !== 'string') {
      res.status(400).json({ error: 'Target URL is required for forensic inspection.' });
      return;
    }

    const parsedLocal = normalizeAndAnalyzeUrl(url);
    if (!parsedLocal.valid) {
      res.status(400).json({ error: parsedLocal.error || 'Invalid target URL.' });
      return;
    }

    // Strict SSRF check before any server-side outbound request
    await assertSafeExternalUrl(parsedLocal.normalizedUrl);

    const networkForensics = await inspectUrlForensics(parsedLocal.normalizedUrl);
    const externalProviders = await runExternalUrlProviders({
      targetUrl: parsedLocal.normalizedUrl,
      resolvedIp: networkForensics.resolvedIp,
      enabledProviders,
      consentGranted,
    });

    const scanResult = correlateThreatIntelligence({
      targetUrl: url,
      sensitivity,
      whitelist,
      blacklist,
      externalProviders,
      websiteSignals: networkForensics.websiteSignals,
      forensicSignals: {
        redirectChain: networkForensics.redirectChain,
        tlsInfo: networkForensics.tlsInfo,
        dnsRdap: networkForensics.dnsRdap,
        securityHeaders: networkForensics.securityHeaders,
      },
    });

    const observedFacts: string[] = [
      `Original input normalized to ${parsedLocal.normalizedUrl}.`,
      `Resolved domain: ${parsedLocal.domain || parsedLocal.hostname}.`,
      `Redirect hops observed: ${networkForensics.redirectChain.length} (final: ${networkForensics.finalDestination}).`,
      networkForensics.tlsInfo.available
        ? `TLS certificate issued by ${networkForensics.tlsInfo.issuer} (${networkForensics.tlsInfo.protocol ?? 'TLS'}), expires ${networkForensics.tlsInfo.validTo}.`
        : `TLS status: ${networkForensics.tlsInfo.note}`,
      networkForensics.dnsRdap.aRecords.length
        ? `DNS A records: ${networkForensics.dnsRdap.aRecords.join(', ')}.`
        : 'No IPv4 DNS A records resolved.',
      networkForensics.dnsRdap.domainAgeDays !== undefined
        ? `RDAP domain age: ${networkForensics.dnsRdap.domainAgeDays} days (registered ${networkForensics.dnsRdap.rdapCreatedDate}).`
        : `RDAP status: ${networkForensics.dnsRdap.note}`,
      networkForensics.securityHeaders.available
        ? `Missing recommended security headers: ${networkForensics.securityHeaders.missingRecommended.length ? networkForensics.securityHeaders.missingRecommended.join(', ') : 'None'}.`
        : 'Security headers could not be retrieved from final HTTP response.',
    ];

    const analyticalConclusions: string[] = [
      `Calibrated risk classification: ${scanResult.riskLevel} (index ${scanResult.riskScore}/100, confidence ${scanResult.confidence}%).`,
      `Scan verdict state: ${scanResult.status}.`,
      ...scanResult.evidence.map((e) => `[${e.sourceLabel}] ${e.title}: ${e.evidence}`),
      scanResult.disclaimer,
    ];

    const investigation: ForensicInvestigation = {
      id: `inv-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      originalUrl: url,
      normalizedUrl: parsedLocal.normalizedUrl,
      domain: parsedLocal.domain || parsedLocal.hostname,
      scanResult,
      redirectChain: networkForensics.redirectChain,
      redirectCount: Math.max(0, networkForensics.redirectChain.length - 1),
      finalDestination: networkForensics.finalDestination,
      tlsInfo: networkForensics.tlsInfo,
      dnsRdap: networkForensics.dnsRdap,
      securityHeaders: networkForensics.securityHeaders,
      websiteSignals: networkForensics.websiteSignals,
      observedFacts,
      analyticalConclusions,
      analysisNotes: String(analysisNotes || '').slice(0, 1000),
    };

    res.json({ investigation });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Forensic inspection failed.';
    const status = message.startsWith('Blocked') || message.startsWith('Invalid') ? 400 : 502;
    res.status(status).json({ error: message });
  }
});

apiRouter.post('/downloads/hash-lookup', scanLimiter, async (req, res) => {
  try {
    const { sha256, consentGranted } = req.body as {
      sha256?: string;
      consentGranted?: boolean;
    };
    if (!consentGranted) {
      res.status(403).json({
        error: 'Explicit user consent is required before sending a file hash to VirusTotal.',
      });
      return;
    }
    if (!sha256 || typeof sha256 !== 'string') {
      res.status(400).json({ error: 'SHA-256 hash is required.' });
      return;
    }
    const result = await lookupVirusTotalFileHash(sha256);
    res.json(result);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Hash lookup failed.',
    });
  }
});

apiRouter.get('/radar/indicators', scanLimiter, async (_req, res) => {
  const data = await fetchPublicThreatRadarFeed();
  res.json(data);
});

apiRouter.post('/ai/analyze', aiLimiter, async (req, res) => {
  try {
    const {
      question,
      language = 'en',
      consentGranted = false,
      mode = 'beginner',
      scanContext,
    } = req.body as {
      question?: string;
      language?: AppLanguage;
      consentGranted?: boolean;
      mode?: 'beginner' | 'expert';
      scanContext?: unknown;
    };

    if (!question || typeof question !== 'string') {
      res.status(400).json({ error: 'Question text is required.' });
      return;
    }

    const analysis = await analyzeWithSentinelAi({
      question,
      language,
      consentGranted: Boolean(consentGranted),
      mode: mode === 'expert' ? 'expert' : 'beginner',
      scanContext,
    });
    res.json({ analysis });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Sentinel AI request failed.';
    const status = message.includes('consent') ? 403 : message.includes('GEMINI_API_KEY') ? 503 : 500;
    res.status(status).json({ error: message });
  }
});
