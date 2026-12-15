import { describe, expect, it } from 'vitest';
import { analyzeFilenameExtensions, inspectDownloadItem } from '../src/downloads/downloadGuard';
import { buildPrivacySiteReport, classifyTrackerHost } from '../src/privacy/privacyShield';
import { buildSocEventFromScan } from '../src/security/socManager';
import { generateForensicCsv } from '../src/services/forensicsReportExport';
import { correlateThreatIntelligence } from '../src/intelligence/correlationEngine';
import type { ForensicInvestigation } from '../src/types/security';

describe('Download Guard Classification', () => {
  it('flags double-extension spoofing as CRITICAL_RISK', async () => {
    const ext = analyzeFilenameExtensions('Quarterly_Report.pdf.exe');
    expect(ext.doubleExtensionDetected).toBe(true);
    expect(ext.riskyExtension).toBe(true);

    const record = await inspectDownloadItem({
      filename: 'Quarterly_Report.pdf.exe',
      url: 'http://files-sim.sentinelx.test/Quarterly_Report.pdf.exe',
      mimeType: 'application/pdf',
      sizeBytes: 120400,
    });
    expect(record.riskLevel).toBe('CRITICAL_RISK');
    expect(record.indicators.length).toBeGreaterThanOrEqual(2);
  });

  it('detects Unicode RLO filename spoofing', () => {
    const ext = analyzeFilenameExtensions('invoice\u202egnp.exe');
    expect(ext.indicators.some((i) => i.includes('U+202E'))).toBe(true);
  });

  it('catches Windows PE executable magic bytes disguised as a .pdf file', async () => {
    const mzHeader = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]);
    const record = await inspectDownloadItem({
      filename: 'invoice_2026.pdf',
      url: 'local-file-inspection://browser',
      mimeType: 'application/pdf',
      sizeBytes: mzHeader.byteLength,
      fileBuffer: mzHeader.buffer,
    });
    expect(record.signatureMismatch).toBe(true);
    expect(record.detectedSignature).toContain('MZ');
    expect(record.riskLevel).toBe('CRITICAL_RISK');
  });
});

describe('Privacy Shield Tracker Intelligence', () => {
  it('classifies Disconnect-listed advertising and analytics domains and respects exceptions', () => {
    expect(classifyTrackerHost('stats.g.doubleclick.net').category).toBe('advertising');
    expect(classifyTrackerHost('www.google-analytics.com').category).toBe('analytics');

    const report = buildPrivacySiteReport({
      siteDomain: 'example.com',
      thirdPartyHosts: ['doubleclick.net', 'www.google-analytics.com', 'cdn.example.net'],
      trackerExceptions: ['google-analytics.com'],
      trackerProtectionEnabled: true,
    });

    expect(report.blockedRequests).toBe(1);
    expect(report.totalThirdPartyRequests).toBe(3);
  });
});

describe('SOC Event Deduplication & CSV Formula Safety', () => {
  it('prevents duplicate active SOC events for the same domain and severity', () => {
    const scan = correlateThreatIntelligence({
      targetUrl: 'https://phish-sim.sentinelx.test/login',
      sensitivity: 'balanced',
      whitelist: [],
      blacklist: [],
      externalProviders: [],
    });

    const first = buildSocEventFromScan(scan, []);
    expect(first).not.toBeNull();
    const second = buildSocEventFromScan(scan, first ? [first] : []);
    expect(second).toBeNull();
  });

  it('sanitizes formula-like strings in forensic CSV exports', () => {
    const scan = correlateThreatIntelligence({
      targetUrl: 'https://example.org',
      sensitivity: 'balanced',
      whitelist: [],
      blacklist: [],
      externalProviders: [],
    });
    const inv: ForensicInvestigation = {
      id: 'inv-test-1',
      timestamp: new Date().toISOString(),
      originalUrl: '=CMD()@evil',
      normalizedUrl: 'https://example.org',
      domain: 'example.org',
      scanResult: {
        ...scan,
        evidence: [
          {
            id: 'e1',
            dedupeKey: 'k1',
            source: 'local_heuristics',
            sourceLabel: 'Test',
            category: 'suspicious_domain',
            severity: 'LOW_RISK',
            confidence: 50,
            title: '=HYPERLINK("http://x")',
            evidence: 'test',
            observedFact: '+1+1',
            timestamp: new Date().toISOString(),
            providerStatus: 'ok',
            independent: true,
          },
        ],
      },
      redirectChain: [],
      redirectCount: 0,
      finalDestination: 'https://example.org',
      tlsInfo: { available: false, note: 'none' },
      dnsRdap: { available: false, aRecords: [], aaaaRecords: [], mxRecords: [], nsRecords: [], txtSummary: [], note: 'none' },
      securityHeaders: {
        available: false,
        strictTransportSecurity: null,
        contentSecurityPolicy: null,
        xFrameOptions: null,
        xContentTypeOptions: null,
        referrerPolicy: null,
        missingRecommended: [],
      },
      observedFacts: [],
      analyticalConclusions: [],
      analysisNotes: '',
    };

    const csv = generateForensicCsv(inv);
    expect(csv).toContain("\"'=HYPERLINK");
    expect(csv).toContain("\"'+1+1\"");
  });
});

describe('Emergency Lockdown & Restore', () => {
  it('enforces strict privacy posture and accurately restores prior settings', async () => {
    const { activateEmergencyLockdown, restoreFromEmergencyLockdown } = await import(
      '../src/security/emergencyLockdown'
    );
    const { DEFAULT_SETTINGS } = await import('../src/storage/settingsStore');

    const initial = {
      ...DEFAULT_SETTINGS,
      trackerProtection: false,
      externalThreatLookupsConsent: true,
      scanSensitivity: 'balanced' as const,
      notifyCriticalOnly: false,
    };

    const locked = activateEmergencyLockdown(initial);
    expect(locked.emergencyLockdown?.active).toBe(true);
    expect(locked.trackerProtection).toBe(true);
    expect(locked.externalThreatLookupsConsent).toBe(false);
    expect(locked.scanSensitivity).toBe('strict');
    expect(locked.notifyCriticalOnly).toBe(true);

    const restored = restoreFromEmergencyLockdown(locked);
    expect(restored.emergencyLockdown).toBeNull();
    expect(restored.trackerProtection).toBe(false);
    expect(restored.externalThreatLookupsConsent).toBe(true);
    expect(restored.scanSensitivity).toBe('balanced');
    expect(restored.notifyCriticalOnly).toBe(false);
  });
});

describe('Extension Security Auditor', () => {
  it('flags broad host permissions, sensitive APIs, and permission diffs', async () => {
    const { auditExtensionEntry, isBroadHostPermission } = await import(
      '../src/scanners/extensionAuditor'
    );

    expect(isBroadHostPermission('<all_urls>')).toBe(true);
    expect(isBroadHostPermission('https://example.com/*')).toBe(false);

    const record = auditExtensionEntry(
      {
        id: 'ext-test-1',
        name: 'Sample Helper',
        version: '1.2.0',
        enabled: true,
        installType: 'normal',
        permissions: ['debugger', 'cookies', 'storage'],
        hostPermissions: ['<all_urls>'],
      },
      ['storage']
    );

    expect(record.broadHostAccess).toBe(true);
    expect(record.riskScore).toBeGreaterThanOrEqual(70);
    expect(record.permissionChangesSinceLastAudit).toContain('+ Added: debugger');
    expect(record.permissionChangesSinceLastAudit).toContain('+ Added: cookies');
    expect(record.findings.some((f) => f.permission === 'debugger')).toBe(true);
  });
});

describe('Digital Forensics Timeline', () => {
  it('aggregates telemetry stores chronologically and filters by query/severity', async () => {
    const { buildForensicsTimeline, filterForensicsTimeline } = await import(
      '../src/security/forensicsTimeline'
    );

    const scan = correlateThreatIntelligence({
      targetUrl: 'https://phish-sim.sentinelx.test/login',
      sensitivity: 'balanced',
      whitelist: [],
      blacklist: [],
      externalProviders: [],
    });

    const events = buildForensicsTimeline({
      scans: [scan],
      investigations: [],
      downloads: [],
      privacyReports: [],
      socEvents: [],
      notifications: [],
      auditTrail: [],
    });

    expect(events.length).toBeGreaterThanOrEqual(1);
    const filtered = filterForensicsTimeline(events, {
      query: 'phish-sim',
      category: 'url_scan',
      severity: 'HIGH_RISK',
    });
    expect(filtered).toHaveLength(1);
    expect(filtered[0].target).toContain('phish-sim.sentinelx.test');
  });
});

