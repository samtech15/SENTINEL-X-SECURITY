import fs from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { verifyExtensionDist } from '../scripts/verify-extension.mjs';
import { correlateThreatIntelligence } from '../src/intelligence/correlationEngine';

const ROOT_DIR = path.resolve(process.cwd());
const PUBLIC_MANIFEST_PATH = path.join(ROOT_DIR, 'public/manifest.json');
const DIST_EXT_DIR = path.join(ROOT_DIR, 'dist-extension');
const DIST_WEB_DIR = path.join(ROOT_DIR, 'dist');

describe('Chromium Manifest V3 Integrity & Extension Distribution', () => {
  it('validates public/manifest.json syntax, MV3 schema, permissions, and zero UTF-8 BOM', () => {
    expect(fs.existsSync(PUBLIC_MANIFEST_PATH)).toBe(true);
    const rawBuf = fs.readFileSync(PUBLIC_MANIFEST_PATH);

    // Ensure no UTF-8 BOM (EF BB BF) which breaks Chromium manifest parsing
    expect(rawBuf[0] === 0xef && rawBuf[1] === 0xbb && rawBuf[2] === 0xbf).toBe(false);

    const manifest = JSON.parse(rawBuf.toString('utf8'));
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.name).toBe('SENTINEL X SECURITY');
    expect(manifest.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(manifest.action?.default_popup).toBe('popup.html');
    expect(manifest.background?.service_worker).toBe('background.js');
    expect(manifest.background?.type).toBe('module');
    expect(Array.isArray(manifest.content_scripts)).toBe(true);
    expect(manifest.content_scripts[0]?.js).toContain('content.js');

    // Verify only necessary, valid MV3 permissions are declared
    expect(manifest.permissions).toEqual([
      'storage',
      'tabs',
      'downloads',
      'contextMenus',
      'notifications',
      'activeTab',
      'declarativeNetRequest',
    ]);
    expect(manifest.optional_permissions).toEqual(['cookies', 'management']);
    expect(manifest.host_permissions).toEqual(['http://*/*', 'https://*/*']);

    // Disallow deprecated MV2 keys
    expect(manifest.browser_action).toBeUndefined();
    expect(manifest.page_action).toBeUndefined();
    expect(manifest.background?.scripts).toBeUndefined();
  });

  it('verifies every manifest resource, icon PNG signature, and compiled script in dist-extension/', () => {
    const summary = verifyExtensionDist(DIST_EXT_DIR);
    expect(summary.manifestVersion).toBe(3);
    expect(summary.name).toBe('SENTINEL X SECURITY');
    expect(fs.existsSync(path.join(DIST_EXT_DIR, 'manifest.json'))).toBe(true);
    expect(fs.existsSync(path.join(DIST_EXT_DIR, 'background.js'))).toBe(true);
    expect(fs.existsSync(path.join(DIST_EXT_DIR, 'content.js'))).toBe(true);
    expect(fs.existsSync(path.join(DIST_EXT_DIR, 'popup.html'))).toBe(true);
    expect(fs.existsSync(path.join(DIST_EXT_DIR, 'index.html'))).toBe(true);

    if (fs.existsSync(DIST_WEB_DIR)) {
      expect(fs.existsSync(path.join(DIST_WEB_DIR, 'manifest.json'))).toBe(false);
    }
  });

  it('formats DOM brand impersonation alerts cleanly without double-wrapping sentences', () => {
    const result = correlateThreatIntelligence({
      targetUrl: 'https://account-check-example.com/login',
      sensitivity: 'balanced',
      whitelist: [],
      blacklist: [],
      externalProviders: [],
      websiteSignals: {
        url: 'https://account-check-example.com/login',
        mixedContentItems: [],
        insecureForms: [],
        thirdPartyScripts: [],
        suspiciousIframes: [],
        riskyExternalLinks: [],
        brandImpersonationHint:
          'Page requests credentials or payment details while referencing "paypal" on non-official domain "account-check-example.com".',
      },
    });
    const brandEvidence = result.evidence.find((e) =>
      e.dedupeKey.startsWith('dom-brand-impersonation:')
    );
    expect(brandEvidence).toBeDefined();
    expect(brandEvidence?.title).toBe('Credential form mimics protected brand');
    expect(brandEvidence?.evidence).toContain('referencing "paypal"');
  });
});
