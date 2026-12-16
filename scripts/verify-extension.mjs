import fs from 'fs';
import path from 'path';
import { pathToFileURL } from 'url';

export function verifyExtensionDist(extDir = path.resolve(process.cwd(), 'dist-extension')) {
  if (!fs.existsSync(extDir)) {
    throw new Error(`Extension output directory does not exist: ${extDir}`);
  }

  const manifestPath = path.join(extDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Manifest file is missing at extension root: ${manifestPath}`);
  }

  const rawBuf = fs.readFileSync(manifestPath);
  if (rawBuf.length >= 3 && rawBuf[0] === 0xef && rawBuf[1] === 0xbb && rawBuf[2] === 0xbf) {
    throw new Error('manifest.json contains a UTF-8 BOM, which can cause unreadable manifest errors.');
  }

  let manifest;
  try {
    manifest = JSON.parse(rawBuf.toString('utf8'));
  } catch (err) {
    throw new Error(
      `manifest.json contains invalid JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (manifest.manifest_version !== 3) {
    throw new Error(`Expected manifest_version 3, got ${String(manifest.manifest_version)}`);
  }

  const deprecatedMv2Keys = ['browser_action', 'page_action', 'content_security_policy'];
  for (const key of deprecatedMv2Keys) {
    if (key in manifest && typeof manifest[key] !== 'object') {
      throw new Error(`Deprecated or invalid MV2 manifest key "${key}" present in MV3 manifest.`);
    }
  }
  if (Array.isArray(manifest.background?.scripts) || 'persistent' in (manifest.background ?? {})) {
    throw new Error('Deprecated MV2 background.scripts / background.persistent detected.');
  }

  const allowedMv3Permissions = new Set([
    'storage',
    'tabs',
    'downloads',
    'contextMenus',
    'notifications',
    'activeTab',
    'declarativeNetRequest',
    'cookies',
    'management',
  ]);
  for (const perm of [...(manifest.permissions ?? []), ...(manifest.optional_permissions ?? [])]) {
    if (!allowedMv3Permissions.has(perm)) {
      throw new Error(`Unexpected or unverified MV3 permission "${perm}" in manifest.json.`);
    }
  }

  const assertFileExists = (relPath, label) => {
    const cleanRel = String(relPath).replace(/^\.\//, '');
    const fullPath = path.join(extDir, cleanRel);
    if (!fs.existsSync(fullPath)) {
      throw new Error(`Missing ${label} referenced by extension: ${cleanRel}`);
    }
    const stat = fs.statSync(fullPath);
    if (!stat.isFile() || stat.size === 0) {
      throw new Error(`Empty or invalid ${label}: ${cleanRel}`);
    }
    return fullPath;
  };

  const assertValidPng = (relPath, label) => {
    const fullPath = assertFileExists(relPath, label);
    const bytes = fs.readFileSync(fullPath);
    if (
      bytes.length < 24 ||
      bytes[0] !== 0x89 ||
      bytes[1] !== 0x50 ||
      bytes[2] !== 0x4e ||
      bytes[3] !== 0x47
    ) {
      throw new Error(`Invalid PNG header for ${label}: ${relPath}`);
    }
  };

  if (!manifest.icons || typeof manifest.icons !== 'object') {
    throw new Error('manifest.json is missing icons.');
  }
  for (const requiredSize of ['16', '48', '128']) {
    if (!manifest.icons[requiredSize]) {
      throw new Error(`manifest.json is missing required icon size ${requiredSize}.`);
    }
  }
  for (const [size, iconPath] of Object.entries(manifest.icons)) {
    assertValidPng(iconPath, `icons[${size}]`);
  }

  if (manifest.action?.default_icon) {
    for (const [size, iconPath] of Object.entries(manifest.action.default_icon)) {
      assertValidPng(iconPath, `action.default_icon[${size}]`);
    }
  }

  if (manifest.action?.default_popup) {
    assertFileExists(manifest.action.default_popup, 'action.default_popup');
  } else {
    throw new Error('manifest.json is missing action.default_popup.');
  }

  assertFileExists('index.html', 'dashboard entry index.html');

  if (!manifest.background?.service_worker) {
    throw new Error('manifest.json is missing background.service_worker.');
  }

  const visitedBgFiles = new Set();
  const verifyServiceWorkerChunk = (relFile, label) => {
    const cleanRel = String(relFile).replace(/^\.\//, '');
    if (visitedBgFiles.has(cleanRel)) return;
    visitedBgFiles.add(cleanRel);
    const chunkPath = assertFileExists(cleanRel, label);
    const code = fs.readFileSync(chunkPath, 'utf8');
    if (/\b(?:window|document|HTMLElement)\b/.test(code)) {
      throw new Error(
        `Service worker chunk ${cleanRel} references browser DOM globals (window/document), which fail in MV3 ServiceWorker.`
      );
    }
    for (const match of code.matchAll(/from\s*["'](\.[^"']+)["']/g)) {
      const resolvedRel = path.posix.normalize(
        path.posix.join(path.posix.dirname(cleanRel), match[1])
      );
      verifyServiceWorkerChunk(resolvedRel, `service_worker imported chunk (${resolvedRel})`);
    }
  };
  verifyServiceWorkerChunk(manifest.background.service_worker, 'background.service_worker');

  if (!Array.isArray(manifest.content_scripts) || manifest.content_scripts.length === 0) {
    throw new Error('manifest.json is missing content_scripts.');
  }
  const topLevelEsModulePattern =
    /(?:^|[;\r\n}])\s*(?:import\s*(?:[{*'"]|[\w$]+\s+from\b)|export\s*(?:[{*]|default\b|const\b|let\b|var\b|function\b|class\b))/;
  for (const cs of manifest.content_scripts) {
    for (const jsFile of cs.js ?? []) {
      const csPath = assertFileExists(jsFile, `content_script (${jsFile})`);
      const csCode = fs.readFileSync(csPath, 'utf8');
      if (topLevelEsModulePattern.test(csCode)) {
        throw new Error(
          `Content script ${jsFile} contains runtime ES module import/export syntax, which Chromium/Edge reject for classic content_scripts.`
        );
      }
    }
    for (const cssFile of cs.css ?? []) {
      assertFileExists(cssFile, `content_script CSS (${cssFile})`);
    }
  }

  for (const htmlFile of [manifest.action.default_popup, 'index.html']) {
    const htmlPath = path.join(extDir, htmlFile);
    const html = fs.readFileSync(htmlPath, 'utf8');
    for (const m of html.matchAll(/(?:src|href)=["']([^"']+)["']/g)) {
      const ref = m[1];
      if (/^https?:\/\//i.test(ref)) continue;
      assertFileExists(ref, `HTML asset in ${htmlFile} (${ref})`);
    }
  }

  return {
    extDir,
    manifestVersion: manifest.manifest_version,
    name: manifest.name,
    version: manifest.version,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const summary = verifyExtensionDist();
  console.log(
    `Verified MV${summary.manifestVersion} extension "${summary.name}" v${summary.version} in ${summary.extDir}`
  );
}
