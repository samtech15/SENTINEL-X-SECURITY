import type { DownloadInspectionRecord, RiskLevel, ScanStatus } from '../types/security';

const RISKY_EXTENSIONS = new Set([
  'exe', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf',
  'scr', 'hta', 'com', 'pif', 'reg', 'iso', 'img', 'dmg', 'pkg', 'apk', 'jar', 'dll',
]);

const BENIGN_DECOY_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'zip', 'rar', 'csv',
]);

export interface MagicByteInspection {
  signatureLabel: string | null;
  isExecutableBinary: boolean;
  isScriptPayload: boolean;
  signatureMismatch: boolean;
  indicator: string | null;
}

export async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  throw new Error('Web Crypto SHA-256 digest unavailable in this environment');
}

export function inspectFileMagicBytes(buffer: ArrayBuffer, extension: string): MagicByteInspection {
  const bytes = new Uint8Array(buffer.slice(0, 64));
  const ext = extension.toLowerCase();

  if (bytes.length < 2) {
    return {
      signatureLabel: null,
      isExecutableBinary: false,
      isScriptPayload: false,
      signatureMismatch: false,
      indicator: null,
    };
  }

  let signatureLabel: string | null = null;
  let isExecutableBinary = false;
  let isScriptPayload = false;
  let expectedExts: string[] = [];

  if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
    signatureLabel = 'Windows PE Executable / DLL (MZ)';
    isExecutableBinary = true;
    expectedExts = ['exe', 'dll', 'scr', 'sys', 'com', 'ocx', 'cpl'];
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    signatureLabel = 'Linux / Unix ELF Executable';
    isExecutableBinary = true;
    expectedExts = ['elf', 'so', 'bin', 'out', ''];
  } else if (
    bytes.length >= 4 &&
    ((bytes[0] === 0xfe && bytes[1] === 0xed && bytes[2] === 0xfa && (bytes[3] === 0xce || bytes[3] === 0xcf)) ||
      ((bytes[0] === 0xce || bytes[0] === 0xcf) && bytes[1] === 0xfa && bytes[2] === 0xed && bytes[3] === 0xfe) ||
      (bytes[0] === 0xca && bytes[1] === 0xfe && bytes[2] === 0xba && bytes[3] === 0xbe))
  ) {
    signatureLabel = 'macOS Mach-O Binary / Java Class';
    isExecutableBinary = true;
    expectedExts = ['dylib', 'bundle', 'class', 'bin', ''];
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x25 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x44 &&
    bytes[3] === 0x46
  ) {
    signatureLabel = 'PDF Document (%PDF)';
    expectedExts = ['pdf'];
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x50 &&
    bytes[1] === 0x4b &&
    bytes[2] === 0x03 &&
    bytes[3] === 0x04
  ) {
    signatureLabel = 'ZIP / OOXML / JAR / APK Archive (PK)';
    expectedExts = ['zip', 'docx', 'xlsx', 'pptx', 'jar', 'apk', 'odt', 'ods', 'xpi', 'crx'];
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    signatureLabel = 'PNG Image';
    expectedExts = ['png'];
  } else if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    signatureLabel = 'JPEG Image';
    expectedExts = ['jpg', 'jpeg'];
  } else if (
    bytes.length >= 4 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x61 &&
    bytes[2] === 0x72 &&
    bytes[3] === 0x21
  ) {
    signatureLabel = 'RAR Archive (Rar!)';
    expectedExts = ['rar'];
  } else if (
    bytes.length >= 6 &&
    bytes[0] === 0x37 &&
    bytes[1] === 0x7a &&
    bytes[2] === 0xbc &&
    bytes[3] === 0xaf &&
    bytes[4] === 0x27 &&
    bytes[5] === 0x1c
  ) {
    signatureLabel = '7-Zip Archive';
    expectedExts = ['7z'];
  } else if (bytes[0] === 0x23 && bytes[1] === 0x21) {
    signatureLabel = 'Executable Script Shebang (#!)';
    isScriptPayload = true;
    expectedExts = ['sh', 'bash', 'py', 'pl', 'rb', ''];
  } else {
    let textHead = '';
    for (let i = 0; i < bytes.length; i += 1) {
      textHead += String.fromCharCode(bytes[i]);
    }
    const trimmed = textHead.trimStart().toLowerCase();
    if (trimmed.startsWith('<svg') || trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html') || trimmed.startsWith('<script')) {
      signatureLabel = 'HTML / SVG Active Markup';
      isScriptPayload = trimmed.includes('<script') || trimmed.startsWith('<svg');
      expectedExts = ['html', 'htm', 'svg', 'xhtml'];
    }
  }

  let signatureMismatch = false;
  let indicator: string | null = null;

  if (isExecutableBinary && ext && !expectedExts.includes(ext)) {
    signatureMismatch = true;
    indicator = `Binary header spoofing detected: file header is "${signatureLabel}" despite claiming ".${ext}" extension.`;
  } else if (isScriptPayload && ext && !expectedExts.includes(ext) && BENIGN_DECOY_EXTENSIONS.has(ext)) {
    signatureMismatch = true;
    indicator = `Active script/markup header ("${signatureLabel}") disguised under ".${ext}" filename.`;
  } else if (signatureLabel && ext && expectedExts.length > 0 && !expectedExts.includes(ext) && BENIGN_DECOY_EXTENSIONS.has(ext)) {
    signatureMismatch = true;
    indicator = `File header (${signatureLabel}) does not match declared ".${ext}" extension.`;
  }

  return {
    signatureLabel,
    isExecutableBinary,
    isScriptPayload,
    signatureMismatch,
    indicator,
  };
}

export function analyzeFilenameExtensions(filename: string): {
  extension: string;
  riskyExtension: boolean;
  doubleExtensionDetected: boolean;
  indicators: string[];
} {
  const clean = filename.trim().split(/[\\/]/).pop() ?? filename.trim();
  const parts = clean.toLowerCase().split('.').filter(Boolean);
  const indicators: string[] = [];

  if (parts.length < 2) {
    return { extension: '', riskyExtension: false, doubleExtensionDetected: false, indicators };
  }

  const finalExt = parts[parts.length - 1];
  const prevExt = parts.length >= 3 ? parts[parts.length - 2] : '';

  const riskyExtension = RISKY_EXTENSIONS.has(finalExt);
  const doubleExtensionDetected =
    parts.length >= 3 && riskyExtension && BENIGN_DECOY_EXTENSIONS.has(prevExt);

  if (doubleExtensionDetected) {
    indicators.push(
      `Double-extension spoofing detected (.${prevExt}.${finalExt}) designed to disguise an executable payload.`
    );
  } else if (riskyExtension) {
    indicators.push(`High-risk executable or script extension (.${finalExt}).`);
  }

  // Right-to-left override (RLO) filename spoofing check
  if (clean.includes('\u202e')) {
    indicators.push('Unicode Right-to-Left Override (U+202E) character detected in filename.');
  }

  return { extension: finalExt, riskyExtension, doubleExtensionDetected, indicators };
}

export async function inspectDownloadItem(input: {
  filename: string;
  url: string;
  mimeType: string;
  sizeBytes: number;
  fileBuffer?: ArrayBuffer;
}): Promise<DownloadInspectionRecord> {
  const extCheck = analyzeFilenameExtensions(input.filename);
  const indicators = [...extCheck.indicators];

  let sha256: string | null = null;
  let detectedSignature: string | null = null;
  let signatureMismatch = false;
  let hiddenExecutable = false;

  if (input.fileBuffer) {
    try {
      sha256 = await computeSha256Hex(input.fileBuffer);
    } catch {
      sha256 = null;
    }

    const magic = inspectFileMagicBytes(input.fileBuffer, extCheck.extension);
    detectedSignature = magic.signatureLabel;
    signatureMismatch = magic.signatureMismatch;
    hiddenExecutable = magic.signatureMismatch && (magic.isExecutableBinary || magic.isScriptPayload);
    if (magic.indicator) {
      indicators.push(magic.indicator);
    }
  }

  if (input.url.toLowerCase().startsWith('http://')) {
    indicators.push('File downloaded over unencrypted HTTP transport (tampering risk in transit).');
  }

  if (
    extCheck.riskyExtension &&
    input.mimeType &&
    (input.mimeType.startsWith('text/plain') || input.mimeType === 'application/pdf')
  ) {
    indicators.push(`MIME type (${input.mimeType}) mismatches executable file extension (.${extCheck.extension}).`);
  }

  let riskLevel: RiskLevel = 'SAFE_SIGNALS';
  let riskScore = 5;
  let status: ScanStatus = 'NO_KNOWN_THREAT';

  if (extCheck.doubleExtensionDetected || input.filename.includes('\u202e') || hiddenExecutable) {
    riskLevel = 'CRITICAL_RISK';
    riskScore = 94;
    status = 'INCONCLUSIVE';
  } else if (extCheck.riskyExtension) {
    riskLevel = 'HIGH_RISK';
    riskScore = 76;
    status = 'INCONCLUSIVE';
  } else if (indicators.length > 0 || signatureMismatch) {
    riskLevel = 'MEDIUM_RISK';
    riskScore = 48;
    status = 'INCONCLUSIVE';
  } else if (!input.fileBuffer) {
    riskScore = 15;
    status = 'INCONCLUSIVE';
  }

  const recommendedAction =
    riskLevel === 'CRITICAL_RISK'
      ? 'Do not open or execute this file. Delete immediately and verify the sender.'
      : riskLevel === 'HIGH_RISK'
        ? 'Verify the publisher signature and run a local VirusTotal SHA-256 hash check before opening.'
        : riskLevel === 'MEDIUM_RISK'
          ? 'Verify integrity via HTTPS source or inspect the header mismatch before opening.'
          : 'No risky extension patterns or spoofed headers detected. Optional: verify SHA-256 reputation if downloaded from an untrusted source.';

  return {
    id: `dl-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    filename: input.filename,
    url: input.url,
    mimeType: input.mimeType || 'application/octet-stream',
    sizeBytes: input.sizeBytes,
    sha256,
    timestamp: new Date().toISOString(),
    riskLevel,
    riskScore,
    status,
    indicators,
    doubleExtensionDetected: extCheck.doubleExtensionDetected,
    riskyExtension: extCheck.riskyExtension,
    detectedSignature,
    signatureMismatch,
    vtHashChecked: false,
    recommendedAction,
    limitationNotice:
      'Download Guard inspects extensions, binary magic-byte headers, MIME mismatches, transport security, and optional SHA-256 hash reputation. Neither a harmless filename nor an unindexed SHA-256 hash guarantees a file is clean; files are never uploaded automatically.',
  };
}

export function buildDownloadAnalysisReport(record: DownloadInspectionRecord): string {
  return JSON.stringify(
    {
      product: 'SENTINEL X SECURITY — Advanced File Inspector Report',
      generatedAt: new Date().toISOString(),
      inspectionId: record.id,
      filename: record.filename,
      sourceUrl: record.url,
      mimeType: record.mimeType,
      sizeBytes: record.sizeBytes,
      sha256: record.sha256,
      detectedSignature: record.detectedSignature ?? 'Plain / Unclassified',
      signatureMismatch: Boolean(record.signatureMismatch),
      doubleExtensionDetected: record.doubleExtensionDetected,
      riskyExtension: record.riskyExtension,
      riskLevel: record.riskLevel,
      riskScore: record.riskScore ?? null,
      status: record.status,
      indicators: record.indicators,
      virusTotalHashChecked: record.vtHashChecked,
      virusTotalVerdict: record.vtDetectionSummary ?? 'Not queried',
      recommendedAction: record.recommendedAction,
      limitationNotice: record.limitationNotice,
    },
    null,
    2
  );
}
