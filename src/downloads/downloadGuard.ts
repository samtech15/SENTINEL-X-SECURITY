import type { DownloadInspectionRecord, RiskLevel, ScanStatus } from '../types/security';

const RISKY_EXTENSIONS = new Set([
  'exe', 'msi', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'js', 'jse', 'wsf',
  'scr', 'hta', 'com', 'pif', 'reg', 'iso', 'img', 'dmg', 'pkg', 'apk', 'jar', 'dll',
]);

const BENIGN_DECOY_EXTENSIONS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'jpg', 'jpeg', 'png', 'zip', 'rar', 'csv',
]);

export async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  throw new Error('Web Crypto SHA-256 digest unavailable in this environment');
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
  if (input.fileBuffer) {
    try {
      sha256 = await computeSha256Hex(input.fileBuffer);
    } catch {
      sha256 = null;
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
  let status: ScanStatus = 'NO_KNOWN_THREAT';

  if (extCheck.doubleExtensionDetected || input.filename.includes('\u202e')) {
    riskLevel = 'CRITICAL_RISK';
    status = 'INCONCLUSIVE';
  } else if (extCheck.riskyExtension) {
    riskLevel = 'HIGH_RISK';
    status = 'INCONCLUSIVE';
  } else if (indicators.length > 0) {
    riskLevel = 'MEDIUM_RISK';
    status = 'INCONCLUSIVE';
  }

  const recommendedAction =
    riskLevel === 'CRITICAL_RISK'
      ? 'Do not open or execute this file. Delete immediately and verify the sender.'
      : riskLevel === 'HIGH_RISK'
        ? 'Verify the publisher signature and run a local VirusTotal SHA-256 hash check before opening.'
        : riskLevel === 'MEDIUM_RISK'
          ? 'Verify integrity via HTTPS source before opening.'
          : 'No risky extension patterns detected. Optional: verify SHA-256 reputation if downloaded from an untrusted source.';

  return {
    id: `dl-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    filename: input.filename,
    url: input.url,
    mimeType: input.mimeType || 'application/octet-stream',
    sizeBytes: input.sizeBytes,
    sha256,
    timestamp: new Date().toISOString(),
    riskLevel,
    status,
    indicators,
    doubleExtensionDetected: extCheck.doubleExtensionDetected,
    riskyExtension: extCheck.riskyExtension,
    vtHashChecked: false,
    recommendedAction,
    limitationNotice:
      'Download Guard inspects extensions, MIME mismatches, transport security, and optional SHA-256 hash reputation. It does not perform local antivirus binary scanning, and files are never uploaded automatically.',
  };
}
