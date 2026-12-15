import type {
  AuditedExtensionRecord,
  ExtensionPermissionFinding,
  RiskLevel,
} from '../types/security';

interface PermissionRule {
  severity: RiskLevel;
  category: ExtensionPermissionFinding['category'];
  explanation: string;
  weight: number;
}

const PERMISSION_CATALOG: Record<string, PermissionRule> = {
  debugger: {
    severity: 'CRITICAL_RISK',
    category: 'browser_api',
    explanation: 'Can attach Chrome DevTools Protocol to inspect or modify page memory, network payloads, and scripts.',
    weight: 45,
  },
  webrequestblocking: {
    severity: 'HIGH_RISK',
    category: 'network',
    explanation: 'Can intercept, block, or redirect live HTTP/HTTPS requests before they load.',
    weight: 28,
  },
  webrequest: {
    severity: 'MEDIUM_RISK',
    category: 'network',
    explanation: 'Can observe network request headers, URLs, and timing across permitted sites.',
    weight: 18,
  },
  nativemessaging: {
    severity: 'HIGH_RISK',
    category: 'browser_api',
    explanation: 'Can communicate with external native OS executables outside the browser sandbox.',
    weight: 30,
  },
  proxy: {
    severity: 'HIGH_RISK',
    category: 'network',
    explanation: 'Can alter browser proxy configuration and route network traffic through custom servers.',
    weight: 28,
  },
  cookies: {
    severity: 'HIGH_RISK',
    category: 'data_access',
    explanation: 'Can read or modify authentication cookies for permitted host origins.',
    weight: 24,
  },
  management: {
    severity: 'HIGH_RISK',
    category: 'browser_api',
    explanation: 'Can enumerate, enable, or disable other installed browser extensions.',
    weight: 22,
  },
  clipboardread: {
    severity: 'HIGH_RISK',
    category: 'data_access',
    explanation: 'Can read clipboard contents, which may include copied passwords, OTP codes, or wallet keys.',
    weight: 25,
  },
  history: {
    severity: 'MEDIUM_RISK',
    category: 'data_access',
    explanation: 'Can read and search your browser navigation history.',
    weight: 16,
  },
  downloads: {
    severity: 'MEDIUM_RISK',
    category: 'data_access',
    explanation: 'Can initiate, monitor, or open downloaded files.',
    weight: 14,
  },
  tabs: {
    severity: 'MEDIUM_RISK',
    category: 'data_access',
    explanation: 'Can inspect open tab URLs and page titles across browser windows.',
    weight: 12,
  },
  declarativenetrequest: {
    severity: 'LOW_RISK',
    category: 'network',
    explanation: 'Uses privacy-preserving declarative rules to block or redirect requests without reading payload bodies.',
    weight: 6,
  },
  declarativenetrequestwithhostaccess: {
    severity: 'MEDIUM_RISK',
    category: 'network',
    explanation: 'Applies declarative network rules requiring host pattern access.',
    weight: 12,
  },
  storage: {
    severity: 'LOW_RISK',
    category: 'browser_api',
    explanation: 'Stores extension preferences and cached telemetry locally.',
    weight: 2,
  },
  activetab: {
    severity: 'LOW_RISK',
    category: 'browser_api',
    explanation: 'Grants temporary access strictly to the current tab when the user clicks the extension.',
    weight: 3,
  },
  notifications: {
    severity: 'LOW_RISK',
    category: 'browser_api',
    explanation: 'Can display desktop browser notifications.',
    weight: 2,
  },
  contextmenus: {
    severity: 'LOW_RISK',
    category: 'browser_api',
    explanation: 'Adds right-click menu shortcuts.',
    weight: 2,
  },
};

const BROAD_HOST_PATTERNS = new Set([
  '<all_urls>',
  '*://*/*',
  'http://*/*',
  'https://*/*',
  '*://*',
]);

export function isBroadHostPermission(pattern: string): boolean {
  const clean = pattern.trim().toLowerCase();
  if (BROAD_HOST_PATTERNS.has(clean)) return true;
  return clean.includes('://*/*') || clean.startsWith('*://*.');
}

export function explainExtensionPermission(permission: string): ExtensionPermissionFinding {
  const clean = permission.trim();
  const key = clean.toLowerCase();
  const known = PERMISSION_CATALOG[key];
  if (known) {
    return {
      permission: clean,
      severity: known.severity,
      category: known.category,
      explanation: known.explanation,
    };
  }

  if (clean.includes('://') || clean === '<all_urls>') {
    const broad = isBroadHostPermission(clean);
    return {
      permission: clean,
      severity: broad ? 'HIGH_RISK' : 'MEDIUM_RISK',
      category: 'host_access',
      explanation: broad
        ? 'Broad host permission grants read/script injection access across all or nearly all websites.'
        : `Grants extension script/network access specifically on host pattern "${clean}".`,
    };
  }

  return {
    permission: clean,
    severity: 'LOW_RISK',
    category: 'browser_api',
    explanation: `Requests Chromium API permission "${clean}". Review whether this capability matches the extension's stated purpose.`,
  };
}

export function auditExtensionEntry(
  input: {
    id: string;
    name: string;
    version: string;
    enabled: boolean;
    installType: string;
    permissions?: string[];
    hostPermissions?: string[];
  },
  previousSnapshot?: string[]
): AuditedExtensionRecord {
  const permissions = Array.from(new Set(input.permissions ?? []));
  const hostPermissions = Array.from(new Set(input.hostPermissions ?? []));

  const findings: ExtensionPermissionFinding[] = [];
  let score = 0;

  for (const perm of permissions) {
    const rule = PERMISSION_CATALOG[perm.toLowerCase()];
    score += rule ? rule.weight : 5;
    findings.push(explainExtensionPermission(perm));
  }

  let broadHostAccess = false;
  for (const host of hostPermissions) {
    const broad = isBroadHostPermission(host);
    if (broad) broadHostAccess = true;
    score += broad ? 24 : 7;
    findings.push(explainExtensionPermission(host));
  }

  // Sideloaded / unpacked extensions warrant higher review scrutiny
  if (input.installType === 'development' || input.installType === 'sideload') {
    score += 12;
  }

  const riskScore = Math.min(100, Math.max(0, Math.round(score)));
  let riskLevel: RiskLevel = 'SAFE_SIGNALS';
  if (riskScore >= 80 || findings.some((f) => f.severity === 'CRITICAL_RISK')) {
    riskLevel = 'CRITICAL_RISK';
  } else if (riskScore >= 52 || (broadHostAccess && findings.some((f) => f.severity === 'HIGH_RISK'))) {
    riskLevel = 'HIGH_RISK';
  } else if (riskScore >= 26 || broadHostAccess) {
    riskLevel = 'MEDIUM_RISK';
  } else if (riskScore >= 8) {
    riskLevel = 'LOW_RISK';
  }

  const currentSet = new Set([...permissions, ...hostPermissions]);
  const prevSet = new Set(previousSnapshot ?? []);
  const permissionChangesSinceLastAudit = previousSnapshot
    ? Array.from(currentSet).filter((p) => !prevSet.has(p)).map((p) => `+ Added: ${p}`)
    : [];

  return {
    id: input.id,
    name: input.name,
    version: input.version,
    enabled: input.enabled,
    installType: input.installType,
    permissions,
    hostPermissions,
    riskScore,
    riskLevel,
    broadHostAccess,
    permissionChangesSinceLastAudit,
    findings,
  };
}
