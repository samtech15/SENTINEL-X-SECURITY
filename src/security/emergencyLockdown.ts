import type { SentinelSettings } from '../types/security';

export function activateEmergencyLockdown(current: SentinelSettings): SentinelSettings {
  if (current.emergencyLockdown?.active) {
    return current;
  }

  return {
    ...current,
    extensionEnabled: true,
    realTimeProtection: true,
    downloadProtection: true,
    trackerProtection: true,
    phishingDetection: true,
    externalThreatLookupsConsent: false,
    scanSensitivity: 'strict',
    notifyCriticalOnly: true,
    emergencyLockdown: {
      active: true,
      activatedAt: new Date().toISOString(),
      previousSettings: {
        extensionEnabled: current.extensionEnabled,
        realTimeProtection: current.realTimeProtection,
        downloadProtection: current.downloadProtection,
        trackerProtection: current.trackerProtection,
        phishingDetection: current.phishingDetection,
        externalThreatLookupsConsent: current.externalThreatLookupsConsent,
        scanSensitivity: current.scanSensitivity,
        notifyCriticalOnly: current.notifyCriticalOnly,
      },
    },
  };
}

export function restoreFromEmergencyLockdown(current: SentinelSettings): SentinelSettings {
  const snap = current.emergencyLockdown;
  if (!snap?.active || !snap.previousSettings) {
    return {
      ...current,
      emergencyLockdown: null,
    };
  }

  return {
    ...current,
    ...snap.previousSettings,
    emergencyLockdown: null,
  };
}
