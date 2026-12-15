import type { RiskLevel } from '../types/security';

export interface RiskVisualPalette {
  hex: string;
  badgeHex: string;
  badgeTextHex: string;
  textClass: string;
  pillClass: string;
}

const PALETTES: Record<RiskLevel, RiskVisualPalette> = {
  SAFE_SIGNALS: {
    hex: '#23D69A',
    badgeHex: '#15996C',
    badgeTextHex: '#FFFFFF',
    textClass: 'text-[#15996C] dark:text-[#23D69A]',
    pillClass:
      'bg-[#15996C]/12 dark:bg-[#23D69A]/15 border-[#15996C]/35 dark:border-[#23D69A]/40 text-[#15996C] dark:text-[#23D69A]',
  },
  LOW_RISK: {
    hex: '#20CFFF',
    badgeHex: '#0099C7',
    badgeTextHex: '#FFFFFF',
    textClass: 'text-[#0099C7] dark:text-[#20CFFF]',
    pillClass:
      'bg-[#0099C7]/12 dark:bg-[#20CFFF]/15 border-[#0099C7]/35 dark:border-[#20CFFF]/40 text-[#0099C7] dark:text-[#20CFFF]',
  },
  MEDIUM_RISK: {
    hex: '#FFB547',
    badgeHex: '#C87B12',
    badgeTextHex: '#FFFFFF',
    textClass: 'text-[#C87B12] dark:text-[#FFB547]',
    pillClass:
      'bg-[#C87B12]/12 dark:bg-[#FFB547]/15 border-[#C87B12]/35 dark:border-[#FFB547]/40 text-[#C87B12] dark:text-[#FFB547]',
  },
  HIGH_RISK: {
    hex: '#FF4D65',
    badgeHex: '#D92D47',
    badgeTextHex: '#FFFFFF',
    textClass: 'text-[#D92D47] dark:text-[#FF4D65]',
    pillClass:
      'bg-[#D92D47]/12 dark:bg-[#FF4D65]/15 border-[#D92D47]/35 dark:border-[#FF4D65]/40 text-[#D92D47] dark:text-[#FF4D65]',
  },
  CRITICAL_RISK: {
    hex: '#FF4D65',
    badgeHex: '#B81D38',
    badgeTextHex: '#FFFFFF',
    textClass: 'text-[#D92D47] dark:text-[#FF4D65]',
    pillClass:
      'bg-[#D92D47]/12 dark:bg-[#FF4D65]/15 border-[#D92D47]/40 dark:border-[#FF4D65]/45 text-[#D92D47] dark:text-[#FF4D65]',
  },
};

export function calculateSafetyScore(riskScore: number | null | undefined): number {
  const safeRisk =
    typeof riskScore === 'number' && Number.isFinite(riskScore) ? riskScore : 0;
  return Math.max(0, Math.min(100, 100 - Math.round(safeRisk)));
}

export function getRiskVisualPalette(level: RiskLevel): RiskVisualPalette {
  return PALETTES[level] ?? PALETTES.SAFE_SIGNALS;
}

export function formatToolbarBadge(
  level: RiskLevel,
  riskScore: number | null | undefined
): {
  text: string;
  safetyScore: number;
  riskScore: number;
  color: string;
  textColor: string;
} {
  const safeRisk = Math.max(
    0,
    Math.min(100, Math.round(typeof riskScore === 'number' && Number.isFinite(riskScore) ? riskScore : 0))
  );
  const safetyScore = calculateSafetyScore(safeRisk);
  const palette = getRiskVisualPalette(level);
  return {
    text: `${safetyScore}%`,
    safetyScore,
    riskScore: safeRisk,
    color: palette.badgeHex,
    textColor: palette.badgeTextHex,
  };
}
