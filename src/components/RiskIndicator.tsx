import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';
import type { RiskLevel } from '../types/security';

interface RiskIndicatorProps {
  level: RiskLevel;
  label?: string;
}

const RISK_STYLES: Record<RiskLevel, { color: string; text: string; Icon: React.ComponentType<{ className?: string }> }> = {
  SAFE_SIGNALS: {
    color: 'text-[#15996C] dark:text-[#23D69A]',
    text: 'Safe Signals',
    Icon: CheckCircle2,
  },
  LOW_RISK: {
    color: 'text-[#0099C7] dark:text-[#20CFFF]',
    text: 'Low Risk',
    Icon: Info,
  },
  MEDIUM_RISK: {
    color: 'text-[#C87B12] dark:text-[#FFB547]',
    text: 'Medium Risk',
    Icon: AlertTriangle,
  },
  HIGH_RISK: {
    color: 'text-[#D92D47] dark:text-[#FF4D65]',
    text: 'High Risk',
    Icon: ShieldAlert,
  },
  CRITICAL_RISK: {
    color: 'text-[#D92D47] dark:text-[#FF4D65]',
    text: 'Critical Risk',
    Icon: AlertOctagon,
  },
};

export const RiskIndicator: React.FC<RiskIndicatorProps> = ({ level, label }) => {
  const { color, text, Icon } = RISK_STYLES[level];
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold whitespace-nowrap ${color}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{label ?? text}</span>
    </span>
  );
};
