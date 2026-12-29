import type { ScanSummary } from '../types';

export interface ShieldsEndpointBadge {
  schemaVersion: 1;
  label: string;
  message: string;
  color: string;
  namedLogo?: string;
}

const COLOR_BY_RISK: Record<ScanSummary['overallRiskLevel'], string> = {
  green: '0D9488',
  amber: 'D97706',
  red: 'DC2626',
};

const LABEL_BY_RISK: Record<ScanSummary['overallRiskLevel'], string> = {
  green: 'PASS',
  amber: 'WARN',
  red: 'RISK',
};

export function buildShieldsBadgePayload(summary: ScanSummary): ShieldsEndpointBadge {
  const status = LABEL_BY_RISK[summary.overallRiskLevel];
  const parts = [status];
  if (summary.kevCount > 0) parts.push(`${summary.kevCount} KEV`);
  parts.push(`${summary.highCveCount} High CVE`);
  parts.push(`${summary.strongCopyleftCount} GPL/AGPL`);

  return {
    schemaVersion: 1,
    label: 'SBOMPack',
    message: parts.join(' | '),
    color: COLOR_BY_RISK[summary.overallRiskLevel],
  };
}
