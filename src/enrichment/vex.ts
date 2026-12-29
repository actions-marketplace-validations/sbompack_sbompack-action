import type {
  FindingRow,
  RiskLight,
  ScanSummary,
  StatusBadge,
  VulnerabilityFinding,
} from '../types';

const DEFAULT_DEV_IMPACT =
  'devDependency / test-only component excluded from shipped production artifact.';

export function evaluateVexAndSummary(
  rows: FindingRow[],
  options: {
    autoMuteDevDependencies: boolean;
    scannedFiles: string[];
    scanDurationMs: number;
    enrichmentDegraded: boolean;
    degradedSources: string[];
  }
): { rows: FindingRow[]; summary: ScanSummary } {
  let prodCount = 0;
  let devCount = 0;
  let mappedLicenseCount = 0;
  let permissiveCount = 0;
  let weakCopyleftCount = 0;
  let strongCopyleftCount = 0;
  let unknownLicenseCount = 0;

  let totalCveCount = 0;
  let activeCveCount = 0;
  let activeHighCveCount = 0;
  let activeCriticalCveCount = 0;
  let activeKevCount = 0;
  let rawHighCveCount = 0;
  let rawKevCount = 0;
  let mutedCount = 0;

  const evaluatedRows: FindingRow[] = [];

  for (const row of rows) {
    if (row.scope === 'dev') devCount += 1;
    else prodCount += 1;

    if (
      row.spdxLicense &&
      !['NOASSERTION', 'NONE', 'UNKNOWN', 'UNLICENSED'].includes(row.spdxLicense.trim().toUpperCase())
    ) {
      mappedLicenseCount += 1;
    }

    if (row.riskTier === 'Permissive') permissiveCount += 1;
    else if (row.riskTier === 'Weak Copyleft') weakCopyleftCount += 1;
    else if (row.riskTier === 'Strong Copyleft') strongCopyleftCount += 1;
    else unknownLicenseCount += 1;

    let rowActiveVulns = 0;
    let rowHighTotal = 0;
    let rowActiveHigh = 0;
    let rowCritTotal = 0;
    let rowActiveCrit = 0;
    let rowKevTotal = 0;
    let rowActiveKev = 0;

    const evaluatedVulns: VulnerabilityFinding[] = [];
    for (const vuln of row.vulnerabilities) {
      totalCveCount += 1;
      const isCrit = vuln.severity === 'CRITICAL';
      const isHighOrCrit = isCrit || vuln.severity === 'HIGH';
      if (isCrit) rowCritTotal += 1;
      if (isHighOrCrit) {
        rowHighTotal += 1;
        rawHighCveCount += 1;
      }
      if (vuln.isKev) {
        rowKevTotal += 1;
        rawKevCount += 1;
      }

      const muted = options.autoMuteDevDependencies && row.scope === 'dev';
      const nextVuln: VulnerabilityFinding = {
        ...vuln,
        isMuted: muted,
        vexStatus: muted ? 'not_affected' : 'affected',
        vexJustification: muted ? 'component_not_present' : undefined,
        vexImpactStatement: muted ? DEFAULT_DEV_IMPACT : undefined,
      };
      evaluatedVulns.push(nextVuln);

      if (muted) {
        mutedCount += 1;
      } else {
        rowActiveVulns += 1;
        activeCveCount += 1;
        if (isCrit) {
          rowActiveCrit += 1;
          activeCriticalCveCount += 1;
        }
        if (isHighOrCrit) {
          rowActiveHigh += 1;
          activeHighCveCount += 1;
        }
        if (vuln.isKev) {
          rowActiveKev += 1;
          activeKevCount += 1;
        }
      }
    }

    const isVexMuted = evaluatedVulns.length > 0 && rowActiveVulns === 0;
    let statusBadge: StatusBadge;
    if (rowActiveHigh > 0 || rowActiveKev > 0 || rowActiveVulns > 0) statusBadge = 'risk';
    else if (isVexMuted) statusBadge = 'muted';
    else if (row.riskTier === 'Strong Copyleft' || row.riskTier === 'Weak Copyleft' || row.riskTier === 'Unknown') {
      statusBadge = 'warn';
    } else {
      statusBadge = 'pass';
    }

    evaluatedRows.push({
      ...row,
      vulnerabilities: evaluatedVulns,
      cveCount: evaluatedVulns.length,
      activeCveCount: rowActiveVulns,
      highCveCount: rowHighTotal,
      activeHighCveCount: rowActiveHigh,
      criticalCveCount: rowCritTotal,
      activeCriticalCveCount: rowActiveCrit,
      kevCount: rowKevTotal,
      activeKevCount: rowActiveKev,
      isKev: rowActiveKev > 0,
      isVexMuted,
      statusBadge,
    });
  }

  const packageCount = evaluatedRows.length;
  const licenseCoveragePct =
    packageCount > 0 ? Math.round((mappedLicenseCount / packageCount) * 10000) / 100 : 0;

  let copyleftRiskLevel: RiskLight;
  if (strongCopyleftCount > 0) copyleftRiskLevel = 'red';
  else if (weakCopyleftCount > 0 || unknownLicenseCount > 0) copyleftRiskLevel = 'amber';
  else copyleftRiskLevel = 'green';

  let overallRiskLevel: RiskLight;
  if (strongCopyleftCount > 0 || activeKevCount > 0 || activeHighCveCount > 0) {
    overallRiskLevel = 'red';
  } else if (weakCopyleftCount > 0 || unknownLicenseCount > 0 || activeCveCount > 0) {
    overallRiskLevel = 'amber';
  } else {
    overallRiskLevel = 'green';
  }

  return {
    rows: evaluatedRows,
    summary: {
      packageCount,
      prodCount,
      devCount,
      licenseCoveragePct,
      permissiveCount,
      weakCopyleftCount,
      strongCopyleftCount,
      copyleftCount: weakCopyleftCount + strongCopyleftCount,
      unknownLicenseCount,
      totalCveCount,
      activeCveCount,
      highCveCount: activeHighCveCount,
      criticalCveCount: activeCriticalCveCount,
      kevCount: activeKevCount,
      mutedCount,
      rawHighCveCount,
      rawKevCount,
      copyleftRiskLevel,
      overallRiskLevel,
      scanDurationMs: Math.max(1, options.scanDurationMs),
      scannedFiles: options.scannedFiles,
      enrichmentDegraded: options.enrichmentDegraded,
      degradedSources: options.degradedSources,
    },
  };
}
