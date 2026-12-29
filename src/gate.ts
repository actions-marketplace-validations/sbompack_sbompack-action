import type { DiffSummary, FailOnLevel, FailOnScope, GateDecision, ScanSummary } from './types';

export function evaluateGate(options: {
  failOn: FailOnLevel;
  failOnScope: FailOnScope;
  summary: ScanSummary;
  diff: DiffSummary;
}): GateDecision {
  const { failOn, failOnScope, summary, diff } = options;
  if (failOn === 'none') {
    return { failed: false, matchedCount: 0 };
  }

  const useIntroduced = failOnScope === 'introduced' && diff.isPullRequest;

  const kevCount = useIntroduced
    ? diff.introducedVulnerabilities.filter((v) => v.isKev).length
    : summary.kevCount;

  const criticalCount = useIntroduced
    ? diff.introducedVulnerabilities.filter((v) => v.severity === 'CRITICAL').length
    : summary.criticalCveCount;

  const highOrCritCount = useIntroduced
    ? diff.introducedVulnerabilities.filter(
        (v) => v.severity === 'CRITICAL' || v.severity === 'HIGH'
      ).length
    : summary.highCveCount;

  const strongCopyleftCount = useIntroduced
    ? diff.introducedStrongCopyleft.length
    : summary.strongCopyleftCount;

  const scopeLabel = useIntroduced ? 'PR-introduced' : 'repository';

  switch (failOn) {
    case 'kev':
      return kevCount > 0
        ? {
            failed: true,
            matchedCount: kevCount,
            reason: `Policy gate failed (fail-on=kev): ${kevCount} active ${scopeLabel} CISA KEV vulnerability finding(s).`,
          }
        : { failed: false, matchedCount: 0 };

    case 'critical':
      return criticalCount > 0 || kevCount > 0
        ? {
            failed: true,
            matchedCount: Math.max(criticalCount, kevCount),
            reason: `Policy gate failed (fail-on=critical): ${criticalCount} CRITICAL / ${kevCount} KEV ${scopeLabel} finding(s).`,
          }
        : { failed: false, matchedCount: 0 };

    case 'high':
      return highOrCritCount > 0 || kevCount > 0
        ? {
            failed: true,
            matchedCount: highOrCritCount,
            reason: `Policy gate failed (fail-on=high): ${highOrCritCount} HIGH/CRITICAL (${kevCount} KEV) ${scopeLabel} finding(s).`,
          }
        : { failed: false, matchedCount: 0 };

    case 'copyleft':
      return strongCopyleftCount > 0
        ? {
            failed: true,
            matchedCount: strongCopyleftCount,
            reason: `Policy gate failed (fail-on=copyleft): ${strongCopyleftCount} ${scopeLabel} Strong Copyleft (GPL/AGPL) package(s).`,
          }
        : { failed: false, matchedCount: 0 };

    case 'high-or-copyleft': {
      const total = highOrCritCount + strongCopyleftCount;
      return total > 0 || kevCount > 0
        ? {
            failed: true,
            matchedCount: Math.max(total, kevCount),
            reason: `Policy gate failed (fail-on=high-or-copyleft): ${highOrCritCount} HIGH/CRITICAL CVE(s), ${kevCount} KEV, and ${strongCopyleftCount} Strong Copyleft package(s) in ${scopeLabel} scope.`,
          }
        : { failed: false, matchedCount: 0 };
    }
  }
}
