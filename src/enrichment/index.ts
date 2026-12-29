import type { FindingRow, ParsedPackage, ScanSummary } from '../types';
import { fetchDepsDevLicenses } from './depsdev';
import { loadCisaKevSet } from './kev';
import { pkgMapKey, queryOsvVulnerabilities } from './osv';
import { classifySpdxExpression } from './spdx-eval';
import { evaluateVexAndSummary } from './vex';

export interface EnrichOptions {
  autoMuteDevDependencies: boolean;
  scannedFiles: string[];
  fetchImpl?: typeof fetch;
}

export async function enrichAndEvaluate(
  packages: ParsedPackage[],
  options: EnrichOptions
): Promise<{ rows: FindingRow[]; summary: ScanSummary; kevCatalogVersion: string }> {
  const started = Date.now();
  const fetchImpl = options.fetchImpl ?? fetch;

  const [kevResult, depsDevResult] = await Promise.all([
    loadCisaKevSet(fetchImpl),
    fetchDepsDevLicenses(packages, fetchImpl),
  ]);
  const osvResult = await queryOsvVulnerabilities(packages, kevResult.cveSet, fetchImpl);

  const degradedSources: string[] = [];
  if (osvResult.degraded) degradedSources.push('osv.dev');
  if (depsDevResult.degraded) degradedSources.push('deps.dev');

  const rawRows: FindingRow[] = packages.map((pkg) => {
    const key = pkgMapKey(pkg);
    const depsDevLicense = depsDevResult.licensesByPkgKey.get(key);
    const spdxLicense = pkg.declaredLicense ?? depsDevLicense;
    const licenseSource = pkg.declaredLicense
      ? 'lockfile'
      : depsDevLicense
        ? 'deps_dev'
        : 'unknown';
    const riskTier = classifySpdxExpression(spdxLicense);
    const vulns = osvResult.vulnsByPkgKey.get(key) ?? [];
    const fixedVersions = vulns.map((v) => v.fixedVersion).filter((v): v is string => Boolean(v));

    return {
      ecosystem: pkg.ecosystem,
      packageName: pkg.name,
      version: pkg.version,
      scope: pkg.scope,
      purl: pkg.purl,
      sourceFiles: pkg.sourceFile ? pkg.sourceFile.split(', ') : [],
      spdxLicense,
      declaredLicense: pkg.declaredLicense,
      licenseSource,
      riskTier,
      vulnerabilities: vulns,
      cveCount: vulns.length,
      activeCveCount: vulns.length,
      highCveCount: 0,
      activeHighCveCount: 0,
      criticalCveCount: 0,
      activeCriticalCveCount: 0,
      kevCount: 0,
      activeKevCount: 0,
      isKev: false,
      remediationTarget: fixedVersions.length > 0 ? fixedVersions[fixedVersions.length - 1] : undefined,
      isVexMuted: false,
      statusBadge: 'pass',
    };
  });

  const evaluated = evaluateVexAndSummary(rawRows, {
    autoMuteDevDependencies: options.autoMuteDevDependencies,
    scannedFiles: options.scannedFiles,
    scanDurationMs: Date.now() - started,
    enrichmentDegraded: degradedSources.length > 0,
    degradedSources,
  });

  return {
    rows: evaluated.rows,
    summary: evaluated.summary,
    kevCatalogVersion: kevResult.catalogVersion,
  };
}
