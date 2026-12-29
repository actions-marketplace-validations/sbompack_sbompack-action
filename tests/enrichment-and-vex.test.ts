import { describe, expect, it } from 'vitest';
import { enrichAndEvaluate } from '../src/enrichment';
import { classifySpdxExpression } from '../src/enrichment/spdx-eval';
import type { ParsedPackage } from '../src/types';

describe('SPDX license risk classifier', () => {
  it('evaluates single licenses and complex AND/OR/WITH expressions with SBOMPack parity', () => {
    expect(classifySpdxExpression('MIT')).toBe('Permissive');
    expect(classifySpdxExpression('Apache-2.0 WITH LLVM-exception')).toBe('Permissive');
    expect(classifySpdxExpression('LGPL-2.1-only')).toBe('Weak Copyleft');
    expect(classifySpdxExpression('GPL-3.0-or-later')).toBe('Strong Copyleft');
    expect(classifySpdxExpression('AGPL-3.0-only')).toBe('Strong Copyleft');
    expect(classifySpdxExpression('MIT OR GPL-3.0-only')).toBe('Permissive');
    expect(classifySpdxExpression('MIT AND AGPL-3.0-only')).toBe('Strong Copyleft');
    expect(classifySpdxExpression('(Apache-2.0 OR MPL-2.0) AND MIT')).toBe('Permissive');
    expect(classifySpdxExpression('(GPL-3.0-only AND MIT) OR LGPL-3.0-only')).toBe('Weak Copyleft');
    expect(classifySpdxExpression('NOASSERTION')).toBe('Unknown');
    expect(classifySpdxExpression(undefined)).toBe('Unknown');
  });
});

describe('Local-first OSV + deps.dev + CISA KEV enrichment and OpenVEX dev-mute', () => {
  const samplePackages: ParsedPackage[] = [
    {
      ecosystem: 'npm',
      name: 'prod-vuln-pkg',
      version: '1.0.0',
      scope: 'prod',
      purl: 'pkg:npm/prod-vuln-pkg@1.0.0',
      declaredLicense: 'MIT',
      sourceFile: 'package-lock.json',
    },
    {
      ecosystem: 'npm',
      name: 'dev-only-vuln',
      version: '2.0.0',
      scope: 'dev',
      purl: 'pkg:npm/dev-only-vuln@2.0.0',
      declaredLicense: 'MIT',
      sourceFile: 'package-lock.json',
    },
    {
      ecosystem: 'pypi',
      name: 'gpl-lib',
      version: '3.1.0',
      scope: 'prod',
      purl: 'pkg:pypi/gpl-lib@3.1.0',
      sourceFile: 'requirements.txt',
    },
  ];

  function createMockFetch(): typeof fetch {
    return (async (input: Parameters<typeof fetch>[0]) => {
      const url = String(input);
      if (url.includes('known_exploited_vulnerabilities.json')) {
        return new Response(
          JSON.stringify({
            catalogVersion: '2026.12.28',
            vulnerabilities: [{ cveID: 'CVE-2024-99999' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('api.deps.dev/v3alpha/versionbatch')) {
        return new Response(
          JSON.stringify({
            responses: [{ version: { licenses: ['AGPL-3.0-only'] } }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('api.osv.dev/v1/querybatch')) {
        return new Response(
          JSON.stringify({
            results: [
              { vulns: [{ id: 'GHSA-prod-0001' }] },
              { vulns: [{ id: 'GHSA-dev-0002' }] },
              { vulns: [] },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('api.osv.dev/v1/vulns/GHSA-prod-0001')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-prod-0001',
            aliases: ['CVE-2024-99999'],
            summary: 'Critical remote code execution',
            database_specific: { severity: 'CRITICAL', cvss: { score: 9.8 } },
            affected: [
              {
                package: { ecosystem: 'npm', name: 'prod-vuln-pkg' },
                ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.5' }] }],
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('api.osv.dev/v1/vulns/GHSA-dev-0002')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-dev-0002',
            aliases: ['CVE-2025-11111'],
            summary: 'Test runner ReDoS',
            database_specific: { severity: 'HIGH', cvss: { score: 7.5 } },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('Not found', { status: 404 });
    }) as typeof fetch;
  }

  it('computes active KEV/CVE, resolves deps.dev AGPL copyleft, and mutes dev CVEs via OpenVEX', async () => {
    const res = await enrichAndEvaluate(samplePackages, {
      autoMuteDevDependencies: true,
      scannedFiles: ['package-lock.json', 'requirements.txt'],
      fetchImpl: createMockFetch(),
    });

    expect(res.summary.packageCount).toBe(3);
    expect(res.summary.kevCount).toBe(1);
    expect(res.summary.highCveCount).toBe(1);
    expect(res.summary.mutedCount).toBe(1);
    expect(res.summary.strongCopyleftCount).toBe(1);
    expect(res.summary.overallRiskLevel).toBe('red');
    expect(res.summary.copyleftRiskLevel).toBe('red');
    expect(res.summary.enrichmentDegraded).toBe(false);

    const devRow = res.rows.find((r) => r.packageName === 'dev-only-vuln')!;
    expect(devRow.isVexMuted).toBe(true);
    expect(devRow.statusBadge).toBe('muted');
    expect(devRow.vulnerabilities[0].vexJustification).toBe('component_not_present');

    const gplRow = res.rows.find((r) => r.packageName === 'gpl-lib')!;
    expect(gplRow.spdxLicense).toBe('AGPL-3.0-only');
    expect(gplRow.riskTier).toBe('Strong Copyleft');
  });

  it('flags enrichmentDegraded and falls back to bundled KEV snapshot when external APIs fail', async () => {
    const failingFetch = (async () => {
      throw new Error('network down');
    }) as unknown as typeof fetch;

    const res = await enrichAndEvaluate(samplePackages, {
      autoMuteDevDependencies: true,
      scannedFiles: ['package-lock.json'],
      fetchImpl: failingFetch,
    });

    expect(res.summary.enrichmentDegraded).toBe(true);
    expect(res.summary.degradedSources).toContain('osv.dev');
    expect(res.summary.degradedSources).toContain('deps.dev');
    expect(res.kevCatalogVersion).toBeTruthy();
  });
});
