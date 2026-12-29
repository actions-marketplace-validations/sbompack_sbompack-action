import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { computeDiffSummary, loadBasePackages } from '../src/diff';
import { evaluateGate } from '../src/gate';
import { buildShieldsBadgePayload } from '../src/render/badge';
import { renderMarkdownReport, STICKY_COMMENT_MARKER } from '../src/render/comment';
import type { FindingRow, ScanSummary } from '../src/types';

function makeRow(overrides: Partial<FindingRow>): FindingRow {
  return {
    ecosystem: 'npm',
    packageName: 'pkg-a',
    version: '1.0.0',
    scope: 'prod',
    purl: 'pkg:npm/pkg-a@1.0.0',
    sourceFiles: ['package-lock.json'],
    spdxLicense: 'MIT',
    licenseSource: 'lockfile',
    riskTier: 'Permissive',
    vulnerabilities: [],
    cveCount: 0,
    activeCveCount: 0,
    highCveCount: 0,
    activeHighCveCount: 0,
    criticalCveCount: 0,
    activeCriticalCveCount: 0,
    kevCount: 0,
    activeKevCount: 0,
    isKev: false,
    isVexMuted: false,
    statusBadge: 'pass',
    ...overrides,
  };
}

function makeSummary(overrides: Partial<ScanSummary>): ScanSummary {
  return {
    packageCount: 10,
    prodCount: 8,
    devCount: 2,
    licenseCoveragePct: 100,
    permissiveCount: 10,
    weakCopyleftCount: 0,
    strongCopyleftCount: 0,
    copyleftCount: 0,
    unknownLicenseCount: 0,
    totalCveCount: 0,
    activeCveCount: 0,
    highCveCount: 0,
    criticalCveCount: 0,
    kevCount: 0,
    mutedCount: 0,
    rawHighCveCount: 0,
    rawKevCount: 0,
    copyleftRiskLevel: 'green',
    overallRiskLevel: 'green',
    scanDurationMs: 120,
    scannedFiles: ['package-lock.json'],
    enrichmentDegraded: false,
    degradedSources: [],
    ...overrides,
  };
}

describe('Shallow-clone base loading, PR diff, fail-on gate, badge & EN/JA rendering', () => {
  it('falls back to GitHub API fetcher when git show fails on shallow clone', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbompack-shallow-'));
    try {
      const apiCalls: Array<{ path: string; ref: string }> = [];
      const loaded = await loadBasePackages({
        repoRoot: tmp,
        workingDirectory: tmp,
        baseSha: 'deadbeef1234',
        lockfileRelPaths: ['package-lock.json'],
        ignorePackages: [],
        apiFetcher: {
          async getContent(repoRelPath, ref) {
            apiCalls.push({ path: repoRelPath, ref });
            return JSON.stringify({
              lockfileVersion: 3,
              packages: {
                '': { name: 'demo', version: '1.0.0' },
                'node_modules/lodash': { version: '4.17.20', license: 'MIT' },
              },
            });
          },
        },
      });
      expect(loaded.baseSource).toBe('api');
      expect(apiCalls).toEqual([{ path: 'package-lock.json', ref: 'deadbeef1234' }]);
      expect(loaded.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['lodash@4.17.20']);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('computes added/upgraded/removed packages, introduced vulns, and introduced GPL accurately', () => {
    const baseRows = [
      makeRow({ packageName: 'axios', version: '1.6.0' }),
      makeRow({ packageName: 'old-lib', version: '0.1.0' }),
    ];
    const headRows = [
      makeRow({ packageName: 'axios', version: '1.7.0' }),
      makeRow({
        packageName: 'bad-gpl',
        version: '2.0.0',
        spdxLicense: 'AGPL-3.0-only',
        riskTier: 'Strong Copyleft',
        activeCveCount: 1,
        activeHighCveCount: 1,
        vulnerabilities: [
          {
            advisoryId: 'GHSA-1111',
            cveId: 'CVE-2025-9999',
            aliases: ['CVE-2025-9999'],
            summary: 'High vuln',
            severity: 'HIGH',
            isKev: false,
            fixedVersion: '2.0.1',
            isMuted: false,
          },
        ],
      }),
    ];

    const diff = computeDiffSummary({
      isPullRequest: true,
      baseRef: 'main',
      baseSha: 'abc123',
      baseSource: 'api',
      baseRows,
      headRows,
    });

    expect(diff.added.map((x) => x.name)).toEqual(['bad-gpl']);
    expect(diff.removed.map((x) => x.name)).toEqual(['old-lib']);
    expect(diff.upgraded).toEqual([
      { ecosystem: 'npm', name: 'axios', fromVersion: '1.6.0', toVersion: '1.7.0', scope: 'prod' },
    ]);
    expect(diff.introducedStrongCopyleft.map((x) => x.name)).toEqual(['bad-gpl']);
    expect(diff.introducedVulnerabilities.map((v) => v.cveId)).toEqual(['CVE-2025-9999']);

    // Gate checks across all vs introduced scopes
    const summary = makeSummary({
      highCveCount: 1,
      strongCopyleftCount: 1,
      overallRiskLevel: 'red',
      copyleftRiskLevel: 'red',
    });

    expect(evaluateGate({ failOn: 'none', failOnScope: 'all', summary, diff }).failed).toBe(false);
    expect(evaluateGate({ failOn: 'kev', failOnScope: 'all', summary, diff }).failed).toBe(false);
    expect(evaluateGate({ failOn: 'high', failOnScope: 'introduced', summary, diff }).failed).toBe(true);
    expect(evaluateGate({ failOn: 'copyleft', failOnScope: 'introduced', summary, diff }).failed).toBe(true);
    expect(evaluateGate({ failOn: 'high-or-copyleft', failOnScope: 'all', summary, diff }).failed).toBe(true);

    // Badge JSON schema
    const badge = buildShieldsBadgePayload(summary);
    expect(badge).toEqual({
      schemaVersion: 1,
      label: 'SBOMPack',
      message: 'RISK | 1 High CVE | 1 GPL/AGPL',
      color: 'DC2626',
    });

    // EN and JA Markdown reports include sticky marker + precise UTM CTA
    const enReport = renderMarkdownReport({
      lang: 'en',
      summary,
      rows: headRows,
      diff,
      gate: { failed: false, matchedCount: 0 },
      autoMuteDev: true,
      medium: 'pr-comment',
    });
    expect(enReport).toContain(STICKY_COMMENT_MARKER);
    expect(enReport).toContain('utm_source=github-action');
    expect(enReport).toContain('utm_medium=pr-comment');
    expect(enReport).toContain('utm_campaign=sbompack-action');
    expect(enReport).toContain('utm_content=risk-red');
    expect(enReport).toContain('https://sbompack.com/?');

    const jaReport = renderMarkdownReport({
      lang: 'ja',
      summary,
      rows: headRows,
      diff,
      gate: { failed: false, matchedCount: 0 },
      autoMuteDev: true,
      medium: 'pr-comment',
    });
    expect(jaReport).toContain('https://sbompack.com/ja/?');
    expect(jaReport).toContain('SBOMPack で正式 5-in-1 監査パックを出力');
  });
});
