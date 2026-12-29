import fs from 'node:fs';
import path from 'node:path';
import * as core from '@actions/core';
import { parseConfigFromEnv, resolveSafeSubpath } from './config';
import { runContinuousUpload } from './continuous';
import { computeDiffSummary, loadBasePackages } from './diff';
import { discoverAndParseLockfiles } from './discovery';
import { enrichAndEvaluate } from './enrichment';
import { pkgMapKey } from './enrichment/osv';
import { evaluateGate } from './gate';
import {
  createGitHubBaseFetcher,
  extractPullRequestContext,
  upsertStickyPrComment,
} from './github';
import { buildShieldsBadgePayload } from './render/badge';
import { renderMarkdownReport } from './render/comment';
import type { ContinuousPackResult, FindingRow } from './types';

function writeJsonArtifact(baseDir: string, targetPath: string, payload: unknown): string {
  const abs = resolveSafeSubpath(baseDir, targetPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, `${JSON.stringify(payload, null, 2)}\n`, 'utf-8');
  return abs;
}

export async function runAction(): Promise<void> {
  const config = parseConfigFromEnv();
  const repoRoot = process.env.GITHUB_WORKSPACE
    ? path.resolve(process.env.GITHUB_WORKSPACE)
    : config.workingDirectory;

  const discovery = discoverAndParseLockfiles(
    config.workingDirectory,
    config.files,
    config.exclude,
    config.ignorePackages
  );

  for (const skipped of discovery.skippedFiles) {
    core.info(`Skipped "${skipped.relPath}": ${skipped.reason}`);
  }
  if (discovery.ignoredPackageCount > 0) {
    core.info(`Excluded ${discovery.ignoredPackageCount} package(s) matching ignore-packages.`);
  }

  if (discovery.lockfiles.length === 0) {
    core.warning(
      `No supported lockfiles found under "${config.workingDirectory}". Skipping SBOMPack check.`
    );
    core.setOutput('risk-level', 'green');
    core.setOutput('copyleft-risk-level', 'green');
    core.setOutput('total-packages', '0');
    return;
  }

  const scannedFiles = discovery.lockfiles.map((lf) => lf.relPath);
  core.info(
    `Parsed ${discovery.packages.length} unique package(s) across ${scannedFiles.length} lockfile(s): ${scannedFiles.join(', ')}`
  );

  // Enrich head packages via public OSV.dev + deps.dev + CISA KEV + SPDX + OpenVEX.
  const headEval = await enrichAndEvaluate(discovery.packages, {
    autoMuteDevDependencies: config.autoMuteDevDependencies,
    scannedFiles,
  });

  // Compute PR diff if running on a pull_request event.
  const prCtx = extractPullRequestContext();
  let baseRows: FindingRow[] = [];
  let baseSource: 'git' | 'api' | 'none' = 'none';

  if (prCtx.isPullRequest && prCtx.baseSha) {
    const apiFetcher = createGitHubBaseFetcher(config.githubToken);
    const baseLoaded = await loadBasePackages({
      repoRoot,
      workingDirectory: config.workingDirectory,
      baseSha: prCtx.baseSha,
      lockfileRelPaths: scannedFiles,
      ignorePackages: config.ignorePackages,
      apiFetcher,
    });
    baseSource = baseLoaded.baseSource;
    if (baseLoaded.packages.length > 0) {
      // Reuse head enrichment for unchanged (ecosystem, name, version) tuples to cut external calls.
      const headByExactKey = new Map<string, FindingRow>();
      for (const row of headEval.rows) {
        headByExactKey.set(
          pkgMapKey({ ecosystem: row.ecosystem, name: row.packageName, version: row.version }),
          row
        );
      }
      const uncachedBasePkgs = baseLoaded.packages.filter((pkg) => !headByExactKey.has(pkgMapKey(pkg)));
      const reusedBaseRows: FindingRow[] = [];
      for (const pkg of baseLoaded.packages) {
        const hit = headByExactKey.get(pkgMapKey(pkg));
        if (hit) reusedBaseRows.push({ ...hit, scope: pkg.scope });
      }
      if (uncachedBasePkgs.length > 0) {
        const baseEval = await enrichAndEvaluate(uncachedBasePkgs, {
          autoMuteDevDependencies: config.autoMuteDevDependencies,
          scannedFiles,
        });
        baseRows = [...reusedBaseRows, ...baseEval.rows];
      } else {
        baseRows = reusedBaseRows;
      }
    }
  }

  const diff = computeDiffSummary({
    isPullRequest: prCtx.isPullRequest,
    baseRef: prCtx.baseRef,
    baseSha: prCtx.baseSha,
    baseSource,
    baseRows,
    headRows: headEval.rows,
  });

  // Optional Continuous plan upload to api.sbompack.com (opt-in via api-token only).
  let continuousPack: ContinuousPackResult | undefined;
  if (config.apiToken) {
    const primaryLockfile = discovery.lockfiles[0];
    core.info(`Uploading primary lockfile "${primaryLockfile.relPath}" to SBOMPack Continuous API...`);
    continuousPack = await runContinuousUpload({
      apiUrl: config.apiUrl,
      apiToken: config.apiToken,
      lockfileAbsPath: primaryLockfile.absPath,
      lockfileRelPath: primaryLockfile.relPath,
      autoMuteDevDependencies: config.autoMuteDevDependencies,
      buildPack: config.buildPack,
      reportLang: config.lang,
      companyName: config.companyName || undefined,
      projectTitle: config.projectTitle || undefined,
    });
    if (continuousPack.packUrl) {
      core.info(`Continuous 5-in-1 Audit Pack building: ${continuousPack.packUrl}`);
    }
  }

  const gate = evaluateGate({
    failOn: config.failOn,
    failOnScope: config.failOnScope,
    summary: headEval.summary,
    diff,
  });

  // Optional Shields.io Endpoint JSON badge output.
  if (config.badgeJsonPath) {
    const badgePayload = buildShieldsBadgePayload(headEval.summary);
    const outPath = writeJsonArtifact(config.workingDirectory, config.badgeJsonPath, badgePayload);
    core.info(`Wrote Shields.io Endpoint JSON badge to ${outPath}`);
  }

  // Optional full structured JSON report output.
  if (config.reportJsonPath) {
    const outPath = writeJsonArtifact(config.workingDirectory, config.reportJsonPath, {
      generatedAt: new Date().toISOString(),
      kevCatalogVersion: headEval.kevCatalogVersion,
      summary: headEval.summary,
      diff,
      gate,
      continuousPack: continuousPack ?? null,
      rows: headEval.rows,
    });
    core.setOutput('report-json-path', outPath);
  }

  // Always write GitHub Job Step Summary (requires zero write permissions).
  const summaryMd = renderMarkdownReport({
    lang: config.lang,
    summary: headEval.summary,
    rows: headEval.rows,
    diff,
    gate,
    autoMuteDev: config.autoMuteDevDependencies,
    continuousPack,
    medium: 'step-summary',
  });
  await core.summary.addRaw(summaryMd, true).write();

  // Upsert sticky PR comment if enabled on PR events.
  if (config.commentPr && prCtx.isPullRequest && prCtx.prNumber) {
    const commentMd = renderMarkdownReport({
      lang: config.lang,
      summary: headEval.summary,
      rows: headEval.rows,
      diff,
      gate,
      autoMuteDev: config.autoMuteDevDependencies,
      continuousPack,
      medium: 'pr-comment',
    });
    const res = await upsertStickyPrComment({
      token: config.githubToken,
      prNumber: prCtx.prNumber,
      body: commentMd,
    });
    core.info(`PR comment status: ${res.status}`);
  }

  // Set structured action outputs.
  core.setOutput('risk-level', headEval.summary.overallRiskLevel);
  core.setOutput('copyleft-risk-level', headEval.summary.copyleftRiskLevel);
  core.setOutput('total-packages', String(headEval.summary.packageCount));
  core.setOutput('added-packages', String(diff.added.length));
  core.setOutput('removed-packages', String(diff.removed.length));
  core.setOutput('upgraded-packages', String(diff.upgraded.length));
  core.setOutput('active-cve-count', String(headEval.summary.activeCveCount));
  core.setOutput('high-cve-count', String(headEval.summary.highCveCount));
  core.setOutput('kev-count', String(headEval.summary.kevCount));
  core.setOutput('strong-copyleft-count', String(headEval.summary.strongCopyleftCount));
  core.setOutput('weak-copyleft-count', String(headEval.summary.weakCopyleftCount));
  core.setOutput('muted-dev-cve-count', String(headEval.summary.mutedCount));
  if (continuousPack?.packUrl) {
    core.setOutput('pack-url', continuousPack.packUrl);
  }

  if (gate.failed) {
    core.setFailed(gate.reason ?? 'SBOMPack policy gate failed.');
  }
}

/* c8 ignore next 7 */
if (process.env.VITEST !== 'true') {
  runAction().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    core.setFailed(`SBOMPack Action error: ${message}`);
  });
}
