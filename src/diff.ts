import { execFileSync } from 'node:child_process';
import path from 'node:path';
import type { DiscoveredLockfile } from './discovery';
import { mergePackagesAcrossLockfiles } from './discovery';
import { detectAndParse } from './parsers/registry';
import type {
  DiffLicenseChange,
  DiffPackageChange,
  DiffPackageUpgrade,
  DiffSummary,
  DiffVulnChange,
  FindingRow,
  ParsedPackage,
} from './types';

export interface BaseContentFetcher {
  getContent(repoRelativePath: string, ref: string): Promise<string | null>;
}

function normalizeRepoRelativePath(repoRoot: string, workingDirectory: string, relPath: string): string {
  const abs = path.resolve(workingDirectory, relPath);
  return path.relative(repoRoot, abs).split(path.sep).join('/');
}

export function tryReadFileViaGit(repoRoot: string, ref: string, repoRelPath: string): string | null {
  try {
    return execFileSync('git', ['show', `${ref}:${repoRelPath}`], {
      cwd: repoRoot,
      encoding: 'utf-8',
      maxBuffer: 6 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return null;
  }
}

export async function loadBasePackages(options: {
  repoRoot: string;
  workingDirectory: string;
  baseSha: string;
  lockfileRelPaths: string[];
  ignorePackages: string[];
  apiFetcher?: BaseContentFetcher;
}): Promise<{ packages: ParsedPackage[]; baseSource: 'git' | 'api' | 'none' }> {
  const baseLockfiles: DiscoveredLockfile[] = [];
  let usedGit = false;
  let usedApi = false;

  for (const relPath of options.lockfileRelPaths) {
    const repoRel = normalizeRepoRelativePath(options.repoRoot, options.workingDirectory, relPath);
    if (repoRel.startsWith('..')) continue;

    let content = tryReadFileViaGit(options.repoRoot, options.baseSha, repoRel);
    if (content !== null) {
      usedGit = true;
    } else if (options.apiFetcher) {
      content = await options.apiFetcher.getContent(repoRel, options.baseSha);
      if (content !== null) usedApi = true;
    }

    if (content === null) continue;

    try {
      const parsed = detectAndParse(content, relPath);
      baseLockfiles.push({
        absPath: path.resolve(options.workingDirectory, relPath),
        relPath,
        ecosystem: parsed.ecosystem,
        formatLabel: parsed.formatLabel,
        packages: parsed.packages,
      });
    } catch {
      // Ignore unparseable base lockfiles so new valid lockfiles still diff cleanly.
    }
  }

  const merged = mergePackagesAcrossLockfiles(baseLockfiles, options.ignorePackages);
  const baseSource = usedApi ? 'api' : usedGit ? 'git' : 'none';
  return { packages: merged.packages, baseSource };
}

function rowPkgKey(row: FindingRow): string {
  return `${row.ecosystem.toLowerCase()}\0${row.packageName.toLowerCase()}`;
}

function indexActiveVulns(rows: FindingRow[]): Map<string, DiffVulnChange> {
  const out = new Map<string, DiffVulnChange>();
  for (const row of rows) {
    for (const vuln of row.vulnerabilities) {
      if (vuln.isMuted) continue;
      const key = `${vuln.advisoryId.toUpperCase()}\0${row.ecosystem.toLowerCase()}\0${row.packageName.toLowerCase()}`;
      out.set(key, {
        advisoryId: vuln.advisoryId,
        cveId: vuln.cveId ?? vuln.advisoryId,
        ecosystem: row.ecosystem,
        packageName: row.packageName,
        version: row.version,
        severity: vuln.severity,
        isKev: vuln.isKev,
        fixedVersion: vuln.fixedVersion,
      });
    }
  }
  return out;
}

export function computeDiffSummary(options: {
  isPullRequest: boolean;
  baseRef?: string;
  baseSha?: string;
  baseSource?: 'git' | 'api' | 'none';
  baseRows: FindingRow[];
  headRows: FindingRow[];
}): DiffSummary {
  if (!options.isPullRequest) {
    return {
      isPullRequest: false,
      added: [],
      removed: [],
      upgraded: [],
      introducedVulnerabilities: [],
      fixedVulnerabilities: [],
      introducedStrongCopyleft: [],
      licenseChanges: [],
    };
  }

  const baseByKey = new Map<string, FindingRow>();
  for (const row of options.baseRows) {
    const key = rowPkgKey(row);
    if (!baseByKey.has(key)) baseByKey.set(key, row);
  }

  const headByKey = new Map<string, FindingRow>();
  for (const row of options.headRows) {
    const key = rowPkgKey(row);
    if (!headByKey.has(key)) headByKey.set(key, row);
  }

  const added: DiffPackageChange[] = [];
  const removed: DiffPackageChange[] = [];
  const upgraded: DiffPackageUpgrade[] = [];
  const introducedStrongCopyleft: DiffPackageChange[] = [];
  const licenseChanges: DiffLicenseChange[] = [];

  for (const [key, headRow] of headByKey.entries()) {
    const baseRow = baseByKey.get(key);
    if (!baseRow) {
      const change: DiffPackageChange = {
        ecosystem: headRow.ecosystem,
        name: headRow.packageName,
        version: headRow.version,
        scope: headRow.scope,
        riskTier: headRow.riskTier,
        spdxLicense: headRow.spdxLicense,
      };
      added.push(change);
      if (headRow.riskTier === 'Strong Copyleft') {
        introducedStrongCopyleft.push(change);
      }
      continue;
    }

    if (baseRow.version !== headRow.version) {
      upgraded.push({
        ecosystem: headRow.ecosystem,
        name: headRow.packageName,
        fromVersion: baseRow.version,
        toVersion: headRow.version,
        scope: headRow.scope,
      });
    }

    if ((baseRow.spdxLicense ?? '') !== (headRow.spdxLicense ?? '')) {
      licenseChanges.push({
        ecosystem: headRow.ecosystem,
        packageName: headRow.packageName,
        fromLicense: baseRow.spdxLicense,
        toLicense: headRow.spdxLicense,
        fromTier: baseRow.riskTier,
        toTier: headRow.riskTier,
      });
      if (baseRow.riskTier !== 'Strong Copyleft' && headRow.riskTier === 'Strong Copyleft') {
        introducedStrongCopyleft.push({
          ecosystem: headRow.ecosystem,
          name: headRow.packageName,
          version: headRow.version,
          scope: headRow.scope,
          riskTier: headRow.riskTier,
          spdxLicense: headRow.spdxLicense,
        });
      }
    }
  }

  for (const [key, baseRow] of baseByKey.entries()) {
    if (!headByKey.has(key)) {
      removed.push({
        ecosystem: baseRow.ecosystem,
        name: baseRow.packageName,
        version: baseRow.version,
        scope: baseRow.scope,
        riskTier: baseRow.riskTier,
        spdxLicense: baseRow.spdxLicense,
      });
    }
  }

  const baseVulns = indexActiveVulns(options.baseRows);
  const headVulns = indexActiveVulns(options.headRows);

  const introducedVulnerabilities: DiffVulnChange[] = [];
  for (const [key, vuln] of headVulns.entries()) {
    if (!baseVulns.has(key)) introducedVulnerabilities.push(vuln);
  }
  const fixedVulnerabilities: DiffVulnChange[] = [];
  for (const [key, vuln] of baseVulns.entries()) {
    if (!headVulns.has(key)) fixedVulnerabilities.push(vuln);
  }

  const sevRank: Record<DiffVulnChange['severity'], number> = {
    CRITICAL: 0,
    HIGH: 1,
    MEDIUM: 2,
    LOW: 3,
    UNKNOWN: 4,
  };
  const sortVulns = (a: DiffVulnChange, b: DiffVulnChange): number =>
    Number(b.isKev) - Number(a.isKev) ||
    sevRank[a.severity] - sevRank[b.severity] ||
    a.packageName.toLowerCase().localeCompare(b.packageName.toLowerCase()) ||
    a.advisoryId.localeCompare(b.advisoryId);

  added.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  removed.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  upgraded.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  introducedStrongCopyleft.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  introducedVulnerabilities.sort(sortVulns);
  fixedVulnerabilities.sort(sortVulns);
  licenseChanges.sort((a, b) => a.packageName.toLowerCase().localeCompare(b.packageName.toLowerCase()));

  return {
    isPullRequest: true,
    baseRef: options.baseRef,
    baseSha: options.baseSha,
    baseSource: options.baseSource,
    added,
    removed,
    upgraded,
    introducedVulnerabilities,
    fixedVulnerabilities,
    introducedStrongCopyleft,
    licenseChanges,
  };
}
