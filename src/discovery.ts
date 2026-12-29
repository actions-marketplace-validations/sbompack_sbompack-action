import fs from 'node:fs';
import path from 'node:path';
import picomatch from 'picomatch';
import { detectAndParse, isCandidateLockfileName } from './parsers/registry';
import { LockfileError, MAX_LOCKFILE_BYTES } from './parsers/utils';
import type { ParsedPackage } from './types';

export interface DiscoveredLockfile {
  absPath: string;
  relPath: string;
  ecosystem: string;
  formatLabel: string;
  packages: ParsedPackage[];
}

export interface DiscoveryResult {
  lockfiles: DiscoveredLockfile[];
  packages: ParsedPackage[];
  skippedFiles: Array<{ relPath: string; reason: string }>;
  ignoredPackageCount: number;
}

function toPosixPath(p: string): string {
  return p.split(path.sep).join('/');
}

function createMatcher(patterns: string[]): (relPosix: string) => boolean {
  if (patterns.length === 0) return () => false;
  const matchers = patterns.map((pat) => picomatch(pat, { dot: true }));
  return (relPosix: string) => matchers.some((m) => m(relPosix));
}

function walkDirectory(
  rootDir: string,
  currentDir: string,
  isExcluded: (relPosix: string) => boolean,
  out: string[]
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    const abs = path.join(currentDir, entry.name);
    const rel = toPosixPath(path.relative(rootDir, abs));
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (entry.name === '.git' || entry.name === 'node_modules' || isExcluded(`${rel}/`) || isExcluded(rel)) {
        continue;
      }
      walkDirectory(rootDir, abs, isExcluded, out);
    } else if (entry.isFile()) {
      if (isExcluded(rel)) continue;
      out.push(rel);
    }
  }
}

export function discoverLockfilePaths(
  workingDirectory: string,
  explicitFiles: string[],
  excludePatterns: string[]
): string[] {
  const isExcluded = createMatcher(excludePatterns);

  if (explicitFiles.length > 0) {
    const exactPaths: string[] = [];
    const globPatterns: string[] = [];

    for (const item of explicitFiles) {
      if (/[*?[\]{}!]/.test(item)) {
        globPatterns.push(item);
      } else {
        const abs = path.resolve(workingDirectory, item);
        const rel = toPosixPath(path.relative(workingDirectory, abs));
        if (rel.startsWith('..') || path.isAbsolute(rel)) {
          throw new Error(`Lockfile path "${item}" escapes working directory.`);
        }
        if (!fs.existsSync(abs)) {
          throw new Error(`Specified lockfile not found: "${item}".`);
        }
        exactPaths.push(rel);
      }
    }

    if (globPatterns.length > 0) {
      const allFiles: string[] = [];
      walkDirectory(workingDirectory, workingDirectory, isExcluded, allFiles);
      const matchesGlob = createMatcher(globPatterns);
      for (const rel of allFiles) {
        if (matchesGlob(rel)) exactPaths.push(rel);
      }
    }

    return [...new Set(exactPaths)].sort();
  }

  const allFiles: string[] = [];
  walkDirectory(workingDirectory, workingDirectory, isExcluded, allFiles);
  const candidates = allFiles.filter((rel) => isCandidateLockfileName(rel));

  // Avoid double-scanning go.mod when sibling go.sum exists in the same directory.
  const goSumDirs = new Set(
    candidates.filter((rel) => path.posix.basename(rel).toLowerCase() === 'go.sum').map((rel) => path.posix.dirname(rel))
  );
  return candidates
    .filter((rel) => {
      const base = path.posix.basename(rel).toLowerCase();
      if (base === 'go.mod' && goSumDirs.has(path.posix.dirname(rel))) return false;
      return true;
    })
    .sort();
}

export function shouldIgnorePackage(name: string, ignorePatterns: string[]): boolean {
  if (ignorePatterns.length === 0) return false;
  const matchers = ignorePatterns.map((pat) => picomatch(pat, { nocase: true }));
  return matchers.some((m) => m(name));
}

export function mergePackagesAcrossLockfiles(
  lockfiles: DiscoveredLockfile[],
  ignorePackages: string[]
): { packages: ParsedPackage[]; ignoredPackageCount: number } {
  const merged = new Map<string, ParsedPackage>();
  let ignoredPackageCount = 0;

  for (const lf of lockfiles) {
    for (const pkg of lf.packages) {
      if (shouldIgnorePackage(pkg.name, ignorePackages)) {
        ignoredPackageCount += 1;
        continue;
      }
      const key = `${pkg.ecosystem}\0${pkg.name.toLowerCase()}\0${pkg.version}`;
      const existing = merged.get(key);
      if (!existing) {
        merged.set(key, { ...pkg, sourceFile: lf.relPath });
      } else {
        if (existing.scope === 'dev' && pkg.scope === 'prod') {
          existing.scope = 'prod';
        }
        if (!existing.declaredLicense && pkg.declaredLicense) {
          existing.declaredLicense = pkg.declaredLicense;
        }
        if (existing.sourceFile && !existing.sourceFile.split(', ').includes(lf.relPath)) {
          existing.sourceFile = `${existing.sourceFile}, ${lf.relPath}`;
        }
      }
    }
  }

  const packages = [...merged.values()].sort(
    (a, b) =>
      a.ecosystem.localeCompare(b.ecosystem) ||
      a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
      a.version.localeCompare(b.version)
  );
  return { packages, ignoredPackageCount };
}

export function discoverAndParseLockfiles(
  workingDirectory: string,
  explicitFiles: string[],
  excludePatterns: string[],
  ignorePackages: string[]
): DiscoveryResult {
  const relPaths = discoverLockfilePaths(workingDirectory, explicitFiles, excludePatterns);
  const lockfiles: DiscoveredLockfile[] = [];
  const skippedFiles: Array<{ relPath: string; reason: string }> = [];

  for (const relPath of relPaths) {
    const absPath = path.resolve(workingDirectory, relPath);
    try {
      const stat = fs.statSync(absPath);
      if (stat.size > MAX_LOCKFILE_BYTES) {
        skippedFiles.push({ relPath, reason: `Exceeds ${MAX_LOCKFILE_BYTES} bytes limit` });
        continue;
      }
      const buf = fs.readFileSync(absPath);
      const parsed = detectAndParse(buf, relPath);
      lockfiles.push({
        absPath,
        relPath,
        ecosystem: parsed.ecosystem,
        formatLabel: parsed.formatLabel,
        packages: parsed.packages,
      });
    } catch (err) {
      const msg = err instanceof LockfileError ? err.message : err instanceof Error ? err.message : String(err);
      if (explicitFiles.length > 0) {
        throw new Error(`Failed to parse specified lockfile "${relPath}": ${msg}`);
      }
      skippedFiles.push({ relPath, reason: msg });
    }
  }

  const { packages, ignoredPackageCount } = mergePackagesAcrossLockfiles(lockfiles, ignorePackages);
  return { lockfiles, packages, skippedFiles, ignoredPackageCount };
}
