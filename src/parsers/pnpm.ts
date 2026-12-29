import type { ParsedPackage, ParseResult, ScopeType } from '../types';
import {
  buildPurl,
  decodeUtf8,
  isLocalOrNonRegistryVersion,
  LockfileError,
  normalizeSpdxHint,
  safeLoadYaml,
} from './utils';

function stripPeerSuffix(raw: string): string {
  const idx = raw.indexOf('(');
  return (idx !== -1 ? raw.slice(0, idx) : raw).trim();
}

function parsePnpmKey(key: string): [string, string] | null {
  const cleaned = stripPeerSuffix(key.replace(/^\/+/, ''));
  if (!cleaned) return null;
  const atIdx = cleaned.lastIndexOf('@');
  if (atIdx <= 0) return null;
  const name = cleaned.slice(0, atIdx).trim();
  const version = cleaned.slice(atIdx + 1).trim();
  if (!name || !version || isLocalOrNonRegistryVersion(version)) return null;
  return [name, version];
}

function resolveSnapshotKey(
  depName: string,
  depSpec: unknown,
  snapshots: Record<string, unknown>
): string | null {
  let ver: unknown;
  if (depSpec && typeof depSpec === 'object' && !Array.isArray(depSpec)) {
    ver = (depSpec as Record<string, unknown>).version;
  } else if (typeof depSpec === 'string') {
    ver = depSpec;
  }
  if (typeof ver !== 'string' || !ver.trim()) return null;
  const verClean = ver.trim();
  if (isLocalOrNonRegistryVersion(verClean)) return null;

  const candidate = `${depName}@${verClean}`;
  if (candidate in snapshots) return candidate;
  const slashCandidate = `/${candidate}`;
  if (slashCandidate in snapshots) return slashCandidate;
  const baseCandidate = `${depName}@${stripPeerSuffix(verClean)}`;
  if (baseCandidate in snapshots) return baseCandidate;
  return candidate;
}

function classifyV9Scopes(
  importers: Record<string, unknown>,
  snapshots: Record<string, unknown>
): { prodSet: Set<string>; devSet: Set<string> } {
  const prodSet = new Set<string>();
  const devSet = new Set<string>();

  const bfs = (seeds: string[], target: Set<string>): void => {
    const visited = new Set<string>();
    const queue = [...seeds];
    let head = 0;
    while (head < queue.length) {
      const snapKey = queue[head++];
      if (visited.has(snapKey)) continue;
      visited.add(snapKey);
      const parsed = parsePnpmKey(snapKey);
      if (parsed) target.add(`${parsed[0]}\0${parsed[1]}`);
      const snapEntry = snapshots[snapKey];
      if (!snapEntry || typeof snapEntry !== 'object' || Array.isArray(snapEntry)) continue;
      const rec = snapEntry as Record<string, unknown>;
      for (const section of ['dependencies', 'optionalDependencies']) {
        const subDeps = rec[section];
        if (subDeps && typeof subDeps === 'object' && !Array.isArray(subDeps)) {
          for (const [dName, dSpec] of Object.entries(subDeps as Record<string, unknown>)) {
            const resolved = resolveSnapshotKey(dName, dSpec, snapshots);
            if (resolved && !visited.has(resolved)) queue.push(resolved);
          }
        }
      }
    }
  };

  const prodSeeds: string[] = [];
  const devSeeds: string[] = [];
  for (const impData of Object.values(importers)) {
    if (!impData || typeof impData !== 'object' || Array.isArray(impData)) continue;
    const rec = impData as Record<string, unknown>;
    for (const section of ['dependencies', 'optionalDependencies']) {
      const deps = rec[section];
      if (deps && typeof deps === 'object' && !Array.isArray(deps)) {
        for (const [dName, dSpec] of Object.entries(deps as Record<string, unknown>)) {
          const resolved = resolveSnapshotKey(dName, dSpec, snapshots);
          if (resolved) prodSeeds.push(resolved);
        }
      }
    }
    const devDeps = rec.devDependencies;
    if (devDeps && typeof devDeps === 'object' && !Array.isArray(devDeps)) {
      for (const [dName, dSpec] of Object.entries(devDeps as Record<string, unknown>)) {
        const resolved = resolveSnapshotKey(dName, dSpec, snapshots);
        if (resolved) devSeeds.push(resolved);
      }
    }
  }

  bfs(prodSeeds, prodSet);
  bfs(devSeeds, devSet);
  return { prodSet, devSet };
}

export function parsePnpmLock(content: Buffer | string, _filename = 'pnpm-lock.yaml'): ParseResult {
  const text = decodeUtf8(content);
  const data = safeLoadYaml(text);
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new LockfileError('pnpm lockfile root must be a YAML mapping.');
  }
  const root = data as Record<string, unknown>;
  const lockfileVer = String(root.lockfileVersion ?? '').trim();
  const packagesMap = root.packages;
  if (!packagesMap || typeof packagesMap !== 'object' || Array.isArray(packagesMap) || Object.keys(packagesMap).length === 0) {
    throw new LockfileError('No `packages` mapping found in pnpm-lock.yaml.');
  }

  const hasV9Graph =
    root.importers != null &&
    typeof root.importers === 'object' &&
    !Array.isArray(root.importers) &&
    root.snapshots != null &&
    typeof root.snapshots === 'object' &&
    !Array.isArray(root.snapshots);

  const { prodSet, devSet } = hasV9Graph
    ? classifyV9Scopes(root.importers as Record<string, unknown>, root.snapshots as Record<string, unknown>)
    : { prodSet: new Set<string>(), devSet: new Set<string>() };

  const merged = new Map<string, ParsedPackage>();
  for (const [rawKey, entry] of Object.entries(packagesMap as Record<string, unknown>)) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const parsed = parsePnpmKey(rawKey);
    if (!parsed) continue;
    const [name, version] = parsed;
    const rec = entry as Record<string, unknown>;
    const key = `${name}\0${version}`;

    let scope: ScopeType;
    if (hasV9Graph && (prodSet.size > 0 || devSet.size > 0)) {
      if (prodSet.has(key)) scope = 'prod';
      else if (devSet.has(key)) scope = 'dev';
      else scope = rec.dev === true ? 'dev' : 'prod';
    } else {
      scope = rec.dev === true ? 'dev' : 'prod';
    }

    const declaredLicense = normalizeSpdxHint(rec.license);
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, {
        ecosystem: 'npm',
        name,
        version,
        scope,
        purl: buildPurl('npm', name, version),
        declaredLicense,
      });
    } else {
      if (existing.scope === 'dev' && scope === 'prod') existing.scope = 'prod';
      if (!existing.declaredLicense && declaredLicense) existing.declaredLicense = declaredLicense;
    }
  }

  if (merged.size === 0) {
    throw new LockfileError('No resolved packages found in pnpm-lock.yaml.');
  }

  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return {
    ecosystem: 'npm',
    formatLabel: lockfileVer ? `pnpm lockfile v${lockfileVer}` : 'pnpm lockfile',
    packages,
  };
}
