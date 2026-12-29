import type { ParsedPackage, ParseResult, ScopeType } from '../types';
import {
  buildPurl,
  decodeUtf8,
  isLocalOrNonRegistryVersion,
  LockfileError,
  normalizeSpdxHint,
} from './utils';

const MAX_V1_DEPTH = 256;
const MAX_V1_NODES = 100_000;

function extractPkgName(pathKey: string): string {
  const idx = pathKey.lastIndexOf('node_modules/');
  if (idx !== -1) return pathKey.slice(idx + 'node_modules/'.length).trim();
  return pathKey.trim();
}

function mergePackage(
  merged: Map<string, ParsedPackage>,
  name: string,
  version: string,
  scope: ScopeType,
  declaredLicense?: string
): void {
  if (isLocalOrNonRegistryVersion(version)) return;
  const key = `${name}\0${version}`;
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
    return;
  }
  if (existing.scope === 'dev' && scope === 'prod') {
    existing.scope = 'prod';
  }
  if (!existing.declaredLicense && declaredLicense) {
    existing.declaredLicense = declaredLicense;
  }
}

function walkV1Dependencies(
  deps: Record<string, unknown>,
  merged: Map<string, ParsedPackage>
): void {
  const stack: Array<{ current: Record<string, unknown>; parentDev: boolean; depth: number }> = [
    { current: deps, parentDev: false, depth: 0 },
  ];
  let nodeCount = 0;

  while (stack.length > 0) {
    const { current, parentDev, depth } = stack.pop()!;
    if (depth > MAX_V1_DEPTH) {
      throw new LockfileError('npm v1 lockfile dependency tree exceeds maximum nesting depth.');
    }
    for (const [name, info] of Object.entries(current)) {
      if (!info || typeof info !== 'object' || Array.isArray(info)) continue;
      nodeCount += 1;
      if (nodeCount > MAX_V1_NODES) {
        throw new LockfileError('npm v1 lockfile dependency tree exceeds safe node limit.');
      }
      const rec = info as Record<string, unknown>;
      const isDev = parentDev || Boolean(rec.dev) || Boolean(rec.devOptional);
      if (typeof rec.version === 'string' && rec.version.trim()) {
        mergePackage(merged, name.trim(), rec.version.trim(), isDev ? 'dev' : 'prod');
      }
      if (rec.dependencies && typeof rec.dependencies === 'object' && !Array.isArray(rec.dependencies)) {
        stack.push({
          current: rec.dependencies as Record<string, unknown>,
          parentDev: isDev,
          depth: depth + 1,
        });
      }
    }
  }
}

export function parseNpmLock(content: Buffer | string, filename = 'package-lock.json'): ParseResult {
  const text = decodeUtf8(content);
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LockfileError(`Malformed JSON in '${filename}': ${msg}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new LockfileError('npm lockfile root must be a JSON object.');
  }

  const root = data as Record<string, unknown>;
  const lockfileVer = root.lockfileVersion;
  const merged = new Map<string, ParsedPackage>();
  let formatLabel = 'npm lockfile';

  const packagesMap = root.packages;
  if (packagesMap && typeof packagesMap === 'object' && !Array.isArray(packagesMap) && Object.keys(packagesMap).length > 0) {
    for (const [pathKey, entry] of Object.entries(packagesMap as Record<string, unknown>)) {
      if (pathKey === '' || !entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const rec = entry as Record<string, unknown>;
      if (rec.link === true) continue;
      if (typeof rec.version !== 'string' || !rec.version.trim()) continue;
      let name = typeof rec.name === 'string' && rec.name.trim() ? rec.name.trim() : extractPkgName(pathKey);
      name = name.trim();
      if (!name) continue;
      const isDev = Boolean(rec.dev) || Boolean(rec.devOptional);
      const declaredLicense = normalizeSpdxHint(rec.license);
      mergePackage(merged, name, rec.version.trim(), isDev ? 'dev' : 'prod', declaredLicense);
    }
    formatLabel = lockfileVer != null ? `npm lockfile v${lockfileVer}` : 'npm lockfile v2/v3';
  } else if (
    root.dependencies &&
    typeof root.dependencies === 'object' &&
    !Array.isArray(root.dependencies) &&
    Object.keys(root.dependencies).length > 0
  ) {
    walkV1Dependencies(root.dependencies as Record<string, unknown>, merged);
    formatLabel = lockfileVer != null ? `npm lockfile v${lockfileVer}` : 'npm lockfile v1';
  } else {
    throw new LockfileError('No packages or dependencies found in npm lockfile.');
  }

  if (merged.size === 0) {
    throw new LockfileError('No resolved packages found in npm lockfile.');
  }

  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'npm', formatLabel, packages };
}
