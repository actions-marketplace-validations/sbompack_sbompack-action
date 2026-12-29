import type { ParsedPackage, ParseResult } from '../types';
import { buildPurl, decodeUtf8, LockfileError, safeLoadYaml } from './utils';

const BERRY_DESCRIPTOR_RE = /^(.+?)@(?:npm|patch|workspace|portal|file|link):(.+)$/;

function extractNameFromDescriptor(descriptor: string): string | null {
  const cleaned = descriptor.trim().replace(/^['"]+|['"]+$/g, '');
  if (!cleaned) return null;
  const berryMatch = BERRY_DESCRIPTOR_RE.exec(cleaned);
  if (berryMatch) return berryMatch[1].trim();
  const atIdx = cleaned.lastIndexOf('@');
  if (atIdx <= 0) return cleaned.startsWith('@') ? null : cleaned;
  return cleaned.slice(0, atIdx).trim();
}

function parseBerryYaml(text: string): ParseResult {
  const data = safeLoadYaml(text);
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new LockfileError('Yarn Berry lockfile must be a YAML mapping.');
  }

  const merged = new Map<string, ParsedPackage>();
  for (const [key, entry] of Object.entries(data as Record<string, unknown>)) {
    if (key === '__metadata' || !entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const rec = entry as Record<string, unknown>;
    if (typeof rec.resolution === 'string' && rec.resolution.includes('@workspace:')) continue;
    if (typeof rec.version !== 'string' || !rec.version.trim()) continue;
    const firstDesc = key.split(',')[0].trim();
    const name = extractNameFromDescriptor(firstDesc);
    if (!name) continue;
    const version = rec.version.trim();
    merged.set(`${name}\0${version}`, {
      ecosystem: 'npm',
      name,
      version,
      scope: 'prod',
      purl: buildPurl('npm', name, version),
    });
  }

  if (merged.size === 0) {
    throw new LockfileError('No resolved packages found in Yarn Berry lockfile.');
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'npm', formatLabel: 'yarn.lock (Berry YAML)', packages };
}

function parseClassicV1(text: string): ParseResult {
  const merged = new Map<string, ParsedPackage>();
  let currentHeaders: string[] = [];
  let currentVersion: string | null = null;
  let inBlock = false;

  const flush = (): void => {
    if (currentHeaders.length === 0 || !currentVersion) return;
    const joined = currentHeaders.join(' ').replace(/:$/, '').trim();
    const firstDesc = joined.split(',')[0].trim();
    const name = extractNameFromDescriptor(firstDesc);
    if (!name) return;
    merged.set(`${name}\0${currentVersion}`, {
      ecosystem: 'npm',
      name,
      version: currentVersion,
      scope: 'prod',
      purl: buildPurl('npm', name, currentVersion),
    });
  };

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (inBlock && !trimmed) {
        flush();
        currentHeaders = [];
        currentVersion = null;
        inBlock = false;
      }
      continue;
    }

    if (!/^\s/.test(rawLine)) {
      if (inBlock && currentVersion) {
        flush();
        currentHeaders = [];
        currentVersion = null;
      }
      inBlock = true;
      currentHeaders.push(trimmed);
    } else if (inBlock && trimmed.startsWith('version ')) {
      const verVal = trimmed.slice('version '.length).trim().replace(/^['"]+|['"]+$/g, '');
      if (verVal) currentVersion = verVal;
    }
  }

  if (inBlock) flush();

  if (merged.size === 0) {
    throw new LockfileError('No resolved packages found in Classic yarn.lock.');
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'npm', formatLabel: 'yarn.lock (Classic v1)', packages };
}

export function parseYarnLock(content: Buffer | string, _filename = 'yarn.lock'): ParseResult {
  const text = decodeUtf8(content);
  if (text.includes('__metadata:')) return parseBerryYaml(text);
  return parseClassicV1(text);
}
