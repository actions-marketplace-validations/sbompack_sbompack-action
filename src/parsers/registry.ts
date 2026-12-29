import path from 'node:path';
import type { ParseResult } from '../types';
import { parseCargoLock } from './cargo';
import { parseCycloneDx } from './cyclonedx';
import { parseGoLock } from './go';
import { parseMavenPom } from './maven';
import { parseNpmLock } from './npm';
import { parsePnpmLock } from './pnpm';
import { parsePythonLock } from './python';
import {
  decodeUtf8,
  LockfileError,
  LockfileTooLargeError,
  MAX_LOCKFILE_BYTES,
  UnsupportedLockfileError,
} from './utils';
import { parseYarnLock } from './yarn';

export const KNOWN_LOCKFILE_BASENAMES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'pnpm-lock.yaml',
  'pnpm-lock.yml',
  'yarn.lock',
  'poetry.lock',
  'requirements.txt',
  'go.sum',
  'go.mod',
  'cargo.lock',
  'pom.xml',
]);

export function isCandidateLockfileName(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  if (KNOWN_LOCKFILE_BASENAMES.has(base)) return true;
  if (base.endsWith('.cdx.json') || base === 'bom.json') return true;
  if (/^requirements[-_.]?[a-z0-9._-]*\.txt$/i.test(base)) return true;
  return false;
}

export function detectAndParse(
  content: Buffer | string,
  filename: string,
  ecosystem = 'auto'
): ParseResult {
  const byteLength = typeof content === 'string' ? Buffer.byteLength(content, 'utf-8') : content.byteLength;
  if (byteLength > MAX_LOCKFILE_BYTES) {
    throw new LockfileTooLargeError(
      `Lockfile '${filename}' exceeds maximum size of ${MAX_LOCKFILE_BYTES} bytes.`
    );
  }

  const text = decodeUtf8(content);
  const stripped = text.trimStart();
  const base = path.basename(filename).toLowerCase();
  const ecoHint = (ecosystem || 'auto').trim().toLowerCase();

  if (
    stripped.startsWith('{') &&
    (base.endsWith('.cdx.json') || base.includes('cyclonedx') || ['auto', 'cyclonedx', 'mixed'].includes(ecoHint))
  ) {
    try {
      const probe = JSON.parse(text) as Record<string, unknown>;
      if (probe && typeof probe === 'object' && probe.bomFormat === 'CycloneDX') {
        return parseCycloneDx(text, filename);
      }
    } catch {
      // Fall through to ecosystem-specific parsers.
    }
  }

  if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json' || ecoHint === 'npm') {
    if (base.endsWith('.yaml') || base.endsWith('.yml')) return parsePnpmLock(text, filename);
    if (base === 'yarn.lock') return parseYarnLock(text, filename);
    return parseNpmLock(text, filename);
  }
  if (base === 'pnpm-lock.yaml' || base === 'pnpm-lock.yml' || ecoHint === 'pnpm') {
    return parsePnpmLock(text, filename);
  }
  if (base === 'yarn.lock' || ecoHint === 'yarn') {
    return parseYarnLock(text, filename);
  }
  if (base === 'poetry.lock' || base.endsWith('.txt') || base.includes('requirements') || ecoHint === 'pypi') {
    return parsePythonLock(text, filename);
  }
  if (base === 'go.sum' || base === 'go.mod' || base.endsWith('.sum') || ecoHint === 'go') {
    return parseGoLock(text, filename);
  }
  if (base === 'cargo.lock' || ecoHint === 'cargo') {
    return parseCargoLock(text, filename);
  }
  if (base === 'pom.xml' || base.endsWith('.xml') || ecoHint === 'maven') {
    return parseMavenPom(text, filename);
  }

  // Content-based fallback when filename is generic.
  if (stripped.startsWith('{')) {
    let probe: unknown;
    try {
      probe = JSON.parse(text);
    } catch {
      throw new LockfileError('Malformed JSON lockfile.');
    }
    if (probe && typeof probe === 'object' && !Array.isArray(probe)) {
      const rec = probe as Record<string, unknown>;
      if (rec.bomFormat === 'CycloneDX') return parseCycloneDx(text, filename);
      if ('packages' in rec || 'dependencies' in rec || 'lockfileVersion' in rec) {
        return parseNpmLock(text, filename);
      }
    }
  }
  if (stripped.startsWith('<')) return parseMavenPom(text, filename);
  if (text.includes('__metadata:') || text.includes('# yarn lockfile v1')) return parseYarnLock(text, filename);
  if (text.includes('lockfileVersion:') && (text.includes('packages:') || text.includes('importers:') || text.includes('snapshots:'))) {
    return parsePnpmLock(text, filename);
  }
  if (text.includes('[[package]]')) {
    if (text.includes('[metadata]') && (text.includes('python-versions') || text.includes('poetry') || text.includes('content-hash'))) {
      return parsePythonLock(text, filename);
    }
    return parseCargoLock(text, filename);
  }
  if (/^\S+\s+v\d+\.\d+\.\d+.*h1:/m.test(text) || /^\s*module\s+\S+/m.test(text)) {
    return parseGoLock(text, filename);
  }
  if (/^[A-Za-z0-9_.\-[\]]+\s*===?\s*[^\s;#]+/m.test(text)) {
    return parsePythonLock(text, filename);
  }

  throw new UnsupportedLockfileError(`Unsupported or unrecognized lockfile format for '${filename}'.`);
}
