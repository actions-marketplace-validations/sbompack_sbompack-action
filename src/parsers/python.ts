import path from 'node:path';
import { parse as parseToml } from 'smol-toml';
import type { ParsedPackage, ParseResult, ScopeType } from '../types';
import { buildPurl, decodeUtf8, LockfileError, normalizePep503 } from './utils';

const DEV_GROUPS = new Set(['dev', 'test', 'tests', 'docs', 'lint', 'typing']);
const PINNED_REQ_RE = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)\s*$/;

function stripInlineComment(line: string): string {
  let hasHashFlag = false;
  for (let idx = 0; idx < line.length; idx += 1) {
    const ch = line[idx];
    if (ch === '#' && (idx === 0 || /\s/.test(line[idx - 1]))) {
      return line.slice(0, idx).trim();
    }
    if (line.slice(idx, idx + 7) === '--hash=') {
      hasHashFlag = true;
    }
  }
  return hasHashFlag && line.trim().startsWith('--hash=') ? '' : line.trim();
}

function parsePoetryLock(text: string): ParseResult {
  let data: Record<string, unknown>;
  try {
    data = parseToml(text) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LockfileError(`Malformed poetry.lock TOML: ${msg}`);
  }

  const pkgList = data.package;
  if (!Array.isArray(pkgList) || pkgList.length === 0) {
    throw new LockfileError('No [[package]] entries found in poetry.lock.');
  }

  const merged = new Map<string, ParsedPackage>();
  for (const entry of pkgList) {
    if (!entry || typeof entry !== 'object') continue;
    const rec = entry as Record<string, unknown>;
    if (typeof rec.name !== 'string' || typeof rec.version !== 'string') continue;
    const name = rec.name.trim();
    const version = rec.version.trim();
    if (!name || !version) continue;

    let scope: ScopeType = 'prod';
    if (Array.isArray(rec.groups) && rec.groups.length > 0) {
      const normalized = rec.groups.map((g) => String(g).trim().toLowerCase()).filter(Boolean);
      if (normalized.length > 0 && normalized.every((g) => DEV_GROUPS.has(g))) {
        scope = 'dev';
      }
    } else if (String(rec.category ?? '').trim().toLowerCase() === 'dev') {
      scope = 'dev';
    }

    const key = `${normalizePep503(name)}\0${version}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, {
        ecosystem: 'pypi',
        name,
        version,
        scope,
        purl: buildPurl('pypi', name, version),
      });
    } else if (existing.scope === 'dev' && scope === 'prod') {
      existing.scope = 'prod';
    }
  }

  if (merged.size === 0) {
    throw new LockfileError('No resolved packages found in poetry.lock.');
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'pypi', formatLabel: 'poetry.lock', packages };
}

function parseRequirementsTxt(text: string, filename: string): ParseResult {
  const logicalLines: string[] = [];
  let buffer = '';
  for (const rawLine of text.split(/\r?\n/)) {
    const stripped = rawLine.trimEnd();
    if (stripped.endsWith('\\')) {
      buffer += `${stripped.slice(0, -1)} `;
      continue;
    }
    buffer += stripped;
    logicalLines.push(buffer);
    buffer = '';
  }
  if (buffer) logicalLines.push(buffer);

  const base = path.basename(filename).toLowerCase();
  const defaultScope: ScopeType = base.includes('dev') || base.includes('test') ? 'dev' : 'prod';
  const merged = new Map<string, ParsedPackage>();

  for (const line of logicalLines) {
    let clean = stripInlineComment(line);
    if (!clean || clean.startsWith('-')) continue;
    clean = clean.replace(/\s+--hash=\S+/g, '').trim();
    const semiIdx = clean.indexOf(';');
    if (semiIdx !== -1) clean = clean.slice(0, semiIdx).trim();
    if (!clean) continue;

    const match = PINNED_REQ_RE.exec(clean);
    if (!match) continue;
    const rawName = match[1].trim();
    const version = match[2].trim();
    const key = `${normalizePep503(rawName)}\0${version}`;
    merged.set(key, {
      ecosystem: 'pypi',
      name: rawName,
      version,
      scope: defaultScope,
      purl: buildPurl('pypi', rawName, version),
    });
  }

  if (merged.size === 0) {
    throw new LockfileError(
      'No pinned package versions (`name==version`) found in requirements.txt.'
    );
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'pypi', formatLabel: 'requirements.txt', packages };
}

export function parsePythonLock(content: Buffer | string, filename = 'requirements.txt'): ParseResult {
  const text = decodeUtf8(content);
  const base = path.basename(filename).toLowerCase();
  if (base === 'poetry.lock' || (text.includes('[[package]]') && text.includes('[metadata]'))) {
    return parsePoetryLock(text);
  }
  return parseRequirementsTxt(text, filename);
}
