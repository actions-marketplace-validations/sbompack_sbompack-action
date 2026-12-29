import path from 'node:path';
import type { ParsedPackage, ParseResult } from '../types';
import { buildPurl, decodeUtf8, LockfileError } from './utils';

const GO_SUM_LINE_RE = /^(\S+)\s+(\S+?)(?:\/go\.mod)?\s+(h1:[A-Za-z0-9+/=]+)$/;
const GO_MOD_REQ_RE = /^\s*([^\s/]+(?:\/[^\s]+)*)\s+(v\S+)(?:\s+\/\/.*)?$/;

function parseGoSum(text: string): ParseResult {
  const merged = new Map<string, ParsedPackage>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = GO_SUM_LINE_RE.exec(line);
    if (!match) {
      throw new LockfileError(`Malformed go.sum line: ${line.slice(0, 80)}`);
    }
    const [, moduleName, version] = match;
    const key = `${moduleName}\0${version}`;
    if (!merged.has(key)) {
      merged.set(key, {
        ecosystem: 'go',
        name: moduleName,
        version,
        scope: 'prod',
        purl: buildPurl('go', moduleName, version),
      });
    }
  }
  if (merged.size === 0) {
    throw new LockfileError('No module entries found in go.sum.');
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'go', formatLabel: 'go.sum', packages };
}

function parseGoMod(text: string): ParseResult {
  const merged = new Map<string, ParsedPackage>();
  let inRequireBlock = false;

  for (const rawLine of text.split(/\r?\n/)) {
    const stripped = rawLine.trim();
    if (!stripped || stripped.startsWith('//')) continue;
    if (stripped.startsWith('require (')) {
      inRequireBlock = true;
      continue;
    }
    let candidate: string;
    if (inRequireBlock) {
      if (stripped === ')') {
        inRequireBlock = false;
        continue;
      }
      candidate = stripped;
    } else if (stripped.startsWith('require ')) {
      candidate = stripped.slice('require '.length).trim();
    } else {
      continue;
    }

    const match = GO_MOD_REQ_RE.exec(candidate);
    if (!match) continue;
    const [, moduleName, version] = match;
    merged.set(`${moduleName}\0${version}`, {
      ecosystem: 'go',
      name: moduleName,
      version,
      scope: 'prod',
      purl: buildPurl('go', moduleName, version),
    });
  }

  if (merged.size === 0) {
    throw new LockfileError('No required modules found in go.mod.');
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'go', formatLabel: 'go.mod', packages };
}

export function parseGoLock(content: Buffer | string, filename = 'go.sum'): ParseResult {
  const text = decodeUtf8(content);
  const base = path.basename(filename).toLowerCase();
  if (base === 'go.mod' || /^\s*module\s+\S+/m.test(text)) {
    return parseGoMod(text);
  }
  return parseGoSum(text);
}
