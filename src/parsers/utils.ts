import YAML from 'yaml';

export const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024; // 5 MiB
const MAX_YAML_ALIASES = 2_000;
const MAX_LICENSE_NODES = 64;
const MAX_LICENSE_DEPTH = 16;

export class LockfileError extends Error {
  readonly code: string;

  constructor(message: string, code = 'INVALID_LOCKFILE') {
    super(message);
    this.name = 'LockfileError';
    this.code = code;
  }
}

export class LockfileTooLargeError extends LockfileError {
  constructor(message: string) {
    super(message, 'LOCKFILE_TOO_LARGE');
    this.name = 'LockfileTooLargeError';
  }
}

export class UnsupportedLockfileError extends LockfileError {
  constructor(message: string) {
    super(message, 'UNSUPPORTED_LOCKFILE');
    this.name = 'UnsupportedLockfileError';
  }
}

export function normalizePep503(name: string): string {
  return name.trim().replace(/[-_.]+/g, '-').toLowerCase();
}

function encodeSegment(raw: string, allow: string): string {
  const encoded = encodeURIComponent(raw);
  let out = encoded;
  for (const ch of allow) {
    const hex = `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`;
    out = out.replaceAll(hex, ch);
  }
  return out;
}

export function buildPurl(ecosystem: string, name: string, version: string): string {
  const eco = ecosystem.toLowerCase();
  const ver = encodeSegment(version.trim(), '+-.');
  const trimmedName = name.trim();
  if (eco === 'npm') {
    if (trimmedName.startsWith('@') && trimmedName.includes('/')) {
      const idx = trimmedName.indexOf('/');
      const scope = trimmedName.slice(0, idx);
      const pkg = trimmedName.slice(idx + 1);
      return `pkg:npm/${encodeURIComponent(scope)}/${encodeSegment(pkg, '._-')}@${ver}`;
    }
    return `pkg:npm/${encodeSegment(trimmedName, '._-')}@${ver}`;
  }
  if (eco === 'pypi') {
    return `pkg:pypi/${normalizePep503(trimmedName)}@${ver}`;
  }
  if (eco === 'go') {
    return `pkg:golang/${trimmedName}@${ver}`;
  }
  if (eco === 'cargo') {
    return `pkg:cargo/${trimmedName}@${ver}`;
  }
  if (eco === 'maven') {
    if (trimmedName.includes(':')) {
      const idx = trimmedName.indexOf(':');
      const groupId = trimmedName.slice(0, idx).trim();
      const artifactId = trimmedName.slice(idx + 1).trim();
      return `pkg:maven/${groupId}/${artifactId}@${ver}`;
    }
    return `pkg:maven/${trimmedName}@${ver}`;
  }
  if (eco === 'nuget') {
    return `pkg:nuget/${trimmedName}@${ver}`;
  }
  return `pkg:${eco}/${trimmedName}@${ver}`;
}

export function decodeUtf8(content: Buffer | string): string {
  const raw = typeof content === 'string' ? content : content.toString('utf-8');
  const text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  if (!text.trim()) {
    throw new LockfileError('Lockfile is empty.');
  }
  return text;
}

export function normalizeSpdxHint(rawLicense: unknown): string | undefined {
  if (rawLicense == null) return undefined;

  const parts: string[] = [];
  const seen = new Set<object>();
  let nodeCount = 0;

  const stack: Array<{ isExit: boolean; node: unknown; depth: number }> = [
    { isExit: false, node: rawLicense, depth: 0 },
  ];

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.isExit) {
      if (frame.node && typeof frame.node === 'object') seen.delete(frame.node);
      continue;
    }
    const { node, depth } = frame;
    if (node == null) continue;
    if (depth > MAX_LICENSE_DEPTH) {
      throw new LockfileError('License metadata exceeds maximum nesting depth.');
    }
    nodeCount += 1;
    if (nodeCount > MAX_LICENSE_NODES) {
      throw new LockfileError('License metadata exceeds safe node count.');
    }

    if (typeof node === 'string') {
      const cleaned = node.trim();
      if (
        cleaned &&
        !['NONE', 'UNKNOWN', 'UNLICENSED'].includes(cleaned.toUpperCase()) &&
        !parts.includes(cleaned)
      ) {
        parts.push(cleaned);
      }
      continue;
    }

    if (Array.isArray(node)) {
      if (seen.has(node)) throw new LockfileError('Cyclic license metadata detected.');
      seen.add(node);
      stack.push({ isExit: true, node, depth });
      for (let i = node.length - 1; i >= 0; i -= 1) {
        stack.push({ isExit: false, node: node[i], depth: depth + 1 });
      }
      continue;
    }

    if (typeof node === 'object') {
      if (seen.has(node)) throw new LockfileError('Cyclic license metadata detected.');
      const rec = node as Record<string, unknown>;
      let foundScalar = false;
      for (const key of ['id', 'type', 'name', 'expression']) {
        const val = rec[key];
        if (typeof val === 'string' && val.trim()) {
          const cleaned = val.trim();
          if (
            !['NONE', 'UNKNOWN', 'UNLICENSED'].includes(cleaned.toUpperCase()) &&
            !parts.includes(cleaned)
          ) {
            parts.push(cleaned);
          }
          foundScalar = true;
          break;
        }
      }
      if (!foundScalar && 'license' in rec) {
        seen.add(node);
        stack.push({ isExit: true, node, depth });
        stack.push({ isExit: false, node: rec.license, depth: depth + 1 });
      }
    }
  }

  if (parts.length === 0) return undefined;
  return parts.length === 1 ? parts[0] : parts.join(' OR ');
}

export function safeLoadYaml(text: string): unknown {
  try {
    return YAML.parse(text, {
      maxAliasCount: MAX_YAML_ALIASES,
      prettyErrors: true,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LockfileError(`Malformed YAML lockfile: ${msg}`);
  }
}

export function isLocalOrNonRegistryVersion(version: string): boolean {
  const lower = version.trim().toLowerCase();
  return (
    lower.startsWith('file:') ||
    lower.startsWith('link:') ||
    lower.startsWith('workspace:') ||
    lower.startsWith('portal:') ||
    lower.startsWith('path:')
  );
}
