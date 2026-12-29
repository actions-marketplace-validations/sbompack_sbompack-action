import type { ParsedPackage, ParseResult, ScopeType } from '../types';
import { buildPurl, decodeUtf8, LockfileError, normalizeSpdxHint } from './utils';

const PURL_ECO_MAP: Record<string, string> = {
  npm: 'npm',
  pypi: 'pypi',
  golang: 'go',
  go: 'go',
  cargo: 'cargo',
  maven: 'maven',
  nuget: 'nuget',
};

function parsePurl(purl: string): [string, string, string] | null {
  const raw = purl.trim();
  if (!raw.startsWith('pkg:')) return null;
  let body = raw.slice(4);
  const hashIdx = body.indexOf('#');
  if (hashIdx !== -1) body = body.slice(0, hashIdx);
  const qIdx = body.indexOf('?');
  if (qIdx !== -1) body = body.slice(0, qIdx);
  const slashIdx = body.indexOf('/');
  if (slashIdx === -1) return null;

  const purlType = body.slice(0, slashIdx).toLowerCase();
  const eco = PURL_ECO_MAP[purlType];
  if (!eco) return null;

  const rest = body.slice(slashIdx + 1);
  const atIdx = rest.lastIndexOf('@');
  if (atIdx === -1) return null;

  let nameDecoded: string;
  let verDecoded: string;
  try {
    nameDecoded = decodeURIComponent(rest.slice(0, atIdx)).replace(/^\/+|\/+$/g, '');
    verDecoded = decodeURIComponent(rest.slice(atIdx + 1)).trim();
  } catch {
    return null;
  }
  if (!nameDecoded || !verDecoded) return null;

  if (eco === 'maven' && nameDecoded.includes('/')) {
    const idx = nameDecoded.indexOf('/');
    nameDecoded = `${nameDecoded.slice(0, idx)}:${nameDecoded.slice(idx + 1)}`;
  }
  return [eco, nameDecoded, verDecoded];
}

function isDevComponent(comp: Record<string, unknown>): boolean {
  if (String(comp.scope ?? '').trim().toLowerCase() === 'excluded') return true;
  if (Array.isArray(comp.properties)) {
    for (const prop of comp.properties) {
      if (!prop || typeof prop !== 'object') continue;
      const rec = prop as Record<string, unknown>;
      if (
        String(rec.name ?? '').trim() === 'cdx:npm:package:development' &&
        String(rec.value ?? '').trim().toLowerCase() === 'true'
      ) {
        return true;
      }
    }
  }
  return false;
}

export function parseCycloneDx(content: Buffer | string, filename = 'bom.cdx.json'): ParseResult {
  const text = decodeUtf8(content);
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LockfileError(`Malformed JSON in '${filename}': ${msg}`);
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new LockfileError('Document is not a valid CycloneDX JSON BOM.');
  }
  const root = data as Record<string, unknown>;
  if (root.bomFormat !== 'CycloneDX') {
    throw new LockfileError('Document is not a valid CycloneDX JSON BOM.');
  }
  const components = root.components;
  if (!Array.isArray(components) || components.length === 0) {
    throw new LockfileError('No `components` array found in CycloneDX JSON.');
  }

  const merged = new Map<string, ParsedPackage>();
  const ecosystems = new Set<string>();

  for (const item of components) {
    if (!item || typeof item !== 'object') continue;
    const comp = item as Record<string, unknown>;
    const purlRaw = typeof comp.purl === 'string' ? comp.purl : undefined;
    const parsedPurl = purlRaw ? parsePurl(purlRaw) : null;

    let eco: string;
    let name: string;
    let version: string;
    let canonicalPurl: string;

    if (parsedPurl) {
      [eco, name, version] = parsedPurl;
      canonicalPurl = purlRaw!.trim();
    } else {
      if (typeof comp.name !== 'string' || typeof comp.version !== 'string') continue;
      name = comp.name.trim();
      version = comp.version.trim();
      if (!name || !version) continue;
      if (typeof comp.group === 'string' && comp.group.trim()) {
        const grp = comp.group.trim();
        if (grp.includes('.') && !grp.startsWith('@')) {
          eco = 'maven';
          name = `${grp}:${name}`;
        } else {
          eco = 'npm';
          name = `${grp}/${name}`;
        }
      } else {
        eco = 'npm';
      }
      canonicalPurl = buildPurl(eco, name, version);
    }

    ecosystems.add(eco);
    const scope: ScopeType = isDevComponent(comp) ? 'dev' : 'prod';
    const declaredLicense = normalizeSpdxHint(comp.licenses);
    const copyrightHint =
      typeof comp.copyright === 'string' && comp.copyright.trim() ? comp.copyright.trim() : undefined;

    const key = `${eco}\0${name}\0${version}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, {
        ecosystem: eco,
        name,
        version,
        scope,
        purl: canonicalPurl,
        declaredLicense,
        copyrightHint,
      });
    } else {
      if (existing.scope === 'dev' && scope === 'prod') existing.scope = 'prod';
      if (!existing.declaredLicense && declaredLicense) existing.declaredLicense = declaredLicense;
    }
  }

  if (merged.size === 0) {
    throw new LockfileError('No valid components with versions found in CycloneDX BOM.');
  }

  const overallEco = ecosystems.size === 1 ? [...ecosystems][0] : 'mixed';
  const specVer = String(root.specVersion ?? '').trim();
  const packages = [...merged.values()].sort(
    (a, b) =>
      a.ecosystem.localeCompare(b.ecosystem) ||
      a.name.toLowerCase().localeCompare(b.name.toLowerCase()) ||
      a.version.localeCompare(b.version)
  );
  return {
    ecosystem: overallEco,
    formatLabel: specVer ? `CycloneDX ${specVer}` : 'CycloneDX JSON',
    packages,
  };
}
