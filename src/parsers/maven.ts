import { XMLParser } from 'fast-xml-parser';
import type { ParsedPackage, ParseResult, ScopeType } from '../types';
import { buildPurl, decodeUtf8, LockfileError } from './utils';

const PROP_REF_RE = /\$\{([^}]+)\}/g;

const xmlParser = new XMLParser({
  ignoreAttributes: true,
  processEntities: false,
  allowBooleanAttributes: false,
  parseTagValue: false,
  trimValues: true,
  removeNSPrefix: true,
});

function asArray<T>(val: T | T[] | undefined): T[] {
  if (val == null) return [];
  return Array.isArray(val) ? val : [val];
}

function asText(val: unknown): string | undefined {
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed || undefined;
  }
  if (typeof val === 'number') return String(val);
  return undefined;
}

function resolveProps(value: string | undefined, props: Map<string, string>): string | undefined {
  if (!value) return undefined;
  let resolved = value;
  for (let i = 0; i < 5; i += 1) {
    if (!resolved.includes('${')) break;
    resolved = resolved.replace(PROP_REF_RE, (full, key: string) => props.get(key) ?? full);
  }
  if (resolved.includes('${')) return undefined;
  const trimmed = resolved.trim();
  return trimmed || undefined;
}

function extractProperties(project: Record<string, unknown>): Map<string, string> {
  const props = new Map<string, string>();
  const parent = project.parent && typeof project.parent === 'object' ? (project.parent as Record<string, unknown>) : undefined;
  const projVer = asText(project.version) ?? (parent ? asText(parent.version) : undefined);
  if (projVer) {
    props.set('project.version', projVer);
    props.set('pom.version', projVer);
  }
  const projGroup = asText(project.groupId) ?? (parent ? asText(parent.groupId) : undefined);
  if (projGroup) props.set('project.groupId', projGroup);

  const propsObj = project.properties;
  if (propsObj && typeof propsObj === 'object' && !Array.isArray(propsObj)) {
    for (const [key, val] of Object.entries(propsObj as Record<string, unknown>)) {
      const txt = asText(val);
      if (txt) props.set(key, txt);
    }
  }
  return props;
}

function collectDependencies(
  depsBlock: unknown,
  props: Map<string, string>,
  managedVersions: Map<string, string>,
  merged: Map<string, ParsedPackage>
): void {
  if (!depsBlock || typeof depsBlock !== 'object') return;
  const rawDeps = asArray((depsBlock as Record<string, unknown>).dependency);
  for (const dep of rawDeps) {
    if (!dep || typeof dep !== 'object') continue;
    const rec = dep as Record<string, unknown>;
    const groupId = resolveProps(asText(rec.groupId), props);
    const artifactId = resolveProps(asText(rec.artifactId), props);
    if (!groupId || !artifactId) continue;
    const coord = `${groupId}:${artifactId}`;
    const version = resolveProps(asText(rec.version), props) ?? managedVersions.get(coord);
    if (!version) continue;
    const rawScope = (resolveProps(asText(rec.scope), props) ?? 'compile').toLowerCase();
    const scope: ScopeType = rawScope === 'test' || rawScope === 'provided' ? 'dev' : 'prod';

    const key = `${coord}\0${version}`;
    const existing = merged.get(key);
    if (!existing) {
      merged.set(key, {
        ecosystem: 'maven',
        name: coord,
        version,
        scope,
        purl: buildPurl('maven', coord, version),
      });
    } else if (existing.scope === 'dev' && scope === 'prod') {
      existing.scope = 'prod';
    }
  }
}

export function parseMavenPom(content: Buffer | string, filename = 'pom.xml'): ParseResult {
  const text = decodeUtf8(content);
  if (/<!DOCTYPE|<!ENTITY/i.test(text)) {
    throw new LockfileError(`Unsafe XML construct rejected in '${filename}'.`);
  }

  let doc: Record<string, unknown>;
  try {
    doc = xmlParser.parse(text) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LockfileError(`Malformed XML in '${filename}': ${msg}`);
  }

  const project = doc.project;
  if (!project || typeof project !== 'object' || Array.isArray(project)) {
    throw new LockfileError('pom.xml root element must be <project>.');
  }
  const projectRec = project as Record<string, unknown>;
  const props = extractProperties(projectRec);
  const managedVersions = new Map<string, string>();

  const depMgmt = projectRec.dependencyManagement as Record<string, unknown> | undefined;
  if (depMgmt && typeof depMgmt === 'object' && depMgmt.dependencies && typeof depMgmt.dependencies === 'object') {
    for (const dep of asArray((depMgmt.dependencies as Record<string, unknown>).dependency)) {
      if (!dep || typeof dep !== 'object') continue;
      const rec = dep as Record<string, unknown>;
      const g = resolveProps(asText(rec.groupId), props);
      const a = resolveProps(asText(rec.artifactId), props);
      const v = resolveProps(asText(rec.version), props);
      if (g && a && v) managedVersions.set(`${g}:${a}`, v);
    }
  }

  const merged = new Map<string, ParsedPackage>();
  collectDependencies(projectRec.dependencies, props, managedVersions, merged);
  if (merged.size === 0 && depMgmt && typeof depMgmt === 'object') {
    collectDependencies(depMgmt.dependencies, props, managedVersions, merged);
  }

  if (merged.size === 0) {
    throw new LockfileError('No resolved dependencies found in pom.xml.');
  }
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'maven', formatLabel: 'Maven pom.xml', packages };
}
