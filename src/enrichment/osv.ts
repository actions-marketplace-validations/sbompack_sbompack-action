import type { ParsedPackage, SeverityLevel, VulnerabilityFinding } from '../types';

const OSV_QUERYBATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_BASE_URL = 'https://api.osv.dev/v1/vulns';
const OSV_BATCH_SIZE = 1000;
const DETAIL_CONCURRENCY = 8;
const USER_AGENT = 'sbompack-action/1.0 (+https://sbompack.com)';

const OSV_ECO_MAP: Record<string, string> = {
  npm: 'npm',
  pypi: 'PyPI',
  go: 'Go',
  cargo: 'crates.io',
  maven: 'Maven',
  nuget: 'NuGet',
};

interface OsvBatchResponse {
  results?: Array<{
    vulns?: Array<{ id?: string; modified?: string }>;
  }>;
}

interface OsvAdvisoryDetail {
  id?: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: Array<{ type?: string; score?: string }>;
  database_specific?: { severity?: string; cvss?: { score?: number } };
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
}

export interface OsvQueryResult {
  vulnsByPkgKey: Map<string, VulnerabilityFinding[]>;
  degraded: boolean;
}

export function pkgMapKey(pkg: Pick<ParsedPackage, 'ecosystem' | 'name' | 'version'>): string {
  return `${pkg.ecosystem.toLowerCase()}\0${pkg.name.toLowerCase()}\0${pkg.version}`;
}

function scoreToSeverity(score?: number): SeverityLevel {
  if (score == null || Number.isNaN(score)) return 'UNKNOWN';
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  if (score > 0) return 'LOW';
  return 'UNKNOWN';
}

function normalizeSeverityText(raw?: string): SeverityLevel | undefined {
  if (!raw) return undefined;
  const upper = raw.trim().toUpperCase();
  if (upper === 'CRITICAL') return 'CRITICAL';
  if (upper === 'HIGH') return 'HIGH';
  if (upper === 'MODERATE' || upper === 'MEDIUM') return 'MEDIUM';
  if (upper === 'LOW') return 'LOW';
  return undefined;
}

/**
 * Lightweight CVSS v3.1 base-score estimator when OSV only supplies a vector string
 * and database_specific.severity is absent.
 */
function parseCvssVectorApproximateSeverity(vector: string): { severity: SeverityLevel; score?: number } {
  const numeric = Number(vector);
  if (!Number.isNaN(numeric) && numeric >= 0 && numeric <= 10) {
    return { severity: scoreToSeverity(numeric), score: numeric };
  }
  if (!vector.startsWith('CVSS:3.') && !vector.startsWith('CVSS:4.')) {
    return { severity: 'UNKNOWN' };
  }
  const metrics = new Map<string, string>();
  for (const part of vector.split('/')) {
    const [k, v] = part.split(':');
    if (k && v) metrics.set(k, v);
  }
  const av = metrics.get('AV');
  const pr = metrics.get('PR');
  const c = metrics.get('C') ?? metrics.get('VC');
  const i = metrics.get('I') ?? metrics.get('VI');
  const a = metrics.get('A') ?? metrics.get('VA');
  const highCount = [c, i, a].filter((x) => x === 'H').length;
  if (av === 'N' && pr === 'N' && highCount >= 2) {
    return { severity: 'CRITICAL', score: 9.1 };
  }
  if (highCount >= 2 || (av === 'N' && highCount >= 1)) {
    return { severity: 'HIGH', score: 7.5 };
  }
  if (highCount === 1 || [c, i, a].some((x) => x === 'L')) {
    return { severity: 'MEDIUM', score: 5.3 };
  }
  return { severity: 'LOW', score: 3.1 };
}

function extractSeverityAndScore(detail: OsvAdvisoryDetail): { severity: SeverityLevel; score?: number } {
  const dbScore = detail.database_specific?.cvss?.score;
  const dbSev = normalizeSeverityText(detail.database_specific?.severity);

  let bestScore: number | undefined = typeof dbScore === 'number' ? dbScore : undefined;
  let vectorSev: SeverityLevel | undefined;

  if (Array.isArray(detail.severity)) {
    for (const item of detail.severity) {
      if (!item?.score) continue;
      const parsed = parseCvssVectorApproximateSeverity(item.score);
      if (parsed.score != null && (bestScore == null || parsed.score > bestScore)) {
        bestScore = parsed.score;
      }
      if (!vectorSev || vectorSev === 'UNKNOWN') {
        vectorSev = parsed.severity;
      }
    }
  }

  if (dbSev) return { severity: dbSev, score: bestScore };
  if (bestScore != null) return { severity: scoreToSeverity(bestScore), score: bestScore };
  if (vectorSev) return { severity: vectorSev, score: bestScore };
  return { severity: 'UNKNOWN' };
}

function extractFixedVersion(detail: OsvAdvisoryDetail, pkgName: string): string | undefined {
  if (!Array.isArray(detail.affected)) return undefined;
  const lowerPkg = pkgName.toLowerCase();
  const fixedList: string[] = [];
  for (const aff of detail.affected) {
    const affName = String(aff.package?.name ?? '').toLowerCase();
    if (affName && affName !== lowerPkg) continue;
    for (const range of aff.ranges ?? []) {
      for (const ev of range.events ?? []) {
        if (typeof ev.fixed === 'string' && ev.fixed.trim()) {
          fixedList.push(ev.fixed.trim());
        }
      }
    }
  }
  return fixedList.length > 0 ? fixedList[fixedList.length - 1] : undefined;
}

async function fetchJsonWithRetry<T>(
  url: string,
  init: RequestInit,
  fetchImpl: typeof fetch,
  timeoutMs: number
): Promise<T | null> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const res = await fetchImpl(url, {
        ...init,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'application/json',
          ...(init.headers ?? {}),
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        return (await res.json()) as T;
      }
      if (res.status < 500 && res.status !== 429) {
        return null;
      }
    } catch {
      // Retry transient network failures once.
    }
    if (attempt === 0) {
      await new Promise((r) => setTimeout(r, 400));
    }
  }
  return null;
}

export async function queryOsvVulnerabilities(
  packages: ParsedPackage[],
  kevSet: Set<string>,
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 10_000
): Promise<OsvQueryResult> {
  const vulnsByPkgKey = new Map<string, VulnerabilityFinding[]>();
  if (packages.length === 0) return { vulnsByPkgKey, degraded: false };

  let degraded = false;
  const advisoryIdsByPkg = new Map<string, string[]>();
  const uniqueAdvisoryIds = new Set<string>();

  for (let offset = 0; offset < packages.length; offset += OSV_BATCH_SIZE) {
    const chunk = packages.slice(offset, offset + OSV_BATCH_SIZE);
    const queries = chunk.map((pkg) => {
      const osvEco = OSV_ECO_MAP[pkg.ecosystem.toLowerCase()];
      if (osvEco) {
        return {
          version: pkg.version,
          package: { ecosystem: osvEco, name: pkg.name },
        };
      }
      return { package: { purl: pkg.purl } };
    });

    const body = await fetchJsonWithRetry<OsvBatchResponse>(
      OSV_QUERYBATCH_URL,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ queries }),
      },
      fetchImpl,
      timeoutMs
    );

    if (!body || !Array.isArray(body.results)) {
      degraded = true;
      continue;
    }

    for (let idx = 0; idx < chunk.length; idx += 1) {
      const pkg = chunk[idx];
      const matches = body.results[idx]?.vulns ?? [];
      if (matches.length === 0) continue;
      const ids: string[] = [];
      for (const m of matches) {
        if (typeof m?.id === 'string' && m.id.trim()) {
          const id = m.id.trim();
          ids.push(id);
          uniqueAdvisoryIds.add(id);
        }
      }
      if (ids.length > 0) {
        advisoryIdsByPkg.set(pkgMapKey(pkg), [...new Set(ids)]);
      }
    }
  }

  // Fetch advisory details only for matched IDs with bounded concurrency.
  const detailById = new Map<string, OsvAdvisoryDetail>();
  const idQueue = [...uniqueAdvisoryIds];
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < idQueue.length) {
      const advId = idQueue[cursor++];
      const detail = await fetchJsonWithRetry<OsvAdvisoryDetail>(
        `${OSV_VULN_BASE_URL}/${encodeURIComponent(advId)}`,
        { method: 'GET' },
        fetchImpl,
        timeoutMs
      );
      if (detail) {
        detailById.set(advId, detail);
      } else {
        degraded = true;
      }
    }
  }

  if (idQueue.length > 0) {
    const workerCount = Math.min(DETAIL_CONCURRENCY, idQueue.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
  }

  for (const pkg of packages) {
    const key = pkgMapKey(pkg);
    const ids = advisoryIdsByPkg.get(key);
    if (!ids || ids.length === 0) continue;

    const findings: VulnerabilityFinding[] = [];
    for (const advId of ids) {
      const detail = detailById.get(advId);
      const aliases = Array.isArray(detail?.aliases)
        ? detail!.aliases.map((a) => String(a).trim()).filter(Boolean)
        : [];
      const cveId = [advId, ...aliases]
        .map((x) => x.toUpperCase())
        .find((x) => x.startsWith('CVE-'));

      const { severity, score } = detail
        ? extractSeverityAndScore(detail)
        : { severity: 'UNKNOWN' as SeverityLevel, score: undefined };

      const isKev = Boolean(
        (cveId && kevSet.has(cveId)) || aliases.some((a) => kevSet.has(a.toUpperCase()))
      );

      findings.push({
        advisoryId: advId,
        cveId,
        aliases,
        summary: String(detail?.summary ?? '').trim(),
        severity,
        cvssScore: score,
        isKev,
        fixedVersion: detail ? extractFixedVersion(detail, pkg.name) : undefined,
        isMuted: false,
      });
    }

    vulnsByPkgKey.set(key, findings);
  }

  return { vulnsByPkgKey, degraded };
}
