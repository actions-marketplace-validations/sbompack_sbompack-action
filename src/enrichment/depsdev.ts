import type { ParsedPackage } from '../types';
import { pkgMapKey } from './osv';

const DEPS_DEV_BATCH_URL = 'https://api.deps.dev/v3alpha/versionbatch';
const DEPS_DEV_BATCH_SIZE = 5000;
const USER_AGENT = 'sbompack-action/1.0 (+https://sbompack.com)';

const DEPS_DEV_SYSTEM_MAP: Record<string, string> = {
  npm: 'NPM',
  pypi: 'PYPI',
  go: 'GO',
  cargo: 'CARGO',
  maven: 'MAVEN',
  nuget: 'NUGET',
};

export interface DepsDevResult {
  licensesByPkgKey: Map<string, string>;
  degraded: boolean;
}

export async function fetchDepsDevLicenses(
  packages: ParsedPackage[],
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 8_000
): Promise<DepsDevResult> {
  const licensesByPkgKey = new Map<string, string>();
  const targets = packages.filter((pkg) => !pkg.declaredLicense);
  if (targets.length === 0) return { licensesByPkgKey, degraded: false };

  const mapped: Array<{ key: string; system: string; name: string; version: string }> = [];
  for (const pkg of targets) {
    const system = DEPS_DEV_SYSTEM_MAP[pkg.ecosystem.toLowerCase()];
    if (!system) continue;
    mapped.push({
      key: pkgMapKey(pkg),
      system,
      name: pkg.name,
      version: pkg.version,
    });
  }
  if (mapped.length === 0) return { licensesByPkgKey, degraded: false };

  let degraded = false;
  for (let offset = 0; offset < mapped.length; offset += DEPS_DEV_BATCH_SIZE) {
    let chunk = mapped.slice(offset, offset + DEPS_DEV_BATCH_SIZE);
    const buildPayload = (items: typeof chunk) =>
      JSON.stringify({
        requests: items.map((item) => ({
          versionKey: { system: item.system, name: item.name, version: item.version },
        })),
      });

    try {
      let res = await fetchImpl(DEPS_DEV_BATCH_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': USER_AGENT,
        },
        body: buildPayload(chunk),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (res.status === 400 && chunk.some((item) => item.system === 'NUGET')) {
        chunk = chunk.filter((item) => item.system !== 'NUGET');
        if (chunk.length === 0) continue;
        res = await fetchImpl(DEPS_DEV_BATCH_URL, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'User-Agent': USER_AGENT,
          },
          body: buildPayload(chunk),
          signal: AbortSignal.timeout(timeoutMs),
        });
      }

      if (!res.ok) {
        degraded = true;
        continue;
      }

      const body = (await res.json()) as {
        responses?: Array<{ version?: { licenses?: string[] } }>;
      };
      const responses = Array.isArray(body.responses) ? body.responses : [];
      for (let idx = 0; idx < responses.length && idx < chunk.length; idx += 1) {
        const lics = responses[idx]?.version?.licenses;
        if (!Array.isArray(lics)) continue;
        const clean = lics.map((x) => String(x).trim()).filter(Boolean);
        if (clean.length > 0) {
          licensesByPkgKey.set(chunk[idx].key, clean.length === 1 ? clean[0] : clean.join(' OR '));
        }
      }
    } catch {
      degraded = true;
    }
  }

  return { licensesByPkgKey, degraded };
}
