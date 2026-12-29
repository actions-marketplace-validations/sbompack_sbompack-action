import kevSnapshot from '../data/kev-snapshot.json';

const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const USER_AGENT = 'sbompack-action/1.0 (+https://sbompack.com)';

export interface KevLoadResult {
  cveSet: Set<string>;
  source: 'live' | 'snapshot';
  catalogVersion: string;
}

export async function loadCisaKevSet(
  fetchImpl: typeof fetch = fetch,
  timeoutMs = 5_000
): Promise<KevLoadResult> {
  try {
    const res = await fetchImpl(CISA_KEV_URL, {
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.ok) {
      const body = (await res.json()) as {
        catalogVersion?: string;
        vulnerabilities?: Array<{ cveID?: string }>;
      };
      if (Array.isArray(body.vulnerabilities) && body.vulnerabilities.length > 0) {
        const set = new Set<string>();
        for (const item of body.vulnerabilities) {
          const id = String(item?.cveID ?? '').trim().toUpperCase();
          if (id.startsWith('CVE-')) set.add(id);
        }
        if (set.size > 0) {
          return {
            cveSet: set,
            source: 'live',
            catalogVersion: String(body.catalogVersion ?? 'live'),
          };
        }
      }
    }
  } catch {
    // Gracefully fall back to bundled snapshot.
  }

  return {
    cveSet: new Set((kevSnapshot.cves as string[]).map((c) => c.toUpperCase())),
    source: 'snapshot',
    catalogVersion: String(kevSnapshot.catalogVersion ?? 'bundled'),
  };
}
