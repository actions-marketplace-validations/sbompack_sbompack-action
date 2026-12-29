import fs from 'node:fs';
import path from 'node:path';

const KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const OUT_PATH = path.resolve(import.meta.dirname, '../src/data/kev-snapshot.json');

async function main() {
  const res = await fetch(KEV_URL, {
    headers: { 'User-Agent': 'sbompack-action/1.0 (+https://sbompack.com)' },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch CISA KEV catalog: HTTP ${res.status}`);
  }
  const body = await res.json();
  const vulns = Array.isArray(body.vulnerabilities) ? body.vulnerabilities : [];
  const cves = [...new Set(vulns.map((v) => String(v.cveID || '').trim().toUpperCase()).filter((id) => id.startsWith('CVE-')))].sort();
  if (cves.length < 500) {
    throw new Error(`Unexpectedly small KEV list: ${cves.length}`);
  }
  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  const payload = {
    catalogVersion: String(body.catalogVersion || new Date().toISOString().slice(0, 10)),
    count: cves.length,
    cves,
  };
  fs.writeFileSync(OUT_PATH, JSON.stringify(payload) + '\n', 'utf-8');
  console.log(`Wrote ${cves.length} CISA KEV IDs (${payload.catalogVersion}) to ${OUT_PATH}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
