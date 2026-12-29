import type { RiskTier } from '../types';

/**
 * Deterministic SPDX risk-tier catalog aligned with SBOMPack's supply_chain_licenses table.
 * Keys are lowercased canonical SPDX identifiers and common aliases.
 */
const PERMISSIVE_IDS = [
  '0bsd',
  'apache-1.0',
  'apache-1.1',
  'apache-2.0',
  'artistic-1.0',
  'artistic-2.0',
  'blueoak-1.0.0',
  'bsd-1-clause',
  'bsd-2-clause',
  'bsd-2-clause-freebsd',
  'bsd-2-clause-netbsd',
  'bsd-2-clause-patent',
  'bsd-3-clause',
  'bsd-3-clause-clear',
  'bsd-3-clause-lbnl',
  'bsd-3-clause-no-nuclear-warranty',
  'bsd-4-clause',
  'bsl-1.0',
  'cc-by-3.0',
  'cc-by-4.0',
  'cc0-1.0',
  'curl',
  'fair',
  'hpnd',
  'icu',
  'ijg',
  'isc',
  'json',
  'libpng-2.0',
  'mit',
  'mit-0',
  'mit-cmu',
  'mit-modern-variant',
  'mitnfa',
  'ms-pl',
  'ncsa',
  'ntp',
  'openssl',
  'postgresql',
  'psf-2.0',
  'python-2.0',
  'ruby',
  'sgi-b-2.0',
  'unicode-3.0',
  'unicode-dfs-2015',
  'unicode-dfs-2016',
  'unlicense',
  'upl-1.0',
  'w3c',
  'wtfpl',
  'x11',
  'xnet',
  'zlib',
  'zpl-2.1',
];

const WEAK_COPYLEFT_IDS = [
  'apsl-2.0',
  'cc-by-sa-3.0',
  'cc-by-sa-4.0',
  'cddl-1.0',
  'cddl-1.1',
  'cecill-c',
  'cpl-1.0',
  'epl-1.0',
  'epl-2.0',
  'eupl-1.1',
  'ipl-1.0',
  'lgpl-2.0',
  'lgpl-2.0-only',
  'lgpl-2.0-or-later',
  'lgpl-2.0+',
  'lgpl-2.1',
  'lgpl-2.1-only',
  'lgpl-2.1-or-later',
  'lgpl-2.1+',
  'lgpl-3.0',
  'lgpl-3.0-only',
  'lgpl-3.0-or-later',
  'lgpl-3.0+',
  'lppl-1.3c',
  'mpl-1.0',
  'mpl-1.1',
  'mpl-2.0',
  'mpl-2.0-no-copyleft-exception',
  'ms-rl',
  'npl-1.1',
  'ofl-1.1',
  'ofl-1.1-no-rfn',
  'ofl-1.1-rfn',
  'qpl-1.0',
  'sissl',
  'spl-1.0',
];

const STRONG_COPYLEFT_IDS = [
  'agpl-1.0',
  'agpl-1.0-only',
  'agpl-1.0-or-later',
  'agpl-3.0',
  'agpl-3.0-only',
  'agpl-3.0-or-later',
  'agpl-3.0+',
  'apsl-1.2',
  'busl-1.1',
  'catosl-1.1',
  'cecill-2.0',
  'cecill-2.1',
  'cpal-1.0',
  'elastic-2.0',
  'eupl-1.2',
  'gpl-1.0',
  'gpl-1.0-only',
  'gpl-1.0-or-later',
  'gpl-1.0+',
  'gpl-2.0',
  'gpl-2.0-only',
  'gpl-2.0-or-later',
  'gpl-2.0+',
  'gpl-3.0',
  'gpl-3.0-only',
  'gpl-3.0-or-later',
  'gpl-3.0+',
  'osl-1.0',
  'osl-2.0',
  'osl-2.1',
  'osl-3.0',
  'rpl-1.5',
  'rpsl-1.0',
  'sleepycat',
  'sspl-1.0',
];

const LICENSE_TIER_MAP = new Map<string, RiskTier>();
for (const id of PERMISSIVE_IDS) LICENSE_TIER_MAP.set(id, 'Permissive');
for (const id of WEAK_COPYLEFT_IDS) LICENSE_TIER_MAP.set(id, 'Weak Copyleft');
for (const id of STRONG_COPYLEFT_IDS) LICENSE_TIER_MAP.set(id, 'Strong Copyleft');

export function lookupSingleLicenseTier(rawToken: string): RiskTier {
  const token = rawToken.trim().toLowerCase();
  if (!token || token === 'noassertion' || token === 'none' || token === 'unknown' || token === 'unlicensed') {
    return 'Unknown';
  }
  const direct = LICENSE_TIER_MAP.get(token);
  if (direct) return direct;

  // Fallback pattern matching for common non-canonical SPDX strings found in lockfiles.
  if (token.startsWith('agpl') || token.startsWith('gpl-') || token === 'gpl' || token.startsWith('sspl')) {
    return 'Strong Copyleft';
  }
  if (token.startsWith('lgpl') || token.startsWith('mpl-') || token.startsWith('epl-') || token.startsWith('cddl')) {
    return 'Weak Copyleft';
  }
  if (
    token === 'apache' ||
    token.startsWith('apache-') ||
    token.startsWith('bsd-') ||
    token === 'bsd' ||
    token === 'mit' ||
    token === 'isc'
  ) {
    return 'Permissive';
  }
  return 'Unknown';
}
