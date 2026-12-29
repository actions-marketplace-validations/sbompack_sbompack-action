import { parse as parseToml } from 'smol-toml';
import type { ParsedPackage, ParseResult } from '../types';
import { buildPurl, decodeUtf8, LockfileError } from './utils';

export function parseCargoLock(content: Buffer | string, _filename = 'Cargo.lock'): ParseResult {
  const text = decodeUtf8(content);
  let data: Record<string, unknown>;
  try {
    data = parseToml(text) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new LockfileError(`Malformed Cargo.lock TOML: ${msg}`);
  }

  const pkgList = data.package;
  if (!Array.isArray(pkgList) || pkgList.length === 0) {
    throw new LockfileError('No [[package]] entries found in Cargo.lock.');
  }

  const hasSourcedPkgs = pkgList.some(
    (entry) => entry && typeof entry === 'object' && Boolean((entry as Record<string, unknown>).source)
  );

  const merged = new Map<string, ParsedPackage>();
  for (const entry of pkgList) {
    if (!entry || typeof entry !== 'object') continue;
    const rec = entry as Record<string, unknown>;
    if (typeof rec.name !== 'string' || typeof rec.version !== 'string') continue;
    const name = rec.name.trim();
    const version = rec.version.trim();
    if (!name || !version) continue;

    // Skip root workspace crates that carry no external source or checksum.
    if (hasSourcedPkgs && !rec.source && !rec.checksum) continue;

    merged.set(`${name}\0${version}`, {
      ecosystem: 'cargo',
      name,
      version,
      scope: 'prod',
      purl: buildPurl('cargo', name, version),
    });
  }

  if (merged.size === 0) {
    throw new LockfileError('No external crate packages found in Cargo.lock.');
  }

  const lockVer = data.version;
  const formatLabel = lockVer != null ? `Cargo lockfile v${lockVer}` : 'Cargo.lock';
  const packages = [...merged.values()].sort(
    (a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.version.localeCompare(b.version)
  );
  return { ecosystem: 'cargo', formatLabel, packages };
}
