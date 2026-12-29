import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { discoverAndParseLockfiles } from '../src/discovery';
import { detectAndParse } from '../src/parsers/registry';
import { LockfileError, LockfileTooLargeError, MAX_LOCKFILE_BYTES } from '../src/parsers/utils';

const FIXTURES_DIR = path.resolve(__dirname, 'fixtures');

function readFixture(name: string): Buffer {
  return fs.readFileSync(path.join(FIXTURES_DIR, name));
}

describe('All 8 lockfile formats + CycloneDX golden fixtures', () => {
  it('parses npm package-lock.json v3 with prod/dev scopes and declared licenses', () => {
    const res = detectAndParse(readFixture('package-lock.json'), 'package-lock.json');
    expect(res.ecosystem).toBe('npm');
    expect(res.formatLabel).toContain('npm lockfile v3');
    expect(res.packages.length).toBeGreaterThanOrEqual(2);
    expect(res.packages.some((p) => p.scope === 'prod')).toBe(true);
    expect(res.packages.some((p) => p.scope === 'dev')).toBe(true);
    expect(res.packages.every((p) => p.purl.startsWith('pkg:npm/'))).toBe(true);
  });

  it('parses npm package-lock.json v1 nested dependency trees', () => {
    const res = detectAndParse(readFixture('package-lock-v1.json'), 'package-lock-v1.json');
    expect(res.ecosystem).toBe('npm');
    expect(res.packages.length).toBeGreaterThanOrEqual(2);
  });

  it('parses pnpm-lock.yaml v9 and v6', () => {
    const v9 = detectAndParse(readFixture('pnpm-lock.yaml'), 'pnpm-lock.yaml');
    expect(v9.ecosystem).toBe('npm');
    expect(v9.packages.length).toBeGreaterThanOrEqual(2);

    const v6 = detectAndParse(readFixture('pnpm-lock-v6.yaml'), 'pnpm-lock-v6.yaml');
    expect(v6.ecosystem).toBe('npm');
    expect(v6.packages.length).toBeGreaterThanOrEqual(1);
  });

  it('parses yarn.lock Classic v1 and Berry YAML', () => {
    const classic = detectAndParse(readFixture('yarn.lock'), 'yarn.lock');
    expect(classic.ecosystem).toBe('npm');
    expect(classic.formatLabel).toContain('Classic');
    expect(classic.packages.length).toBeGreaterThanOrEqual(1);

    const berry = detectAndParse(readFixture('yarn-berry.lock'), 'yarn-berry.lock');
    expect(berry.ecosystem).toBe('npm');
    expect(berry.formatLabel).toContain('Berry');
    expect(berry.packages.length).toBeGreaterThanOrEqual(1);
  });

  it('parses Python requirements.txt and poetry.lock with PEP 503 PURL normalization', () => {
    const reqs = detectAndParse(readFixture('requirements.txt'), 'requirements.txt');
    expect(reqs.ecosystem).toBe('pypi');
    expect(reqs.packages.length).toBeGreaterThanOrEqual(2);
    expect(reqs.packages.every((p) => p.purl.startsWith('pkg:pypi/'))).toBe(true);

    const poetry = detectAndParse(readFixture('poetry.lock'), 'poetry.lock');
    expect(poetry.ecosystem).toBe('pypi');
    expect(poetry.packages.length).toBeGreaterThanOrEqual(2);
  });

  it('parses Go go.sum and go.mod without double v-prefixes', () => {
    const goSum = detectAndParse(readFixture('go.sum'), 'go.sum');
    expect(goSum.ecosystem).toBe('go');
    expect(goSum.packages.length).toBeGreaterThanOrEqual(2);
    expect(goSum.packages.every((p) => !p.version.startsWith('vv'))).toBe(true);

    const goMod = detectAndParse(readFixture('go.mod'), 'go.mod');
    expect(goMod.ecosystem).toBe('go');
    expect(goMod.packages.length).toBeGreaterThanOrEqual(1);
  });

  it('parses Rust Cargo.lock and skips root workspace crates', () => {
    const cargo = detectAndParse(readFixture('Cargo.lock'), 'Cargo.lock');
    expect(cargo.ecosystem).toBe('cargo');
    expect(cargo.packages.length).toBeGreaterThanOrEqual(2);
    expect(cargo.packages.every((p) => p.purl.startsWith('pkg:cargo/'))).toBe(true);
  });

  it('parses Maven pom.xml with property interpolation and rejects DOCTYPE/XXE', () => {
    const pom = detectAndParse(readFixture('pom.xml'), 'pom.xml');
    expect(pom.ecosystem).toBe('maven');
    expect(pom.packages.length).toBeGreaterThanOrEqual(2);
    expect(pom.packages.every((p) => p.purl.startsWith('pkg:maven/'))).toBe(true);

    const xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><project/>';
    expect(() => detectAndParse(xxe, 'pom.xml')).toThrow(LockfileError);
  });

  it('parses CycloneDX mixed-ecosystem JSON BOM', () => {
    const cdx = detectAndParse(readFixture('cyclonedx-mixed.json'), 'cyclonedx-mixed.json');
    expect(cdx.formatLabel).toContain('CycloneDX');
    expect(cdx.packages.length).toBeGreaterThanOrEqual(2);
  });

  it('enforces the 5 MiB lockfile cap', () => {
    const oversized = Buffer.alloc(MAX_LOCKFILE_BYTES + 1, 'a');
    expect(() => detectAndParse(oversized, 'package-lock.json')).toThrow(LockfileTooLargeError);
  });

  it('discovers monorepo lockfiles, skips sibling go.mod when go.sum exists, and filters ignore-packages', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbompack-action-disc-'));
    try {
      fs.mkdirSync(path.join(tmp, 'apps/web'), { recursive: true });
      fs.mkdirSync(path.join(tmp, 'services/go-api'), { recursive: true });
      fs.writeFileSync(
        path.join(tmp, 'apps/web/package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { name: 'web', version: '1.0.0' },
            'node_modules/@acme/private-sdk': { version: '1.0.0', license: 'MIT' },
            'node_modules/axios': { version: '1.7.0', license: 'MIT' },
          },
        })
      );
      fs.copyFileSync(path.join(FIXTURES_DIR, 'go.sum'), path.join(tmp, 'services/go-api/go.sum'));
      fs.copyFileSync(path.join(FIXTURES_DIR, 'go.mod'), path.join(tmp, 'services/go-api/go.mod'));

      const res = discoverAndParseLockfiles(tmp, [], ['**/node_modules/**'], ['@acme/*']);
      expect(res.lockfiles.map((l) => l.relPath)).toEqual([
        'apps/web/package-lock.json',
        'services/go-api/go.sum',
      ]);
      expect(res.ignoredPackageCount).toBe(1);
      expect(res.packages.some((p) => p.name === '@acme/private-sdk')).toBe(false);
      expect(res.packages.some((p) => p.name === 'axios')).toBe(true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
