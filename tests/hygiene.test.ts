import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const REPO_ROOT = path.resolve(__dirname, '..');

function walkSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'fixtures') {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkSourceFiles(full));
    } else if (/\.(ts|js|mjs|yml|yaml|md|json)$/.test(entry.name) || entry.name === 'LICENSE') {
      if (entry.name === 'package-lock.json' || entry.name === 'kev-snapshot.json') continue;
      out.push(full);
    }
  }
  return out;
}

describe('Public repository identity, runtime, and file-size hygiene', () => {
  it('uses node24 runtime in action.yml with Marketplace branding', () => {
    const actionYml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf-8');
    expect(actionYml).toContain("using: 'node24'");
    expect(actionYml).toContain("main: 'dist/index.js'");
    expect(actionYml).toContain('branding:');
    expect(actionYml).toContain("icon: 'shield'");
  });

  it('contains zero personal names, personal emails, or secrets across public files', () => {
    const forbidden = [
      /\bparry\b/i,
      /\bqiupengyuan\b/i,
      /\bqiu\b/i,
      /sbmp_ci_[a-zA-Z0-9_-]{20,}/,
      /ghp_[a-zA-Z0-9]{20,}/,
    ];
    const files = walkSourceFiles(REPO_ROOT).filter((f) => !f.endsWith('hygiene.test.ts'));
    expect(files.length).toBeGreaterThan(10);

    for (const file of files) {
      const content = fs.readFileSync(file, 'utf-8');
      for (const re of forbidden) {
        expect(content, `Forbidden pattern ${re} matched in ${path.relative(REPO_ROOT, file)}`).not.toMatch(re);
      }
    }
  });

  it('keeps every handwritten TypeScript file strictly under 1,000 lines', () => {
    const tsFiles = walkSourceFiles(path.join(REPO_ROOT, 'src')).filter((f) => f.endsWith('.ts'));
    expect(tsFiles.length).toBeGreaterThan(10);
    for (const file of tsFiles) {
      const lineCount = fs.readFileSync(file, 'utf-8').split('\n').length;
      expect(lineCount, `${path.relative(REPO_ROOT, file)} exceeds 1000 lines`).toBeLessThan(1000);
    }
  });
});
