import path from 'node:path';
import * as core from '@actions/core';
import type { ActionConfig, FailOnLevel, FailOnScope, ReportLang } from './types';

const VALID_FAIL_ON = new Set<FailOnLevel>([
  'none',
  'kev',
  'critical',
  'high',
  'copyleft',
  'high-or-copyleft',
]);
const VALID_FAIL_ON_SCOPE = new Set<FailOnScope>(['all', 'introduced']);
const VALID_LANGS = new Set<ReportLang>(['en', 'ja']);

export const DEFAULT_EXCLUDES = [
  '**/node_modules/**',
  '**/.git/**',
  '**/vendor/**',
  '**/dist/**',
  '**/build/**',
  '**/.venv/**',
];

export function parseListInput(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

export function parseBoolInput(raw: string, fallback: boolean): boolean {
  const cleaned = raw.trim().toLowerCase();
  if (!cleaned) return fallback;
  if (['true', '1', 'yes', 'y', 'on'].includes(cleaned)) return true;
  if (['false', '0', 'no', 'n', 'off'].includes(cleaned)) return false;
  throw new Error(`Invalid boolean input value: "${raw}". Expected true or false.`);
}

export function resolveSafeSubpath(baseDir: string, targetPath: string): string {
  const resolvedBase = path.resolve(baseDir);
  const resolvedTarget = path.resolve(resolvedBase, targetPath);
  const rel = path.relative(resolvedBase, resolvedTarget);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new Error(`Path "${targetPath}" escapes working directory "${resolvedBase}".`);
  }
  return resolvedTarget;
}

export function parseConfigFromEnv(
  getInput: (name: string) => string = (name) => core.getInput(name)
): ActionConfig {
  const failOnRaw = (getInput('fail-on') || 'none').trim().toLowerCase() as FailOnLevel;
  if (!VALID_FAIL_ON.has(failOnRaw)) {
    throw new Error(
      `Invalid fail-on value "${failOnRaw}". Allowed: ${[...VALID_FAIL_ON].join(', ')}.`
    );
  }

  const failOnScopeRaw = (getInput('fail-on-scope') || 'all').trim().toLowerCase() as FailOnScope;
  if (!VALID_FAIL_ON_SCOPE.has(failOnScopeRaw)) {
    throw new Error(
      `Invalid fail-on-scope value "${failOnScopeRaw}". Allowed: all, introduced.`
    );
  }

  const langRaw = (getInput('lang') || 'en').trim().toLowerCase() as ReportLang;
  if (!VALID_LANGS.has(langRaw)) {
    throw new Error(`Invalid lang value "${langRaw}". Allowed: en, ja.`);
  }

  const workingDirRaw = (getInput('working-directory') || '.').trim() || '.';
  const workingDirectory = path.resolve(process.cwd(), workingDirRaw);
  const excludeInput = parseListInput(getInput('exclude') || '');

  const apiUrlRaw = (getInput('api-url') || 'https://api.sbompack.com').trim().replace(/\/+$/, '');
  if (apiUrlRaw) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(apiUrlRaw);
    } catch {
      throw new Error(`Invalid api-url: "${apiUrlRaw}".`);
    }
    if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
      throw new Error(`Unsupported api-url protocol: "${parsedUrl.protocol}".`);
    }
  }

  const apiToken = (getInput('api-token') || '').trim();
  const githubToken = (getInput('github-token') || process.env.GITHUB_TOKEN || '').trim();
  if (apiToken) core.setSecret(apiToken);

  return {
    files: parseListInput(getInput('files') || ''),
    workingDirectory,
    exclude: excludeInput.length > 0 ? excludeInput : DEFAULT_EXCLUDES,
    ignorePackages: parseListInput(getInput('ignore-packages') || ''),
    autoMuteDevDependencies: parseBoolInput(getInput('auto-mute-dev-dependencies') || 'true', true),
    failOn: failOnRaw,
    failOnScope: failOnScopeRaw,
    commentPr: parseBoolInput(getInput('comment-pr') || 'true', true),
    lang: langRaw,
    badgeJsonPath: (getInput('badge-json-path') || '').trim(),
    reportJsonPath: (getInput('report-json-path') || '').trim(),
    githubToken,
    apiToken,
    apiUrl: apiUrlRaw || 'https://api.sbompack.com',
    buildPack: parseBoolInput(getInput('build-pack') || 'false', false),
    companyName: (getInput('company-name') || '').trim(),
    projectTitle: (getInput('project-title') || '').trim(),
  };
}
