import fs from 'node:fs';
import path from 'node:path';
import type { ContinuousPackResult, ReportLang } from './types';

export interface ContinuousUploadOptions {
  apiUrl: string;
  apiToken: string;
  lockfileAbsPath: string;
  lockfileRelPath: string;
  autoMuteDevDependencies: boolean;
  buildPack: boolean;
  reportLang: ReportLang;
  companyName?: string;
  projectTitle?: string;
  fetchImpl?: typeof fetch;
}

export async function runContinuousUpload(
  options: ContinuousUploadOptions
): Promise<ContinuousPackResult> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const baseUrl = options.apiUrl.replace(/\/+$/, '');
  const webBase = baseUrl.includes('api.sbompack.com')
    ? 'https://sbompack.com'
    : baseUrl;

  const fileBytes = fs.readFileSync(options.lockfileAbsPath);
  const form = new FormData();
  form.append('file', new Blob([fileBytes]), path.basename(options.lockfileAbsPath));
  form.append('filename', options.lockfileRelPath);
  form.append('autoMuteDevDependencies', options.autoMuteDevDependencies ? 'true' : 'false');

  const scanRes = await fetchImpl(`${baseUrl}/v1/scans`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${options.apiToken}`,
      Accept: 'application/json',
    },
    body: form,
    signal: AbortSignal.timeout(30_000),
  });

  if (!scanRes.ok) {
    const detail = await scanRes.text().catch(() => '');
    throw new Error(`SBOMPack API POST /v1/scans failed (HTTP ${scanRes.status}): ${detail.slice(0, 240)}`);
  }

  const scanBody = (await scanRes.json()) as { scanId?: string };
  if (!scanBody.scanId) {
    throw new Error('SBOMPack API POST /v1/scans response missing scanId.');
  }

  const result: ContinuousPackResult = {
    scanId: scanBody.scanId,
    sourceFile: options.lockfileRelPath,
  };

  if (!options.buildPack) {
    return result;
  }

  const packPayload: Record<string, string> = {
    scanId: scanBody.scanId,
    reportLang: options.reportLang,
  };
  if (options.companyName) packPayload.companyName = options.companyName;
  if (options.projectTitle) packPayload.projectTitle = options.projectTitle;

  const packRes = await fetchImpl(`${baseUrl}/v1/packs`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${options.apiToken}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(packPayload),
    signal: AbortSignal.timeout(30_000),
  });

  if (!packRes.ok) {
    const detail = await packRes.text().catch(() => '');
    throw new Error(`SBOMPack API POST /v1/packs failed (HTTP ${packRes.status}): ${detail.slice(0, 240)}`);
  }

  const packBody = (await packRes.json()) as { id?: string; status?: string };
  if (packBody.id) {
    result.packId = packBody.id;
    result.status = packBody.status ?? 'building';
    const langPrefix = options.reportLang === 'ja' ? '/ja' : '';
    result.packUrl = `${webBase}${langPrefix}/packs/${packBody.id}`;
  }

  return result;
}
