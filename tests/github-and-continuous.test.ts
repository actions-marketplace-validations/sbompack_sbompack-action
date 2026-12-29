import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { runContinuousUpload } from '../src/continuous';
import { upsertStickyPrComment } from '../src/github';
import { STICKY_COMMENT_MARKER } from '../src/render/comment';

describe('Sticky PR comment upsert, 403 graceful degradation, and Continuous API upload', () => {
  it('creates a comment on first run and updates in-place when sticky marker exists', async () => {
    const createComment = vi.fn().mockResolvedValue({ data: { id: 101 } });
    const updateComment = vi.fn().mockResolvedValue({ data: { id: 101 } });
    const paginate = vi
      .fn()
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([{ id: 101, body: `${STICKY_COMMENT_MARKER}\nold body` }]);

    const mockOctokit = {
      paginate,
      rest: {
        issues: {
          listComments: vi.fn(),
          createComment,
          updateComment,
        },
      },
    } as never;

    const first = await upsertStickyPrComment({
      token: 'ghs_test',
      prNumber: 7,
      body: `${STICKY_COMMENT_MARKER}\nfirst`,
      octokit: mockOctokit,
      owner: 'sbompack',
      repo: 'demo',
    });
    expect(first).toEqual({ status: 'created', commentId: 101 });
    expect(createComment).toHaveBeenCalledTimes(1);

    const second = await upsertStickyPrComment({
      token: 'ghs_test',
      prNumber: 7,
      body: `${STICKY_COMMENT_MARKER}\nsecond`,
      octokit: mockOctokit,
      owner: 'sbompack',
      repo: 'demo',
    });
    expect(second).toEqual({ status: 'updated', commentId: 101 });
    expect(updateComment).toHaveBeenCalledTimes(1);
  });

  it('degrades cleanly on HTTP 403 without throwing (e.g. fork PR or contents:read only)', async () => {
    const err403 = Object.assign(new Error('Resource not accessible by integration'), { status: 403 });
    const mockOctokit = {
      paginate: vi.fn().mockRejectedValue(err403),
      rest: { issues: { listComments: vi.fn(), createComment: vi.fn(), updateComment: vi.fn() } },
    } as never;

    const res = await upsertStickyPrComment({
      token: 'ghs_test',
      prNumber: 9,
      body: `${STICKY_COMMENT_MARKER}\nbody`,
      octokit: mockOctokit,
      owner: 'sbompack',
      repo: 'demo',
    });
    expect(res).toEqual({ status: 'skipped-permissions' });
  });

  it('uploads primary lockfile and triggers Continuous 5-in-1 pack build with Bearer token', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sbompack-ci-'));
    const lockPath = path.join(tmp, 'package-lock.json');
    fs.writeFileSync(lockPath, '{"lockfileVersion":3,"packages":{}}', 'utf-8');

    try {
      const seenCalls: Array<{ url: string; auth: string | null }> = [];
      const mockFetch = (async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = String(input);
        const headers = new Headers(init?.headers);
        seenCalls.push({ url, auth: headers.get('Authorization') });
        if (url.endsWith('/v1/scans')) {
          return new Response(JSON.stringify({ scanId: 'scan-123' }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (url.endsWith('/v1/packs')) {
          return new Response(JSON.stringify({ id: 'pack-456', status: 'building' }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response('Not found', { status: 404 });
      }) as typeof fetch;

      const out = await runContinuousUpload({
        apiUrl: 'https://api.sbompack.com',
        apiToken: 'sbmp_ci_secret123',
        lockfileAbsPath: lockPath,
        lockfileRelPath: 'package-lock.json',
        autoMuteDevDependencies: true,
        buildPack: true,
        reportLang: 'ja',
        companyName: 'Acme KK',
        projectTitle: 'Web Release 2.0',
        fetchImpl: mockFetch,
      });

      expect(out).toEqual({
        scanId: 'scan-123',
        packId: 'pack-456',
        status: 'building',
        packUrl: 'https://sbompack.com/ja/packs/pack-456',
        sourceFile: 'package-lock.json',
      });
      expect(seenCalls).toEqual([
        { url: 'https://api.sbompack.com/v1/scans', auth: 'Bearer sbmp_ci_secret123' },
        { url: 'https://api.sbompack.com/v1/packs', auth: 'Bearer sbmp_ci_secret123' },
      ]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
