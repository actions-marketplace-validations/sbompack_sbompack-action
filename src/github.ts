import * as core from '@actions/core';
import * as github from '@actions/github';
import type { BaseContentFetcher } from './diff';
import { STICKY_COMMENT_MARKER } from './render/comment';

type OctokitClient = ReturnType<typeof github.getOctokit>;

export interface PullRequestContext {
  isPullRequest: boolean;
  prNumber?: number;
  baseSha?: string;
  baseRef?: string;
}

export function extractPullRequestContext(): PullRequestContext {
  const pr = github.context.payload.pull_request as
    | { number?: number; base?: { sha?: string; ref?: string } }
    | undefined;
  if (!pr || typeof pr.number !== 'number') {
    return { isPullRequest: false };
  }
  return {
    isPullRequest: true,
    prNumber: pr.number,
    baseSha: pr.base?.sha,
    baseRef: pr.base?.ref,
  };
}

export function createGitHubBaseFetcher(token: string): BaseContentFetcher | undefined {
  if (!token) return undefined;
  const octokit = github.getOctokit(token);
  const { owner, repo } = github.context.repo;
  if (!owner || !repo) return undefined;

  return {
    async getContent(repoRelativePath: string, ref: string): Promise<string | null> {
      try {
        const res = await octokit.rest.repos.getContent({
          owner,
          repo,
          path: repoRelativePath,
          ref,
        });
        const data = res.data;
        if (!Array.isArray(data) && data.type === 'file' && 'content' in data && typeof data.content === 'string') {
          return Buffer.from(data.content, 'base64').toString('utf-8');
        }
        return null;
      } catch {
        return null;
      }
    },
  };
}

function getHttpStatus(err: unknown): number | undefined {
  if (err && typeof err === 'object' && 'status' in err) {
    const status = (err as { status?: unknown }).status;
    if (typeof status === 'number') return status;
  }
  return undefined;
}

export async function upsertStickyPrComment(options: {
  token: string;
  prNumber: number;
  body: string;
  octokit?: OctokitClient;
  owner?: string;
  repo?: string;
}): Promise<{ status: 'created' | 'updated' | 'skipped-permissions' | 'skipped-no-token'; commentId?: number }> {
  if (!options.token && !options.octokit) {
    return { status: 'skipped-no-token' };
  }
  const octokit = options.octokit ?? github.getOctokit(options.token);
  const owner = options.owner ?? github.context.repo.owner;
  const repo = options.repo ?? github.context.repo.repo;
  if (!owner || !repo) {
    return { status: 'skipped-no-token' };
  }

  try {
    const comments = await octokit.paginate(octokit.rest.issues.listComments, {
      owner,
      repo,
      issue_number: options.prNumber,
      per_page: 100,
    });

    const existing = comments.find(
      (c) => typeof c.body === 'string' && c.body.includes(STICKY_COMMENT_MARKER)
    );

    if (existing) {
      await octokit.rest.issues.updateComment({
        owner,
        repo,
        comment_id: existing.id,
        body: options.body,
      });
      return { status: 'updated', commentId: existing.id };
    }

    const created = await octokit.rest.issues.createComment({
      owner,
      repo,
      issue_number: options.prNumber,
      body: options.body,
    });
    return { status: 'created', commentId: created.data.id };
  } catch (err) {
    const httpStatus = getHttpStatus(err);
    if (httpStatus === 403 || httpStatus === 404) {
      core.info(
        `Skipping PR comment (HTTP ${httpStatus}: pull-requests: write permission not available, e.g. fork PR or read-only token). Full report was written to Job Summary.`
      );
      return { status: 'skipped-permissions' };
    }
    throw err;
  }
}
