import type { RiskTier } from '../types';
import { lookupSingleLicenseTier } from './spdx-catalog';

const OR_RANK: Record<RiskTier, number> = {
  Permissive: 0,
  'Weak Copyleft': 1,
  'Strong Copyleft': 2,
  Unknown: 3,
};

const AND_RANK: Record<RiskTier, number> = {
  Permissive: 0,
  'Weak Copyleft': 1,
  Unknown: 2,
  'Strong Copyleft': 3,
};

const SPDX_TOKEN_RE = /\(|\)|[^\s()]+/g;

function combineOr(left: RiskTier, right: RiskTier): RiskTier {
  return OR_RANK[left] <= OR_RANK[right] ? left : right;
}

function combineAnd(left: RiskTier, right: RiskTier): RiskTier {
  return AND_RANK[left] >= AND_RANK[right] ? left : right;
}

function tokenizeSpdxExpression(expr: string): string[] {
  const rawTokens = expr.match(SPDX_TOKEN_RE) ?? [];
  const merged: string[] = [];
  let idx = 0;
  while (idx < rawTokens.length) {
    const tok = rawTokens[idx];
    if (
      idx + 2 < rawTokens.length &&
      rawTokens[idx + 1].toUpperCase() === 'WITH' &&
      tok !== '(' &&
      tok !== ')' &&
      rawTokens[idx + 2] !== '(' &&
      rawTokens[idx + 2] !== ')'
    ) {
      // Preserve base license identifier when paired with a WITH exception.
      merged.push(tok);
      idx += 3;
      continue;
    }
    merged.push(tok);
    idx += 1;
  }
  return merged;
}

/**
 * Classify a parenthesized SPDX license expression using Shunting-yard (WITH > AND > OR).
 * Disjunctive OR selects the most permissive branch; conjunctive AND selects the strictest branch.
 */
export function classifySpdxExpression(spdxExpr?: string | null): RiskTier {
  if (!spdxExpr || !spdxExpr.trim()) return 'Unknown';
  const normalized = spdxExpr.trim();
  if (['NOASSERTION', 'NONE', 'UNKNOWN', 'UNLICENSED'].includes(normalized.toUpperCase())) {
    return 'Unknown';
  }

  const tokens = tokenizeSpdxExpression(normalized);
  if (tokens.length === 0) return 'Unknown';

  const output: RiskTier[] = [];
  const ops: string[] = [];

  const applyOp = (op: string): void => {
    if (output.length < 2) return;
    const right = output.pop()!;
    const left = output.pop()!;
    output.push(op === 'AND' ? combineAnd(left, right) : combineOr(left, right));
  };

  for (const tok of tokens) {
    const upper = tok.toUpperCase();
    if (tok === '(') {
      ops.push('(');
    } else if (tok === ')') {
      while (ops.length > 0 && ops[ops.length - 1] !== '(') {
        applyOp(ops.pop()!);
      }
      if (ops.length > 0 && ops[ops.length - 1] === '(') {
        ops.pop();
      }
    } else if (upper === 'AND' || upper === 'OR') {
      while (
        ops.length > 0 &&
        (ops[ops.length - 1] === 'AND' || ops[ops.length - 1] === 'OR') &&
        (ops[ops.length - 1] === 'AND' || upper === 'OR')
      ) {
        applyOp(ops.pop()!);
      }
      ops.push(upper);
    } else {
      output.push(lookupSingleLicenseTier(tok));
    }
  }

  while (ops.length > 0) {
    const op = ops.pop()!;
    if (op === 'AND' || op === 'OR') applyOp(op);
  }

  if (output.length === 0) return 'Unknown';
  let result = output[0];
  for (let i = 1; i < output.length; i += 1) {
    result = combineAnd(result, output[i]);
  }
  return result;
}
