import type {
  ContinuousPackResult,
  DiffSummary,
  FindingRow,
  GateDecision,
  ReportLang,
  RiskLight,
  ScanSummary,
} from '../types';

export const STICKY_COMMENT_MARKER = '<!-- sbompack-action:report -->';
const MAX_DISPLAY_ROWS = 12;
const MAX_DIFF_ITEMS = 10;

interface RenderOptions {
  lang: ReportLang;
  summary: ScanSummary;
  rows: FindingRow[];
  diff: DiffSummary;
  gate: GateDecision;
  autoMuteDev: boolean;
  continuousPack?: ContinuousPackResult;
  medium: 'pr-comment' | 'step-summary';
}

function escapeMd(raw: string): string {
  return raw.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function buildConversionUrl(lang: ReportLang, medium: 'pr-comment' | 'step-summary', risk: RiskLight): string {
  const pathPrefix = lang === 'ja' ? '/ja/' : '/';
  const params = new URLSearchParams({
    utm_source: 'github-action',
    utm_medium: medium,
    utm_campaign: 'sbompack-action',
    utm_content: `risk-${risk}`,
  });
  return `https://sbompack.com${pathPrefix}?${params.toString()}`;
}

function buildActionDocsUrl(lang: ReportLang, medium: 'pr-comment' | 'step-summary'): string {
  const pathPrefix = lang === 'ja' ? '/ja/github-action/' : '/github-action/';
  const params = new URLSearchParams({
    utm_source: 'github-action',
    utm_medium: medium,
    utm_campaign: 'sbompack-action',
    utm_content: 'readme-badge',
  });
  return `https://sbompack.com${pathPrefix}?${params.toString()}`;
}

function riskVerdictText(risk: RiskLight, lang: ReportLang): string {
  if (lang === 'ja') {
    if (risk === 'red') return 'RED (要対応)';
    if (risk === 'amber') return 'AMBER (要確認)';
    return 'GREEN (クリア)';
  }
  if (risk === 'red') return 'RED · Action Required';
  if (risk === 'amber') return 'AMBER · Review Needed';
  return 'GREEN · Clear to Ship';
}

function riskBadgeMarkdown(risk: RiskLight): string {
  const color = risk === 'red' ? 'DC2626' : risk === 'amber' ? 'D97706' : '0D9488';
  const label = risk === 'red' ? 'RISK' : risk === 'amber' ? 'REVIEW' : 'PASS';
  return `![SBOMPack ${label}](https://img.shields.io/badge/SBOMPack-${label}-${color}?style=flat-square)`;
}

function sortRiskRows(rows: FindingRow[]): FindingRow[] {
  const rank = (r: FindingRow): number => {
    if (r.activeKevCount > 0) return 0;
    if (r.activeCriticalCveCount > 0) return 1;
    if (r.activeHighCveCount > 0) return 2;
    if (r.riskTier === 'Strong Copyleft') return 3;
    if (r.activeCveCount > 0) return 4;
    if (r.riskTier === 'Weak Copyleft') return 5;
    return 6;
  };
  return [...rows]
    .filter((r) => r.activeCveCount > 0 || r.riskTier === 'Strong Copyleft' || r.riskTier === 'Weak Copyleft')
    .sort(
      (a, b) =>
        rank(a) - rank(b) ||
        b.activeKevCount - a.activeKevCount ||
        b.activeHighCveCount - a.activeHighCveCount ||
        a.packageName.toLowerCase().localeCompare(b.packageName.toLowerCase())
    );
}

function formatTopFindingCell(row: FindingRow): string {
  const parts: string[] = [];
  const sevRank: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
  const activeVulns = row.vulnerabilities
    .filter((v) => !v.isMuted)
    .sort(
      (a, b) =>
        Number(b.isKev) - Number(a.isKev) ||
        (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) ||
        a.advisoryId.localeCompare(b.advisoryId)
    );
  if (activeVulns.length > 0) {
    const top = activeVulns.slice(0, 2).map((v) => {
      const id = v.cveId ?? v.advisoryId;
      const kevTag = v.isKev ? ' [KEV]' : '';
      return `\`${id}\` (${v.severity}${kevTag})`;
    });
    const extra = activeVulns.length > 2 ? ` +${activeVulns.length - 2}` : '';
    parts.push(`${top.join(', ')}${extra}`);
  }
  if (row.riskTier === 'Strong Copyleft') {
    parts.push('Strong Copyleft (source disclosure risk)');
  } else if (row.riskTier === 'Weak Copyleft') {
    parts.push('Weak Copyleft');
  }
  if (row.remediationTarget) {
    parts.push(`Fix: \`${row.remediationTarget}\``);
  }
  return parts.join(' · ') || 'Review';
}

export function renderMarkdownReport(options: RenderOptions): string {
  const { lang, summary, rows, diff, gate, autoMuteDev, continuousPack, medium } = options;
  const isJa = lang === 'ja';
  const lines: string[] = [];

  if (medium === 'pr-comment') {
    lines.push(STICKY_COMMENT_MARKER);
  }

  const title = isJa
    ? '## SBOMPack 依存関係・ライセンス・CVE コンプライアンス診断'
    : '## SBOMPack Dependency, License & CVE Check';

  lines.push(`${title} ${riskBadgeMarkdown(summary.overallRiskLevel)}`);
  lines.push('');

  if (summary.enrichmentDegraded) {
    const srcText = summary.degradedSources.join(', ');
    lines.push(
      isJa
        ? `> **注意**: 公開データソース（\`${srcText}\`）への問い合わせが一部タイムアウトまたは失敗しました。結果は部分的なデータに基づいています。`
        : `> **Notice**: Public lookup to \`${srcText}\` was partially degraded or timed out. Treat zero counts cautiously until re-run.`
    );
    lines.push('');
  }

  if (gate.failed && gate.reason) {
    lines.push(`> **Gate Failed**: ${escapeMd(gate.reason)}`);
    lines.push('');
  }

  // Overall KPI table
  if (isJa) {
    lines.push('| 判定 | 依存パッケージ総数 | 有効 High/Critical CVE (KEV) | 強コピーレフト (GPL/AGPL) | OpenVEX dev 除外 CVE |');
    lines.push('| --- | ---: | ---: | ---: | ---: |');
  } else {
    lines.push('| Verdict | Dependencies | Active High/Crit CVE (KEV) | Strong Copyleft (GPL/AGPL) | VEX Muted Dev CVEs |');
    lines.push('| --- | ---: | ---: | ---: | ---: |');
  }
  lines.push(
    `| **${riskVerdictText(summary.overallRiskLevel, lang)}** | ${summary.packageCount} (${summary.prodCount} prod / ${summary.devCount} dev) | **${summary.highCveCount}** (${summary.kevCount} KEV) | **${summary.strongCopyleftCount}** (Weak: ${summary.weakCopyleftCount}) | ${summary.mutedCount}${autoMuteDev ? '' : ' (off)'} |`
  );
  lines.push('');

  // PR Dependency Diff section
  if (diff.isPullRequest) {
    const diffHeading = isJa ? '### PR 依存関係差分' : '### Pull Request Dependency Diff';
    lines.push(diffHeading);
    const introHigh = diff.introducedVulnerabilities.filter(
      (v) => v.severity === 'CRITICAL' || v.severity === 'HIGH' || v.isKev
    ).length;

    if (isJa) {
      lines.push(
        `- **パッケージ変更**: 追加 \`+${diff.added.length}\` / 更新 \`~${diff.upgraded.length}\` / 削除 \`-${diff.removed.length}\`（ベース参照: \`${diff.baseRef ?? 'base'}\`）`
      );
      lines.push(
        `- **PR 新規リスク**: 新規有効脆弱性 \`${diff.introducedVulnerabilities.length}\`（うち High/Crit/KEV \`${introHigh}\`、解消 \`${diff.fixedVulnerabilities.length}\`）· 新規 GPL/AGPL \`${diff.introducedStrongCopyleft.length}\``
      );
    } else {
      lines.push(
        `- **Package Changes**: \`+${diff.added.length}\` added · \`~${diff.upgraded.length}\` upgraded · \`-${diff.removed.length}\` removed (base: \`${diff.baseRef ?? 'base'}\`)`
      );
      lines.push(
        `- **PR Risk Delta**: \`+${diff.introducedVulnerabilities.length}\` introduced active advisories (\`${introHigh}\` High/Crit/KEV, \`-${diff.fixedVulnerabilities.length}\` fixed) · \`+${diff.introducedStrongCopyleft.length}\` introduced GPL/AGPL`
      );
    }

    if (diff.introducedVulnerabilities.length > 0) {
      lines.push('');
      lines.push(isJa ? '**新規導入された有効脆弱性:**' : '**Newly Introduced Active Advisories:**');
      lines.push('');
      lines.push(isJa ? '| パッケージ | 脆弱性 | 深刻度 | 修正版 |' : '| Package | Advisory | Severity | Fixed In |');
      lines.push('| --- | --- | --- | --- |');
      for (const v of diff.introducedVulnerabilities.slice(0, MAX_DIFF_ITEMS)) {
        const sevLabel = v.isKev ? `${v.severity} · CISA KEV` : v.severity;
        lines.push(
          `| \`${escapeMd(v.packageName)}@${escapeMd(v.version)}\` | \`${escapeMd(v.cveId)}\` | **${sevLabel}** | ${v.fixedVersion ? `\`${escapeMd(v.fixedVersion)}\`` : '-'} |`
        );
      }
    }

    if (diff.introducedStrongCopyleft.length > 0) {
      lines.push('');
      lines.push(
        isJa
          ? '**新規導入された強コピーレフト (GPL/AGPL) パッケージ:**'
          : '**Newly Introduced Strong Copyleft (GPL/AGPL) Packages:**'
      );
      for (const pkg of diff.introducedStrongCopyleft.slice(0, MAX_DIFF_ITEMS)) {
        lines.push(
          `- \`${escapeMd(pkg.name)}@${escapeMd(pkg.version)}\` (${pkg.ecosystem}) — \`${escapeMd(pkg.spdxLicense ?? 'Unknown')}\``
        );
      }
    }
    lines.push('');
  }

  // Flagged findings table
  const flagged = sortRiskRows(rows);
  if (flagged.length > 0) {
    lines.push(
      isJa
        ? `### 検出された主なコンプライアンス・脆弱性項目（上位 ${Math.min(flagged.length, MAX_DISPLAY_ROWS)} / ${flagged.length} 件）`
        : `### Top Compliance & Vulnerability Findings (showing ${Math.min(flagged.length, MAX_DISPLAY_ROWS)} of ${flagged.length})`
    );
    lines.push('');
    lines.push(
      isJa
        ? '| パッケージ | スコープ | SPDX ライセンス | 検出内容 |'
        : '| Package | Scope | SPDX License | Finding |'
    );
    lines.push('| --- | --- | --- | --- |');
    for (const row of flagged.slice(0, MAX_DISPLAY_ROWS)) {
      const lic = row.spdxLicense ? `\`${escapeMd(row.spdxLicense)}\`` : 'Unknown';
      lines.push(
        `| \`${escapeMd(row.packageName)}@${escapeMd(row.version)}\` (${row.ecosystem}) | ${row.scope} | ${lic} (${row.riskTier}) | ${formatTopFindingCell(row)} |`
      );
    }
    lines.push('');
  } else {
    lines.push(
      isJa
        ? '有効な脆弱性およびコピーレフト対象パッケージは検出されませんでした。'
        : 'No active vulnerabilities or copyleft license exposures were detected across scanned lockfiles.'
    );
    lines.push('');
  }

  // Continuous Pack link if built
  if (continuousPack?.packUrl) {
    lines.push(
      isJa
        ? `### Continuous 5-in-1 監査パック生成済み`
        : `### Continuous 5-in-1 Audit Pack Triggered`
    );
    lines.push(
      isJa
        ? `- 対象ロックファイル: \`${escapeMd(continuousPack.sourceFile)}\` · ステータス: \`${continuousPack.status ?? 'building'}\` · **[納品ページを開く](${continuousPack.packUrl})**`
        : `- Lockfile: \`${escapeMd(continuousPack.sourceFile)}\` · Status: \`${continuousPack.status ?? 'building'}\` · **[Open 5-in-1 Delivery Pack](${continuousPack.packUrl})**`
    );
    lines.push('');
  }

  // Scanned lockfiles metadata footer + UTM conversion CTA
  const filesPreview =
    summary.scannedFiles.length <= 4
      ? summary.scannedFiles.map((f) => `\`${f}\``).join(', ')
      : `${summary.scannedFiles.slice(0, 4).map((f) => `\`${f}\``).join(', ')} (+${summary.scannedFiles.length - 4})`;

  lines.push('---');
  lines.push('');

  const ctaUrl = buildConversionUrl(lang, medium, summary.overallRiskLevel);
  const docsUrl = buildActionDocsUrl(lang, medium);

  if (isJa) {
    lines.push(
      '**取引先セキュリティチェック・EU CRA・SOC2 向けの正式監査パッケージが必要ですか？**'
    );
    lines.push(
      `リポジトリ権限不要・ロックファイルのみで、日本語監査報告書 PDF・UTF-8-BOM 5 シート Excel・CycloneDX 1.6・SPDX 2.3・OpenVEX v0.2 の 5-in-1 ZIP を 10 秒で出力できます → **[SBOMPack で正式 5-in-1 監査パックを出力](${ctaUrl})**`
    );
    lines.push('');
    lines.push(
      `<sub>スキャン対象: ${filesPreview} · SPDX カバレッジ: ${summary.licenseCoveragePct}% · 処理時間: ${summary.scanDurationMs}ms · ソースコード・ロックファイル未送信（Local-First） · [README バッジ設定ガイド](${docsUrl})</sub>`
    );
  } else {
    lines.push(
      '**Need a buyer-ready audit pack for EU CRA, OpenVEX, SOC2, or enterprise procurement?**'
    );
    lines.push(
      `Export a signed Executive PDF + 5-sheet legal Excel + CycloneDX 1.6 + SPDX 2.3 + OpenVEX v0.2 ZIP from your lockfile in 10s (zero repo access) → **[Export 5-in-1 Audit Pack on SBOMPack](${ctaUrl})**`
    );
    lines.push('');
    lines.push(
      `<sub>Scanned: ${filesPreview} · SPDX coverage: ${summary.licenseCoveragePct}% · Duration: ${summary.scanDurationMs}ms · Zero lockfile upload (local-first) · [Add README Compliance Badge](${docsUrl})</sub>`
    );
  }

  return `${lines.join('\n')}\n`;
}
