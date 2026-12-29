export type Ecosystem = 'npm' | 'pypi' | 'go' | 'cargo' | 'maven' | 'nuget' | 'mixed';
export type ScopeType = 'prod' | 'dev';
export type RiskTier = 'Permissive' | 'Weak Copyleft' | 'Strong Copyleft' | 'Unknown';
export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type RiskLight = 'green' | 'amber' | 'red';
export type StatusBadge = 'pass' | 'warn' | 'risk' | 'muted';
export type FailOnLevel = 'none' | 'kev' | 'critical' | 'high' | 'copyleft' | 'high-or-copyleft';
export type FailOnScope = 'all' | 'introduced';
export type ReportLang = 'en' | 'ja';

export interface ParsedPackage {
  ecosystem: string;
  name: string;
  version: string;
  scope: ScopeType;
  purl: string;
  declaredLicense?: string;
  copyrightHint?: string;
  sourceFile?: string;
}

export interface ParseResult {
  ecosystem: string;
  formatLabel: string;
  packages: ParsedPackage[];
}

export interface VulnerabilityFinding {
  advisoryId: string;
  cveId?: string;
  aliases: string[];
  summary: string;
  severity: SeverityLevel;
  cvssScore?: number;
  isKev: boolean;
  fixedVersion?: string;
  isMuted: boolean;
  vexStatus?: 'affected' | 'not_affected';
  vexJustification?: string;
  vexImpactStatement?: string;
}

export interface FindingRow {
  ecosystem: string;
  packageName: string;
  version: string;
  scope: ScopeType;
  purl: string;
  sourceFiles: string[];
  spdxLicense?: string;
  declaredLicense?: string;
  licenseSource: 'deps_dev' | 'lockfile' | 'unknown';
  riskTier: RiskTier;
  vulnerabilities: VulnerabilityFinding[];
  cveCount: number;
  activeCveCount: number;
  highCveCount: number;
  activeHighCveCount: number;
  criticalCveCount: number;
  activeCriticalCveCount: number;
  kevCount: number;
  activeKevCount: number;
  isKev: boolean;
  remediationTarget?: string;
  isVexMuted: boolean;
  statusBadge: StatusBadge;
}

export interface ScanSummary {
  packageCount: number;
  prodCount: number;
  devCount: number;
  licenseCoveragePct: number;
  permissiveCount: number;
  weakCopyleftCount: number;
  strongCopyleftCount: number;
  copyleftCount: number;
  unknownLicenseCount: number;
  totalCveCount: number;
  activeCveCount: number;
  highCveCount: number;
  criticalCveCount: number;
  kevCount: number;
  mutedCount: number;
  rawHighCveCount: number;
  rawKevCount: number;
  copyleftRiskLevel: RiskLight;
  overallRiskLevel: RiskLight;
  scanDurationMs: number;
  scannedFiles: string[];
  enrichmentDegraded: boolean;
  degradedSources: string[];
}

export interface DiffPackageChange {
  ecosystem: string;
  name: string;
  version: string;
  scope: ScopeType;
  riskTier: RiskTier;
  spdxLicense?: string;
}

export interface DiffPackageUpgrade {
  ecosystem: string;
  name: string;
  fromVersion: string;
  toVersion: string;
  scope: ScopeType;
}

export interface DiffVulnChange {
  advisoryId: string;
  cveId: string;
  ecosystem: string;
  packageName: string;
  version: string;
  severity: SeverityLevel;
  isKev: boolean;
  fixedVersion?: string;
}

export interface DiffLicenseChange {
  ecosystem: string;
  packageName: string;
  fromLicense?: string;
  toLicense?: string;
  fromTier: RiskTier;
  toTier: RiskTier;
}

export interface DiffSummary {
  isPullRequest: boolean;
  baseRef?: string;
  baseSha?: string;
  baseSource?: 'git' | 'api' | 'none';
  added: DiffPackageChange[];
  removed: DiffPackageChange[];
  upgraded: DiffPackageUpgrade[];
  introducedVulnerabilities: DiffVulnChange[];
  fixedVulnerabilities: DiffVulnChange[];
  introducedStrongCopyleft: DiffPackageChange[];
  licenseChanges: DiffLicenseChange[];
}

export interface ContinuousPackResult {
  scanId: string;
  packId?: string;
  packUrl?: string;
  status?: string;
  sourceFile: string;
}

export interface ActionConfig {
  files: string[];
  workingDirectory: string;
  exclude: string[];
  ignorePackages: string[];
  autoMuteDevDependencies: boolean;
  failOn: FailOnLevel;
  failOnScope: FailOnScope;
  commentPr: boolean;
  lang: ReportLang;
  badgeJsonPath: string;
  reportJsonPath: string;
  githubToken: string;
  apiToken: string;
  apiUrl: string;
  buildPack: boolean;
  companyName: string;
  projectTitle: string;
}

export interface GateDecision {
  failed: boolean;
  reason?: string;
  matchedCount: number;
}
