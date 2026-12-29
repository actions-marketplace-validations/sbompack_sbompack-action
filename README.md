# SBOMPack License & CVE Check (`sbompack-action`)

[![SBOMPack Checked](https://img.shields.io/badge/SBOMPack-Compliance_Checked-0D9488?style=flat-square)](https://sbompack.com/?utm_source=github-action&utm_medium=readme-badge&utm_campaign=sbompack-action)
[![CI](https://github.com/sbompack/sbompack-action/actions/workflows/ci.yml/badge.svg)](https://github.com/sbompack/sbompack-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

Zero-upload GitHub Action for pull request dependency diffs, OSV / CISA KEV vulnerability checks, and GPL / AGPL copyleft license screening — powered by **OpenVEX `devDependencies` auto-mute**.

- **Zero lockfile or source code upload by default (local-first)**: parses lockfiles directly inside your GitHub Runner and queries only public read-only advisories (`api.osv.dev`, `api.deps.dev`, CISA KEV).
- **Least privilege**: works with `contents: read` alone (writes full Job Step Summary) and optionally upserts a single sticky PR comment when `pull-requests: write` is granted. Gracefully degrades on fork PRs.
- **Shallow-clone PR Diff**: works with default `actions/checkout` (`fetch-depth: 1`) without requiring full git history.
- **8 lockfile formats + CycloneDX + monorepo auto-discovery**: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (Classic & Berry), `requirements.txt`, `poetry.lock`, `go.sum` / `go.mod`, `Cargo.lock`, `pom.xml`, and CycloneDX JSON.
- **Bilingual reports (`en` / `ja`)** and **optional Continuous Plan 5-in-1 Audit Pack trigger**.

---

## Quick Start (30 Seconds)

Create `.github/workflows/sbompack.yml`:

```yaml
name: SBOMPack Compliance Check

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  pull-requests: write # Optional: omit for read-only Job Summary mode

jobs:
  sbompack:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sbompack/sbompack-action@v1
```

By default, `fail-on` is set to `none` (advisory mode) and `auto-mute-dev-dependencies` is `true`, so teams can adopt PR visibility immediately without breaking existing pipelines.

---

## Strict Gate for New PR Risk Only (`fail-on-scope: introduced`)

Block pull requests that introduce **new** HIGH/CRITICAL CVEs, CISA KEV advisories, or Strong Copyleft (GPL/AGPL) dependencies while ignoring pre-existing baseline debt:

```yaml
- uses: sbompack/sbompack-action@v1
  with:
    fail-on: high-or-copyleft
    fail-on-scope: introduced
    ignore-packages: '@acme/*,internal-*'
```

---

## README Compliance Badges (Zero Backend Required)

### 1. Static Compliance Badge

```markdown
[![SBOMPack Checked](https://img.shields.io/badge/SBOMPack-Compliance_Checked-0D9488?style=flat-square)](https://sbompack.com/?utm_source=github-action&utm_medium=readme-badge&utm_campaign=sbompack-action)
```

### 2. GitHub Native Workflow Status Badge

```markdown
[![SBOMPack Check](https://github.com/<owner>/<repo>/actions/workflows/sbompack.yml/badge.svg)](https://github.com/<owner>/<repo>/actions/workflows/sbompack.yml)
```

### 3. Dynamic Red / Amber / Green Status Badge (Shields.io Endpoint JSON)

Configure `badge-json-path` to emit a standard Shields.io Endpoint JSON payload (`PASS`, `WARN`, or `RISK` with live High CVE and GPL/AGPL counts):

```yaml
- uses: sbompack/sbompack-action@v1
  with:
    badge-json-path: .sbompack/badge.json
```

Publish `.sbompack/badge.json` to a branch, Gist, or GitHub Pages and render it with:

```markdown
[![SBOMPack Status](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/<owner>/<repo>/badges/badge.json&style=flat-square)](https://sbompack.com/?utm_source=github-action&utm_medium=readme-badge&utm_campaign=sbompack-action)
```

---

## Continuous Plan: Automatic 5-in-1 Buyer Audit Pack

Teams on the **SBOMPack Continuous Plan** can pass their `sbmp_ci_*` bearer token (opt-in) to automatically generate a buyer-ready 5-in-1 ZIP (Executive Audit PDF in EN or JA, 5-sheet legal Excel, CycloneDX 1.6, SPDX 2.3, OpenVEX v0.2, and `THIRD-PARTY-NOTICES.txt`):

```yaml
- uses: sbompack/sbompack-action@v1
  with:
    api-token: ${{ secrets.SBOMPACK_CI_TOKEN }}
    build-pack: 'true'
    lang: en # or ja for Japanese buyer audit pack
    company-name: 'Acme Inc.'
    project-title: 'Platform Release'
```

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `files` | `''` | Comma or newline separated lockfile paths/globs. Auto-discovers supported lockfiles when omitted. |
| `working-directory` | `.` | Root directory to scan. |
| `exclude` | `**/node_modules/**,...` | Glob patterns excluded from auto-discovery. |
| `ignore-packages` | `''` | Private package names/globs skipped from public OSV/deps.dev lookups (e.g. `@acme/*`). |
| `auto-mute-dev-dependencies` | `true` | Apply OpenVEX `not_affected` (`component_not_present`) suppression to dev/test-only CVEs. |
| `fail-on` | `none` | Non-zero exit threshold: `none`, `kev`, `critical`, `high`, `copyleft`, `high-or-copyleft`. |
| `fail-on-scope` | `all` | Evaluate `fail-on` across `all` packages or only PR-`introduced` findings. |
| `comment-pr` | `true` | Upsert a sticky PR comment (degrades cleanly to Job Summary on HTTP 403). |
| `lang` | `en` | Report language: `en` or `ja`. |
| `badge-json-path` | `''` | Optional output path for Shields.io Endpoint JSON badge. |
| `report-json-path` | `''` | Optional output path for full structured JSON report. |
| `github-token` | `${{ github.token }}` | Token for shallow-clone base reads (`contents: read`) and sticky PR comments. |
| `api-token` | `''` | Optional Continuous plan `sbmp_ci_*` token (opt-in). |
| `api-url` | `https://api.sbompack.com` | SBOMPack API endpoint (used only when `api-token` is provided). |
| `build-pack` | `false` | Automatically trigger `POST /v1/packs` when `api-token` is provided. |
| `company-name` | `''` | Optional company header for Continuous 5-in-1 PDF pack. |
| `project-title` | `''` | Optional project/release title for Continuous 5-in-1 PDF pack. |

## Outputs

| Output | Description |
| --- | --- |
| `risk-level` | Overall compliance risk verdict: `green`, `amber`, or `red`. |
| `copyleft-risk-level` | License copyleft risk verdict: `green`, `amber`, or `red`. |
| `total-packages` | Total resolved dependencies across scanned lockfiles. |
| `added-packages` | Packages added in this PR (`0` outside PR events). |
| `removed-packages` | Packages removed in this PR (`0` outside PR events). |
| `upgraded-packages` | Packages upgraded/changed in this PR (`0` outside PR events). |
| `active-cve-count` | Active (non-muted) vulnerability count. |
| `high-cve-count` | Active HIGH + CRITICAL vulnerability count. |
| `kev-count` | Active CISA KEV vulnerability count. |
| `strong-copyleft-count` | Strong Copyleft (GPL/AGPL/SSPL) package count. |
| `weak-copyleft-count` | Weak Copyleft (LGPL/MPL/EPL) package count. |
| `muted-dev-cve-count` | Dev/test CVEs auto-muted via OpenVEX. |
| `pack-url` | Delivery URL for the 5-in-1 pack when `api-token` + `build-pack` are enabled. |
| `report-json-path` | Written JSON report path when `report-json-path` is configured. |

---

## Privacy & Security Model

- **Zero source code read**: Only dependency manifests and lockfiles are parsed in memory (`<= 5 MiB` per file).
- **Zero lockfile upload in default mode**: Raw lockfiles never leave your GitHub Runner unless you explicitly provide an opt-in Continuous `api-token`.
- **Private package exclusion**: Workspace links (`file:`, `link:`, `workspace:`) are excluded automatically, and internal scopes can be excluded with `ignore-packages`.
- **Auditable single bundle**: Built from TypeScript to `dist/index.js` targeting `node24`, verified against drift on every CI run.

---

## Need a Buyer-Ready Audit Pack?

Passing an enterprise security review, EU CRA, SOC2, or Japanese vendor compliance check?

**[Generate a signed 5-in-1 Audit Pack on sbompack.com](https://sbompack.com/?utm_source=github-action&utm_medium=readme-cta&utm_campaign=sbompack-action)** — drop your lockfile in the browser for a free `<5s` preview, or export Executive PDF + 5-Sheet Legal Excel + CycloneDX 1.6 + SPDX 2.3 + OpenVEX v0.2 + Third-Party Notices with zero repository OAuth.

See full setup docs at [sbompack.com/github-action/](https://sbompack.com/github-action/?utm_source=github-action&utm_medium=readme-docs&utm_campaign=sbompack-action) ([日本語ガイド](https://sbompack.com/ja/github-action/?utm_source=github-action&utm_medium=readme-docs&utm_campaign=sbompack-action)) and live pull request examples in [sbompack/sbompack-action-demo](https://github.com/sbompack/sbompack-action-demo).
