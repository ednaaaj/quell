# `quell` Configuration & CLI Guide

Complete guide for configuring `quell` locally, in pre-commit hooks, and in CI/CD pipelines.

---

## 1. Quick Start

Generate a starter `quell.json` in your repository root:

```bash
npx -y quell-scan --init
```

Run a scan:

```bash
# Full repository scan (writes ./quell-report/index.html)
npx -y quell-scan

# Scan only git-staged files (pre-commit hook)
npx -y quell-scan --staged

# Scan only PR/MR changed files (CI/CD)
npx -y quell-scan --diff origin/main --fail-on high
```

---

## 2. `quell.json` Configuration Reference

`quell` automatically loads `quell.json` or `.quellrc.json` from the scanned root directory (or an explicit path via `--config <file>`). Every field is optional and falls back to safe defaults.

```json
{
  "project_key": "org:my-app",
  "project_name": "my-app",
  "project_version": "1.0.0",
  "exclude": [
    "generated/",
    "src/legacy/",
    "*.snap"
  ],
  "disabled_rules": [
    "JS109",
    "JS120"
  ],
  "max_complexity": 15,
  "max_function_lines": 80,
  "max_nesting": 4,
  "min_duplicate_lines": 8,
  "audit_deps": false,
  "quality_gate": {
    "max_secrets": 0,
    "max_critical": 0,
    "max_high": 0,
    "max_duplication_percent": 10.0,
    "min_coverage_percent": null
  },
  "custom_rules": [
    {
      "id": "CORP001",
      "title": "Internal API Token",
      "pattern": "CORP_LIVE_[A-Z0-9]{20}",
      "severity": "critical",
      "suggestion": "Revoke this internal token and inject via Vault."
    }
  ]
}
```

### Field Reference

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `project_key` | `string?` | auto-detected | Project identifier included in JSON/HTML reports |
| `project_name` | `string?` | `null` | Human-readable project name |
| `project_version` | `string?` | `null` | Project version metadata |
| `exclude` | `string[]` | `[]` | Extra path substrings to skip (beyond `.gitignore` and built-in skips like `node_modules`, `dist`, `build`, `target`, `vendor`, `.next`, `*.lock`, `*.snap`) |
| `disabled_rules` | `string[]` | `[]` | Rule IDs to silence across the project (e.g. `["JS109", "JS120"]`) |
| `max_complexity` | `number` | `15` | Max cyclomatic complexity per JS/TS function (`JS101`) |
| `max_function_lines` | `number` | `80` | Max lines per JS/TS function (`JS102`) |
| `max_nesting` | `number` | `4` | Max control-flow nesting depth (`JS103`) |
| `min_duplicate_lines` | `number` | `8` | Minimum consecutive normalized lines to flag as a duplicate block |
| `audit_deps` | `boolean` | `false` | **Opt-in.** Enables live OSV.dev CVE checks across lockfiles (`DEP003`) |
| `quality_gate.max_secrets` | `number` | `0` | Max secret findings before gate fails (`exit 1`) |
| `quality_gate.max_critical` | `number` | `0` | Max `critical` findings allowed |
| `quality_gate.max_high` | `number` | `0` | Max `high` findings allowed |
| `quality_gate.max_duplication_percent` | `number` | `10.0` | Max duplicated lines % allowed |
| `quality_gate.min_coverage_percent` | `number?` | `null` | Minimum line coverage % required when `--coverage <lcov.info>` is passed |
| `custom_rules` | `object[]` | `[]` | Custom regex secret rules (`id`, `title`, `pattern`, `severity`, `suggestion`). Invalid regexes fail closed with `exit 2`. |

---

## 3. Strict Production Preset

For strict CI gates (zero leaks, `< 3%` duplication, `>= 80%` test coverage, fails on medium+ issues):

```json
{
  "max_complexity": 10,
  "max_function_lines": 50,
  "max_nesting": 3,
  "min_duplicate_lines": 6,
  "audit_deps": true,
  "quality_gate": {
    "max_secrets": 0,
    "max_critical": 0,
    "max_high": 0,
    "max_duplication_percent": 3.0,
    "min_coverage_percent": 80.0
  }
}
```

Run in CI with:

```bash
npx -y quell-scan --diff origin/main --coverage coverage/lcov.info --fail-on medium --sarif quell.sarif.json
```

> **CI Security Tip:** In untrusted PR pipelines, pass `--config /trusted/path/quell.json` from outside the PR checkout so a pull request cannot edit `quell.json` to weaken its own quality gate.

---

## 4. CLI Flags Reference

| Flag | Example | Description |
| :--- | :--- | :--- |
| `[PATH]` | `quell ./src` | Target directory to scan (defaults to `.`) |
| `--staged` | `quell --staged` | Scan only git-staged files (pre-commit mode; skips HTML by default) |
| `--diff <REF>` | `quell --diff origin/main` | Scan only files changed since `<REF>...HEAD` (PR/MR mode) |
| `--html <FILE>` | `quell --html out/report.html` | Write standalone offline HTML report (default `quell-report/index.html`) |
| `--no-html` | `quell --no-html` | Disable HTML report generation |
| `--json` | `quell --json` | Print full JSON report to stdout |
| `--json-out <FILE>` | `quell --json-out report.json` | Write JSON report to a file |
| `--sarif <FILE>` | `quell --sarif quell.sarif.json` | Write SARIF 2.1.0 report for GitHub/GitLab Security tabs |
| `--fail-on <SEV>` | `quell --fail-on medium` | Fail (`exit 1`) if any finding is `>= SEV` (`critical\|high\|medium\|low\|info`) |
| `--config <FILE>` | `quell --config ci/quell.json` | Use an explicit config file path |
| `--coverage <FILE>` | `quell --coverage coverage/lcov.info` | Import `lcov.info` line coverage into summary, HTML, and Quality Gate |
| `--audit-deps` | `quell --audit-deps` | Enable opt-in lockfile CVE audit via OSV.dev (`DEP003`) |
| `--changed-lines-only` | `quell --diff origin/main --changed-lines-only` | Only report findings on lines added/modified in the diff ("Clean as You Code") |
| `--baseline <FILE>` | `quell --baseline quell-baseline.json` | Ignore known baseline findings; fail CI only on newly introduced issues |
| `--write-baseline <FILE>` | `quell --write-baseline quell-baseline.json` | Snapshot current finding fingerprints into a baseline JSON file |
| `--project-key <KEY>` | `quell --project-key org:web` | Override `project_key` metadata |
| `--project-name <NAME>` | `quell --project-name web` | Override `project_name` metadata |
| `--disable-rule <IDS>` | `quell --disable-rule JS109,JS120` | Comma-separated rule IDs to disable for this run |
| `--init` | `quell --init` | Create a starter `quell.json` and exit |

---

## 5. Environment Variables

| Variable | Description |
| :--- | :--- |
| `QUELL_PROJECT_KEY` | Overrides `project_key` (auto-falls back to `CI_PROJECT_PATH_SLUG`, `CI_PROJECT_NAME`, `GITHUB_REPOSITORY`, `BITBUCKET_REPO_SLUG`, `CIRCLE_PROJECT_REPONAME`, `BUILD_REPOSITORY_NAME`, `JOB_NAME`) |
| `QUELL_PROJECT_NAME` | Overrides `project_name` |
| `QUELL_DISABLE_RULES` | Comma-separated rule IDs to disable |
| `QUELL_FAIL_ON` | Default `--fail-on` severity (`critical\|high\|medium\|low\|info`) |
| `QUELL_AUDIT_DEPS` | Set to `1` or `true` to enable lockfile CVE auditing |
| `QUELL_OSV_URL` | Override OSV batch API endpoint (default `https://api.osv.dev/v1/querybatch`) |
| `QUELL_BIN` | Explicit path to a local `quell` binary (used by `bin/quell.mjs`) |
| `QUELL_SKIP_DOWNLOAD` | Set to `1` during `npm install` to skip downloading the prebuilt binary |
| `QUELL_ALLOW_UNVERIFIED` | Set to `1` only for dev builds to bypass SHA-256 checksum verification |

---

## 6. Inline Suppressions & Exit Codes

### Suppressing a Single Line
Add `quell-ignore` anywhere in a comment on the offending line:

```ts
const legacyHtml = trustedTemplate; // quell-ignore
```

```python
data = yaml.load(raw)  # quell-ignore
```

### Exit Codes
- **`0`** — Quality Gate passed.
- **`1`** — Quality Gate failed (secrets, severity threshold, duplication %, or coverage % violated).
- **`2`** — Runtime or configuration error (invalid `quell.json`, invalid `custom_rules` regex, invalid `--diff` ref, or unreachable OSV endpoint when `--audit-deps` is enabled).

---

## 7. CI/CD Templates

Ready-to-copy pipeline configs live in [`templates/`](../templates/):
- [GitLab CI](../templates/gitlab-ci.yml)
- [GitHub Actions](../templates/github-actions.yml)
- [Jenkins](../templates/Jenkinsfile)
- [Bitbucket Pipelines](../templates/bitbucket-pipelines.yml)
- [CircleCI](../templates/circleci-config.yml)
- [Azure DevOps](../templates/azure-pipelines.yml)
