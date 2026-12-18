# quell

**Fast, local-first code quality, secret leakage, and static analysis CLI** built in **Rust** (`oxc` + `aho-corasick` + linear-time `regex` + `rayon`) with a thin **TypeScript / npm** wrapper.

Generates a self-contained offline **HTML report** (like Jest/Vitest coverage) with Light/Dark themes, syntax-highlighted source context, interactive remediation tracking, side-by-side duplicate code viewer, and **one-click AI Fix Prompt copy** — no hosted server, Docker, JVM, or database required.

![quell HTML Report](docs/screenshots/report-overview.png)

## Purpose

Catch leaked secrets, security bugs, and duplicated code locally before they reach production — with zero servers, databases, or heavy setup. **`quell`** runs as a single **~3.3 MB** binary and finishes in milliseconds.

- **Local-first & CI-ready** — run on your machine, in pre-commit hooks (`--staged`), or on PR diffs (`--diff origin/main`).
- **Stop secret & data leaks** — catches API keys, tokens, DB URLs, and credit card numbers, masks them in reports, and ignores dummy placeholders.
- **JS, TS & React checks** — finds XSS, SQL/command injection, weak crypto, unsafe webhook checks, memory leaks (`useEffect` / `setInterval` / listeners), and complex code.
- **Multi-language & config coverage** — scans Python, Go, Rust, Java, PHP, Dockerfile, Terraform, YAML, and `.env` files.
- **Duplicate code viewer** — highlights copied blocks side-by-side and points out functions you can reuse.
- **One-click AI fix prompts** — select one or more issues in the HTML report and copy a ready-to-paste prompt with exact file paths, code, and fix steps.

## Installation

### Prerequisites
- [Rust](https://rustup.rs/) (for building the native binary locally)
- Node.js `>= 18`

### Local Build & Global Link

```bash
git clone https://github.com/ednaaaj/quell.git
cd quell
cargo build --release
npm link
```

Now run `quell` from any repository on your machine:

```bash
quell
```

### Run Without Global Install

```bash
node /path/to/quell/bin/quell.mjs ./path/to/your-project
```

## Usage

```bash
# Full scan (generates ./quell-report/index.html)
quell

# Scan a specific directory
quell ./src

# Pre-commit mode (git-staged files only, fast terminal output, no HTML written)
quell --staged

# CI/CD PR diff mode (changed files vs main + SARIF 2.1.0 for GitHub/GitLab)
quell --diff origin/main --sarif quell.sarif.json

# Custom HTML path or JSON stdout
quell ./src --html ./reports/quell.html
quell ./src --json --no-html

# Override fail threshold
quell --staged --fail-on high
```

### Pre-commit Integration (Husky / Lefthook)

```sh
# .husky/pre-commit
npx quell --staged --fail-on high
```

### GitHub Actions CI

```yaml
- name: Run quell quality gate
  run: npx quell --diff origin/main --sarif quell.sarif.json
```

## What `quell` Checks

| Engine | Scope | Highlights |
| :--- | :--- | :--- |
| **Secret & PCI Leakage** (`SEC001`–`SEC025`) | All text & config files | AWS, GitHub, GitLab, npm, PyPI, SendGrid, Stripe (`sk_live_`, `whsec_`), Square/Razorpay/Adyen, Slack/Discord webhooks, Private Keys, JWT, DB URLs, Bearer tokens, Luhn-valid Credit Card PANs (masked output + entropy & placeholder filtering) |
| **JS / TS / React AST** (`JS001`–`JS017`, `JS101`–`JS109`) | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` | `eval`, XSS (`innerHTML`, `dangerouslySetInnerHTML`, `document.write`), SQLi, command injection, weak crypto (`md5`/`sha1`), `rejectUnauthorized: false`, non-timing-safe signature `===`, insecure cookie flags, `localStorage` tokens, `console.*` PII/CVV leaks, `.stack` leaks, `useEffect`/`addEventListener`/`setInterval` leaks, `target="_blank"` noopener, `key={index}`, complexity, nesting, empty `catch`, `var`, `==`, `: any` |
| **Multi-Language & Infra** | Python, Go, Rust, Java, PHP, Dockerfile, Terraform, YAML, `.env` | Unsafe `yaml.load`/`pickle`/`subprocess(shell=True)`/`verify=False`, Go `InsecureSkipVerify` & missing `defer Close()`, Rust `unsafe` & sensitive logs, Java `printStackTrace`/SQLi/`MD5`, PHP `eval`/`unserialize($_...)`, Dockerfile `ENV` secrets/`USER root`/`curl \| sh`, Terraform `0.0.0.0/0` & unencrypted DB, K8s `privileged: true`/`hostNetwork: true`, committed `.env` secrets |
| **Duplication (CPD)** | All uncompiled source files | Rolling-hash copy-paste detection, duplication %, enclosing function names, side-by-side source viewer |

## Configuration (`quell.json`)

Create an optional `quell.json` (or `.quellrc.json`) in your project root:

```json
{
  "exclude": ["generated/", "*.snap"],
  "max_complexity": 15,
  "max_function_lines": 80,
  "max_nesting": 4,
  "min_duplicate_lines": 8,
  "quality_gate": {
    "max_secrets": 0,
    "max_critical": 0,
    "max_high": 0,
    "max_duplication_percent": 10.0
  }
}
```

Suppress a specific line inline with `// quell-ignore` (or `# quell-ignore`).

## Development & Tests

```bash
# Run all integration tests (JS/TS, React, Python, Go, Rust, Java, PHP, Infra, PCI-DSS, Secrets)
cargo test

# Build optimized stripped release binary (~3.3 MB)
cargo build --release
```

## License

MIT
