# `quell` Benchmarks & Tool Comparison

Transparent, reproducible speed, memory, and CI pipeline benchmarks for `quell` vs common static analysis and secret-scanning tools.

---

## 1. Measured `quell` Performance (Apple Silicon Mac, `--release`)

Measured with `/usr/bin/time -l` and `cargo test --release --test perf -- --nocapture` using the `6.6 MB` stripped native binary (`quell v0.3.0`).

| Workload | Files | Lines of Code | Wall / Scan Time | Throughput | Peak RAM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Typical PR Diff (`--diff --changed-lines-only`)** | `1–20` | `~500–2,000` | **`15–50ms`** | — | **`~13 MB`** |
| **Synthetic Multi-Lang Repo (`tests/perf.rs`)** | `500` (TSX/Py/Go/Rs/TF) | `5,400` | **`96ms`** | **56,250 lines/sec** | **`~25 MB`** |
| **Large Production Next.js Monorepo** | `10,383` | `1,596,648` | **`3.56s`** | **~448,000 lines/sec** | **`193 MB`** |

---

## 2. CI/CD Pipeline Comparison (Typical Industry Baselines)

*Note: Competitor figures below reflect typical published CI baselines for ~1M-line JS/TS monorepos (including required runtime/dependency setup). Always run `node scripts/benchmark.mjs` on your own repo for exact local comparisons.*

| Dimension | **`quell`** | **SonarQube (Scanner + Server)** | **Semgrep** | **Gitleaks** | **ESLint (Security + TS)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Runtime / Infra** | Single `6.6 MB` binary | JVM + Server + PostgreSQL + Elasticsearch (`2+ GB`) | Python + OCaml (`~150 MB`) | Single Go binary (`~15 MB`) | Node.js + `node_modules` |
| **Needs `yarn`/`npm install` in CI?** | **No** | Usually yes (for TS types/coverage) | No | No | Yes |
| **Typical PR CI Time (10–30 files)** | **`< 1s`** (incl. binary start) | `2–5 min` (install + JVM + server wait) | `15–45s` | `1–3s` | `15–60s` |
| **Typical 1.5M-Line Full Scan** | **`~3.6s`** | `5–15 min` | `1–4 min` | `3–10s` | `2–8 min` |
| **Peak RAM (1.5M Lines)** | **`~193 MB`** | `2–4 GB+` (scanner + server) | `500 MB–2 GB` | `~100–300 MB` | `1–4 GB` |
| **Secret & PCI-DSS Leakage** | Yes (34+ rules + Luhn + masking) | Paid/Enterprise full set | Paid Pro for deep secrets | **Best-in-class** (git history) | No |
| **JS/TS/React AST + Taint** | Yes (`oxc` AST + intra-fn taint) | **Best-in-class** (cross-file taint) | **Best-in-class** (Pro cross-file) | No | AST only (no taint) |
| **Multi-Lang (Py/Go/Rs/Java/PHP/IaC)** | Fast regex + 6-eco OSV CVE audit | Full per-language compilers | Full AST across 30+ langs | Secrets only | JS/TS only |
| **Copy-Paste Duplication (CPD)** | Yes + side-by-side HTML diff | Yes | No | No | No |
| **Offline HTML Report + AI Prompt** | **Yes** (Treemap, Flow, AI Fix Prompt) | Hosted web dashboard only | Cloud dashboard / CLI | CLI / SARIF | CLI / basic HTML |
| **Cost** | **Free (MIT)** | Free Community / $$$ Enterprise | Free OSS / $$$ Pro | Free OSS | Free OSS |

---

## 3. When to Use `quell` vs Full Enterprise SAST

- **Use `quell` when:** you want **sub-second pre-commit hooks**, **<5s CI quality gates** without `yarn install` or hosting servers, offline shareable HTML reports, secret/PCI leak blocking, duplication tracking, and one-click AI fix prompts.
- **Pair `quell` with heavier tools when:** you need **cross-file inter-procedural taint analysis** across 10+ files, full git-history secret scrubbing (`gitleaks`), or auditor-mandated PCI-DSS/SOC2 compliance PDFs (SonarQube Enterprise / Semgrep Pro).

---

## 4. Reproduce on Your Own Repo

Run the built-in speed regression test:

```bash
cargo test --release --test perf -- --nocapture
```

Or benchmark any local repository (runs 3 iterations and reports median/min/max wall time, throughput, and optional comparison against locally installed `gitleaks` / `semgrep`):

```bash
node scripts/benchmark.mjs /path/to/your-repo
```
