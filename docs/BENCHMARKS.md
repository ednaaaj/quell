# `quell` Real Measured Benchmarks

Every number on this page was **actually measured on the same machine** (Apple Silicon macOS, Rust `1.100.0`, Node `v22.23.1`, `quell v0.3.0` release binary `6.6 MB`). No estimates or unmeasured projections.

---

## 1. Head-to-Head Speed: 500 React TypeScript Files (7,000 Lines)

Workload: 500 generated `.tsx` React components (`Widget0.tsx`–`Widget499.tsx`, 14 lines each).
Methodology: **1 warmup run + 5 timed runs**, reporting **min / median / max** wall-clock time. All tools invoked directly against their cached binaries (no network download).

| Tool | Version | Invocation | Min | **Median** | Max |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`quell` (native binary)** | `0.3.0` | `quell <dir> --no-html` | `39.2ms` | **`39.4ms`** | `41.1ms` |
| **`oxlint`** | `1.98.0` | `oxlint <dir>` | `62.5ms` | **`63.2ms`** | `65.0ms` |
| **`quell` (Node wrapper)** | `0.3.0` | `node ./bin/quell.mjs <dir> --no-html` | `84.2ms` | **`85.9ms`** | `87.3ms` |
| **`biome`** | `2.6.11` | `biome lint <dir>` | `106.9ms` | **`107.7ms`** | `117.7ms` |

*Scope note: `quell` runs secret scanning, JS/TS/React AST security + taint + smells, and copy-paste duplication; `oxlint` and `biome` run their default JS/TS lint rule sets.*

---

## 2. Measured `quell` Scaling & Peak Memory (`/usr/bin/time -l`)

| Workload | Files | Lines of Code | Wall Time | Throughput | Peak RAM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Small repo (`tests/fixtures`)** | `11` | `170` | **`21.6ms`** (3-run median) | `~7,868 lines/sec` | **`13.3 MB`** |
| **Multi-language repo (`tests/perf.rs`)** | `500` (TSX/Py/Go/Rs/TF) | `5,400` | **`96ms`** | **`56,250 lines/sec`** | **`~25 MB`** |
| **Large Next.js Monorepo** | `10,383` | `1,596,648` | **`3.56s`** | **`~448,000 lines/sec`** | **`193 MB`** |

---

## 3. Reproduce These Benchmarks Locally

Run the built-in 500-file release speed test:

```bash
cargo test --release --test perf -- --nocapture
```

Run the multi-run benchmark script on any local repository:

```bash
node scripts/benchmark.mjs /path/to/your-repo
```
