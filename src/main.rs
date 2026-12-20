mod ast_js;
mod config;
mod coverage;
mod deps;
mod duplication;
mod gate;
mod lang_checks;
mod model;
mod report;
mod secrets;
mod walker;

use clap::Parser;
use config::QuellConfig;
use model::{FileMetrics, Finding, ScanReport, Severity, Summary};
use rayon::prelude::*;
use secrets::SecretEngine;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;
use walker::WalkMode;

#[derive(Parser, Debug)]
#[command(
    name = "quell",
    version,
    about = "Fast, local-first code quality & secret leakage scanner with standalone HTML reports"
)]
struct Cli {
    /// Directory to scan (defaults to current working directory)
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Scan only git-staged files (ideal for pre-commit hooks)
    #[arg(long)]
    staged: bool,

    /// Scan only files changed since a git ref (e.g. --diff origin/main)
    #[arg(long, value_name = "REF")]
    diff: Option<String>,

    /// Path to write the standalone HTML report (defaults to quell-report/index.html unless --no-html or --staged)
    #[arg(long, value_name = "FILE")]
    html: Option<PathBuf>,

    /// Disable HTML report generation
    #[arg(long)]
    no_html: bool,

    /// Print full JSON report to stdout (or write to file with --json-out)
    #[arg(long)]
    json: bool,

    /// Write JSON report to a file
    #[arg(long, value_name = "FILE")]
    json_out: Option<PathBuf>,

    /// Write SARIF 2.1.0 report for GitHub/GitLab CI
    #[arg(long, value_name = "FILE")]
    sarif: Option<PathBuf>,

    /// Fail with exit code 1 if any finding is at or above this severity (critical|high|medium|low|info)
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<String>,

    /// Path to quell.json config file
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Path to lcov.info coverage report to include coverage metrics & gate checks
    #[arg(long, value_name = "FILE")]
    coverage: Option<PathBuf>,

    /// Project key metadata (overrides quell.json / QUELL_PROJECT_KEY / CI_PROJECT_NAME)
    #[arg(long, value_name = "KEY")]
    project_key: Option<String>,

    /// Project display name (overrides quell.json / QUELL_PROJECT_NAME)
    #[arg(long, value_name = "NAME")]
    project_name: Option<String>,

    /// Comma-separated rule IDs to disable for this run (e.g. --disable-rule JS109,JS120)
    #[arg(long, value_name = "IDS")]
    disable_rule: Option<String>,

    /// Generate a starter quell.json config file in the target directory and exit
    #[arg(long)]
    init: bool,

    /// Opt-in dependency CVE audit across lockfiles (npm, Composer, Python, Cargo, Go, Maven) via OSV.dev
    #[arg(long)]
    audit_deps: bool,

    /// With --diff or --staged, only report findings on lines added or modified in the diff ("Clean as You Code")
    #[arg(long)]
    changed_lines_only: bool,

    /// Ignore existing findings listed in this baseline JSON file (fail only on NEW issues)
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Write current findings to a baseline JSON file for future ratchet comparisons
    #[arg(long, value_name = "FILE")]
    write_baseline: Option<PathBuf>,
}

fn main() -> ExitCode {
    match run() {
        Ok(passed) => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("quell error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<bool, String> {
    let cli = Cli::parse();
    let started = Instant::now();

    let root = cli
        .path
        .canonicalize()
        .map_err(|e| format!("invalid path {}: {e}", cli.path.display()))?;

    if cli.init {
        let target = root.join("quell.json");
        if target.exists() {
            return Err(format!("{} already exists", target.display()));
        }
        let default_name = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("my-project")
            .to_string();
        let starter = QuellConfig {
            project_key: Some(format!("org:{default_name}")),
            project_name: Some(default_name),
            project_version: Some("1.0.0".to_string()),
            ..QuellConfig::default()
        };
        let json = serde_json::to_string_pretty(&starter)
            .map_err(|e| format!("failed to serialize starter config: {e}"))?;
        std::fs::write(&target, format!("{json}\n"))
            .map_err(|e| format!("failed to write {}: {e}", target.display()))?;
        println!("Created {}", target.display());
        return Ok(true);
    }

    let mut config = QuellConfig::load(&root, cli.config.as_deref())?;

    // Dynamic CI/env/CLI overrides (compatible with GitHub, GitLab, Jenkins, Bitbucket, CircleCI, Azure)
    if let Some(k) = cli
        .project_key
        .or_else(|| std::env::var("QUELL_PROJECT_KEY").ok())
        .or_else(|| std::env::var("CI_PROJECT_PATH_SLUG").ok())
        .or_else(|| std::env::var("CI_PROJECT_NAME").ok())
        .or_else(|| std::env::var("GITHUB_REPOSITORY").ok())
        .or_else(|| std::env::var("BITBUCKET_REPO_SLUG").ok())
        .or_else(|| std::env::var("CIRCLE_PROJECT_REPONAME").ok())
        .or_else(|| std::env::var("BUILD_REPOSITORY_NAME").ok())
        .or_else(|| std::env::var("JOB_NAME").ok())
    {
        if !k.is_empty() {
            config.project_key = Some(k);
        }
    }
    if let Some(n) = cli
        .project_name
        .or_else(|| std::env::var("QUELL_PROJECT_NAME").ok())
    {
        if !n.is_empty() {
            config.project_name = Some(n);
        }
    }
    if let Some(raw_disabled) = cli
        .disable_rule
        .or_else(|| std::env::var("QUELL_DISABLE_RULES").ok())
    {
        for id in raw_disabled.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            config.disabled_rules.push(id.to_ascii_uppercase());
        }
    }
    let disabled_set: std::collections::HashSet<String> = config
        .disabled_rules
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();

    let fail_on_raw = cli
        .fail_on
        .or_else(|| std::env::var("QUELL_FAIL_ON").ok());
    let fail_on = match fail_on_raw.as_deref() {
        Some(raw) if !raw.is_empty() => Some(
            Severity::from_flag(raw)
                .ok_or_else(|| format!("invalid --fail-on severity `{raw}` (use critical|high|medium|low|info)"))?,
        ),
        _ => None,
    };

    let mode = if cli.staged {
        WalkMode::Staged
    } else if let Some(ref base) = cli.diff {
        WalkMode::Diff(base.as_str())
    } else {
        WalkMode::All
    };

    let audit_deps = cli.audit_deps
        || config.audit_deps
        || std::env::var("QUELL_AUDIT_DEPS")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    let changed_ranges = if cli.changed_lines_only {
        Some(walker::collect_changed_line_ranges(&root, &mode)?)
    } else {
        None
    };

    let files = walker::collect_files(&root, mode, &config)?;
    let secret_engine = SecretEngine::new(&config.custom_rules);
    let lang_engine = lang_checks::LangEngine::new();
    let cov_data = match cli.coverage.as_deref() {
        Some(p) => Some(coverage::load_lcov(p, &root)?),
        None => None,
    };

    // Parallel per-file analysis
    let per_file: Vec<(Vec<Finding>, FileMetrics)> = files
        .par_iter()
        .map(|file| {
            let mut file_findings = secret_engine.scan_file(file);
            file_findings.extend(lang_engine.scan_file(file));
            file_findings.extend(deps::scan_manifest(file));
            let mut metrics = if ast_js::is_js_ts_file(&file.rel_path) {
                let (js_findings, m) = ast_js::analyze_js_ts(file, &config);
                file_findings.extend(js_findings);
                m
            } else {
                let total_lines = file.content.lines().count();
                let code_lines = file
                    .content
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .count();
                FileMetrics {
                    path: file.rel_path.clone(),
                    lines: total_lines,
                    code_lines,
                    functions: 0,
                    max_complexity: 0,
                    issues: 0,
                    coverage_percent: None,
                }
            };
            if !disabled_set.is_empty() {
                file_findings.retain(|f| !disabled_set.contains(&f.rule_id.to_ascii_uppercase()));
            }
            for f in &mut file_findings {
                f.message = secret_engine.redact(&f.message);
                f.snippet = secret_engine.redact(&f.snippet);
                for c in &mut f.code_context {
                    c.text = secret_engine.redact(&c.text);
                }
            }
            metrics.issues = file_findings.len();
            if let Some(ref cd) = cov_data {
                metrics.coverage_percent = cd.per_file.get(&file.rel_path).copied();
            }
            (file_findings, metrics)
        })
        .collect();

    let mut findings: Vec<Finding> = Vec::new();
    let mut file_metrics: Vec<FileMetrics> = Vec::with_capacity(per_file.len());
    for (ff, fm) in per_file {
        findings.extend(ff);
        file_metrics.push(fm);
    }

    if audit_deps {
        let mut dep_findings = deps::audit_dependencies(&root, &config)?;
        if !disabled_set.is_empty() {
            dep_findings.retain(|f| !disabled_set.contains(&f.rule_id.to_ascii_uppercase()));
        }
        findings.extend(dep_findings);
    }

    // Optional --changed-lines-only ("Clean as You Code") filter
    if let Some(ref range_map) = changed_ranges {
        findings.retain(|f| {
            range_map
                .get(&f.file)
                .map(|ranges| ranges.iter().any(|&(s, e)| f.line >= s && f.line <= e))
                .unwrap_or(false)
        });
    }

    // Optional --write-baseline snapshot (before filtering by existing baseline)
    if let Some(ref out_base) = cli.write_baseline {
        let fps: Vec<String> = findings.iter().map(finding_fingerprint).collect();
        let payload = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "fingerprints": fps
        });
        let raw = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize baseline: {e}"))?;
        std::fs::write(out_base, format!("{raw}\n"))
            .map_err(|e| format!("failed to write baseline {}: {e}", out_base.display()))?;
    }

    // Optional --baseline ratchet filter (ignore known baseline fingerprints)
    if let Some(ref base_path) = cli.baseline {
        let raw = std::fs::read_to_string(base_path)
            .map_err(|e| format!("failed to read baseline {}: {e}", base_path.display()))?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid baseline JSON {}: {e}", base_path.display()))?;
        let known: std::collections::HashSet<String> = val
            .get("fingerprints")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.as_str().map(|x| x.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        findings.retain(|f| !known.contains(&finding_fingerprint(f)));
    }

    // Sort findings: highest severity first, then file & line
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let (mut duplicates, duplicated_lines) =
        duplication::detect_duplicates(&files, config.min_duplicate_lines);
    for d in &mut duplicates {
        for c in d.code_a.iter_mut().chain(d.code_b.iter_mut()) {
            c.text = secret_engine.redact(&c.text);
        }
    }

    let total_lines: usize = file_metrics.iter().map(|f| f.lines).sum();
    let duplication_percent = if total_lines == 0 {
        0.0
    } else {
        (duplicated_lines as f64 / total_lines as f64) * 100.0
    };

    let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    for f in &findings {
        *by_severity.entry(f.severity.as_str().to_string()).or_insert(0) += 1;
        *by_category.entry(f.category.as_str().to_string()).or_insert(0) += 1;
    }

    let coverage_percent = cov_data.as_ref().and_then(|c| c.total_percent);
    let quality_gate = gate::evaluate_gate(
        &findings,
        duplication_percent,
        coverage_percent,
        &config.quality_gate,
        fail_on,
    );
    let grade = gate::compute_grade(&findings, duplication_percent);

    let total_effort_mins: usize = findings.iter().map(|f| f.effort_mins).sum();
    let quick_wins: usize = findings.iter().filter(|f| f.effort_mins <= 10).count();

    let scan_report = ScanReport {
        tool: "quell".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        project_key: config.project_key.clone(),
        project_name: config.project_name.clone(),
        root: root.display().to_string(),
        summary: Summary {
            files_scanned: files.len(),
            total_lines,
            total_issues: findings.len(),
            by_severity,
            by_category,
            duplication_percent,
            duplicated_lines,
            coverage_percent,
            total_effort_mins,
            quick_wins,
            duration_ms: started.elapsed().as_millis(),
            grade,
        },
        quality_gate: quality_gate.clone(),
        findings,
        duplicates,
        files: file_metrics,
    };

    // Determine HTML report destination
    let html_target = if cli.no_html {
        None
    } else if let Some(p) = cli.html {
        Some(p)
    } else if !cli.staged && !cli.json {
        Some(root.join("quell-report/index.html"))
    } else {
        None
    };

    let html_display = if let Some(ref p) = html_target {
        report::html::write_html(&scan_report, p)?;
        Some(p.display().to_string())
    } else {
        None
    };

    if let Some(ref sarif_path) = cli.sarif {
        report::sarif::write_sarif(&scan_report, sarif_path)?;
    }

    if let Some(ref json_path) = cli.json_out {
        let serialized = serde_json::to_string_pretty(&scan_report)
            .map_err(|e| format!("failed to serialize JSON: {e}"))?;
        std::fs::write(json_path, serialized)
            .map_err(|e| format!("failed to write {}: {e}", json_path.display()))?;
    }

    if cli.json {
        let serialized = serde_json::to_string_pretty(&scan_report)
            .map_err(|e| format!("failed to serialize JSON: {e}"))?;
        println!("{serialized}");
    } else {
        report::terminal::print_terminal(&scan_report, html_display.as_deref());
    }

    Ok(quality_gate.passed)
}

fn finding_fingerprint(f: &Finding) -> String {
    format!("{}|{}|{}", f.rule_id, f.file, f.snippet.trim())
}
