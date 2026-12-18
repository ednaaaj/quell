use crate::model::{ScanReport, Severity};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const MAGENTA: &str = "\x1b[35m";

pub fn print_terminal(report: &ScanReport, html_path: Option<&str>) {
    let s = &report.summary;
    let gate_badge = if report.quality_gate.passed {
        format!("{BOLD}{GREEN}PASS{RESET}")
    } else {
        format!("{BOLD}{RED}FAIL{RESET}")
    };

    println!();
    println!(
        "{BOLD}quell{RESET} v{}  |  Gate: {}  |  Grade: {BOLD}{}{RESET}  |  {} files, {} lines in {}ms",
        report.version, gate_badge, s.grade, s.files_scanned, s.total_lines, s.duration_ms
    );
    println!("{DIM}────────────────────────────────────────────────────────────────────────{RESET}");

    let crit = s.by_severity.get("critical").copied().unwrap_or(0);
    let high = s.by_severity.get("high").copied().unwrap_or(0);
    let med = s.by_severity.get("medium").copied().unwrap_or(0);
    let low = s.by_severity.get("low").copied().unwrap_or(0);

    let cov_str = match s.coverage_percent {
        Some(c) => format!("  |  Coverage: {BOLD}{:.1}%{RESET}", c),
        None => String::new(),
    };
    println!(
        "Issues: {BOLD}{}{RESET}  ({RED}critical: {}{RESET}, {MAGENTA}high: {}{RESET}, {YELLOW}medium: {}{RESET}, {CYAN}low: {}{RESET})  |  Duplication: {BOLD}{:.1}%{RESET}{}",
        s.total_issues, crit, high, med, low, s.duplication_percent, cov_str
    );

    if !report.findings.is_empty() {
        println!();
        let max_show = 25;
        for f in report.findings.iter().take(max_show) {
            let sev_color = match f.severity {
                Severity::Critical => RED,
                Severity::High => MAGENTA,
                Severity::Medium => YELLOW,
                Severity::Low | Severity::Info => CYAN,
            };
            println!(
                "  {BOLD}{sev_color}[{:^8}]{RESET} {BOLD}{}{RESET}  {}:{}",
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.file,
                f.line
            );
            println!("             {}", f.message);
            if !f.snippet.is_empty() {
                println!("             {DIM}{}{RESET}", f.snippet);
            }
        }
        if report.findings.len() > max_show {
            println!(
                "  {DIM}... and {} more findings (see HTML/JSON report){RESET}",
                report.findings.len() - max_show
            );
        }
    }

    if !report.duplicates.is_empty() {
        println!();
        println!(
            "{BOLD}Duplicated Blocks ({}):{RESET}",
            report.duplicates.len()
        );
        for d in report.duplicates.iter().take(5) {
            println!(
                "  {YELLOW}{} lines{RESET}  {}:{}-{}  <->  {}:{}-{}",
                d.lines, d.file_a, d.start_line_a, d.end_line_a, d.file_b, d.start_line_b, d.end_line_b
            );
        }
    }

    if !report.quality_gate.passed {
        println!();
        println!("{BOLD}{RED}Quality Gate Failures:{RESET}");
        for reason in &report.quality_gate.failures {
            println!("  {RED}x{RESET} {}", reason);
        }
    }

    if let Some(path) = html_path {
        println!();
        println!("{DIM}HTML report:{RESET} {CYAN}{}{RESET}", path);
    }
    println!();
}
