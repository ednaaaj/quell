use crate::config::QualityGateConfig;
use crate::model::{Category, Finding, QualityGateResult, Severity};

pub fn evaluate_gate(
    findings: &[Finding],
    duplication_percent: f64,
    coverage_percent: Option<f64>,
    gate: &QualityGateConfig,
    fail_on: Option<Severity>,
) -> QualityGateResult {
    let mut failures = Vec::new();

    let secrets = findings.iter().filter(|f| f.category == Category::Secret).count();
    let critical = findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let high = findings.iter().filter(|f| f.severity == Severity::High).count();

    if secrets > gate.max_secrets {
        failures.push(format!(
            "Secrets: {} found (max allowed: {})",
            secrets, gate.max_secrets
        ));
    }
    if critical > gate.max_critical {
        failures.push(format!(
            "Critical issues: {} found (max allowed: {})",
            critical, gate.max_critical
        ));
    }
    if high > gate.max_high {
        failures.push(format!(
            "High issues: {} found (max allowed: {})",
            high, gate.max_high
        ));
    }
    if duplication_percent > gate.max_duplication_percent {
        failures.push(format!(
            "Duplication: {:.1}% (max allowed: {:.1}%)",
            duplication_percent, gate.max_duplication_percent
        ));
    }

    if let (Some(min_cov), Some(actual_cov)) = (gate.min_coverage_percent, coverage_percent) {
        if actual_cov < min_cov {
            failures.push(format!(
                "Coverage: {:.1}% (min required: {:.1}%)",
                actual_cov, min_cov
            ));
        }
    }

    if let Some(min_sev) = fail_on {
        let count = findings.iter().filter(|f| f.severity >= min_sev).count();
        if count > 0 {
            failures.push(format!(
                "--fail-on {}: {} issue(s) at or above {}",
                min_sev.as_str(),
                count,
                min_sev.as_str()
            ));
        }
    }

    QualityGateResult {
        passed: failures.is_empty(),
        failures,
    }
}

pub fn compute_grade(findings: &[Finding], duplication_percent: f64) -> String {
    let has_critical = findings.iter().any(|f| f.severity == Severity::Critical);
    let high_count = findings.iter().filter(|f| f.severity == Severity::High).count();
    let medium_count = findings.iter().filter(|f| f.severity == Severity::Medium).count();

    if has_critical || high_count >= 5 {
        "E".to_string()
    } else if high_count > 0 {
        "D".to_string()
    } else if medium_count >= 5 || duplication_percent > 15.0 {
        "C".to_string()
    } else if medium_count > 0 || duplication_percent > 5.0 {
        "B".to_string()
    } else {
        "A".to_string()
    }
}
