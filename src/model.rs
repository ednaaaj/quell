use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        }
    }

    pub fn from_flag(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Some(Severity::Critical),
            "high" => Some(Severity::High),
            "medium" => Some(Severity::Medium),
            "low" => Some(Severity::Low),
            "info" => Some(Severity::Info),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Secret,
    Security,
    DataLeak,
    ResourceLeak,
    Complexity,
    Smell,
    Duplication,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Secret => "secret",
            Category::Security => "security",
            Category::DataLeak => "data_leak",
            Category::ResourceLeak => "resource_leak",
            Category::Complexity => "complexity",
            Category::Smell => "smell",
            Category::Duplication => "duplication",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeLine {
    pub line: usize,
    pub text: String,
    pub highlight: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub message: String,
    pub severity: Severity,
    pub category: Category,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    #[serde(default)]
    pub code_context: Vec<CodeLine>,
    #[serde(default)]
    pub effort_mins: usize,
    pub suggestion: String,
}

pub fn build_code_context(
    content: &str,
    target_line: usize,
    masked_target_override: Option<&str>,
) -> Vec<CodeLine> {
    let lines: Vec<&str> = content.lines().collect();
    if target_line == 0 || lines.is_empty() {
        return Vec::new();
    }
    let idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));

    // For secret findings, emit only the masked offending line so adjacent secrets in .env/config files never leak
    if let Some(masked) = masked_target_override {
        return vec![CodeLine {
            line: idx + 1,
            text: masked.chars().take(180).collect(),
            highlight: true,
        }];
    }

    let start = idx.saturating_sub(2);
    let end = (idx + 2).min(lines.len().saturating_sub(1));

    (start..=end)
        .map(|i| CodeLine {
            line: i + 1,
            text: lines[i].chars().take(180).collect(),
            highlight: i == idx,
        })
        .collect()
}

pub fn default_effort_mins(severity: Severity, category: Category) -> usize {
    match (category, severity) {
        (Category::Secret, _) => 15,
        (Category::Complexity, _) => 30,
        (Category::ResourceLeak, _) => 15,
        (Category::DataLeak, _) => 10,
        (Category::Security, Severity::Critical | Severity::High) => 20,
        (Category::Security, _) => 10,
        (Category::Smell, Severity::Medium) => 10,
        (Category::Smell, _) => 5,
        (Category::Duplication, _) => 20,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateBlock {
    pub file_a: String,
    pub start_line_a: usize,
    pub end_line_a: usize,
    #[serde(default)]
    pub function_a: Option<String>,
    pub file_b: String,
    pub start_line_b: usize,
    pub end_line_b: usize,
    #[serde(default)]
    pub function_b: Option<String>,
    pub lines: usize,
    #[serde(default)]
    pub code_a: Vec<CodeLine>,
    #[serde(default)]
    pub code_b: Vec<CodeLine>,
    #[serde(default)]
    pub suggestion: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetrics {
    pub path: String,
    pub lines: usize,
    pub code_lines: usize,
    pub functions: usize,
    pub max_complexity: usize,
    pub issues: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub files_scanned: usize,
    pub total_lines: usize,
    pub total_issues: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
    pub duplication_percent: f64,
    pub duplicated_lines: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_percent: Option<f64>,
    pub total_effort_mins: usize,
    pub quick_wins: usize,
    pub duration_ms: u128,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityGateResult {
    pub passed: bool,
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    pub root: String,
    pub summary: Summary,
    pub quality_gate: QualityGateResult,
    pub findings: Vec<Finding>,
    pub duplicates: Vec<DuplicateBlock>,
    pub files: Vec<FileMetrics>,
}
