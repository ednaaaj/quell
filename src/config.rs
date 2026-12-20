use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QualityGateConfig {
    pub max_secrets: usize,
    pub max_critical: usize,
    pub max_high: usize,
    pub max_duplication_percent: f64,
    pub min_coverage_percent: Option<f64>,
}

impl Default for QualityGateConfig {
    fn default() -> Self {
        Self {
            max_secrets: 0,
            max_critical: 0,
            max_high: 0,
            max_duplication_percent: 10.0,
            min_coverage_percent: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomSecretRule {
    pub id: String,
    pub title: String,
    pub pattern: String,
    #[serde(default = "default_high")]
    pub severity: String,
    #[serde(default = "default_custom_suggestion")]
    pub suggestion: String,
}

fn default_high() -> String {
    "high".to_string()
}

fn default_custom_suggestion() -> String {
    "Remove this matched secret from source control and inject it via environment variables.".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuellConfig {
    pub project_key: Option<String>,
    pub project_name: Option<String>,
    pub project_version: Option<String>,
    pub exclude: Vec<String>,
    pub disabled_rules: Vec<String>,
    pub max_complexity: usize,
    pub max_function_lines: usize,
    pub max_nesting: usize,
    pub min_duplicate_lines: usize,
    pub audit_deps: bool,
    pub quality_gate: QualityGateConfig,
    pub custom_rules: Vec<CustomSecretRule>,
}

impl Default for QuellConfig {
    fn default() -> Self {
        Self {
            project_key: None,
            project_name: None,
            project_version: None,
            exclude: vec![],
            disabled_rules: vec![],
            max_complexity: 15,
            max_function_lines: 80,
            max_nesting: 4,
            min_duplicate_lines: 8,
            audit_deps: false,
            quality_gate: QualityGateConfig::default(),
            custom_rules: vec![],
        }
    }
}

impl QuellConfig {
    pub fn load(root: &Path, explicit_path: Option<&Path>) -> Result<Self, String> {
        let candidate = if let Some(p) = explicit_path {
            Some(p.to_path_buf())
        } else {
            ["quell.json", ".quellrc.json"]
                .iter()
                .map(|name| root.join(name))
                .find(|p| p.exists())
        };

        let Some(path) = candidate else {
            return Ok(Self::default());
        };

        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
        // fail loudly: a typo'd custom rule must not silently stop detecting
        for r in &cfg.custom_rules {
            regex::Regex::new(&r.pattern)
                .map_err(|e| format!("invalid custom_rules pattern for `{}` in {}: {e}", r.id, path.display()))?;
        }
        Ok(cfg)
    }
}
