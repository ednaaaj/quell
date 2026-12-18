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
}

impl Default for QualityGateConfig {
    fn default() -> Self {
        Self {
            max_secrets: 0,
            max_critical: 0,
            max_high: 0,
            max_duplication_percent: 10.0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct QuellConfig {
    pub exclude: Vec<String>,
    pub max_complexity: usize,
    pub max_function_lines: usize,
    pub max_nesting: usize,
    pub min_duplicate_lines: usize,
    pub quality_gate: QualityGateConfig,
}

impl Default for QuellConfig {
    fn default() -> Self {
        Self {
            exclude: vec![],
            max_complexity: 15,
            max_function_lines: 80,
            max_nesting: 4,
            min_duplicate_lines: 8,
            quality_gate: QualityGateConfig::default(),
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
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))
    }
}
