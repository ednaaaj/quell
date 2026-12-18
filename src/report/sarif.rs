use crate::model::{ScanReport, Severity};
use serde_json::json;
use std::fs;
use std::path::Path;

pub fn write_sarif(report: &ScanReport, out_path: &Path) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
        }
    }

    let results: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": { "text": format!("{} — {}", f.message, f.suggestion) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": {
                            "startLine": f.line,
                            "startColumn": f.column
                        }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": report.tool,
                    "version": report.version
                }
            },
            "results": results
        }]
    });

    let serialized = serde_json::to_string_pretty(&sarif)
        .map_err(|e| format!("failed to serialize SARIF: {e}"))?;
    fs::write(out_path, serialized)
        .map_err(|e| format!("failed to write SARIF {}: {e}", out_path.display()))
}
