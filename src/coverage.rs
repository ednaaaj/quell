use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct CoverageData {
    pub total_percent: Option<f64>,
    pub per_file: HashMap<String, f64>,
}

pub fn load_lcov(lcov_path: &Path, root: &Path) -> Result<CoverageData, String> {
    let raw = fs::read_to_string(lcov_path)
        .map_err(|e| format!("failed to read lcov {}: {e}", lcov_path.display()))?;

    let root_str = root.to_string_lossy().replace('\\', "/");
    let mut per_file: HashMap<String, f64> = HashMap::new();
    let mut total_found: usize = 0;
    let mut total_hit: usize = 0;

    let mut cur_file: Option<String> = None;
    let mut lf: usize = 0;
    let mut lh: usize = 0;
    let mut da_found: usize = 0;
    let mut da_hit: usize = 0;

    for line in raw.lines() {
        let l = line.trim();
        if let Some(sf) = l.strip_prefix("SF:") {
            let norm = sf.replace('\\', "/");
            let rel = norm
                .strip_prefix(&root_str)
                .map(|s| s.trim_start_matches('/').to_string())
                .unwrap_or_else(|| norm.trim_start_matches("./").to_string());
            cur_file = Some(rel);
            lf = 0;
            lh = 0;
            da_found = 0;
            da_hit = 0;
        } else if let Some(v) = l.strip_prefix("LF:") {
            lf = v.parse().unwrap_or(0);
        } else if let Some(v) = l.strip_prefix("LH:") {
            lh = v.parse().unwrap_or(0);
        } else if let Some(da) = l.strip_prefix("DA:") {
            if let Some((_, hits_str)) = da.split_once(',') {
                da_found += 1;
                if hits_str.split(',').next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0) > 0 {
                    da_hit += 1;
                }
            }
        } else if l == "end_of_record" {
            if let Some(file) = cur_file.take() {
                let found = if lf > 0 { lf } else { da_found };
                let hit = if lf > 0 { lh } else { da_hit };
                if found > 0 {
                    per_file.insert(file, (hit as f64 / found as f64) * 100.0);
                    total_found += found;
                    total_hit += hit;
                }
            }
        }
    }

    let total_percent = if total_found > 0 {
        Some((total_hit as f64 / total_found as f64) * 100.0)
    } else {
        None
    };

    Ok(CoverageData {
        total_percent,
        per_file,
    })
}
