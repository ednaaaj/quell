use crate::model::{CodeLine, DuplicateBlock};
use crate::walker::ScannedFile;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};

struct NormLine {
    orig_line: usize,
    text: String,
}

pub fn detect_duplicates(files: &[ScannedFile], min_lines: usize) -> (Vec<DuplicateBlock>, usize) {
    let window = min_lines.max(4);
    let fn_re = Regex::new(
        r"(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function\s+([A-Za-z_][A-Za-z0-9_]*)|(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>|def\s+([A-Za-z_][A-Za-z0-9_]*)|func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*))",
    )
    .expect("valid function detection regex");

    // Normalize non-trivial lines per file (skip non-code data/test/story/mock files for accurate CPD)
    let normalized: Vec<Vec<NormLine>> = files
        .iter()
        .map(|f| {
            if !is_cpd_source_file(&f.rel_path) {
                return Vec::new();
            }
            f.content
                .lines()
                .enumerate()
                .filter_map(|(i, line)| {
                    let norm = normalize_line(line);
                    if norm.len() >= 4 {
                        Some(NormLine {
                            orig_line: i + 1,
                            text: norm,
                        })
                    } else {
                        None
                    }
                })
                .collect()
        })
        .collect();

    // Map window hash -> list of (file_idx, norm_start_idx)
    let mut index: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
    for (file_idx, lines) in normalized.iter().enumerate() {
        if lines.len() < window {
            continue;
        }
        for start in 0..=(lines.len() - window) {
            let h = hash_window(&lines[start..start + window]);
            index.entry(h).or_default().push((file_idx, start));
        }
    }

    let mut blocks: Vec<DuplicateBlock> = Vec::new();
    let mut seen_pairs: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    let mut dup_line_set: HashSet<(usize, usize)> = HashSet::new();

    for occurrences in index.values() {
        if occurrences.len() < 2 {
            continue;
        }
        let (fa, sa) = occurrences[0];
        for &(fb, sb) in occurrences.iter().skip(1) {
            if fa == fb && sb < sa + window {
                continue;
            }
            let la = &normalized[fa];
            let lb = &normalized[fb];
            if !windows_equal(&la[sa..sa + window], &lb[sb..sb + window]) {
                continue;
            }
            if sa > 0 && sb > 0 && la[sa - 1].text == lb[sb - 1].text {
                continue;
            }
            let mut len = window;
            while sa + len < la.len()
                && sb + len < lb.len()
                && la[sa + len].text == lb[sb + len].text
            {
                len += 1;
            }

            let key = (fa, sa, fb, sb);
            if !seen_pairs.insert(key) {
                continue;
            }

            for k in 0..len {
                dup_line_set.insert((fb, lb[sb + k].orig_line));
            }

            let start_a = la[sa].orig_line;
            let end_a = la[sa + len - 1].orig_line;
            let start_b = lb[sb].orig_line;
            let end_b = lb[sb + len - 1].orig_line;

            let fn_a = find_enclosing_function(&files[fa].content, start_a, &fn_re);
            let fn_b = find_enclosing_function(&files[fb].content, start_b, &fn_re);

            let suggestion = match (&fn_a, &fn_b) {
                (Some(a), Some(b)) if a != b => format!(
                    "Function `{b}` duplicates logic already in `{a}`. Extract a shared helper function and reuse it in both places."
                ),
                (Some(a), Some(_)) => format!(
                    "Duplicated logic inside `{a}`. Extract a shared helper and reuse it."
                ),
                _ => "Extract this duplicated block into a shared reusable function or utility module.".to_string(),
            };

            blocks.push(DuplicateBlock {
                file_a: files[fa].rel_path.clone(),
                start_line_a: start_a,
                end_line_a: end_a,
                function_a: fn_a,
                file_b: files[fb].rel_path.clone(),
                start_line_b: start_b,
                end_line_b: end_b,
                function_b: fn_b,
                lines: len,
                code_a: extract_source_lines(&files[fa].content, start_a, end_a),
                code_b: extract_source_lines(&files[fb].content, start_b, end_b),
                suggestion,
            });
        }
    }

    blocks.sort_by(|a, b| b.lines.cmp(&a.lines).then_with(|| a.file_a.cmp(&b.file_a)));
    // Keep top 200 largest duplicate blocks so HTML/JSON stays lean on 10k+ file monorepos
    blocks.truncate(200);
    (blocks, dup_line_set.len())
}

fn is_cpd_source_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("__tests__")
        || lower.contains("__mocks__")
        || lower.contains("/mocks/")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.tsx")
        || lower.ends_with(".stories.ts")
        || lower.ends_with(".stories.tsx")
    {
        return false;
    }
    matches!(
        lower.rsplit('.').next(),
        Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "py" | "go" | "rs" | "java" | "kt" | "php")
    )
}

fn extract_source_lines(content: &str, start_line: usize, end_line: usize) -> Vec<CodeLine> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() || start_line == 0 {
        return Vec::new();
    }
    let s = start_line.saturating_sub(1).min(lines.len().saturating_sub(1));
    // Cap preview to 40 lines per duplicate block to keep HTML snappy
    let e = end_line
        .saturating_sub(1)
        .min(lines.len().saturating_sub(1))
        .min(s + 39);

    (s..=e)
        .map(|i| CodeLine {
            line: i + 1,
            text: lines[i].chars().take(180).collect(),
            highlight: true,
        })
        .collect()
}

fn find_enclosing_function(content: &str, start_line: usize, fn_re: &Regex) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() || start_line == 0 {
        return None;
    }
    let idx = start_line.saturating_sub(1).min(lines.len().saturating_sub(1));
    let search_from = idx.saturating_sub(12);
    for i in (search_from..=idx).rev() {
        if let Some(caps) = fn_re.captures(lines[i]) {
            for g in 1..=5 {
                if let Some(m) = caps.get(g) {
                    return Some(m.as_str().to_string());
                }
            }
        }
    }
    None
}

fn normalize_line(line: &str) -> String {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with('#')
        || trimmed.starts_with("import ")
    {
        return String::new();
    }
    trimmed.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn hash_window(slice: &[NormLine]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for l in slice {
        l.text.hash(&mut hasher);
    }
    hasher.finish()
}

fn windows_equal(a: &[NormLine], b: &[NormLine]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.text == y.text)
}
