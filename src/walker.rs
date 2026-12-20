use crate::config::QuellConfig;
use ignore::WalkBuilder;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

const DEFAULT_IGNORED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "dist-ts",
    "build",
    "out",
    ".out",
    ".output",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".expo",
    ".storybook",
    "storybook-static",
    ".cache",
    ".vercel",
    ".agents",
    ".claude",
    ".gemini",
    "__snapshots__",
    "Pods",
    "coverage",
    "quell-report",
    ".quell-report",
    "vendor",
];

const DEFAULT_IGNORED_FILES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Cargo.lock",
    "bun.lockb",
];

#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub content: String,
}

pub enum WalkMode<'a> {
    All,
    Staged,
    Diff(&'a str),
}

/// Collect exact added/modified line ranges `(start, end)` per relative file path from `git diff -U0`.
/// Used by `--changed-lines-only` ("Clean as You Code" PR mode).
pub fn collect_changed_line_ranges(
    root: &Path,
    mode: &WalkMode<'_>,
) -> Result<HashMap<String, Vec<(usize, usize)>>, String> {
    let args: Vec<String> = match mode {
        WalkMode::All => return Ok(HashMap::new()),
        WalkMode::Staged => vec![
            "diff".into(),
            "--cached".into(),
            "-U0".into(),
            "--no-color".into(),
            "--relative".into(),
        ],
        WalkMode::Diff(base) => {
            if base.starts_with('-') {
                return Err(format!("invalid --diff ref `{base}`"));
            }
            vec![
                "diff".into(),
                "-U0".into(),
                "--no-color".into(),
                "--relative".into(),
                format!("{base}...HEAD"),
            ]
        }
    };

    let output = Command::new("git")
        .args(&args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run git diff -U0: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git diff -U0 failed: {}", stderr.trim()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut map: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut cur_file: Option<String> = None;

    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            cur_file = Some(rest.trim().replace('\\', "/"));
        } else if line.starts_with("+++ /dev/null") {
            cur_file = None;
        } else if line.starts_with("@@ ") {
            let Some(ref file) = cur_file else {
                continue;
            };
            // Parse `+start` or `+start,count` inside `@@ -a,b +start,count @@`
            if let Some(plus_part) = line.split_whitespace().find(|tok| tok.starts_with('+')) {
                let spec = &plus_part[1..];
                let (start, count) = match spec.split_once(',') {
                    Some((s, c)) => (s.parse::<usize>().unwrap_or(0), c.parse::<usize>().unwrap_or(0)),
                    None => (spec.parse::<usize>().unwrap_or(0), 1),
                };
                if start > 0 && count > 0 {
                    map.entry(file.clone())
                        .or_default()
                        .push((start, start + count - 1));
                }
            }
        }
    }

    Ok(map)
}

pub fn collect_files(
    root: &Path,
    mode: WalkMode<'_>,
    config: &QuellConfig,
) -> Result<Vec<ScannedFile>, String> {
    let paths = match mode {
        WalkMode::All => walk_all(root, config),
        WalkMode::Staged => git_changed_files(root, &["diff", "--cached", "--name-only", "-z", "--relative", "--diff-filter=ACMR"], config)?,
        WalkMode::Diff(base) => {
            // a leading '-' would be parsed by git as an option (e.g. --output=FILE)
            if base.starts_with('-') {
                return Err(format!("invalid --diff ref `{base}`"));
            }
            let range = format!("{base}...HEAD");
            git_changed_files(root, &["diff", "--name-only", "-z", "--relative", "--diff-filter=ACMR", &range], config)?
        }
    };

    let mut files = Vec::with_capacity(paths.len());
    for abs_path in paths {
        // symlink_metadata: never follow symlinks (a link to ~/.ssh/* or /etc/* in an untrusted repo would be read and reported)
        let Ok(meta) = fs::symlink_metadata(&abs_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FILE_BYTES {
            continue;
        }
        let Ok(bytes) = fs::read(&abs_path) else {
            continue;
        };
        // Skip binary files (NUL byte in first 8KB)
        if bytes.iter().take(8192).any(|&b| b == 0) {
            continue;
        }
        let Ok(content) = String::from_utf8(bytes) else {
            continue;
        };
        let rel_path = abs_path
            .strip_prefix(root)
            .unwrap_or(&abs_path)
            .to_string_lossy()
            .replace('\\', "/");

        files.push(ScannedFile {
            abs_path,
            rel_path,
            content,
        });
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

fn walk_all(root: &Path, config: &QuellConfig) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if should_skip(root, path, config) {
            continue;
        }
        out.push(path.to_path_buf());
    }
    out
}

fn git_changed_files(root: &Path, args: &[&str], config: &QuellConfig) -> Result<Vec<PathBuf>, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("git {} failed: {}", args.join(" "), stderr.trim()));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    // -z: NUL-separated, unquoted (non-ASCII names would otherwise be C-quoted and silently skipped)
    for name in stdout.split('\0') {
        if name.is_empty() {
            continue;
        }
        let abs = root.join(name);
        if abs.is_file() && !should_skip(root, &abs, config) {
            out.push(abs);
        }
    }
    Ok(out)
}

fn should_skip(root: &Path, path: &Path, config: &QuellConfig) -> bool {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");

    for component in rel.split('/') {
        if DEFAULT_IGNORED_DIRS.contains(&component) {
            return true;
        }
    }

    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if DEFAULT_IGNORED_FILES.contains(&name)
            || name.ends_with(".lock")
            || name.ends_with(".snap")
            || name.ends_with(".svg")
            || name.ends_with(".pbxproj")
            || name.ends_with(".min.js")
            || name.ends_with(".min.css")
            || name.ends_with(".bundle.js")
            || name.ends_with(".chunk.js")
            || name.ends_with(".d.ts")
            || name.ends_with(".map")
        {
            return true;
        }
    }

    for pattern in &config.exclude {
        if !pattern.is_empty() && rel.contains(pattern) {
            return true;
        }
    }

    false
}
