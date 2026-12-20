use crate::config::QuellConfig;
use crate::model::{build_code_context, Category, Finding, Severity};
use crate::walker::ScannedFile;
use ignore::WalkBuilder;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Duration;

const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "requirements.txt",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "go.mod",
    "pom.xml",
];

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "Pods",
    "coverage",
    "quell-report",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DepSpec {
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub file: String,
}

/// Offline manifest hygiene checks (always on, 0ms network overhead).
pub fn scan_manifest(file: &ScannedFile) -> Vec<Finding> {
    let lower = file.rel_path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name != "package.json" && name != "composer.json" {
        return Vec::new();
    }

    let Ok(val) = serde_json::from_str::<Value>(&file.content) else {
        return Vec::new();
    };

    let mut findings = Vec::new();

    // DEP001: Unpinned wildcard ("*" / "latest") or insecure http:// / git+http:// dependency URLs
    let dep_sections = if name == "package.json" {
        &["dependencies", "devDependencies", "optionalDependencies"][..]
    } else {
        &["require", "require-dev"][..]
    };

    for section in dep_sections {
        if let Some(obj) = val.get(*section).and_then(|v| v.as_object()) {
            for (pkg, ver_val) in obj {
                let Some(ver) = ver_val.as_str() else {
                    continue;
                };
                let v = ver.trim();
                let is_risky = v == "*"
                    || v.eq_ignore_ascii_case("latest")
                    || v.starts_with("http://")
                    || v.starts_with("git+http://");
                if is_risky {
                    let line = find_line_for_key(&file.content, pkg).unwrap_or(1);
                    findings.push(Finding {
                        rule_id: "DEP001".to_string(),
                        title: "Unpinned or Insecure Dependency Spec".to_string(),
                        message: format!(
                            "Dependency `{pkg}` uses risky version spec `{v}` in `{name}`."
                        ),
                        severity: Severity::High,
                        category: Category::Security,
                        file: file.rel_path.clone(),
                        line,
                        column: 1,
                        snippet: format!("\"{pkg}\": \"{v}\""),
                        code_context: build_code_context(&file.content, line, None),
                        effort_mins: 10,
                        suggestion: "Pin a specific semver range (e.g. `^1.2.3`) and use HTTPS registries only.".to_string(),
                    });
                }
            }
        }
    }

    // DEP002: Suspicious npm install lifecycle script (curl/wget/sh -c/powershell)
    if name == "package.json" {
        if let Some(scripts) = val.get("scripts").and_then(|v| v.as_object()) {
            for hook in ["preinstall", "install", "postinstall"] {
                if let Some(cmd) = scripts.get(hook).and_then(|v| v.as_str()) {
                    let cl = cmd.to_ascii_lowercase();
                    if cl.contains("curl ")
                        || cl.contains("wget ")
                        || cl.contains("powershell")
                        || cl.contains("bash -c")
                        || cl.contains("sh -c")
                        || cl.contains("eval ")
                    {
                        let line = find_line_for_key(&file.content, hook).unwrap_or(1);
                        findings.push(Finding {
                            rule_id: "DEP002".to_string(),
                            title: "Suspicious Install Lifecycle Script".to_string(),
                            message: format!(
                                "`{hook}` script executes shell/network commands automatically on `npm install`."
                            ),
                            severity: Severity::High,
                            category: Category::Security,
                            file: file.rel_path.clone(),
                            line,
                            column: 1,
                            snippet: format!(
                                "\"{hook}\": \"{}\"",
                                cmd.chars().take(100).collect::<String>()
                            ),
                            code_context: build_code_context(&file.content, line, None),
                            effort_mins: 15,
                            suggestion: "Audit this install hook carefully and avoid piping remote scripts during `npm install`.".to_string(),
                        });
                    }
                }
            }
        }
    }

    findings
}

/// Opt-in dependency CVE scanner across npm, Composer, Python, Rust, Go, and Maven lockfiles.
/// Enabled only when `audit_deps: true` in quell.json, `--audit-deps`, or `QUELL_AUDIT_DEPS=1`.
pub fn audit_dependencies(root: &Path, config: &QuellConfig) -> Result<Vec<Finding>, String> {
    let deps = collect_lockfile_deps(root, config);
    if deps.is_empty() {
        return Ok(Vec::new());
    }

    // Deduplicate by (ecosystem, name, version) -> list of lockfile paths
    let mut unique: BTreeMap<(&'static str, String, String), Vec<String>> = BTreeMap::new();
    for d in deps {
        let entry = unique
            .entry((d.ecosystem, d.name, d.version))
            .or_default();
        if !entry.contains(&d.file) {
            entry.push(d.file);
        }
    }

    let keys: Vec<(&'static str, String, String)> = unique.keys().cloned().collect();
    let api_url = std::env::var("QUELL_OSV_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://api.osv.dev/v1/querybatch".to_string());

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .new_agent();

    let mut findings = Vec::new();

    for chunk in keys.chunks(500) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|(eco, name, ver)| {
                json!({
                    "version": ver,
                    "package": {
                        "name": name,
                        "ecosystem": eco
                    }
                })
            })
            .collect();

        let body = json!({ "queries": queries });
        let mut resp = agent
            .post(&api_url)
            .header("Content-Type", "application/json")
            .send(body.to_string())
            .map_err(|e| format!("dependency audit request to {api_url} failed: {e}"))?;

        let raw = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("failed to read OSV response: {e}"))?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON from OSV API: {e}"))?;

        let Some(results) = parsed.get("results").and_then(|v| v.as_array()) else {
            continue;
        };

        for (idx, res_obj) in results.iter().enumerate() {
            let Some((eco, name, ver)) = chunk.get(idx) else {
                continue;
            };
            let Some(vulns) = res_obj.get("vulns").and_then(|v| v.as_array()) else {
                continue;
            };
            if vulns.is_empty() {
                continue;
            }

            let ids: Vec<String> = vulns
                .iter()
                .filter_map(|v| v.get("id").and_then(|s| s.as_str()).map(|s| s.to_string()))
                .collect();
            if ids.is_empty() {
                continue;
            }

            let primary_id = &ids[0];
            let advisory_list = ids.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
            let extra = if ids.len() > 4 {
                format!(" (+{} more)", ids.len() - 4)
            } else {
                String::new()
            };

            let files = unique
                .get(&(*eco, name.clone(), ver.clone()))
                .cloned()
                .unwrap_or_default();
            let lockfile = files.first().cloned().unwrap_or_else(|| "lockfile".to_string());

            findings.push(Finding {
                rule_id: "DEP003".to_string(),
                title: "Known Vulnerable Dependency (CVE / GHSA)".to_string(),
                message: format!(
                    "Package `{name}@{ver}` ({eco}) has {} known advisory(s): {advisory_list}{extra}.",
                    ids.len()
                ),
                severity: Severity::High,
                category: Category::Security,
                file: lockfile,
                line: 1,
                column: 1,
                snippet: format!("{eco}: {name}@{ver} -> {advisory_list}"),
                code_context: vec![],
                effort_mins: 15,
                suggestion: format!(
                    "Upgrade `{name}` to a patched version. Advisory: https://osv.dev/vulnerability/{primary_id}"
                ),
            });
        }
    }

    Ok(findings)
}

pub fn collect_lockfile_deps(root: &Path, config: &QuellConfig) -> Vec<DepSpec> {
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
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 || meta.len() > 15 * 1024 * 1024 {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.split('/').any(|seg| SKIP_DIRS.contains(&seg)) {
            continue;
        }
        if config.exclude.iter().any(|ex| !ex.is_empty() && rel.contains(ex)) {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !LOCKFILE_NAMES.contains(&fname) {
            continue;
        }
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };

        match fname {
            "package-lock.json" => parse_package_lock(&content, &rel, &mut out),
            "yarn.lock" => parse_yarn_lock(&content, &rel, &mut out),
            "pnpm-lock.yaml" => parse_pnpm_lock(&content, &rel, &mut out),
            "composer.lock" => parse_composer_lock(&content, &rel, &mut out),
            "requirements.txt" => parse_requirements_txt(&content, &rel, &mut out),
            "poetry.lock" | "uv.lock" => parse_toml_lock(&content, "PyPI", &rel, &mut out),
            "Cargo.lock" => parse_toml_lock(&content, "crates.io", &rel, &mut out),
            "go.mod" => parse_go_mod(&content, &rel, &mut out),
            "pom.xml" => parse_pom_xml(&content, &rel, &mut out),
            _ => {}
        }
    }

    out
}

fn parse_package_lock(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        for (k, v) in pkgs {
            if k.is_empty() {
                continue;
            }
            let Some(ver) = v.get("version").and_then(|s| s.as_str()) else {
                continue;
            };
            let name = k
                .rsplit("node_modules/")
                .next()
                .unwrap_or(k)
                .trim();
            if !name.is_empty() && !ver.is_empty() {
                out.push(DepSpec {
                    ecosystem: "npm",
                    name: name.to_string(),
                    version: ver.to_string(),
                    file: file.to_string(),
                });
            }
        }
        return;
    }
    if let Some(deps) = val.get("dependencies").and_then(|v| v.as_object()) {
        for (name, v) in deps {
            if let Some(ver) = v.get("version").and_then(|s| s.as_str()) {
                out.push(DepSpec {
                    ecosystem: "npm",
                    name: name.clone(),
                    version: ver.to_string(),
                    file: file.to_string(),
                });
            }
        }
    }
}

fn parse_yarn_lock(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let mut cur_name: Option<String> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            let first = trimmed.split(',').next().unwrap_or("").trim().trim_matches('"');
            let first = first.trim_end_matches(':');
            // "@scope/pkg@^1.0.0" or "pkg@^1.0.0"
            if let Some(idx) = first.rfind('@') {
                if idx > 0 {
                    cur_name = Some(first[..idx].to_string());
                }
            }
        } else if let Some(ref name) = cur_name {
            if let Some(rest) = trimmed.strip_prefix("version ") {
                let ver = rest.trim().trim_matches('"').trim_start_matches(':').trim().trim_matches('"');
                if !ver.is_empty() {
                    out.push(DepSpec {
                        ecosystem: "npm",
                        name: name.clone(),
                        version: ver.to_string(),
                        file: file.to_string(),
                    });
                    cur_name = None;
                }
            }
        }
    }
}

fn parse_pnpm_lock(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let re = Regex::new(r#"^\s{2,4}['"]?/?(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([0-9][A-Za-z0-9._+-]*)['"]?:"#).unwrap();
    let mut seen = BTreeSet::new();
    for line in content.lines() {
        if let Some(caps) = re.captures(line) {
            let name = caps[1].to_string();
            let ver = caps[2].split('(').next().unwrap_or(&caps[2]).to_string();
            if seen.insert((name.clone(), ver.clone())) {
                out.push(DepSpec {
                    ecosystem: "npm",
                    name,
                    version: ver,
                    file: file.to_string(),
                });
            }
        }
    }
}

fn parse_composer_lock(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return;
    };
    for key in ["packages", "packages-dev"] {
        if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                let Some(name) = item.get("name").and_then(|s| s.as_str()) else {
                    continue;
                };
                let Some(ver) = item.get("version").and_then(|s| s.as_str()) else {
                    continue;
                };
                out.push(DepSpec {
                    ecosystem: "Packagist",
                    name: name.to_string(),
                    version: ver.trim_start_matches('v').to_string(),
                    file: file.to_string(),
                });
            }
        }
    }
}

fn parse_requirements_txt(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let re = Regex::new(r"^\s*([A-Za-z0-9_.-]+)\s*==\s*([A-Za-z0-9._+-]+)").unwrap();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
            continue;
        }
        if let Some(caps) = re.captures(trimmed) {
            out.push(DepSpec {
                ecosystem: "PyPI",
                name: caps[1].to_string(),
                version: caps[2].to_string(),
                file: file.to_string(),
            });
        }
    }
}

fn parse_toml_lock(content: &str, eco: &'static str, file: &str, out: &mut Vec<DepSpec>) {
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;

    for line in content.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push(DepSpec {
                    ecosystem: eco,
                    name: n,
                    version: v,
                    file: file.to_string(),
                });
            }
            in_pkg = true;
            continue;
        }
        if t.starts_with('[') {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push(DepSpec {
                    ecosystem: eco,
                    name: n,
                    version: v,
                    file: file.to_string(),
                });
            }
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = t.strip_prefix("name = ") {
            name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = t.strip_prefix("version = ") {
            version = Some(rest.trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (name, version) {
        out.push(DepSpec {
            ecosystem: eco,
            name: n,
            version: v,
            file: file.to_string(),
        });
    }
}

fn parse_go_mod(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let re = Regex::new(r"^\s*(?:require\s+)?([a-zA-Z0-9._/-]+\.[a-zA-Z0-9._/-]+)\s+(v[0-9][^\s]+)").unwrap();
    for line in content.lines() {
        let t = line.trim();
        if t.starts_with("//") || t.starts_with("module ") || t.starts_with("go ") {
            continue;
        }
        if let Some(caps) = re.captures(t) {
            out.push(DepSpec {
                ecosystem: "Go",
                name: caps[1].to_string(),
                version: caps[2].to_string(),
                file: file.to_string(),
            });
        }
    }
}

fn parse_pom_xml(content: &str, file: &str, out: &mut Vec<DepSpec>) {
    let dep_re = Regex::new(
        r"(?s)<dependency>\s*.*?<groupId>([^<]+)</groupId>.*?<artifactId>([^<]+)</artifactId>.*?<version>([^<$]+)</version>.*?</dependency>",
    )
    .unwrap();
    for caps in dep_re.captures_iter(content) {
        let group = caps[1].trim();
        let artifact = caps[2].trim();
        let ver = caps[3].trim();
        if !group.is_empty() && !artifact.is_empty() && !ver.is_empty() {
            out.push(DepSpec {
                ecosystem: "Maven",
                name: format!("{group}:{artifact}"),
                version: ver.to_string(),
                file: file.to_string(),
            });
        }
    }
}

fn find_line_for_key(content: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    content
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(&needle))
        .map(|(i, _)| i + 1)
}
