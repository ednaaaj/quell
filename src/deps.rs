use crate::model::{build_code_context, Category, Finding, Severity};
use crate::walker::ScannedFile;

pub fn scan_manifest(file: &ScannedFile) -> Vec<Finding> {
    let lower = file.rel_path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name != "package.json" && name != "composer.json" {
        return Vec::new();
    }

    let Ok(val) = serde_json::from_str::<serde_json::Value>(&file.content) else {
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
                            snippet: format!("\"{hook}\": \"{}\"", cmd.chars().take(100).collect::<String>()),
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

fn find_line_for_key(content: &str, key: &str) -> Option<usize> {
    let needle = format!("\"{key}\"");
    content
        .lines()
        .enumerate()
        .find(|(_, l)| l.contains(&needle))
        .map(|(i, _)| i + 1)
}
