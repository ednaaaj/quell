use crate::model::{build_code_context, default_effort_mins, Category, Finding, Severity};
use crate::walker::ScannedFile;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Python,
    Go,
    Rust,
    Java,
    Php,
    Dockerfile,
    Terraform,
    Yaml,
    Env,
    Other,
}

struct LineRule {
    id: &'static str,
    title: &'static str,
    message: &'static str,
    severity: Severity,
    category: Category,
    lang: Lang,
    regex: Regex,
    suggestion: &'static str,
}

pub struct LangEngine {
    rules: Vec<LineRule>,
    go_open_re: Regex,
    go_close_re: Regex,
}

impl LangEngine {
    pub fn new() -> Self {
        let specs: Vec<(
            &'static str,
            &'static str,
            &'static str,
            Severity,
            Category,
            Lang,
            &'static str,
            &'static str,
        )> = vec![
            // Python
            (
                "PY001",
                "Python Dynamic Code Execution",
                "Use of `eval()` or `exec()` can execute arbitrary code.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\b(?:eval|exec)\s*\(",
                "Use `ast.literal_eval()` or safe parsing instead of `eval`/`exec`.",
            ),
            (
                "PY002",
                "Unsafe Deserialization (pickle / yaml)",
                "Unsafe `pickle.loads()` or `yaml.load()` without SafeLoader allows RCE.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\b(?:pickle\.loads?|yaml\.load)\s*\(",
                "Use JSON or `yaml.safe_load()` for untrusted data.",
            ),
            (
                "PY003",
                "Shell Injection Risk (shell=True)",
                "`subprocess` with `shell=True` risks OS command injection.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\bsubprocess\.[a-zA-Z_]+\([^\n]*shell\s*=\s*True",
                "Pass command arguments as a list with `shell=False`.",
            ),
            (
                "PY004",
                "Sensitive Data Logged (Python)",
                "Logging or printing potentially sensitive variable.",
                Severity::High,
                Category::DataLeak,
                Lang::Python,
                r"(?i)\b(?:print|logging\.(?:debug|info|warning|error))\s*\([^\n]*[a-z0-9_]*(?:password|passwd|secret|token|api_key|private_key)",
                "Remove or redact sensitive values before logging.",
            ),
            (
                "PY005",
                "Bare Except Clause (Python)",
                "Bare `except:` catches SystemExit and KeyboardInterrupt and hides bugs.",
                Severity::Medium,
                Category::Smell,
                Lang::Python,
                r"^\s*except\s*:\s*$",
                "Catch a specific exception type (e.g. `except ValueError as err:`).",
            ),
            (
                "PY006",
                "TLS Verification Disabled (Python)",
                "`verify=False` disables SSL/TLS certificate verification.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\bverify\s*=\s*False\b",
                "Remove `verify=False` or pass a trusted CA bundle path.",
            ),
            (
                "PY007",
                "Weak Hash Algorithm (Python)",
                "`hashlib.md5` / `hashlib.sha1` are cryptographically broken.",
                Severity::Medium,
                Category::Security,
                Lang::Python,
                r"\bhashlib\.(?:md5|sha1)\s*\(",
                "Use `hashlib.sha256()` (or `argon2`/`bcrypt` for passwords).",
            ),
            (
                "PY101",
                "Mutable Default Argument (Python)",
                "Default `[]` or `{}` in `def` is shared across all calls and causes state leaks.",
                Severity::Medium,
                Category::Smell,
                Lang::Python,
                r"^\s*(?:async\s+)?def\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\([^)]*=\s*(?:\[\s*\]|\{\s*\})",
                "Use `None` as default and initialize inside the function (`if arg is None: arg = []`).",
            ),
            (
                "PY102",
                "Wildcard Import (Python)",
                "`from ... import *` pollutes the module namespace and hides symbol origins.",
                Severity::Low,
                Category::Smell,
                Lang::Python,
                r"^\s*from\s+\S+\s+import\s+\*",
                "Import only the specific names you use.",
            ),
            (
                "PY103",
                "Equality Check Against None/Bool (Python)",
                "Comparing to `None`, `True`, or `False` with `==`/`!=` is non-idiomatic.",
                Severity::Low,
                Category::Smell,
                Lang::Python,
                r"(?:==|!=)\s*(?:None|True|False)\b",
                "Use `is None`, `is not None`, or direct truthiness checks.",
            ),
            // Go
            (
                "GO001",
                "TLS Verification Disabled",
                "`InsecureSkipVerify: true` disables TLS certificate checks.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r"\bInsecureSkipVerify\s*:\s*true\b",
                "Remove `InsecureSkipVerify: true` and configure trusted CA certs.",
            ),
            (
                "GO003",
                "Sensitive Data Logged (Go)",
                "Printing or logging potentially sensitive variable.",
                Severity::High,
                Category::DataLeak,
                Lang::Go,
                r"(?i)\b(?:fmt\.Print|log\.Print)[a-z]*\s*\([^\n]*[a-z0-9_]*(?:password|secret|token|apiKey|privateKey)",
                "Redact secrets before logging.",
            ),
            (
                "GO004",
                "Weak Hash Algorithm (Go)",
                "`crypto/md5` and `crypto/sha1` are cryptographically weak.",
                Severity::Medium,
                Category::Security,
                Lang::Go,
                r#""crypto/(?:md5|sha1)""#,
                "Use `crypto/sha256` or `crypto/sha512` instead.",
            ),
            (
                "GO101",
                "Explicit panic() in Production Go Code",
                "`panic()` crashes the goroutine/process instead of returning an error.",
                Severity::Medium,
                Category::Smell,
                Lang::Go,
                r"\bpanic\s*\(",
                "Return an explicit `error` value instead of calling `panic()`.",
            ),
            (
                "GO102",
                "Empty Error Check Block (Go)",
                "Empty `if err != nil {}` silently swallows errors.",
                Severity::Medium,
                Category::Smell,
                Lang::Go,
                r"\bif\s+err\s*!=\s*nil\s*\{\s*\}",
                "Handle, log, or return `err` explicitly.",
            ),
            (
                "GO103",
                "Dot Import (Go)",
                "Dot imports pollute package scope and make symbol origins unclear.",
                Severity::Low,
                Category::Smell,
                Lang::Go,
                r#"^\s*(?:import\s+)?\.\s+"[^"]+""#,
                "Use a standard package import without `.`.",
            ),
            // Rust
            (
                "RS001",
                "Unsafe Block Audit",
                "`unsafe` block bypasses Rust memory safety guarantees.",
                Severity::Low,
                Category::Security,
                Lang::Rust,
                r"\bunsafe\s*\{",
                "Document safety invariants with a `// SAFETY:` comment or use safe abstractions.",
            ),
            (
                "RS002",
                "Sensitive Data Logged (Rust)",
                "`println!` or `dbg!` printing potentially sensitive variable.",
                Severity::High,
                Category::DataLeak,
                Lang::Rust,
                r"(?i)\b(?:println!|eprintln!|dbg!)\s*\([^\n]*[a-z0-9_]*(?:password|secret|token|api_key|private_key)",
                "Avoid printing credentials; implement custom `Debug` redaction.",
            ),
            (
                "RS101",
                "Unchecked .unwrap() Call (Rust)",
                "`.unwrap()` panics on `None`/`Err` at runtime.",
                Severity::Low,
                Category::Smell,
                Lang::Rust,
                r"\.unwrap\s*\(\s*\)",
                "Propagate errors with `?`, use `.unwrap_or*`, or document invariants with `.expect(\"...\")`.",
            ),
            (
                "RS102",
                "Unfinished todo!() / unimplemented!() Macro",
                "`todo!()` / `unimplemented!()` panics immediately when reached.",
                Severity::Medium,
                Category::Smell,
                Lang::Rust,
                r"\b(?:todo|unimplemented)!\s*\(",
                "Implement the missing branch before shipping.",
            ),
            (
                "RS103",
                "Blanket Warning Suppression (Rust)",
                "`#[allow(warnings)]` hides real compiler bugs and lints.",
                Severity::Low,
                Category::Smell,
                Lang::Rust,
                r"#!?\[allow\s*\(\s*warnings\s*\)\]",
                "Allow only the specific lint needed instead of silencing all warnings.",
            ),
            // Java / Kotlin
            (
                "JV001",
                "Stack Trace Printed to Stderr",
                "`printStackTrace()` leaks internal stack details and bypasses structured logging.",
                Severity::Medium,
                Category::DataLeak,
                Lang::Java,
                r"\.printStackTrace\s*\(\s*\)",
                "Log errors through your structured logger (SLF4J) without exposing stacks to clients.",
            ),
            (
                "JV002",
                "Sensitive Data Logged (Java)",
                "Logging potentially sensitive identifier.",
                Severity::High,
                Category::DataLeak,
                Lang::Java,
                r"(?i)\b(?:System\.out\.print|logger\.[a-z]+)\w*\s*\([^\n]*[a-z0-9_]*(?:password|secret|token|apiKey)",
                "Mask or omit sensitive fields in log output.",
            ),
            (
                "JV003",
                "Weak Hash Algorithm (Java)",
                "`MessageDigest.getInstance(\"MD5\"|\"SHA-1\")` is cryptographically weak.",
                Severity::Medium,
                Category::Security,
                Lang::Java,
                r#"MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1)""#,
                "Use `SHA-256` or `SHA-512` (or BCrypt/Argon2 for passwords).",
            ),
            (
                "JV004",
                "SQL String Concatenation (Java)",
                "Concatenating strings in `executeQuery`/`executeUpdate` risks SQL injection.",
                Severity::High,
                Category::Security,
                Lang::Java,
                r"\bexecute(?:Query|Update)\s*\([^)]*\+",
                "Use `PreparedStatement` with `?` placeholders.",
            ),
            (
                "JV101",
                "Empty Catch Block (Java)",
                "Empty `catch` block silently swallows exceptions.",
                Severity::Medium,
                Category::Smell,
                Lang::Java,
                r"\bcatch\s*\([^)]+\)\s*\{\s*\}",
                "Log or rethrow the exception instead of ignoring it.",
            ),
            (
                "JV102",
                "Catching Broad Throwable (Java)",
                "Catching `Throwable` catches JVM `Error`s (e.g. OutOfMemoryError).",
                Severity::Medium,
                Category::Smell,
                Lang::Java,
                r"\bcatch\s*\(\s*Throwable\b",
                "Catch a specific `Exception` subclass instead of `Throwable`.",
            ),
            (
                "JV103",
                "Wildcard Import (Java)",
                "Wildcard imports (`.*`) obscure dependencies and can cause class collisions.",
                Severity::Low,
                Category::Smell,
                Lang::Java,
                r"^\s*import\s+[a-zA-Z0-9_.]+\.\*\s*;",
                "Import explicit classes instead of using `.*`.",
            ),
            // PHP
            (
                "PHP001",
                "Dangerous Code/Command Execution (PHP)",
                "`eval`, `exec`, `shell_exec`, or `system` risks RCE/command injection.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r"\b(?:eval|shell_exec|system|passthru)\s*\(",
                "Avoid shell/eval execution or strictly escape arguments with `escapeshellarg`.",
            ),
            (
                "PHP002",
                "Unsafe PHP unserialize()",
                "`unserialize()` on request input allows PHP object injection.",
                Severity::Critical,
                Category::Security,
                Lang::Php,
                r"\bunserialize\s*\(\s*\$_(?:GET|POST|COOKIE|REQUEST)",
                "Use `json_decode()` instead of `unserialize()`.",
            ),
            (
                "PHP003",
                "Debug Output Leak (PHP)",
                "`var_dump()` or `print_r()` in production code can expose internal state.",
                Severity::Medium,
                Category::DataLeak,
                Lang::Php,
                r"\b(?:var_dump|print_r)\s*\(",
                "Remove debug dump calls or use a structured logger.",
            ),
            (
                "PHP101",
                "Error Suppression Operator `@` (PHP)",
                "Prefixing calls with `@` silences errors and makes failures invisible.",
                Severity::Medium,
                Category::Smell,
                Lang::Php,
                r"@(?:file_get_contents|fopen|unlink|mkdir|mysqli_|curl_|include|require)\b",
                "Remove `@` and handle errors explicitly with checks or exceptions.",
            ),
            (
                "PHP102",
                "Loose Equality Operator (PHP)",
                "`==` / `!=` triggers PHP type juggling bugs (`'0e123' == '0'`).",
                Severity::Medium,
                Category::Smell,
                Lang::Php,
                r"(?:[^=!<>]==[^=]|[^!]!=[^=])",
                "Use strict comparison (`===` / `!==`).",
            ),
            (
                "PHP103",
                "Global State Coupling (PHP)",
                "`global $...` creates hidden dependencies and hard-to-test code.",
                Severity::Low,
                Category::Smell,
                Lang::Php,
                r"^\s*global\s+\$",
                "Pass dependencies explicitly via function parameters or constructor injection.",
            ),
            // Dockerfile
            (
                "DK001",
                "Secret Hardcoded in Dockerfile ENV/ARG",
                "Embedding secrets in `ENV` or `ARG` persists them in image layers.",
                Severity::Critical,
                Category::Secret,
                Lang::Dockerfile,
                r"(?i)^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[=\s]+\S+",
                "Use Docker BuildKit secrets (`--mount=type=secret`) or runtime env vars.",
            ),
            (
                "DK002",
                "Unverified Pipe-to-Shell in Dockerfile",
                "Piping remote scripts directly into `sh`/`bash` risks supply-chain compromise.",
                Severity::High,
                Category::Security,
                Lang::Dockerfile,
                r"\b(?:curl|wget)\b[^|\n]+\|\s*(?:ba)?sh\b",
                "Download the script, verify its SHA-256 checksum, then execute it.",
            ),
            (
                "DK003",
                "Container Explicitly Runs as Root",
                "`USER root` grants root privileges inside the container.",
                Severity::Medium,
                Category::Security,
                Lang::Dockerfile,
                r"(?i)^\s*USER\s+root\s*$",
                "Switch to a non-root user (e.g. `USER node` or `USER 10001`).",
            ),
            (
                "DK101",
                "Unpinned :latest Base Image (Dockerfile)",
                "Using `:latest` makes container builds non-reproducible and risky.",
                Severity::Medium,
                Category::Smell,
                Lang::Dockerfile,
                r"(?i)^\s*FROM\s+\S+:latest(?:\s|$)",
                "Pin a specific version tag or SHA-256 digest (e.g. `node:22.12-alpine`).",
            ),
            (
                "DK102",
                "Dockerfile ADD Instead of COPY",
                "`ADD` auto-extracts archives and can fetch URLs unexpectedly.",
                Severity::Low,
                Category::Smell,
                Lang::Dockerfile,
                r"(?i)^\s*ADD\s+",
                "Use `COPY` for local files unless tar auto-extraction is explicitly required.",
            ),
            // Terraform
            (
                "TF001",
                "Public Open CIDR (0.0.0.0/0)",
                "`0.0.0.0/0` exposes network resources to the entire internet.",
                Severity::High,
                Category::Security,
                Lang::Terraform,
                r#"0\.0\.0\.0/0"#,
                "Restrict `cidr_blocks` to trusted VPN, VPC, or office IP ranges.",
            ),
            (
                "TF002",
                "Encryption Explicitly Disabled",
                "Disabling encryption at rest risks data exposure.",
                Severity::High,
                Category::DataLeak,
                Lang::Terraform,
                r"\b(?:storage_)?encrypted\s*=\s*false\b",
                "Set `encrypted = true` / `storage_encrypted = true`.",
            ),
            (
                "TF101",
                "Destructive force_destroy Enabled (Terraform)",
                "`force_destroy = true` can permanently wipe buckets or state on destroy.",
                Severity::Medium,
                Category::Smell,
                Lang::Terraform,
                r"\bforce_destroy\s*=\s*true\b",
                "Set `force_destroy = false` in production or guard with `prevent_destroy = true`.",
            ),
            // YAML (K8s / Docker Compose)
            (
                "CFG002",
                "Privileged Container Escalation",
                "`privileged: true` or `allowPrivilegeEscalation: true` weakens container isolation.",
                Severity::High,
                Category::Security,
                Lang::Yaml,
                r"\b(?:privileged|allowPrivilegeEscalation)\s*:\s*true\b",
                "Set `privileged: false` and `allowPrivilegeEscalation: false`.",
            ),
            (
                "CFG003",
                "Host Namespace Shared (K8s / Compose)",
                "`hostNetwork: true` or `hostPID: true` exposes host processes/network to containers.",
                Severity::High,
                Category::Security,
                Lang::Yaml,
                r"\b(?:hostNetwork|hostPID)\s*:\s*true\b",
                "Remove `hostNetwork: true` / `hostPID: true` unless strictly required.",
            ),
            // .env committed with live-looking secret values
            (
                "CFG001",
                "Secret Value in Committed .env File",
                "`.env` file contains a non-empty secret assignment.",
                Severity::High,
                Category::Secret,
                Lang::Env,
                r"(?i)^\s*[A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*[^\s#]{6,}",
                "Keep `.env` out of Git (`.gitignore`) and commit `.env.example` with empty values.",
            ),
        ];

        let rules = specs
            .into_iter()
            .map(
                |(id, title, message, severity, category, lang, pattern, suggestion)| LineRule {
                    id,
                    title,
                    message,
                    severity,
                    category,
                    lang,
                    regex: Regex::new(pattern).expect("valid lang regex"),
                    suggestion,
                },
            )
            .collect();

        Self {
            rules,
            go_open_re: Regex::new(r"\b(?:os\.Open|sql\.Open|http\.Get)\s*\(").unwrap(),
            go_close_re: Regex::new(r"\bdefer\s+[^\n]*\.Close\s*\(").unwrap(),
        }
    }

    pub fn scan_file(&self, file: &ScannedFile) -> Vec<Finding> {
        let lang = detect_lang(&file.rel_path);
        if lang == Lang::Other {
            return Vec::new();
        }

        let mut findings = Vec::new();

        for (idx, line) in file.content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.contains("quell-ignore") {
                continue;
            }
            if is_comment_line(lang, trimmed) {
                continue;
            }

            for rule in &self.rules {
                if rule.lang != lang {
                    continue;
                }
                if let Some(m) = rule.regex.find(line) {
                    // For .env files, skip .env.example / .env.template and obvious placeholders
                    if lang == Lang::Env {
                        let lower_path = file.rel_path.to_ascii_lowercase();
                        if lower_path.contains("example") || lower_path.contains("sample") || lower_path.contains("template") {
                            continue;
                        }
                        let lower_line = line.to_ascii_lowercase();
                        if lower_line.contains("changeme") || lower_line.contains("your_") || lower_line.contains("example") {
                            continue;
                        }
                    }
                    // For PY002, ignore yaml.load(..., Loader=SafeLoader)
                    if rule.id == "PY002" && line.contains("SafeLoader") {
                        continue;
                    }

                    let snippet = if rule.category == Category::Secret {
                        mask_assignment(trimmed)
                    } else {
                        trimmed.chars().take(140).collect()
                    };

                    let masked_opt = if rule.category == Category::Secret {
                        Some(snippet.as_str())
                    } else {
                        None
                    };
                    findings.push(Finding {
                        rule_id: rule.id.to_string(),
                        title: rule.title.to_string(),
                        message: rule.message.to_string(),
                        severity: rule.severity,
                        category: rule.category,
                        file: file.rel_path.clone(),
                        line: idx + 1,
                        column: m.start() + 1,
                        snippet: snippet.clone(),
                        code_context: build_code_context(&file.content, idx + 1, masked_opt),
                        effort_mins: default_effort_mins(rule.severity, rule.category),
                        suggestion: rule.suggestion.to_string(),
                    });
                }
            }
        }

        // Go resource leak check: os.Open / sql.Open / http.Get without defer *.Close()
        if lang == Lang::Go && !self.go_close_re.is_match(&file.content) {
            for (idx, line) in file.content.lines().enumerate() {
                if line.contains("quell-ignore") || line.trim().starts_with("//") {
                    continue;
                }
                if let Some(m) = self.go_open_re.find(line) {
                    findings.push(Finding {
                        rule_id: "GO002".to_string(),
                        title: "Potential Unclosed Resource (Go)".to_string(),
                        message: "Resource opened (`os.Open`/`sql.Open`/`http.Get`) without `defer *.Close()` in this file.".to_string(),
                        severity: Severity::Medium,
                        category: Category::ResourceLeak,
                        file: file.rel_path.clone(),
                        line: idx + 1,
                        column: m.start() + 1,
                        snippet: line.trim().chars().take(140).collect(),
                        code_context: build_code_context(&file.content, idx + 1, None),
                        effort_mins: 15,
                        suggestion: "Add `defer resource.Close()` immediately after checking the error.".to_string(),
                    });
                }
            }
        }

        findings
    }
}

fn detect_lang(rel_path: &str) -> Lang {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    if file_name == "dockerfile" || file_name.starts_with("dockerfile.") || file_name.ends_with(".dockerfile") {
        return Lang::Dockerfile;
    }
    if file_name == ".env" || file_name.starts_with(".env.") {
        return Lang::Env;
    }
    if lower.ends_with(".py") {
        Lang::Python
    } else if lower.ends_with(".go") {
        Lang::Go
    } else if lower.ends_with(".rs") {
        Lang::Rust
    } else if lower.ends_with(".java") || lower.ends_with(".kt") {
        Lang::Java
    } else if lower.ends_with(".php") {
        Lang::Php
    } else if lower.ends_with(".tf") || lower.ends_with(".tfvars") {
        Lang::Terraform
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        Lang::Yaml
    } else {
        Lang::Other
    }
}

fn is_comment_line(lang: Lang, trimmed: &str) -> bool {
    match lang {
        Lang::Python | Lang::Dockerfile | Lang::Yaml | Lang::Env | Lang::Terraform => {
            trimmed.starts_with('#')
        }
        Lang::Go | Lang::Rust | Lang::Java | Lang::Php => {
            trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*')
        }
        Lang::Other => false,
    }
}

fn mask_assignment(line: &str) -> String {
    if let Some(pos) = line.find('=') {
        format!("{}=***", &line[..pos])
    } else {
        let mut parts = line.split_whitespace();
        let a = parts.next().unwrap_or("");
        let b = parts.next().unwrap_or("");
        format!("{a} {b} ***")
    }
}
