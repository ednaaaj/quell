use crate::config::CustomSecretRule;
use crate::model::{build_code_context, default_effort_mins, Category, Finding, Severity};
use crate::walker::ScannedFile;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;

struct SecretRule {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    keywords: &'static [&'static str],
    regex: Regex,
    min_entropy: f64,
    suggestion: &'static str,
}

struct CustomCompiledRule {
    id: String,
    title: String,
    severity: Severity,
    regex: Regex,
    suggestion: String,
}

pub struct SecretEngine {
    rules: Vec<SecretRule>,
    custom_rules: Vec<CustomCompiledRule>,
    prefilter: AhoCorasick,
    keyword_to_rule: Vec<usize>,
    pan_re: Regex,
}

impl SecretEngine {
    pub fn new(custom: &[CustomSecretRule]) -> Self {
        let specs: Vec<(
            &'static str,
            &'static str,
            Severity,
            &'static [&'static str],
            &'static str,
            f64,
            &'static str,
        )> = vec![
            (
                "SEC001",
                "AWS Access Key ID",
                Severity::Critical,
                &["AKIA", "ASIA"],
                r"\b(A(?:KIA|SIA)[0-9A-Z]{16})\b",
                3.0,
                "Revoke this AWS key in IAM and load credentials via environment variables or IAM roles.",
            ),
            (
                "SEC002",
                "GitHub Token",
                Severity::Critical,
                &["ghp_", "gho_", "ghu_", "ghs_", "github_pat_"],
                r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b",
                3.2,
                "Revoke the token in GitHub Settings -> Developer Settings and inject via CI secrets.",
            ),
            (
                "SEC003",
                "Stripe Secret Key",
                Severity::Critical,
                &["sk_live_", "rk_live_"],
                r"\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b",
                3.2,
                "Rotate the Stripe key in the Stripe Dashboard and store it in a secret manager.",
            ),
            (
                "SEC004",
                "Slack Token",
                Severity::Critical,
                &["xoxb-", "xoxp-", "xoxa-", "xoxr-"],
                r"\b(xox[bpar]-[0-9A-Za-z-]{16,})\b",
                3.0,
                "Revoke the Slack OAuth token in your Slack App settings and move to env vars.",
            ),
            (
                "SEC005",
                "Private Key Material",
                Severity::Critical,
                &["PRIVATE KEY-----"],
                r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)",
                0.0,
                "Remove the private key from the repository, rotate it, and store it outside Git.",
            ),
            (
                "SEC006",
                "Google / Firebase API Key",
                Severity::High,
                &["AIza"],
                r"\b(AIza[0-9A-Za-z_-]{35})\b",
                3.3,
                "Restrict or rotate this Google API key in Google Cloud Console.",
            ),
            (
                "SEC007",
                "AI Provider API Key",
                Severity::Critical,
                &["sk-ant-", "sk-proj-"],
                r"\b(sk-(?:ant|proj)-[A-Za-z0-9_-]{20,})\b",
                3.3,
                "Revoke this API key immediately and inject it via environment variables.",
            ),
            (
                "SEC008",
                "Hardcoded JWT Token",
                Severity::High,
                &["eyJ"],
                r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
                3.5,
                "Do not commit live JWTs. Generate tokens dynamically at runtime or in test setup.",
            ),
            (
                "SEC009",
                "Database URL With Credentials",
                Severity::Critical,
                &["postgres://", "postgresql://", "mongodb://", "mongodb+srv://", "mysql://", "redis://"],
                r#"((?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^:\s/]+:[^@\s]{4,}@[^\s'"`]+)"#,
                2.5,
                "Move database credentials to environment variables (e.g. process.env.DATABASE_URL).",
            ),
            (
                "SEC010",
                "Hardcoded Secret Assignment",
                Severity::High,
                &["password", "passwd", "secret", "api_key", "apikey", "access_token", "auth_token", "private_key", "client_secret"],
                r#"(?i)(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key|client_?secret)\s*[:=]\s*["'`]([A-Za-z0-9_\-/.+=]{12,})["'`]"#,
                3.4,
                "Replace hardcoded credential with an environment variable or secret vault lookup.",
            ),
            (
                "SEC011",
                "GitLab Token",
                Severity::Critical,
                &["glpat-", "glrt-"],
                r"\b(gl(?:pat|rt)-[A-Za-z0-9_-]{20,})\b",
                3.2,
                "Revoke the token in GitLab Access Tokens and store it in CI/CD variables.",
            ),
            (
                "SEC012",
                "npm Access Token",
                Severity::Critical,
                &["npm_"],
                r"\b(npm_[A-Za-z0-9]{30,})\b",
                3.2,
                "Revoke this npm token via `npm token revoke` and inject via CI secrets.",
            ),
            (
                "SEC013",
                "PyPI API Token",
                Severity::Critical,
                &["pypi-"],
                r"\b(pypi-[A-Za-z0-9_-]{32,})\b",
                3.3,
                "Revoke this PyPI token in your PyPI account settings.",
            ),
            (
                "SEC014",
                "SendGrid API Key",
                Severity::Critical,
                &["SG."],
                r"\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,})\b",
                3.5,
                "Revoke this SendGrid API key in SendGrid Settings -> API Keys.",
            ),
            (
                "SEC015",
                "Slack Webhook URL",
                Severity::High,
                &["hooks.slack.com/services/"],
                r"(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,})",
                3.2,
                "Rotate the Slack webhook URL and inject it via environment variables.",
            ),
            (
                "SEC016",
                "Discord Webhook URL",
                Severity::High,
                &["discord.com/api/webhooks/", "discordapp.com/api/webhooks/"],
                r"(https://discord(?:app)?\.com/api/webhooks/[0-9]{16,}/[A-Za-z0-9_-]{40,})",
                3.2,
                "Regenerate the Discord webhook and keep the URL out of source control.",
            ),
            (
                "SEC017",
                "HuggingFace Access Token",
                Severity::Critical,
                &["hf_"],
                r"\b(hf_[A-Za-z0-9]{30,})\b",
                3.2,
                "Revoke this HuggingFace token in your account settings.",
            ),
            (
                "SEC018",
                "SaaS / Platform Secret Token",
                Severity::Critical,
                &["sbp_", "lin_api_", "ghr_"],
                r"\b((?:sbp|ghr)_[A-Za-z0-9]{30,}|lin_api_[A-Za-z0-9]{30,})\b",
                3.2,
                "Revoke this platform token and inject it at runtime via secret management.",
            ),
            (
                "SEC019",
                "Azure Storage Account Key",
                Severity::Critical,
                &["AccountKey="],
                r"AccountKey=([A-Za-z0-9+/=]{40,})",
                3.5,
                "Rotate the Azure Storage key and use Managed Identity instead.",
            ),
            (
                "SEC020",
                "URL Embedded Basic Auth",
                Severity::High,
                &["https://", "http://"],
                r"https?://[^/\s:@]+:([^/\s@]{6,})@[a-zA-Z0-9.-]+",
                2.8,
                "Remove embedded credentials from URLs and pass auth via headers or env vars.",
            ),
            (
                "SEC021",
                "Hardcoded Bearer Token",
                Severity::High,
                &["Bearer "],
                r#"(?i)Bearer\s+([A-Za-z0-9._-]{24,})["'`]"#,
                3.4,
                "Do not hardcode Bearer tokens; fetch or inject them at runtime.",
            ),
            (
                "SEC022",
                "GCP Service Account Private Key ID",
                Severity::High,
                &["private_key_id"],
                r#""private_key_id"\s*:\s*"([a-f0-9]{32,40})""#,
                3.0,
                "Remove GCP service account JSON files from Git and use Workload Identity.",
            ),
            (
                "SEC023",
                "Stripe Webhook Signing Secret",
                Severity::Critical,
                &["whsec_"],
                r"\b(whsec_[A-Za-z0-9]{24,})\b",
                3.2,
                "Rotate the webhook signing secret in Stripe Dashboard and load it from env vars.",
            ),
            (
                "SEC024",
                "Payment Gateway Secret Key (Square / Razorpay / Adyen)",
                Severity::Critical,
                &["sq0csp-", "sq0atp-", "rzp_live_", "AQExhmfx"],
                r"\b((?:sq0csp|sq0atp)-[A-Za-z0-9_-]{24,}|rzp_live_[A-Za-z0-9]{14,}|AQExhmfx[A-Za-z0-9_-]{24,})\b",
                3.2,
                "Rotate this payment gateway credential immediately and store it in a secret vault.",
            ),
            (
                "SEC026",
                "DigitalOcean API Token",
                Severity::Critical,
                &["dop_v1_", "doo_v1_", "dor_v1_"],
                r"\b(do[por]_v1_[0-9a-f]{64})\b",
                3.3,
                "Revoke this DigitalOcean token in Cloud Control Panel -> API.",
            ),
            (
                "SEC027",
                "Shopify Access Token",
                Severity::Critical,
                &["shpat_", "shpca_", "shppa_", "shpss_"],
                r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b",
                3.2,
                "Rotate the Shopify API token in your Shopify Partner / Admin dashboard.",
            ),
            (
                "SEC028",
                "Observability / APM Token (New Relic / Sentry)",
                Severity::Critical,
                &["NRAK-", "sntrys_"],
                r"\b(NRAK-[A-Z0-9]{27}|sntrys_[A-Za-z0-9_=-]{40,})\b",
                3.3,
                "Revoke this monitoring token and load it from CI/runtime secrets.",
            ),
            (
                "SEC029",
                "Secret Manager / Platform Token (Vault / Doppler / Postman / PlanetScale)",
                Severity::Critical,
                &["PMAK-", "hvs.", "dp.st.", "pscale_tkn_"],
                r"\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34}|hvs\.[A-Za-z0-9_-]{24,}|dp\.st\.[A-Za-z0-9_.-]{30,}|pscale_tkn_[A-Za-z0-9_-]{32,})\b",
                3.3,
                "Revoke this platform token immediately and inject it via environment variables.",
            ),
            (
                "SEC030",
                "Telegram Bot Token",
                Severity::High,
                &[":AA"],
                r"\b([0-9]{8,10}:AA[0-9A-Za-z_-]{33})\b",
                3.4,
                "Revoke this bot token with @BotFather and store it in env vars.",
            ),
            (
                "SEC031",
                "Mailgun / Mailchimp API Key",
                Severity::High,
                &["key-", "-us"],
                r"\b(key-[0-9a-f]{32}|[0-9a-f]{32}-us[0-9]{1,2})\b",
                3.3,
                "Rotate this email provider key and move it out of source control.",
            ),
            (
                "SEC032",
                "AWS Secret Access Key Assignment",
                Severity::Critical,
                &["aws_secret_access_key", "awsSecretAccessKey"],
                r#"(?i)(?:aws_secret_access_key|awsSecretAccessKey)\s*[:=]\s*["'`]([A-Za-z0-9/+=]{40})["'`]"#,
                3.5,
                "Revoke the AWS IAM secret key and use IAM roles or AWS Secrets Manager.",
            ),
            (
                "SEC033",
                "Hardcoded Signing / Encryption / JWT Secret",
                Severity::High,
                &["signing_key", "signingKey", "encryption_key", "encryptionKey", "jwt_secret", "jwtSecret", "webhook_secret", "webhookSecret", "session_secret", "sessionSecret"],
                r#"(?i)(?:signing_?key|encryption_?key|jwt_?secret|webhook_?secret|session_?secret)\s*[:=]\s*["'`]([^"'`\s]{12,})["'`]"#,
                3.3,
                "Generate cryptographic secrets outside source control and inject via env/vault.",
            ),
            (
                "SEC034",
                "Client-Exposed Public Env Secret (NEXT_PUBLIC_ / VITE_ / REACT_APP_)",
                Severity::Critical,
                &["NEXT_PUBLIC_", "VITE_", "REACT_APP_"],
                r"\b((?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|PASSWORD|ACCESS_KEY|DB_URL|DATABASE_URL|SERVICE_ROLE)[A-Z0-9_]*)\b",
                0.0,
                "Never prefix server secrets with `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_` — they are bundled into client-side JS.",
            ),
        ];

        let mut rules = Vec::with_capacity(specs.len());
        let mut all_keywords: Vec<&str> = Vec::new();
        let mut keyword_to_rule: Vec<usize> = Vec::new();

        for (idx, (id, title, severity, keywords, pattern, min_entropy, suggestion)) in
            specs.into_iter().enumerate()
        {
            for &kw in keywords {
                all_keywords.push(kw);
                keyword_to_rule.push(idx);
            }
            rules.push(SecretRule {
                id,
                title,
                severity,
                keywords,
                regex: Regex::new(pattern).expect("valid built-in secret regex"),
                min_entropy,
                suggestion,
            });
        }

        let prefilter = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&all_keywords)
            .expect("valid aho-corasick prefilter");

        let pan_re = Regex::new(
            r"\b((?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{2}|6(?:011|5[0-9]{2}))(?:[ -]?[0-9]{4}){2,3}(?:[ -]?[0-9]{1,4})?)\b",
        )
        .expect("valid PAN regex");

        let custom_rules = custom
            .iter()
            .filter_map(|c| {
                let regex = Regex::new(&c.pattern).ok()?;
                let severity = Severity::from_flag(&c.severity).unwrap_or(Severity::High);
                Some(CustomCompiledRule {
                    id: c.id.clone(),
                    title: c.title.clone(),
                    severity,
                    regex,
                    suggestion: c.suggestion.clone(),
                })
            })
            .collect();

        Self {
            rules,
            custom_rules,
            prefilter,
            keyword_to_rule,
            pan_re,
        }
    }

    pub fn scan_file(&self, file: &ScannedFile) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Fast Aho-Corasick pass: collect only candidate rules present in this file
        let mut active_rules = vec![false; self.rules.len()];
        let mut any_match = false;
        for mat in self.prefilter.find_iter(&file.content) {
            let rule_idx = self.keyword_to_rule[mat.pattern().as_usize()];
            active_rules[rule_idx] = true;
            any_match = true;
        }
        if !any_match {
            return findings;
        }

        for (line_idx, line) in file.content.lines().enumerate() {
            // Skip inline suppression comments
            if line.contains("quell-ignore") {
                continue;
            }
            for (rule_idx, &is_active) in active_rules.iter().enumerate() {
                if !is_active {
                    continue;
                }
                let rule = &self.rules[rule_idx];
                // Quick line-level keyword check
                let line_lower = line.to_ascii_lowercase();
                if !rule
                    .keywords
                    .iter()
                    .any(|kw| line_lower.contains(&kw.to_ascii_lowercase()))
                {
                    continue;
                }

                for caps in rule.regex.captures_iter(line) {
                    let full_match = caps.get(0).unwrap();
                    let secret_match = caps.get(1).unwrap_or(full_match);
                    let secret_val = secret_match.as_str();

                    if !is_real_secret(rule, secret_val) {
                        continue;
                    }

                    let masked_line = mask_secret_in_line(line, secret_match.start(), secret_match.end());
                    findings.push(Finding {
                        rule_id: rule.id.to_string(),
                        title: rule.title.to_string(),
                        message: format!("Potential {} detected in source.", rule.title),
                        severity: rule.severity,
                        category: Category::Secret,
                        file: file.rel_path.clone(),
                        line: line_idx + 1,
                        column: secret_match.start() + 1,
                        snippet: truncate_snippet(&masked_line, 140),
                        code_context: build_code_context(&file.content, line_idx + 1, Some(&masked_line)),
                        effort_mins: default_effort_mins(rule.severity, Category::Secret),
                        suggestion: rule.suggestion.to_string(),
                    });
                }
            }
        }

        // SEC025: Hardcoded Credit Card PAN (PCI-DSS) with Luhn checksum verification
        self.scan_pan_numbers(file, &mut findings);

        // User-defined custom_rules from quell.json
        if !self.custom_rules.is_empty() {
            for (line_idx, line) in file.content.lines().enumerate() {
                if line.contains("quell-ignore") {
                    continue;
                }
                for rule in &self.custom_rules {
                    for m in rule.regex.find_iter(line) {
                        let masked_line = mask_secret_in_line(line, m.start(), m.end());
                        findings.push(Finding {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            message: format!("Custom rule `{}` matched in source.", rule.title),
                            severity: rule.severity,
                            category: Category::Secret,
                            file: file.rel_path.clone(),
                            line: line_idx + 1,
                            column: m.start() + 1,
                            snippet: truncate_snippet(&masked_line, 140),
                            code_context: build_code_context(&file.content, line_idx + 1, Some(&masked_line)),
                            effort_mins: default_effort_mins(rule.severity, Category::Secret),
                            suggestion: rule.suggestion.clone(),
                        });
                    }
                }
            }
        }

        findings
    }

    /// Mask every secret/PAN-looking match in `text`. Run on snippets and code context of
    /// *all* findings so a secret on a neighbouring line (or a second secret on the same
    /// line) never reaches the HTML/JSON report in clear text.
    pub fn redact(&self, text: &str) -> String {
        let mut active = vec![false; self.rules.len()];
        for mat in self.prefilter.find_iter(text) {
            active[self.keyword_to_rule[mat.pattern().as_usize()]] = true;
        }
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for (rule, _) in self.rules.iter().zip(&active).filter(|(_, &on)| on) {
            for caps in rule.regex.captures_iter(text) {
                let m = caps.get(1).or_else(|| caps.get(0)).unwrap();
                if is_real_secret(rule, m.as_str()) {
                    ranges.push((m.start(), m.end()));
                }
            }
        }
        for rule in &self.custom_rules {
            ranges.extend(rule.regex.find_iter(text).map(|m| (m.start(), m.end())));
        }
        for m in self.pan_re.find_iter(text) {
            let digits: String = m.as_str().chars().filter(|c| c.is_ascii_digit()).collect();
            if (13..=19).contains(&digits.len()) && passes_luhn(&digits) {
                ranges.push((m.start(), m.end()));
            }
        }
        if ranges.is_empty() {
            return text.to_string();
        }
        ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in ranges {
            match merged.last_mut() {
                Some(last) if s <= last.1 => last.1 = last.1.max(e),
                _ => merged.push((s, e)),
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut pos = 0;
        for (s, e) in merged {
            out.push_str(&text[pos..s]);
            out.push_str(&mask_secret(&text[s..e]));
            pos = e;
        }
        out.push_str(&text[pos..]);
        out
    }

    fn scan_pan_numbers(&self, file: &ScannedFile, findings: &mut Vec<Finding>) {
        // Skip test/story/mock files where sandbox card numbers are expected
        let lower_path = file.rel_path.to_ascii_lowercase();
        if lower_path.contains("__tests__")
            || lower_path.contains("__mocks__")
            || lower_path.contains("/mocks/")
            || lower_path.ends_with(".test.ts")
            || lower_path.ends_with(".test.tsx")
            || lower_path.ends_with(".spec.ts")
            || lower_path.ends_with(".spec.tsx")
            || lower_path.ends_with(".stories.ts")
            || lower_path.ends_with(".stories.tsx")
        {
            return;
        }

        for (line_idx, line) in file.content.lines().enumerate() {
            if line.contains("quell-ignore") {
                continue;
            }
            if !line.bytes().any(|b| matches!(b, b'3' | b'4' | b'5' | b'6')) {
                continue;
            }
            // Require card/payment context or formatted card separators to avoid flagging numeric hotel/order IDs
            let line_lower = line.to_ascii_lowercase();
            let has_card_ctx = line_lower.contains("card")
                || line_lower.contains("pan")
                || line_lower.contains("visa")
                || line_lower.contains("mastercard")
                || line_lower.contains("credit")
                || line_lower.contains("debit");

            for m in self.pan_re.find_iter(line) {
                let raw = m.as_str();
                let has_sep = raw.contains('-') || raw.contains(' ');
                if !has_card_ctx && !has_sep {
                    continue;
                }
                let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
                if !(13..=19).contains(&digits.len()) || !passes_luhn(&digits) {
                    continue;
                }
                // Skip standard Stripe/gateway sandbox test cards
                if matches!(
                    digits.as_str(),
                    "4242424242424242"
                        | "4000000000000002"
                        | "5200828282828210"
                        | "5105105105105100"
                ) {
                    continue;
                }
                let masked_line = mask_secret_in_line(line, m.start(), m.end());
                findings.push(Finding {
                    rule_id: "SEC025".to_string(),
                    title: "Hardcoded Credit Card Number (PAN / PCI-DSS)".to_string(),
                    message: "Luhn-valid credit card number (PAN) found in source code.".to_string(),
                    severity: Severity::Critical,
                    category: Category::DataLeak,
                    file: file.rel_path.clone(),
                    line: line_idx + 1,
                    column: m.start() + 1,
                    snippet: truncate_snippet(&masked_line, 140),
                    code_context: build_code_context(&file.content, line_idx + 1, Some(&masked_line)),
                    effort_mins: 15,
                    suggestion: "Never commit real PANs. Use gateway tokenization and official sandbox test cards.".to_string(),
                });
            }
        }
    }
}

fn passes_luhn(digits: &str) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for ch in digits.chars().rev() {
        let Some(mut d) = ch.to_digit(10) else {
            return false;
        };
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_placeholder(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "example",
        "sample",
        "placeholder",
        "changeme",
        "your_",
        "your-",
        "replace_me",
        "dummy",
        "fake",
        "redacted",
        "xxxxxxx",
        "0000000",
        "1234567",
        "test_key",
        "test-key",
        "process.env",
        "import.meta.env",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Single repeated character like "aaaaaaaaaaaa"
    let first = val.as_bytes().first().copied();
    if let Some(f) = first {
        if val.as_bytes().iter().all(|&b| b == f) {
            return true;
        }
    }
    false
}

fn is_real_secret(rule: &SecretRule, val: &str) -> bool {
    !(rule.id == "SEC010" && val.starts_with('/'))
        && !is_placeholder(val)
        && (rule.min_entropy <= 0.0 || shannon_entropy(val) >= rule.min_entropy)
}

// char-based (not byte-sliced): a match containing multibyte chars must not panic on a non-boundary.
fn mask_secret(secret: &str) -> String {
    let n = secret.chars().count();
    if n <= 8 {
        return "***".to_string();
    }
    let head: String = secret.chars().take(4).collect();
    let tail: String = secret.chars().skip(n - 2).collect();
    format!("{head}***{tail}")
}

fn mask_secret_in_line(line: &str, start: usize, end: usize) -> String {
    format!("{}{}{}", &line[..start], mask_secret(&line[start..end]), &line[end..])
}

fn truncate_snippet(s: &str, max_len: usize) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= max_len {
        trimmed.to_string()
    } else {
        let mut end = max_len;
        while !trimmed.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}
