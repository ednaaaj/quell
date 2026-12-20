use crate::config::QuellConfig;
use crate::model::{build_code_context, default_effort_mins, Category, FileMetrics, Finding, Severity};
use crate::walker::ScannedFile;
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{walk, Visit};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use oxc_syntax::scope::ScopeFlags;

const SENSITIVE_SUBSTRINGS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "authorization",
    "creditcard",
    "credit_card",
    "cardnumber",
    "card_number",
    "clientsecret",
    "client_secret",
    "webhooksecret",
    "webhook_secret",
];

const SENSITIVE_EXACT: &[&str] = &["cvv", "cvc", "pan", "ssn"];

const TIMING_SAFE_NAMES: &[&str] = &[
    "hmac",
    "digest",
    "webhooksecret",
    "webhook_secret",
    "webhook_signature",
    "webhooksignature",
    "expectedsignature",
    "expected_signature",
    "apikey",
    "api_key",
];

const SQL_PREFIXES: &[&str] = &["select ", "insert ", "update ", "delete ", "drop "];

pub fn is_js_ts_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
}

pub fn analyze_js_ts(file: &ScannedFile, config: &QuellConfig) -> (Vec<Finding>, FileMetrics) {
    let line_starts = compute_line_starts(&file.content);
    let total_lines = line_starts.len();
    let code_lines = file
        .content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("//")
        })
        .count();

    let source_type = SourceType::from_path(&file.abs_path).unwrap_or_default();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &file.content, source_type).parse();

    let mut analyzer = JsAnalyzer {
        file,
        config,
        line_starts: &line_starts,
        findings: Vec::new(),
        function_count: 0,
        max_complexity: 0,
        fn_stack: Vec::new(),
        nesting: 0,
        add_listener_offsets: Vec::new(),
        has_remove_listener: false,
        set_interval_offsets: Vec::new(),
        has_clear_interval: false,
    };

    analyzer.visit_program(&parsed.program);
    analyzer.finalize_resource_leaks();
    analyzer.check_file_level_smells(code_lines);

    let metrics = FileMetrics {
        path: file.rel_path.clone(),
        lines: total_lines,
        code_lines,
        functions: analyzer.function_count,
        max_complexity: analyzer.max_complexity,
        issues: analyzer.findings.len(),
        coverage_percent: None,
    };

    (analyzer.findings, metrics)
}

struct FnFrame {
    name: String,
    start_line: usize,
    end_line: usize,
    complexity: usize,
    max_nesting: usize,
    base_nesting: usize,
    tainted_vars: std::collections::HashMap<String, String>,
}

struct JsAnalyzer<'a> {
    file: &'a ScannedFile,
    config: &'a QuellConfig,
    line_starts: &'a [usize],
    findings: Vec<Finding>,
    function_count: usize,
    max_complexity: usize,
    fn_stack: Vec<FnFrame>,
    nesting: usize,
    add_listener_offsets: Vec<u32>,
    has_remove_listener: bool,
    set_interval_offsets: Vec<u32>,
    has_clear_interval: bool,
}

impl<'a> JsAnalyzer<'a> {
    fn offset_to_line_col(&self, offset: u32) -> (usize, usize) {
        let off = offset as usize;
        let idx = match self.line_starts.binary_search(&off) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line = idx + 1;
        let col = off.saturating_sub(self.line_starts[idx]) + 1;
        (line, col)
    }

    fn line_slice(&self, line: usize) -> &str {
        let idx = line.saturating_sub(1);
        let Some(&start) = self.line_starts.get(idx) else {
            return "";
        };
        let end = self
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(self.file.content.len());
        self.file.content[start..end].trim_end_matches(&['\r', '\n'][..])
    }

    fn line_text(&self, line: usize) -> String {
        self.line_slice(line).trim().chars().take(140).collect()
    }

    fn is_ignored(&self, line: usize) -> bool {
        self.line_slice(line).contains("quell-ignore")
    }

    fn push_finding(
        &mut self,
        rule_id: &str,
        title: &str,
        message: String,
        severity: Severity,
        category: Category,
        offset: u32,
        suggestion: &str,
    ) {
        let (line, col) = self.offset_to_line_col(offset);
        if self.is_ignored(line) {
            return;
        }
        self.findings.push(Finding {
            rule_id: rule_id.to_string(),
            title: title.to_string(),
            message,
            severity,
            category,
            file: self.file.rel_path.clone(),
            line,
            column: col,
            snippet: self.line_text(line),
            code_context: build_code_context(&self.file.content, line, None),
            effort_mins: default_effort_mins(severity, category),
            suggestion: suggestion.to_string(),
        });
    }

    fn inc_complexity(&mut self) {
        if let Some(frame) = self.fn_stack.last_mut() {
            frame.complexity += 1;
        }
    }

    fn enter_nesting(&mut self) {
        self.nesting += 1;
        if let Some(frame) = self.fn_stack.last_mut() {
            let rel = self.nesting.saturating_sub(frame.base_nesting);
            if rel > frame.max_nesting {
                frame.max_nesting = rel;
            }
        }
    }

    fn exit_nesting(&mut self) {
        self.nesting = self.nesting.saturating_sub(1);
    }

    fn enter_function(&mut self, name: String, start: u32, end: u32) {
        self.function_count += 1;
        let (start_line, _) = self.offset_to_line_col(start);
        let (end_line, _) = self.offset_to_line_col(end);
        self.fn_stack.push(FnFrame {
            name,
            start_line,
            end_line,
            complexity: 1,
            max_nesting: 0,
            base_nesting: self.nesting,
            tainted_vars: std::collections::HashMap::new(),
        });
    }

    fn mark_tainted(&mut self, var: &str, source: String) {
        if let Some(frame) = self.fn_stack.last_mut() {
            frame.tainted_vars.insert(var.to_string(), source);
        }
    }

    fn clear_taint(&mut self, var: &str) {
        if let Some(frame) = self.fn_stack.last_mut() {
            frame.tainted_vars.remove(var);
        }
    }

    fn expr_taint_source(&self, expr: &Expression<'_>) -> Option<(String, String)> {
        if expr_is_sanitized(expr) {
            return None;
        }
        if expr_reads_req_input(expr) {
            return Some(("request input".to_string(), "req.query/params/body".to_string()));
        }
        // Check direct browser untrusted sources (location.search / location.hash)
        if let Expression::StaticMemberExpression(mem) = expr {
            if matches!(mem.property.name.as_str(), "search" | "hash") {
                if let Expression::Identifier(id) = &mem.object {
                    if id.name.as_str() == "location" {
                        return Some(("location".to_string(), format!("location.{}", mem.property.name.as_str())));
                    }
                }
            }
        }
        // Check propagated tainted variables in current (or enclosing) function frames
        let mut found_ident = None;
        collect_first_tainted_ident(expr, &self.fn_stack, &mut found_ident);
        found_ident
    }

    fn check_unreachable(&mut self, stmts: &[Statement<'_>]) {
        let mut terminated = false;
        for stmt in stmts {
            if terminated {
                if !matches!(stmt, Statement::FunctionDeclaration(_)) {
                    self.push_finding(
                        "JS115",
                        "Unreachable Code",
                        "Statement after `return`/`throw`/`break`/`continue` will never execute."
                            .to_string(),
                        Severity::Medium,
                        Category::Smell,
                        stmt.span().start,
                        "Remove the dead code or fix the control flow.",
                    );
                    break;
                }
            }
            if matches!(
                stmt,
                Statement::ReturnStatement(_)
                    | Statement::ThrowStatement(_)
                    | Statement::BreakStatement(_)
                    | Statement::ContinueStatement(_)
            ) {
                terminated = true;
            }
        }
    }

    fn check_file_level_smells(&mut self, code_lines: usize) {
        if code_lines > 500 {
            self.push_finding(
                "JS112",
                "Oversized File",
                format!("File has {code_lines} lines of code (max recommended: 500)."),
                Severity::Low,
                Category::Smell,
                0,
                "Split large modules into smaller, focused files by responsibility.",
            );
        }
        // JS114: @ts-ignore / @ts-nocheck suppression comments
        for (idx, line) in self.file.content.lines().enumerate() {
            if line.contains("quell-ignore") {
                continue;
            }
            if line.contains("@ts-ignore") || line.contains("@ts-nocheck") {
                let offset = self.line_starts.get(idx).copied().unwrap_or(0) as u32;
                self.push_finding(
                    "JS114",
                    "TypeScript Suppression (@ts-ignore / @ts-nocheck)",
                    "Suppressing TypeScript errors hides type bugs and breaks refactoring safety."
                        .to_string(),
                    Severity::Low,
                    Category::Smell,
                    offset,
                    "Fix the underlying type error or use `@ts-expect-error` with a short explanation.",
                );
            }
        }
    }

    fn finalize_resource_leaks(&mut self) {
        if !self.has_remove_listener {
            let offsets: Vec<u32> = self.add_listener_offsets.drain(..).collect();
            for offset in offsets {
                self.push_finding(
                    "JS006",
                    "Potential Event Listener Leak",
                    "`addEventListener()` called without a matching `removeEventListener()` in this file."
                        .to_string(),
                    Severity::Medium,
                    Category::ResourceLeak,
                    offset,
                    "Clean up listeners with `removeEventListener()` or pass `{ once: true }` / an `AbortController` signal.",
                );
            }
        }
        if !self.has_clear_interval {
            let offsets: Vec<u32> = self.set_interval_offsets.drain(..).collect();
            for offset in offsets {
                self.push_finding(
                    "JS006",
                    "Potential Timer Leak (setInterval)",
                    "`setInterval()` called without a matching `clearInterval()` in this file."
                        .to_string(),
                    Severity::Medium,
                    Category::ResourceLeak,
                    offset,
                    "Store the timer ID and call `clearInterval()` on unmount or shutdown.",
                );
            }
        }
    }

    fn exit_function(&mut self, start_offset: u32) {
        let Some(frame) = self.fn_stack.pop() else {
            return;
        };
        if frame.complexity > self.max_complexity {
            self.max_complexity = frame.complexity;
        }
        let fn_lines = frame.end_line.saturating_sub(frame.start_line) + 1;

        if frame.complexity > self.config.max_complexity {
            self.push_finding(
                "JS101",
                "High Cyclomatic Complexity",
                format!(
                    "Function `{}` has cyclomatic complexity {} (max {}).",
                    frame.name, frame.complexity, self.config.max_complexity
                ),
                Severity::Medium,
                Category::Complexity,
                start_offset,
                "Split complex branching into smaller, single-purpose helper functions.",
            );
        }

        if fn_lines > self.config.max_function_lines {
            self.push_finding(
                "JS102",
                "Oversized Function",
                format!(
                    "Function `{}` is {} lines long (max {}).",
                    frame.name, fn_lines, self.config.max_function_lines
                ),
                Severity::Low,
                Category::Complexity,
                start_offset,
                "Extract cohesive sub-tasks into smaller functions for readability.",
            );
        }

        if frame.max_nesting > self.config.max_nesting {
            self.push_finding(
                "JS103",
                "Deep Control-Flow Nesting",
                format!(
                    "Function `{}` reaches nesting depth {} (max {}).",
                    frame.name, frame.max_nesting, self.config.max_nesting
                ),
                Severity::Medium,
                Category::Complexity,
                start_offset,
                "Use early returns / guard clauses to flatten nested control flow.",
            );
        }
    }
}

impl<'a> Visit<'a> for JsAnalyzer<'_> {
    fn visit_function(&mut self, it: &Function<'a>, flags: ScopeFlags) {
        let name = it
            .id
            .as_ref()
            .map(|id| id.name.as_str().to_string())
            .unwrap_or_else(|| "<anonymous>".to_string());
        if it.params.items.len() > 6 {
            self.push_finding(
                "JS106",
                "Too Many Parameters",
                format!(
                    "Function `{name}` takes {} parameters (max 6).",
                    it.params.items.len()
                ),
                Severity::Low,
                Category::Smell,
                it.span.start,
                "Group related parameters into an options object.",
            );
        }
        self.enter_function(name, it.span.start, it.span.end);
        walk::walk_function(self, it, flags);
        self.exit_function(it.span.start);
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        if it.params.items.len() > 6 {
            self.push_finding(
                "JS106",
                "Too Many Parameters",
                format!("Arrow function takes {} parameters (max 6).", it.params.items.len()),
                Severity::Low,
                Category::Smell,
                it.span.start,
                "Group related parameters into an options object.",
            );
        }
        self.enter_function("<arrow>".to_string(), it.span.start, it.span.end);
        walk::walk_arrow_function_expression(self, it);
        self.exit_function(it.span.start);
    }

    fn visit_variable_declaration(&mut self, it: &VariableDeclaration<'a>) {
        if it.kind == VariableDeclarationKind::Var {
            self.push_finding(
                "JS107",
                "Legacy `var` Declaration",
                "`var` is function-scoped and prone to hoisting bugs.".to_string(),
                Severity::Low,
                Category::Smell,
                it.span.start,
                "Use `const` (preferred) or `let` instead of `var`.",
            );
        }
        walk::walk_variable_declaration(self, it);
    }

    fn visit_binary_expression(&mut self, it: &BinaryExpression<'a>) {
        if matches!(
            it.operator,
            BinaryOperator::Equality
                | BinaryOperator::Inequality
                | BinaryOperator::StrictEquality
                | BinaryOperator::StrictInequality
        ) {
            // JS113: Self-comparison (x === x / x !== x)
            if let (Expression::Identifier(l), Expression::Identifier(r)) = (&it.left, &it.right) {
                if l.name.as_str() == r.name.as_str() {
                    self.push_finding(
                        "JS113",
                        "Identical Self-Comparison",
                        format!("Comparing `{}` with itself is always constant or a typo.", l.name.as_str()),
                        Severity::Medium,
                        Category::Smell,
                        it.span.start,
                        "Check for a typo or use `Number.isNaN(x)` if testing for NaN.",
                    );
                }
            }
            // JS016: Non-timing-safe secret/webhook signature comparison (PCI-DSS / OWASP)
            let is_timing_sensitive = |e: &Expression<'_>| {
                find_expr_ident_name(e)
                    .map(|n| {
                        let lower = n.to_ascii_lowercase();
                        TIMING_SAFE_NAMES.iter().any(|t| lower.contains(t))
                    })
                    .unwrap_or(false)
            };
            let is_nullish = |e: &Expression<'_>| {
                matches!(e, Expression::NullLiteral(_))
                    || matches!(e, Expression::Identifier(id) if id.name.as_str() == "undefined")
            };
            if (is_timing_sensitive(&it.left) || is_timing_sensitive(&it.right))
                && !is_nullish(&it.left)
                && !is_nullish(&it.right)
            {
                self.push_finding(
                    "JS016",
                    "Non-Timing-Safe Signature Comparison",
                    "Comparing webhook signatures or HMAC digests with `==`/`===` leaks timing side-channels."
                        .to_string(),
                    Severity::High,
                    Category::Security,
                    it.span.start,
                    "Use `crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))` for constant-time comparison.",
                );
            } else if matches!(
                it.operator,
                BinaryOperator::Equality | BinaryOperator::Inequality
            ) && !is_nullish(&it.left)
                && !is_nullish(&it.right)
            {
                self.push_finding(
                    "JS108",
                    "Loose Equality Operator",
                    "Use strict equality (`===` / `!==`) instead of `==` / `!=`.".to_string(),
                    Severity::Medium,
                    Category::Smell,
                    it.span.start,
                    "Replace `==`/`!=` with `===`/`!==` to avoid implicit type coercion bugs.",
                );
            }
        }
        walk::walk_binary_expression(self, it);
    }

    fn visit_ts_any_keyword(&mut self, it: &TSAnyKeyword) {
        self.push_finding(
            "JS109",
            "Unsafe TypeScript `any`",
            "Using `any` disables TypeScript type safety.".to_string(),
            Severity::Low,
            Category::Smell,
            it.span.start,
            "Use `unknown`, generics, or a concrete interface instead of `any`.",
        );
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        if let PropertyKey::StaticIdentifier(key) = &it.key {
            let key_name = key.name.as_str();
            if let Expression::BooleanLiteral(b) = &it.value {
                if !b.value {
                    if key_name == "rejectUnauthorized" {
                        self.push_finding(
                            "JS010",
                            "TLS Verification Disabled (rejectUnauthorized: false)",
                            "`rejectUnauthorized: false` allows MITM attacks by accepting any TLS cert."
                                .to_string(),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Remove `rejectUnauthorized: false` or provide a trusted CA certificate.",
                        );
                    } else if key_name == "httpOnly" || key_name == "secure" {
                        self.push_finding(
                            "JS017",
                            "Insecure Cookie Flag",
                            format!("Setting `{key_name}: false` weakens session/auth cookie protection (OWASP A07)."),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Set `httpOnly: true`, `secure: true`, and `sameSite: 'lax'` or `'strict'`.",
                        );
                    }
                }
            }
        }
        walk::walk_object_property(self, it);
    }

    fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
        self.inc_complexity();
        // JS117: Assignment inside if condition: if (a = b)
        if matches!(it.test.without_parentheses(), Expression::AssignmentExpression(_)) {
            self.push_finding(
                "JS117",
                "Assignment Inside Condition",
                "Assigning a value inside an `if (...)` condition is usually a typo for `===`."
                    .to_string(),
                Severity::Medium,
                Category::Smell,
                it.test.span().start,
                "Use `===` for comparison, or move the assignment before the `if` statement.",
            );
        }
        if let Statement::BlockStatement(b) = &it.consequent {
            if b.body.is_empty() {
                self.push_finding(
                    "JS110",
                    "Empty Block Statement",
                    "Empty `if` block has no effect and obscures intent.".to_string(),
                    Severity::Low,
                    Category::Smell,
                    b.span.start,
                    "Remove the empty block or implement the intended logic.",
                );
            }
        }
        if let Some(Statement::BlockStatement(b)) = &it.alternate {
            if b.body.is_empty() {
                self.push_finding(
                    "JS110",
                    "Empty Block Statement",
                    "Empty `else` block has no effect.".to_string(),
                    Severity::Low,
                    Category::Smell,
                    b.span.start,
                    "Remove the empty `else {}` branch.",
                );
            }
        }
        self.enter_nesting();
        walk::walk_if_statement(self, it);
        self.exit_nesting();
    }

    fn visit_block_statement(&mut self, it: &BlockStatement<'a>) {
        self.check_unreachable(&it.body);
        walk::walk_block_statement(self, it);
    }

    fn visit_switch_statement(&mut self, it: &SwitchStatement<'a>) {
        // JS120: Missing default case in switch
        if !it.cases.is_empty() && !it.cases.iter().any(|c| c.test.is_none()) {
            self.push_finding(
                "JS120",
                "Switch Missing Default Case",
                "`switch` statement has no `default:` branch to handle unexpected values."
                    .to_string(),
                Severity::Low,
                Category::Smell,
                it.span.start,
                "Add a `default:` branch (or explicit exhaustiveness check).",
            );
        }
        walk::walk_switch_statement(self, it);
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        // JS119: Duplicate object literal keys + JS022: CORS wildcard with credentials
        let mut seen = std::collections::HashSet::new();
        let mut has_wildcard_origin = false;
        let mut has_credentials_true = false;
        for prop in &it.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = prop {
                if let PropertyKey::StaticIdentifier(id) = &p.key {
                    let name = id.name.as_str();
                    if name == "origin" {
                        if let Expression::StringLiteral(s) = &p.value {
                            if s.value.as_str() == Some("*") {
                                has_wildcard_origin = true;
                            }
                        }
                    } else if name == "credentials" {
                        if let Expression::BooleanLiteral(b) = &p.value {
                            if b.value {
                                has_credentials_true = true;
                            }
                        }
                    }
                    if !seen.insert(name) {
                        self.push_finding(
                            "JS119",
                            "Duplicate Object Key",
                            format!("Object literal defines duplicate key `{name}`, silently overwriting the earlier value."),
                            Severity::Medium,
                            Category::Smell,
                            id.span.start,
                            "Remove or rename the duplicate property.",
                        );
                    }
                }
            }
        }
        if has_wildcard_origin && has_credentials_true {
            self.push_finding(
                "JS022",
                "Insecure CORS Wildcard With Credentials",
                "Combining `origin: '*'` with `credentials: true` exposes authenticated endpoints to cross-origin attacks."
                    .to_string(),
                Severity::High,
                Category::Security,
                it.span.start,
                "Specify an explicit allowlist of trusted origins when `credentials: true` is enabled.",
            );
        }
        walk::walk_object_expression(self, it);
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        // Track intra-function taint propagation (including destructuring: `const { next } = req.query`)
        if let Some(init) = &it.init {
            if let Some((_v, src)) = self.expr_taint_source(init) {
                match &it.id {
                    BindingPattern::BindingIdentifier(id) => {
                        self.mark_tainted(id.name.as_str(), src);
                    }
                    BindingPattern::ObjectPattern(obj) => {
                        for prop in &obj.properties {
                            if let BindingPattern::BindingIdentifier(id) = &prop.value {
                                self.mark_tainted(id.name.as_str(), src.clone());
                            }
                        }
                    }
                    BindingPattern::ArrayPattern(arr) => {
                        for elem in &arr.elements {
                            if let ArrayPatternElement::BindingIdentifier(id) = elem {
                                self.mark_tainted(id.name.as_str(), src.clone());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // JS023: Math.random() assigned to security/token/otp/secret variable
        if let BindingPattern::BindingIdentifier(id) = &it.id {
            let name = id.name.as_str().to_ascii_lowercase();
            let is_sec_var = ["token", "secret", "nonce", "otp", "salt", "session", "apikey", "api_key"]
                .iter()
                .any(|k| name.contains(k));
            if is_sec_var {
                if let Some(init) = &it.init {
                    if expr_contains_math_random(init) {
                        self.push_finding(
                            "JS023",
                            "Insecure Math.random() for Security Value",
                            format!("Using `Math.random()` to generate `{}` is predictable.", id.name.as_str()),
                            Severity::High,
                            Category::Security,
                            init.span().start,
                            "Use `crypto.randomBytes()` or `crypto.randomUUID()` instead of `Math.random()`.",
                        );
                    }
                }
            }
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_for_statement(&mut self, it: &ForStatement<'a>) {
        self.inc_complexity();
        self.enter_nesting();
        walk::walk_for_statement(self, it);
        self.exit_nesting();
    }

    fn visit_for_in_statement(&mut self, it: &ForInStatement<'a>) {
        self.inc_complexity();
        self.enter_nesting();
        walk::walk_for_in_statement(self, it);
        self.exit_nesting();
    }

    fn visit_for_of_statement(&mut self, it: &ForOfStatement<'a>) {
        self.inc_complexity();
        self.enter_nesting();
        walk::walk_for_of_statement(self, it);
        self.exit_nesting();
    }

    fn visit_while_statement(&mut self, it: &WhileStatement<'a>) {
        self.inc_complexity();
        self.enter_nesting();
        walk::walk_while_statement(self, it);
        self.exit_nesting();
    }

    fn visit_do_while_statement(&mut self, it: &DoWhileStatement<'a>) {
        self.inc_complexity();
        self.enter_nesting();
        walk::walk_do_while_statement(self, it);
        self.exit_nesting();
    }

    fn visit_switch_case(&mut self, it: &SwitchCase<'a>) {
        if it.test.is_some() {
            self.inc_complexity();
        }
        self.check_unreachable(&it.consequent);
        walk::walk_switch_case(self, it);
    }

    fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
        self.inc_complexity();
        if matches!(
            it.consequent.without_parentheses(),
            Expression::ConditionalExpression(_)
        ) || matches!(
            it.alternate.without_parentheses(),
            Expression::ConditionalExpression(_)
        ) {
            self.push_finding(
                "JS111",
                "Nested Ternary Expression",
                "Nested ternary expressions are hard to read and error-prone.".to_string(),
                Severity::Low,
                Category::Smell,
                it.span.start,
                "Extract into an `if`/`else` block or a small helper function.",
            );
        }
        walk::walk_conditional_expression(self, it);
    }

    fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
        self.inc_complexity();
        walk::walk_logical_expression(self, it);
    }

    fn visit_catch_clause(&mut self, it: &CatchClause<'a>) {
        self.inc_complexity();
        if it.body.body.is_empty() {
            self.push_finding(
                "JS104",
                "Empty Catch Block",
                "Empty catch block silently swallows errors.".to_string(),
                Severity::Medium,
                Category::Smell,
                it.span.start,
                "Log, rethrow, or handle the error explicitly.",
            );
        }
        walk::walk_catch_clause(self, it);
    }

    fn visit_debugger_statement(&mut self, it: &DebuggerStatement) {
        self.push_finding(
            "JS105",
            "Debugger Statement",
            "Leftover `debugger` statement found.".to_string(),
            Severity::Low,
            Category::Smell,
            it.span.start,
            "Remove `debugger` before committing.",
        );
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        // JS001: eval(...) + JS006: setInterval/clearInterval
        if let Expression::Identifier(id) = &it.callee {
            match id.name.as_str() {
                "eval" => {
                    self.push_finding(
                        "JS001",
                        "Dynamic Code Execution (eval)",
                        "Use of `eval()` allows arbitrary code execution.".to_string(),
                        Severity::High,
                        Category::Security,
                        it.span.start,
                        "Replace `eval()` with JSON.parse or safe data-driven logic.",
                    );
                }
                "setInterval" => self.set_interval_offsets.push(it.span.start),
                "clearInterval" => self.has_clear_interval = true,
                "fetch" => {
                    // TAINT005: fetch(taintedUrl) SSRF
                    if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                        if let Some((var, src)) = self.expr_taint_source(arg) {
                            self.push_finding(
                                "TAINT005",
                                "Tainted SSRF Sink (fetch)",
                                format!("Tainted variable `{var}` (from `{src}`) flows into `fetch()` URL."),
                                Severity::High,
                                Category::Security,
                                it.span.start,
                                "Allowlist permitted hostnames/schemes and block internal/metadata IPs (169.254.169.254).",
                            );
                        }
                    }
                }
                "exec" | "execSync" => {
                    if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                        if let Some((var, src)) = self.expr_taint_source(arg) {
                            self.push_finding(
                                "TAINT001",
                                "Tainted Command Injection Sink",
                                format!("Tainted variable `{var}` (from `{src}`) flows into `{}`().", id.name.as_str()),
                                Severity::Critical,
                                Category::Security,
                                it.span.start,
                                "Use `execFile`/`spawn` with an argument array and strict allowlist validation.",
                            );
                        } else if let Expression::TemplateLiteral(tpl) = arg {
                            if !tpl.expressions.is_empty() {
                                self.push_finding(
                                    "JS011",
                                    "Command Injection Risk (exec)",
                                    format!("Interpolating variables into `{}` risks OS command injection.", id.name.as_str()),
                                    Severity::High,
                                    Category::Security,
                                    it.span.start,
                                    "Use `execFile`/`spawn` with an argument array instead of shell interpolation.",
                                );
                            }
                        }
                    }
                }
                "useEffect" => {
                    // JS028: useEffect missing dependency array (runs on every render)
                    if it.arguments.len() == 1 {
                        self.push_finding(
                            "JS028",
                            "React useEffect Missing Dependency Array",
                            "`useEffect()` called without a dependency array re-runs after every single render."
                                .to_string(),
                            Severity::Medium,
                            Category::Smell,
                            it.span.start,
                            "Pass an explicit dependency array (`[]` or `[dep1, dep2]`) as the second argument.",
                        );
                    }
                    if let Some(Expression::ArrowFunctionExpression(cb)) =
                        it.arguments.first().and_then(|a| a.as_expression())
                    {
                        if let ArrowFunctionBody::FunctionBody(body) = &cb.body {
                            if effect_needs_cleanup(&body.statements) {
                                self.push_finding(
                                    "JS014",
                                    "React useEffect Missing Cleanup",
                                    "`useEffect` registers a listener/timer/subscription without returning a cleanup function."
                                        .to_string(),
                                    Severity::Medium,
                                    Category::ResourceLeak,
                                    it.span.start,
                                    "Return a cleanup function `() => { ... }` to unsubscribe or clear timers on unmount.",
                                );
                            }
                        }
                    }
                }
                hook @ ("useState" | "useMemo" | "useCallback" | "useRef" | "useContext" | "useReducer") => {
                    // JS027: React Hook called inside conditional/loop (Rules of Hooks)
                    if let Some(frame) = self.fn_stack.last() {
                        if self.nesting > frame.base_nesting {
                            self.push_finding(
                                "JS027",
                                "Conditional React Hook Call",
                                format!("React hook `{hook}()` called inside a conditional or loop violates Rules of Hooks."),
                                Severity::High,
                                Category::Smell,
                                it.span.start,
                                "Call React hooks unconditionally at the top level of your component or custom hook.",
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        // Member calls: console.log(...), document.write(...), addEventListener, localStorage, res.send(err.stack)
        if let Expression::StaticMemberExpression(mem) = &it.callee {
            let prop = mem.property.name.as_str();
            if prop == "addEventListener" {
                self.add_listener_offsets.push(it.span.start);
            } else if prop == "removeEventListener" {
                self.has_remove_listener = true;
            } else if prop == "setInterval" {
                self.set_interval_offsets.push(it.span.start);
            } else if prop == "clearInterval" {
                self.has_clear_interval = true;
            } else if prop == "redirect" {
                // JS021 / TAINT004: Open Redirect via direct req.* or propagated tainted variable
                if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                    if expr_reads_req_input(arg) {
                        self.push_finding(
                            "JS021",
                            "Open Redirect via Unvalidated Request Input",
                            "Passing `req.query`/`req.params`/`req.body` directly to `.redirect()` enables phishing redirects."
                                .to_string(),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Validate redirect targets against an allowlist of relative paths or trusted domains.",
                        );
                    } else if let Some((var, src)) = self.expr_taint_source(arg) {
                        self.push_finding(
                            "TAINT004",
                            "Tainted Open Redirect",
                            format!("Tainted variable `{var}` (from `{src}`) flows into `.redirect()` without validation."),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Validate redirect URLs against an allowlist of safe relative paths or trusted hosts.",
                        );
                    }
                }
            } else if matches!(prop, "readFile" | "readFileSync" | "writeFile" | "writeFileSync" | "unlink" | "unlinkSync") {
                // JS026 / TAINT004: Path Traversal via direct req.* or propagated tainted variable
                if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                    if expr_reads_req_input(arg) {
                        self.push_finding(
                            "JS026",
                            "Path Traversal Risk in File System Call",
                            format!("Passing request input directly into `.{prop}()` risks arbitrary file read/write (`../`)."),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Resolve with `path.resolve(baseDir, name)` and verify `.startsWith(baseDir + path.sep)`.",
                        );
                    } else if let Some((var, src)) = self.expr_taint_source(arg) {
                        self.push_finding(
                            "TAINT004",
                            "Tainted Path Traversal",
                            format!("Tainted variable `{var}` (from `{src}`) flows into `.{prop}()` without `path.basename()` or base-dir containment."),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Sanitize with `path.basename()` or verify `path.resolve(baseDir, input).startsWith(baseDir + path.sep)`.",
                        );
                    }
                }
            } else if matches!(prop, "query" | "execute") {
                // TAINT002: Tainted variable flowing into db.query(tainted) / db.execute(tainted)
                if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                    if let Some((var, src)) = self.expr_taint_source(arg) {
                        self.push_finding(
                            "TAINT002",
                            "Tainted SQL Query Sink",
                            format!("Tainted variable `{var}` (from `{src}`) flows into `.{prop}()` risking SQL injection."),
                            Severity::Critical,
                            Category::Security,
                            it.span.start,
                            "Pass untrusted values as parameterized query bindings instead of building the SQL string.",
                        );
                    }
                }
            } else if prop == "get" || prop == "post" {
                // TAINT005: axios.get(tainted) / axios.post(tainted) SSRF
                if let Expression::Identifier(obj) = &mem.object {
                    if obj.name.as_str() == "axios" {
                        if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                            if let Some((var, src)) = self.expr_taint_source(arg) {
                                self.push_finding(
                                    "TAINT005",
                                    "Tainted SSRF Sink (axios)",
                                    format!("Tainted variable `{var}` (from `{src}`) flows into `axios.{prop}()` URL."),
                                    Severity::High,
                                    Category::Security,
                                    it.span.start,
                                    "Validate and allowlist target hostnames (blocking private/metadata IP ranges).",
                                );
                            }
                        }
                    }
                }
            } else if prop == "postMessage" {
                // JS018: postMessage(..., '*') wildcard targetOrigin (Cloudflare CLIENT-SIDE)
                if let Some(Expression::StringLiteral(origin)) =
                    it.arguments.get(1).and_then(|a| a.as_expression())
                {
                    if origin.value.as_str() == Some("*") {
                        self.push_finding(
                            "JS018",
                            "Insecure postMessage Wildcard Origin",
                            "`postMessage(..., '*')` broadcasts data to any origin, risking cross-origin data leaks."
                                .to_string(),
                            Severity::High,
                            Category::DataLeak,
                            it.span.start,
                            "Specify the exact expected targetOrigin (e.g. `https://app.example.com`).",
                        );
                    }
                }
            } else if prop == "decode" {
                // JS019: jwt.decode() does not verify signature (Cloudflare WEB-PROTOCOL-AND-AUTH)
                if let Expression::Identifier(obj) = &mem.object {
                    if matches!(obj.name.as_str(), "jwt" | "jsonwebtoken") {
                        self.push_finding(
                            "JS019",
                            "Unverified JWT Decode (jwt.decode)",
                            "`jwt.decode()` parses token payload without verifying the cryptographic signature."
                                .to_string(),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Use `jwt.verify(token, secretOrPublicKey, { algorithms: ['RS256'] })` instead.",
                        );
                    }
                }
            } else if prop == "createHash" {
                if let Some(Expression::StringLiteral(alg)) =
                    it.arguments.first().and_then(|a| a.as_expression())
                {
                    if let Some(val) = alg.value.as_str() {
                        if matches!(val.to_ascii_lowercase().as_str(), "md5" | "sha1" | "sha-1") {
                            self.push_finding(
                                "JS009",
                                "Weak Cryptographic Hash",
                                format!("`createHash('{val}')` uses a cryptographically broken algorithm."),
                                Severity::High,
                                Category::Security,
                                it.span.start,
                                "Use `sha256` or `sha512` (or `scrypt`/`argon2` for passwords).",
                            );
                        }
                    }
                }
            } else if matches!(prop, "exec" | "execSync") {
                if let Some(Expression::TemplateLiteral(tpl)) =
                    it.arguments.first().and_then(|a| a.as_expression())
                {
                    if !tpl.expressions.is_empty() {
                        self.push_finding(
                            "JS011",
                            "Command Injection Risk (exec)",
                            format!("Interpolating variables into `.{prop}()` risks OS command injection."),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Use `execFile`/`spawn` with an argument array instead of shell interpolation.",
                        );
                    }
                }
            }

            // JS008: Leaking error stack trace in HTTP response (res.send(err.stack) / res.json(err.stack))
            if matches!(prop, "send" | "json" | "end") {
                for arg in &it.arguments {
                    if let Some(Expression::StaticMemberExpression(arg_mem)) = arg.as_expression() {
                        if arg_mem.property.name.as_str() == "stack" {
                            self.push_finding(
                                "JS008",
                                "Stack Trace Leaked in Response",
                                format!("Sending `.stack` via `.{prop}()` exposes internal server paths and code."),
                                Severity::High,
                                Category::DataLeak,
                                arg_mem.span.start,
                                "Log stack traces server-side only and return a generic error message to clients.",
                            );
                        }
                    }
                }
            }

            if let Expression::Identifier(obj) = &mem.object {
                let obj_name = obj.name.as_str();
                if obj_name == "document" && (prop == "write" || prop == "writeln") {
                    self.push_finding(
                        "JS002",
                        "DOM XSS Sink (document.write)",
                        format!("`document.{prop}()` can inject unescaped HTML/scripts."),
                        Severity::High,
                        Category::Security,
                        it.span.start,
                        "Use safe DOM APIs (textContent / createElement) instead.",
                    );
                }

                // JS007: Storing sensitive data in localStorage / sessionStorage
                if matches!(obj_name, "localStorage" | "sessionStorage") && prop == "setItem" {
                    let sensitive_key = it.arguments.first().and_then(|a| a.as_expression()).and_then(|e| {
                        if let Expression::StringLiteral(s) = e {
                            s.value.as_str().filter(|v| is_sensitive_name(v)).map(|v| v.to_string())
                        } else {
                            find_sensitive_expr_name(e)
                        }
                    });
                    let sensitive_val = it
                        .arguments
                        .get(1)
                        .and_then(|a| a.as_expression())
                        .and_then(find_sensitive_expr_name);
                    if let Some(name) = sensitive_key.or(sensitive_val) {
                        self.push_finding(
                            "JS007",
                            "Sensitive Data in Browser Storage",
                            format!("Storing `{name}` in `{obj_name}` exposes it to XSS attacks."),
                            Severity::High,
                            Category::DataLeak,
                            it.span.start,
                            "Store auth tokens in HttpOnly, Secure, SameSite cookies instead of Web Storage.",
                        );
                    }
                }

                // JS003: Sensitive data logged via console.*
                if obj_name == "console"
                    && matches!(prop, "log" | "info" | "debug" | "warn" | "error" | "dir")
                {
                    for arg in &it.arguments {
                        if let Some(expr) = arg.as_expression() {
                            if let Some(name) = find_sensitive_expr_name(expr) {
                                self.push_finding(
                                    "JS003",
                                    "Sensitive Data Logged",
                                    format!(
                                        "Logging potentially sensitive identifier `{name}` via `console.{prop}()`."
                                    ),
                                    Severity::High,
                                    Category::DataLeak,
                                    expr.span().start,
                                    "Remove sensitive values from logs or redact/mask them before logging.",
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }

        walk::walk_call_expression(self, it);
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &it.callee {
            match id.name.as_str() {
                "Function" => {
                    self.push_finding(
                        "JS001",
                        "Dynamic Code Execution (new Function)",
                        "`new Function()` compiles strings as executable code.".to_string(),
                        Severity::High,
                        Category::Security,
                        it.span.start,
                        "Avoid dynamic code generation; use explicit functions.",
                    );
                }
                "Promise" => {
                    // JS118: new Promise(async (...) => ...) swallows rejections
                    let is_async = match it.arguments.first().and_then(|a| a.as_expression()) {
                        Some(Expression::ArrowFunctionExpression(f)) => f.r#async,
                        Some(Expression::FunctionExpression(f)) => f.r#async,
                        _ => false,
                    };
                    if is_async {
                        self.push_finding(
                            "JS118",
                            "Async Promise Executor",
                            "`new Promise(async ...)` is an anti-pattern that can silently swallow thrown rejections."
                                .to_string(),
                            Severity::Medium,
                            Category::Smell,
                            it.span.start,
                            "Remove `new Promise` and use an `async` function directly.",
                        );
                    }
                }
                "RegExp" => {
                    // JS024: Dynamic RegExp construction risks ReDoS
                    if let Some(arg) = it.arguments.first().and_then(|a| a.as_expression()) {
                        if !matches!(arg, Expression::StringLiteral(_)) {
                            self.push_finding(
                                "JS024",
                                "Dynamic RegExp Construction (ReDoS Risk)",
                                "`new RegExp()` with non-literal input risks Regular Expression DoS."
                                    .to_string(),
                                Severity::Medium,
                                Category::Security,
                                it.span.start,
                                "Escape user input or use static regex literals / linear-time matchers.",
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        walk::walk_new_expression(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        // Track taint reassignment / sanitization on simple variables (`x = sanitize(x)` clears taint)
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
            if let Some((_v, src)) = self.expr_taint_source(&it.right) {
                self.mark_tainted(id.name.as_str(), src);
            } else {
                self.clear_taint(id.name.as_str());
            }
        }
        if let AssignmentTarget::StaticMemberExpression(mem) = &it.left {
            let prop = mem.property.name.as_str();
            if prop == "__proto__" {
                // JS020: Prototype pollution
                self.push_finding(
                    "JS020",
                    "Prototype Pollution (__proto__ Assignment)",
                    "Mutating `__proto__` can pollute `Object.prototype` across the application."
                        .to_string(),
                    Severity::High,
                    Category::Security,
                    it.span.start,
                    "Use `Object.create(null)` or `Map` instead of mutating `__proto__`.",
                );
            } else if prop == "innerHTML" || prop == "outerHTML" {
                // Clearing with an empty string literal (`el.innerHTML = ''`) is safe
                let is_empty_str = matches!(
                    &it.right,
                    Expression::StringLiteral(s) if s.value.as_str() == Some("")
                );
                if !is_empty_str {
                    if let Some((var, src)) = self.expr_taint_source(&it.right) {
                        self.push_finding(
                            "TAINT003",
                            "Tainted DOM XSS Sink",
                            format!("Tainted variable `{var}` (from `{src}`) flows into `.{prop}` without sanitization."),
                            Severity::Critical,
                            Category::Security,
                            it.span.start,
                            "Use `.textContent` or sanitize with `DOMPurify.sanitize()` before assigning.",
                        );
                    } else {
                        self.push_finding(
                            "JS002",
                            "DOM XSS Sink (innerHTML)",
                            format!("Assigning to `.{prop}` can introduce Cross-Site Scripting (XSS)."),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Use `.textContent` or sanitize HTML with DOMPurify before rendering.",
                        );
                    }
                }
            }
        }
        walk::walk_assignment_expression(self, it);
    }

    fn visit_jsx_opening_element(&mut self, it: &JSXOpeningElement<'a>) {
        // JS013: <a target="_blank"> without rel="noopener"
        if let JSXElementName::Identifier(tag) = &it.name {
            if tag.name.as_str().eq_ignore_ascii_case("a") {
                let mut has_blank = false;
                let mut has_noopener = false;
                for attr in &it.attributes {
                    if let JSXAttributeItem::Attribute(a) = attr {
                        if let JSXAttributeName::Identifier(name) = &a.name {
                            if name.name.as_str() == "target" {
                                if let Some(JSXAttributeValue::StringLiteral(s)) = &a.value {
                                    if s.value.as_str() == Some("_blank") {
                                        has_blank = true;
                                    }
                                }
                            } else if name.name.as_str() == "rel" {
                                if let Some(JSXAttributeValue::StringLiteral(s)) = &a.value {
                                    if s.value
                                        .as_str()
                                        .map(|v| v.to_ascii_lowercase().contains("noopener"))
                                        .unwrap_or(false)
                                    {
                                        has_noopener = true;
                                    }
                                }
                            }
                        }
                    }
                }
                if has_blank && !has_noopener {
                    self.push_finding(
                        "JS013",
                        "Unsafe target=\"_blank\" Link",
                        "`<a target=\"_blank\">` without `rel=\"noopener\"` risks reverse tabnabbing."
                            .to_string(),
                        Severity::Medium,
                        Category::Security,
                        it.span.start,
                        "Add `rel=\"noopener noreferrer\"` to external `_blank` links.",
                    );
                }
            }
        }
        walk::walk_jsx_opening_element(self, it);
    }

    fn visit_jsx_attribute(&mut self, it: &JSXAttribute<'a>) {
        if let JSXAttributeName::Identifier(id) = &it.name {
            let attr_name = id.name.as_str();
            if attr_name == "dangerouslySetInnerHTML" {
                self.push_finding(
                    "JS002",
                    "React XSS Sink (dangerouslySetInnerHTML)",
                    "`dangerouslySetInnerHTML` bypasses React XSS escaping.".to_string(),
                    Severity::High,
                    Category::Security,
                    it.span.start,
                    "Render structured JSX or sanitize with DOMPurify first.",
                );
            } else if attr_name == "href" {
                // JS025: javascript: URI in JSX href (XSS)
                if let Some(JSXAttributeValue::StringLiteral(s)) = &it.value {
                    if s.value
                        .as_str()
                        .map(|v| v.trim_start().to_ascii_lowercase().starts_with("javascript:"))
                        .unwrap_or(false)
                    {
                        self.push_finding(
                            "JS025",
                            "XSS via javascript: URI in JSX href",
                            "`href=\"javascript:...\"` executes script on click and is a React XSS vector."
                                .to_string(),
                            Severity::High,
                            Category::Security,
                            it.span.start,
                            "Use a `<button onClick={...}>` or validate URLs to allow only `https:`/`http:`.",
                        );
                    }
                }
            } else if attr_name == "key" {
                // JS015: key={index} / key={idx} / key={i}
                if let Some(JSXAttributeValue::ExpressionContainer(ec)) = &it.value {
                    if let Some(Expression::Identifier(val_id)) = ec.expression.as_expression() {
                        if matches!(val_id.name.as_str(), "index" | "idx" | "i") {
                            self.push_finding(
                                "JS015",
                                "Array Index Used as React Key",
                                format!("Using array index `{}` as React `key` causes state/re-render bugs on list reorder.", val_id.name.as_str()),
                                Severity::Medium,
                                Category::Smell,
                                it.span.start,
                                "Use a stable unique ID from the item (e.g. `item.id`).",
                            );
                        }
                    }
                }
            }
        }
        walk::walk_jsx_attribute(self, it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        if !it.expressions.is_empty() {
            if let Some(first) = it.quasis.first() {
                let raw = first.value.raw.as_str().trim_start().to_ascii_lowercase();
                if SQL_PREFIXES.iter().any(|p| raw.starts_with(p)) {
                    self.push_finding(
                        "JS004",
                        "SQL Query String Interpolation",
                        "Interpolating values into a SQL template literal risks SQL injection."
                            .to_string(),
                        Severity::High,
                        Category::Security,
                        it.span.start,
                        "Use parameterized queries / prepared statements instead of `${}`.",
                    );
                }
            }
        }
        walk::walk_template_literal(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        let Some(val) = it.value.as_str() else {
            return;
        };
        if val.starts_with("http://")
            && !val.starts_with("http://localhost")
            && !val.starts_with("http://127.0.0.1")
            && !val.starts_with("http://0.0.0.0")
            && !val.starts_with("http://www.w3.org/")
        {
            self.push_finding(
                "JS005",
                "Insecure HTTP URL",
                format!("Plaintext HTTP URL detected: `{}`.", val.chars().take(60).collect::<String>()),
                Severity::Medium,
                Category::Security,
                it.span.start,
                "Use `https://` to protect data in transit.",
            );
        }
    }
}

fn expr_is_sanitized(expr: &Expression<'_>) -> bool {
    const SANITIZERS: &[&str] = &[
        "sanitize",
        "sanitizehtml",
        "escapehtml",
        "encodeuricomponent",
        "encodeuri",
        "parseint",
        "parsefloat",
        "number",
        "boolean",
        "basename",
        "escape",
        "purify",
    ];
    match expr.without_parentheses() {
        Expression::CallExpression(call) => {
            let name = match &call.callee {
                Expression::Identifier(id) => Some(id.name.as_str()),
                Expression::StaticMemberExpression(mem) => Some(mem.property.name.as_str()),
                _ => None,
            };
            name.map(|n| {
                let l = n.to_ascii_lowercase();
                SANITIZERS.iter().any(|&s| l == s || l.starts_with("sanitize"))
            })
            .unwrap_or(false)
        }
        _ => false,
    }
}

fn collect_first_tainted_ident(
    expr: &Expression<'_>,
    stack: &[FnFrame],
    out: &mut Option<(String, String)>,
) {
    if out.is_some() || expr_is_sanitized(expr) {
        return;
    }
    match expr.without_parentheses() {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            for frame in stack.iter().rev() {
                if let Some(src) = frame.tainted_vars.get(name) {
                    *out = Some((name.to_string(), src.clone()));
                    return;
                }
            }
        }
        Expression::StaticMemberExpression(mem) => {
            collect_first_tainted_ident(&mem.object, stack, out);
        }
        Expression::ComputedMemberExpression(mem) => {
            collect_first_tainted_ident(&mem.object, stack, out);
        }
        Expression::TemplateLiteral(t) => {
            for e in &t.expressions {
                collect_first_tainted_ident(e, stack, out);
            }
        }
        Expression::BinaryExpression(b) => {
            collect_first_tainted_ident(&b.left, stack, out);
            collect_first_tainted_ident(&b.right, stack, out);
        }
        Expression::CallExpression(c) => {
            if let Expression::StaticMemberExpression(mem) = &c.callee {
                collect_first_tainted_ident(&mem.object, stack, out);
            }
            for a in &c.arguments {
                if let Some(e) = a.as_expression() {
                    collect_first_tainted_ident(e, stack, out);
                }
            }
        }
        Expression::ConditionalExpression(c) => {
            collect_first_tainted_ident(&c.consequent, stack, out);
            collect_first_tainted_ident(&c.alternate, stack, out);
        }
        Expression::LogicalExpression(l) => {
            collect_first_tainted_ident(&l.left, stack, out);
            collect_first_tainted_ident(&l.right, stack, out);
        }
        _ => {}
    }
}

fn expr_reads_req_input(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::StaticMemberExpression(mem) => {
            if let Expression::Identifier(obj) = &mem.object {
                if matches!(obj.name.as_str(), "req" | "request")
                    && matches!(mem.property.name.as_str(), "query" | "params" | "body")
                {
                    return true;
                }
            }
            expr_reads_req_input(&mem.object)
        }
        Expression::ComputedMemberExpression(mem) => expr_reads_req_input(&mem.object),
        Expression::TemplateLiteral(t) => t.expressions.iter().any(expr_reads_req_input),
        Expression::BinaryExpression(b) => {
            expr_reads_req_input(&b.left) || expr_reads_req_input(&b.right)
        }
        Expression::CallExpression(c) => c
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .any(expr_reads_req_input),
        _ => false,
    }
}

fn expr_contains_math_random(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if mem.property.name.as_str() == "random" {
                    if let Expression::Identifier(obj) = &mem.object {
                        if obj.name.as_str() == "Math" {
                            return true;
                        }
                    }
                }
            }
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if expr_contains_math_random(&mem.object) {
                    return true;
                }
            }
            call.arguments
                .iter()
                .filter_map(|a| a.as_expression())
                .any(expr_contains_math_random)
        }
        Expression::BinaryExpression(b) => {
            expr_contains_math_random(&b.left) || expr_contains_math_random(&b.right)
        }
        Expression::TemplateLiteral(t) => t.expressions.iter().any(expr_contains_math_random),
        Expression::ParenthesizedExpression(p) => expr_contains_math_random(&p.expression),
        _ => false,
    }
}

fn effect_needs_cleanup(statements: &[Statement<'_>]) -> bool {
    let mut has_return = false;
    let mut registers_resource = false;

    for stmt in statements {
        if matches!(stmt, Statement::ReturnStatement(r) if r.argument.is_some()) {
            has_return = true;
        }
        if let Statement::ExpressionStatement(es) = stmt {
            if expr_registers_resource(&es.expression) {
                registers_resource = true;
            }
        } else if let Statement::VariableDeclaration(vd) = stmt {
            for decl in &vd.declarations {
                if let Some(init) = &decl.init {
                    if expr_registers_resource(init) {
                        registers_resource = true;
                    }
                }
            }
        }
    }

    registers_resource && !has_return
}

fn expr_registers_resource(expr: &Expression<'_>) -> bool {
    if let Expression::CallExpression(call) = expr {
        match &call.callee {
            Expression::Identifier(id) => id.name.as_str() == "setInterval",
            Expression::StaticMemberExpression(mem) => matches!(
                mem.property.name.as_str(),
                "addEventListener" | "setInterval" | "subscribe"
            ),
            _ => false,
        }
    } else {
        false
    }
}

fn find_expr_ident_name(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::Identifier(id) => Some(id.name.as_str().to_string()),
        Expression::StaticMemberExpression(mem) => Some(mem.property.name.as_str().to_string()),
        _ => None,
    }
}

fn find_sensitive_expr_name(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if is_sensitive_name(name) {
                Some(name.to_string())
            } else {
                None
            }
        }
        Expression::StaticMemberExpression(mem) => {
            let prop = mem.property.name.as_str();
            if is_sensitive_name(prop) {
                Some(prop.to_string())
            } else {
                find_sensitive_expr_name(&mem.object)
            }
        }
        Expression::TemplateLiteral(tpl) => {
            for e in &tpl.expressions {
                if let Some(found) = find_sensitive_expr_name(e) {
                    return Some(found);
                }
            }
            None
        }
        Expression::ObjectExpression(obj) => {
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop {
                    if let Some(found) = find_sensitive_expr_name(&p.value) {
                        return Some(found);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn is_sensitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    // Exclude design-system token collections (e.g. `TOKENS`, `designTokens`, `themeTokens`)
    if lower == "tokens" || lower.contains("designtoken") || lower.contains("themetoken") || lower.contains("colortoken") {
        return false;
    }
    if SENSITIVE_EXACT.iter().any(|&e| lower == e || lower.ends_with(&format!("_{e}"))) {
        return true;
    }
    SENSITIVE_SUBSTRINGS.iter().any(|s| lower.contains(s))
}

fn compute_line_starts(content: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}
