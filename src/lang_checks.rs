use crate::model::{build_code_context, default_effort_mins, Category, Finding, Severity};
use crate::walker::ScannedFile;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    regex: Regex,
    suggestion: &'static str,
}

pub struct LangEngine {
    rules_by_lang: std::collections::HashMap<Lang, Vec<LineRule>>,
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
            (
                "PY008",
                "SQL Injection via String Formatting (Python)",
                "Building SQL queries with f-strings, `%`, or `+` inside `.execute()` risks SQL injection.",
                Severity::Critical,
                Category::Security,
                Lang::Python,
                r#"(?i)\.execute\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:%|\+|\.format\())"#,
                "Use parameterized queries: `cursor.execute('SELECT ... WHERE id = %s', (user_id,))`.",
            ),
            (
                "PY009",
                "Insecure Temporary File (tempfile.mktemp)",
                "`tempfile.mktemp()` is vulnerable to symlink/TOCTOU race conditions.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\btempfile\.mktemp\s*\(",
                "Use `tempfile.NamedTemporaryFile()` or `tempfile.mkstemp()` instead.",
            ),
            (
                "PY010",
                "Debug Mode Enabled in Web Server (Python)",
                "`DEBUG = True` or `debug=True` exposes stack traces or Werkzeug interactive RCE.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"(?:^\s*DEBUG\s*=\s*True\b|\.run\s*\([^\n]*debug\s*=\s*True\b)",
                "Disable debug mode in production and drive it from an environment variable.",
            ),
            (
                "PY011",
                "JWT Signature Verification Disabled (Python)",
                "Disabling `verify_signature` allows forged JWTs to bypass authentication.",
                Severity::Critical,
                Category::Security,
                Lang::Python,
                r#"["']verify_signature["']\s*:\s*False\b"#,
                "Always verify JWT signatures with an explicit allowlisted algorithm.",
            ),
            (
                "PY012",
                "Weak Random Generator for Secret/Token (Python)",
                "Using `random.*` for tokens/secrets is predictable; use `secrets` instead.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"(?i)\b[a-z0-9_]*(?:token|secret|password|otp|nonce|api_key)[a-z0-9_]*\s*=\s*[^\n]*\brandom\.(?:choice|randint|random|randrange)\b",
                "Use Python's `secrets.token_urlsafe()` or `secrets.choice()`.",
            ),
            (
                "PY013",
                "Server-Side Template Injection (render_template_string)",
                "`render_template_string()` with dynamic input allows full SSTI/RCE.",
                Severity::Critical,
                Category::Security,
                Lang::Python,
                r"\brender_template_string\s*\(",
                "Render static template files via `render_template()` and pass data as context args.",
            ),
            (
                "PY014",
                "Weak Cipher Mode DES/RC4/ECB (Python)",
                "DES, ARC4/RC4, and AES ECB mode are cryptographically broken.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\b(?:DES|ARC4|MODE_ECB|algorithms\.TripleDES|modes\.ECB)\b",
                "Use AES-GCM (`AES.MODE_GCM` / `Fernet` / `ChaCha20Poly1305`).",
            ),
            (
                "PY015",
                "OS Command Injection (os.system / os.popen)",
                "`os.system()` and `os.popen()` invoke a shell and risk command injection.",
                Severity::Critical,
                Category::Security,
                Lang::Python,
                r"\bos\.(?:system|popen)\s*\(",
                "Use `subprocess.run([...], shell=False)` with an explicit argument list.",
            ),
            (
                "PY016",
                "Zip-Slip Path Traversal (extractall)",
                "`tarfile.extractall()` / `zipfile.extractall()` can overwrite arbitrary files via `../` entries.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\.extractall\s*\(",
                "Validate every archive member path stays inside the destination directory (or pass `filter='data'` on Python 3.12+).",
            ),
            (
                "PY017",
                "Unsafe XML Parsing / XXE (xml.etree)",
                "Standard `xml.etree.ElementTree` / `xml.dom.minidom` parsers are vulnerable to XML entity attacks.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\b(?:ET|ElementTree|minidom|pulldom)\.(?:parse|fromstring)\s*\(",
                "Use `defusedxml` instead of the stdlib XML parsers for untrusted XML.",
            ),
            (
                "PY018",
                "Django XSS via Dynamic mark_safe()",
                "Calling `mark_safe()` with formatted or concatenated strings bypasses Django XSS escaping.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r#"\bmark_safe\s*\(\s*(?:f["']|[^)]*(?:\+|%|\.format\())"#,
                "Use `django.utils.html.format_html()` instead of `mark_safe()`.",
            ),
            (
                "PY019",
                "Django Raw SQL Injection Risk (RawSQL / extra)",
                "`RawSQL()` and `.extra()` bypass Django ORM parameterization and risk SQL injection.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"\b(?:RawSQL\s*\(|\.extra\s*\()",
                "Use Django ORM QuerySet filters or pass explicit `params=[...]`.",
            ),
            (
                "PY020",
                "Insecure Django Security Setting (ALLOWED_HOSTS / CSRF)",
                "Wildcard `ALLOWED_HOSTS = ['*']`, `@csrf_exempt`, or `CSRF_COOKIE_SECURE = False` weakens web protection.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r#"(?:ALLOWED_HOSTS\s*=\s*\[\s*['"]\*['"]\s*\]|@csrf_exempt\b|CSRF_COOKIE_SECURE\s*=\s*False\b)"#,
                "Restrict `ALLOWED_HOSTS` to exact domains and keep CSRF protections enabled.",
            ),
            (
                "PY021",
                "Unsafe Deserialization (marshal / shelve)",
                "`marshal.loads()` and `shelve.open()` can execute arbitrary code on untrusted input.",
                Severity::Critical,
                Category::Security,
                Lang::Python,
                r"\b(?:marshal\.loads?|shelve\.open)\s*\(",
                "Use `json` or a schema-validated format instead of `marshal`/`shelve`.",
            ),
            (
                "PY022",
                "Auth Check Using Python assert",
                "`assert` statements are stripped completely when running Python with `-O`.",
                Severity::High,
                Category::Security,
                Lang::Python,
                r"(?i)^\s*assert\s+[^\n]*(?:is_admin|is_authenticated|is_superuser|has_perm|permission|role|authorized)",
                "Replace `assert` with an explicit `if not ...: raise PermissionError(...)` check.",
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
            (
                "GO005",
                "Shell Command Execution (Go)",
                "`exec.Command(\"sh\"|\"bash\", \"-c\", ...)` risks OS command injection.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r#"exec\.Command\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/C)""#,
                "Invoke the target binary directly with explicit argument slices instead of a shell.",
            ),
            (
                "GO006",
                "SQL Injection via String Concat/Sprintf (Go)",
                "Building SQL queries with `fmt.Sprintf` or `+` in `Query`/`Exec` risks SQLi.",
                Severity::Critical,
                Category::Security,
                Lang::Go,
                r#"(?i)\.(?:Query|QueryRow|Exec)(?:Context)?\s*\([^\n]*(?:fmt\.Sprintf\s*\(|["']\s*\+)"#,
                "Use parameterized placeholders (`$1` or `?`) with query arguments.",
            ),
            (
                "GO007",
                "Unescaped HTML/JS Template Bypass (Go)",
                "`template.HTML()` / `template.JS()` disables Go's contextual XSS auto-escaping.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r"\btemplate\.(?:HTML|JS|URL)\s*\(",
                "Avoid raw `template.HTML` on untrusted data or sanitize with bluemonday first.",
            ),
            (
                "GO008",
                "World-Writable File Permission 0777 (Go)",
                "Setting `0777`/`0o777` grants read/write/execute permissions to all local users.",
                Severity::Medium,
                Category::Security,
                Lang::Go,
                r"\b(?:os\.(?:Chmod|WriteFile|MkdirAll|OpenFile))\s*\([^\n]*\b0o?777\b",
                "Use least-privilege permissions (`0600` for secrets, `0644`/`0755` for standard files).",
            ),
            (
                "GO009",
                "Weak Cipher DES/RC4 (Go)",
                "`crypto/des` and `crypto/rc4` are broken symmetric ciphers.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r#""crypto/(?:des|rc4)""#,
                "Use `crypto/aes` with GCM (`cipher.NewGCM`) or `chacha20poly1305`.",
            ),
            (
                "GO010",
                "Deprecated Weak TLS Version (Go)",
                "`tls.VersionTLS10` and `tls.VersionTLS11` are deprecated and insecure.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r"\btls\.VersionTLS1[01]\b",
                "Set `MinVersion: tls.VersionTLS12` (or `tls.VersionTLS13`).",
            ),
            (
                "GO011",
                "HTTP Server Without Timeouts (Slowloris DoS)",
                "`http.ListenAndServe()` uses no read/header timeouts, leaving servers open to Slowloris DoS.",
                Severity::Medium,
                Category::Security,
                Lang::Go,
                r"\bhttp\.ListenAndServe(?:TLS)?\s*\(",
                "Use `&http.Server{ Addr: ..., ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second }`.",
            ),
            (
                "GO012",
                "Path Traversal Risk With HTTP Input (Go)",
                "Passing `r.URL` / `r.FormValue` directly into `filepath.Join` or `os.ReadFile` risks path traversal.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r"\b(?:os\.ReadFile|os\.Open|filepath\.Join)\s*\([^\n]*\br\.(?:URL|FormValue|PathValue)",
                "Clean and verify the resolved path stays under your intended base directory.",
            ),
            (
                "GO013",
                "SSRF Risk With HTTP Input (Go)",
                "Passing `r.URL` / `r.FormValue` directly into `http.Get`/`http.Post` enables SSRF.",
                Severity::High,
                Category::Security,
                Lang::Go,
                r"\bhttp\.(?:Get|Post|Head)\s*\([^\n]*\br\.(?:URL|FormValue)",
                "Validate and allowlist target hostnames/IPs (blocking private/metadata ranges like 169.254.169.254).",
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
            (
                "RS003",
                "Unsafe std::mem::transmute (Rust)",
                "`mem::transmute` bypasses the type system and can cause immediate UB/memory corruption.",
                Severity::High,
                Category::Security,
                Lang::Rust,
                r"\b(?:std::mem::|core::mem::|mem::)?transmute\b",
                "Use safe conversions (`From`/`TryFrom`, `to_ne_bytes`/`from_ne_bytes`, or `bytemuck`).",
            ),
            (
                "RS004",
                "Shell Command Execution (Rust)",
                "`Command::new(\"sh\"|\"bash\")` with `-c` risks OS command injection.",
                Severity::High,
                Category::Security,
                Lang::Rust,
                r#"Command::new\s*\(\s*"(?:sh|bash|cmd)"\s*\)"#,
                "Spawn the target executable directly with `.args([...])` instead of invoking a shell.",
            ),
            (
                "RS005",
                "SQL Query Built with format!() (Rust)",
                "Interpolating values into SQL with `format!()` risks SQL injection.",
                Severity::Critical,
                Category::Security,
                Lang::Rust,
                r#"(?i)\bformat!\s*\(\s*"\s*(?:SELECT|INSERT|UPDATE|DELETE)\b"#,
                "Use parameterized bind queries (`sqlx::query!`, `diesel`, or `?`/`$1` binds).",
            ),
            (
                "RS006",
                "TLS Certificate Verification Disabled (Rust)",
                "`danger_accept_invalid_certs(true)` disables TLS validation and enables MITM.",
                Severity::High,
                Category::Security,
                Lang::Rust,
                r"\bdanger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)",
                "Remove `danger_accept_invalid_certs(true)` and configure trusted root certificates.",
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
            (
                "JV005",
                "Unsafe Java Deserialization (ObjectInputStream)",
                "`ObjectInputStream.readObject()` on untrusted data allows arbitrary RCE.",
                Severity::Critical,
                Category::Security,
                Lang::Java,
                r"\b(?:new\s+ObjectInputStream|\.readObject\s*\()",
                "Use JSON/Protobuf instead of Java native serialization, or enforce an `ObjectInputFilter`.",
            ),
            (
                "JV006",
                "OS Command Execution (Runtime.exec)",
                "`Runtime.getRuntime().exec()` risks command injection if passed untrusted input.",
                Severity::High,
                Category::Security,
                Lang::Java,
                r"\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(",
                "Use `ProcessBuilder` with an explicit argument array and strict allowlist validation.",
            ),
            (
                "JV007",
                "Potential XXE in XML Parser (Java)",
                "`DocumentBuilderFactory` / `SAXParserFactory` may allow XXE if doctypes aren't disabled.",
                Severity::High,
                Category::Security,
                Lang::Java,
                r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(",
                "Set `http://apache.org/xml/features/disallow-doctype-decl` to `true`.",
            ),
            (
                "JV008",
                "Insecure java.util.Random (Java)",
                "`new Random()` is predictable and unsafe for tokens, keys, or session IDs.",
                Severity::Medium,
                Category::Security,
                Lang::Java,
                r"\bnew\s+(?:java\.util\.)?Random\s*\(",
                "Use `java.security.SecureRandom` for any security-sensitive randomness.",
            ),
            (
                "JV009",
                "TLS Hostname Verification Disabled (Java)",
                "`ALLOW_ALL_HOSTNAME_VERIFIER` or `NoopHostnameVerifier` enables MITM attacks.",
                Severity::High,
                Category::Security,
                Lang::Java,
                r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier)\b",
                "Use default strict TLS hostname verification.",
            ),
            (
                "JV010",
                "Weak Cipher DES/RC4/AES-ECB (Java)",
                "`Cipher.getInstance` using DES, RC4, or ECB mode leaks plaintext structure.",
                Severity::High,
                Category::Security,
                Lang::Java,
                r#"Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|AES/ECB)"#,
                "Use `AES/GCM/NoPadding` with a random 12-byte IV.",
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
            (
                "PHP004",
                "SQL Injection Risk (PHP)",
                "Interpolating request/variable input directly into `query()`/`mysqli_query()` risks SQLi.",
                Severity::Critical,
                Category::Security,
                Lang::Php,
                r#"(?i)(?:mysqli?_query|->query)\s*\([^\n]*(?:\$_(?:GET|POST|REQUEST|COOKIE)|\.\s*\$)"#,
                "Use PDO or mysqli prepared statements with `prepare()` and `bind_param()`/`execute()`.",
            ),
            (
                "PHP005",
                "File Inclusion from Request Input (PHP)",
                "Passing `$_GET`/`$_POST`/`$_REQUEST` to `include`/`require` allows LFI/RCE.",
                Severity::Critical,
                Category::Security,
                Lang::Php,
                r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)",
                "Map request input against a strict hardcoded allowlist of file paths.",
            ),
            (
                "PHP006",
                "Reflected XSS via Direct Echo (PHP)",
                "Echoing `$_GET`/`$_POST`/`$_REQUEST` directly without escaping enables XSS.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r"\becho\s+[^\n;]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
                "Escape output with `htmlspecialchars($val, ENT_QUOTES, 'UTF-8')`.",
            ),
            (
                "PHP007",
                "Weak Hash Algorithm md5/sha1 (PHP)",
                "`md5()` and `sha1()` are broken for passwords and cryptographic integrity.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r"\b(?:md5|sha1)\s*\(\s*\$",
                "Use `password_hash()` for passwords or `hash('sha256', ...)` for digests.",
            ),
            (
                "PHP008",
                "cURL TLS Verification Disabled (PHP)",
                "Disabling `CURLOPT_SSL_VERIFYPEER` or `CURLOPT_SSL_VERIFYHOST` allows MITM attacks.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r"CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b",
                "Keep TLS verification enabled (`CURLOPT_SSL_VERIFYPEER => true`, `CURLOPT_SSL_VERIFYHOST => 2`).",
            ),
            (
                "PHP009",
                "Weak OpenSSL Cipher DES/RC4/ECB (PHP)",
                "DES, RC4, and ECB modes in `openssl_encrypt` are insecure.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r#"(?i)openssl_encrypt\s*\([^\n]*['"](?:des|rc4|aes-[0-9]+-ecb)"#,
                "Use `aes-256-gcm` with a cryptographically random IV and authentication tag.",
            ),
            (
                "PHP010",
                "Variable Overwrite via extract() (PHP)",
                "`extract()` on request superglobals overwrites local variables and risks auth bypass/RCE.",
                Severity::Critical,
                Category::Security,
                Lang::Php,
                r"\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b",
                "Read explicit keys directly (e.g. `$id = $_POST['id'] ?? null;`).",
            ),
            (
                "PHP011",
                "Code Execution via assert() on Request Input (PHP)",
                "Passing request input into `assert()` can execute arbitrary PHP code.",
                Severity::Critical,
                Category::Security,
                Lang::Php,
                r"\bassert\s*\([^\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
                "Never pass untrusted input to `assert()`; use explicit validation.",
            ),
            (
                "PHP012",
                "SSRF / LFI via file_get_contents() (PHP)",
                "Passing `$_GET`/`$_POST`/`$_REQUEST` into `file_get_contents()` allows SSRF or arbitrary file reads.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r"\bfile_get_contents\s*\([^\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b",
                "Validate paths/URLs against a strict allowlist before reading.",
            ),
            (
                "PHP013",
                "Open Redirect via Location Header (PHP)",
                "Redirecting directly to `$_GET`/`$_POST`/`$_REQUEST` enables phishing open redirects.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r#"(?i)\bheader\s*\(\s*['"]Location:[^\n]*\$_(?:GET|POST|REQUEST)\b"#,
                "Validate redirect URLs against an allowlist of local paths or trusted hosts.",
            ),
            (
                "PHP014",
                "Laravel Raw SQL Injection Risk (DB::raw / whereRaw)",
                "Interpolating `$` variables into `DB::raw`/`whereRaw`/`orderByRaw`/`selectRaw` risks SQL injection.",
                Severity::Critical,
                Category::Security,
                Lang::Php,
                r#"\b(?:DB::raw|whereRaw|orWhereRaw|orderByRaw|selectRaw|havingRaw)\s*\(\s*"[^"]*\$"#,
                "Pass bound parameters as the second argument: `->whereRaw('id = ?', [$id])`.",
            ),
            (
                "PHP015",
                "Laravel Blade Unescaped Output XSS ({!! ... !!})",
                "`{!! $var !!}` outputs raw unescaped HTML in Blade templates and risks XSS.",
                Severity::High,
                Category::Security,
                Lang::Php,
                r"\{!!\s*\$[^!]+!!\}",
                "Use escaped Blade syntax `{{ $var }}` or sanitize HTML with HTMLPurifier first.",
            ),
            (
                "PHP016",
                "Weak Random Number Generator (rand / mt_rand)",
                "`rand()` and `mt_rand()` are not cryptographically secure.",
                Severity::Medium,
                Category::Security,
                Lang::Php,
                r"\b(?:mt_)?rand\s*\(",
                "Use `random_int()` or `bin2hex(random_bytes(32))` for tokens, OTPs, or secrets.",
            ),
            (
                "PHP017",
                "Debug Mode Enabled (APP_DEBUG / display_errors)",
                "Leaving `APP_DEBUG=true` or `display_errors` enabled leaks stack traces and env secrets.",
                Severity::High,
                Category::DataLeak,
                Lang::Php,
                r#"(?i)(?:ini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|on|true)['"]?\s*\)|['"]debug['"]\s*=>\s*true\b)"#,
                "Disable debug/display_errors in production and log errors server-side only.",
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
            (
                "DK004",
                "Secret File Copied Into Docker Image",
                "Copying `.env` or SSH private keys bakes credentials into image layers.",
                Severity::Critical,
                Category::Secret,
                Lang::Dockerfile,
                r"(?i)^\s*(?:COPY|ADD)\s+[^\n]*(?:\.env\b|id_rsa|id_ed25519|\.pem\b)",
                "Add `.env` and key files to `.dockerignore` and pass secrets at runtime.",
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
            (
                "TF003",
                "Over-Permissive IAM Wildcard (Terraform)",
                "Granting wildcard `*` actions violates least-privilege IAM policy.",
                Severity::Critical,
                Category::Security,
                Lang::Terraform,
                r#"(?:"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\])"#,
                "Scope IAM actions to the exact services and operations required.",
            ),
            (
                "TF004",
                "Public S3 Bucket ACL (Terraform)",
                "`public-read` / `public-read-write` exposes bucket objects to the internet.",
                Severity::Critical,
                Category::DataLeak,
                Lang::Terraform,
                r#"\bacl\s*=\s*"public-read(?:-write)?""#,
                "Use `acl = \"private\"` and enable `aws_s3_bucket_public_access_block`.",
            ),
            (
                "TF005",
                "Publicly Accessible Database (Terraform)",
                "`publicly_accessible = true` exposes the database endpoint to the public internet.",
                Severity::High,
                Category::Security,
                Lang::Terraform,
                r"\bpublicly_accessible\s*=\s*true\b",
                "Set `publicly_accessible = false` and place databases in private subnets.",
            ),
            (
                "TF006",
                "EC2 IMDSv1 Allowed (Terraform)",
                "`http_tokens = \"optional\"` allows SSRF attacks to steal instance credentials via IMDSv1.",
                Severity::High,
                Category::Security,
                Lang::Terraform,
                r#"\bhttp_tokens\s*=\s*"optional""#,
                "Enforce IMDSv2 by setting `http_tokens = \"required\"`.",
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
            (
                "CFG004",
                "GitHub Actions Script Injection (CI/CD)",
                "Interpolating untrusted `github.event.*` expressions directly in shell scripts allows RCE.",
                Severity::Critical,
                Category::Security,
                Lang::Yaml,
                r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|commits|review)\.[^}]+\}\}",
                "Pass `${{ github.event.* }}` through an `env:` variable and quote `\"$VAR\"` in shell.",
            ),
            (
                "CFG005",
                "Unpinned GitHub Action Branch Ref (CI/CD)",
                "Referencing `@main` or `@master` allows upstream supply-chain compromise.",
                Severity::Medium,
                Category::Security,
                Lang::Yaml,
                r"^\s*(?:-\s*)?uses\s*:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?:main|master)\s*$",
                "Pin third-party GitHub Actions to a full 40-char commit SHA.",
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

        let mut rules_by_lang: std::collections::HashMap<Lang, Vec<LineRule>> =
            std::collections::HashMap::new();
        for (id, title, message, severity, category, lang, pattern, suggestion) in specs {
            rules_by_lang.entry(lang).or_default().push(LineRule {
                id,
                title,
                message,
                severity,
                category,
                regex: Regex::new(pattern).expect("valid lang regex"),
                suggestion,
            });
        }

        Self {
            rules_by_lang,
            go_open_re: Regex::new(r"\b(?:os\.Open|sql\.Open|http\.Get)\s*\(").unwrap(),
            go_close_re: Regex::new(r"\bdefer\s+[^\n]*\.Close\s*\(").unwrap(),
        }
    }

    pub fn scan_file(&self, file: &ScannedFile) -> Vec<Finding> {
        let lang = detect_lang(&file.rel_path);
        if lang == Lang::Other {
            return Vec::new();
        }
        let Some(lang_rules) = self.rules_by_lang.get(&lang) else {
            return Vec::new();
        };

        let mut findings = Vec::new();

        for (idx, line) in file.content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.contains("quell-ignore") {
                continue;
            }
            if is_comment_line(lang, trimmed) {
                continue;
            }

            for rule in lang_rules {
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
