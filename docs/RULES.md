# `quell` Rules Reference

Complete reference of every check `quell` runs across secrets, JS/TS/React AST, multi-language security, infrastructure, dependencies, duplication, and coverage.

Disable any rule via `disabled_rules` in `quell.json` or `--disable-rule ID1,ID2`, or suppress a single line with `// quell-ignore` (or `# quell-ignore`).

---

## 1. Secret & PCI-DSS Leakage (`SEC001`–`SEC033`)

Runs on **all text and config files** using an Aho-Corasick pre-filter, linear-time regex (ReDoS-proof), Shannon entropy filtering, placeholder filtering, and automatic secret masking in every output (terminal, HTML, JSON, SARIF, and neighbor-line contexts).

| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `SEC001` | Critical | AWS Access Key ID (`AKIA...`, `ASIA...`) |
| `SEC002` | Critical | GitHub Token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) |
| `SEC003` | Critical | Stripe Live Secret / Restricted Key (`sk_live_`, `rk_live_`) |
| `SEC004` | Critical | Slack OAuth Token (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`) |
| `SEC005` | Critical | Private Key Block (`-----BEGIN ... PRIVATE KEY-----`) |
| `SEC006` | High | Google / Firebase API Key (`AIza...`) |
| `SEC007` | Critical | AI Provider API Key (`sk-ant-`, `sk-proj-`) |
| `SEC008` | High | Hardcoded JWT Token (`eyJ...`) |
| `SEC009` | Critical | Database URL with Embedded Credentials (`postgres://`, `mongodb+srv://`, `mysql://`, `redis://`) |
| `SEC010` | High | Generic Hardcoded Secret Assignment (`password`, `secret`, `api_key`, `access_token`, `private_key`, etc.) |
| `SEC011` | Critical | GitLab Token (`glpat-`, `glrt-`) |
| `SEC012` | Critical | npm Access Token (`npm_`) |
| `SEC013` | Critical | PyPI API Token (`pypi-`) |
| `SEC014` | Critical | SendGrid API Key (`SG....`) |
| `SEC015` | High | Slack Webhook URL (`hooks.slack.com/services/...`) |
| `SEC016` | High | Discord Webhook URL (`discord.com/api/webhooks/...`) |
| `SEC017` | Critical | HuggingFace Token (`hf_`) |
| `SEC018` | Critical | SaaS / Platform Token (`sbp_`, `lin_api_`, `ghr_`) |
| `SEC019` | Critical | Azure Storage Account Key (`AccountKey=...`) |
| `SEC020` | High | URL Embedded Basic Auth (`https://user:pass@host`) |
| `SEC021` | High | Hardcoded Bearer Token (`Bearer ...`) |
| `SEC022` | High | GCP Service Account `private_key_id` |
| `SEC023` | Critical | Stripe Webhook Signing Secret (`whsec_...`) |
| `SEC024` | Critical | Payment Gateway Keys (Square `sq0csp-`/`sq0atp-`, Razorpay `rzp_live_`, Adyen `AQExhmfx`) |
| `SEC025` | Critical | Hardcoded Credit Card Number (PAN / PCI-DSS) with **Luhn checksum** validation (ignores sandbox test cards like `4242...`) |
| `SEC026` | Critical | DigitalOcean API Token (`dop_v1_`, `doo_v1_`, `dor_v1_`) |
| `SEC027` | Critical | Shopify Access Token (`shpat_`, `shpca_`, `shppa_`, `shpss_`) |
| `SEC028` | Critical | Observability Token (New Relic `NRAK-`, Sentry `sntrys_`) |
| `SEC029` | Critical | Secret Manager / Platform Token (Postman `PMAK-`, Vault `hvs.`, Doppler `dp.st.`, PlanetScale `pscale_tkn_`) |
| `SEC030` | High | Telegram Bot Token (`<id>:AA...`) |
| `SEC031` | High | Mailgun / Mailchimp API Key (`key-...`, `...-usN`) |
| `SEC032` | Critical | AWS Secret Access Key Assignment (`aws_secret_access_key`) |
| `SEC033` | High | Hardcoded Signing / Encryption / JWT / Session Secret |
| `SEC034` | Critical | Client-Exposed Public Env Secret (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`) |

---

## 2. JavaScript, TypeScript & React AST (`JS001`–`JS025`, `JS101`–`JS120`)

Parsed natively in Rust via `oxc_parser` on `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`.

### Security, Data Leaks & Resource Leaks
| Rule ID | Severity | Category | What It Detects |
| :--- | :--- | :--- | :--- |
| `JS001` | High | Security | `eval()` and `new Function()` dynamic code execution |
| `JS002` | High | Security | XSS sinks: `dangerouslySetInnerHTML`, `.innerHTML`/`.outerHTML` (non-empty), `document.write()` |
| `JS003` | High | Data Leak | `console.*` logging sensitive identifiers (`password`, `token`, `secret`, `apiKey`, `cvv`, `cvc`, `pan`, `ssn`, etc.) |
| `JS004` | High | Security | SQL query template literal interpolation (`` `SELECT ... ${...}` ``) |
| `JS005` | Medium | Security | Plaintext `http://` URLs (excludes `localhost`, `127.0.0.1`, `0.0.0.0`, `w3.org`) |
| `JS006` | Medium | Resource Leak | Unmatched `addEventListener()` or `setInterval()` without cleanup in file |
| `JS007` | High | Data Leak | Sensitive data/tokens stored in `localStorage` or `sessionStorage` |
| `JS008` | High | Data Leak | Stack trace (`.stack`) sent in HTTP response (`res.send`/`res.json`/`res.end`) |
| `JS009` | High | Security | Weak cryptographic hash (`createHash('md5' \| 'sha1')`) |
| `JS010` | High | Security | TLS verification disabled (`rejectUnauthorized: false`) |
| `JS011` | High | Security | Command injection via template interpolation in `exec()` / `execSync()` |
| `JS013` | Medium | Security | React `<a target="_blank">` missing `rel="noopener"` |
| `JS014` | Medium | Resource Leak | React `useEffect` registering listener/timer/subscription without returning a cleanup function |
| `JS015` | Medium | Smell | Array index (`index`/`idx`/`i`) used as React `key` prop |
| `JS016` | High | Security | Non-timing-safe HMAC / webhook signature comparison (`===`/`==` instead of `crypto.timingSafeEqual`) |
| `JS017` | High | Security | Insecure cookie flags (`httpOnly: false`, `secure: false`) |
| `JS018` | High | Data Leak | `postMessage(..., '*')` wildcard target origin |
| `JS019` | High | Security | Unverified `jwt.decode()` instead of `jwt.verify()` |
| `JS020` | High | Security | Prototype pollution (`__proto__` assignment) |
| `JS021` | High | Security | Open redirect (`res.redirect(req.query/params/body)`) |
| `JS022` | High | Security | Insecure CORS wildcard (`origin: '*'` with `credentials: true`) |
| `JS023` | High | Security | Weak `Math.random()` assigned to security/token/OTP/session variable |
| `JS024` | Medium | Security | Dynamic `new RegExp(var)` construction (ReDoS risk) |
| `JS025` | High | Security | `href="javascript:..."` XSS vector in JSX |
| `JS026` | High | Security | Path traversal in `fs.*` calls with `req.params`/`req.query`/`req.body` |
| `JS027` | High | Smell | Conditional React Hook call inside `if`/loop (Rules of Hooks) |
| `JS028` | Medium | Smell | React `useEffect()` missing dependency array |
| `TAINT001` | Critical | Security | Intra-function taint: untrusted input (`req.query`/`body`/`params`) flows into `exec()` / `execSync()` |
| `TAINT002` | Critical | Security | Intra-function taint: untrusted input flows into `.query()` / `.execute()` SQL sink |
| `TAINT003` | Critical | Security | Intra-function taint: untrusted input flows into `.innerHTML` / `.outerHTML` XSS sink |
| `TAINT004` | High | Security | Intra-function taint: untrusted input flows into `.redirect()` (Open Redirect) or `fs.*` (Path Traversal) |
| `TAINT005` | High | Security | Intra-function taint: untrusted input flows into `fetch()` / `axios.get()` (SSRF) |

### Complexity & Code Smells
| Rule ID | Severity | What It Detects |
| :--- | :--- | :--- |
| `JS101` | Medium | Cyclomatic complexity above `max_complexity` (default `15`) |
| `JS102` | Low | Function length above `max_function_lines` (default `80`) |
| `JS103` | Medium | Control-flow nesting depth above `max_nesting` (default `4`) |
| `JS104` | Medium | Empty `catch` block |
| `JS105` | Low | Leftover `debugger` statement |
| `JS106` | Low | Too many function parameters (`> 6`) |
| `JS107` | Low | Legacy `var` declaration |
| `JS108` | Medium | Loose equality (`==` / `!=`, excluding `null`/`undefined`) |
| `JS109` | Low | Unsafe TypeScript `any` type |
| `JS110` | Low | Empty `if {}` or `else {}` block |
| `JS111` | Low | Nested ternary expression |
| `JS112` | Low | Oversized file (`> 500` code lines) |
| `JS113` | Medium | Identical self-comparison (`x === x`) |
| `JS114` | Low | `@ts-ignore` / `@ts-nocheck` suppression |
| `JS115` | Medium | Unreachable code after `return`/`throw`/`break`/`continue` |
| `JS117` | Medium | Assignment inside `if (...)` condition |
| `JS118` | Medium | `new Promise(async ...)` executor anti-pattern |
| `JS119` | Medium | Duplicate object literal keys |
| `JS120` | Low | `switch` statement missing `default:` case |

---

## 3. Multi-Language Security & Code Smells

### Python (`.py`)
- **Security & Leaks:** `PY001` `eval`/`exec`, `PY002` unsafe `pickle`/`yaml.load` (allows `SafeLoader`), `PY003` `subprocess(..., shell=True)`, `PY004` sensitive `print`/`logging`, `PY006` `verify=False` TLS, `PY007` `hashlib.md5`/`sha1`, `PY008` SQLi f-string/`%`/`.format()`, `PY009` `tempfile.mktemp()`, `PY010` `DEBUG = True`/`debug=True`, `PY011` JWT `verify_signature: False`, `PY012` weak `random` for tokens/secrets, `PY013` `render_template_string()` SSTI, `PY014` weak ciphers (`DES`/`ARC4`/`ECB`), `PY015` `os.system`/`os.popen`, `PY016` `extractall()` Zip-Slip, `PY017` `xml.etree` XXE, `PY018` Django `mark_safe()` XSS, `PY019` Django `RawSQL`/`.extra()` SQLi, `PY020` `ALLOWED_HOSTS=['*']`/`@csrf_exempt`, `PY021` `marshal.loads`/`shelve.open` RCE, `PY022` `assert` auth check.
- **Smells:** `PY005` bare `except:`, `PY101` mutable default arg (`def f(x=[])`), `PY102` wildcard `from ... import *`, `PY103` `== None`/`True`/`False`.

### Go (`.go`)
- **Security & Leaks:** `GO001` `InsecureSkipVerify: true`, `GO002` unclosed `os.Open`/`sql.Open`/`http.Get` (missing `defer *.Close()`), `GO003` sensitive `fmt`/`log` print, `GO004` `crypto/md5`/`sha1`, `GO005` `exec.Command("sh", "-c")`, `GO006` SQLi `fmt.Sprintf`/`+`, `GO007` `template.HTML`/`JS`/`URL` XSS bypass, `GO008` `0777` permissions, `GO009` `crypto/des`/`rc4`, `GO010` weak `tls.VersionTLS10`/`11`, `GO011` `http.ListenAndServe` without timeouts, `GO012` HTTP path traversal, `GO013` HTTP SSRF.
- **Smells:** `GO101` `panic()` in prod code, `GO102` empty `if err != nil {}`, `GO103` dot import (`import . "..."`).

### Rust (`.rs`)
- **Security & Leaks:** `RS001` `unsafe {` audit, `RS002` sensitive `println!`/`dbg!`, `RS003` `std::mem::transmute`, `RS004` `Command::new("sh")`, `RS005` SQL `format!()`, `RS006` `danger_accept_invalid_certs(true)`.
- **Smells:** `RS101` unchecked `.unwrap()`, `RS102` `todo!()`/`unimplemented!()`, `RS103` `#[allow(warnings)]`.

### Java / Kotlin (`.java`, `.kt`)
- **Security & Leaks:** `JV001` `printStackTrace()`, `JV002` sensitive `System.out`/logger, `JV003` `MD5`/`SHA-1`, `JV004` SQL `+` concatenation in `executeQuery`/`executeUpdate`, `JV005` `ObjectInputStream`/`readObject()` RCE, `JV006` `Runtime.exec()`, `JV007` XXE XML parser factory, `JV008` `new Random()`, `JV009` `ALLOW_ALL_HOSTNAME_VERIFIER`, `JV010` weak `DES`/`RC4`/`AES/ECB` cipher.
- **Smells:** `JV101` empty `catch`, `JV102` catching broad `Throwable`, `JV103` wildcard `import .*`.

### PHP & Laravel (`.php`, `.blade.php`)
- **Security & Leaks:** `PHP001` `eval`/`shell_exec`/`system`/`passthru`, `PHP002` `unserialize($_...)`, `PHP003` `var_dump`/`print_r`, `PHP004` SQLi `mysqli_query`/`->query`, `PHP005` `include`/`require $_GET`, `PHP006` reflected XSS `echo $_POST`, `PHP007` `md5($`/`sha1($`, `PHP008` `CURLOPT_SSL_VERIFYPEER, false`, `PHP009` weak OpenSSL `DES`/`RC4`/`ECB`, `PHP010` `extract($_...)`, `PHP011` `assert($_...)`, `PHP012` `file_get_contents($_...)` SSRF/LFI, `PHP013` `header("Location: " . $_...)` open redirect, `PHP014` Laravel `DB::raw`/`whereRaw` SQLi, `PHP015` Blade `{!! $var !!}` XSS, `PHP016` weak `rand()`/`mt_rand()`, `PHP017` `display_errors`/`debug => true`.
- **Smells:** `PHP101` `@` error suppression, `PHP102` loose `==`/`!=`, `PHP103` `global $var`.

---

## 4. Infrastructure, Containers & CI/CD

| Format | Rule IDs | What It Detects |
| :--- | :--- | :--- |
| **Dockerfile** | `DK001`–`DK004`, `DK101`–`DK102` | Hardcoded `ENV`/`ARG` secrets, `curl \| sh`, `USER root`, `COPY .env`/keys, unpinned `:latest` image, `ADD` vs `COPY` |
| **Terraform (`.tf`)** | `TF001`–`TF006`, `TF101` | Open `0.0.0.0/0`, `encrypted = false`, IAM `"*"` wildcard, public S3 ACL, `publicly_accessible = true`, EC2 IMDSv1 (`http_tokens = "optional"`), `force_destroy = true` |
| **YAML / K8s / GitHub Actions** | `CFG002`–`CFG005` | `privileged: true`, `allowPrivilegeEscalation: true`, `hostNetwork`/`hostPID: true`, GitHub Actions `${{ github.event.* }}` script injection, unpinned `@main`/`@master` actions |
| **`.env` Files** | `CFG001` | Committed `.env` files with live secret values (ignores `.env.example` / `.env.template`) |

---

## 5. Dependencies, Duplication & Coverage

- **Manifest Hygiene (always on, offline):**
  - `DEP001` (High): unpinned `*` / `latest` or plaintext `http://` / `git+http://` dependency URLs in `package.json` / `composer.json`.
  - `DEP002` (High): suspicious `preinstall`/`install`/`postinstall` scripts running `curl`/`wget`/`sh -c`/`powershell`/`eval`.
- **Opt-In Dependency CVE Audit (`DEP003`, off by default):**
  - Enabled via `"audit_deps": true` in `quell.json`, `--audit-deps`, or `QUELL_AUDIT_DEPS=1`.
  - Parses `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `composer.lock`, `requirements.txt`, `poetry.lock`, `uv.lock`, `Cargo.lock`, `go.mod`, and `pom.xml`, and queries Google's free **OSV.dev** batch API.
- **Copy-Paste Duplication (CPD):**
  - Rolling-hash duplicate block detector across uncompiled source code (excludes tests/stories/mocks/lockfiles/snapshots), detects enclosing function names for reuse suggestions, and displays side-by-side diffs in the HTML report.
- **Code Coverage (`--coverage <lcov.info>`):**
  - Imports standard `lcov.info` (Jest, Vitest, Istanbul, c8, `pytest-cov`, `cargo-llvm-cov`, Go) and enforces `quality_gate.min_coverage_percent`.
