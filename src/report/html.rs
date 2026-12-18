use crate::model::ScanReport;
use std::fs;
use std::path::Path;

pub fn write_html(report: &ScanReport, out_path: &Path) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
        }
    }

    let raw_json =
        serde_json::to_string(report).map_err(|e| format!("failed to serialize report: {e}"))?;
    let safe_json = raw_json.replace("</", "<\\/");

    let html = HTML_TEMPLATE.replace("__QUELL_REPORT_JSON__", &safe_json);
    fs::write(out_path, html)
        .map_err(|e| format!("failed to write HTML report {}: {e}", out_path.display()))
}

const HTML_TEMPLATE: &str = r##"<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>quell — Code Quality &amp; Security Report</title>
<style>
  :root, [data-theme="light"] {
    --bg: #f6f8fa; --surface: #ffffff; --surface-2: #f1f5f9; --border: #e2e8f0;
    --text: #0f172a; --text-2: #334155; --muted: #64748b; --accent: #2563eb; --accent-fg: #ffffff;
    --pass: #15803d; --pass-bg: #dcfce7; --pass-bd: #86efac;
    --fail: #b91c1c; --fail-bg: #fee2e2; --fail-bd: #fca5a5;
    --crit: #dc2626; --crit-bg: #fef2f2;
    --high: #ea580c; --high-bg: #fff7ed;
    --med: #ca8a04; --med-bg: #fefce8;
    --low: #0284c7; --low-bg: #f0f9ff;
    --dup: #7c3aed; --dup-bg: #f5f3ff;
    --code-bg: #f8fafc; --code-gutter: #f1f5f9; --code-hl: rgba(239, 68, 68, 0.11);
    --code-hl-bar: #ef4444; --code-dup-hl: rgba(124, 58, 237, 0.08); --code-dup-bar: #7c3aed;
    --code-text: #1e293b;
    --tok-kw: #7c3aed; --tok-str: #047857; --tok-num: #b45309; --tok-com: #94a3b8;
    --tok-fn: #1d4ed8; --tok-type: #0f766e;
    --shadow: 0 1px 2px rgba(15, 23, 42, 0.05);
  }
  [data-theme="dark"] {
    --bg: #0d1117; --surface: #161b22; --surface-2: #1f2630; --border: #30363d;
    --text: #e6edf3; --text-2: #c9d1d9; --muted: #8b949e; --accent: #58a6ff; --accent-fg: #0d1117;
    --pass: #3fb950; --pass-bg: rgba(46,160,67,.15); --pass-bd: rgba(63,185,80,.4);
    --fail: #f85149; --fail-bg: rgba(248,81,73,.12); --fail-bd: rgba(248,81,73,.4);
    --crit: #f85149; --crit-bg: rgba(248,81,73,.14);
    --high: #f0883e; --high-bg: rgba(240,136,62,.14);
    --med: #d29922; --med-bg: rgba(210,153,34,.14);
    --low: #58a6ff; --low-bg: rgba(88,166,255,.14);
    --dup: #a78bfa; --dup-bg: rgba(167,139,250,.14);
    --code-bg: #0b0f14; --code-gutter: #121820; --code-hl: rgba(248, 81, 73, 0.15);
    --code-hl-bar: #f85149; --code-dup-hl: rgba(167, 139, 250, 0.10); --code-dup-bar: #a78bfa;
    --code-text: #e6edf3;
    --tok-kw: #d2a8ff; --tok-str: #a5d6ff; --tok-num: #79c0ff; --tok-com: #8b949e;
    --tok-fn: #7ee787; --tok-type: #ffa657;
    --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.5; -webkit-font-smoothing: antialiased;
  }
  .topbar {
    position: sticky; top: 0; z-index: 20; background: var(--surface);
    border-bottom: 1px solid var(--border); backdrop-filter: blur(8px);
  }
  .topbar-inner {
    max-width: 1240px; margin: 0 auto; padding: 12px 20px;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .grade {
    width: 38px; height: 38px; border-radius: 10px; display: grid; place-items: center;
    font-weight: 800; font-size: 18px; border: 1.5px solid var(--border); background: var(--surface-2);
  }
  .grade.A { color: var(--pass); background: var(--pass-bg); border-color: var(--pass-bd); }
  .grade.B { color: #65a30d; }
  .grade.C { color: var(--med); background: var(--med-bg); }
  .grade.D { color: var(--high); background: var(--high-bg); }
  .grade.E { color: var(--crit); background: var(--crit-bg); border-color: var(--fail-bd); }
  .brand-title { display: flex; align-items: center; gap: 10px; }
  .brand-title h1 { margin: 0; font-size: 18px; font-weight: 700; letter-spacing: -0.02em; }
  .meta { color: var(--muted); font-size: 12px; }
  .pill {
    display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px;
    border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .03em;
  }
  .pill.pass { background: var(--pass-bg); color: var(--pass); border: 1px solid var(--pass-bd); }
  .pill.fail { background: var(--fail-bg); color: var(--fail); border: 1px solid var(--fail-bd); }
  .actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .btn {
    background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 11px; font-size: 12px; font-weight: 600; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px; transition: border-color .12s, background .12s;
  }
  .btn:hover { border-color: var(--accent); color: var(--accent); }
  .btn.primary { background: var(--accent); color: var(--accent-fg); border-color: var(--accent); }
  .btn.primary:hover { opacity: 0.92; color: var(--accent-fg); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .wrap { max-width: 1240px; margin: 0 auto; padding: 20px 20px 72px; }

  .gate-banner {
    background: var(--fail-bg); border: 1px solid var(--fail-bd); border-radius: 10px;
    padding: 12px 16px; margin-bottom: 16px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center;
  }
  .gate-banner strong { color: var(--fail); font-size: 13px; }
  .gate-chips { display: flex; flex-wrap: wrap; gap: 8px; }
  .gate-chip {
    background: var(--surface); border: 1px solid var(--fail-bd); color: var(--text-2);
    border-radius: 6px; padding: 2px 8px; font-size: 12px; font-weight: 500;
  }

  .summary-grid {
    display: grid; grid-template-columns: 1.5fr repeat(4, 1fr); gap: 12px; margin-bottom: 18px;
  }
  @media (max-width: 900px) { .summary-grid { grid-template-columns: repeat(2, 1fr); } }
  .card {
    background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
    padding: 14px 16px; box-shadow: var(--shadow);
  }
  .card .label { font-size: 11px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
  .card .value { font-size: 26px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; }
  .card .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }

  .progress-wrap { margin-top: 8px; }
  .progress-track { height: 8px; background: var(--surface-2); border-radius: 999px; overflow: hidden; border: 1px solid var(--border); }
  .progress-fill { height: 100%; background: var(--pass); transition: width .2s ease; }
  .sev-bar { display: flex; height: 6px; border-radius: 999px; overflow: hidden; gap: 2px; margin-top: 8px; background: var(--surface-2); }
  .sev-seg-crit { background: var(--crit); }
  .sev-seg-high { background: var(--high); }
  .sev-seg-med { background: var(--med); }
  .sev-seg-low { background: var(--low); }

  .tabs-row {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 10px; border-bottom: 1px solid var(--border); margin-bottom: 14px;
  }
  .tabs { display: flex; gap: 4px; }
  .tab {
    background: none; border: none; color: var(--muted); padding: 9px 14px;
    font-size: 13px; font-weight: 600; cursor: pointer; border-bottom: 2px solid transparent;
  }
  .tab.active { color: var(--text); border-bottom-color: var(--accent); }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; align-items: center; }
  input[type="search"], select {
    background: var(--surface); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 11px; font-size: 13px;
  }
  input[type="search"] { flex: 1; min-width: 200px; }
  label.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-2); cursor: pointer; }

  .finding, .dup-card {
    background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border);
    border-radius: 10px; padding: 14px 16px; margin-bottom: 12px; box-shadow: var(--shadow);
    transition: opacity .15s ease, border-color .15s ease;
  }
  .finding.sev-border-critical { border-left-color: var(--crit); }
  .finding.sev-border-high { border-left-color: var(--high); }
  .finding.sev-border-medium { border-left-color: var(--med); }
  .finding.sev-border-low, .finding.sev-border-info { border-left-color: var(--low); }
  .dup-card { border-left-color: var(--dup); }
  .finding.is-fixed { opacity: 0.52; }
  .is-selected { outline: 2px solid var(--accent); outline-offset: -1px; }

  .finding-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }
  .sel-check, .fix-check { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; color: var(--muted); cursor: pointer; user-select: none; }
  .badge { font-size: 11px; font-weight: 700; padding: 2px 7px; border-radius: 6px; text-transform: uppercase; }
  .sev-critical { background: var(--crit-bg); color: var(--crit); }
  .sev-high { background: var(--high-bg); color: var(--high); }
  .sev-medium { background: var(--med-bg); color: var(--med); }
  .sev-low, .sev-info { background: var(--low-bg); color: var(--low); }
  .sev-dup { background: var(--dup-bg); color: var(--dup); }
  .cat { background: var(--surface-2); color: var(--text-2); border: 1px solid var(--border); font-weight: 600; }
  .effort { background: var(--surface-2); color: var(--muted); font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 6px; }
  .right-tools { margin-left: auto; display: inline-flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .loc-btn {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--accent);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;
    padding: 3px 8px; border-radius: 6px; cursor: pointer;
  }
  .loc-btn:hover { border-color: var(--accent); }
  .msg { font-size: 13.5px; color: var(--text-2); margin: 4px 0 10px; }

  .code-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
    overflow-x: auto; margin-bottom: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; line-height: 1.55;
  }
  .code-head {
    padding: 6px 10px; background: var(--surface-2); border-bottom: 1px solid var(--border);
    font-size: 11.5px; color: var(--text-2); display: flex; justify-content: space-between; align-items: center;
  }
  .code-row { display: flex; min-width: max-content; }
  .code-row.hl { background: var(--code-hl); box-shadow: inset 3px 0 0 var(--code-hl-bar); }
  .code-row.dup-hl { background: var(--code-dup-hl); box-shadow: inset 3px 0 0 var(--code-dup-bar); }
  .code-ln {
    width: 48px; flex: 0 0 48px; text-align: right; padding: 1px 10px 1px 6px;
    background: var(--code-gutter); color: var(--muted); user-select: none;
    border-right: 1px solid var(--border); font-variant-numeric: tabular-nums;
  }
  .code-row.hl .code-ln { color: var(--code-hl-bar); font-weight: 700; }
  .code-row.dup-hl .code-ln { color: var(--code-dup-bar); font-weight: 700; }
  .code-src { padding: 1px 12px; white-space: pre; color: var(--code-text); }
  .t-kw { color: var(--tok-kw); font-weight: 600; }
  .t-str { color: var(--tok-str); }
  .t-num { color: var(--tok-num); }
  .t-com { color: var(--tok-com); font-style: italic; }
  .t-fn { color: var(--tok-fn); }
  .t-type { color: var(--tok-type); }

  .dup-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 8px; }
  @media (max-width: 860px) { .dup-grid { grid-template-columns: 1fr; } }

  .fix-box {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 11px; font-size: 12.5px; color: var(--text-2);
  }
  .fix-box strong { color: var(--text); }

  table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); font-size: 13px; }
  th { background: var(--surface-2); color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
  .empty { text-align: center; padding: 40px; color: var(--muted); background: var(--surface); border-radius: 10px; border: 1px solid var(--border); }
  .hidden { display: none; }
  .toast {
    position: fixed; bottom: 20px; right: 20px; z-index: 50;
    background: var(--text); color: var(--bg); padding: 10px 16px; border-radius: 10px;
    font-size: 13px; font-weight: 600; box-shadow: 0 8px 24px rgba(0,0,0,0.25);
    opacity: 0; pointer-events: none; transform: translateY(8px); transition: all .18s ease;
  }
  .toast.show { opacity: 1; transform: translateY(0); }
</style>
</head>
<body>
<div id="app"></div>
<div id="toast" class="toast"></div>
<script id="quell-data" type="application/json">__QUELL_REPORT_JSON__</script>
<script>
const report = JSON.parse(document.getElementById('quell-data').textContent);
const esc = (s) => String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));

const THEME_KEY = 'quell_theme';
const FIXED_KEY = 'quell_fixed_' + report.root;
let theme = localStorage.getItem(THEME_KEY) || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
document.documentElement.setAttribute('data-theme', theme);

let fixedSet = new Set(JSON.parse(localStorage.getItem(FIXED_KEY) || '[]'));
let selectedFindings = new Set();
let selectedDups = new Set();
let expandedDups = new Set([0]); // expand first duplicate by default so user sees code right away
let activeTab = 'findings';
let query = '';
let sevFilter = 'all';
let catFilter = 'all';
let hideFixed = false;

const findingKey = (f) => `${f.rule_id}|${f.file}|${f.line}|${f.column}`;

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.remove('show'), 2200);
}

async function copyText(text, toastMsg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(toastMsg);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast(toastMsg);
  }
}

function fmtEffort(mins) {
  if (!mins) return '0m';
  if (mins < 60) return `${mins}m`;
  const h = Math.floor(mins / 60);
  const m = mins % 60;
  return m ? `${h}h ${m}m` : `${h}h`;
}

const KW_SET = new Set([
  'const','let','var','function','return','if','else','for','while','try','catch','finally','throw','new',
  'import','export','from','default','async','await','class','interface','type','enum','extends','implements',
  'true','false','null','undefined','def','pass','lambda','with','as','in','not','and','or','None','True','False',
  'func','package','defer','go','struct','pub','fn','use','mod','mut','unsafe','impl','match',
  'public','private','protected','void','static','final','FROM','RUN','ENV','ARG','USER','COPY','WORKDIR',
  'resource','variable','output','provider','data','module','echo','require','include'
]);

function highlightCode(line) {
  const tokens = [];
  const re = /(\/\/.*$|#.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b(?=\s*\()|\b[A-Z][A-Za-z0-9_]*\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;
  let last = 0, m;
  while ((m = re.exec(line)) !== null) {
    if (m.index > last) tokens.push(esc(line.slice(last, m.index)));
    const tok = m[0];
    if (tok.startsWith('//') || tok.startsWith('#')) tokens.push(`<span class="t-com">${esc(tok)}</span>`);
    else if (tok[0] === '"' || tok[0] === "'" || tok[0] === '`') tokens.push(`<span class="t-str">${esc(tok)}</span>`);
    else if (/^\d/.test(tok)) tokens.push(`<span class="t-num">${esc(tok)}</span>`);
    else if (KW_SET.has(tok)) tokens.push(`<span class="t-kw">${esc(tok)}</span>`);
    else if (/^[A-Z]/.test(tok)) tokens.push(`<span class="t-type">${esc(tok)}</span>`);
    else if (line[m.index + tok.length] === '(') tokens.push(`<span class="t-fn">${esc(tok)}</span>`);
    else tokens.push(esc(tok));
    last = m.index + tok.length;
  }
  if (last < line.length) tokens.push(esc(line.slice(last)));
  return tokens.join('');
}

function renderCodeBlock(lines, cls = 'hl', header = '') {
  if (!lines || !lines.length) return '';
  return `<div class="code-box">${header ? `<div class="code-head">${header}</div>` : ''}${lines.map(c =>
    `<div class="code-row ${c.highlight ? cls : ''}"><span class="code-ln">${c.line}</span><span class="code-src">${highlightCode(c.text)}</span></div>`
  ).join('')}</div>`;
}

function buildAiPrompt(findingsList, dupsList) {
  const total = findingsList.length + dupsList.length;
  const lines = [
    `Fix the following ${total} code quality / security issue(s) detected by \`quell\` in repository \`${report.root}\`:`,
    ''
  ];
  let num = 1;
  for (const f of findingsList) {
    lines.push(`### ${num++}. [${f.severity.toUpperCase()}] ${f.rule_id} — ${f.title}`);
    lines.push(`- **File Location:** \`${f.file}:${f.line}:${f.column}\``);
    lines.push(`- **Category:** ${f.category}`);
    lines.push(`- **Problem:** ${f.message}`);
    const ctx = (f.code_context && f.code_context.length)
      ? f.code_context
      : (f.snippet ? [{ line: f.line, text: f.snippet, highlight: true }] : []);
    if (ctx.length) {
      lines.push(`- **Source Code:**`);
      lines.push('```');
      for (const c of ctx) {
        lines.push(`${c.highlight ? '>' : ' '} ${c.line} | ${c.text}`);
      }
      lines.push('```');
    }
    lines.push(`- **Required Fix:** ${f.suggestion}`);
    lines.push('');
  }
  for (const d of dupsList) {
    const fnInfoA = d.function_a ? ` (in function \`${d.function_a}\`)` : '';
    const fnInfoB = d.function_b ? ` (in function \`${d.function_b}\`)` : '';
    lines.push(`### ${num++}. [DUPLICATION] ${d.lines} duplicated lines — Refactor & Reuse`);
    lines.push(`- **Location A:** \`${d.file_a}:${d.start_line_a}-${d.end_line_a}\`${fnInfoA}`);
    lines.push(`- **Location B:** \`${d.file_b}:${d.start_line_b}-${d.end_line_b}\`${fnInfoB}`);
    lines.push(`- **Problem:** ${d.lines} lines of duplicated logic across two locations.`);
    if (d.code_a && d.code_a.length) {
      lines.push(`- **Duplicated Source Code (\`${d.file_a}:${d.start_line_a}-${d.end_line_a}\`):**`);
      lines.push('```');
      for (const c of d.code_a) lines.push(`${c.line} | ${c.text}`);
      lines.push('```');
    }
    lines.push(`- **Required Fix:** ${d.suggestion || 'Extract the duplicated logic into a single reusable helper function and call it from both locations.'}`);
    lines.push('');
  }
  lines.push('**Constraints:**');
  lines.push('- Only edit the files listed above (unless extracting a shared helper for duplicated code).');
  lines.push('- Preserve existing behavior, public APIs, and TypeScript/language types.');
  lines.push('- Never hardcode secrets or log sensitive data (passwords, tokens, CVV, PAN).');
  return lines.join('\n');
}

function getFilteredFindings() {
  return report.findings.filter(f => {
    if (hideFixed && fixedSet.has(findingKey(f))) return false;
    if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
    if (catFilter !== 'all' && f.category !== catFilter) return false;
    if (query) {
      const q = query.toLowerCase();
      return (f.file + ' ' + f.rule_id + ' ' + f.title + ' ' + f.message).toLowerCase().includes(q);
    }
    return true;
  });
}

function render() {
  const s = report.summary;
  const total = report.findings.length;
  const fixedCount = report.findings.filter(f => fixedSet.has(findingKey(f))).length;
  const remainingEffort = report.findings
    .filter(f => !fixedSet.has(findingKey(f)))
    .reduce((acc, f) => acc + (f.effort_mins || 10), 0);
  const pct = total ? Math.round((fixedCount / total) * 100) : 100;

  const secrets = (s.by_category.secret || 0);
  const security = (s.by_category.security || 0) + (s.by_category.data_leak || 0) + (s.by_category.resource_leak || 0);
  const crit = s.by_severity.critical || 0;
  const high = s.by_severity.high || 0;
  const med = s.by_severity.medium || 0;
  const low = (s.by_severity.low || 0) + (s.by_severity.info || 0);

  const filtered = getFilteredFindings();
  const totalSelected = selectedFindings.size + selectedDups.size;

  const gateHtml = report.quality_gate.passed ? '' : `
    <div class="gate-banner">
      <strong>Quality Gate Failed</strong>
      <div class="gate-chips">${report.quality_gate.failures.map(x => `<span class="gate-chip">${esc(x)}</span>`).join('')}</div>
    </div>`;

  const findingsHtml = filtered.length === 0
    ? `<div class="empty">No findings match the current filter.</div>`
    : filtered.map((f, idx) => {
      const key = findingKey(f);
      const isFixed = fixedSet.has(key);
      const isSel = selectedFindings.has(key);
      const ctx = (f.code_context && f.code_context.length)
        ? f.code_context
        : (f.snippet ? [{ line: f.line, text: f.snippet, highlight: true }] : []);
      return `
      <div class="finding sev-border-${esc(f.severity)} ${isFixed ? 'is-fixed' : ''} ${isSel ? 'is-selected' : ''}">
        <div class="finding-top">
          <label class="sel-check" title="Select for AI prompt"><input type="checkbox" class="sel-f-cb" data-key="${esc(key)}" ${isSel ? 'checked' : ''} />Select</label>
          <span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span>
          <span class="badge cat">${esc(f.category.replace('_', ' '))}</span>
          <strong>${esc(f.rule_id)}</strong>
          <span>${esc(f.title)}</span>
          <span class="effort">~${f.effort_mins || 10}m fix</span>
          <div class="right-tools">
            <label class="fix-check"><input type="checkbox" class="fx-cb" data-key="${esc(key)}" ${isFixed ? 'checked' : ''} />${isFixed ? 'Fixed' : 'Mark fixed'}</label>
            <button class="btn copy-ai-f" data-idx="${idx}" title="Copy AI fix prompt for this issue">✨ Copy AI Prompt</button>
            <button class="loc-btn" data-copy="${esc(f.file)}:${f.line}" title="Copy file:line">${esc(f.file)}:${f.line}:${f.column}</button>
          </div>
        </div>
        <div class="msg">${esc(f.message)}</div>
        ${renderCodeBlock(ctx, 'hl')}
        <div class="fix-box"><strong>How to fix:</strong> ${esc(f.suggestion)}</div>
      </div>`;
    }).join('');

  const dupsHtml = report.duplicates.length === 0
    ? `<div class="empty">No duplicated blocks detected.</div>`
    : report.duplicates.map((d, idx) => {
      const isOpen = expandedDups.has(idx);
      const isSel = selectedDups.has(idx);
      const fnLabel = (d.function_a && d.function_b)
        ? `<span class="badge cat">Reuse: ${esc(d.function_a)} &harr; ${esc(d.function_b)}</span>`
        : '';
      return `
      <div class="dup-card ${isSel ? 'is-selected' : ''}">
        <div class="finding-top">
          <label class="sel-check"><input type="checkbox" class="sel-d-cb" data-idx="${idx}" ${isSel ? 'checked' : ''} />Select</label>
          <span class="badge sev-dup">${d.lines} duplicated lines</span>
          ${fnLabel}
          <strong><code>${esc(d.file_a)}:${d.start_line_a}-${d.end_line_a}</code> &harr; <code>${esc(d.file_b)}:${d.start_line_b}-${d.end_line_b}</code></strong>
          <div class="right-tools">
            <button class="btn toggle-dup" data-idx="${idx}">${isOpen ? 'Hide Code' : 'Show Code'}</button>
            <button class="btn copy-ai-d" data-idx="${idx}">✨ Copy AI Prompt</button>
          </div>
        </div>
        <div class="fix-box" style="margin-top:6px"><strong>Refactor suggestion:</strong> ${esc(d.suggestion || 'Extract duplicated logic into a shared helper function.')}</div>
        ${isOpen ? `
          <div class="dup-grid">
            ${renderCodeBlock(d.code_a, 'dup-hl', `<span><strong>A:</strong> ${esc(d.file_a)}:${d.start_line_a}-${d.end_line_a}</span><span>${d.function_a ? esc(d.function_a) + '()' : ''}</span>`)}
            ${renderCodeBlock(d.code_b, 'dup-hl', `<span><strong>B:</strong> ${esc(d.file_b)}:${d.start_line_b}-${d.end_line_b}</span><span>${d.function_b ? esc(d.function_b) + '()' : ''}</span>`)}
          </div>` : ''}
      </div>`;
    }).join('');

  const filesHtml = `
    <table>
      <thead><tr><th>File</th><th>Lines</th><th>Code</th><th>Functions</th><th>Max Complexity</th><th>Issues</th></tr></thead>
      <tbody>
        ${report.files.map(f => `
          <tr>
            <td><code>${esc(f.path)}</code></td>
            <td>${f.lines}</td>
            <td>${f.code_lines}</td>
            <td>${f.functions}</td>
            <td>${f.max_complexity}</td>
            <td><strong>${f.issues}</strong></td>
          </tr>`).join('')}
      </tbody>
    </table>`;

  document.getElementById('app').innerHTML = `
    <div class="topbar">
      <div class="topbar-inner">
        <div class="brand">
          <div class="grade ${esc(s.grade)}">${esc(s.grade)}</div>
          <div>
            <div class="brand-title">
              <h1>quell</h1>
              <span class="pill ${report.quality_gate.passed ? 'pass' : 'fail'}">${report.quality_gate.passed ? 'Gate Passed' : 'Gate Failed'}</span>
            </div>
            <div class="meta">${esc(report.root)} &middot; ${s.files_scanned} files &middot; ${s.total_lines} lines &middot; ${s.duration_ms}ms</div>
          </div>
        </div>
        <div class="actions">
          <button class="btn primary" id="copySelectedBtn" ${totalSelected ? '' : 'disabled'}>✨ Copy AI Fix Prompt (${totalSelected})</button>
          <button class="btn" id="themeBtn">${theme === 'dark' ? '☀️ Light' : '🌙 Dark'}</button>
        </div>
      </div>
    </div>
    <div class="wrap">
      ${gateHtml}
      <div class="summary-grid">
        <div class="card">
          <div class="label">Remediation Progress</div>
          <div class="value">${fixedCount} / ${total} <span style="font-size:14px;color:var(--muted);font-weight:600">fixed (${pct}%)</span></div>
          <div class="sub">Remaining fix effort: <strong>${fmtEffort(remainingEffort)}</strong> &middot; ${s.quick_wins || 0} quick wins (&le;10m)</div>
          <div class="progress-wrap"><div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div></div>
        </div>
        <div class="card">
          <div class="label">Secrets</div>
          <div class="value" style="color:${secrets ? 'var(--crit)' : 'var(--pass)'}">${secrets}</div>
          <div class="sub">Credentials &amp; keys</div>
        </div>
        <div class="card">
          <div class="label">Security &amp; Leaks</div>
          <div class="value" style="color:${security ? 'var(--high)' : 'var(--pass)'}">${security}</div>
          <div class="sub">OWASP / PCI / resources</div>
        </div>
        <div class="card">
          <div class="label">Severity Mix</div>
          <div class="value">${s.total_issues}</div>
          <div class="sev-bar">
            ${crit ? `<div class="sev-seg-crit" style="flex:${crit}"></div>` : ''}
            ${high ? `<div class="sev-seg-high" style="flex:${high}"></div>` : ''}
            ${med ? `<div class="sev-seg-med" style="flex:${med}"></div>` : ''}
            ${low ? `<div class="sev-seg-low" style="flex:${low}"></div>` : ''}
          </div>
          <div class="sub">C:${crit} &middot; H:${high} &middot; M:${med} &middot; L:${low}</div>
        </div>
        <div class="card">
          <div class="label">Duplication</div>
          <div class="value">${s.duplication_percent.toFixed(1)}%</div>
          <div class="sub">${report.duplicates.length} block(s) &middot; ${s.duplicated_lines} lines</div>
        </div>
      </div>

      <div class="tabs-row">
        <div class="tabs">
          <button class="tab ${activeTab === 'findings' ? 'active' : ''}" data-tab="findings">Findings (${report.findings.length})</button>
          <button class="tab ${activeTab === 'duplicates' ? 'active' : ''}" data-tab="duplicates">Duplicates (${report.duplicates.length})</button>
          <button class="tab ${activeTab === 'files' ? 'active' : ''}" data-tab="files">Files (${report.files.length})</button>
        </div>
        <div class="actions">
          ${activeTab === 'findings' ? `<button class="btn" id="selAllFindings">Select All (${filtered.length})</button>` : ''}
          ${activeTab === 'duplicates' && report.duplicates.length ? `<button class="btn" id="selAllDups">Select All (${report.duplicates.length})</button><button class="btn" id="toggleAllDups">${expandedDups.size === report.duplicates.length ? 'Collapse All Code' : 'Expand All Code'}</button>` : ''}
          ${totalSelected ? `<button class="btn" id="clearSel">Clear Selected (${totalSelected})</button>` : ''}
          ${fixedCount ? `<button class="btn" id="resetFixed">Reset Fixed (${fixedCount})</button>` : ''}
        </div>
      </div>

      <div class="${activeTab === 'findings' ? '' : 'hidden'}">
        <div class="controls">
          <input id="q" type="search" placeholder="Search file, rule ID, or message..." value="${esc(query)}" />
          <select id="sev">
            <option value="all">All severities</option>
            <option value="critical" ${sevFilter==='critical'?'selected':''}>Critical</option>
            <option value="high" ${sevFilter==='high'?'selected':''}>High</option>
            <option value="medium" ${sevFilter==='medium'?'selected':''}>Medium</option>
            <option value="low" ${sevFilter==='low'?'selected':''}>Low</option>
          </select>
          <select id="cat">
            <option value="all">All categories</option>
            <option value="secret" ${catFilter==='secret'?'selected':''}>Secret</option>
            <option value="security" ${catFilter==='security'?'selected':''}>Security</option>
            <option value="data_leak" ${catFilter==='data_leak'?'selected':''}>Data Leak</option>
            <option value="resource_leak" ${catFilter==='resource_leak'?'selected':''}>Resource Leak</option>
            <option value="complexity" ${catFilter==='complexity'?'selected':''}>Complexity</option>
            <option value="smell" ${catFilter==='smell'?'selected':''}>Smell</option>
          </select>
          <label class="toggle"><input type="checkbox" id="hideFixedCb" ${hideFixed ? 'checked' : ''} /> Hide fixed</label>
        </div>
        ${findingsHtml}
      </div>
      <div class="${activeTab === 'duplicates' ? '' : 'hidden'}">${dupsHtml}</div>
      <div class="${activeTab === 'files' ? '' : 'hidden'}">${filesHtml}</div>
    </div>
  `;

  document.getElementById('themeBtn').onclick = () => {
    theme = theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem(THEME_KEY, theme);
    document.documentElement.setAttribute('data-theme', theme);
    render();
  };
  document.getElementById('copySelectedBtn').onclick = () => {
    const fList = report.findings.filter(f => selectedFindings.has(findingKey(f)));
    const dList = report.duplicates.filter((_, i) => selectedDups.has(i));
    if (!fList.length && !dList.length) return;
    copyText(buildAiPrompt(fList, dList), `Copied AI Fix Prompt for ${fList.length + dList.length} item(s)!`);
  };
  document.querySelectorAll('.tab').forEach(btn => {
    btn.onclick = () => { activeTab = btn.dataset.tab; render(); };
  });
  document.querySelectorAll('.sel-f-cb').forEach(cb => {
    cb.onchange = () => {
      const k = cb.dataset.key;
      if (cb.checked) selectedFindings.add(k); else selectedFindings.delete(k);
      render();
    };
  });
  document.querySelectorAll('.sel-d-cb').forEach(cb => {
    cb.onchange = () => {
      const i = Number(cb.dataset.idx);
      if (cb.checked) selectedDups.add(i); else selectedDups.delete(i);
      render();
    };
  });
  document.querySelectorAll('.fx-cb').forEach(cb => {
    cb.onchange = () => {
      const k = cb.dataset.key;
      if (cb.checked) fixedSet.add(k); else fixedSet.delete(k);
      localStorage.setItem(FIXED_KEY, JSON.stringify([...fixedSet]));
      render();
    };
  });
  document.querySelectorAll('.copy-ai-f').forEach(btn => {
    btn.onclick = () => {
      const f = filtered[Number(btn.dataset.idx)];
      copyText(buildAiPrompt([f], []), `Copied AI Fix Prompt for ${f.rule_id} (${f.file}:${f.line})!`);
    };
  });
  document.querySelectorAll('.copy-ai-d').forEach(btn => {
    btn.onclick = () => {
      const d = report.duplicates[Number(btn.dataset.idx)];
      copyText(buildAiPrompt([], [d]), `Copied AI Refactor Prompt for ${d.file_a} <-> ${d.file_b}!`);
    };
  });
  document.querySelectorAll('.toggle-dup').forEach(btn => {
    btn.onclick = () => {
      const i = Number(btn.dataset.idx);
      if (expandedDups.has(i)) expandedDups.delete(i); else expandedDups.add(i);
      render();
    };
  });
  document.querySelectorAll('.loc-btn').forEach(btn => {
    btn.onclick = () => copyText(btn.dataset.copy, `Copied ${btn.dataset.copy}`);
  });
  const selAllF = document.getElementById('selAllFindings');
  if (selAllF) selAllF.onclick = () => { filtered.forEach(f => selectedFindings.add(findingKey(f))); render(); };
  const selAllD = document.getElementById('selAllDups');
  if (selAllD) selAllD.onclick = () => { report.duplicates.forEach((_, i) => selectedDups.add(i)); render(); };
  const togAllD = document.getElementById('toggleAllDups');
  if (togAllD) togAllD.onclick = () => {
    if (expandedDups.size === report.duplicates.length) expandedDups.clear();
    else report.duplicates.forEach((_, i) => expandedDups.add(i));
    render();
  };
  const clearSel = document.getElementById('clearSel');
  if (clearSel) clearSel.onclick = () => { selectedFindings.clear(); selectedDups.clear(); render(); };
  const resetBtn = document.getElementById('resetFixed');
  if (resetBtn) resetBtn.onclick = () => { fixedSet.clear(); localStorage.removeItem(FIXED_KEY); render(); };
  const qEl = document.getElementById('q');
  if (qEl) qEl.oninput = (e) => { query = e.target.value; render(); const el = document.getElementById('q'); el.focus(); el.setSelectionRange(el.value.length, el.value.length); };
  const sEl = document.getElementById('sev');
  if (sEl) sEl.onchange = (e) => { sevFilter = e.target.value; render(); };
  const cEl = document.getElementById('cat');
  if (cEl) cEl.onchange = (e) => { catFilter = e.target.value; render(); };
  const hfEl = document.getElementById('hideFixedCb');
  if (hfEl) hfEl.onchange = (e) => { hideFixed = e.target.checked; render(); };
}
render();
</script>
</body>
</html>
"##;
