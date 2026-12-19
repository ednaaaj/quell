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
    // `<` -> \u003c (valid JSON): blocks `</script>` AND `<!--<script>` (double-escaped state), which would otherwise swallow the closing tag and blank the report
    let safe_json = raw_json.replace('<', "\\u003c");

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
    --bg: #fbfbfc;
    --surface: #ffffff;
    --surface-2: #f4f5f7;
    --surface-hover: #f9fafb;
    --border: #e5e7eb;
    --border-strong: #d1d5db;
    --text: #111827;
    --text-2: #374151;
    --muted: #6b7280;
    --accent: #111827;
    --accent-hover: #1f2937;
    --accent-fg: #ffffff;
    --link: #2563eb;
    --row-sel: #f5f8ff;
    --row-sel-bar: #2563eb;

    --pass: #15803d;
    --pass-dot: #16a34a;
    --pass-bg: #f0fdf4;
    --pass-bd: #bbf7d0;
    --fail: #b91c1c;
    --fail-dot: #dc2626;
    --fail-bg: #fef2f2;
    --fail-bd: #fecaca;

    --crit: #dc2626;
    --high: #d97706;
    --med: #ca8a04;
    --low: #2563eb;
    --dup: #6366f1;

    --code-bg: #f8fafc;
    --code-gutter: #f3f4f6;
    --code-hl: rgba(220, 38, 38, 0.08);
    --code-hl-bar: #dc2626;
    --code-dup-hl: rgba(99, 102, 241, 0.08);
    --code-dup-bar: #6366f1;
    --code-text: #1f2328;
    --tok-kw: #cf222e;
    --tok-str: #0a3069;
    --tok-num: #0550ae;
    --tok-com: #6e7781;
    --tok-fn: #8250df;
    --tok-type: #953800;
  }

  [data-theme="dark"] {
    --bg: #0a0c10;
    --surface: #11141b;
    --surface-2: #171b24;
    --surface-hover: #151922;
    --border: #21262f;
    --border-strong: #2e3542;
    --text: #eceef2;
    --text-2: #c5cbd6;
    --muted: #8b93a1;
    --accent: #eceef2;
    --accent-hover: #ffffff;
    --accent-fg: #0a0c10;
    --link: #7aa2f7;
    --row-sel: rgba(122, 162, 247, 0.08);
    --row-sel-bar: #7aa2f7;

    --pass: #4ade80;
    --pass-dot: #22c55e;
    --pass-bg: rgba(34, 197, 94, 0.08);
    --pass-bd: rgba(34, 197, 94, 0.25);
    --fail: #f87171;
    --fail-dot: #ef4444;
    --fail-bg: rgba(239, 68, 68, 0.08);
    --fail-bd: rgba(239, 68, 68, 0.26);

    --crit: #f87171;
    --high: #fb923c;
    --med: #eab308;
    --low: #60a5fa;
    --dup: #818cf8;

    --code-bg: #0d1017;
    --code-gutter: #121620;
    --code-hl: rgba(248, 113, 113, 0.12);
    --code-hl-bar: #f87171;
    --code-dup-hl: rgba(129, 140, 248, 0.11);
    --code-dup-bar: #818cf8;
    --code-text: #d5dae3;
    --tok-kw: #bb9af7;
    --tok-str: #9ece6a;
    --tok-num: #ff9e64;
    --tok-com: #565f89;
    --tok-fn: #7aa2f7;
    --tok-type: #2ac3de;
  }

  * { box-sizing: border-box; }

  html { color-scheme: light; }
  html[data-theme="dark"] { color-scheme: dark; }

  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 13px;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
  }

  .mono {
    font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
  }
  .num { font-variant-numeric: tabular-nums; }

  /* Top Header Bar — 52px editorial strip */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 30;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .topbar-inner {
    max-width: 1280px;
    min-height: 52px;
    margin: 0 auto;
    padding: 8px 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }
  .brand-row {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .wordmark {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--text);
    flex-shrink: 0;
  }
  .v-sep {
    width: 1px;
    height: 16px;
    background: var(--border);
    flex-shrink: 0;
  }
  .grade-tag {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    border-radius: 5px;
    font-size: 12px;
    font-weight: 700;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    flex-shrink: 0;
  }
  .grade-tag.A { color: var(--pass); background: var(--pass-bg); border-color: var(--pass-bd); }
  .grade-tag.B { color: var(--pass); }
  .grade-tag.C { color: var(--med); }
  .grade-tag.D { color: var(--high); }
  .grade-tag.E { color: var(--fail); background: var(--fail-bg); border-color: var(--fail-bd); }

  .gate-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .gate-status.pass { color: var(--pass); }
  .gate-status.fail { color: var(--fail); }
  .status-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .gate-status.pass .status-dot { background: var(--pass-dot); }
  .gate-status.fail .status-dot { background: var(--fail-dot); }

  .repo-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--muted);
    min-width: 0;
    overflow: hidden;
  }
  .repo-path {
    color: var(--text-2);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 340px;
  }
  .meta-stats {
    white-space: nowrap;
    flex-shrink: 0;
  }

  .actions {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }

  /* Buttons */
  .btn {
    appearance: none;
    background: var(--surface);
    color: var(--text-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    height: 30px;
    font-family: inherit;
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    white-space: nowrap;
    transition: background 120ms ease, border-color 120ms ease, color 120ms ease;
  }
  .btn:hover:not(:disabled) {
    background: var(--surface-2);
    border-color: var(--border-strong);
    color: var(--text);
  }
  .btn:focus-visible {
    outline: 2px solid var(--link);
    outline-offset: 1px;
  }
  .btn.primary {
    background: var(--accent);
    color: var(--accent-fg);
    border-color: var(--accent);
    font-weight: 600;
  }
  .btn.primary:hover:not(:disabled) {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: var(--accent-fg);
  }
  .btn.ghost {
    background: transparent;
    border-color: transparent;
    color: var(--muted);
    padding: 4px 8px;
    height: 26px;
  }
  .btn.ghost:hover:not(:disabled) {
    background: var(--surface-2);
    border-color: var(--border);
    color: var(--text);
  }
  .btn:disabled {
    opacity: 0.42;
    cursor: not-allowed;
  }
  .btn svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }

  /* Main Container */
  .wrap {
    max-width: 1280px;
    margin: 0 auto;
    padding: 20px 24px 72px;
  }

  /* Gate Failure Notice */
  .gate-notice {
    background: var(--surface);
    border: 1px solid var(--border);
    border-left: 3px solid var(--fail-dot);
    border-radius: 6px;
    padding: 9px 14px;
    margin-bottom: 14px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
  }
  .gate-notice-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    color: var(--fail);
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
    flex-shrink: 0;
    padding-right: 12px;
    border-right: 1px solid var(--border);
  }
  .gate-notice-title svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }
  .gate-reasons {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 8px;
    font-size: 12px;
    color: var(--text-2);
  }
  .gate-reason {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 8px;
    border-radius: 4px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-size: 11.5px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .gate-reason::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 50%;
    background: var(--fail-dot);
    flex-shrink: 0;
  }

  /* Horizontal Summary Strip — single hairline-divided panel */
  .summary-strip {
    display: grid;
    grid-template-columns: 1.65fr 0.9fr 1fr 1.3fr 1fr;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 20px;
    overflow: hidden;
  }
  .summary-cell {
    padding: 14px 18px;
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-width: 0;
  }
  .summary-cell:last-child { border-right: none; }
  .summary-label {
    font-size: 11px;
    font-weight: 500;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-bottom: 6px;
  }
  .summary-val-row {
    display: flex;
    align-items: baseline;
    gap: 8px;
    flex-wrap: wrap;
  }
  .summary-val {
    font-size: 22px;
    font-weight: 650;
    letter-spacing: -0.02em;
    line-height: 1.15;
    color: var(--text);
  }
  .summary-val.tone-crit { color: var(--crit); }
  .summary-val.tone-high { color: var(--high); }
  .summary-val.tone-pass { color: var(--pass); }
  .summary-pct {
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
  }
  .summary-sub {
    font-size: 12px;
    color: var(--muted);
    margin-top: 6px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .summary-sub strong {
    color: var(--text-2);
    font-weight: 600;
  }
  .progress-track {
    height: 4px;
    background: var(--surface-2);
    border-radius: 2px;
    overflow: hidden;
    margin-top: 8px;
  }
  .progress-fill {
    height: 100%;
    background: var(--pass-dot);
    border-radius: 2px;
  }

  .sev-inline {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: 6px;
    flex-wrap: wrap;
  }
  .sev-stat {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 12px;
    color: var(--text-2);
  }
  .sev-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .dot-critical { background: var(--crit); }
  .dot-high { background: var(--high); }
  .dot-medium { background: var(--med); }
  .dot-low, .dot-info { background: var(--low); }
  .dot-dup { background: var(--dup); }

  .sev-bar {
    display: flex;
    height: 3px;
    border-radius: 2px;
    overflow: hidden;
    gap: 1px;
    margin-top: 8px;
    background: var(--surface-2);
  }
  .sev-seg-crit { background: var(--crit); }
  .sev-seg-high { background: var(--high); }
  .sev-seg-med { background: var(--med); }
  .sev-seg-low { background: var(--low); }

  /* Tabs & Contextual Actions */
  .tabs-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 14px;
  }
  .tabs {
    display: flex;
    gap: 2px;
  }
  .tab {
    appearance: none;
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    margin-bottom: -1px;
    padding: 9px 12px;
    font-family: inherit;
    font-size: 13px;
    font-weight: 500;
    color: var(--muted);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: color 120ms ease;
  }
  .tab svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }
  .tab:hover { color: var(--text); }
  .tab.active {
    color: var(--text);
    font-weight: 600;
    border-bottom-color: var(--text);
  }
  .tab-count {
    font-size: 11px;
    color: var(--muted);
    background: var(--surface-2);
    padding: 1px 6px;
    border-radius: 4px;
  }
  .tab.active .tab-count {
    color: var(--text-2);
  }
  .tab-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-bottom: 6px;
    flex-wrap: wrap;
  }

  /* Filter Toolbar */
  .filter-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    margin-bottom: 12px;
  }
  .search-wrap {
    position: relative;
    flex: 1;
    min-width: 220px;
  }
  .search-wrap svg {
    position: absolute;
    left: 10px;
    top: 50%;
    transform: translateY(-50%);
    width: 14px;
    height: 14px;
    color: var(--muted);
    pointer-events: none;
  }
  .search-input {
    width: 100%;
    height: 32px;
    padding: 0 10px 0 32px;
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: inherit;
    font-size: 12.5px;
    transition: border-color 120ms ease;
  }
  .search-input::placeholder { color: var(--muted); }
  .search-input:focus {
    outline: none;
    border-color: var(--border-strong);
  }
  .select-ctrl {
    height: 32px;
    padding: 0 10px;
    background: var(--surface);
    color: var(--text-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: inherit;
    font-size: 12.5px;
    cursor: pointer;
  }
  .select-ctrl:focus {
    outline: none;
    border-color: var(--border-strong);
  }
  .check-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 32px;
    padding: 0 10px;
    font-size: 12px;
    color: var(--text-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
    cursor: pointer;
    user-select: none;
  }
  .check-toggle input, .row-cb {
    accent-color: var(--accent);
    cursor: pointer;
    margin: 0;
  }
  .filter-meta {
    margin-left: auto;
    font-size: 12px;
    color: var(--muted);
    white-space: nowrap;
  }

  /* Hairline List-Group Container */
  .list-panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .list-row {
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    transition: background 120ms ease, opacity 120ms ease;
  }
  .list-row:last-child { border-bottom: none; }
  .list-row:hover { background: var(--surface-hover); }
  .list-row.is-selected {
    background: var(--row-sel);
    box-shadow: inset 2px 0 0 var(--row-sel-bar);
  }
  .list-row.is-fixed { opacity: 0.5; }
  .list-row.is-fixed .row-title { text-decoration: line-through; }

  .row-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 10px;
    margin-bottom: 6px;
  }
  .row-sel-label {
    display: inline-flex;
    align-items: center;
    cursor: pointer;
  }
  .sev-indicator {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  .sev-text-critical { color: var(--crit); }
  .sev-text-high { color: var(--high); }
  .sev-text-medium { color: var(--med); }
  .sev-text-low, .sev-text-info { color: var(--low); }
  .sev-text-dup { color: var(--dup); }

  .rule-id {
    font-size: 12px;
    font-weight: 600;
    color: var(--text);
  }
  .row-title {
    font-size: 13px;
    font-weight: 500;
    color: var(--text);
  }
  .row-meta-inline {
    font-size: 11.5px;
    color: var(--muted);
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .meta-sep { color: var(--border-strong); }

  .row-tools {
    margin-left: auto;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .fix-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: var(--muted);
    cursor: pointer;
    user-select: none;
    padding: 3px 6px;
    border-radius: 5px;
  }
  .fix-toggle:hover { color: var(--text-2); background: var(--surface-2); }

  .loc-btn {
    appearance: none;
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--text-2);
    font-size: 11.5px;
    padding: 3px 8px;
    height: 26px;
    border-radius: 5px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    transition: border-color 120ms ease, color 120ms ease;
  }
  .loc-btn:hover {
    border-color: var(--border-strong);
    color: var(--link);
  }

  .row-body {
    padding-left: 24px;
  }
  .row-msg {
    font-size: 13px;
    color: var(--text-2);
    margin: 0 0 10px;
    text-wrap: pretty;
  }

  /* Code Context Viewer */
  .code-box {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow-x: auto;
    margin-bottom: 10px;
    font-size: 12px;
    line-height: 1.55;
  }
  .code-head {
    padding: 5px 10px;
    background: var(--surface-2);
    border-bottom: 1px solid var(--border);
    font-size: 11.5px;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
  }
  .code-head strong { color: var(--text-2); font-weight: 600; }
  .code-row { display: flex; min-width: max-content; }
  .code-row.hl {
    background: var(--code-hl);
    box-shadow: inset 2px 0 0 var(--code-hl-bar);
  }
  .code-row.dup-hl {
    background: var(--code-dup-hl);
    box-shadow: inset 2px 0 0 var(--code-dup-bar);
  }
  .code-ln {
    width: 48px;
    flex: 0 0 48px;
    text-align: right;
    padding: 1px 10px 1px 6px;
    background: var(--code-gutter);
    color: var(--muted);
    user-select: none;
    border-right: 1px solid var(--border);
  }
  .code-row.hl .code-ln { color: var(--code-hl-bar); font-weight: 600; }
  .code-row.dup-hl .code-ln { color: var(--code-dup-bar); font-weight: 600; }
  .code-src {
    padding: 1px 12px;
    white-space: pre;
    color: var(--code-text);
  }
  .t-kw { color: var(--tok-kw); }
  .t-str { color: var(--tok-str); }
  .t-num { color: var(--tok-num); }
  .t-com { color: var(--tok-com); font-style: italic; }
  .t-fn { color: var(--tok-fn); }
  .t-type { color: var(--tok-type); }

  /* Remediation / Refactor Hint */
  .remediation {
    display: flex;
    align-items: baseline;
    gap: 8px;
    font-size: 12.5px;
    color: var(--text-2);
    padding: 6px 10px;
    background: var(--surface-2);
    border-radius: 6px;
    border: 1px solid var(--border);
  }
  .remediation-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--muted);
    flex-shrink: 0;
  }

  /* Duplicates Side-by-Side */
  .dup-locs {
    font-size: 12px;
    color: var(--text);
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .dup-arrow { color: var(--muted); }
  .fn-hint {
    font-size: 11.5px;
    color: var(--muted);
    background: var(--surface-2);
    border: 1px solid var(--border);
    padding: 1px 6px;
    border-radius: 4px;
  }
  .dup-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin-top: 10px;
  }
  .dup-grid .code-box { margin-bottom: 0; }

  /* Files Table */
  .table-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
  }
  th, td {
    padding: 9px 14px;
    border-bottom: 1px solid var(--border);
    text-align: left;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: var(--surface-hover); }
  th {
    background: var(--surface-2);
    color: var(--muted);
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    white-space: nowrap;
  }
  th.num-col, td.num-col {
    text-align: right;
    width: 110px;
  }
  .file-path-cell { color: var(--text); word-break: break-all; }
  .issue-nonzero { color: var(--text); font-weight: 600; }
  .issue-zero { color: var(--muted); }

  /* Pagination Footer */
  .pager {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 18px;
    background: var(--surface-2);
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--muted);
  }
  .pager-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  /* Hotspot Map — Treemap Heatmap & 3-Column Sankey Flow */
  .hm-shell {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .hm-toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px 14px;
    padding: 10px 14px;
    background: var(--surface-2);
    border-bottom: 1px solid var(--border);
  }
  .hm-toolbar-left, .hm-toolbar-right {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .seg-ctrl {
    display: inline-flex;
    align-items: center;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 2px;
    gap: 2px;
  }
  .seg-btn {
    appearance: none;
    background: transparent;
    border: none;
    border-radius: 4px;
    padding: 4px 10px;
    height: 26px;
    font-family: inherit;
    font-size: 12px;
    font-weight: 500;
    color: var(--muted);
    cursor: pointer;
    transition: background 120ms ease, color 120ms ease;
  }
  .seg-btn:hover { color: var(--text); }
  .seg-btn.active {
    background: var(--surface);
    color: var(--text);
    font-weight: 600;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.08);
  }
  .hm-legend {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    font-size: 11.5px;
    color: var(--muted);
    padding-left: 8px;
    border-left: 1px solid var(--border);
  }
  .hm-leg-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
  }
  .hm-leg-swatch {
    width: 9px;
    height: 9px;
    border-radius: 2px;
    border: 1px solid transparent;
    flex-shrink: 0;
  }
  .sw-clean { background: #dcfce7; border-color: #86efac; }
  .sw-low { background: #dbeafe; border-color: #93c5fd; }
  .sw-medium { background: #fef3c7; border-color: #fcd34d; }
  .sw-high { background: #ffedd5; border-color: #fdba74; }
  .sw-critical { background: #fee2e2; border-color: #fca5a5; }
  [data-theme="dark"] .sw-clean { background: #102a1d; border-color: #22543d; }
  [data-theme="dark"] .sw-low { background: #12233d; border-color: #254b82; }
  [data-theme="dark"] .sw-medium { background: #2c210b; border-color: #5c4314; }
  [data-theme="dark"] .sw-high { background: #311a0b; border-color: #6b3614; }
  [data-theme="dark"] .sw-critical { background: #33131a; border-color: #702231; }

  .hm-breadcrumb-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 16px;
    padding: 8px 14px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    font-size: 12px;
  }
  .hm-crumbs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px;
  }
  .hm-crumb {
    appearance: none;
    background: none;
    border: none;
    padding: 2px 6px;
    border-radius: 4px;
    font-family: inherit;
    font-size: 12px;
    color: var(--muted);
    cursor: pointer;
  }
  .hm-crumb:hover { background: var(--surface-2); color: var(--text); }
  .hm-crumb.current { color: var(--text); font-weight: 600; cursor: default; }
  .hm-crumb.current:hover { background: none; }
  .hm-crumb-sep { color: var(--border-strong); user-select: none; }
  .hm-crumb-meta { font-size: 12px; color: var(--muted); white-space: nowrap; }

  .hm-stage {
    position: relative;
    height: 560px;
    background: var(--bg);
    overflow: hidden;
  }
  .tm-wrap {
    position: relative;
    width: 100%;
    height: 100%;
    padding: 8px;
  }
  .tm-canvas {
    position: relative;
    width: 100%;
    height: 100%;
  }
  .tm-tile {
    position: absolute;
    border-radius: 4px;
    border: 1px solid var(--border);
    padding: 6px 8px;
    overflow: hidden;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    justify-content: flex-start;
    gap: 2px;
    transition: filter 110ms ease, border-color 110ms ease;
  }
  .tm-tile:hover {
    filter: brightness(0.96);
    border-color: var(--text-2);
    z-index: 3;
  }
  [data-theme="dark"] .tm-tile:hover {
    filter: brightness(1.16);
    border-color: var(--text);
  }
  .tm-tile.sev-clean { background: #f0fdf4; border-color: #bbf7d0; color: #166534; }
  .tm-tile.sev-low { background: #eff6ff; border-color: #bfdbfe; color: #1e40af; }
  .tm-tile.sev-medium { background: #fefce8; border-color: #fde68a; color: #92400e; }
  .tm-tile.sev-high { background: #fff7ed; border-color: #fed7aa; color: #9a3412; }
  .tm-tile.sev-critical { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
  [data-theme="dark"] .tm-tile.sev-clean { background: #0d1f16; border-color: #1c3d2a; color: #4ade80; }
  [data-theme="dark"] .tm-tile.sev-low { background: #101c2e; border-color: #1e3a5f; color: #60a5fa; }
  [data-theme="dark"] .tm-tile.sev-medium { background: #241c0b; border-color: #4a3712; color: #facc15; }
  [data-theme="dark"] .tm-tile.sev-high { background: #29160a; border-color: #542c12; color: #fb923c; }
  [data-theme="dark"] .tm-tile.sev-critical { background: #2a1015; border-color: #5c1d27; color: #fb7185; }

  .tm-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 6px;
    min-width: 0;
  }
  .tm-name {
    font-size: 12px;
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 0;
  }
  .tm-count {
    font-size: 11px;
    font-weight: 600;
    opacity: 0.85;
    flex-shrink: 0;
  }
  .tm-sub {
    font-size: 11px;
    opacity: 0.72;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* Sankey Flow SVG */
  .flow-svg {
    width: 100%;
    height: 100%;
    display: block;
  }
  .flow-col-title {
    font-size: 10.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    fill: var(--muted);
  }
  .flow-bar {
    cursor: pointer;
    transition: opacity 120ms ease;
  }
  .flow-label {
    font-size: 11.5px;
    font-weight: 500;
    fill: var(--text);
    cursor: pointer;
    transition: opacity 120ms ease;
  }
  .flow-label-count {
    fill: var(--muted);
    font-weight: 400;
  }
  .flow-ribbon {
    cursor: pointer;
    transition: opacity 120ms ease;
  }
  .flow-dim { opacity: 0.12 !important; }
  .flow-hi { opacity: 0.78 !important; }

  .hm-empty {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    color: var(--muted);
    font-size: 13px;
    background: var(--bg);
    z-index: 5;
  }
  .hm-tooltip {
    position: absolute;
    z-index: 15;
    pointer-events: none;
    max-width: 320px;
    padding: 8px 10px;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    font-size: 12px;
    line-height: 1.45;
    color: var(--text);
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.16);
  }
  .hm-tt-title {
    font-weight: 600;
    color: var(--text);
    word-break: break-all;
    margin-bottom: 4px;
  }
  .hm-tt-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px 10px;
    font-size: 11px;
    color: var(--muted);
  }

  .hm-inspector {
    position: absolute;
    top: 0;
    right: 0;
    bottom: 0;
    width: 360px;
    max-width: 100%;
    background: var(--surface);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    z-index: 12;
  }
  .inspector-head {
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px;
  }
  .inspector-kind {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
    margin-bottom: 4px;
  }
  .inspector-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--text);
    word-break: break-all;
    line-height: 1.35;
  }
  .inspector-meta {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 10px;
    background: var(--surface-2);
  }
  .inspector-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .inspector-actions .btn { flex: 1; justify-content: center; }
  .inspector-list {
    flex: 1;
    overflow-y: auto;
  }
  .inspector-item {
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    font-size: 12px;
  }
  .inspector-item:last-child { border-bottom: none; }
  .inspector-item-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 3px;
  }
  .inspector-item-id {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-weight: 600;
    color: var(--text);
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .inspector-item-loc {
    font-size: 11px;
    color: var(--muted);
    flex-shrink: 0;
  }
  .inspector-item-msg {
    color: var(--text-2);
    line-height: 1.45;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  /* Empty State */
  .empty {
    text-align: center;
    padding: 48px 24px;
    color: var(--muted);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .empty p { margin: 0 0 12px; font-size: 13px; }

  .hidden { display: none !important; }

  /* Toast */
  .toast {
    position: fixed;
    bottom: 20px;
    right: 20px;
    z-index: 50;
    background: var(--accent);
    color: var(--accent-fg);
    padding: 8px 14px;
    border-radius: 6px;
    font-size: 12.5px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    border: 1px solid var(--border-strong);
    opacity: 0;
    pointer-events: none;
    transform: translateY(6px);
    transition: opacity 160ms ease-out, transform 160ms ease-out;
  }
  .toast.show {
    opacity: 1;
    transform: translateY(0);
  }
  .toast svg { width: 14px; height: 14px; flex-shrink: 0; }

  @media (max-width: 1024px) {
    .summary-strip { grid-template-columns: repeat(3, 1fr); }
    .summary-cell { border-bottom: 1px solid var(--border); }
    .summary-cell:nth-child(3n) { border-right: none; }
    .repo-path { max-width: 180px; }
  }
  @media (max-width: 760px) {
    .topbar-inner { padding: 8px 16px; flex-wrap: wrap; }
    .wrap { padding: 16px 16px 56px; }
    .summary-strip { grid-template-columns: repeat(2, 1fr); }
    .summary-cell:nth-child(3n) { border-right: 1px solid var(--border); }
    .summary-cell:nth-child(2n) { border-right: none; }
    .dup-grid { grid-template-columns: 1fr; }
    .row-body { padding-left: 0; }
    .repo-meta { display: none; }
    .hm-stage { height: 480px; }
    .hm-legend { display: none; }
    .hm-inspector { width: 100%; }
  }
</style>
</head>
<body>
<div id="app"></div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<script id="quell-data" type="application/json">__QUELL_REPORT_JSON__</script>
<script>
const report = JSON.parse(document.getElementById('quell-data').textContent);
const esc = (s) => String(s).replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));

const ICONS = {
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',
  prompt: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>',
  code: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
  treemap: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="10" height="10" rx="1.5"/><rect x="15" y="3" width="6" height="6" rx="1.5"/><rect x="15" y="11" width="6" height="10" rx="1.5"/><rect x="3" y="15" width="10" height="6" rx="1.5"/></svg>',
  close: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
  filter: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/></svg>'
};

const THEME_KEY = 'quell_theme';
const FIXED_KEY = 'quell_fixed_' + report.root;
const FINDINGS_PAGE_SIZE = 50;
const DUPS_PAGE_SIZE = 50;
const FILES_PAGE_SIZE = 100;

let theme = localStorage.getItem(THEME_KEY) || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
document.documentElement.setAttribute('data-theme', theme);

let fixedSet = new Set();
try { fixedSet = new Set(JSON.parse(localStorage.getItem(FIXED_KEY) || '[]')); } catch {}

let selectedFindings = new Set();
let selectedDups = new Set();
let expandedDups = new Set(report.duplicates.length ? [0] : []);
let activeTab = 'findings';
let query = '';
let sevFilter = 'all';
let catFilter = 'all';
let hideFixed = false;
let findingsVisible = FINDINGS_PAGE_SIZE;
let dupsVisible = DUPS_PAGE_SIZE;
let filesVisible = FILES_PAGE_SIZE;

const findingKey = (f) => `${f.rule_id}|${f.file}|${f.line}|${f.column}`;

// Pre-index findings for fast O(1) lookup by key and precomputed lowercase search string
const findingByKey = new Map();
const findingSearchText = new Array(report.findings.length);
for (let i = 0; i < report.findings.length; i++) {
  const f = report.findings[i];
  const k = findingKey(f);
  findingByKey.set(k, f);
  findingSearchText[i] = (f.file + ' ' + f.rule_id + ' ' + f.title + ' ' + f.message).toLowerCase();
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.innerHTML = `${ICONS.check}<span>${esc(msg)}</span>`;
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
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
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

function fmtNum(n) {
  return Number(n || 0).toLocaleString();
}

const KW_SET = new Set([
  'const','let','var','function','return','if','else','for','while','try','catch','finally','throw','new',
  'import','export','from','default','async','await','class','interface','type','enum','extends','implements',
  'true','false','null','undefined','def','pass','lambda','with','as','in','not','and','or','None','True','False',
  'func','package','defer','go','struct','pub','fn','use','mod','mut','unsafe','impl','match',
  'public','private','protected','void','static','final','FROM','RUN','ENV','ARG','USER','COPY','WORKDIR',
  'resource','variable','output','provider','data','module','echo','require','include'
]);

const TOKEN_RE = /(\/\/.*$|#.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b(?=\s*\()|\b[A-Z][A-Za-z0-9_]*\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/g;

function highlightCode(line) {
  TOKEN_RE.lastIndex = 0;
  const tokens = [];
  let last = 0, m;
  while ((m = TOKEN_RE.exec(line)) !== null) {
    if (m.index > last) tokens.push(esc(line.slice(last, m.index)));
    const tok = m[0];
    const ch = tok[0];
    if (tok.startsWith('//') || ch === '#') tokens.push(`<span class="t-com">${esc(tok)}</span>`);
    else if (ch === '"' || ch === "'" || ch === '`') tokens.push(`<span class="t-str">${esc(tok)}</span>`);
    else if (ch >= '0' && ch <= '9') tokens.push(`<span class="t-num">${esc(tok)}</span>`);
    else if (KW_SET.has(tok)) tokens.push(`<span class="t-kw">${esc(tok)}</span>`);
    else if (ch >= 'A' && ch <= 'Z') tokens.push(`<span class="t-type">${esc(tok)}</span>`);
    else if (line[m.index + tok.length] === '(') tokens.push(`<span class="t-fn">${esc(tok)}</span>`);
    else tokens.push(esc(tok));
    last = m.index + tok.length;
  }
  if (last < line.length) tokens.push(esc(line.slice(last)));
  return tokens.join('');
}

function renderCodeBlock(lines, cls = 'hl', header = '') {
  if (!lines || !lines.length) return '';
  let body = '';
  for (let i = 0; i < lines.length; i++) {
    const c = lines[i];
    body += `<div class="code-row${c.highlight ? ' ' + cls : ''}"><span class="code-ln num">${c.line}</span><span class="code-src">${highlightCode(c.text)}</span></div>`;
  }
  return `<div class="code-box mono">${header ? `<div class="code-head">${header}</div>` : ''}${body}</div>`;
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
  const q = query.trim().toLowerCase();
  const out = [];
  for (let i = 0; i < report.findings.length; i++) {
    const f = report.findings[i];
    if (hideFixed && fixedSet.has(findingKey(f))) continue;
    if (sevFilter !== 'all' && f.severity !== sevFilter) continue;
    if (catFilter !== 'all' && f.category !== catFilter) continue;
    if (q && !findingSearchText[i].includes(q)) continue;
    out.push(f);
  }
  return out;
}

function mountShell() {
  const s = report.summary;
  const passed = report.quality_gate.passed;
  const gateHtml = passed ? '' : `
    <div class="gate-notice">
      <div class="gate-notice-title">${ICONS.alert}<span>Quality Gate Failed</span></div>
      <div class="gate-reasons">${report.quality_gate.failures.map(x => `<span class="gate-reason">${esc(x)}</span>`).join('')}</div>
    </div>`;

  document.getElementById('app').innerHTML = `
    <header class="topbar">
      <div class="topbar-inner">
        <div class="brand-row">
          <h1 class="wordmark mono">quell</h1>
          <span class="v-sep"></span>
          <span class="grade-tag ${esc(s.grade)}" title="Overall quality grade">${esc(s.grade)}</span>
          <span class="gate-status ${passed ? 'pass' : 'fail'}">
            <span class="status-dot"></span>
            ${passed ? 'Gate Passed' : 'Gate Failed'}
          </span>
          <span class="v-sep"></span>
          <div class="repo-meta">
            <span class="repo-path mono" title="${esc(report.root)}">${esc(report.root)}</span>
            <span class="meta-stats num">&middot; ${fmtNum(s.files_scanned)} files &middot; ${fmtNum(s.total_lines)} lines &middot; ${fmtNum(s.duration_ms)}ms</span>
          </div>
        </div>
        <div class="actions">
          <button class="btn primary" id="copySelectedBtn" disabled>${ICONS.prompt}<span>Copy AI Fix Prompt (0)</span></button>
          <button class="btn" id="themeBtn" aria-label="Toggle color theme"></button>
        </div>
      </div>
    </header>
    <main class="wrap">
      ${gateHtml}
      <section id="summary-region" class="summary-strip" aria-label="Scan summary"></section>
      <div class="tabs-bar">
        <div class="tabs" role="tablist">
          <button class="tab" role="tab" data-tab="findings">Findings <span class="tab-count num">${fmtNum(report.findings.length)}</span></button>
          <button class="tab" role="tab" data-tab="duplicates">Duplicates <span class="tab-count num">${fmtNum(report.duplicates.length)}</span></button>
          <button class="tab" role="tab" data-tab="files">Files <span class="tab-count num">${fmtNum(report.files.length)}</span></button>
          <button class="tab" role="tab" data-tab="hotspots">${ICONS.treemap}<span>Hotspot Map</span></button>
        </div>
        <div id="tab-actions" class="tab-actions"></div>
      </div>

      <section id="pane-findings">
        <div class="filter-bar">
          <div class="search-wrap">
            ${ICONS.search}
            <input id="q" class="search-input" type="search" placeholder="Filter by file, rule ID, title, or message..." />
          </div>
          <select id="sev" class="select-ctrl" aria-label="Filter by severity">
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select id="cat" class="select-ctrl" aria-label="Filter by category">
            <option value="all">All categories</option>
            <option value="secret">Secret</option>
            <option value="security">Security</option>
            <option value="data_leak">Data Leak</option>
            <option value="resource_leak">Resource Leak</option>
            <option value="complexity">Complexity</option>
            <option value="smell">Smell</option>
          </select>
          <label class="check-toggle"><input type="checkbox" id="hideFixedCb" /> Hide fixed</label>
          <span id="filter-meta" class="filter-meta num"></span>
        </div>
        <div id="findings-list"></div>
      </section>

      <section id="pane-duplicates" class="hidden"></section>
      <section id="pane-files" class="hidden"></section>
      <section id="pane-hotspots" class="hidden"></section>
    </main>
  `;

  document.getElementById('themeBtn').onclick = () => {
    theme = theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem(THEME_KEY, theme);
    document.documentElement.setAttribute('data-theme', theme);
    renderThemeBtn();
    if (activeTab === 'hotspots' && hmState.mode === 'flow') renderHotspotView();
  };

  document.getElementById('copySelectedBtn').onclick = () => {
    const fList = [];
    selectedFindings.forEach(k => {
      const f = findingByKey.get(k);
      if (f) fList.push(f);
    });
    const dList = [];
    selectedDups.forEach(i => {
      if (report.duplicates[i]) dList.push(report.duplicates[i]);
    });
    if (!fList.length && !dList.length) return;
    copyText(buildAiPrompt(fList, dList), `Copied AI Fix Prompt for ${fList.length + dList.length} item(s)`);
  };

  document.querySelectorAll('.tab').forEach(btn => {
    btn.onclick = () => {
      activeTab = btn.dataset.tab;
      renderAll();
    };
  });

  const qEl = document.getElementById('q');
  qEl.oninput = (e) => {
    query = e.target.value;
    findingsVisible = FINDINGS_PAGE_SIZE;
    renderFindingsAndControls();
  };

  document.getElementById('sev').onchange = (e) => {
    sevFilter = e.target.value;
    findingsVisible = FINDINGS_PAGE_SIZE;
    renderFindingsAndControls();
  };

  document.getElementById('cat').onchange = (e) => {
    catFilter = e.target.value;
    findingsVisible = FINDINGS_PAGE_SIZE;
    renderFindingsAndControls();
  };

  document.getElementById('hideFixedCb').onchange = (e) => {
    hideFixed = e.target.checked;
    findingsVisible = FINDINGS_PAGE_SIZE;
    renderFindingsAndControls();
  };

  // Delegated events for findings list
  document.getElementById('findings-list').addEventListener('click', (e) => {
    const copyBtn = e.target.closest('.copy-ai-f');
    if (copyBtn) {
      const f = findingByKey.get(copyBtn.dataset.key);
      if (f) copyText(buildAiPrompt([f], []), `Copied AI Fix Prompt for ${f.rule_id}`);
      return;
    }
    const locBtn = e.target.closest('.loc-btn');
    if (locBtn) {
      copyText(locBtn.dataset.copy, `Copied ${locBtn.dataset.copy}`);
      return;
    }
    if (e.target.closest('#loadMoreFindings')) {
      findingsVisible += FINDINGS_PAGE_SIZE;
      renderFindingsAndControls();
      return;
    }
    if (e.target.closest('#resetFiltersBtn')) {
      query = '';
      sevFilter = 'all';
      catFilter = 'all';
      hideFixed = false;
      findingsVisible = FINDINGS_PAGE_SIZE;
      document.getElementById('q').value = '';
      document.getElementById('sev').value = 'all';
      document.getElementById('cat').value = 'all';
      document.getElementById('hideFixedCb').checked = false;
      renderFindingsAndControls();
    }
  });

  document.getElementById('findings-list').addEventListener('change', (e) => {
    const selCb = e.target.closest('.sel-f-cb');
    if (selCb) {
      const k = selCb.dataset.key;
      if (selCb.checked) selectedFindings.add(k); else selectedFindings.delete(k);
      const row = selCb.closest('.list-row');
      if (row) row.classList.toggle('is-selected', selCb.checked);
      renderHeaderAndActions();
      return;
    }
    const fxCb = e.target.closest('.fx-cb');
    if (fxCb) {
      const k = fxCb.dataset.key;
      if (fxCb.checked) fixedSet.add(k); else fixedSet.delete(k);
      localStorage.setItem(FIXED_KEY, JSON.stringify([...fixedSet]));
      renderSummary();
      renderHeaderAndActions();
      if (hideFixed) {
        renderFindingsAndControls();
      } else {
        const row = fxCb.closest('.list-row');
        if (row) row.classList.toggle('is-fixed', fxCb.checked);
        const lbl = fxCb.parentElement.querySelector('.fx-label');
        if (lbl) lbl.textContent = fxCb.checked ? 'Fixed' : 'Mark fixed';
      }
    }
  });

  // Delegated events for duplicates pane
  document.getElementById('pane-duplicates').addEventListener('click', (e) => {
    const togBtn = e.target.closest('.toggle-dup');
    if (togBtn) {
      const i = Number(togBtn.dataset.idx);
      if (expandedDups.has(i)) expandedDups.delete(i); else expandedDups.add(i);
      renderDuplicates();
      renderHeaderAndActions();
      return;
    }
    const copyBtn = e.target.closest('.copy-ai-d');
    if (copyBtn) {
      const d = report.duplicates[Number(copyBtn.dataset.idx)];
      if (d) copyText(buildAiPrompt([], [d]), `Copied AI Refactor Prompt for ${d.file_a}`);
      return;
    }
    if (e.target.closest('#loadMoreDups')) {
      dupsVisible += DUPS_PAGE_SIZE;
      renderDuplicates();
      renderHeaderAndActions();
    }
  });

  document.getElementById('pane-duplicates').addEventListener('change', (e) => {
    const selCb = e.target.closest('.sel-d-cb');
    if (selCb) {
      const i = Number(selCb.dataset.idx);
      if (selCb.checked) selectedDups.add(i); else selectedDups.delete(i);
      const row = selCb.closest('.list-row');
      if (row) row.classList.toggle('is-selected', selCb.checked);
      renderHeaderAndActions();
    }
  });

  // Delegated events for files pane
  document.getElementById('pane-files').addEventListener('click', (e) => {
    if (e.target.closest('#loadMoreFiles')) {
      filesVisible += FILES_PAGE_SIZE;
      renderFiles();
    }
  });

  // Delegated events for contextual tab actions
  document.getElementById('tab-actions').addEventListener('click', (e) => {
    if (e.target.closest('#selVisibleFindings')) {
      const filtered = getFilteredFindings();
      const slice = filtered.slice(0, findingsVisible);
      const allSelected = slice.length > 0 && slice.every(f => selectedFindings.has(findingKey(f)));
      if (allSelected) slice.forEach(f => selectedFindings.delete(findingKey(f)));
      else slice.forEach(f => selectedFindings.add(findingKey(f)));
      renderFindingsAndControls();
      return;
    }
    if (e.target.closest('#selVisibleDups')) {
      const count = Math.min(dupsVisible, report.duplicates.length);
      let allSelected = count > 0;
      for (let i = 0; i < count; i++) {
        if (!selectedDups.has(i)) { allSelected = false; break; }
      }
      for (let i = 0; i < count; i++) {
        if (allSelected) selectedDups.delete(i); else selectedDups.add(i);
      }
      renderDuplicates();
      renderHeaderAndActions();
      return;
    }
    if (e.target.closest('#toggleAllDups')) {
      const count = Math.min(dupsVisible, report.duplicates.length);
      let allOpen = count > 0;
      for (let i = 0; i < count; i++) {
        if (!expandedDups.has(i)) { allOpen = false; break; }
      }
      if (allOpen) expandedDups.clear();
      else { for (let i = 0; i < count; i++) expandedDups.add(i); }
      renderDuplicates();
      renderHeaderAndActions();
      return;
    }
    if (e.target.closest('#clearSel')) {
      selectedFindings.clear();
      selectedDups.clear();
      renderAll();
      return;
    }
    if (e.target.closest('#resetFixed')) {
      fixedSet.clear();
      localStorage.removeItem(FIXED_KEY);
      renderAll();
    }
  });
}

function renderThemeBtn() {
  const btn = document.getElementById('themeBtn');
  if (theme === 'dark') {
    btn.innerHTML = `${ICONS.sun}<span>Light</span>`;
    btn.setAttribute('aria-label', 'Switch to light theme');
  } else {
    btn.innerHTML = `${ICONS.moon}<span>Dark</span>`;
    btn.setAttribute('aria-label', 'Switch to dark theme');
  }
}

function renderSummary() {
  const s = report.summary;
  const total = report.findings.length;
  let fixedCount = 0;
  let remainingEffort = 0;
  for (let i = 0; i < total; i++) {
    const f = report.findings[i];
    if (fixedSet.has(findingKey(f))) fixedCount++;
    else remainingEffort += (f.effort_mins || 10);
  }
  const pct = total ? Math.round((fixedCount / total) * 100) : 100;

  const secrets = s.by_category.secret || 0;
  const security = (s.by_category.security || 0) + (s.by_category.data_leak || 0) + (s.by_category.resource_leak || 0);
  const crit = s.by_severity.critical || 0;
  const high = s.by_severity.high || 0;
  const med = s.by_severity.medium || 0;
  const low = (s.by_severity.low || 0) + (s.by_severity.info || 0);

  document.getElementById('summary-region').innerHTML = `
    <div class="summary-cell">
      <div class="summary-label">Remediation Progress</div>
      <div class="summary-val-row">
        <span class="summary-val num">${fmtNum(fixedCount)} / ${fmtNum(total)}</span>
        <span class="summary-pct num">${pct}% fixed</span>
      </div>
      <div class="summary-sub num">Remaining: <strong>${fmtEffort(remainingEffort)}</strong> &middot; ${fmtNum(s.quick_wins || 0)} quick wins (&le;10m)</div>
      <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
    </div>
    <div class="summary-cell">
      <div class="summary-label">Secrets</div>
      <div class="summary-val num ${secrets ? 'tone-crit' : 'tone-pass'}">${fmtNum(secrets)}</div>
      <div class="summary-sub">Credentials &amp; keys</div>
    </div>
    <div class="summary-cell">
      <div class="summary-label">Security &amp; Leaks</div>
      <div class="summary-val num ${security ? 'tone-high' : 'tone-pass'}">${fmtNum(security)}</div>
      <div class="summary-sub">OWASP / PCI / resources</div>
    </div>
    <div class="summary-cell">
      <div class="summary-label">Severity</div>
      <div class="summary-val num">${fmtNum(s.total_issues)}</div>
      <div class="sev-inline num">
        <span class="sev-stat" title="Critical"><span class="sev-dot dot-critical"></span>C ${fmtNum(crit)}</span>
        <span class="sev-stat" title="High"><span class="sev-dot dot-high"></span>H ${fmtNum(high)}</span>
        <span class="sev-stat" title="Medium"><span class="sev-dot dot-medium"></span>M ${fmtNum(med)}</span>
        <span class="sev-stat" title="Low"><span class="sev-dot dot-low"></span>L ${fmtNum(low)}</span>
      </div>
      <div class="sev-bar">
        ${crit ? `<div class="sev-seg-crit" style="flex:${crit}"></div>` : ''}
        ${high ? `<div class="sev-seg-high" style="flex:${high}"></div>` : ''}
        ${med ? `<div class="sev-seg-med" style="flex:${med}"></div>` : ''}
        ${low ? `<div class="sev-seg-low" style="flex:${low}"></div>` : ''}
      </div>
    </div>
    <div class="summary-cell">
      <div class="summary-label">Duplication</div>
      <div class="summary-val num">${s.duplication_percent.toFixed(1)}%</div>
      <div class="summary-sub num">${fmtNum(report.duplicates.length)} blocks &middot; ${fmtNum(s.duplicated_lines)} lines</div>
    </div>
  `;
}

function renderHeaderAndActions(filteredCount) {
  const totalSelected = selectedFindings.size + selectedDups.size;
  const copyBtn = document.getElementById('copySelectedBtn');
  copyBtn.disabled = totalSelected === 0;
  copyBtn.innerHTML = `${ICONS.prompt}<span>Copy AI Fix Prompt (${fmtNum(totalSelected)})</span>`;

  let fixedCount = 0;
  for (let i = 0; i < report.findings.length; i++) {
    if (fixedSet.has(findingKey(report.findings[i]))) fixedCount++;
  }

  let html = '';
  if (activeTab === 'findings') {
    const fCount = typeof filteredCount === 'number' ? filteredCount : getFilteredFindings().length;
    const visCount = Math.min(findingsVisible, fCount);
    if (visCount > 0) {
      html += `<button class="btn" id="selVisibleFindings">Select Visible (${fmtNum(visCount)})</button>`;
    }
  } else if (activeTab === 'duplicates' && report.duplicates.length) {
    const visCount = Math.min(dupsVisible, report.duplicates.length);
    let allOpen = visCount > 0;
    for (let i = 0; i < visCount; i++) {
      if (!expandedDups.has(i)) { allOpen = false; break; }
    }
    html += `<button class="btn" id="selVisibleDups">Select Visible (${fmtNum(visCount)})</button>`;
    html += `<button class="btn" id="toggleAllDups">${allOpen ? 'Collapse All' : 'Expand All'}</button>`;
  }
  if (totalSelected) {
    html += `<button class="btn" id="clearSel">Clear Selected (${fmtNum(totalSelected)})</button>`;
  }
  if (fixedCount) {
    html += `<button class="btn" id="resetFixed">Reset Fixed (${fmtNum(fixedCount)})</button>`;
  }
  document.getElementById('tab-actions').innerHTML = html;
}

function renderFindingsAndControls() {
  const filtered = getFilteredFindings();
  const totalFiltered = filtered.length;
  const slice = filtered.slice(0, findingsVisible);
  const shown = slice.length;

  document.getElementById('filter-meta').textContent =
    totalFiltered === report.findings.length
      ? `${fmtNum(totalFiltered)} findings`
      : `${fmtNum(totalFiltered)} of ${fmtNum(report.findings.length)} findings`;

  renderHeaderAndActions(totalFiltered);

  const container = document.getElementById('findings-list');
  if (totalFiltered === 0) {
    const hasFilter = query || sevFilter !== 'all' || catFilter !== 'all' || hideFixed;
    container.innerHTML = `
      <div class="empty">
        <p>No findings match the current filter.</p>
        ${hasFilter ? '<button class="btn" id="resetFiltersBtn">Reset filters</button>' : ''}
      </div>`;
    return;
  }

  let rowsHtml = '';
  for (let i = 0; i < shown; i++) {
    const f = slice[i];
    const key = findingKey(f);
    const isFixed = fixedSet.has(key);
    const isSel = selectedFindings.has(key);
    const ctx = (f.code_context && f.code_context.length)
      ? f.code_context
      : (f.snippet ? [{ line: f.line, text: f.snippet, highlight: true }] : []);

    rowsHtml += `
      <article class="list-row${isFixed ? ' is-fixed' : ''}${isSel ? ' is-selected' : ''}">
        <div class="row-head">
          <label class="row-sel-label" title="Select for AI prompt">
            <input type="checkbox" class="row-cb sel-f-cb" data-key="${esc(key)}" ${isSel ? 'checked' : ''} aria-label="Select finding ${esc(f.rule_id)}" />
          </label>
          <span class="sev-indicator sev-text-${esc(f.severity)}">
            <span class="sev-dot dot-${esc(f.severity)}"></span>${esc(f.severity)}
          </span>
          <span class="rule-id mono">${esc(f.rule_id)}</span>
          <span class="row-title">${esc(f.title)}</span>
          <span class="row-meta-inline">
            <span class="meta-sep">&middot;</span>
            <span>${esc(f.category.replace('_', ' '))}</span>
            <span class="meta-sep">&middot;</span>
            <span class="num">~${f.effort_mins || 10}m</span>
          </span>
          <div class="row-tools">
            <label class="fix-toggle">
              <input type="checkbox" class="row-cb fx-cb" data-key="${esc(key)}" ${isFixed ? 'checked' : ''} />
              <span class="fx-label">${isFixed ? 'Fixed' : 'Mark fixed'}</span>
            </label>
            <button class="btn ghost copy-ai-f" data-key="${esc(key)}" title="Copy AI fix prompt">${ICONS.prompt}<span>Copy AI Prompt</span></button>
            <button class="loc-btn mono" data-copy="${esc(f.file)}:${f.line}" title="Copy file:line">${esc(f.file)}:${f.line}:${f.column}</button>
          </div>
        </div>
        <div class="row-body">
          <p class="row-msg">${esc(f.message)}</p>
          ${renderCodeBlock(ctx, 'hl')}
          <div class="remediation">
            <span class="remediation-label">Fix</span>
            <span>${esc(f.suggestion)}</span>
          </div>
        </div>
      </article>`;
  }

  const remaining = totalFiltered - shown;
  const nextBatch = Math.min(FINDINGS_PAGE_SIZE, remaining);
  const pagerHtml = remaining > 0 ? `
    <div class="pager">
      <span class="num">Showing ${fmtNum(shown)} of ${fmtNum(totalFiltered)} findings</span>
      <div class="pager-actions">
        <button class="btn" id="loadMoreFindings">Show ${fmtNum(nextBatch)} more (showing ${fmtNum(shown)} of ${fmtNum(totalFiltered)})</button>
      </div>
    </div>` : '';

  container.innerHTML = `<div class="list-panel">${rowsHtml}${pagerHtml}</div>`;
}

function renderDuplicates() {
  const container = document.getElementById('pane-duplicates');
  const total = report.duplicates.length;
  if (total === 0) {
    container.innerHTML = `<div class="empty"><p>No duplicated code blocks detected.</p></div>`;
    return;
  }

  const shown = Math.min(dupsVisible, total);
  let rowsHtml = '';
  for (let idx = 0; idx < shown; idx++) {
    const d = report.duplicates[idx];
    const isOpen = expandedDups.has(idx);
    const isSel = selectedDups.has(idx);
    const fnHint = (d.function_a && d.function_b)
      ? `<span class="fn-hint mono">Reuse: ${esc(d.function_a)} &harr; ${esc(d.function_b)}</span>`
      : '';

    rowsHtml += `
      <article class="list-row${isSel ? ' is-selected' : ''}">
        <div class="row-head">
          <label class="row-sel-label" title="Select for AI prompt">
            <input type="checkbox" class="row-cb sel-d-cb" data-idx="${idx}" ${isSel ? 'checked' : ''} aria-label="Select duplicate block ${idx + 1}" />
          </label>
          <span class="sev-indicator sev-text-dup">
            <span class="sev-dot dot-dup"></span><span class="num">${d.lines} lines</span>
          </span>
          <span class="dup-locs mono">
            <span>${esc(d.file_a)}:${d.start_line_a}-${d.end_line_a}</span>
            <span class="dup-arrow">&harr;</span>
            <span>${esc(d.file_b)}:${d.start_line_b}-${d.end_line_b}</span>
          </span>
          ${fnHint}
          <div class="row-tools">
            <button class="btn ghost toggle-dup" data-idx="${idx}">${ICONS.code}<span>${isOpen ? 'Hide Code' : 'Show Code'}</span></button>
            <button class="btn ghost copy-ai-d" data-idx="${idx}">${ICONS.prompt}<span>Copy AI Prompt</span></button>
          </div>
        </div>
        <div class="row-body">
          <div class="remediation">
            <span class="remediation-label">Refactor</span>
            <span>${esc(d.suggestion || 'Extract duplicated logic into a shared helper function.')}</span>
          </div>
          ${isOpen ? `
            <div class="dup-grid">
              ${renderCodeBlock(d.code_a, 'dup-hl', `<span><strong>A</strong> &middot; ${esc(d.file_a)}:${d.start_line_a}-${d.end_line_a}</span><span>${d.function_a ? esc(d.function_a) + '()' : ''}</span>`)}
              ${renderCodeBlock(d.code_b, 'dup-hl', `<span><strong>B</strong> &middot; ${esc(d.file_b)}:${d.start_line_b}-${d.end_line_b}</span><span>${d.function_b ? esc(d.function_b) + '()' : ''}</span>`)}
            </div>` : ''}
        </div>
      </article>`;
  }

  const remaining = total - shown;
  const nextBatch = Math.min(DUPS_PAGE_SIZE, remaining);
  const pagerHtml = remaining > 0 ? `
    <div class="pager">
      <span class="num">Showing ${fmtNum(shown)} of ${fmtNum(total)} duplicate blocks</span>
      <div class="pager-actions">
        <button class="btn" id="loadMoreDups">Show ${fmtNum(nextBatch)} more (showing ${fmtNum(shown)} of ${fmtNum(total)})</button>
      </div>
    </div>` : '';

  container.innerHTML = `<div class="list-panel">${rowsHtml}${pagerHtml}</div>`;
}

function renderFiles() {
  const container = document.getElementById('pane-files');
  const total = report.files.length;
  if (total === 0) {
    container.innerHTML = `<div class="empty"><p>No files were scanned.</p></div>`;
    return;
  }

  const shown = Math.min(filesVisible, total);
  let rowsHtml = '';
  for (let i = 0; i < shown; i++) {
    const f = report.files[i];
    rowsHtml += `
      <tr>
        <td class="file-path-cell mono">${esc(f.path)}</td>
        <td class="num-col num">${fmtNum(f.lines)}</td>
        <td class="num-col num">${fmtNum(f.code_lines)}</td>
        <td class="num-col num">${fmtNum(f.functions)}</td>
        <td class="num-col num">${fmtNum(f.max_complexity)}</td>
        <td class="num-col num ${f.issues ? 'issue-nonzero' : 'issue-zero'}">${fmtNum(f.issues)}</td>
      </tr>`;
  }

  const remaining = total - shown;
  const nextBatch = Math.min(FILES_PAGE_SIZE, remaining);
  const pagerHtml = remaining > 0 ? `
    <div class="pager">
      <span class="num">Showing ${fmtNum(shown)} of ${fmtNum(total)} files</span>
      <div class="pager-actions">
        <button class="btn" id="loadMoreFiles">Show ${fmtNum(nextBatch)} more (showing ${fmtNum(shown)} of ${fmtNum(total)})</button>
      </div>
    </div>` : '';

  container.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>File</th>
            <th class="num-col">Lines</th>
            <th class="num-col">Code</th>
            <th class="num-col">Functions</th>
            <th class="num-col">Max Complexity</th>
            <th class="num-col">Issues</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      ${pagerHtml}
    </div>`;
}

/* ---------------- Hotspot Map: Squarified Treemap & 3-Column Sankey Flow ---------------- */
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 1, clean: 0 };
const CAT_LABELS = {
  secret: 'Secret',
  security: 'Security',
  data_leak: 'Data Leak',
  resource_leak: 'Resource Leak',
  complexity: 'Complexity',
  smell: 'Smell'
};

const hmState = {
  mounted: false,
  mode: 'treemap',     // 'treemap' | 'flow'
  scope: 'all',        // 'all' | 'crit_high' | 'sec_leaks'
  sizeBy: 'issues',    // 'issues' | 'lines'
  path: [],            // drilled folder segments
  tree: null,
  inspector: null,     // { kind, title, subtitle, filterType, filterVal, findings, dups }
  tileMap: new Map(),
  flowNodes: new Map()
};

function baseName(p) {
  const parts = String(p).split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

function shortRuleTitle(title, ruleId) {
  let t = String(title || ruleId || '').trim();
  t = t.replace(/\s*\([^)]*\)\s*/g, ' ').replace(/\s+/g, ' ').trim();
  t = t.replace(/^(Avoid|Detected|Potential|Possible|Unsafe|Insecure)\s+/i, '');
  if (t.length > 24) {
    const cut = t.slice(0, 24);
    const sp = cut.lastIndexOf(' ');
    t = (sp > 10 ? cut.slice(0, sp) : cut).trim();
  }
  return t || ruleId;
}

function getScopedFindings(scope) {
  if (scope === 'all') return report.findings;
  const out = [];
  for (let i = 0; i < report.findings.length; i++) {
    const f = report.findings[i];
    if (scope === 'crit_high' && (f.severity === 'critical' || f.severity === 'high')) out.push(f);
    else if (scope === 'sec_leaks' && (f.category === 'secret' || f.category === 'security' || f.category === 'data_leak' || f.category === 'resource_leak')) out.push(f);
  }
  return out;
}

function getFlowCatColor(cat) {
  const isDark = theme === 'dark';
  const map = isDark ? {
    secret: '#f43f5e',
    security: '#f59e0b',
    data_leak: '#22d3ee',
    resource_leak: '#34d399',
    complexity: '#818cf8',
    smell: '#a78bfa'
  } : {
    secret: '#e11d48',
    security: '#d97706',
    data_leak: '#0891b2',
    resource_leak: '#059669',
    complexity: '#4f46e5',
    smell: '#7c3aed'
  };
  return map[cat] || map.smell;
}

function buildHotspotTree(scope) {
  const findings = getScopedFindings(scope);
  const fileInfo = new Map();

  const ensureFile = (rawPath) => {
    const p = String(rawPath).replace(/\\/g, '/').replace(/^\.\//, '');
    let e = fileInfo.get(p);
    if (!e) {
      e = { path: p, lines: 1, findings: [], dups: [] };
      fileInfo.set(p, e);
    }
    return e;
  };

  for (let i = 0; i < report.files.length; i++) {
    const f = report.files[i];
    const e = ensureFile(f.path);
    e.lines = Math.max(1, f.code_lines || f.lines || 1);
  }
  for (let i = 0; i < findings.length; i++) {
    ensureFile(findings[i].file).findings.push(findings[i]);
  }
  if (scope === 'all') {
    for (let i = 0; i < report.duplicates.length; i++) {
      const d = report.duplicates[i];
      ensureFile(d.file_a).dups.push(d);
      if (d.file_b !== d.file_a) ensureFile(d.file_b).dups.push(d);
    }
  }

  const makeFolder = (name, path) => ({
    kind: 'folder',
    name,
    path,
    children: new Map(),
    fileCount: 0,
    lines: 0,
    findings: [],
    dups: [],
    sevCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    worstRank: 0,
    worstSev: 'clean',
    effortMins: 0
  });

  const root = makeFolder('All', '');

  for (const fe of fileInfo.values()) {
    const segs = fe.path.split('/').filter(Boolean);
    if (!segs.length) continue;

    const fSev = { critical: 0, high: 0, medium: 0, low: 0 };
    let worstRank = 0, worstSev = 'clean', effortMins = 0;
    for (let i = 0; i < fe.findings.length; i++) {
      const f = fe.findings[i];
      effortMins += (f.effort_mins || 10);
      const sev = f.severity === 'info' ? 'low' : f.severity;
      if (fSev[sev] !== undefined) fSev[sev]++;
      const r = SEV_RANK[sev] || 1;
      if (r > worstRank) { worstRank = r; worstSev = sev; }
    }

    const fileNode = {
      kind: 'file',
      name: segs[segs.length - 1],
      path: fe.path,
      fileCount: 1,
      lines: fe.lines,
      findings: fe.findings,
      dups: fe.dups,
      sevCounts: fSev,
      worstRank,
      worstSev,
      effortMins
    };

    let cur = root;
    const addStats = (folder) => {
      folder.fileCount += 1;
      folder.lines += fe.lines;
      folder.effortMins += effortMins;
      folder.sevCounts.critical += fSev.critical;
      folder.sevCounts.high += fSev.high;
      folder.sevCounts.medium += fSev.medium;
      folder.sevCounts.low += fSev.low;
      if (worstRank > folder.worstRank) {
        folder.worstRank = worstRank;
        folder.worstSev = worstSev;
      }
      for (let k = 0; k < fe.findings.length; k++) folder.findings.push(fe.findings[k]);
      for (let k = 0; k < fe.dups.length; k++) folder.dups.push(fe.dups[k]);
    };

    addStats(root);
    let prefix = '';
    for (let s = 0; s < segs.length - 1; s++) {
      const seg = segs[s];
      prefix = prefix ? prefix + '/' + seg : seg;
      let next = cur.children.get(seg);
      if (!next) {
        next = makeFolder(seg, prefix);
        cur.children.set(seg, next);
      }
      addStats(next);
      cur = next;
    }
    cur.children.set(fileNode.name, fileNode);
  }

  return root;
}

function getCurrentFolderNode() {
  let cur = hmState.tree;
  if (!cur) return null;
  for (let i = 0; i < hmState.path.length; i++) {
    const next = cur.children && cur.children.get(hmState.path[i]);
    if (!next || next.kind !== 'folder') {
      hmState.path = hmState.path.slice(0, i);
      break;
    }
    cur = next;
  }
  return cur;
}

// Bruls-Huizing-van Wijk Squarified Treemap layout
function squarifyLayout(items, x, y, w, h) {
  const results = [];
  if (!items.length || w <= 0 || h <= 0) return results;

  const totalWeight = items.reduce((s, it) => s + it.weight, 0);
  if (totalWeight <= 0) return results;

  const scale = (w * h) / totalWeight;
  const scaled = items.map(it => ({ item: it, area: it.weight * scale }));

  const worstRatio = (row, side) => {
    if (!row.length || side <= 0) return Infinity;
    let sum = 0, minA = Infinity, maxA = 0;
    for (let i = 0; i < row.length; i++) {
      const a = row[i].area;
      sum += a;
      if (a < minA) minA = a;
      if (a > maxA) maxA = a;
    }
    if (sum <= 0 || minA <= 0) return Infinity;
    const s2 = side * side;
    return Math.max((s2 * maxA) / (sum * sum), (sum * sum) / (s2 * minA));
  };

  let rx = x, ry = y, rw = w, rh = h;
  let idx = 0;

  while (idx < scaled.length) {
    const horizontal = rw >= rh;
    const side = horizontal ? rh : rw;
    const row = [scaled[idx++]];

    while (idx < scaled.length) {
      const cand = row.concat(scaled[idx]);
      if (worstRatio(cand, side) <= worstRatio(row, side)) {
        row.push(scaled[idx++]);
      } else {
        break;
      }
    }

    const rowArea = row.reduce((s, r) => s + r.area, 0);
    const thickness = side > 0 ? rowArea / side : 0;
    let offset = 0;

    for (let i = 0; i < row.length; i++) {
      const len = thickness > 0 ? row[i].area / thickness : 0;
      if (horizontal) {
        results.push({ item: row[i].item, x: rx, y: ry + offset, w: thickness, h: len });
      } else {
        results.push({ item: row[i].item, x: rx + offset, y: ry, w: len, h: thickness });
      }
      offset += len;
    }

    if (horizontal) { rx += thickness; rw = Math.max(0, rw - thickness); }
    else { ry += thickness; rh = Math.max(0, rh - thickness); }
  }

  return results;
}

function renderTreemap() {
  const stage = document.getElementById('hmCanvasArea');
  const crumbBar = document.getElementById('hmBreadcrumbBar');
  if (!stage || !crumbBar) return;

  crumbBar.classList.remove('hidden');
  const folder = getCurrentFolderNode();
  if (!folder) return;

  // Render Breadcrumb trail
  let crumbsHtml = `<button class="hm-crumb${hmState.path.length === 0 ? ' current' : ''}" data-depth="0">All</button>`;
  for (let i = 0; i < hmState.path.length; i++) {
    const isLast = i === hmState.path.length - 1;
    crumbsHtml += `<span class="hm-crumb-sep">/</span><button class="hm-crumb mono${isLast ? ' current' : ''}" data-depth="${i + 1}">${esc(hmState.path[i])}</button>`;
  }
  crumbBar.innerHTML = `
    <div class="hm-crumbs">${crumbsHtml}</div>
    <div class="hm-crumb-meta num">${fmtNum(folder.fileCount)} files &middot; ${fmtNum(folder.findings.length)} issues &middot; ${fmtEffort(folder.effortMins)} fix effort</div>
  `;

  let children = Array.from(folder.children.values());
  const useIssues = hmState.sizeBy === 'issues' && folder.findings.length > 0;
  if (useIssues) {
    children = children.filter(c => c.findings.length > 0);
  }

  if (!children.length) {
    stage.innerHTML = `
      <div class="hm-empty">
        <span>No findings in this scope.</span>
        ${hmState.scope !== 'all' ? '<button class="btn" id="hmShowAllBtn">Show All Issues</button>' : ''}
      </div>`;
    return;
  }

  const weighted = children.map(c => ({
    node: c,
    weight: useIssues ? Math.max(1, c.findings.length) : Math.max(1, c.lines)
  }));
  weighted.sort((a, b) => b.weight - a.weight);

  // Cap flat directories to 120 tiles + 1 grouped remainder tile for instant render
  const MAX_TILES = 120;
  let displayItems = weighted;
  if (weighted.length > MAX_TILES) {
    const head = weighted.slice(0, MAX_TILES - 1);
    const tail = weighted.slice(MAX_TILES - 1);
    const agg = {
      kind: 'group',
      name: `${tail.length} other items`,
      path: folder.path ? folder.path + '/...' : 'Other items',
      fileCount: 0,
      lines: 0,
      findings: [],
      dups: [],
      sevCounts: { critical: 0, high: 0, medium: 0, low: 0 },
      worstRank: 0,
      worstSev: 'clean',
      effortMins: 0
    };
    let wSum = 0;
    for (let i = 0; i < tail.length; i++) {
      const n = tail[i].node;
      wSum += tail[i].weight;
      agg.fileCount += n.fileCount;
      agg.lines += n.lines;
      agg.effortMins += n.effortMins;
      agg.sevCounts.critical += n.sevCounts.critical;
      agg.sevCounts.high += n.sevCounts.high;
      agg.sevCounts.medium += n.sevCounts.medium;
      agg.sevCounts.low += n.sevCounts.low;
      if (n.worstRank > agg.worstRank) { agg.worstRank = n.worstRank; agg.worstSev = n.worstSev; }
      for (let k = 0; k < n.findings.length; k++) agg.findings.push(n.findings[k]);
      for (let k = 0; k < n.dups.length; k++) agg.dups.push(n.dups[k]);
    }
    head.push({ node: agg, weight: wSum });
    displayItems = head;
  }

  stage.innerHTML = `<div class="tm-wrap"><div id="tmCanvas" class="tm-canvas"></div></div>`;
  const canvasEl = document.getElementById('tmCanvas');
  const rect = canvasEl.getBoundingClientRect();
  const W = rect.width || 1100;
  const H = rect.height || 544;

  const rects = squarifyLayout(displayItems, 0, 0, W, H);
  hmState.tileMap.clear();

  const gap = 2;
  let html = '';
  for (let i = 0; i < rects.length; i++) {
    const r = rects[i];
    const n = r.item.node;
    const tw = Math.max(1, r.w - gap);
    const th = Math.max(1, r.h - gap);
    const tid = 't' + i;
    hmState.tileMap.set(tid, n);

    const showLabel = tw >= 72 && th >= 36;
    const showSub = tw >= 96 && th >= 54;
    const nameText = n.kind === 'folder' ? n.name + '/' : n.name;
    const countText = n.findings.length > 0
      ? (tw >= 130 ? `${fmtNum(n.findings.length)} issues` : fmtNum(n.findings.length))
      : '0';
    const subText = n.kind === 'folder'
      ? `${fmtNum(n.fileCount)} files · ${fmtEffort(n.effortMins)}`
      : `${fmtNum(n.lines)} lines${n.effortMins ? ' · ' + fmtEffort(n.effortMins) : ''}`;

    html += `<div class="tm-tile sev-${esc(n.worstSev)}" data-tid="${tid}" style="left:${r.x.toFixed(1)}px;top:${r.y.toFixed(1)}px;width:${tw.toFixed(1)}px;height:${th.toFixed(1)}px">${
      showLabel
        ? `<div class="tm-head"><span class="tm-name ${n.kind === 'file' ? 'mono' : ''}">${esc(nameText)}</span><span class="tm-count num">${esc(countText)}</span></div>${
            showSub ? `<div class="tm-sub num">${esc(subText)}</div>` : ''
          }`
        : ''
    }</div>`;
  }
  canvasEl.innerHTML = html;
}

function getPackageKey(filePath) {
  const parts = String(filePath).replace(/\\/g, '/').replace(/^\.\//, '').split('/').filter(Boolean);
  if (parts.length >= 3) return parts[0] + '/' + parts[1];
  if (parts.length === 2) return parts[0];
  return parts[0] || filePath;
}

function renderSankeyFlow() {
  const stage = document.getElementById('hmCanvasArea');
  const crumbBar = document.getElementById('hmBreadcrumbBar');
  if (!stage || !crumbBar) return;

  crumbBar.classList.add('hidden');
  const findings = getScopedFindings(hmState.scope);
  if (!findings.length) {
    stage.innerHTML = `
      <div class="hm-empty">
        <span>No findings match this scope.</span>
        ${hmState.scope !== 'all' ? '<button class="btn" id="hmShowAllBtn">Show All Issues</button>' : ''}
      </div>`;
    return;
  }

  // Group Top 10 Rules
  const ruleMap = new Map();
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    let r = ruleMap.get(f.rule_id);
    if (!r) {
      r = { rule_id: f.rule_id, title: f.title, category: f.category, findings: [] };
      ruleMap.set(f.rule_id, r);
    }
    r.findings.push(f);
  }
  const topRules = Array.from(ruleMap.values())
    .sort((a, b) => b.findings.length - a.findings.length)
    .slice(0, 10);
  const topRuleSet = new Set(topRules.map(r => r.rule_id));

  // Build Categories & Top 12 Packages from Top 10 Rules so ribbons balance cleanly
  const catMap = new Map();
  const pkgMap = new Map();
  const catRuleCount = new Map();
  const rulePkgCount = new Map();

  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    if (!topRuleSet.has(f.rule_id)) continue;

    let c = catMap.get(f.category);
    if (!c) { c = { id: f.category, label: CAT_LABELS[f.category] || f.category, findings: [] }; catMap.set(f.category, c); }
    c.findings.push(f);

    const crKey = f.category + '|' + f.rule_id;
    catRuleCount.set(crKey, (catRuleCount.get(crKey) || 0) + 1);

    const pkg = getPackageKey(f.file);
    let p = pkgMap.get(pkg);
    if (!p) { p = { id: pkg, label: pkg, findings: [] }; pkgMap.set(pkg, p); }
    p.findings.push(f);
  }

  const cats = Array.from(catMap.values()).sort((a, b) => b.findings.length - a.findings.length);
  const topPkgs = Array.from(pkgMap.values())
    .sort((a, b) => b.findings.length - a.findings.length)
    .slice(0, 12);
  const topPkgSet = new Set(topPkgs.map(p => p.id));

  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    if (!topRuleSet.has(f.rule_id)) continue;
    const pkg = getPackageKey(f.file);
    if (!topPkgSet.has(pkg)) continue;
    const rpKey = f.rule_id + '|' + pkg;
    rulePkgCount.set(rpKey, (rulePkgCount.get(rpKey) || 0) + 1);
  }

  const stageRect = stage.getBoundingClientRect();
  const W = Math.max(760, Math.round(stageRect.width || 1100));
  const H = 560;
  const topPad = 36;
  const botPad = 20;
  const availH = H - topPad - botPad;
  const barW = 12;

  const col1X = 148;
  const col2X = Math.round(W * 0.45);
  const col3X = W - 240;

  const layoutCol = (list, gap) => {
    const totalVal = list.reduce((s, x) => s + x.findings.length, 0) || 1;
    const totalGap = gap * Math.max(0, list.length - 1);
    const usableH = Math.max(60, availH - totalGap);
    let y = topPad;
    return list.map(item => {
      const h = Math.max(8, (item.findings.length / totalVal) * usableH);
      const out = { item, y, h, outOff: 0, inOff: 0 };
      y += h + gap;
      return out;
    });
  };

  const c1 = layoutCol(cats, 12);
  const c2 = layoutCol(topRules, 10);
  const c3 = layoutCol(topPkgs, 8);

  const c1Map = new Map(c1.map(n => [n.item.id, n]));
  const c2Map = new Map(c2.map(n => [n.item.rule_id, n]));
  const c3Map = new Map(c3.map(n => [n.item.id, n]));

  hmState.flowNodes.clear();

  const ribbonPath = (x1, y1, h1, x2, y2, h2) => {
    const mx = (x1 + x2) / 2;
    return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2} L${x2},${y2 + h2} C${mx},${y2 + h2} ${mx},${y1 + h1} ${x1},${y1 + h1} Z`;
  };

  let ribbonsSvg = '';

  // Ribbons: Col 1 (Category) -> Col 2 (Rule)
  for (let i = 0; i < c1.length; i++) {
    const src = c1[i];
    const srcTotal = src.item.findings.length || 1;
    const color = getFlowCatColor(src.item.id);
    for (let j = 0; j < c2.length; j++) {
      const dst = c2[j];
      const cnt = catRuleCount.get(src.item.id + '|' + dst.item.rule_id) || 0;
      if (!cnt) continue;
      const dstTotal = dst.item.findings.length || 1;
      const h1 = (cnt / srcTotal) * src.h;
      const h2 = (cnt / dstTotal) * dst.h;
      const d = ribbonPath(col1X + barW, src.y + src.outOff, h1, col2X, dst.y + dst.inOff, h2);
      src.outOff += h1;
      dst.inOff += h2;
      const srcId = 'cat:' + src.item.id;
      const dstId = 'rule:' + dst.item.rule_id;
      ribbonsSvg += `<path class="flow-ribbon" d="${d}" fill="${color}" fill-opacity="0.24" data-src="${esc(srcId)}" data-dst="${esc(dstId)}" data-label="${esc(src.item.label)} → ${esc(shortRuleTitle(dst.item.title, dst.item.rule_id))}" data-count="${cnt}" />`;
    }
  }

  // Ribbons: Col 2 (Rule) -> Col 3 (Package)
  for (let i = 0; i < c2.length; i++) {
    const src = c2[i];
    const color = getFlowCatColor(src.item.category);
    // Normalize outgoing ribbon heights against sum of outgoing links to Top 12 packages
    let outSum = 0;
    for (let j = 0; j < c3.length; j++) {
      outSum += rulePkgCount.get(src.item.rule_id + '|' + c3[j].item.id) || 0;
    }
    if (!outSum) continue;
    const scaleOut = Math.min(1, outSum / (src.item.findings.length || 1));
    for (let j = 0; j < c3.length; j++) {
      const dst = c3[j];
      const cnt = rulePkgCount.get(src.item.rule_id + '|' + dst.item.id) || 0;
      if (!cnt) continue;
      const dstTotal = dst.item.findings.length || 1;
      const h1 = (cnt / outSum) * src.h * scaleOut;
      const h2 = (cnt / dstTotal) * dst.h;
      const d = ribbonPath(col2X + barW, src.y + src.outOff, h1, col3X, dst.y + dst.inOff, h2);
      src.outOff += h1;
      dst.inOff += h2;
      const srcId = 'rule:' + src.item.rule_id;
      const dstId = 'pkg:' + dst.item.id;
      ribbonsSvg += `<path class="flow-ribbon" d="${d}" fill="${color}" fill-opacity="0.22" data-src="${esc(srcId)}" data-dst="${esc(dstId)}" data-label="${esc(shortRuleTitle(src.item.title, src.item.rule_id))} → ${esc(dst.item.label)}" data-count="${cnt}" />`;
    }
  }

  let barsSvg = '';
  const trunc = (s, n) => s.length > n ? s.slice(0, n - 2) + '..' : s;

  // Col 1 bars & left labels
  for (let i = 0; i < c1.length; i++) {
    const n = c1[i];
    const nid = 'cat:' + n.item.id;
    const color = getFlowCatColor(n.item.id);
    hmState.flowNodes.set(nid, {
      kind: 'Category',
      title: n.item.label,
      subtitle: `${fmtNum(n.item.findings.length)} findings`,
      filterType: 'cat',
      filterVal: n.item.id,
      findings: n.item.findings,
      dups: []
    });
    const cy = n.y + n.h / 2;
    barsSvg += `
      <rect class="flow-bar" data-nid="${esc(nid)}" x="${col1X}" y="${n.y}" width="${barW}" height="${n.h}" rx="2.5" fill="${color}" />
      <text class="flow-label" data-nid="${esc(nid)}" x="${col1X - 10}" y="${cy}" text-anchor="end" dominant-baseline="central">${esc(n.item.label)} <tspan class="flow-label-count">(${fmtNum(n.item.findings.length)})</tspan></text>`;
  }

  // Col 2 bars & right labels
  for (let i = 0; i < c2.length; i++) {
    const n = c2[i];
    const nid = 'rule:' + n.item.rule_id;
    const color = getFlowCatColor(n.item.category);
    const shortT = shortRuleTitle(n.item.title, n.item.rule_id);
    hmState.flowNodes.set(nid, {
      kind: `Rule · ${n.item.rule_id}`,
      title: n.item.title || n.item.rule_id,
      subtitle: `${fmtNum(n.item.findings.length)} findings`,
      filterType: 'query',
      filterVal: n.item.rule_id,
      findings: n.item.findings,
      dups: []
    });
    const cy = n.y + n.h / 2;
    barsSvg += `
      <rect class="flow-bar" data-nid="${esc(nid)}" x="${col2X}" y="${n.y}" width="${barW}" height="${n.h}" rx="2.5" fill="${color}" />
      <text class="flow-label" data-nid="${esc(nid)}" x="${col2X + barW + 8}" y="${cy}" text-anchor="start" dominant-baseline="central">${esc(trunc(shortT, 22))} <tspan class="flow-label-count">(${fmtNum(n.item.findings.length)})</tspan></text>`;
  }

  // Col 3 bars & right labels
  for (let i = 0; i < c3.length; i++) {
    const n = c3[i];
    const nid = 'pkg:' + n.item.id;
    const fill = theme === 'dark' ? '#94a3b8' : '#475569';
    hmState.flowNodes.set(nid, {
      kind: 'Package / Path',
      title: n.item.label,
      subtitle: `${fmtNum(n.item.findings.length)} findings`,
      filterType: 'query',
      filterVal: n.item.id,
      findings: n.item.findings,
      dups: []
    });
    const cy = n.y + n.h / 2;
    barsSvg += `
      <rect class="flow-bar" data-nid="${esc(nid)}" x="${col3X}" y="${n.y}" width="${barW}" height="${n.h}" rx="2.5" fill="${fill}" />
      <text class="flow-label mono" data-nid="${esc(nid)}" x="${col3X + barW + 8}" y="${cy}" text-anchor="start" dominant-baseline="central">${esc(trunc(n.item.label, 24))} <tspan class="flow-label-count">(${fmtNum(n.item.findings.length)})</tspan></text>`;
  }

  stage.innerHTML = `
    <svg id="flowSvg" class="flow-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet">
      <text class="flow-col-title" x="${col1X + barW}" y="18" text-anchor="end">Category</text>
      <text class="flow-col-title" x="${col2X}" y="18" text-anchor="start">Top Rules</text>
      <text class="flow-col-title" x="${col3X}" y="18" text-anchor="start">Top Packages / Files</text>
      <g id="flowRibbons">${ribbonsSvg}</g>
      <g id="flowBars">${barsSvg}</g>
    </svg>`;
}

function showHmTooltip(html, clientX, clientY) {
  const tt = document.getElementById('hmTooltip');
  const stage = document.getElementById('hmStage');
  if (!tt || !stage) return;
  if (!html) {
    tt.classList.add('hidden');
    return;
  }
  tt.innerHTML = html;
  tt.classList.remove('hidden');
  const rect = stage.getBoundingClientRect();
  let x = clientX - rect.left + 14;
  let y = clientY - rect.top + 14;
  const tw = tt.offsetWidth || 240;
  const th = tt.offsetHeight || 60;
  if (x + tw > rect.width - 12) x = clientX - rect.left - tw - 12;
  if (y + th > rect.height - 12) y = clientY - rect.top - th - 12;
  tt.style.left = Math.max(8, x) + 'px';
  tt.style.top = Math.max(8, y) + 'px';
}

function renderHmInspector() {
  const el = document.getElementById('hmInspector');
  if (!el) return;
  const info = hmState.inspector;
  if (!info) {
    el.classList.add('hidden');
    el.innerHTML = '';
    return;
  }
  el.classList.remove('hidden');

  const findings = info.findings || [];
  const dups = info.dups || [];
  let c = 0, h = 0, m = 0, l = 0, eff = 0;
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    eff += (f.effort_mins || 10);
    if (f.severity === 'critical') c++;
    else if (f.severity === 'high') h++;
    else if (f.severity === 'medium') m++;
    else l++;
  }

  let listHtml = '';
  const maxShow = 60;
  for (let i = 0; i < Math.min(findings.length, maxShow); i++) {
    const f = findings[i];
    const showFile = info.kind !== 'File';
    const primary = showFile ? `${f.rule_id} · ${baseName(f.file)}` : f.rule_id;
    const loc = showFile ? `${f.file}:${f.line}` : `L${f.line}`;
    listHtml += `
      <div class="inspector-item">
        <div class="inspector-item-top">
          <span class="inspector-item-id mono"><span class="sev-dot dot-${esc(f.severity)}"></span>${esc(primary)}</span>
          <span class="inspector-item-loc mono num" title="${esc(f.file)}:${f.line}">${esc(loc)}</span>
        </div>
        <div class="inspector-item-msg">${esc(f.message)}</div>
      </div>`;
  }
  if (findings.length > maxShow) {
    listHtml += `<div class="inspector-item" style="color:var(--muted);text-align:center">+ ${fmtNum(findings.length - maxShow)} more findings</div>`;
  }
  for (let i = 0; i < Math.min(dups.length, 20); i++) {
    const d = dups[i];
    listHtml += `
      <div class="inspector-item">
        <div class="inspector-item-top">
          <span class="inspector-item-id"><span class="sev-dot dot-dup"></span>Duplicated block</span>
          <span class="inspector-item-loc num">${d.lines} lines</span>
        </div>
        <div class="inspector-item-msg mono">${esc(d.file_a)}:${d.start_line_a} &harr; ${esc(d.file_b)}:${d.start_line_b}</div>
      </div>`;
  }
  if (!findings.length && !dups.length) {
    listHtml = `<div class="inspector-item" style="color:var(--muted);text-align:center;padding:24px">No issues in this item.</div>`;
  }

  const canCopy = findings.length > 0 || dups.length > 0;
  el.innerHTML = `
    <div class="inspector-head">
      <div style="min-width:0">
        <div class="inspector-kind">${esc(info.kind)}</div>
        <div class="inspector-title ${info.kind === 'File' || info.kind === 'Folder' || info.kind === 'Package / Path' ? 'mono' : ''}">${esc(info.title)}</div>
      </div>
      <button class="btn ghost" id="closeHmInspector" aria-label="Close inspector">${ICONS.close}</button>
    </div>
    <div class="inspector-meta">
      <div class="sev-inline num" style="margin-top:0">
        ${c ? `<span class="sev-stat"><span class="sev-dot dot-critical"></span>C ${c}</span>` : ''}
        ${h ? `<span class="sev-stat"><span class="sev-dot dot-high"></span>H ${h}</span>` : ''}
        ${m ? `<span class="sev-stat"><span class="sev-dot dot-medium"></span>M ${m}</span>` : ''}
        ${l ? `<span class="sev-stat"><span class="sev-dot dot-low"></span>L ${l}</span>` : ''}
        ${dups.length ? `<span class="sev-stat"><span class="sev-dot dot-dup"></span>${dups.length} dup</span>` : ''}
        ${eff ? `<span class="sev-stat" style="color:var(--muted)">&middot; ~${fmtEffort(eff)}</span>` : ''}
      </div>
      <div class="inspector-actions">
        <button class="btn" id="hmInspectorFilter" ${findings.length ? '' : 'disabled'}>${ICONS.filter}<span>Filter in Findings</span></button>
        <button class="btn primary" id="hmInspectorCopy" ${canCopy ? '' : 'disabled'}>${ICONS.prompt}<span>Copy AI Fix Prompt</span></button>
      </div>
    </div>
    <div class="inspector-list">${listHtml}</div>
  `;
}

function renderHotspotView() {
  if (!hmState.tree) hmState.tree = buildHotspotTree(hmState.scope);

  // Sync mode & Treemap-only controls
  document.querySelectorAll('#hmModeSeg .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.mode === hmState.mode));
  document.getElementById('hmSizeWrap').classList.toggle('hidden', hmState.mode !== 'treemap');
  document.getElementById('hmInspectFolderBtn').classList.toggle('hidden', hmState.mode !== 'treemap');
  document.getElementById('hmLegend').classList.toggle('hidden', hmState.mode !== 'treemap');

  showHmTooltip(null);
  if (hmState.mode === 'treemap') renderTreemap();
  else renderSankeyFlow();
  renderHmInspector();
}

function mountHotspotPane() {
  const pane = document.getElementById('pane-hotspots');
  pane.innerHTML = `
    <div class="hm-shell">
      <div class="hm-toolbar">
        <div class="hm-toolbar-left">
          <div id="hmModeSeg" class="seg-ctrl" role="group" aria-label="Visualization mode">
            <button class="seg-btn active" data-mode="treemap">Treemap</button>
            <button class="seg-btn" data-mode="flow">Flow</button>
          </div>
          <select id="hmScope" class="select-ctrl" aria-label="Severity scope">
            <option value="all">All Issues</option>
            <option value="crit_high">Critical &amp; High</option>
            <option value="sec_leaks">Secrets &amp; Leaks</option>
          </select>
          <div id="hmSizeWrap" class="seg-ctrl" role="group" aria-label="Tile size metric">
            <button class="seg-btn active" data-size="issues">Size: Issues</button>
            <button class="seg-btn" data-size="lines">Size: Lines</button>
          </div>
        </div>
        <div class="hm-toolbar-right">
          <button class="btn" id="hmInspectFolderBtn">${ICONS.filter}<span>Inspect Folder</span></button>
          <span id="hmLegend" class="hm-legend">
            <span class="hm-leg-item"><span class="hm-leg-swatch sw-clean"></span>Clean</span>
            <span class="hm-leg-item"><span class="hm-leg-swatch sw-low"></span>Low</span>
            <span class="hm-leg-item"><span class="hm-leg-swatch sw-medium"></span>Medium</span>
            <span class="hm-leg-item"><span class="hm-leg-swatch sw-high"></span>High</span>
            <span class="hm-leg-item"><span class="hm-leg-swatch sw-critical"></span>Critical</span>
          </span>
        </div>
      </div>
      <div id="hmBreadcrumbBar" class="hm-breadcrumb-bar"></div>
      <div id="hmStage" class="hm-stage">
        <div id="hmCanvasArea" style="width:100%;height:100%"></div>
        <div id="hmTooltip" class="hm-tooltip hidden"></div>
        <aside id="hmInspector" class="hm-inspector hidden" aria-label="Hotspot inspector"></aside>
      </div>
    </div>
  `;

  document.getElementById('hmModeSeg').addEventListener('click', (e) => {
    const btn = e.target.closest('.seg-btn');
    if (!btn || btn.dataset.mode === hmState.mode) return;
    hmState.mode = btn.dataset.mode;
    hmState.inspector = null;
    renderHotspotView();
  });

  document.getElementById('hmSizeWrap').addEventListener('click', (e) => {
    const btn = e.target.closest('.seg-btn');
    if (!btn || btn.dataset.size === hmState.sizeBy) return;
    hmState.sizeBy = btn.dataset.size;
    document.querySelectorAll('#hmSizeWrap .seg-btn').forEach(b => b.classList.toggle('active', b.dataset.size === hmState.sizeBy));
    renderHotspotView();
  });

  document.getElementById('hmScope').onchange = (e) => {
    hmState.scope = e.target.value;
    hmState.path = [];
    hmState.inspector = null;
    hmState.tree = buildHotspotTree(hmState.scope);
    renderHotspotView();
  };

  document.getElementById('hmInspectFolderBtn').onclick = () => {
    const folder = getCurrentFolderNode();
    if (!folder) return;
    hmState.inspector = {
      kind: 'Folder',
      title: folder.path || report.root,
      filterType: 'query',
      filterVal: folder.path,
      findings: folder.findings,
      dups: folder.dups
    };
    renderHmInspector();
  };

  document.getElementById('hmBreadcrumbBar').addEventListener('click', (e) => {
    const btn = e.target.closest('.hm-crumb');
    if (!btn || btn.classList.contains('current')) return;
    const depth = Number(btn.dataset.depth);
    hmState.path = hmState.path.slice(0, depth);
    hmState.inspector = null;
    renderHotspotView();
  });

  const canvasArea = document.getElementById('hmCanvasArea');

  // Delegated click for Treemap tiles, Sankey bars, and Empty-state reset
  canvasArea.addEventListener('click', (e) => {
    if (e.target.closest('#hmShowAllBtn')) {
      hmState.scope = 'all';
      document.getElementById('hmScope').value = 'all';
      hmState.path = [];
      hmState.tree = buildHotspotTree('all');
      renderHotspotView();
      return;
    }

    const tile = e.target.closest('.tm-tile');
    if (tile) {
      const node = hmState.tileMap.get(tile.dataset.tid);
      if (!node) return;
      if (node.kind === 'folder') {
        hmState.path.push(node.name);
        hmState.inspector = null;
        renderHotspotView();
      } else {
        hmState.inspector = {
          kind: node.kind === 'file' ? 'File' : 'Grouped Items',
          title: node.path || node.name,
          filterType: 'query',
          filterVal: node.kind === 'file' ? node.path : (hmState.path.join('/')),
          findings: node.findings,
          dups: node.dups
        };
        renderHmInspector();
      }
      return;
    }

    const flowTarget = e.target.closest('.flow-bar, .flow-label');
    if (flowTarget && flowTarget.dataset.nid) {
      const info = hmState.flowNodes.get(flowTarget.dataset.nid);
      if (info) {
        hmState.inspector = info;
        renderHmInspector();
      }
    }
  });

  // Delegated hover for Treemap tooltips & Sankey path highlighting
  canvasArea.addEventListener('mousemove', (e) => {
    const tile = e.target.closest('.tm-tile');
    if (tile) {
      const n = hmState.tileMap.get(tile.dataset.tid);
      if (!n) return;
      const sc = n.sevCounts;
      const sevParts = [];
      if (sc.critical) sevParts.push(`<span class="sev-stat"><span class="sev-dot dot-critical"></span>C ${sc.critical}</span>`);
      if (sc.high) sevParts.push(`<span class="sev-stat"><span class="sev-dot dot-high"></span>H ${sc.high}</span>`);
      if (sc.medium) sevParts.push(`<span class="sev-stat"><span class="sev-dot dot-medium"></span>M ${sc.medium}</span>`);
      if (sc.low) sevParts.push(`<span class="sev-stat"><span class="sev-dot dot-low"></span>L ${sc.low}</span>`);
      if (!sevParts.length) sevParts.push('<span>Clean</span>');
      const countMeta = n.kind === 'folder' || n.kind === 'group'
        ? `${fmtNum(n.fileCount)} files &middot; ${fmtNum(n.lines)} lines`
        : `${fmtNum(n.lines)} lines`;
      const hint = n.kind === 'folder' ? 'Click to drill down' : 'Click to inspect';
      showHmTooltip(`
        <div class="hm-tt-title mono">${esc(n.path || n.name)}</div>
        <div class="hm-tt-meta num">${sevParts.join('')}</div>
        <div class="hm-tt-meta num" style="margin-top:3px"><span>${countMeta}</span>${n.effortMins ? `<span>&middot; ~${fmtEffort(n.effortMins)} fix</span>` : ''}<span>&middot; ${hint}</span></div>
      `, e.clientX, e.clientY);
      return;
    }

    const ribbon = e.target.closest('.flow-ribbon');
    if (ribbon) {
      const src = ribbon.dataset.src;
      const dst = ribbon.dataset.dst;
      canvasArea.querySelectorAll('.flow-ribbon').forEach(r => {
        const match = r === ribbon;
        r.classList.toggle('flow-hi', match);
        r.classList.toggle('flow-dim', !match);
      });
      canvasArea.querySelectorAll('.flow-bar, .flow-label').forEach(el => {
        const nid = el.dataset.nid;
        el.classList.toggle('flow-dim', nid !== src && nid !== dst);
      });
      showHmTooltip(`
        <div class="hm-tt-title">${esc(ribbon.dataset.label)}</div>
        <div class="hm-tt-meta num">${fmtNum(ribbon.dataset.count)} findings</div>
      `, e.clientX, e.clientY);
      return;
    }

    const bar = e.target.closest('.flow-bar, .flow-label');
    if (bar && bar.dataset.nid) {
      const nid = bar.dataset.nid;
      const connected = new Set([nid]);
      canvasArea.querySelectorAll('.flow-ribbon').forEach(r => {
        const match = r.dataset.src === nid || r.dataset.dst === nid;
        if (match) { connected.add(r.dataset.src); connected.add(r.dataset.dst); }
        r.classList.toggle('flow-hi', match);
        r.classList.toggle('flow-dim', !match);
      });
      canvasArea.querySelectorAll('.flow-bar, .flow-label').forEach(el => {
        el.classList.toggle('flow-dim', !connected.has(el.dataset.nid));
      });
      const info = hmState.flowNodes.get(nid);
      if (info) {
        showHmTooltip(`
          <div class="hm-tt-title">${esc(info.title)}</div>
          <div class="hm-tt-meta num"><span>${esc(info.kind)}</span><span>&middot;</span><span>${esc(info.subtitle)}</span><span>&middot; Click to inspect</span></div>
        `, e.clientX, e.clientY);
      }
      return;
    }

    clearFlowHighlight();
    showHmTooltip(null);
  });

  canvasArea.addEventListener('mouseleave', () => {
    clearFlowHighlight();
    showHmTooltip(null);
  });

  document.getElementById('hmInspector').addEventListener('click', (e) => {
    if (e.target.closest('#closeHmInspector')) {
      hmState.inspector = null;
      renderHmInspector();
      return;
    }
    const info = hmState.inspector;
    if (!info) return;
    if (e.target.closest('#hmInspectorCopy')) {
      copyText(buildAiPrompt(info.findings || [], info.dups || []), `Copied AI Fix Prompt for ${info.title}`);
      return;
    }
    if (e.target.closest('#hmInspectorFilter')) {
      if (info.filterType === 'cat') {
        query = '';
        catFilter = info.filterVal;
      } else {
        query = info.filterVal || '';
        catFilter = 'all';
      }
      sevFilter = hmState.scope === 'crit_high' ? 'all' : 'all';
      hideFixed = false;
      findingsVisible = FINDINGS_PAGE_SIZE;
      document.getElementById('q').value = query;
      document.getElementById('sev').value = 'all';
      document.getElementById('cat').value = catFilter;
      document.getElementById('hideFixedCb').checked = false;
      activeTab = 'findings';
      renderAll();
    }
  });

  let resizeTimer = null;
  window.addEventListener('resize', () => {
    if (activeTab !== 'hotspots') return;
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => renderHotspotView(), 120);
  });

  hmState.mounted = true;
  hmState.tree = buildHotspotTree(hmState.scope);
}

function clearFlowHighlight() {
  const area = document.getElementById('hmCanvasArea');
  if (!area) return;
  area.querySelectorAll('.flow-dim, .flow-hi').forEach(el => {
    el.classList.remove('flow-dim', 'flow-hi');
  });
}

function renderHotspotsTab() {
  if (!hmState.mounted) {
    mountHotspotPane();
  }
  renderHotspotView();
}

function renderTabsVisibility() {
  document.querySelectorAll('.tab').forEach(btn => {
    const isActive = btn.dataset.tab === activeTab;
    btn.classList.toggle('active', isActive);
    btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
  });
  document.getElementById('pane-findings').classList.toggle('hidden', activeTab !== 'findings');
  document.getElementById('pane-duplicates').classList.toggle('hidden', activeTab !== 'duplicates');
  document.getElementById('pane-files').classList.toggle('hidden', activeTab !== 'files');
  document.getElementById('pane-hotspots').classList.toggle('hidden', activeTab !== 'hotspots');
}

function renderAll() {
  renderThemeBtn();
  renderSummary();
  renderTabsVisibility();
  if (activeTab === 'findings') {
    renderFindingsAndControls();
  } else if (activeTab === 'duplicates') {
    renderDuplicates();
    renderHeaderAndActions();
  } else if (activeTab === 'files') {
    renderFiles();
    renderHeaderAndActions();
  } else if (activeTab === 'hotspots') {
    renderHeaderAndActions();
    renderHotspotsTab();
  }
}

mountShell();
renderAll();
</script>
</body>
</html>
"##;
