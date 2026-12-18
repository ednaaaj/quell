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
    background: var(--fail-bg);
    border: 1px solid var(--fail-bd);
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 16px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px 16px;
  }
  .gate-notice-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--fail);
    font-size: 12px;
    font-weight: 600;
    flex-shrink: 0;
  }
  .gate-reasons {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
    font-size: 12px;
    color: var(--text-2);
  }
  .gate-reason {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .gate-reason::before {
    content: "";
    width: 4px;
    height: 4px;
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

  /* Graph View — Obsidian-style interactive canvas */
  .graph-shell {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .graph-toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px 14px;
    padding: 10px 14px;
    background: var(--surface-2);
    border-bottom: 1px solid var(--border);
  }
  .graph-toolbar-left, .graph-toolbar-right {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .graph-stats {
    font-size: 12px;
    color: var(--muted);
    white-space: nowrap;
  }
  .graph-stage {
    position: relative;
    height: 600px;
    background: var(--bg);
    overflow: hidden;
    user-select: none;
    touch-action: none;
  }
  .graph-canvas {
    width: 100%;
    height: 100%;
    display: block;
    cursor: grab;
  }
  .graph-canvas.is-pointer { cursor: pointer; }
  .graph-canvas.is-grabbing { cursor: grabbing; }
  .graph-empty {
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
  .graph-float-legend {
    position: absolute;
    left: 12px;
    bottom: 12px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 12px;
    padding: 6px 10px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 11px;
    color: var(--muted);
    pointer-events: none;
    z-index: 8;
    opacity: 0.94;
  }
  .graph-leg-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    white-space: nowrap;
  }
  .graph-leg-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .graph-leg-file {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #334155;
    border: 1.5px solid var(--muted);
    flex-shrink: 0;
  }
  [data-theme="dark"] .graph-leg-file {
    background: #e2e8f0;
  }
  .cat-secret { background: #e11d48; }
  .cat-security { background: #d97706; }
  .cat-data_leak { background: #0891b2; }
  .cat-resource_leak { background: #059669; }
  .cat-smell { background: #4f46e5; }
  .cat-duplication { background: #7c3aed; }
  [data-theme="dark"] .cat-secret { background: #f43f5e; }
  [data-theme="dark"] .cat-security { background: #f59e0b; }
  [data-theme="dark"] .cat-data_leak { background: #22d3ee; }
  [data-theme="dark"] .cat-resource_leak { background: #34d399; }
  [data-theme="dark"] .cat-smell { background: #818cf8; }
  [data-theme="dark"] .cat-duplication { background: #c084fc; }

  .graph-tooltip {
    position: absolute;
    z-index: 15;
    pointer-events: none;
    max-width: 300px;
    padding: 8px 10px;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: 6px;
    font-size: 12px;
    line-height: 1.4;
    color: var(--text);
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.18);
  }
  .graph-tt-title {
    font-weight: 600;
    color: var(--text);
    word-break: break-word;
    margin-bottom: 3px;
  }
  .graph-tt-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--muted);
  }
  .graph-inspector {
    position: absolute;
    top: 0;
    right: 0;
    bottom: 0;
    width: 350px;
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
    gap: 5px;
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
    .graph-stage { height: 480px; }
    .graph-float-legend { max-width: calc(100% - 24px); }
    .graph-inspector { width: 100%; }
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
  graph: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="7" r="2.5"/><circle cx="12" cy="18" r="2.5"/><line x1="8.3" y1="6.8" x2="15.5" y2="7"/><line x1="7.4" y1="8.2" x2="10.8" y2="15.8"/><line x1="16.7" y1="9.2" x2="13.3" y2="15.8"/></svg>',
  zoomIn: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/><line x1="11" y1="8" x2="11" y2="14"/><line x1="8" y1="11" x2="14" y2="11"/></svg>',
  zoomOut: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/><line x1="8" y1="11" x2="14" y2="11"/></svg>',
  reset: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><polyline points="3 3 3 8 8 8"/></svg>',
  layout: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 2v4m0 12v4M2 12h4m12 0h4"/></svg>',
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
          <button class="tab" role="tab" data-tab="graph">${ICONS.graph}<span>Graph View</span></button>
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
      <section id="pane-graph" class="hidden"></section>
    </main>
  `;

  document.getElementById('themeBtn').onclick = () => {
    theme = theme === 'dark' ? 'light' : 'dark';
    localStorage.setItem(THEME_KEY, theme);
    document.documentElement.setAttribute('data-theme', theme);
    renderThemeBtn();
    if (activeTab === 'graph') drawGraph();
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

/* ---------------- Obsidian-Style Interactive Graph View ---------------- */
const MAX_GRAPH_FILES = 120;
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 1, dup: 0 };

function computeDefaultGraphFilter() {
  const affected = new Set();
  let hasCritHigh = false;
  for (let i = 0; i < report.findings.length; i++) {
    const f = report.findings[i];
    affected.add(f.file);
    if (f.severity === 'critical' || f.severity === 'high') hasCritHigh = true;
  }
  for (let i = 0; i < report.duplicates.length; i++) {
    affected.add(report.duplicates[i].file_a);
    affected.add(report.duplicates[i].file_b);
  }
  return (affected.size > MAX_GRAPH_FILES && hasCritHigh) ? 'crit_high' : 'all';
}

const graphState = {
  mounted: false,
  filter: computeDefaultGraphFilter(),
  nodes: [],
  edges: [],
  totalAffectedFiles: 0,
  cappedFiles: 0,
  panX: 0,
  panY: 0,
  zoom: 1,
  alpha: 0,
  rafId: null,
  hovered: null,
  selected: null,
  dragging: null,
  panning: false,
  dragMoved: false,
  lastPtrX: 0,
  lastPtrY: 0,
  width: 0,
  height: 0
};

function baseName(p) {
  const parts = String(p).split(/[\\/]/);
  return parts[parts.length - 1] || p;
}

function normalizeGraphCat(cat) {
  if (cat === 'secret' || cat === 'security' || cat === 'data_leak' || cat === 'resource_leak' || cat === 'duplication') {
    return cat;
  }
  return 'smell';
}

function shortRuleTitle(title, ruleId) {
  let t = String(title || ruleId || '').trim();
  t = t.replace(/\s*\([^)]*\)\s*/g, ' ').replace(/\s+/g, ' ').trim();
  t = t.replace(/^(Avoid|Detected|Potential|Possible|Unsafe|Insecure)\s+/i, '');
  if (t.length > 22) {
    const cut = t.slice(0, 22);
    const sp = cut.lastIndexOf(' ');
    t = (sp > 10 ? cut.slice(0, sp) : cut).trim();
  }
  return t || ruleId;
}

function hexToRgba(hex, alpha) {
  const h = hex.replace('#', '');
  const r = parseInt(h.slice(0, 2), 16);
  const g = parseInt(h.slice(2, 4), 16);
  const b = parseInt(h.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function getGraphPalette() {
  const cs = getComputedStyle(document.documentElement);
  const g = (v, fb) => (cs.getPropertyValue(v) || '').trim() || fb;
  const isDark = theme === 'dark';
  return {
    bg: g('--bg', isDark ? '#0a0c10' : '#fbfbfc'),
    surface: g('--surface', isDark ? '#11141b' : '#ffffff'),
    text: g('--text', isDark ? '#eceef2' : '#111827'),
    muted: g('--muted', isDark ? '#8b93a1' : '#6b7280'),
    border: g('--border', isDark ? '#21262f' : '#e5e7eb'),
    fileFill: isDark ? '#e2e8f0' : '#334155',
    cat: isDark ? {
      secret: '#f43f5e',
      security: '#f59e0b',
      data_leak: '#22d3ee',
      resource_leak: '#34d399',
      smell: '#818cf8',
      complexity: '#818cf8',
      duplication: '#c084fc'
    } : {
      secret: '#e11d48',
      security: '#d97706',
      data_leak: '#0891b2',
      resource_leak: '#059669',
      smell: '#4f46e5',
      complexity: '#4f46e5',
      duplication: '#7c3aed'
    }
  };
}

function buildGraphData(filterMode) {
  const fileMap = new Map();
  const getFileEntry = (path) => {
    let e = fileMap.get(path);
    if (!e) {
      e = { path, findings: [], dups: [], maxRank: -1, severity: 'dup', primaryCat: 'duplication', catCounts: {} };
      fileMap.set(path, e);
    }
    return e;
  };

  if (filterMode !== 'dups') {
    for (let i = 0; i < report.findings.length; i++) {
      const f = report.findings[i];
      if (filterMode === 'crit_high' && f.severity !== 'critical' && f.severity !== 'high') continue;
      if (filterMode === 'sec_leaks' && f.category !== 'secret' && f.category !== 'security' && f.category !== 'data_leak' && f.category !== 'resource_leak') continue;
      const entry = getFileEntry(f.file);
      entry.findings.push(f);
      const r = SEV_RANK[f.severity] || 1;
      const c = normalizeGraphCat(f.category);
      entry.catCounts[c] = (entry.catCounts[c] || 0) + 1;
      if (r > entry.maxRank) {
        entry.maxRank = r;
        entry.severity = f.severity;
        entry.primaryCat = c;
      }
    }
  }

  if (filterMode === 'all' || filterMode === 'dups') {
    for (let i = 0; i < report.duplicates.length; i++) {
      const d = report.duplicates[i];
      const ea = getFileEntry(d.file_a);
      ea.dups.push(d);
      if (ea.maxRank < 0) { ea.maxRank = 0; ea.severity = 'dup'; ea.primaryCat = 'duplication'; }
      if (d.file_b !== d.file_a) {
        const eb = getFileEntry(d.file_b);
        eb.dups.push(d);
        if (eb.maxRank < 0) { eb.maxRank = 0; eb.severity = 'dup'; eb.primaryCat = 'duplication'; }
      }
    }
  }

  const allFiles = Array.from(fileMap.values());
  allFiles.sort((a, b) => {
    const scoreA = (a.maxRank + 1) * 10000 + (a.findings.length * 10) + a.dups.length;
    const scoreB = (b.maxRank + 1) * 10000 + (b.findings.length * 10) + b.dups.length;
    return scoreB - scoreA;
  });

  const keptFiles = allFiles.slice(0, MAX_GRAPH_FILES);
  const keptSet = new Set(keptFiles.map(f => f.path));

  const nodes = [];
  const fileNodes = [];
  const hubNodes = [];
  const nodeById = new Map();
  const ruleMap = new Map();

  for (let i = 0; i < keptFiles.length; i++) {
    const fe = keptFiles[i];
    const total = fe.findings.length + fe.dups.length;
    const node = {
      id: 'file:' + fe.path,
      kind: 'file',
      label: baseName(fe.path),
      fullLabel: fe.path,
      ruleId: '',
      category: fe.primaryCat,
      severity: fe.severity,
      count: total,
      radius: Math.min(7, 4.5 + Math.sqrt(total) * 0.65),
      findings: fe.findings,
      dups: fe.dups,
      neighbors: new Set(),
      primaryHubId: null,
      x: 0, y: 0, vx: 0, vy: 0
    };
    nodes.push(node);
    fileNodes.push(node);
    nodeById.set(node.id, node);

    const fileRuleCounts = new Map();
    for (let j = 0; j < fe.findings.length; j++) {
      const f = fe.findings[j];
      fileRuleCounts.set(f.rule_id, (fileRuleCounts.get(f.rule_id) || 0) + 1);
      let rm = ruleMap.get(f.rule_id);
      if (!rm) {
        rm = {
          rule_id: f.rule_id,
          title: f.title,
          category: normalizeGraphCat(f.category),
          severity: f.severity,
          maxRank: SEV_RANK[f.severity] || 1,
          findings: [],
          filesSet: new Set()
        };
        ruleMap.set(f.rule_id, rm);
      }
      rm.findings.push(f);
      rm.filesSet.add(f.file);
      const r = SEV_RANK[f.severity] || 1;
      if (r > rm.maxRank) { rm.maxRank = r; rm.severity = f.severity; }
    }

    let bestRule = null, bestCnt = 0;
    for (const [rid, cnt] of fileRuleCounts.entries()) {
      if (cnt > bestCnt) { bestCnt = cnt; bestRule = rid; }
    }
    if (bestRule) node.primaryHubId = 'rule:' + bestRule;
  }

  const edges = [];
  const ruleEdgeSeen = new Map();

  for (const rm of ruleMap.values()) {
    const shortName = shortRuleTitle(rm.title, rm.rule_id);
    const hub = {
      id: 'rule:' + rm.rule_id,
      kind: 'rule',
      label: `${shortName} (${rm.findings.length})`,
      fullLabel: rm.title || rm.rule_id,
      ruleId: rm.rule_id,
      category: rm.category,
      severity: rm.severity,
      count: rm.findings.length,
      fileCount: rm.filesSet.size,
      radius: Math.min(16, 11 + Math.sqrt(rm.findings.length) * 0.85),
      findings: rm.findings,
      dups: [],
      neighbors: new Set(),
      x: 0, y: 0, vx: 0, vy: 0
    };
    nodes.push(hub);
    hubNodes.push(hub);
    nodeById.set(hub.id, hub);

    for (let j = 0; j < rm.findings.length; j++) {
      const f = rm.findings[j];
      const fid = 'file:' + f.file;
      const eKey = fid + '->' + hub.id;
      let edge = ruleEdgeSeen.get(eKey);
      if (!edge) {
        const fNode = nodeById.get(fid);
        if (!fNode) continue;
        edge = { source: fNode, target: hub, kind: 'finding', category: hub.category, weight: 1 };
        edges.push(edge);
        ruleEdgeSeen.set(eKey, edge);
        fNode.neighbors.add(hub.id);
        hub.neighbors.add(fNode.id);
      } else {
        edge.weight++;
      }
    }
  }

  if (filterMode === 'all' || filterMode === 'dups') {
    const dupEdgeSeen = new Map();
    let dupHub = null;
    for (let i = 0; i < report.duplicates.length; i++) {
      const d = report.duplicates[i];
      if (!keptSet.has(d.file_a) || !keptSet.has(d.file_b)) continue;
      const na = nodeById.get('file:' + d.file_a);
      const nb = nodeById.get('file:' + d.file_b);
      if (!na || !nb) continue;
      if (na.id === nb.id) {
        if (!dupHub) {
          dupHub = {
            id: 'rule:Duplication',
            kind: 'rule',
            label: 'Duplication (0)',
            fullLabel: 'Same-file Duplicated Code',
            ruleId: 'DUP',
            category: 'duplication',
            severity: 'dup',
            count: 0,
            fileCount: 0,
            radius: 12,
            findings: [],
            dups: [],
            neighbors: new Set(),
            x: 0, y: 0, vx: 0, vy: 0
          };
          nodes.push(dupHub);
          hubNodes.push(dupHub);
          nodeById.set(dupHub.id, dupHub);
        }
        dupHub.dups.push(d);
        dupHub.count = dupHub.dups.length;
        dupHub.label = `Duplication (${dupHub.count})`;
        if (!na.primaryHubId) na.primaryHubId = dupHub.id;
        const ek = na.id + '<->' + dupHub.id;
        if (!dupEdgeSeen.has(ek)) {
          const edge = { source: na, target: dupHub, kind: 'dup', category: 'duplication', weight: d.lines };
          edges.push(edge);
          dupEdgeSeen.set(ek, edge);
          na.neighbors.add(dupHub.id);
          dupHub.neighbors.add(na.id);
        }
      } else {
        const ek = na.id < nb.id ? na.id + '<->' + nb.id : nb.id + '<->' + na.id;
        let edge = dupEdgeSeen.get(ek);
        if (!edge) {
          edge = { source: na, target: nb, kind: 'dup', category: 'duplication', weight: d.lines };
          edges.push(edge);
          dupEdgeSeen.set(ek, edge);
          na.neighbors.add(nb.id);
          nb.neighbors.add(na.id);
        } else {
          edge.weight += d.lines;
        }
      }
    }
    if (dupHub) dupHub.fileCount = dupHub.neighbors.size;
  }

  // Spread Rule Hubs evenly on a wide circle, then place each hub's File Nodes radially outside it
  const hubCount = hubNodes.length;
  const hubRingR = hubCount <= 1 ? 0 : Math.max(180, hubCount * 42);
  const hubAngles = new Map();
  const hubChildCounts = new Map();

  for (let i = 0; i < hubCount; i++) {
    const h = hubNodes[i];
    const angle = (i / Math.max(1, hubCount)) * Math.PI * 2 - Math.PI / 2;
    h.x = Math.cos(angle) * hubRingR;
    h.y = Math.sin(angle) * hubRingR;
    hubAngles.set(h.id, angle);
    hubChildCounts.set(h.id, 0);
  }

  let orphanIdx = 0;
  for (let i = 0; i < fileNodes.length; i++) {
    const fn = fileNodes[i];
    const hid = fn.primaryHubId;
    if (hid && hubAngles.has(hid)) {
      const hub = nodeById.get(hid);
      const baseAngle = hubAngles.get(hid);
      const childIdx = hubChildCounts.get(hid);
      hubChildCounts.set(hid, childIdx + 1);
      const spread = ((childIdx % 2 === 0 ? 1 : -1) * Math.ceil(childIdx / 2)) * 0.24;
      const a = baseAngle + spread;
      const dist = 110 + (childIdx % 3) * 28;
      fn.x = hub.x + Math.cos(a) * dist;
      fn.y = hub.y + Math.sin(a) * dist;
    } else {
      const a = orphanIdx * 2.399963229728653;
      const r = hubRingR + 130 + (orphanIdx % 4) * 24;
      fn.x = Math.cos(a) * r;
      fn.y = Math.sin(a) * r;
      orphanIdx++;
    }
  }

  graphState.nodes = nodes;
  graphState.edges = edges;
  graphState.totalAffectedFiles = allFiles.length;
  graphState.cappedFiles = keptFiles.length;
  graphState.hovered = null;
  graphState.selected = null;
  graphState.dragging = null;
  graphState.alpha = 1.0;

  // Run 180 physics warmup ticks synchronously so clusters start clean & untangled
  for (let t = 0; t < 180; t++) {
    stepGraphPhysics();
  }
  graphState.alpha = 0.06;
  fitGraphToView(60);
}

function fitGraphToView(pad = 60) {
  const nodes = graphState.nodes;
  if (!nodes.length) {
    graphState.panX = 0;
    graphState.panY = 0;
    graphState.zoom = 1;
    return;
  }
  const canvas = document.getElementById('graphCanvas');
  const rect = canvas ? canvas.getBoundingClientRect() : null;
  const w = (rect && rect.width) ? rect.width : (graphState.width || 960);
  const h = (rect && rect.height) ? rect.height : (graphState.height || 600);

  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    const margin = n.radius + (n.kind === 'rule' ? 42 : 16);
    if (n.x - margin < minX) minX = n.x - margin;
    if (n.x + margin > maxX) maxX = n.x + margin;
    if (n.y - margin < minY) minY = n.y - margin;
    if (n.y + margin > maxY) maxY = n.y + margin;
  }
  const spanX = Math.max(120, maxX - minX);
  const spanY = Math.max(120, maxY - minY);
  const availW = Math.max(200, w - pad * 2);
  const availH = Math.max(200, h - pad * 2);
  const zoom = Math.max(0.22, Math.min(1.5, Math.min(availW / spanX, availH / spanY)));
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;

  graphState.zoom = zoom;
  graphState.panX = -cx * zoom;
  graphState.panY = -cy * zoom;
}

function stepGraphPhysics() {
  const nodes = graphState.nodes;
  const edges = graphState.edges;
  const n = nodes.length;
  if (!n) return;

  const alpha = graphState.alpha;
  const gravity = 0.014;

  for (let i = 0; i < n; i++) {
    const a = nodes[i];
    for (let j = i + 1; j < n; j++) {
      const b = nodes[j];
      let dx = b.x - a.x;
      let dy = b.y - a.y;
      let distSq = dx * dx + dy * dy;
      if (distSq < 1) { dx = 0.5; dy = 0.5; distSq = 0.5; }
      const bothHubs = a.kind === 'rule' && b.kind === 'rule';
      const eitherHub = a.kind === 'rule' || b.kind === 'rule';
      const cutoff = bothHubs ? 900000 : 360000;
      if (distSq > cutoff) continue;

      const repel = bothHubs ? 4800 : (eitherHub ? 2600 : 1600);
      const minDist = bothHubs ? 140 : (a.radius + b.radius) * 2.4;
      const dist = Math.sqrt(distSq);
      let force = (repel / distSq) * alpha;
      if (dist < minDist) force += (minDist - dist) * 0.25;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      if (a !== graphState.dragging) { a.vx -= fx; a.vy -= fy; }
      if (b !== graphState.dragging) { b.vx += fx; b.vy += fy; }
    }
  }

  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    const a = e.source;
    const b = e.target;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.sqrt(dx * dx + dy * dy) || 1;
    const rest = e.kind === 'dup' ? 145 : 130;
    const k = e.kind === 'dup' ? 0.028 : 0.042;
    const f = (dist - rest) * k * alpha;
    const fx = (dx / dist) * f;
    const fy = (dy / dist) * f;
    if (a !== graphState.dragging) { a.vx += fx; a.vy += fy; }
    if (b !== graphState.dragging) { b.vx -= fx; b.vy -= fy; }
  }

  for (let i = 0; i < n; i++) {
    const node = nodes[i];
    if (node === graphState.dragging) {
      node.vx = 0;
      node.vy = 0;
      continue;
    }
    node.vx += -node.x * gravity * alpha;
    node.vy += -node.y * gravity * alpha;
    node.vx *= 0.80;
    node.vy *= 0.80;
    const maxV = 20;
    if (node.vx > maxV) node.vx = maxV;
    else if (node.vx < -maxV) node.vx = -maxV;
    if (node.vy > maxV) node.vy = maxV;
    else if (node.vy < -maxV) node.vy = -maxV;
    node.x += node.vx;
    node.y += node.vy;
  }

  graphState.alpha *= 0.978;
}

function boxesOverlap(a, b) {
  return !(a[2] < b[0] || a[0] > b[2] || a[3] < b[1] || a[1] > b[3]);
}

function drawGraph() {
  const canvas = document.getElementById('graphCanvas');
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;

  const dpr = window.devicePixelRatio || 1;
  const targetW = Math.round(rect.width * dpr);
  const targetH = Math.round(rect.height * dpr);
  if (canvas.width !== targetW || canvas.height !== targetH) {
    canvas.width = targetW;
    canvas.height = targetH;
  }
  graphState.width = rect.width;
  graphState.height = rect.height;

  const ctx = canvas.getContext('2d');
  const pal = getGraphPalette();

  ctx.save();
  ctx.scale(dpr, dpr);
  ctx.fillStyle = pal.bg;
  ctx.fillRect(0, 0, rect.width, rect.height);

  // World-space transform for edges & nodes
  ctx.save();
  ctx.translate(rect.width / 2 + graphState.panX, rect.height / 2 + graphState.panY);
  ctx.scale(graphState.zoom, graphState.zoom);

  const focus = graphState.hovered || graphState.selected;
  const nodes = graphState.nodes;
  const edges = graphState.edges;

  // 1. Draw edges (category-tinted at 0.22 idle, 0.85 on hover)
  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    const isConnected = focus && (e.source === focus || e.target === focus);
    const catHex = pal.cat[e.category] || pal.cat.smell;
    const edgeAlpha = focus ? (isConnected ? 0.85 : 0.06) : (e.kind === 'dup' ? 0.30 : 0.22);

    ctx.save();
    ctx.beginPath();
    if (e.kind === 'dup') ctx.setLineDash([4 / graphState.zoom, 4 / graphState.zoom]);
    ctx.strokeStyle = hexToRgba(catHex, edgeAlpha);
    ctx.lineWidth = (isConnected ? 1.7 : 1.0) / Math.max(0.5, graphState.zoom);
    ctx.moveTo(e.source.x, e.source.y);
    ctx.lineTo(e.target.x, e.target.y);
    ctx.stroke();
    ctx.restore();
  }

  // 2. Draw File Nodes first, then Hub Nodes on top
  for (let pass = 0; pass < 2; pass++) {
    const wantHub = pass === 1;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if ((n.kind === 'rule') !== wantHub) continue;
      const isFocus = focus === n;
      const isNeighbor = focus && focus.neighbors.has(n.id);
      const dimmed = focus && !isFocus && !isNeighbor;
      const catColor = pal.cat[n.category] || pal.cat.smell;

      ctx.save();
      if (dimmed) ctx.globalAlpha = 0.14;

      if (wantHub) {
        // Subtle outer halo + solid category-colored hub
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + 4.5, 0, Math.PI * 2);
        ctx.fillStyle = hexToRgba(catColor, isFocus ? 0.24 : 0.13);
        ctx.fill();
        ctx.lineWidth = (isFocus ? 1.8 : 1.1) / Math.max(0.6, graphState.zoom);
        ctx.strokeStyle = hexToRgba(catColor, isFocus ? 0.9 : 0.45);
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fillStyle = catColor;
        ctx.fill();
        if (isFocus) {
          ctx.lineWidth = 2 / Math.max(0.6, graphState.zoom);
          ctx.strokeStyle = pal.text;
          ctx.stroke();
        }
      } else {
        // Neutral file node with crisp 1.5px category stroke
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        ctx.fillStyle = pal.fileFill;
        ctx.fill();
        ctx.lineWidth = (isFocus ? 2.2 : 1.5) / Math.max(0.65, graphState.zoom);
        ctx.strokeStyle = isFocus ? pal.text : catColor;
        ctx.stroke();
      }
      ctx.restore();
    }
  }
  ctx.restore();

  // 3. Draw crisp screen-space labels with strict 2D bounding-box collision detection
  const toScreen = (wx, wy) => ({
    x: rect.width / 2 + graphState.panX + wx * graphState.zoom,
    y: rect.height / 2 + graphState.panY + wy * graphState.zoom
  });

  const hubsSorted = nodes.filter(n => n.kind === 'rule').sort((a, b) => b.count - a.count);
  const filesSorted = nodes.filter(n => n.kind === 'file').sort((a, b) => b.count - a.count);

  const candidates = [];
  const seenIds = new Set();
  const pushCand = (n, priority) => {
    if (!n || seenIds.has(n.id)) return;
    seenIds.add(n.id);
    candidates.push({ n, priority });
  };

  if (focus) pushCand(focus, 0);
  for (let i = 0; i < hubsSorted.length; i++) pushCand(hubsSorted[i], 1);
  if (focus) {
    for (let i = 0; i < filesSorted.length; i++) {
      if (focus.neighbors.has(filesSorted[i].id)) pushCand(filesSorted[i], 2);
    }
  } else {
    for (let i = 0; i < filesSorted.length; i++) pushCand(filesSorted[i], 3);
  }

  const placedBoxes = [];
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';

  for (let i = 0; i < candidates.length; i++) {
    const { n, priority } = candidates[i];
    const isFocus = focus === n;
    const isNeighbor = focus && focus.neighbors.has(n.id);
    const isHub = n.kind === 'rule';

    // Keep idle file labels clean unless zoomed in or modest node count
    if (!isHub && !isFocus && !isNeighbor && graphState.zoom < 0.72 && nodes.length > 55) continue;

    const pt = toScreen(n.x, n.y);
    if (pt.x < -80 || pt.x > rect.width + 80 || pt.y < -40 || pt.y > rect.height + 40) continue;

    const fontSize = isHub ? 11.5 : 10.5;
    ctx.font = `${isHub || isFocus ? '600' : '500'} ${fontSize}px -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif`;
    const rawLabel = n.label;
    const labelText = rawLabel.length > 26 ? rawLabel.slice(0, 24) + '...' : rawLabel;
    const tw = ctx.measureText(labelText).width;
    const yOff = pt.y + n.radius * graphState.zoom + (isHub ? 7 : 5);
    const box = [pt.x - tw / 2 - 5, yOff - 2, pt.x + tw / 2 + 5, yOff + fontSize + 3];

    let collides = false;
    for (let b = 0; b < placedBoxes.length; b++) {
      if (boxesOverlap(box, placedBoxes[b])) {
        collides = true;
        break;
      }
    }
    if (collides && !isFocus) continue;
    placedBoxes.push(box);

    ctx.save();
    if (focus && !isFocus && !isNeighbor) ctx.globalAlpha = 0.16;
    ctx.lineWidth = 3.2;
    ctx.strokeStyle = pal.bg;
    ctx.lineJoin = 'round';
    ctx.strokeText(labelText, pt.x, yOff);
    ctx.fillStyle = (isFocus || isHub) ? pal.text : pal.muted;
    ctx.fillText(labelText, pt.x, yOff);
    ctx.restore();
  }

  ctx.restore();
}

function updateGraphTooltip(node, clientX, clientY) {
  const tt = document.getElementById('graphTooltip');
  const stage = document.getElementById('graphStage');
  if (!tt || !stage) return;
  if (!node || graphState.dragging || graphState.panning) {
    tt.classList.add('hidden');
    return;
  }
  const rect = stage.getBoundingClientRect();
  const catLabel = node.category.replace('_', ' ');
  if (node.kind === 'rule') {
    tt.innerHTML = `
      <div class="graph-tt-title">${esc(node.fullLabel)}</div>
      <div class="graph-tt-meta">
        <span class="graph-leg-dot cat-${esc(node.category)}"></span>
        <span class="mono">${esc(node.ruleId)}</span>
        <span>&middot;</span>
        <span>${esc(catLabel)}</span>
        <span>&middot;</span>
        <span class="num">${fmtNum(node.count)} issues in ${fmtNum(node.fileCount || node.neighbors.size)} files</span>
      </div>`;
  } else {
    const dupNote = node.dups.length ? ` &middot; ${node.dups.length} dup` : '';
    tt.innerHTML = `
      <div class="graph-tt-title mono">${esc(node.fullLabel)}</div>
      <div class="graph-tt-meta">
        <span class="graph-leg-dot cat-${esc(node.category)}"></span>
        <span>${esc(node.severity.toUpperCase())}</span>
        <span>&middot;</span>
        <span class="num">${fmtNum(node.findings.length)} issues${dupNote}</span>
      </div>`;
  }
  tt.classList.remove('hidden');
  let x = clientX - rect.left + 14;
  let y = clientY - rect.top + 14;
  const tw = tt.offsetWidth || 220;
  const th = tt.offsetHeight || 52;
  if (x + tw > rect.width - 12) x = clientX - rect.left - tw - 12;
  if (y + th > rect.height - 12) y = clientY - rect.top - th - 12;
  tt.style.left = Math.max(8, x) + 'px';
  tt.style.top = Math.max(8, y) + 'px';
}

function startGraphLoop() {
  if (graphState.rafId) return;
  const tick = () => {
    if (activeTab !== 'graph') {
      graphState.rafId = null;
      return;
    }
    if (graphState.alpha >= 0.008 || graphState.dragging) {
      stepGraphPhysics();
      drawGraph();
      graphState.rafId = requestAnimationFrame(tick);
    } else {
      drawGraph();
      graphState.rafId = null;
    }
  };
  graphState.rafId = requestAnimationFrame(tick);
}

function stopGraphLoop() {
  if (graphState.rafId) {
    cancelAnimationFrame(graphState.rafId);
    graphState.rafId = null;
  }
}

function screenToWorld(clientX, clientY) {
  const canvas = document.getElementById('graphCanvas');
  const rect = canvas.getBoundingClientRect();
  const sx = clientX - rect.left;
  const sy = clientY - rect.top;
  return {
    x: (sx - rect.width / 2 - graphState.panX) / graphState.zoom,
    y: (sy - rect.height / 2 - graphState.panY) / graphState.zoom
  };
}

function hitTestNode(wx, wy) {
  const pad = 7 / Math.max(0.4, graphState.zoom);
  // Check hubs first so they are easy to click
  for (let pass = 0; pass < 2; pass++) {
    const wantHub = pass === 0;
    for (let i = graphState.nodes.length - 1; i >= 0; i--) {
      const n = graphState.nodes[i];
      if ((n.kind === 'rule') !== wantHub) continue;
      const dx = wx - n.x;
      const dy = wy - n.y;
      const r = n.radius + pad;
      if (dx * dx + dy * dy <= r * r) return n;
    }
  }
  return null;
}

function renderGraphInspector() {
  const el = document.getElementById('graphInspector');
  if (!el) return;
  const n = graphState.selected;
  if (!n) {
    el.classList.add('hidden');
    el.innerHTML = '';
    return;
  }
  el.classList.remove('hidden');

  let c = 0, h = 0, m = 0, l = 0;
  for (let i = 0; i < n.findings.length; i++) {
    const sev = n.findings[i].severity;
    if (sev === 'critical') c++;
    else if (sev === 'high') h++;
    else if (sev === 'medium') m++;
    else l++;
  }

  let listHtml = '';
  const maxShow = 60;
  for (let i = 0; i < Math.min(n.findings.length, maxShow); i++) {
    const f = n.findings[i];
    const primary = n.kind === 'file' ? f.rule_id : baseName(f.file);
    const loc = n.kind === 'file' ? `L${f.line}` : `${f.file}:${f.line}`;
    listHtml += `
      <div class="inspector-item">
        <div class="inspector-item-top">
          <span class="inspector-item-id mono"><span class="sev-dot dot-${esc(f.severity)}"></span>${esc(primary)}</span>
          <span class="inspector-item-loc mono num" title="${esc(f.file)}:${f.line}">${esc(loc)}</span>
        </div>
        <div class="inspector-item-msg">${esc(f.message)}</div>
      </div>`;
  }
  if (n.findings.length > maxShow) {
    listHtml += `<div class="inspector-item" style="color:var(--muted);text-align:center">+ ${fmtNum(n.findings.length - maxShow)} more findings</div>`;
  }
  for (let i = 0; i < Math.min(n.dups.length, 30); i++) {
    const d = n.dups[i];
    const other = d.file_a === n.fullLabel ? `${d.file_b}:${d.start_line_b}-${d.end_line_b}` : `${d.file_a}:${d.start_line_a}-${d.end_line_a}`;
    listHtml += `
      <div class="inspector-item">
        <div class="inspector-item-top">
          <span class="inspector-item-id"><span class="sev-dot dot-dup"></span>Duplicated block</span>
          <span class="inspector-item-loc num">${d.lines} lines</span>
        </div>
        <div class="inspector-item-msg mono">${esc(other)}</div>
      </div>`;
  }

  const filterLabel = n.findings.length ? 'Filter in Findings' : 'View in Duplicates';
  const kindMeta = n.kind === 'rule'
    ? `Rule Hub &middot; <span class="mono">${esc(n.ruleId)}</span>`
    : 'File Node';
  el.innerHTML = `
    <div class="inspector-head">
      <div style="min-width:0">
        <div class="inspector-kind"><span class="graph-leg-dot cat-${esc(n.category)}"></span><span>${kindMeta}</span></div>
        <div class="inspector-title ${n.kind === 'file' ? 'mono' : ''}">${esc(n.fullLabel)}</div>
      </div>
      <button class="btn ghost" id="closeInspector" aria-label="Close inspector">${ICONS.close}</button>
    </div>
    <div class="inspector-meta">
      <div class="sev-inline num" style="margin-top:0">
        ${c ? `<span class="sev-stat"><span class="sev-dot dot-critical"></span>C ${c}</span>` : ''}
        ${h ? `<span class="sev-stat"><span class="sev-dot dot-high"></span>H ${h}</span>` : ''}
        ${m ? `<span class="sev-stat"><span class="sev-dot dot-medium"></span>M ${m}</span>` : ''}
        ${l ? `<span class="sev-stat"><span class="sev-dot dot-low"></span>L ${l}</span>` : ''}
        ${n.dups.length ? `<span class="sev-stat"><span class="sev-dot dot-dup"></span>${n.dups.length} dup</span>` : ''}
      </div>
      <div class="inspector-actions">
        <button class="btn" id="inspectorFilterBtn">${ICONS.filter}<span>${filterLabel}</span></button>
        <button class="btn primary" id="inspectorCopyBtn">${ICONS.prompt}<span>Copy AI Fix Prompt</span></button>
      </div>
    </div>
    <div class="inspector-list">${listHtml}</div>
  `;
}

function updateGraphStats() {
  const el = document.getElementById('graphStats');
  if (!el) return;
  const hubCount = graphState.nodes.filter(n => n.kind === 'rule').length;
  const capNote = graphState.totalAffectedFiles > graphState.cappedFiles
    ? ` (top ${fmtNum(graphState.cappedFiles)} of ${fmtNum(graphState.totalAffectedFiles)} files)`
    : '';
  el.textContent = `${fmtNum(graphState.cappedFiles)} files · ${fmtNum(hubCount)} hubs · ${fmtNum(graphState.edges.length)} edges${capNote}`;

  const emptyEl = document.getElementById('graphEmpty');
  if (emptyEl) emptyEl.classList.toggle('hidden', graphState.nodes.length > 0);
}

function mountGraphPane() {
  const pane = document.getElementById('pane-graph');
  pane.innerHTML = `
    <div class="graph-shell">
      <div class="graph-toolbar">
        <div class="graph-toolbar-left">
          <select id="graphFilter" class="select-ctrl" aria-label="Graph filter">
            <option value="crit_high" ${graphState.filter === 'crit_high' ? 'selected' : ''}>Critical &amp; High</option>
            <option value="all" ${graphState.filter === 'all' ? 'selected' : ''}>All Issues</option>
            <option value="sec_leaks" ${graphState.filter === 'sec_leaks' ? 'selected' : ''}>Secrets &amp; Leaks</option>
            <option value="dups" ${graphState.filter === 'dups' ? 'selected' : ''}>Duplicates Only</option>
          </select>
          <span id="graphStats" class="graph-stats num"></span>
        </div>
        <div class="graph-toolbar-right">
          <button class="btn" id="graphZoomIn" title="Zoom in">${ICONS.zoomIn}<span>Zoom In</span></button>
          <button class="btn" id="graphZoomOut" title="Zoom out">${ICONS.zoomOut}<span>Zoom Out</span></button>
          <button class="btn" id="graphReset" title="Fit graph to view">${ICONS.reset}<span>Reset View</span></button>
          <button class="btn" id="graphRelayout" title="Re-run force layout">${ICONS.layout}<span>Re-layout</span></button>
        </div>
      </div>
      <div class="graph-stage" id="graphStage">
        <canvas id="graphCanvas" class="graph-canvas"></canvas>
        <div id="graphEmpty" class="graph-empty hidden">
          <span>No nodes match this graph filter.</span>
          <button class="btn" id="graphShowAllBtn">Show All Issues</button>
        </div>
        <div class="graph-float-legend" aria-label="Graph legend">
          <span class="graph-leg-item"><span class="graph-leg-dot cat-secret"></span>Secret</span>
          <span class="graph-leg-item"><span class="graph-leg-dot cat-security"></span>Security</span>
          <span class="graph-leg-item"><span class="graph-leg-dot cat-data_leak"></span>Data Leak</span>
          <span class="graph-leg-item"><span class="graph-leg-dot cat-resource_leak"></span>Resource Leak</span>
          <span class="graph-leg-item"><span class="graph-leg-dot cat-smell"></span>Smell</span>
          <span class="graph-leg-item"><span class="graph-leg-dot cat-duplication"></span>Duplicate</span>
          <span class="graph-leg-item"><span class="graph-leg-file"></span>File</span>
        </div>
        <div id="graphTooltip" class="graph-tooltip hidden"></div>
        <aside id="graphInspector" class="graph-inspector hidden" aria-label="Node inspector"></aside>
      </div>
    </div>
  `;

  const canvas = document.getElementById('graphCanvas');

  document.getElementById('graphFilter').onchange = (e) => {
    graphState.filter = e.target.value;
    buildGraphData(graphState.filter);
    updateGraphStats();
    renderGraphInspector();
    startGraphLoop();
  };

  document.getElementById('graphShowAllBtn').onclick = () => {
    graphState.filter = 'all';
    document.getElementById('graphFilter').value = 'all';
    buildGraphData('all');
    updateGraphStats();
    renderGraphInspector();
    startGraphLoop();
  };

  document.getElementById('graphZoomIn').onclick = () => {
    graphState.zoom = Math.min(3.5, graphState.zoom * 1.25);
    drawGraph();
  };
  document.getElementById('graphZoomOut').onclick = () => {
    graphState.zoom = Math.max(0.2, graphState.zoom / 1.25);
    drawGraph();
  };
  document.getElementById('graphReset').onclick = () => {
    fitGraphToView(60);
    drawGraph();
  };
  document.getElementById('graphRelayout').onclick = () => {
    buildGraphData(graphState.filter);
    updateGraphStats();
    renderGraphInspector();
    startGraphLoop();
  };

  document.getElementById('graphInspector').addEventListener('click', (e) => {
    if (e.target.closest('#closeInspector')) {
      graphState.selected = null;
      renderGraphInspector();
      drawGraph();
      return;
    }
    const n = graphState.selected;
    if (!n) return;
    if (e.target.closest('#inspectorCopyBtn')) {
      copyText(buildAiPrompt(n.findings, n.dups), `Copied AI Fix Prompt for ${n.ruleId || n.label}`);
      return;
    }
    if (e.target.closest('#inspectorFilterBtn')) {
      if (n.findings.length > 0) {
        query = n.kind === 'file' ? n.fullLabel : n.ruleId;
        sevFilter = 'all';
        catFilter = 'all';
        hideFixed = false;
        findingsVisible = FINDINGS_PAGE_SIZE;
        document.getElementById('q').value = query;
        document.getElementById('sev').value = 'all';
        document.getElementById('cat').value = 'all';
        document.getElementById('hideFixedCb').checked = false;
        activeTab = 'findings';
        renderAll();
      } else {
        activeTab = 'duplicates';
        renderAll();
      }
    }
  });

  canvas.addEventListener('pointerdown', (e) => {
    const pt = screenToWorld(e.clientX, e.clientY);
    const hit = hitTestNode(pt.x, pt.y);
    graphState.dragMoved = false;
    graphState.lastPtrX = e.clientX;
    graphState.lastPtrY = e.clientY;
    canvas.setPointerCapture(e.pointerId);
    updateGraphTooltip(null);
    if (hit) {
      graphState.dragging = hit;
      graphState.alpha = Math.max(graphState.alpha, 0.22);
      canvas.classList.add('is-grabbing');
      startGraphLoop();
    } else {
      graphState.panning = true;
      canvas.classList.add('is-grabbing');
    }
  });

  canvas.addEventListener('pointermove', (e) => {
    const dx = e.clientX - graphState.lastPtrX;
    const dy = e.clientY - graphState.lastPtrY;
    if (Math.abs(dx) > 2 || Math.abs(dy) > 2) graphState.dragMoved = true;

    if (graphState.dragging) {
      const pt = screenToWorld(e.clientX, e.clientY);
      graphState.dragging.x = pt.x;
      graphState.dragging.y = pt.y;
      graphState.alpha = Math.max(graphState.alpha, 0.16);
      graphState.lastPtrX = e.clientX;
      graphState.lastPtrY = e.clientY;
      startGraphLoop();
      return;
    }
    if (graphState.panning) {
      graphState.panX += dx;
      graphState.panY += dy;
      graphState.lastPtrX = e.clientX;
      graphState.lastPtrY = e.clientY;
      drawGraph();
      return;
    }

    const pt = screenToWorld(e.clientX, e.clientY);
    const hit = hitTestNode(pt.x, pt.y);
    if (hit !== graphState.hovered) {
      graphState.hovered = hit;
      canvas.classList.toggle('is-pointer', !!hit);
      drawGraph();
    }
    updateGraphTooltip(hit, e.clientX, e.clientY);
  });

  canvas.addEventListener('pointerleave', () => {
    if (graphState.hovered) {
      graphState.hovered = null;
      canvas.classList.remove('is-pointer');
      drawGraph();
    }
    updateGraphTooltip(null);
  });

  const endPointer = (e) => {
    if (canvas.hasPointerCapture(e.pointerId)) canvas.releasePointerCapture(e.pointerId);
    const wasDragging = graphState.dragging;
    const wasPanning = graphState.panning;
    graphState.dragging = null;
    graphState.panning = false;
    canvas.classList.remove('is-grabbing');

    if (!graphState.dragMoved) {
      if (wasDragging) {
        graphState.selected = wasDragging;
        renderGraphInspector();
        drawGraph();
      } else if (wasPanning) {
        if (graphState.selected) {
          graphState.selected = null;
          renderGraphInspector();
          drawGraph();
        }
      }
    }
  };
  canvas.addEventListener('pointerup', endPointer);
  canvas.addEventListener('pointercancel', endPointer);

  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const nextZoom = Math.max(0.2, Math.min(3.5, graphState.zoom * factor));
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left - rect.width / 2;
    const my = e.clientY - rect.top - rect.height / 2;
    const ratio = nextZoom / graphState.zoom;
    graphState.panX = mx - (mx - graphState.panX) * ratio;
    graphState.panY = my - (my - graphState.panY) * ratio;
    graphState.zoom = nextZoom;
    drawGraph();
  }, { passive: false });

  window.addEventListener('resize', () => {
    if (activeTab === 'graph') drawGraph();
  });

  graphState.mounted = true;
  buildGraphData(graphState.filter);
  updateGraphStats();
  renderGraphInspector();
}

function renderGraphTab() {
  if (!graphState.mounted) {
    mountGraphPane();
  }
  startGraphLoop();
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
  document.getElementById('pane-graph').classList.toggle('hidden', activeTab !== 'graph');
  if (activeTab !== 'graph') stopGraphLoop();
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
  } else if (activeTab === 'graph') {
    renderHeaderAndActions();
    renderGraphTab();
  }
}

mountShell();
renderAll();
</script>
</body>
</html>
"##;
