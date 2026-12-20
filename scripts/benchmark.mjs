#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(__dirname, '..');
const target = resolve(process.argv[2] || join(repoRoot, 'tests', 'fixtures'));
const runs = Number(process.argv[3] || 3);

const ext = process.platform === 'win32' ? '.exe' : '';
const binCandidates = [
  join(repoRoot, 'target', 'release', `quell${ext}`),
  join(repoRoot, 'target', 'debug', `quell${ext}`),
];
const quellBin = binCandidates.find((p) => existsSync(p));

if (!quellBin) {
  console.error('Build quell first: cargo build --release');
  process.exit(2);
}

function bench(label, cmd, args) {
  const times = [];
  let lastStdout = '';
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    const res = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 50 * 1024 * 1024 });
    const dt = performance.now() - t0;
    if (res.error) return null;
    times.push(dt);
    lastStdout = res.stdout || '';
  }
  times.sort((a, b) => a - b);
  const median = times[Math.floor(times.length / 2)];
  return { label, min: times[0], median, max: times[times.length - 1], stdout: lastStdout };
}

console.log(`\nBenchmarking on: ${target} (${runs} runs)\n`);

const q = bench('quell', quellBin, [target, '--json', '--no-html']);
if (!q) {
  console.error('Failed to execute quell');
  process.exit(1);
}

let files = 0;
let lines = 0;
let issues = 0;
try {
  const parsed = JSON.parse(q.stdout);
  files = parsed.summary?.files_scanned ?? 0;
  lines = parsed.summary?.total_lines ?? 0;
  issues = parsed.summary?.total_issues ?? 0;
} catch {
  // ignore
}

const lps = q.median > 0 ? Math.round(lines / (q.median / 1000)) : 0;
console.log(
  `quell      | median: ${q.median.toFixed(1)}ms (min ${q.min.toFixed(1)}ms, max ${q.max.toFixed(1)}ms) | ${files} files, ${lines} lines, ${issues} issues | ~${lps.toLocaleString()} lines/sec`
);

// Optionally benchmark locally installed tools if present
for (const [label, cmd, args] of [
  ['gitleaks', 'gitleaks', ['detect', '--no-git', '--source', target, '--exit-code', '0']],
  ['semgrep', 'semgrep', ['--config', 'auto', '--quiet', target]],
]) {
  const which = spawnSync('which', [cmd], { encoding: 'utf8' });
  if (which.status === 0) {
    const r = bench(label, cmd, args);
    if (r) {
      console.log(
        `${label.padEnd(10)} | median: ${r.median.toFixed(1)}ms (min ${r.min.toFixed(1)}ms, max ${r.max.toFixed(1)}ms)`
      );
    }
  }
}
console.log('');
