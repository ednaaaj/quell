#!/usr/bin/env node
import { chmodSync, createWriteStream, existsSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgRoot = join(__dirname, '..');
const pkg = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8'));

if (process.env.QUELL_SKIP_DOWNLOAD === '1') {
  process.exit(0);
}

const ext = process.platform === 'win32' ? '.exe' : '';
const assetName = `quell-${process.platform}-${process.arch}${ext}`;
const nativeDir = join(pkgRoot, 'native');
const targetPath = join(nativeDir, assetName);

// Skip download if local dev build or cached binary already exists
if (
  existsSync(targetPath) ||
  existsSync(join(pkgRoot, 'target', 'release', `quell${ext}`))
) {
  process.exit(0);
}

const SUPPORTED = new Set([
  'quell-darwin-arm64',
  'quell-darwin-x64',
  'quell-linux-x64',
  'quell-win32-x64.exe',
]);

if (!SUPPORTED.has(assetName)) {
  console.warn(
    `quell-scan: no prebuilt binary for ${process.platform}-${process.arch}. Install Rust and run \`cargo install --git https://github.com/ednaaaj/quell\`.`
  );
  process.exit(0);
}

const url = `https://github.com/ednaaaj/quell/releases/download/v${pkg.version}/${assetName}`;

try {
  const res = await fetch(url, { redirect: 'follow', signal: AbortSignal.timeout(120_000) });
  if (!res.ok || !res.body) {
    throw new Error(`HTTP ${res.status} ${res.statusText}`);
  }
  mkdirSync(nativeDir, { recursive: true });
  // download to a temp file, then rename: an interrupted download must not leave a truncated binary
  // that the existsSync() cache check above would trust forever
  const tmpPath = `${targetPath}.${process.pid}.tmp`;
  try {
    await pipeline(Readable.fromWeb(res.body), createWriteStream(tmpPath));
    if (process.platform !== 'win32') {
      chmodSync(tmpPath, 0o755);
    }
    renameSync(tmpPath, targetPath);
  } finally {
    rmSync(tmpPath, { force: true });
  }
} catch (err) {
  console.warn(
    `quell-scan: could not download prebuilt binary from ${url} (${err.message}).\n` +
      `You can build locally with: cargo install --git https://github.com/ednaaaj/quell`
  );
}
