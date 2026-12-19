#!/usr/bin/env node
import { createHash } from 'node:crypto';
import {
  chmodSync,
  createReadStream,
  createWriteStream,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
} from 'node:fs';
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

function loadExpectedSha256(name) {
  const checksumPath = join(pkgRoot, 'checksums.json');
  if (!existsSync(checksumPath)) return null;
  try {
    const data = JSON.parse(readFileSync(checksumPath, 'utf8'));
    if (data.version !== pkg.version || !data.sha256) return null;
    const hash = data.sha256[name];
    return typeof hash === 'string' && /^[a-f0-9]{64}$/i.test(hash)
      ? hash.toLowerCase()
      : null;
  } catch {
    return null;
  }
}

async function sha256File(filePath) {
  const hash = createHash('sha256');
  await pipeline(createReadStream(filePath), hash);
  return hash.digest('hex').toLowerCase();
}

const expectedHash = loadExpectedSha256(assetName);
const allowUnverified = process.env.QUELL_ALLOW_UNVERIFIED === '1';

if (!expectedHash && !allowUnverified) {
  console.warn(
    `quell-scan: missing embedded SHA-256 checksum for ${assetName} (v${pkg.version}).\n` +
      `Refusing unverified download. Build locally with \`cargo install --git https://github.com/ednaaaj/quell\` ` +
      `or set QUELL_ALLOW_UNVERIFIED=1 to override.`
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
  const tmpPath = `${targetPath}.${process.pid}.tmp`;
  try {
    await pipeline(Readable.fromWeb(res.body), createWriteStream(tmpPath));
    if (expectedHash) {
      const actualHash = await sha256File(tmpPath);
      if (actualHash !== expectedHash) {
        throw new Error(
          `SHA-256 mismatch for ${assetName}: expected ${expectedHash}, got ${actualHash}`
        );
      }
    }
    if (process.platform !== 'win32') {
      chmodSync(tmpPath, 0o755);
    }
    renameSync(tmpPath, targetPath);
  } finally {
    rmSync(tmpPath, { force: true });
  }
} catch (err) {
  console.warn(
    `quell-scan: failed to install verified binary from ${url} (${err.message}).\n` +
      `You can build locally with: cargo install --git https://github.com/ednaaaj/quell`
  );
}
