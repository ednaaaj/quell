#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgRoot = join(__dirname, '..');
const ext = process.platform === 'win32' ? '.exe' : '';
const platformBin = `quell-${process.platform}-${process.arch}${ext}`;

const candidates = [
  process.env.QUELL_BIN,
  join(pkgRoot, 'native', platformBin),
  join(pkgRoot, 'target', 'release', `quell${ext}`),
  join(pkgRoot, 'target', 'debug', `quell${ext}`),
].filter(Boolean);

const binary = candidates.find((p) => existsSync(p));

if (!binary) {
  console.error(
    `quell: native binary not found.\nChecked:\n${candidates.map((c) => `  - ${c}`).join('\n')}\nRun \`npm run build:rust\` to build it locally.`
  );
  process.exit(2);
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: 'inherit' });
if (result.error) {
  console.error(`quell: failed to launch binary: ${result.error.message}`);
  process.exit(2);
}
process.exit(result.status ?? 1);
