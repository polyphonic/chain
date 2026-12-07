#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { existsSync } from 'node:fs';

if (process.platform !== 'darwin') {
  console.error('Chain currently requires macOS.');
  process.exit(1);
}
const binary = fileURLToPath(new URL('../dist/Chain.app/Contents/MacOS/chain', import.meta.url));
if (!existsSync(binary)) {
  console.error('Chain’s app bundle is missing. Reinstall a complete Chain package. Source builds require the bundle preparation step.');
  process.exit(1);
}
const require = createRequire(import.meta.url);
const env = { ...process.env };
try {
  const manifest = require.resolve('@dotenvx/dotenvx/package.json');
  env.CHAIN_DOTENVX_SCRIPT = fileURLToPath(new URL('./src/cli/dotenvx.js', pathToFileURL(manifest)));
  env.CHAIN_NODE_BINARY = process.execPath;
} catch {
  // Source checkout may use a separately installed dotenvx; doctor reports it.
}
const child = spawn(binary, process.argv.slice(2), { stdio: 'inherit', env });
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => child.kill(signal));
child.on('error', () => { console.error('Could not start Chain native binary.'); process.exitCode = 1; });
child.on('exit', (code, signal) => { process.exitCode = code ?? (signal === 'SIGINT' ? 130 : 1); });
