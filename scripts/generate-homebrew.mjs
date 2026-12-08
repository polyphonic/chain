import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export function renderCask(version, sha256) {
  if (!/^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[a-z0-9]+(?:[.-][a-z0-9]+)*)?$/.test(version ?? '') ||
      !/^[a-f0-9]{64}$/.test(sha256 ?? '')) {
    throw new Error('Require an exact version and lowercase SHA-256 of the reviewed signed-bundle ZIP.');
  }
  const template = readFileSync(new URL('../Casks/chain.rb.in', import.meta.url), 'utf8');
  return template.replaceAll('@VERSION@', version).replaceAll('@SHA256@', sha256);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [version, sha256, output, ...extra] = process.argv.slice(2);
  if (!output || extra.length) throw new Error('Usage: node scripts/generate-homebrew.mjs VERSION ZIP_SHA256 NEW_OUTPUT_RB');
  writeFileSync(output, renderCask(version, sha256), { flag: 'wx', mode: 0o644 });
  console.log('Prepared a draft cask. Verify the archive, signed bundle and tap before publication; no release checks or submission ran.');
}
