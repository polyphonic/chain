import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { renderCask } from '../scripts/generate-homebrew.mjs';

const digest = 'a'.repeat(64);
test('cask preserves the native bundle and links its executable without a package-manager installer', () => {
  const cask = renderCask('0.1.0-alpha.1', digest);
  assert.match(cask, /version "0\.1\.0-alpha\.1"/);
  assert.ok(cask.includes(`sha256 "${digest}"`));
  assert.match(cask, /releases\/download\/v#\{version\}\/Chain-#\{version\}-macos-universal\.zip/);
  assert.match(cask, /app "Chain\.app"/);
  assert.match(cask, /binary "#\{appdir\}\/Chain\.app\/Contents\/MacOS\/chain"/);
  assert.doesNotMatch(cask, /npm|node|system |postflight|zap |:no_check|@VERSION@|@SHA256@/);
});

test('untrusted version or checksum cannot inject Ruby or a different download path', () => {
  for (const version of ['', '01.2.3', '../1.2.3', '1.2.3\n', '1.2.3"; system("id")', '1.2.3-']) {
    assert.throws(() => renderCask(version, digest));
  }
  for (const hash of ['', digest.toUpperCase(), 'a'.repeat(63), `${digest}\n`, '"; system("id")']) {
    assert.throws(() => renderCask('1.2.3', hash));
  }
});

test('generation works outside the checkout and refuses to replace reviewed output', () => {
  const root = mkdtempSync(join(tmpdir(), 'chain-cask-generator-'));
  const script = fileURLToPath(new URL('../scripts/generate-homebrew.mjs', import.meta.url));
  const output = join(root, 'chain.rb');
  try {
    const run = (...args) => spawnSync(process.execPath, [script, ...args], { cwd: root, encoding: 'utf8', timeout: 5000 });
    assert.equal(run('1.2.3', digest, output).status, 0);
    assert.equal(readFileSync(output, 'utf8'), renderCask('1.2.3', digest));
    writeFileSync(output, 'reviewed-content');
    assert.notEqual(run('1.2.4', digest, output).status, 0);
    assert.equal(readFileSync(output, 'utf8'), 'reviewed-content');
    assert.notEqual(run('1.2.4', digest).status, 0);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
