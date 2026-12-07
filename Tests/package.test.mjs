import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync, symlinkSync, renameSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspectPackage } from '../scripts/package-layout.mjs';
import { packageFixture } from './package-fixture.mjs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

test('bundle layout rejects missing custody files, version drift and unexpected payloads', () => {
  const root = mkdtempSync(join(tmpdir(), 'chain package layout '));
  try {
    const { contents, info } = packageFixture(root);
    assert.equal(inspectPackage(root).info.ChainVersion, info.ChainVersion);
    const release = spawnSync(process.execPath, [resolve('scripts/check-release.mjs')], {
      cwd: root, encoding: 'utf8', timeout: 30000,
      env: { ...process.env, CHAIN_PUBLISH_APPROVED: '1', CHAIN_NOTARIZATION_VERIFIED: '1' },
    });
    assert.notEqual(release.status, 0, 'Environment assertions cannot approve synthetic signatures.');
    assert.match(release.stderr, /Package verification failed|Developer ID/);
    writeFileSync(join(contents, 'Info.plist'), JSON.stringify({ ...info, ChainVersion: '99.0.0' }));
    assert.throws(() => inspectPackage(root), /version/);
    writeFileSync(join(contents, 'Info.plist'), JSON.stringify(info));
    writeFileSync(join(contents, 'secret.txt'), 'synthetic');
    assert.throws(() => inspectPackage(root), /Unexpected/);
    rmSync(join(contents, 'secret.txt'));
    renameSync(join(contents, 'embedded.provisionprofile'), join(root, 'profile'));
    assert.throws(() => inspectPackage(root), /missing/);
    symlinkSync(join(root, 'profile'), join(contents, 'embedded.provisionprofile'));
    assert.throws(() => inspectPackage(root), /symbolic/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
