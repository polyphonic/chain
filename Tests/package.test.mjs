import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { inspectPackage } from "../scripts/package-layout.mjs";
import { packageFixture } from "./package-fixture.mjs";

const signatureFailure = /Package verification failed|Developer ID/u;
const runtimeDependencies = /runtime dependencies/u;

test("the base installer rejects plugin and runtime dependencies", () => {
  const root = mkdtempSync(join(tmpdir(), "chain package dependencies "));
  try {
    packageFixture(root);
    const file = join(root, "package.json");
    const manifest = JSON.parse(readFileSync(file, "utf8"));
    for (const field of [
      "dependencies",
      "optionalDependencies",
      "peerDependencies",
      "bundleDependencies",
      "bundledDependencies",
    ]) {
      const added = field.startsWith("bundle") ? ["example"] : { example: "1" };
      writeFileSync(file, JSON.stringify({ ...manifest, [field]: added }));
      assert.throws(() => inspectPackage(root), runtimeDependencies);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("bundle layout rejects missing custody files, version drift and unexpected payloads", () => {
  const root = mkdtempSync(join(tmpdir(), "chain package layout "));
  try {
    const { contents, info } = packageFixture(root);
    assert.equal(inspectPackage(root).info.ChainVersion, info.ChainVersion);
    const release = spawnSync(
      process.execPath,
      [resolve("scripts/check-release.mjs")],
      {
        cwd: root,
        encoding: "utf8",
        timeout: 30_000,
        env: {
          ...process.env,
          CHAIN_PUBLISH_APPROVED: "1",
          CHAIN_NOTARIZATION_VERIFIED: "1",
        },
      }
    );
    assert.notEqual(
      release.status,
      0,
      "Environment assertions cannot approve synthetic signatures."
    );
    assert.match(release.stderr, signatureFailure);
    writeFileSync(
      join(contents, "Info.plist"),
      JSON.stringify({ ...info, ChainVersion: "99.0.0" })
    );
    assert.throws(() => inspectPackage(root), {
      message: "Bundle identity or version is missing or inconsistent.",
    });
    writeFileSync(join(contents, "Info.plist"), JSON.stringify(info));
    const tui = join(contents, "MacOS/chain-tui");
    renameSync(tui, join(root, "tui"));
    assert.throws(() => inspectPackage(root), {
      message: "Required bundle file missing: Contents/MacOS/chain-tui",
    });
    renameSync(join(root, "tui"), tui);
    writeFileSync(join(contents, "secret.txt"), "synthetic");
    assert.throws(() => inspectPackage(root), {
      message: "Unexpected or empty bundle file.",
    });
    rmSync(join(contents, "secret.txt"));
    renameSync(
      join(contents, "embedded.provisionprofile"),
      join(root, "profile")
    );
    assert.throws(() => inspectPackage(root), {
      message:
        "Required bundle file missing: Contents/embedded.provisionprofile",
    });
    symlinkSync(
      join(root, "profile"),
      join(contents, "embedded.provisionprofile")
    );
    assert.throws(() => inspectPackage(root), {
      message: "Package bundle must not contain symbolic links.",
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
