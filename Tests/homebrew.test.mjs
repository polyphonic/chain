import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { renderFormula } from "../scripts/generate-homebrew.mjs";

const digest = "a".repeat(64);
const unwantedInstallSteps =
  /cask |Applications|node|system |post_install|:no_check|@VERSION@|@SHA256@/u;

test("formula installs the reviewed CLI and optional skill without running setup", () => {
  const formula = renderFormula("0.5.0-beta.1", digest);
  assert.ok(formula.includes("\nclass Chain < Formula\n"));
  assert.ok(formula.includes('version "0.5.0-beta.1"'));
  assert.ok(formula.includes("depends_on arch: :arm64"));
  assert.ok(formula.includes(`sha256 "${digest}"`));
  assert.ok(
    formula.includes(
      'url "https://registry.npmjs.org/chain/-/chain-0.5.0-beta.1.tgz"'
    )
  );
  assert.ok(formula.includes('libexec.install "dist/Chain.app"'));
  assert.ok(
    formula.includes(
      '(share/"chain").install "skills", ".claude-plugin", ".cursor-plugin"'
    )
  );
  assert.ok(
    formula.includes(
      '(share/"chain/packaging/brand/assets").install "packaging/brand/assets/chain-mark-flat-gold.svg"'
    )
  );
  assert.ok(
    formula.includes(
      'bin.install_symlink libexec/"Chain.app/Contents/MacOS/chain"'
    )
  );
  assert.doesNotMatch(formula, unwantedInstallSteps);
});

test("untrusted version or checksum cannot inject Ruby or a different download path", () => {
  for (const version of [
    "",
    "01.2.3",
    "../1.2.3",
    "1.2.3\n",
    '1.2.3"; system("id")',
    "1.2.3-",
  ]) {
    assert.throws(() => renderFormula(version, digest));
  }
  for (const hash of [
    "",
    digest.toUpperCase(),
    "a".repeat(63),
    `${digest}\n`,
    '"; system("id")',
  ]) {
    assert.throws(() => renderFormula("1.2.3", hash));
  }
});

test("generation works outside the checkout and refuses to replace reviewed output", () => {
  const root = mkdtempSync(join(tmpdir(), "chain-formula-generator-"));
  const script = fileURLToPath(
    new URL("../scripts/generate-homebrew.mjs", import.meta.url)
  );
  const output = join(root, "tap.rb");
  try {
    const run = (...args) =>
      spawnSync(process.execPath, [script, ...args], {
        cwd: root,
        encoding: "utf8",
        timeout: 5000,
      });
    assert.equal(run("1.2.3", digest, output).status, 0);
    assert.equal(readFileSync(output, "utf8"), renderFormula("1.2.3", digest));
    writeFileSync(output, "reviewed-content");
    assert.notEqual(run("1.2.4", digest, output).status, 0);
    assert.equal(readFileSync(output, "utf8"), "reviewed-content");
    assert.notEqual(run("1.2.4", digest).status, 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
