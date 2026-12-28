import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { inspectPackage } from "../scripts/package-layout.mjs";
import { packageFixture } from "./package-fixture.mjs";

const pluginFiles = [
  ".claude-plugin/marketplace.json",
  ".claude-plugin/plugin.json",
  ".cursor-plugin/plugin.json",
  "packaging/brand/README.md",
  "packaging/brand/assets/chain-mark-flat-gold.svg",
  "skills/chain/SKILL.md",
  "skills/chain/scripts/setup.mjs",
];

test("synthetic bundle npm layout installs, reinstalls offline and retains audit history", {
  timeout: 120_000,
}, () => {
  const root = mkdtempSync(join(tmpdir(), "chain install with spaces "));
  const prefix = join(root, "prefix"),
    home = join(root, "audit");
  mkdirSync(home, { mode: 0o700 });
  const env = {
    ...process.env,
    CHAIN_HOME: home,
    npm_config_update_notifier: "false",
  };
  function run(command, args, cwd = process.cwd()) {
    const result = spawnSync(command, args, {
      cwd,
      env,
      encoding: "utf8",
      timeout: 60_000,
    });
    assert.equal(
      result.status,
      0,
      `${command}: ${result.error?.message ?? result.stderr}`
    );
    return result.stdout.trim();
  }
  try {
    const source = join(root, "source");
    packageFixture(source);
    for (const path of pluginFiles) {
      const target = join(source, path);
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(resolve(path), target);
    }
    inspectPackage(source);
    const [pack] = JSON.parse(
      run(
        "npm",
        ["pack", "--ignore-scripts", "--json", "--pack-destination", root],
        source
      )
    );
    assert.deepEqual(
      pack.files.map((file) => file.path).sort(),
      [
        ...pluginFiles,
        "LICENSE",
        "NOTICE",
        "README.md",
        "THIRD_PARTY_NOTICES.txt",
        "packaging/bin/chain.mjs",
        "dist/Chain.app/Contents/CodeResources",
        "dist/Chain.app/Contents/Info.plist",
        "dist/Chain.app/Contents/MacOS/chain",
        "dist/Chain.app/Contents/MacOS/chain-tui",
        "dist/Chain.app/Contents/_CodeSignature/CodeResources",
        "dist/Chain.app/Contents/embedded.provisionprofile",
        "package.json",
        "core/THIRD_PARTY_NOTICES.md",
      ].sort()
    );
    const tarball = join(root, pack.filename),
      binary = join(prefix, "bin", "chain");
    const flags = [
      "--global",
      "--prefix",
      prefix,
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
    ];
    run("npm", ["install", ...flags, tarball]);
    const installed = join(prefix, "lib/node_modules/chain");
    const metadata = JSON.parse(readFileSync(join(installed, "package.json")));
    assert.deepEqual(metadata.cpu, ["arm64"]);
    // Exercise the launcher fallback without starting an Intel executable.
    const incompatible = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `Object.defineProperty(process, "arch", {value: "x64"});
         await import("./packaging/bin/chain.mjs");`,
      ],
      { cwd: installed, env, encoding: "utf8", timeout: 10_000 }
    );
    assert.equal(incompatible.status, 1);
    assert.ok(incompatible.stderr.includes("Apple silicon"));
    for (const file of pack.files.filter(
      (entry) =>
        entry.path.startsWith("dist/Chain.app/") ||
        pluginFiles.includes(entry.path)
    )) {
      assert.deepEqual(
        readFileSync(join(prefix, "lib/node_modules/chain", file.path)),
        readFileSync(join(source, file.path))
      );
    }
    const manifest = JSON.parse(readFileSync(resolve("package.json")));
    for (const client of ["claude", "cursor"]) {
      const plugin = JSON.parse(
        readFileSync(resolve(`.${client}-plugin/plugin.json`))
      );
      assert.equal(plugin.version, manifest.version);
      assert.equal(plugin.name, "chain");
      assert.equal(plugin.hooks, undefined);
      assert.equal(plugin.mcpServers, undefined);
      if (client === "cursor") {
        assert.ok(pluginFiles.includes(plugin.logo));
      }
    }
    assert.deepEqual(manifest.dependencies ?? {}, {});
    const expected = manifest.version;
    assert.equal(run(binary, ["--version"], root), expected);
    const report = JSON.parse(run(binary, ["doctor"], root));
    assert.equal(report.platform, "macOS");
    assert.equal(report.dotenvx, undefined);
    assert.equal(report.cryptomator, undefined);
    assert.equal(JSON.parse(run(binary, ["demo"], root)).defaultDeny, "passed");
    run(binary, ["audit", "--limit", "1"], root);
    function auditFiles() {
      return readdirSync(home, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile())
        .map((entry) => {
          const path = join(entry.parentPath, entry.name);
          return [
            path,
            createHash("sha256").update(readFileSync(path)).digest("hex"),
          ];
        })
        .sort();
    }
    const before = auditFiles();
    assert.ok(before.length);
    run("npm", ["install", ...flags, "--offline", tarball]);
    assert.equal(run(binary, ["--version"], root), expected);
    assert.deepEqual(auditFiles(), before);
    run("npm", ["uninstall", ...flags, "--offline", "chain"]);
    assert.equal(existsSync(binary), false);
    assert.deepEqual(auditFiles(), before);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
