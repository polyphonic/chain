import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";

const binary = resolve(process.env.CHAIN_TEST_BINARY ?? "dist/chain");
const id = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
const item = "00000000-0000-0000-0000-000000000042";
const clients = {
  opencode: ["mcp", ".config/opencode/opencode.json"],
  hermes: ["mcp_servers", ".hermes/config.yaml"],
  claude: [
    "mcpServers",
    "Library/Application Support/Claude/claude_desktop_config.json",
  ],
  cursor: ["mcpServers", ".cursor/mcp.json"],
  vscode: ["servers", "Library/Application Support/Code/User/mcp.json"],
};

test("references bind both the vault and backend and never open storage", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-ref-"));
  const run = (...args) =>
    spawnSync(binary, ["agent", ...args], {
      encoding: "utf8",
      env: { ...process.env, CHAIN_HOME: join(home, "unused") },
    });
  try {
    assert.ok(run("instructions").stdout.includes("chain_read"));
    for (const scope of ["--vault", "--db"]) {
      const data = JSON.parse(
        run("reference", item, "--field", "value", scope, id).stdout
      );
      assert.deepEqual(data.arguments, { id: item, field: "value" });
      assert.deepEqual(
        JSON.parse(run("resolve", data.reference, scope, id).stdout),
        data
      );
      for (const [flag, uuid] of [
        [scope === "--db" ? "--vault" : "--db", id],
        [scope, item],
      ]) {
        assert.notEqual(run("resolve", data.reference, flag, uuid).status, 0);
      }
      assert.notEqual(
        run("resolve", `${data.reference}?field=password`, scope, id).status,
        0
      );
    }
    assert.equal(
      statSync(join(home, "unused"), { throwIfNoEntry: false }),
      undefined
    );
  } finally {
    rmSync(home, { recursive: true });
  }
});

test("setup previews, installs once and refuses to overwrite client settings", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-setup-"));
  symlinkSync(binary, join(home, "chain"));
  const run = (...args) =>
    spawnSync(process.execPath, ["skills/chain/scripts/setup.mjs", ...args], {
      encoding: "utf8",
      env: {
        ...process.env,
        HOME: home,
        PATH: `${home}:${dirname(process.execPath)}:/usr/bin:/bin`,
      },
    });
  try {
    for (const [client, [key, filename]] of Object.entries(clients)) {
      const file = join(home, filename);
      const args = [
        "--client",
        client,
        "--agent",
        "fixture",
        "--db",
        id,
        "--no-prompt",
      ];
      const preview = run(...args);
      assert.equal(preview.status, 0, preview.stderr);
      assert.equal(statSync(file, { throwIfNoEntry: false }), undefined);
      const [server] = Object.values(JSON.parse(preview.stdout)[key]);
      const command =
        client === "opencode"
          ? server.command
          : [server.command, ...server.args];
      assert.equal(command[0].startsWith("/"), true);
      assert.deepEqual(command.slice(1), [
        "mcp",
        "--db",
        id,
        "--agent",
        "fixture",
        "--no-prompt",
      ]);
      const keychain = run(
        "--client",
        client,
        "--agent",
        "fixture",
        "--vault",
        id
      );
      assert.equal(keychain.status, 0, keychain.stderr);
      const [apple] = Object.values(JSON.parse(keychain.stdout)[key]);
      const launch =
        client === "opencode" ? apple.command : [apple.command, ...apple.args];
      assert.deepEqual(launch, [
        command[0],
        "--vault",
        id,
        "mcp",
        "--agent",
        "fixture",
      ]);
      assert.equal(run(...args, "--write").status, 0);
      assert.equal(statSync(file).mode.toString(8).slice(-3), "600");
      assert.notEqual(run(...args, "--write").status, 0);
      assert.equal(readFileSync(file, "utf8"), preview.stdout);
    }
  } finally {
    rmSync(home, { recursive: true });
  }
});

test("monitor excludes owner events and rejects missing or invalid scope", () => {
  // Use only the ad-hoc host. Provisioned clients ignore CHAIN_HOME for history.
  const home = mkdtempSync(join(tmpdir(), "chain-monitor-"));
  const run = (...args) =>
    spawnSync(resolve("dist/chain"), args, {
      encoding: "utf8",
      env: { ...process.env, CHAIN_HOME: home },
    });
  try {
    assert.equal(run("audit", "--vault", id).status, 0);
    const args = ["agent", "monitor", "--agent", "fixture"];
    const monitored = run(...args, "--vault", id, "--limit", "10");
    assert.equal(monitored.status, 0, monitored.stderr);
    assert.deepEqual(JSON.parse(monitored.stdout), []);
    assert.notEqual(run(...args).status, 0);
    assert.notEqual(run(...args, "--db", id).status, 0);
    assert.notEqual(run(...args, "--vault", id, "--limit", "101").status, 0);
  } finally {
    rmSync(home, { recursive: true });
  }
});
