import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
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

test("local aliases pin MCP launchers and references to the KeePass UUID", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-alias-"));
  const run = (...args) =>
    spawnSync(binary, args, {
      encoding: "utf8",
      env: { ...process.env, CHAIN_HOME: home },
      timeout: 5000,
    });
  try {
    const file = join(home, "vault-catalog.json");
    const catalog = {
      version: 1,
      entries: [id, item].map((uuid) => ({
        id: uuid,
        name: "My Company",
        location: { backend: "kdbx", path: join(home, `${uuid}.kdbx`) },
      })),
    };
    const write = () =>
      writeFileSync(file, JSON.stringify(catalog), { mode: 0o600 });
    write();
    const config = [
      "agent",
      "config",
      "--client",
      "opencode",
      "--agent",
      "build",
      "--db",
    ];
    const original = run(...config, id);
    assert.equal(original.status, 0);
    assert.equal(run(...config, "my-company").stdout, original.stdout);
    assert.equal(
      run(...config, "my-company-2").stdout,
      run(...config, item).stdout
    );
    const reference = JSON.parse(
      run("agent", "reference", item, "--field", "value", "--db", "my-company")
        .stdout
    );
    assert.equal(reference.reference, `chain://db/${id}/${item}/value`);
    const resolveRef = (alias) =>
      run("agent", "resolve", reference.reference, "--db", alias);
    assert.equal(resolveRef("my-company").status, 0);
    assert.notEqual(resolveRef("my-company-2").status, 0);
    catalog.entries[0].name = "Renamed";
    write();
    assert.equal(run(...config, "my-company").stdout, original.stdout);
    const edit = (alias, name) =>
      run("vault", "alias", "--db", alias, "--name", name);
    for (const invalid of ["my-company-2", "Mixed Case", "a--b", id]) {
      assert.notEqual(edit(id, invalid).status, 0);
    }
    const change = edit("my-company", "work");
    assert.equal(change.status, 0, change.stderr);
    assert.equal(JSON.parse(change.stdout).alias, "work");
    assert.equal(run(...config, "work").stdout, original.stdout);
    assert.notEqual(run(...config, "my-company").status, 0);
    assert.notEqual(edit(item, "my-company").status, 0);
    assert.notEqual(
      run(
        "agent",
        "config",
        "--agent",
        "build",
        "--client",
        "opencode",
        "--vault",
        "work"
      ).status,
      0
    );
    assert.notEqual(
      run("vault", "alias", "--vault", id, "--db", item, "--name", "oops")
        .status,
      0
    );
    assert.deepEqual(JSON.parse(readFileSync(file)), catalog);
    catalog.entries.shift();
    write();
    const error = run(...config, "work", "--json-errors");
    assert.notEqual(error.status, 0);
    assert.ok(
      JSON.parse(error.stderr).error.message.includes("chain vault list")
    );
    assert.equal(error.stdout, "");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("help and UUIDs bypass alias storage; invalid selectors never reassign a vault", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-alias-offline-"));
  try {
    const run = (...args) =>
      spawnSync(binary, args, {
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 5000,
      });
    writeFileSync(
      join(home, "vault-catalog.json"),
      JSON.stringify({
        version: 1,
        entries: [
          {
            id,
            name: "Work",
            location: { backend: "kdbx", path: join(home, "Work.kdbx") },
          },
        ],
      }),
      { mode: 0o600 }
    );
    for (const words of [
      ["help", "list"],
      ["list", "--help"],
      ["list", "-h"],
    ]) {
      const page = run("--vault", "missing", ...words);
      assert.equal(page.status, 0, page.stderr);
      assert.equal(page.stdout, run(...words).stdout);
    }
    const config = [
      "agent",
      "config",
      "--client",
      "opencode",
      "--agent",
      "build",
      "--db",
    ];
    for (const words of [
      ["work", "--db", "work"],
      ["work", "--vault", id],
      ["work", "--namespace", "test"],
      ["bad--name"],
    ]) {
      assert.equal(run(...config, ...words).status, 1);
    }
    const dir = join(home, "Vault Aliases");
    assert.throws(() => statSync(dir), { code: "ENOENT" });
    assert.equal(run(...config, "work").status, 0);
    const file = join(dir, "aliases-v1.json");
    writeFileSync(file, "corrupt");
    assert.equal(run(...config, id).status, 0);
    const rejected = run(...config, "work", "--json-errors");
    assert.equal(JSON.parse(rejected.stderr).error.code, "storageFailure");
    assert.equal(rejected.stdout, "");
    assert.equal(readFileSync(file, "utf8"), "corrupt");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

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
