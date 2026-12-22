import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import test from "node:test";

const binary = process.env.CHAIN_TEST_BINARY ?? "./dist/chain";
const inputGuidance = /^chain: invalidInput; Check .+\n$/u;
const fourDigits = /^[0-9]{4}$/u;

test("key and Git guidance explains the next step without echoing the input", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-guidance-"));
  try {
    const env = { ...process.env, CHAIN_HOME: home, GNUPGHOME: home };
    for (const [args, code, guidance] of [
      [["key", "discover", "--home", home], "notFound", "--home"],
      [
        [
          "key",
          "link",
          "fixture",
          "--fingerprint",
          "private-test-input",
          "--vault",
          "00000000-0000-0000-0000-000000000042",
        ],
        "invalidInput",
        "full signing fingerprint",
      ],
      [
        ["key", "list", "--vault", "private-test-input"],
        "invalidInput",
        "chain vault list",
      ],
      [
        ["git", "commit", "--key", "fixture", "-m", "private-test-input"],
        "invalidInput",
        "120 UTF-8 bytes",
      ],
    ]) {
      for (const machine of [true, false]) {
        const result = spawnSync(
          binary,
          machine ? ["--json-errors", ...args] : args,
          { env, encoding: "utf8" }
        );
        assert.equal(result.status, 1);
        assert.equal(result.stdout, "");
        assert.ok(
          !(
            result.stderr.includes(home) ||
            result.stderr.includes("private-test-input")
          )
        );
        if (machine) {
          const { error } = JSON.parse(result.stderr);
          assert.equal(error.code, code);
          assert.equal(error.mayHaveCommitted, false);
          assert.ok(error.message.includes(guidance));
        } else {
          assert.ok(result.stderr.startsWith(`chain: ${code}; `));
          assert.ok(result.stderr.includes(guidance));
        }
      }
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("oversized CLI selectors fail before authentication without normalizing argument values", {
  timeout: 10_000,
}, () => {
  const home = mkdtempSync(join(tmpdir(), "chain-cli-selector-"));
  const long = `x${"\u0315".repeat(30_000)}${"\u0300".repeat(30_000)}`;
  const pathLong = `x${"\u0315".repeat(60_000)}${"\u0300".repeat(60_000)}`;
  try {
    for (const args of [
      [long],
      ["engine", long],
      ["folder", long],
      ["favorite", long],
      ["trash", long],
      ["audit", "--actor", long],
      ["audit", "--actor", `agent:${long}`],
      ["audit", "--outcome", long],
      ["secret", "list", "--category", long],
      ["generate", "--reveal", "--kind", long],
      ["export", "--format", long],
      ["export", "--json", "--reveal", "--output", `${pathLong}/`],
      ["files", "mounters", "--engine", pathLong],
      [
        "files",
        "unlock",
        "00000000-0000-0000-0000-000000000042",
        "--engine",
        "/synthetic/no-engine",
        "--mounter",
        pathLong,
        "--mount",
        "relative",
      ],
      [
        "folder",
        "repair",
        "--yes",
        "--expected-revision",
        long,
        "--preserve-as",
        "00000000-0000-0000-0000-000000000042",
      ],
      [
        "grant",
        "preview",
        "--agent",
        "synthetic",
        "--items",
        "00000000-0000-0000-0000-000000000042",
        "--fields",
        long,
        "--ttl",
        "60",
      ],
      [
        "grant",
        "preview",
        "--agent",
        "synthetic",
        "--items",
        long,
        "--fields",
        "value",
        "--ttl",
        "60",
      ],
    ]) {
      const run = spawnSync(binary, ["--json-errors", ...args], {
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 2000,
      });
      assert.equal(run.error, undefined);
      assert.equal(run.status, 1);
      assert.equal(run.stdout, "");
      assert.equal(JSON.parse(run.stderr).error.code, "invalidInput");
      assert.equal(run.stderr.includes("\u0315"), false);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("fresh enrollment ignores file receipts; a new vault denies MCP before audit access", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-partial-audit-"));
  const env = { ...process.env, CHAIN_HOME: home };
  const file = join(home, "audit.jsonl");
  const partial = Buffer.from('{"synthetic":"private-test-marker');
  try {
    writeFileSync(file, partial, { mode: 0o600 });
    const cli = spawnSync(binary, ["audit"], {
      env,
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(cli.error, undefined);
    assert.equal(cli.status, 0, cli.stderr);
    assert.ok(JSON.parse(cli.stdout).every((row) => row.operation === "audit"));
    assert.ok(!cli.stdout.includes("private-test-marker"));
    assert.ok(!cli.stderr.includes("private-test-marker"));
    assert.ok(!cli.stderr.includes(home));
    assert.deepEqual(readFileSync(file), partial);
    const frames = [
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "tests", version: "1" },
        },
      },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "chain_audit", arguments: {} },
      },
      { jsonrpc: "2.0", id: 3, method: "ping" },
    ];
    const mcp = spawnSync(
      binary,
      ["--vault", randomUUID(), "mcp", "--agent", "audit-test"],
      {
        env,
        input: frames.map((frame) => `${JSON.stringify(frame)}\n`).join(""),
        encoding: "utf8",
        timeout: 5000,
      }
    );
    assert.equal(mcp.error, undefined);
    assert.equal(mcp.status, 0, mcp.stderr);
    assert.equal(mcp.stderr, "");
    const rows = mcp.stdout.trim().split("\n").map(JSON.parse);
    assert.equal(rows.length, 3);
    // Ping and the tool call execute independently; match their request IDs.
    const audit = rows.find((row) => row.id === 2).result;
    assert.equal(audit.isError, true);
    assert.deepEqual(audit.content, [{ type: "text", text: "denied" }]);
    assert.equal(audit.structuredContent.error.code, "denied");
    assert.deepEqual(
      rows.find((row) => row.id === 3),
      { jsonrpc: "2.0", id: 3, result: {} }
    );
    assert.deepEqual(readFileSync(file), partial);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("stdio rejects duplicate keys and excessive JSON depth before dispatch", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-mcp-json-"));
  try {
    const frames = [
      '{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}',
      '{"jsonrpc":"2.0","id":1,"i\\u0064":2,"method":"ping"}',
      `{"jsonrpc":"2.0","id":1,"method":"ping","params":${"[".repeat(65)}0${"]".repeat(65)}}`,
      '{"jsonrpc":"2.0","id":1e999,"method":"ping"}',
      '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"unused":"\\ud800"}}',
      '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3,"unused":1e999}}',
      '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"unused":-1e309}}',
    ];
    for (const frame of frames) {
      const run = spawnSync(binary, ["mcp", "--agent", "json-test"], {
        env: { ...process.env, CHAIN_HOME: home },
        input: `${frame}\n${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" })}\n`,
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(run.status, 0, run.stderr);
      const rows = run.stdout.trim().split("\n").map(JSON.parse);
      assert.equal(rows[0].error.code, -32_700);
      assert.equal(rows[0].id, null);
      assert.equal(rows[1].id, 3);
      assert.deepEqual(rows[1].result, {});
      assert.equal(run.stderr, "");
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("invalid collected input fails before native authentication or storage", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-preauth-"));
  try {
    for (const [args, input, error] of [
      [
        [
          "secret",
          "add",
          "--label",
          "Synthetic",
          "--category",
          "password",
          "--stdin",
        ],
        "",
        "invalidInput",
      ],
      [
        ["backup", "--output", join(home, "unused.aea"), "--password-stdin"],
        "short",
        "invalidInput",
      ],
      [
        ["restore", "--file", join(home, "missing.aea"), "--password-stdin"],
        "short",
        "invalidInput",
      ],
      [
        ["import", "generic-csv", "--stdin"],
        "unexpected,header\n",
        "unsupported",
      ],
      [["setup", "--login", "Synthetic"], "", "terminalRequired"],
      [
        [
          "wifi",
          "add",
          "--label",
          "Synthetic",
          "--ssid",
          "Example",
          "--authentication",
          "WPA",
          "--stdin",
        ],
        "short",
        "invalidInput",
      ],
      [
        [
          "wifi",
          "add",
          "--label",
          "Synthetic",
          "--ssid",
          "Example",
          "--authentication",
          "nopass",
          "--stdin",
        ],
        "must-not-leak",
        "invalidInput",
      ],
      [
        [
          "wifi",
          "qr",
          "00000000-0000-0000-0000-000000000010",
          "--output",
          join(home, "unused.png"),
        ],
        "",
        "invalidInput",
      ],
      [
        ["recovery-code", "add", "--label", "Synthetic", "--stdin"],
        "first\nsecond",
        "invalidInput",
      ],
      [
        [
          "recovery-code",
          "use",
          "00000000-0000-0000-0000-000000000010",
          "--yes",
        ],
        "",
        "invalidInput",
      ],
      [
        ["trash", "purge", "00000000-0000-0000-0000-000000000010"],
        "",
        "invalidInput",
      ],
      [["trash", "inspect", "bad-id"], "", "invalidInput"],
      [
        [
          "trash",
          "inspect",
          "00000000-0000-0000-0000-000000000010",
          "--expected-revision",
          "bad-token",
        ],
        "",
        "invalidInput",
      ],
      [["trash", "list", "--summaries", "--reveal"], "", "invalidInput"],
      [
        ["favorite", "add", "00000000-0000-0000-0000-000000000010"],
        "",
        "invalidInput",
      ],
      [
        [
          "favorite",
          "remove",
          "00000000-0000-0000-0000-000000000010",
          "--expected-revision",
          "bad-token",
        ],
        "",
        "invalidInput",
      ],
      [["favorite", "list", "--reveal"], "", "invalidInput"],
    ]) {
      const result = spawnSync(binary, args, {
        input,
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(result.error, undefined);
      assert.equal(result.status, 1);
      assert.match(result.stderr, new RegExp(error, "u"));
      assert.equal(result.stdout, "");
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("CLI validation errors name the field without echoing its value", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-field-error-"));
  try {
    const card = {
      version: 1,
      label: "Synthetic card",
      category: "credit-card",
      fields: {
        number: "4111111111111111",
        expiryMonth: "13\u001b]52;c;c3ludGhldGlj\u0007",
        expiryYear: "2030",
      },
    };
    const long = "synthetic-long-".repeat(4000);
    for (const [args, input, field] of [
      [["record", "add", "--stdin-json"], JSON.stringify(card), "expiryMonth"],
      [
        ["record", "add", "--stdin-json"],
        JSON.stringify({
          ...card,
          fields: { ...card.fields, expiryMonth: "12", number: long },
        }),
        "number",
      ],
      [
        ["record", "add", "--stdin-json"],
        JSON.stringify({
          ...card,
          fields: { ...card.fields, expiryMonth: "12", "x\u202esecret": "v" },
        }),
        "fields",
      ],
      [
        [
          "wifi",
          "add",
          "--label",
          "Synthetic",
          "--ssid",
          "Example",
          "--authentication",
          "WPA",
          "--stdin",
        ],
        "short\nmulti-line\u00e9",
        "password",
      ],
      [
        [
          "secret",
          "add",
          "--label",
          "Synthetic",
          "--category",
          "password",
          "--field",
          "url",
          "--stdin",
        ],
        "ftp://synthetic.invalid",
        "url",
      ],
    ]) {
      const result = spawnSync(binary, ["--json-errors", ...args], {
        input,
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(result.error, undefined);
      assert.equal(result.status, 1, result.stderr);
      assert.equal(result.stdout, "");
      const { error } = JSON.parse(result.stderr);
      assert.equal(error.code, "invalidInput");
      assert.equal(error.message, `Check the ${field} field and its format.`);
      assert.equal(error.field, field, args.join(" "));
      for (const fragment of [
        "c3ludGhldGlj",
        "]52",
        "synthetic-long",
        "multi-line",
        "short",
        "\u202e",
        "ftp:",
        "synthetic.invalid",
      ]) {
        assert.equal(
          result.stderr.includes(fragment),
          false,
          `${args[0]} echoed ${fragment}`
        );
      }
      // Human guidance can name the rejected field, never its value.
      const human = spawnSync(binary, args, {
        input,
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(
        human.stderr,
        `chain: invalidInput; Check the ${field} field and its format.\n`
      );
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("bare invocation requires a terminal and canonical item help stays noninteractive", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-entry-"));
  try {
    const bare = spawnSync(binary, [], {
      env: { ...process.env, CHAIN_HOME: home },
      encoding: "utf8",
    });
    assert.equal(bare.status, 1);
    assert.ok(bare.stderr.includes("terminalRequired"));
    assert.equal(bare.stdout, "");
    assert.deepEqual(readdirSync(home), []);
    const help = spawnSync(binary, ["item", "--help"], { encoding: "utf8" });
    assert.equal(help.status, 0);
    assert.ok(help.stdout.includes("chain item create"));
    const invalid = spawnSync(binary, ["item", "invalid"], {
      env: { ...process.env, CHAIN_HOME: home },
      encoding: "utf8",
    });
    assert.equal(invalid.status, 1);
    assert.ok(invalid.stderr.includes("invalidInput"));
    const diagnostic = spawnSync(binary, ["tui", "--demo"], {
      env: {
        ...process.env,
        CHAIN_HOME: home,
        SWIFTTUI_DEBUG_DIR: join(home, "diagnostics"),
      },
      encoding: "utf8",
    });
    assert.equal(diagnostic.status, 1);
    // The Rust TUI has no SwiftTUI debug sink. Piped demo entry still refuses
    // before launching a child or creating diagnostics.
    assert.ok(diagnostic.stderr.includes("terminalRequired"));
    assert.deepEqual(readdirSync(home), []);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("native MCP responds before stdin closes and stdout contains only protocol", async () => {
  const home = mkdtempSync(join(tmpdir(), "chain-mcp-"));
  const child = spawn(binary, ["mcp", "--agent", "protocol-test"], {
    env: { ...process.env, CHAIN_HOME: home },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const lines = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  let diagnostics = "";
  child.stderr.on("data", (chunk) => {
    diagnostics += chunk;
  });
  async function response(message) {
    child.stdin.write(`${JSON.stringify(message)}\n`);
    let timeout;
    try {
      const row = await Promise.race([
        lines.next(),
        new Promise((_, reject) => {
          timeout = setTimeout(
            () => reject(new Error("MCP did not respond before EOF")),
            5000
          );
        }),
      ]);
      assert.equal(row.done, false, diagnostics);
      return JSON.parse(row.value);
    } finally {
      clearTimeout(timeout);
    }
  }
  try {
    const init = await response({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "tests", version: "1" },
      },
    });
    assert.equal(init.result.serverInfo.name, "chain");
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`
    );
    const list = await response({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    });
    assert.deepEqual(
      list.result.tools.map((x) => x.name),
      ["chain_list", "chain_read", "chain_audit"]
    );
    for (const tool of list.result.tools) {
      assert.deepEqual(tool.annotations, {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      });
    }
    const invalid = await response({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "grant.add" },
    });
    assert.equal(invalid.error.code, -32_602);
    const unavailable = [
      "record.create",
      "record.replace",
      "record.password.edit",
      "record.delete",
      "session.unlock",
      "grant.create",
      "backup",
      "restore",
      "chain_generate",
      "chain_totp",
      "chain_passkey",
      "favorite.list",
      "favorite.get",
      "favorite.set",
      "chain_favorite",
    ];
    for (const [index, name] of unavailable.entries()) {
      // biome-ignore lint/performance/noAwaitInLoops: The shared reader consumes one response at a time.
      const denied = await response({
        jsonrpc: "2.0",
        id: 10 + index,
        method: "tools/call",
        params: { name },
      });
      assert.equal(denied.error.code, -32_602);
    }
    const owner = await response({
      jsonrpc: "2.0",
      id: 30,
      method: "session.unlock",
    });
    assert.equal(owner.error.code, -32_601);
  } finally {
    child.stdin.end();
    child.kill();
    rmSync(home, { recursive: true, force: true });
  }
});

test("demo proves allow/deny without Keychain or disclosing fixture values", () => {
  const run = spawnSync(binary, ["demo"], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const result = JSON.parse(run.stdout);
  assert.equal(result.revocation, "passed");
  assert.equal(result.proof, "synthetic-memory-only");
  assert.ok(!run.stdout.includes("demo-only-never-a-real-key"));
});

test("stdio rejects oversized and incomplete frames with sanitized diagnostics", () => {
  for (const input of ["x".repeat(1_048_577), '{"jsonrpc":"2.0"']) {
    const home = mkdtempSync(join(tmpdir(), "chain-mcp-bounds-"));
    try {
      const run = spawnSync(binary, ["mcp", "--agent", "bounds-test"], {
        env: { ...process.env, CHAIN_HOME: home },
        input,
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(run.status, 1);
      assert.equal(run.stdout, "");
      assert.match(run.stderr, inputGuidance);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  }
});

test("stdio closes promptly at EOF without protocol noise", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-mcp-eof-"));
  try {
    const run = spawnSync(binary, ["mcp", "--agent", "eof-test"], {
      env: { ...process.env, CHAIN_HOME: home },
      input: "",
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(run.status, 0);
    assert.equal(run.stdout, "");
    assert.equal(run.stderr, "");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("stdio rejects BOM-less UTF-16 and fractional request IDs", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-mcp-encoding-"));
  const ping = { jsonrpc: "2.0", id: 1, method: "ping" };
  try {
    for (const [frame, code] of [
      [Buffer.from(JSON.stringify(ping), "utf16le"), -32_700],
      [Buffer.from(JSON.stringify({ ...ping, id: 1.5 })), -32_600],
    ]) {
      const run = spawnSync(binary, ["mcp", "--agent", "encoding-test"], {
        env: { ...process.env, CHAIN_HOME: home },
        input: Buffer.concat([frame, Buffer.from("\n")]),
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(run.status, 0, run.stderr);
      assert.equal(run.stderr, "");
      const response = JSON.parse(run.stdout);
      assert.equal(response.error.code, code);
      assert.equal(response.id, null);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("independent CLI processes serialize audit writes and rotations without lost receipts", {
  timeout: 30_000,
}, async () => {
  const home = mkdtempSync(join(tmpdir(), "chain-audit-processes-"));
  const env = { ...process.env, CHAIN_HOME: home };
  function run(args) {
    return new Promise((resolve, reject) => {
      const child = spawn(binary, args, {
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "",
        stderr = "";
      const timeout = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error("audit process timeout"));
      }, 10_000);
      child.stdout.on("data", (data) => {
        stdout += data;
      });
      child.stderr.on("data", (data) => {
        stderr += data;
      });
      child.on("error", (error) => {
        clearTimeout(timeout);
        reject(error);
      });
      child.on("close", (status) => {
        clearTimeout(timeout);
        if (status === 0) {
          try {
            resolve(JSON.parse(stdout));
          } catch (error) {
            reject(error);
          }
        } else {
          reject(new Error(`audit process failed: ${stderr}`));
        }
      });
    });
  }
  try {
    const workers = 8,
      operations = 5;
    const results = await Promise.allSettled(
      Array.from({ length: workers }, (_, worker) =>
        (async () => {
          for (let index = 0; index < operations; index += 1) {
            if ((index + worker) % 3 === 0) {
              // biome-ignore lint/performance/noAwaitInLoops: Each concurrent worker runs a sequence of operations.
              assert.deepEqual(await run(["audit", "rotate"]), {
                rotated: false,
                archivedSegments: 0,
              });
            } else {
              await run(["audit", "--limit", "2"]);
            }
          }
        })()
      )
    );
    for (const result of results) {
      if (result.status === "rejected") {
        throw result.reason;
      }
    }
    const report = await run(["audit", "verify"]);
    assert.equal(report.eventCount, workers * operations * 2);
    assert.deepEqual(report.incomplete, []);
    // SQLCipher checkpoints the WAL in place. The history survives every checkpoint.
    assert.equal(
      readdirSync(home).filter((name) => name.endsWith(".jsonl")).length,
      0
    );
    const rows = await run(["audit", "--limit", "1000"]);
    assert.equal(new Set(rows.map((row) => row.id)).size, rows.length);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("an audit that cannot be opened reports that nothing was written", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-audit-unopened-"));
  const env = { ...process.env, CHAIN_HOME: home };
  try {
    const first = spawnSync(binary, ["--json-errors", "audit"], {
      env,
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(first.status, 0, first.stderr);
    for (const name of readdirSync(home).filter((entry) =>
      entry.startsWith("development-audit-key-")
    )) {
      rmSync(join(home, name));
    }
    const run = spawnSync(binary, ["--json-errors", "audit"], {
      env,
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(run.status, 1);
    const { error } = JSON.parse(run.stderr);
    assert.equal(error.code, "auditFailure");
    assert.equal(error.mayHaveCommitted, false);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("an audit that cannot be opened says nothing was changed in human output", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-audit-unopened-human-"));
  const env = { ...process.env, CHAIN_HOME: home };
  try {
    assert.equal(
      spawnSync(binary, ["audit"], { env, encoding: "utf8", timeout: 5000 })
        .status,
      0
    );
    for (const name of readdirSync(home).filter((entry) =>
      entry.startsWith("development-audit-key-")
    )) {
      rmSync(join(home, name));
    }
    const run = spawnSync(binary, ["audit"], {
      env,
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(run.status, 1);
    assert.equal(
      run.stderr,
      "chain: auditFailure; the audit could not be opened, so nothing was changed. Run chain doctor before retrying.\n"
    );
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("vault selection isolates audit streams and rejects invalid IDs", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-vault-audit-"));
  const env = { ...process.env, CHAIN_HOME: home };
  const id = "00000000-0000-0000-0000-000000000099";
  try {
    const run = (args) =>
      spawnSync(binary, args, { env, encoding: "utf8", timeout: 5000 });
    assert.equal(run(["audit", "--vault", id]).status, 0);
    const other = run(["audit", "--limit", "100"]);
    assert.equal(other.status, 0);
    assert.equal(JSON.parse(other.stdout).length, 1); // only this query's own start receipt
    assert.equal(
      run(["mcp", "--agent", "a", "--vault", "not-a-uuid"]).status,
      1
    );
    assert.ok(readdirSync(home).includes(`vault-${id}`));
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("iCloud-only policy refuses new local-only environment custody", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-custody-"));
  try {
    const result = spawnSync(
      binary,
      ["env", "run", "--file", ".env", "--", "/usr/bin/true"],
      {
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 5000,
      }
    );
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes("localCustodyUnsupported"));
    assert.equal(result.stdout, "");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("capabilities and JSON errors are machine-readable before native storage access", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-capabilities-"));
  try {
    const env = { ...process.env, CHAIN_HOME: home };
    const run = spawnSync(binary, ["capabilities", "--json"], {
      env,
      encoding: "utf8",
    });
    assert.equal(run.status, 0);
    assert.equal(run.stderr, "");
    const features = JSON.parse(run.stdout);
    assert.equal(features.ownerSession, true);
    assert.deepEqual(features.recordVersions, [1, 2, 3, 4]);
    assert.equal(features.localOnlyCredentials, true);
    assert.equal(features.signedIntegrationVerified, false);
    assert.deepEqual(readdirSync(home), []);
    const invalid = spawnSync(
      binary,
      ["--json-errors", "--access-group", "invalid*", "capabilities"],
      { env, encoding: "utf8" }
    );
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout, "");
    assert.equal(JSON.parse(invalid.stderr).error.code, "invalidInput");
    assert.equal(invalid.stderr.includes("invalid*"), false);
    assert.deepEqual(readdirSync(home), []);
    const pin = spawnSync(
      binary,
      ["generate", "--kind", "pin", "--length", "4", "--reveal"],
      { env, encoding: "utf8" }
    );
    assert.equal(pin.status, 0);
    assert.match(JSON.parse(pin.stdout).value, fourDigits);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("folder and client-revocation input errors are rejected before native authentication", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-owner-input-"));
  const id = "00000000-0000-0000-0000-000000000042";
  try {
    for (const args of [
      ["search", ""],
      ["export", "--json", "--reveal"],
      ["export", "--json", "--reveal", "--output", ""],
      ["export", "--json", "--reveal", "--output", "/unused/synthetic/"],
      ["search", "synthetic", "--category", "unknown"],
      ["search", "bad\nquery"],
      ["folder", "create", "--name", ""],
      [
        "folder",
        "rename",
        id,
        "--name",
        "Valid",
        "--expected-revision",
        "invalid",
      ],
      ["folder", "delete", id, "--expected-revision", id],
      [
        "folder",
        "assign",
        id,
        "--clear",
        "--folder",
        id,
        "--expected-revision",
        id,
      ],
      ["grant", "revoke-agent", "--agent", "a", "--yes"],
      ["grant", "revoke-agent", "--agent", "*"],
      ["grant", "revoke-agent", "--agent", "a", "--include-any-agent"],
      [
        "attachment",
        "export",
        id,
        "--field",
        "document",
        "--output",
        "/unused/synthetic",
      ],
      [
        "attachment",
        "export",
        id,
        "--field",
        "",
        "--output",
        "/unused/synthetic",
        "--reveal",
      ],
      [
        "attachment",
        "export",
        id,
        "--field",
        "document",
        "--output",
        "",
        "--reveal",
      ],
      [
        "attachment",
        "export",
        id,
        "--field",
        "document",
        "--output",
        "/unused/synthetic",
        "--reveal",
        "--unknown",
      ],
    ]) {
      const result = spawnSync(binary, args, {
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 5000,
      });
      assert.equal(result.status, 1);
      assert.equal(result.stdout, "");
      assert.match(result.stderr, inputGuidance);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("QR enrollment rejects ambiguous flags and malformed images without authentication or secret output", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-qr-input-"));
  const path = join(home, "synthetic-private-qr.png");
  writeFileSync(path, "synthetic-invalid-image-never-log", { mode: 0o600 });
  try {
    for (const flags of [
      [],
      ["--stdin", "--qr-file", path],
      ["--qr-file", path],
      ["--qr-file", join(home, "missing.png")],
    ]) {
      const result = spawnSync(
        binary,
        ["totp", "import", "--label", "Synthetic QR", ...flags],
        {
          env: { ...process.env, CHAIN_HOME: home },
          encoding: "utf8",
          timeout: 5000,
        }
      );
      assert.equal(result.status, 1);
      assert.equal(result.stdout, "");
      assert.match(result.stderr, inputGuidance);
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("Chain JSON imports reject malformed or unsupported records before authentication", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-record-import-"));
  const root = {
    format: "chain.records",
    version: 1,
    createdAt: "2026-11-13T00:00:00Z",
    items: [],
  };
  try {
    for (const input of [
      '{"marker":"synthetic-private-input"}',
      JSON.stringify({ ...root, version: 99 }),
      JSON.stringify({ ...root, grants: [] }),
      JSON.stringify({
        ...root,
        items: [{ marker: "synthetic-private-input" }],
      }),
      '{"format":"chain.records","version":1,"version":2}',
    ]) {
      const result = spawnSync(
        binary,
        ["--json-errors", "import", "chain-json", "--stdin", "--apply"],
        {
          input,
          env: { ...process.env, CHAIN_HOME: home },
          encoding: "utf8",
          timeout: 5000,
        }
      );
      assert.equal(result.error, undefined);
      assert.equal(result.status, 1);
      assert.equal(result.stdout, "");
      const { error } = JSON.parse(result.stderr);
      assert.ok(["invalidInput", "unsupported"].includes(error.code));
      assert.equal(error.mayHaveCommitted, false);
      assert.equal(error.restoreProgress, undefined);
      assert.ok(!result.stderr.includes("synthetic-private-input"));
    }
    for (const name of readdirSync(home, { recursive: true }).filter((entry) =>
      entry.endsWith("audit.jsonl")
    )) {
      const events = readFileSync(join(home, name), "utf8")
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line).event);
      assert.ok(
        events.every(
          (event) =>
            !["authentication", "create", "restore"].includes(event.operation)
        )
      );
    }
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});

test("environment previews bound aggregate input and keep apply disabled without disclosing values", () => {
  const home = mkdtempSync(join(tmpdir(), "chain-env-preview-"));
  const project = join(home, "project");
  try {
    mkdirSync(project);
    const original = "HELLO=synthetic-private-preview-marker\n";
    writeFileSync(join(project, ".env"), original);
    const run = (...args) =>
      spawnSync(binary, ["--json-errors", ...args], {
        env: { ...process.env, CHAIN_HOME: home },
        encoding: "utf8",
        timeout: 10_000,
      });
    const preview = run("init", project);
    assert.equal(preview.error, undefined);
    assert.equal(preview.status, 0, preview.stderr);
    assert.equal(JSON.parse(preview.stdout)[0].status, "plaintext");
    assert.ok(!preview.stdout.includes("synthetic-private-preview-marker"));
    const disabled = run("init", project, "--apply");
    assert.equal(disabled.status, 1);
    assert.equal(
      JSON.parse(disabled.stderr).error.code,
      "localCustodyUnsupported"
    );
    assert.equal(disabled.stdout, "");
    assert.deepEqual(readdirSync(project), [".env"]);
    for (let index = 0; index < 17; index += 1) {
      writeFileSync(
        join(project, `.env.synthetic-${index}`),
        Buffer.alloc(1_048_576, 120)
      );
    }
    const bounded = run("init", project, "--recursive");
    assert.equal(bounded.error, undefined);
    assert.equal(bounded.status, 1);
    assert.equal(JSON.parse(bounded.stderr).error.code, "invalidInput");
    assert.equal(bounded.stdout, "");
    assert.ok(!bounded.stderr.includes("synthetic-private-preview-marker"));
    assert.equal(readFileSync(join(project, ".env"), "utf8"), original);
    assert.equal(readdirSync(project).length, 18);
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
});
