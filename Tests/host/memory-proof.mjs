import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

// Independent SDK against the exact production transport, using synthetic memory
// only. This supplements rather than bypasses proof.mjs's disposable native gate.
const command = resolve(
  process.env.CHAIN_MCP_FIXTURE_BINARY ?? ".build/debug/ChainMCPFixture"
);
const secretPattern = /synthetic-mcp-secret|synthetic-user/u;
async function checkMode(mode, env) {
  const client = new Client(
    { name: "chain-synthetic-sdk-proof", version: "1" },
    { capabilities: {} }
  );
  const transport = new StdioClientTransport({
    command,
    args: [mode],
    env,
    stderr: "pipe",
  });
  try {
    await client.connect(transport);
    const { tools } = await client.listTools();
    assert.deepEqual(
      tools.map((tool) => tool.name),
      ["chain_list", "chain_read", "chain_audit"]
    );
    for (const tool of tools) {
      assert.deepEqual(tool.annotations, {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      });
    }
    const result = await client.callTool({
      name: "chain_read",
      arguments: { id: "00000000-0000-0000-0000-000000000042", field: "value" },
    });
    const allowed = mode === "automatic" || mode === "monitor";
    if (allowed) {
      assert.equal(
        JSON.parse(result.content[0].text).value,
        "synthetic-mcp-secret"
      );
    } else {
      assert.equal(result.isError, true);
      assert.equal(result.content[0].text, "denied");
    }
    const forbidden = await client.callTool({
      name: "chain_read",
      arguments: {
        id: "00000000-0000-0000-0000-000000000042",
        field: "username",
      },
    });
    assert.equal(forbidden.isError, true);
    const audit = await client.callTool({ name: "chain_audit", arguments: {} });
    const rows = JSON.parse(audit.content[0].text);
    assert.ok(
      rows.length > 0 && rows.every((row) => row.actor === "agent:proof-agent")
    );
    assert.doesNotMatch(JSON.stringify(rows), secretPattern);
    const reads = rows.filter((row) => row.operation === "read");
    for (const completed of reads.filter((row) => row.outcome !== "started")) {
      assert.ok(
        reads.some(
          (row) =>
            row.requestID === completed.requestID && row.outcome === "started"
        )
      );
    }
    assert.equal(
      reads.filter((row) => row.outcome === "succeeded").length,
      allowed ? 1 : 0
    );
    assert.ok(reads.some((row) => row.outcome === "denied"));
    const unavailable = [
      "grant.add",
      "grant.revokeAgent",
      "record.search",
      "security.check",
      "folder.replace",
      "session.unlock",
    ];
    await Promise.all(
      unavailable.map((name) =>
        assert.rejects(client.callTool({ name, arguments: {} }))
      )
    );
    return reads;
  } finally {
    await client.close();
  }
}
await Promise.all(
  ["deny", "automatic", "revoking"].map((mode) => checkMode(mode))
);
if (process.env.CHAIN_MONITOR_PROOF === "1") {
  const cli = resolve("dist/chain");
  const signature = spawnSync("/usr/bin/codesign", ["-dv", cli], {
    encoding: "utf8",
  });
  assert.ok(
    signature.status === 0 && signature.stderr.includes("Signature=adhoc")
  );
  const home = mkdtempSync(resolve(tmpdir(), "chain-monitor-proof-"));
  const vault = randomUUID();
  try {
    const reads = await checkMode("monitor", {
      CHAIN_HOME: home,
      CHAIN_FIXTURE_VAULT: vault,
    });
    const monitor = (agent) =>
      JSON.parse(
        execFileSync(
          cli,
          ["agent", "monitor", "--vault", vault, "--agent", agent],
          { encoding: "utf8", env: { ...process.env, CHAIN_HOME: home } }
        )
      );
    const events = monitor("proof-agent");
    assert.doesNotMatch(JSON.stringify(events), secretPattern);
    assert.deepEqual(
      events.filter((event) => event.operation === "read"),
      reads
    );
    assert.deepEqual(monitor("another-agent"), []);
    console.log(
      "The CLI returned the same read receipts as MCP and excluded other agents."
    );
  } finally {
    rmSync(home, { recursive: true });
  }
}
console.log(
  "Independent MCP SDK: discovery, default denial, exact scope, revocation, correlated receipts and forbidden tools passed."
);
