import assert from "node:assert/strict";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

// Independent SDK against the exact production transport, using synthetic memory
// only. This supplements rather than bypasses proof.mjs's disposable native gate.
const command = resolve(
  process.env.CHAIN_MCP_FIXTURE_BINARY ?? ".build/debug/ChainMCPFixture"
);
const secretPattern = /synthetic-mcp-secret|synthetic-user/u;
async function checkMode(mode) {
  const client = new Client(
    { name: "chain-synthetic-sdk-proof", version: "1" },
    { capabilities: {} }
  );
  const transport = new StdioClientTransport({
    command,
    args: [mode],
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
    if (mode === "automatic") {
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
      mode === "automatic" ? 1 : 0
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
  } finally {
    await client.close();
  }
}
await Promise.all(["deny", "automatic", "revoking"].map(checkMode));
console.log(
  "Independent MCP SDK: discovery, default denial, exact scope, revocation, correlated receipts and forbidden tools passed."
);
