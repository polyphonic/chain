import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import test from "node:test";

const binary =
  process.env.CHAIN_MCP_FIXTURE_BINARY ?? ".build/debug/ChainMCPFixture";
const subject = { message: "synthetic subject" };
const privateText =
  /synthetic-private-message|synthetic subject|synthetic-mcp-secret|wait for approval|synthetic-reason-never-log/u;
const options = { timeout: 8000 };

function connection(t, mode = "git-only") {
  const child = spawn(binary, [mode]);
  t.after(() => child.kill());
  const replies = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  const diagnostics = createInterface({ input: child.stderr })[
    Symbol.asyncIterator
  ]();
  let output = "";
  function capture(bytes) {
    output += bytes;
  }
  child.stdout.on("data", capture);
  child.stderr.on("data", capture);
  t.after(() => assert.doesNotMatch(output, privateText));
  function send(method, params, id) {
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method, params, id })}\n`
    );
  }
  async function request(id, method, params) {
    send(method, params, id);
    const reply = JSON.parse((await replies.next()).value);
    assert.equal(reply.id, id);
    return reply;
  }
  return {
    async start(capabilities = {}) {
      const reply = await request(1, "initialize", {
        protocolVersion: "2025-11-25",
        capabilities,
        clientInfo: { name: "git-test", version: "1" },
      });
      if (reply.result) {
        send("notifications/initialized");
      }
      return reply;
    },
    commit: (id, args) =>
      request(id, "tools/call", { name: "chain_git_commit", arguments: args }),
    diagnostics,
    request,
    send,
  };
}

test(
  "Git connections accept only a subject and cannot read fields",
  options,
  async (t) => {
    const git = connection(t);
    assert.ok((await git.start()).result);
    const list = await git.request(2, "tools/list");
    assert.deepEqual(
      list.result.tools.map((tool) => tool.name),
      ["chain_git_commit"]
    );
    const read = await git.request(3, "tools/call", {
      name: "chain_read",
      arguments: {},
    });
    assert.equal(read.error.code, -32_602);
    const invalid = [
      {},
      { ...subject, key: "other" },
      { ...subject, repo: "/other" },
      { ...subject, args: ["--amend"] },
      { ...subject, payload: "unsigned" },
      { ...subject, program: "/other" },
      { message: "x\ny" },
      { message: "x".repeat(121) },
      { message: "é".repeat(61) },
    ];
    const replies = await Promise.all(
      invalid.map((args, i) => git.commit(4 + i, args))
    );
    for (const reply of replies) {
      assert.equal(reply.result.structuredContent.error.code, "invalidInput");
      assert.ok(
        reply.result.structuredContent.error.message.includes("120 UTF-8 bytes")
      );
    }
    const denied = await git.commit(20, {
      message: "synthetic-private-message",
    });
    assert.equal(denied.result.structuredContent.error.code, "denied");
    const success = await git.commit(21, subject);
    assert.deepEqual(JSON.parse(success.result.content[0].text), {
      commit: "a".repeat(40),
    });
    const stale = await Promise.all(
      [22, 23, 24].map((id) => git.commit(id, { message: "stale" }))
    );
    for (const reply of stale) {
      assert.equal(reply.result.structuredContent.error.retry, "ownerReview");
      assert.ok(
        reply.result.structuredContent.error.message.includes("git log -1")
      );
    }
    const limited = await git.commit(25, subject);
    assert.equal(limited.result.structuredContent.error.code, "rateLimited");
  }
);

test(
  "read and Git profiles cannot negotiate each other",
  options,
  async (t) => {
    const scoped = { experimental: { "chain/scoped-read": { version: "1" } } };
    const git = connection(t);
    assert.equal((await git.start(scoped)).error.code, -32_602);
    await Promise.all(
      [{}, scoped].map(async (profile) => {
        const client = connection(t, "automatic");
        assert.ok((await client.start(profile)).result);
        assert.equal((await client.commit(2, subject)).error.code, -32_602);
      })
    );
  }
);

test(
  "cancelling a Git approval interrupts the signer and leaves stdio usable",
  options,
  async (t) => {
    const git = connection(t);
    assert.ok((await git.start()).result);
    git.send(
      "tools/call",
      { name: "chain_git_commit", arguments: { message: "wait for approval" } },
      2
    );
    assert.equal(
      (await git.diagnostics.next()).value,
      "fixture-approval-started"
    );
    git.send("notifications/cancelled", {
      requestId: 2,
      reason: "synthetic-reason-never-log",
    });
    assert.equal(
      (await git.diagnostics.next()).value,
      "fixture-approval-cancelled"
    );
    assert.deepEqual((await git.request(3, "ping")).result, {});
  }
);
