import test from 'node:test';
import assert from 'node:assert/strict';
import { resolve, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const root = fileURLToPath(new URL('../../', import.meta.url));
const binary = resolve(process.env.CHAIN_MCP_FIXTURE_BINARY ?? `${root}/.build/debug/ChainMCPFixture`);
assert.equal(basename(binary), 'ChainMCPFixture', 'Use only the synthetic memory fixture');
const id = '00000000-0000-0000-0000-000000000042';
const read = { name: 'chain_read', arguments: { id, field: 'value' } };
function value(result) { return JSON.parse(result.content[0].text); }
async function until(predicate) {
  const deadline = Date.now() + 3000;
  while (!predicate()) { assert.ok(Date.now() < deadline, 'Synthetic fixture event deadline'); await delay(5); }
}
async function connect(t, mode = 'automatic', negotiation = 'legacy') {
  const client = new Client({ name: 'chain-synthetic-typescript', version: '1.0.0' }, {
    versionNegotiation: { mode: negotiation, probe: { timeoutMs: 1000 } },
  });
  const transport = new StdioClientTransport({ command: binary, args: [mode], env: { PATH: '/usr/bin:/bin' }, stderr: 'pipe' });
  let stderr = '';
  transport.stderr.on('data', bytes => { stderr += bytes; });
  t.after(async () => { await client.close(); });
  await client.connect(transport);
  return { client, transport, stderr: () => stderr };
}

for (const negotiation of ['legacy', 'auto']) {
  test(`TypeScript ${negotiation}: negotiate, validate schemas, read exact grants and reconnect`, { timeout: 15000 }, async t => {
    for (let restart = 0; restart < 2; restart += 1) {
      const { client, transport } = await connect(t, 'automatic', negotiation);
      assert.equal(client.getNegotiatedProtocolVersion(), '2025-11-25');
      assert.equal(client.getProtocolEra(), 'legacy');
      const { tools } = await client.listTools();
      assert.deepEqual(tools.map(tool => tool.name), ['chain_list', 'chain_read', 'chain_audit']);
      for (const tool of tools) {
        assert.equal(tool.inputSchema.type, 'object'); assert.equal(tool.inputSchema.additionalProperties, false);
        assert.deepEqual(tool.annotations, { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false });
      }
      const listed = await client.callTool({ name: 'chain_list', arguments: { search: 'fixture', category: 'api-key' } });
      assert.equal(value(listed).length, 1); assert.equal(value(listed)[0].id.toLowerCase(), id);
      const page = value(await client.callTool({ name: 'chain_list', arguments: { limit: 1, search: 'fixture', includeFields: true } }));
      assert.equal(page.items[0].id.toLowerCase(), id); assert.equal(page.nextCursor, null);
      assert.deepEqual(page.items[0].fieldScopes, [{ name: 'value', valueType: 'string', approval: 'automatic', expiresAt: null }]);
      const end = value(await client.callTool({ name: 'chain_list', arguments: { limit: 1, cursor: id } }));
      assert.deepEqual(end, { items: [], nextCursor: null });
      assert.equal(value(await client.callTool({ name: 'chain_read', arguments: { id: page.items[0].id, field: page.items[0].fieldScopes[0].name } })).value, 'synthetic-mcp-secret');
      const denied = await client.callTool({ name: 'chain_read', arguments: { id, field: 'username' } });
      assert.equal(denied.isError, true); assert.equal(denied.content[0].text, 'denied');
      assert.equal(denied.structuredContent.error.retry, 'ownerReview');
      const audit = value(await client.callTool({ name: 'chain_audit', arguments: {} }));
      assert.ok(audit.some(row => row.operation === 'read' && row.outcome === 'succeeded'));
      assert.equal(JSON.stringify(audit).includes('synthetic-mcp-secret'), false);
      assert.deepEqual(await client.ping(), {});
      await client.close(); assert.equal(transport.pid, null);
    }
  });
}

test('TypeScript: unsupported modern pin fails without falling back', { timeout: 5000 }, async t => {
  await assert.rejects(connect(t, 'automatic', { pin: '2026-07-28' }), error => error.code === 'ERA_NEGOTIATION_FAILED');
});

test('TypeScript: default denial, incompatible policy and revocation return no secret', { timeout: 10000 }, async t => {
  for (const mode of ['deny', 'unknown-policy', 'revoking']) {
    const { client } = await connect(t, mode);
    const result = await client.callTool(read);
    assert.equal(result.isError, true); assert.equal(JSON.stringify(result).includes('synthetic-mcp-secret'), false);
    assert.deepEqual(await client.ping(), {}); await client.close();
  }
});

test('TypeScript: approval cancellation produces no late read result and leaves the session usable', { timeout: 8000 }, async t => {
  const { client, stderr } = await connect(t, 'approval');
  const abort = new AbortController();
  const pending = client.callTool(read, { signal: abort.signal }).then(result => ({ result }), error => ({ error }));
  await until(() => stderr().includes('fixture-approval-started')); abort.abort();
  assert.ok((await pending).error);
  await delay(500); assert.deepEqual(await client.ping(), {});
  const audit = value(await client.callTool({ name: 'chain_audit', arguments: {} }));
  assert.equal(audit.some(row => row.operation === 'read' && row.outcome === 'succeeded'), false);
});

test('TypeScript: disconnect during approval rejects the pending request', { timeout: 8000 }, async t => {
  const { client, transport, stderr } = await connect(t, 'approval');
  const pending = client.callTool(read).then(result => ({ result }), error => ({ error }));
  await until(() => stderr().includes('fixture-approval-started')); await client.close();
  assert.ok((await pending).error); assert.equal(transport.pid, null);
});

test('TypeScript: a changed pending record closes the response instead of returning secret bytes', { timeout: 8000 }, async t => {
  const { client, stderr } = await connect(t, 'changed-response');
  await assert.rejects(client.callTool(read));
  await until(() => stderr().includes('fixture: conflict'));
});
