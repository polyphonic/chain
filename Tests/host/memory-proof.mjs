import assert from 'node:assert/strict';
import { resolve } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// Independent SDK against the exact production transport, using synthetic memory
// only. This supplements rather than bypasses proof.mjs's disposable native gate.
const command = resolve(process.env.CHAIN_MCP_FIXTURE_BINARY ?? '.build/debug/ChainMCPFixture');
for (const mode of ['deny', 'automatic']) {
  const client = new Client({ name: 'chain-synthetic-sdk-proof', version: '1' }, { capabilities: {} });
  const transport = new StdioClientTransport({ command, args: [mode], stderr: 'pipe' });
  try {
    await client.connect(transport);
    const tools = (await client.listTools()).tools;
    assert.deepEqual(tools.map(tool => tool.name), ['chain_list', 'chain_read', 'chain_audit']);
    for (const tool of tools) {
      assert.deepEqual(tool.annotations, { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false });
    }
    const result = await client.callTool({ name: 'chain_read', arguments: { id: '00000000-0000-0000-0000-000000000042', field: 'value' } });
    if (mode === 'deny') { assert.equal(result.isError, true); assert.equal(result.content[0].text, 'denied'); }
    else { assert.equal(JSON.parse(result.content[0].text).value, 'synthetic-mcp-secret'); }
    const forbidden = await client.callTool({ name: 'chain_read', arguments: { id: '00000000-0000-0000-0000-000000000042', field: 'username' } });
    assert.equal(forbidden.isError, true);
    for (const name of ['grant.add', 'grant.revokeAgent', 'record.search', 'security.check', 'folder.replace', 'session.unlock']) {
      await assert.rejects(client.callTool({ name, arguments: {} }));
    }
  } finally { await client.close(); }
}
console.log('Independent MCP SDK: synthetic initialization, discovery, default denial, exact field scope and forbidden-tool rejection passed.');
