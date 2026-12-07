import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

// The helper verifies the disposable CI Keychain. It uses the same MCP server/transport
// as production; signed iCloud Keychain access needs a separately provisioned host.
assert.equal(process.env.GITHUB_ACTIONS, 'true');
const home = mkdtempSync(join(tmpdir(), 'chain-host-proof-'));
const env = { ...process.env, CHAIN_HOME: home };
const fixture = (...args) => {
  const result = spawnSync(process.env.CHAIN_FIXTURE_BINARY, args, { env, encoding: 'utf8', timeout: 10000 });
  assert.equal(result.status, 0, 'fixture failed');
  return JSON.parse(result.stdout);
};
const clients = new Set();
async function connect(agent = 'proof-agent') {
  const client = new Client({ name: 'chain-independent-proof', version: '1' }, { capabilities: {} });
  const transport = new StdioClientTransport({ command: process.env.CHAIN_FIXTURE_BINARY, args: ['mcp', agent], env, stderr: 'pipe' });
  clients.add(client);
  await client.connect(transport);
  return client;
}
const call = (client, id, field) => client.callTool({ name: 'chain_read', arguments: { id, field } });
function denied(result) { assert.equal(result.isError, true); assert.equal(result.content[0].text, 'denied'); }
try {
  const { id } = fixture('seed');
  let client = await connect();
  assert.deepEqual((await client.listTools()).tools.map(x => x.name), ['chain_list', 'chain_read', 'chain_audit']);
  denied(await call(client, id, 'username'));
  const grant = fixture('grant', id, '60');
  assert.equal(JSON.parse((await call(client, id, 'username')).content[0].text).value, 'synthetic-github-user');
  denied(await call(client, id, 'password'));
  const other = await connect('another-agent');
  denied(await call(other, id, 'username'));
  await client.close(); clients.delete(client);
  client = await connect();
  assert.equal(JSON.parse((await call(client, id, 'username')).content[0].text).value, 'synthetic-github-user');
  fixture('revoke', grant.id);
  denied(await call(client, id, 'username'));
  fixture('grant', id, '2');
  await new Promise(resolve => setTimeout(resolve, 2200));
  denied(await call(client, id, 'username'));
  const audit = JSON.parse((await client.callTool({ name: 'chain_audit', arguments: {} })).content[0].text);
  assert.ok(audit.every(x => x.actor === 'agent:proof-agent'));
  assert.ok(audit.some(x => x.operation === 'read' && x.outcome === 'denied'));
  assert.ok(audit.some(x => x.operation === 'read' && x.outcome === 'succeeded'));
  const raw = readFileSync(join(home, 'audit.jsonl'), 'utf8');
  for (const forbidden of ['synthetic-github-user', 'synthetic-not-a-password', 'https://github.com']) assert.ok(!raw.includes(forbidden));
  const events = raw.trim().split('\n').map(row => JSON.parse(row).event);
  for (const event of events.filter(x => x.outcome !== 'started')) {
    assert.ok(events.some(start => start.requestID === event.requestID && start.outcome === 'started'));
  }
  console.log('Independent MCP SDK + legacy native fixture (not iCloud sync): deny, field scope, cross-agent, restart, live revoke, expiry and redacted audit passed.');
} finally {
  await Promise.allSettled([...clients].map(client => client.close()));
  rmSync(home, { recursive: true, force: true });
}
