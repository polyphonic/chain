import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';

const binary = process.env.CHAIN_MCP_FIXTURE_BINARY ?? '.build/debug/ChainMCPFixture';
const item = '00000000-0000-0000-0000-000000000042';
const init = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'raw-transport-proof', version: '1' } } };
const ready = { jsonrpc: '2.0', method: 'notifications/initialized' };
const ping = id => ({ jsonrpc: '2.0', id, method: 'ping' });
const read = id => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name: 'chain_read', arguments: { id: item, field: 'value' } } });
const cancel = requestId => ({ jsonrpc: '2.0', method: 'notifications/cancelled', params: { requestId, reason: 'synthetic-reason-never-log' } });
const encode = row => JSON.stringify(row) + '\n';
test('an authorized transport returns only a redacted error when audit storage is unavailable', async () => {
  const c = client('unavailable-audit');
  try {
    await c.start();
    c.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'chain_audit', arguments: {} } });
    const { result } = await c.response(2);
    assert.equal(result.isError, true);
    assert.deepEqual(result.content, [{ type: 'text', text: 'auditFailure' }]);
    assert.equal(result.structuredContent.error.code, 'auditFailure');
    assert.equal(result.structuredContent.error.retry, 'ownerReview');
    c.send(ping(3));
    assert.deepEqual((await c.response(3)).result, {});
  } finally {
    c.child.stdin.end();
    await c.exited;
  }
});
function client(mode = 'automatic') {
  const child = spawn(binary, [mode], { stdio: ['pipe', 'pipe', 'pipe'] });
  const exited = once(child, 'exit');
  const rows = [];
  let output = '', buffer = '', stderr = '';
  child.stdin.on('error', () => {});
  child.stderr.on('data', data => stderr += data);
  child.stdout.on('data', data => {
    output += data; buffer += data;
    while (buffer.includes('\n')) {
      const end = buffer.indexOf('\n'); rows.push(JSON.parse(buffer.slice(0, end))); buffer = buffer.slice(end + 1);
    }
  });
  async function until(predicate) {
    const end = Date.now() + 8000;
    while (!predicate()) { if (Date.now() >= end) throw new Error('Synthetic MCP response deadline'); await delay(5); }
  }
  return { child, exited, rows, until, output: () => output, stderr: () => stderr,
    send: row => child.stdin.write(encode(row)),
    async response(id) { await until(() => rows.some(row => row.id === id)); return rows.find(row => row.id === id); },
    async start() { this.send(init); await this.response(1); this.send(ready); },
    stop() { child.kill(); child.stdout.resume(); },
  };
}

test('oversized unsupported protocol versions negotiate without expensive comparison', { timeout: 5000 }, async t => {
  const c = client('deny'); t.after(() => c.stop());
  const version = '2025-11-25' + '\u0315'.repeat(100000) + '\u0300'.repeat(100000);
  c.send({ ...init, params: { ...init.params, protocolVersion: version } });
  assert.equal((await c.response(1)).result.protocolVersion, '2025-11-25');
  c.send(ready); c.send(ping(7)); assert.deepEqual((await c.response(7)).result, {});
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('cancellation stops audit enumeration before scanning the remaining unrelated history', { timeout: 8000 }, async t => {
  const c = client('slow-audit'); t.after(() => c.stop()); await c.start();
  c.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'chain_audit' } });
  await c.until(() => c.stderr().includes('fixture-audit-started'));
  c.send(cancel(2)); c.send(ping(3));
  assert.deepEqual((await c.response(3)).result, {});
  await c.until(() => /fixture-audit-visited:\d+/.test(c.stderr()));
  const visited = Number(c.stderr().match(/fixture-audit-visited:(\d+)/)[1]);
  assert.ok(visited >= 1 && visited < 100, `Cancelled scan visited ${visited} rows`);
  assert.equal(c.rows.some(row => row.id === 2), false);
  assert.equal(c.stderr().includes('synthetic-reason-never-log'), false);
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('cancellation during storage or owner approval drops the result and preserves the connection', { timeout: 15000 }, async t => {
  for (const mode of ['slow', 'approval']) {
    const c = client(mode); t.after(() => c.stop()); await c.start(); c.send(read(2));
    await c.until(() => c.stderr().includes(mode === 'slow' ? 'fixture-read-started' : 'fixture-approval-started'));
    c.send(cancel(2)); c.send(ping(3));
    assert.deepEqual((await c.response(3)).result, {});
    assert.equal(c.rows.some(row => row.id === 2), false);
    assert.equal(c.output().includes('synthetic-mcp-secret'), false);
    assert.equal(c.stderr().includes('synthetic-reason-never-log'), false);
    c.send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'chain_audit' } });
    const audit = JSON.parse((await c.response(4)).result.content[0].text);
    assert.equal(audit.some(row => row.operation === 'read' && row.outcome === 'succeeded'), false);
    c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
  }
});

test('cancellation IDs preserve string/number identity; unknown cancellations are harmless', { timeout: 8000 }, async t => {
  const c = client('approval'); t.after(() => c.stop()); await c.start(); c.send(read(2));
  await c.until(() => c.stderr().includes('fixture-approval-started'));
  c.send(cancel('2')); c.send(cancel(999));
  assert.equal(JSON.parse((await c.response(2)).result.content[0].text).value, 'synthetic-mcp-secret');
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('malformed JSON in unused cancellation fields cannot cancel active work', { timeout: 10000 }, async t => {
  for (const value of ['"\\ud800"', '1e999', '-1e309']) {
    const c = client('slow'); t.after(() => c.stop()); await c.start(); c.send(read(2));
    await c.until(() => c.stderr().includes('fixture-read-started'));
    c.child.stdin.write(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2,"unused":${value}}}\n`);
    assert.equal(JSON.parse((await c.response(2)).result.content[0].text).value, 'synthetic-mcp-secret');
    assert.deepEqual((await c.response(null)).error, { code: -32700, message: 'Parse error' });
    c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
  }
});

test('Unicode string IDs retain exact identity for queued requests and cancellation', { timeout: 8000 }, async t => {
  const composed = 'request-é', decomposed = 'request-e\u0301';
  const c = client('approval'); t.after(() => c.stop()); await c.start();
  c.send(read(composed));
  await c.until(() => c.stderr().includes('fixture-approval-started'));
  c.send(read(decomposed)); c.send(cancel(decomposed)); c.send(ping(3));
  assert.deepEqual((await c.response(3)).result, {});
  const response = c.rows.find(row => row.id === composed);
  assert.ok(response, 'Cancelling a different code-point sequence must preserve the active request');
  assert.equal(JSON.parse(response.result.content[0].text).value, 'synthetic-mcp-secret');
  assert.equal(c.rows.some(row => row.id === decomposed), false);
  assert.equal(c.stderr().split('fixture-approval-started').length - 1, 1);
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('escaped and literal JSON spellings of the same ID cancel the same request', { timeout: 8000 }, async t => {
  const c = client('approval'); t.after(() => c.stop()); await c.start(); c.send(read('request-é'));
  await c.until(() => c.stderr().includes('fixture-approval-started'));
  c.child.stdin.write('{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"request-\\u00e9"}}\n');
  c.send(ping(3)); assert.deepEqual((await c.response(3)).result, {});
  assert.equal(c.rows.some(row => row.id === 'request-é'), false);
  assert.equal(c.output().includes('synthetic-mcp-secret'), false);
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('queued tool cancellation performs no work; initialize cannot be cancelled', () => {
  const frames = [init, cancel(1), ready, read(2), cancel(2), ping(3)];
  const run = spawnSync(binary, ['automatic'], { input: frames.map(encode).join(''), encoding: 'utf8', timeout: 5000 });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(run.stdout.trim().split('\n').map(JSON.parse).map(row => row.id), [1, 3]);
  assert.equal(run.stderr, '');
});

test('oversized newline frames, duplicate active IDs and flooded queues fail promptly', () => {
  for (const input of ['x'.repeat(1048577) + '\n', encode(ping(2)).repeat(2), Array.from({ length: 33 }, (_, id) => encode(ping(id))).join('')]) {
    const run = spawnSync(binary, [], { input, encoding: 'utf8', timeout: 5000 });
    assert.equal(run.status, 1); assert.equal(run.stdout, '');
    assert.equal(run.stderr, 'fixture: invalidInput\n');
  }
});

test('slow output reader is disconnected within the fixed flush deadline', { timeout: 10000 }, async t => {
  const c = client('large'); t.after(() => c.stop()); await c.start();
  c.child.stdout.pause();
  const started = Date.now();
  c.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'chain_list' } });
  const [status] = await c.exited;
  assert.equal(status, 1); assert.match(c.stderr(), /processFailed/);
  assert.ok(Date.now() - started < 8000);
});

test('oversized metadata result is a bounded tool error and does not poison the next request', { timeout: 8000 }, async t => {
  const c = client('oversized'); t.after(() => c.stop()); await c.start();
  c.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'chain_list' } });
  assert.equal((await c.response(2)).result.isError, true);
  assert.ok(c.output().length < 2000); c.send(ping(3));
  assert.deepEqual((await c.response(3)).result, {});
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('bounded pages discover more than one thousand granted records without legacy truncation', { timeout: 10000 }, async t => {
  const c = client('oversized'); t.after(() => c.stop()); await c.start();
  c.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'chain_list' } });
  assert.equal((await c.response(2)).result.isError, true);
  const ids = []; let cursor, requestID = 3;
  do {
    const args = { limit: 100, includeFields: true, ...(cursor ? { cursor } : {}) };
    c.send({ jsonrpc: '2.0', id: requestID, method: 'tools/call', params: { name: 'chain_list', arguments: args } });
    const result = (await c.response(requestID++)).result; assert.equal(result.isError, undefined);
    const page = JSON.parse(result.content[0].text);
    assert.ok(page.items.length >= 1 && page.items.length <= 100);
    for (const item of page.items) assert.deepEqual(item.fieldScopes, [{ name: 'value', valueType: 'string', approval: 'automatic', expiresAt: null }]);
    ids.push(...page.items.map(item => item.id.toLowerCase())); cursor = page.nextCursor;
    assert.ok(requestID <= 14);
  } while (cursor !== null);
  assert.equal(ids.length, 1001); assert.equal(new Set(ids).size, 1001);
  assert.deepEqual(ids, [...ids].sort());
  assert.equal(c.output().includes('synthetic-mcp-secret'), false);
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('fragmented UTF-8 frames and a closed output pipe do not hang', { timeout: 8000 }, async t => {
  const c = client(); t.after(() => c.stop());
  const bytes = Buffer.from(encode(ping('request-α')));
  for (const byte of bytes) { c.child.stdin.write(Buffer.from([byte])); await delay(1); }
  assert.deepEqual((await c.response('request-α')).result, {});
  c.child.stdout.destroy(); c.send(ping(2));
  assert.equal((await c.exited)[0], 1);
  assert.match(c.stderr(), /processFailed/);
});

test('permission expiry while output is buffered stops further response writes', { timeout: 8000 }, async t => {
  const c = client('expiring'); t.after(() => c.stop()); await c.start();
  c.child.stdout.pause();
  c.send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'chain_list' } });
  assert.equal((await c.exited)[0], 1);
  assert.match(c.stderr(), /denied/);
});

test('a record changed after access checks is rejected before any secret response bytes', { timeout: 8000 }, async t => {
  const c = client('changed-response'); t.after(() => c.stop()); await c.start(); c.send(read(2));
  await c.until(() => c.rows.some(row => row.id === 2) || c.stderr().includes('fixture: conflict'));
  assert.equal(c.rows.some(row => row.id === 2), false);
  assert.equal(c.output().includes('synthetic-mcp-secret'), false);
  assert.equal(c.output().includes('synthetic-new-value'), false);
  assert.equal((await c.exited)[0], 1);
  assert.equal(c.stderr(), 'fixture: conflict\n');
});

test('disconnect during approval cancels it and discards queued credential work', { timeout: 8000 }, async t => {
  const c = client('approval'); t.after(() => c.stop()); await c.start(); c.send(read(2));
  await c.until(() => c.stderr().includes('fixture-approval-started'));
  c.send(read(3)); c.child.stdin.end();
  assert.equal((await c.exited)[0], 0);
  assert.equal(c.stderr().split('fixture-approval-started').length - 1, 1);
  assert.equal(c.output().includes('synthetic-mcp-secret'), false);
  assert.equal(c.rows.some(row => row.id === 2 || row.id === 3), false);
});

test('notification floods cannot bypass the frame-processing budget', () => {
  const run = spawnSync(binary, [], { input: encode(cancel(999)).repeat(500), encoding: 'utf8', timeout: 5000 });
  assert.equal(run.status, 1); assert.equal(run.stdout, '');
  assert.equal(run.stderr, 'fixture: invalidInput\n');
});

test('a changed credential requires a new on-use approval before disclosure', { timeout: 8000 }, async t => {
  const c = client('approval-change'); t.after(() => c.stop()); await c.start(); c.send(read(2));
  const denied = (await c.response(2)).result;
  assert.equal(denied.isError, true); assert.equal(denied.content[0].text, 'conflict');
  assert.equal(c.output().includes('synthetic-new-value'), false);
  assert.equal(c.output().includes('synthetic-mcp-secret'), false);
  c.send(read(3));
  assert.equal(JSON.parse((await c.response(3)).result.content[0].text).value, 'synthetic-new-value');
  assert.equal(c.stderr().split('fixture-approval-started').length - 1, 2);
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0);
});

test('stored unknown policy constraints fail closed without disclosing metadata or secrets', { timeout: 8000 }, async t => {
  const c = client('unknown-policy'); t.after(() => c.stop()); await c.start();
  c.send(read(2));
  assert.equal((await c.response(2)).result.isError, true);
  c.send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'chain_list', arguments: {} } });
  assert.equal((await c.response(3)).result.isError, true);
  assert.equal(c.output().includes('synthetic-mcp-secret'), false);
  assert.equal(c.output().includes('Synthetic fixture'), false);
  assert.equal(c.output().includes('requiresOwnerApproval'), false);
  c.send(ping(4)); assert.deepEqual((await c.response(4)).result, {});
  c.child.stdin.end(); assert.equal((await c.exited)[0], 0); assert.equal(c.stderr(), '');
});
