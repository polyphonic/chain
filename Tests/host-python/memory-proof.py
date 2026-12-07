#!/usr/bin/env python3
"""Independent SDK, production stdio transport, synthetic memory only."""
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import tempfile
import unittest

from mcp import Client, MCPError, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('CHAIN_MCP_FIXTURE_BINARY', ROOT / '.build/debug/ChainMCPFixture')).resolve()
ITEM = '00000000-0000-0000-0000-000000000042'


@asynccontextmanager
async def connect(fixture, negotiation='auto', errlog=None):
    # Bound the whole test connection as well as individual SDK requests.
    async with asyncio.timeout(15):
        server = StdioServerParameters(command=str(BINARY), args=[fixture])
        transport = server if errlog is None else stdio_client(server, errlog=errlog)
        async with Client(transport,
                          mode=negotiation, read_timeout_seconds=5) as client:
            yield client


def value(result):
    assert not result.is_error
    assert len(result.content) == 1 and result.content[0].type == 'text'
    return json.loads(result.content[0].text)


class PythonSDKProof(unittest.IsolatedAsyncioTestCase):
    def denied(self, result, reason='denied'):
        self.assertTrue(result.is_error)
        self.assertEqual(len(result.content), 1)
        self.assertEqual(result.content[0].text, reason)

    async def read(self, client, field='value'):
        return await client.call_tool('chain_read', {'id': ITEM, 'field': field})

    async def test_discovery_default_denial_exact_scope_and_restart(self):
        # Auto first probes modern discovery, then falls back to initialize.
        # A fresh deny process after automatic access must not inherit policy.
        for negotiation in ['auto', 'legacy']:
            for fixture in ['deny', 'automatic', 'deny']:
                with self.subTest(negotiation=negotiation, fixture=fixture):
                    async with connect(fixture, negotiation) as client:
                        self.assertEqual(client.protocol_version, '2025-11-25')
                        self.assertEqual(client.server_info.name, 'chain')
                        tools = (await client.list_tools()).tools
                        self.assertEqual([tool.name for tool in tools], ['chain_list', 'chain_read', 'chain_audit'])
                        for tool in tools:
                            self.assertFalse(tool.input_schema['additionalProperties'])
                            self.assertIsNotNone(tool.annotations)
                            self.assertFalse(tool.annotations.read_only_hint)
                            self.assertFalse(tool.annotations.destructive_hint)
                            self.assertFalse(tool.annotations.idempotent_hint)
                            self.assertFalse(tool.annotations.open_world_hint)
                        listed = value(await client.call_tool('chain_list', {}))
                        if fixture == 'deny':
                            self.assertEqual(listed, [])
                            self.denied(await self.read(client))
                        else:
                            self.assertEqual([item['id'].lower() for item in listed], [ITEM])
                            self.assertNotIn('synthetic-mcp-secret', json.dumps(listed))
                            self.assertEqual(value(await self.read(client)), {'value': 'synthetic-mcp-secret'})
                        self.denied(await self.read(client, 'username'))
                        for forbidden in ['grant.add', 'grant.revokeAgent', 'record.search',
                                          'security.check', 'folder.replace', 'session.unlock']:
                            with self.assertRaises(MCPError) as error:
                                await client.call_tool(forbidden, {})
                            self.assertEqual(error.exception.error.code, -32602)
                        self.assertEqual(len((await client.list_tools()).tools), 3)

    async def test_revocation_during_read_discards_secret(self):
        async with connect('revoking') as client:
            self.assertEqual(len(value(await client.call_tool('chain_list', {}))), 1)
            self.denied(await self.read(client))
            self.denied(await self.read(client))
            self.assertEqual(value(await client.call_tool('chain_list', {})), [])
            receipts = value(await client.call_tool('chain_audit', {}))
            self.assertFalse(any(row['operation'] == 'read' and row['outcome'] == 'succeeded' for row in receipts))
            self.assertNotIn('synthetic-mcp-secret', json.dumps(receipts))

    async def test_changed_approval_requires_a_new_read(self):
        async with connect('approval-change') as client:
            self.denied(await self.read(client), 'conflict')
            self.assertEqual(value(await self.read(client)), {'value': 'synthetic-new-value'})

    async def test_unknown_policy_fails_closed(self):
        async with connect('unknown-policy') as client:
            self.denied(await self.read(client), 'invalidInput')
            self.denied(await client.call_tool('chain_list', {}), 'invalidInput')
            self.assertEqual(len((await client.list_tools()).tools), 3)

    async def test_oversized_result_keeps_connection_usable(self):
        async with connect('oversized') as client:
            self.denied(await client.call_tool('chain_list', {}), 'invalidInput')
            self.assertEqual(len((await client.list_tools()).tools), 3)

    async def test_cancellation_during_storage_and_approval(self):
        for fixture, marker in [('slow', 'fixture-read-started'), ('approval', 'fixture-approval-started')]:
            with self.subTest(fixture=fixture), tempfile.TemporaryFile(mode='w+') as log:
                async with connect(fixture, errlog=log) as client:
                    request = asyncio.create_task(self.read(client))
                    try:
                        async with asyncio.timeout(5):
                            while True:
                                log.seek(0)
                                if marker in log.read():
                                    break
                                await asyncio.sleep(0.005)
                        request.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await request
                        self.assertEqual(len((await client.list_tools()).tools), 3)
                        receipts = value(await client.call_tool('chain_audit', {}))
                        self.assertFalse(any(row['operation'] == 'read' and row['outcome'] == 'succeeded' for row in receipts))
                        self.assertNotIn('synthetic-mcp-secret', json.dumps(receipts))
                    finally:
                        if not request.done():
                            request.cancel()
                        await asyncio.gather(request, return_exceptions=True)

    async def test_expired_grants_cannot_disclose(self):
        async with connect('expiring') as client:
            await asyncio.sleep(0.7)
            self.denied(await self.read(client))
            self.assertEqual(value(await client.call_tool('chain_list', {})), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
