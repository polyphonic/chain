"""Independent official Python SDK client against Chain's synthetic stdio host."""
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import tempfile
import unittest

from mcp import Client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPError

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('CHAIN_MCP_FIXTURE_BINARY', ROOT / '.build/debug/ChainMCPFixture')).resolve()
assert BINARY.name == 'ChainMCPFixture', 'Use only the synthetic memory fixture'
ITEM_ID = '00000000-0000-0000-0000-000000000042'
ARGUMENTS = {'id': ITEM_ID, 'field': 'value'}


def value(result):
    return json.loads(result.content[0].text)


async def until(predicate):
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.005)


@asynccontextmanager
async def connected(mode='automatic', negotiation='auto'):
    with tempfile.TemporaryDirectory(prefix='chain-sdk-') as directory:
        log = Path(directory) / 'stderr.txt'
        with log.open('w') as errors:
            params = StdioServerParameters(command=str(BINARY), args=[mode], env={'PATH': '/usr/bin:/bin'})
            transport = stdio_client(params, errlog=errors)
            async with Client(transport, mode=negotiation, read_timeout_seconds=3) as client:
                yield client, lambda: log.read_text()


class InteroperabilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_negotiate_schema_grants_and_fresh_reconnects(self):
        for negotiation in ['legacy', 'auto']:
            for _ in range(2):
                async with connected(negotiation=negotiation) as (client, _):
                    self.assertEqual(client.protocol_version, '2025-11-25')
                    tools = (await client.list_tools()).tools
                    self.assertEqual([tool.name for tool in tools], ['chain_list', 'chain_read', 'chain_audit'])
                    for tool in tools:
                        self.assertEqual(tool.input_schema['type'], 'object')
                        self.assertIs(tool.input_schema['additionalProperties'], False)
                        for flag in ['read_only_hint', 'destructive_hint', 'idempotent_hint', 'open_world_hint']:
                            self.assertIs(getattr(tool.annotations, flag), False)
                    listed = value(await client.call_tool('chain_list', {'search': 'fixture', 'category': 'api-key'}))
                    self.assertEqual(len(listed), 1); self.assertEqual(listed[0]['id'].lower(), ITEM_ID)
                    page = value(await client.call_tool('chain_list', {'limit': 1, 'search': 'fixture', 'includeFields': True}))
                    self.assertEqual(page['items'][0]['id'].lower(), ITEM_ID); self.assertIsNone(page['nextCursor'])
                    self.assertEqual(page['items'][0]['fieldScopes'], [{'name': 'value', 'valueType': 'string', 'approval': 'automatic', 'expiresAt': None}])
                    end = value(await client.call_tool('chain_list', {'limit': 1, 'cursor': ITEM_ID}))
                    self.assertEqual(end, {'items': [], 'nextCursor': None})
                    self.assertEqual(value(await client.call_tool('chain_read', {'id': page['items'][0]['id'], 'field': page['items'][0]['fieldScopes'][0]['name']}))['value'], 'synthetic-mcp-secret')
                    denied = await client.call_tool('chain_read', {'id': ITEM_ID, 'field': 'username'})
                    self.assertTrue(denied.is_error); self.assertEqual(denied.content[0].text, 'denied')
                    self.assertEqual(denied.structured_content['error']['retry'], 'ownerReview')
                    audit = value(await client.call_tool('chain_audit', {}))
                    self.assertTrue(any(row['operation'] == 'read' and row['outcome'] == 'succeeded' for row in audit))
                    self.assertNotIn('synthetic-mcp-secret', json.dumps(audit))
                    await client.send_ping()

    async def test_modern_pin_does_not_establish_server_support(self):
        # Python's pin adopts a version locally without negotiation. Its first
        # real request must fail against Chain's handshake-only implementation.
        async with connected(negotiation='2026-07-28') as (client, _):
            self.assertEqual(client.protocol_version, '2026-07-28')
            with self.assertRaises(MCPError):
                await client.list_tools()

    async def test_denial_incompatible_policy_and_revocation(self):
        for mode in ['deny', 'unknown-policy', 'revoking']:
            async with connected(mode) as (client, _):
                result = await client.call_tool('chain_read', ARGUMENTS)
                self.assertTrue(result.is_error)
                self.assertNotIn('synthetic-mcp-secret', result.model_dump_json())
                await client.send_ping()

    async def test_cancel_approval_has_no_late_success(self):
        async with connected('approval') as (client, stderr):
            pending = asyncio.create_task(client.call_tool('chain_read', ARGUMENTS))
            await until(lambda: 'fixture-approval-started' in stderr())
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
            await asyncio.sleep(0.5); await client.send_ping()
            audit = value(await client.call_tool('chain_audit', {}))
            self.assertFalse(any(row['operation'] == 'read' and row['outcome'] == 'succeeded' for row in audit))

    async def test_disconnect_during_approval_rejects_pending_request(self):
        async with connected('approval') as (client, stderr):
            pending = asyncio.create_task(client.call_tool('chain_read', ARGUMENTS))
            await until(lambda: 'fixture-approval-started' in stderr())
        with self.assertRaises((MCPError, asyncio.CancelledError)):
            await pending

    async def test_changed_pending_record_never_returns_a_value(self):
        async with connected('changed-response') as (client, stderr):
            with self.assertRaises(MCPError):
                await client.call_tool('chain_read', ARGUMENTS)
            await until(lambda: 'fixture: conflict' in stderr())


if __name__ == '__main__':
    unittest.main(verbosity=2)
