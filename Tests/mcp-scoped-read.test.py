"""Run against the memory fixture, or a portable binary with no sharing window."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
ITEM = "00000000-0000-0000-0000-000000000042"
PORTABLE = "--portable" in sys.argv


class ScopedRead(unittest.TestCase):
    def check_protocol(self, version, selector="--db"):
        if PORTABLE:
            binary = os.environ.get("CHAIN_KDBX_BINARY", ROOT / "rust/target/release/chain-tui")
            command = [binary, "mcp", selector, str(uuid.uuid4()), "--agent", "fixture", "--no-prompt"]
        else:
            binary = os.environ.get("CHAIN_MCP_FIXTURE_BINARY", ROOT / ".build/debug/ChainMCPFixture")
            self.assertEqual(Path(binary).name, "ChainMCPFixture")
            command = [binary, "automatic"]

        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryFile() as errors, \
                subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                 env=dict(os.environ, CHAIN_HOME=home)) as process:
            # Keep stdin open until each reply arrives. EOF cancels outstanding reads.
            def send(method, params, sequence=None):
                frame = {"jsonrpc": "2.0", "method": method, "params": params}
                if sequence is not None:
                    frame["id"] = sequence
                process.stdin.write(json.dumps(frame).encode() + b"\n")
                process.stdin.flush()
                if sequence is None:
                    return
                line = process.stdout.readline()
                self.assertNotIn(b"synthetic-user", line)
                if sequence != 7 or PORTABLE:
                    self.assertNotIn(b"synthetic-mcp-secret", line)
                response = json.loads(line)
                self.assertEqual(response["id"], sequence)
                return response

            deadline = threading.Timer(10, process.kill)
            deadline.start()
            try:
                experimental = {"chain/scoped-read": {"version": "1"}}
                hello = send("initialize", {"protocolVersion": version,
                                          "clientInfo": {"name": "fixture", "version": "1"},
                                          "capabilities": {"experimental": experimental}}, 1)["result"]
                self.assertEqual(hello["protocolVersion"], version)
                self.assertEqual(hello["capabilities"]["experimental"], experimental)
                send("notifications/initialized", {})
                tools = send("tools/list", {}, 2)["result"]["tools"]
                self.assertEqual([t["name"] for t in tools], ["chain_read"])
                for i, name in enumerate(("chain_list", "chain_audit", "chain_grant"), 3):
                    reply = send("tools/call", {"name": name, "arguments": {}}, i)
                    self.assertEqual(reply["error"]["code"], -32602)
                for i, field in enumerate(("username", "value"), 6):
                    args = {"id": ITEM, "field": field}
                    result = send("tools/call", {"name": "chain_read", "arguments": args}, i)["result"]
                    if PORTABLE or field == "username":
                        self.assertTrue(result["isError"])
                        self.assertEqual(result["structuredContent"]["error"]["code"], "denied")
                    else:
                        self.assertEqual(json.loads(result["content"][0]["text"]), {"value": "synthetic-mcp-secret"})
                process.stdin.close()
                self.assertEqual(process.wait(timeout=3), 0)
                self.assertEqual(process.stdout.read(), b"")
                errors.seek(0)
                self.assertNotRegex(errors.read(), b"synthetic-user|synthetic-mcp-secret")
            finally:
                deadline.cancel()
                if process.poll() is None:
                    process.kill()

    def test_june(self):
        self.check_protocol("2025-06-18")

    def test_november(self):
        self.check_protocol("2025-11-25")

    @unittest.skipUnless(PORTABLE and os.name == "nt", "Windows Credential Manager")
    def test_windows_no_sharing_window(self):
        for version in ("2025-06-18", "2025-11-25"):
            with self.subTest(version=version):
                self.check_protocol(version, "--windows")


if __name__ == "__main__":
    if PORTABLE:
        sys.argv.remove("--portable")
    unittest.main()
