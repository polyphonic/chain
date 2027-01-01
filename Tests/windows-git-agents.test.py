"""Exercise the Git-only stdio connection with a separate owner console."""
import json
import os
from pathlib import Path
import queue
import runpy
import select
import subprocess
import threading
import time
import unittest
import uuid

fixtures = runpy.run_path(str(Path(__file__).with_name("windows-git.test.py")))
BIN, MASTER = fixtures["BIN"], fixtures["MASTER"]


@unittest.skipUnless(os.name == "nt", "Requires Git for Windows and Gpg4win")
class GitAgents(unittest.TestCase):
    base = fixtures["Git"]
    helper = base.helper
    stop = base.stop
    gpg = base.gpg
    cli = base.cli
    discover = base.discover
    command = base.command
    stage = base.stage
    git = base.git
    verify = base.verify

    def setUp(self):
        self.base.setUp(self)
        self.vault = json.loads((self.catalog / "vault-catalog.json").read_bytes())["entries"][0]["id"]
        self.link, = self.cli("key", "list", "--links", "--file", self.db)
        self.scope = ["--agent", "builder", "--db", self.vault, "--key", self.link["id"], "--repo", str(self.repo)]

    def console(self, *args):
        from winpty import Backend, PtyProcess
        ui = PtyProcess.spawn([str(BIN), *args], env=self.env, dimensions=(50, 200),
                              backend=Backend.ConPTY, cwd=str(self.root))
        self.addCleanup(ui.close, True)

        def expect(text, send=None):
            frame = ""
            end = time.monotonic() + 15
            while text not in frame:
                left = end - time.monotonic()
                if left <= 0 or not select.select([ui.fileobj], [], [], left)[0]:
                    self.fail("Missing owner prompt: " + text)
                try:
                    frame += ui.read(8192)
                except EOFError:
                    self.fail("Owner exited before " + text)
                self.assertFalse(any(s in frame for s in (MASTER, "PRIVATE KEY", "private-keys-v1.d")))
            if send:
                ui.write(send)
            return frame

        expect("Master password:", MASTER + "\r")
        expect("Key file path", "\r")
        return ui, expect

    def enable(self, value=True):
        ui, expect = self.console("agent", "access", "enable" if value else "disable", "--db", self.vault)
        expect("Type ALLOW", "ALLOW\r")
        expect('"enabled":' + str(value).lower())
        ui.close(True)

    def window(self):
        ui, expect = self.console("git", "share", *self.scope)
        expect("Waiting for Git requests")
        return ui, expect

    def connect(self, scope=None, ordinary=False):
        args = ["mcp", "--db", self.vault, "--agent", "builder"] if ordinary else ["git", "mcp", *(scope or self.scope)]
        p = subprocess.Popen([BIN, *args], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             env=self.env, cwd=self.root, creationflags=subprocess.CREATE_NO_WINDOW)
        self.addCleanup(p.wait, timeout=5)
        self.addCleanup(p.kill)
        self.addCleanup(p.stdin.close)
        lines = queue.Queue()

        def collect():
            with p.stdout:
                for line in p.stdout:
                    lines.put(line)
            lines.put(None)
        threading.Thread(target=collect, daemon=True).start()

        def send(i, method="tools/call", **params):
            data = dict(jsonrpc="2.0", method=method, params=params)
            if i is not None:
                data["id"] = i
            p.stdin.write(json.dumps(data).encode()+b"\n")
            p.stdin.flush()

        def receive(i, timeout=15):
            line = lines.get(timeout=timeout)
            self.assertTrue(line is not None, "Unexpected end of stdio")
            for sensitive in (MASTER, self.signer, self.primary, self.vault, self.link["id"],
                              "Work tree", "Owner Fixture", "Update fixture", "PRIVATE KEY"):
                self.assertFalse(sensitive.encode() in line)
            result = json.loads(line)
            self.assertEqual(result["id"], i)
            return result

        send(1, "initialize", protocolVersion="2025-11-25", capabilities={}, clientInfo={"name":"test","version":"1"})
        self.assertEqual("chain_git_commit" in receive(1)["result"]["instructions"], not ordinary)
        send(None, "notifications/initialized")
        send(2, "tools/list")
        tools = receive(2)["result"]["tools"]
        if ordinary:
            self.assertNotIn("chain_git_commit", [tool["name"] for tool in tools])
            return send, receive
        tool, = tools
        self.assertEqual(tool["name"], "chain_git_commit")
        self.assertEqual(list(tool["inputSchema"]["properties"]), ["message"])
        return send, receive

    def request(self, send, i):
        send(i, name="chain_git_commit", arguments={"message":"Update fixture"})

    def test_only_one_tool_and_two_reviews(self):
        send, receive = self.connect()
        self.request(send, 3)
        self.assertTrue(receive(3)["result"]["isError"])
        self.enable()
        ui, expect = self.window()
        for i, tool in enumerate(("chain_list", "chain_read", "chain_audit", "chainpass_aws_identity"), 4):
            send(i, name=tool, arguments={})
            self.assertIn("error", receive(i))
        for i, args in enumerate(({}, {"message":"bad\nline"}, {"message":"x","repo":"other"},
                                  {"message":"x","key":"other"}, {"message":"é"*61}), 8):
            send(i, name="chain_git_commit", arguments=args)
            self.assertTrue(receive(i)["result"]["isError"])
        self.request(send, 13)
        first = expect("Type ALLOW")
        for required in ("builder", "local hooks", "Update fixture", self.signer):
            self.assertIn(required, first)
        ui.write("ALLOW\r")
        second = expect("Type ALLOW")
        for required in ("builder", "Sign this exact", "refs/heads/main", self.primary, self.signer, "Update fixture"):
            self.assertIn(required, second)
        ui.write("ALLOW\r")
        response = receive(13)["result"]
        self.assertEqual(json.loads(response["content"][0]["text"]), {"commit":self.git("rev-parse","HEAD").strip().decode()})
        self.verify()
        events = self.cli("db", "audit", self.db, "--actor", "agent:builder")
        self.assertGreaterEqual(len([e for e in events if e["operation"] == "authentication"
                                    and e["outcome"] == "succeeded"]), 2)
        self.assertFalse(any(s in json.dumps(events) for s in (self.signer, "Update fixture", "Owner Fixture")))
        self.stage("Second")
        self.request(send, 13)
        self.assertTrue(receive(13)["result"]["isError"])
        self.request(send, 14)
        expect("Type ALLOW", "ALLOW\r")
        expect("Type ALLOW", "\x1b")
        self.assertTrue(receive(14)["result"]["isError"])
        self.assertEqual(self.git("rev-list", "--count", "HEAD").strip(), b"1")

    def test_rate_limit_and_ordinary_stdio_isolation(self):
        self.enable()
        send, receive = self.connect()
        for i in range(3, 8):
            self.request(send, i)
            self.assertEqual(receive(i)["result"]["structuredContent"]["error"]["code"], "denied")
        self.request(send, 8)
        self.assertEqual(receive(8)["result"]["structuredContent"]["error"]["code"], "rateLimited")
        send, receive = self.connect(ordinary=True)
        self.request(send, 3)
        self.assertIn("error", receive(3))
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")

    def test_request_deadline_includes_owner_wait(self):
        self.enable()
        ui, expect = self.window()
        send, receive = self.connect()
        start = time.monotonic()
        self.request(send, 3)
        expect("Type ALLOW", "ALLOW\r")
        expect("Type ALLOW")
        self.assertTrue(receive(3, timeout=70)["result"]["isError"])
        self.assertTrue(58 <= time.monotonic() - start <= 70)
        ui.close(True)
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")

    def test_scope_pause_and_unlink(self):
        self.enable()
        ui, expect = self.window()
        for pos, wrong in ((1, "other"), (5, str(uuid.uuid4())), (7, str(self.root))):
            scope = self.scope.copy()
            scope[pos] = wrong
            send, receive = self.connect(scope)
            self.request(send, 3)
            self.assertTrue(receive(3)["result"]["isError"])
        send, receive = self.connect()
        self.request(send, 4)
        expect("Type ALLOW", "ALLOW\r")
        expect("Type ALLOW")
        self.assertTrue(json.loads(subprocess.check_output([BIN, "agent", "access", "pause", "--device"],
                        env=self.env, stdin=subprocess.DEVNULL, timeout=6))["paused"])
        self.assertTrue(receive(4)["result"]["isError"])
        ui.close(True)
        resume, review = self.console("agent", "access", "resume", "--device", "--db", self.vault)
        review("Type ALLOW", "ALLOW\r")
        review('"active":true')
        resume.close(True)
        ui, expect = self.window()
        self.request(send, 5)
        expect("Type ALLOW", "ALLOW\r")
        expect("Type ALLOW")
        link, = self.catalog.rglob("signers.v1.dat")
        link.unlink()
        ui.write("ALLOW\r")
        self.assertTrue(receive(5)["result"]["isError"])
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")

    def test_cancel_and_disable(self):
        self.enable()
        ui, expect = self.window()
        send, receive = self.connect()
        self.request(send, 3)
        expect("Type ALLOW")
        send(None, "notifications/cancelled", requestId=3)
        send(4, "ping")
        self.assertEqual(receive(4)["result"], {})
        ui.close(True)
        ui, expect = self.window()
        self.request(send, 5)
        expect("Type ALLOW", "ALLOW\r")
        expect("Type ALLOW")
        self.enable(False)
        self.assertTrue(receive(5)["result"]["isError"])
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")
        self.assertTrue(self.db.read_bytes() == self.image)


if __name__ == "__main__":
    unittest.main()
