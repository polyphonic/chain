"""Exercise the production MCP transport with synthetic data, never a user vault."""
import base64
import json
import os
from pathlib import Path
import selectors
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event, Thread
import unittest


BUILD = Path(__file__).resolve().parents[1] / ".build/debug"
SECRET = "synthetic-chainpass-private"
BASIC = base64.b64encode(f"synthetic-user:{SECRET}".encode()).decode()
OPS = ["aws-identity", "https-basic", "vercel-project", "neon-project", "gcp-project"]


class Destination(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, data=b"", **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def parse_request(self):
        valid = super().parse_request()
        if valid:
            self.server.requests += 1
        return valid

    def do_HEAD(self):
        header = self.headers.get("Authorization")
        if not header and self.path == "/":
            self.server.calls.append("challenge")
            if self.server.hold:
                self.server.probed.set()
                self.server.release.wait(6)
            self.send(401, **{"WWW-Authenticate": 'Basic realm="fixture"'})
        elif header == "Basic " + BASIC and self.path == "/":
            self.server.calls.append("https-basic")
            self.send(200, **{"Set-Cookie": SECRET})
        else:
            self.send(403)

    def do_GET(self):
        paths = {"/v9/projects/fixture-project": "vercel-project",
                 "/api/v2/projects/fixture-project": "neon-project",
                 "/v3/projects/123456789012": "gcp-project"}
        if self.path not in paths or self.headers.get("Authorization") != "Bearer " + SECRET:
            return self.send(403)
        self.server.calls.append(paths[self.path])
        if self.server.redirect:
            return self.send(302, Location="/other")
        self.send(200, json.dumps({"id": "fixture-project", "name": "projects/123456789012",
                                  "project": {"id": "fixture-project"}, "private": SECRET}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        auth = self.headers.get("Authorization", "")
        if (self.path != "/" or "Credential=SYNTHETICWORK/" not in auth or "Signature=" not in auth
                or b"Action=GetCallerIdentity" not in body):
            return self.send(403)
        self.server.calls.append("aws-identity")
        self.send(200, b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                  b'<GetCallerIdentityResult><Account>123456789012</Account>'
                  b'<Arn>synthetic-chainpass-private</Arn><UserId>fixture</UserId>'
                  b'</GetCallerIdentityResult></GetCallerIdentityResponse>')


def destination():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Destination)
    server.calls = []
    server.requests = 0
    server.redirect = False
    server.hold = False
    server.probed, server.release = Event(), Event()
    Thread(target=server.serve_forever, daemon=True).start()
    return server


class Chainpass(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.env = dict(HOME=home.name, TMPDIR=home.name, PATH="/usr/bin:/bin",
                        AWS_ACCESS_KEY_ID="WRONG", AWS_SECRET_ACCESS_KEY="wrong",
                        HTTPS_PROXY="http://127.0.0.1:1", AWS_ENDPOINT_URL="http://127.0.0.1:1")

    def start(self, op, *args):
        child = subprocess.Popen([BUILD / "ChainMCPFixture", "pass-" + op, *args], env=self.env,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def close():
            child.stdin.close()
            try:
                child.wait(timeout=5)
            finally:
                child.kill()
                child.wait()
                logs = (b"" if child.stdout.closed else child.stdout.read()) + child.stderr.read()
                child.stdout.close()
                child.stderr.close()
                self.assertNotIn(SECRET.encode(), logs)
                self.assertNotIn(BASIC.encode(), logs)
            self.assertEqual(child.returncode, 0)
        self.addCleanup(close)

        def send(seq, method, params):
            frame = dict(jsonrpc="2.0", method=method, params=params)
            if seq is not None:
                frame["id"] = seq
            child.stdin.write(json.dumps(frame).encode() + b"\n")
            child.stdin.flush()

        def receive(stream):
            with selectors.DefaultSelector() as selector:
                selector.register(stream, selectors.EVENT_READ)
                self.assertTrue(selector.select(15), "fixture timed out")
            line = stream.readline()
            self.assertTrue(line)
            for text in [SECRET, BASIC, "SYNTHETICWORK", "synthetic-user", "staging.example.invalid"]:
                self.assertNotIn(text.encode(), line)
            return line

        def rpc(seq, method, **params):
            send(seq, method, params)
            row = json.loads(receive(child.stdout))
            self.assertEqual(row["id"], seq)
            return row
        tool = "chainpass_" + op.replace("-", "_")
        self.assertIn("result", rpc(1, "initialize", clientInfo=dict(name="test", version="1"),
                                    protocolVersion="2025-11-25", capabilities={}))
        send(None, "notifications/initialized", {})
        tools = rpc(2, "tools/list")["result"]["tools"]
        self.assertEqual([x["name"] for x in tools], [tool])
        self.assertEqual(tools[0]["inputSchema"], dict(type="object", properties={}, additionalProperties=False))
        self.send, self.diag, self.child = send, lambda: receive(child.stderr), child
        return lambda seq, name=tool, **kwargs: rpc(seq, "tools/call", name=name, arguments=kwargs)

    def test_profiles(self):
        for op in OPS:
            with self.subTest(op=op):
                call = self.start(op)
                for i, tool in enumerate(["chain_read", "chain_list", "chain_audit", "chain_git_commit",
                                          "chain_grant", "chain_revoke", "chain_exec", "chain_audit_delete"]):
                    self.assertEqual(call(i+3, tool)["error"]["code"], -32602)
                for i, field in enumerate(["profile", "endpoint", "args", "approve", "id", "url", "command"]):
                    self.assertTrue(call(12+i, **{field: SECRET})["result"]["isError"])
                result = call(20)["result"]["content"]
                self.assertEqual(json.loads(result[0]["text"]), {"account": "123456789012"} if op == OPS[0] else {"verified": True})
                self.assertTrue(call(20)["result"]["isError"])

    def test_denial(self):
        for mode in ["deny", "paused"]:
            result = self.start("https-basic", mode)(3)["result"]
            self.assertEqual(result["structuredContent"]["error"]["code"], "denied")

    def test_cancel_and_disconnect(self):
        for disconnect in ["cancel", "input", "output"]:
            self.start("aws-identity", "wait")
            self.send(3, "tools/call", {"name": "chainpass_aws_identity", "arguments": {}})
            self.assertIn(b"approval-started", self.diag())
            if disconnect == "input":
                self.child.stdin.close()
            elif disconnect == "output":
                self.child.stdout.close()
            else:
                self.send(None, "notifications/cancelled", {"requestId": 3})
            self.assertIn(b"approval-cancelled", self.diag())
            self.child.stdin.close()
            self.child.wait(timeout=5)
            if not self.child.stdout.closed:
                self.assertEqual(self.child.stdout.read(), b"")

    def test_loopback(self):
        server = destination()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for op in OPS:
            if op == "aws-identity" and not os.environ.get("CHAIN_TEST_AWS_CLI"):
                continue
            with self.subTest(op=op):
                call = self.start(op, str(server.server_port))
                server.calls.clear()
                result = call(3)["result"]
                self.assertEqual(server.calls, ["challenge", op] if op == "https-basic" else [op])
                self.assertEqual(json.loads(result["content"][0]["text"]),
                                 {"account": "123456789012"} if op == OPS[0] else {"verified": True})
        server.redirect = True
        self.assertTrue(self.start("neon-project", str(server.server_port))(3)["result"]["isError"])

    def test_cancel_during_challenge_stops_provider_before_password(self):
        site = destination()
        self.addCleanup(site.server_close)
        self.addCleanup(site.shutdown)
        self.addCleanup(site.release.set)
        site.hold = True
        self.start("https-basic", str(site.server_port))
        self.send(3, "tools/call", {"name": "chainpass_https_basic", "arguments": {}})
        self.assertTrue(site.probed.wait(4))
        self.send(None, "notifications/cancelled", {"requestId": 3})
        self.send(4, "ping", {})
        with selectors.DefaultSelector() as selector:
            selector.register(self.child.stdout, selectors.EVENT_READ)
            self.assertTrue(selector.select(3), "pending provider did not cancel")
        self.assertEqual(json.loads(self.child.stdout.readline())["id"], 4)
        site.release.set()
        self.assertEqual(site.calls, ["challenge"])

    def test_config_and_grammar(self):
        uid = "00000000-0000-0000-0000-000000000042"
        for client in ["opencode", "hermes"]:
            launch = ["pass", "config", "--client", client, "--agent", "proof", "--vault", uid,
                      "--item", uid, "--operation", "https-basic", "--target", "staging.example.org"]
            raw = subprocess.check_output([BUILD / "chain", *launch], env=self.env)
            config = json.loads(raw)
            if client == "opencode":
                server, = config["mcp"]["servers"].values()
                command = server["command"]
            else:
                server, = config["mcp_servers"].values()
                command = [server["command"], *server["args"]]
            self.assertEqual(command[1:], ["pass", "mcp", *launch[4:]])
            for tail in [["--no-prompt"], ["--yes"], ["--endpoint", SECRET], ["--db", uid]]:
                p = subprocess.run([*command, *tail], env=self.env, input=b"", capture_output=True, timeout=4)
                self.assertNotEqual(p.returncode, 0)
                self.assertNotIn(SECRET.encode(), p.stdout + p.stderr)

    def test_distinct_connections_for_profiles_and_vaults(self):
        def name(profile="work", owner="proof", item=43, vault=42, client="hermes"):
            uid = "00000000-0000-0000-0000-0000000000"
            launch = ["pass", "config", "--client", client, "--agent", owner, "--vault", uid + str(vault),
                      "--item", uid + str(item), "--operation", "aws-identity", "--target", profile]
            config = json.loads(subprocess.check_output([BUILD / "chain", *launch], env=self.env))
            key, = config["mcp_servers"] if client == "hermes" else config["mcp"]["servers"]
            self.assertRegex(key, r"^pass_[a-f0-9]{20}$")
            return key
        self.assertEqual(name(), name(client="opencode"))
        self.assertEqual(len({name(), name("other"), name(owner="build"), name(item=44), name(vault=45)}), 5)

    def test_unknown_vault_cannot_enroll_history(self):
        history = Path(self.env["HOME"]) / "unused"
        self.env["CHAIN_HOME"] = str(history)
        uid = "00000000-0000-0000-0000-000000000042"
        for verb in [["audit", "capacity"], ["audit", "capacity", "--increase-mib", "2048"],
                     *[["pass", "adopt", "--stdin", "--operation", op, "--target", "123456"]
                       for op in ("neon-project", "gcp-project", "vercel-project")]]:
            result = subprocess.run([BUILD / "chain", *verb, "--vault", uid, "--json-errors"],
                                    env=self.env, input=b"synthetic-private\n", capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"synthetic-private", result.stderr)
            self.assertEqual(json.loads(result.stderr)["error"]["code"], "denied")
            self.assertFalse(history.exists())
        for verb in [["agent", "monitor", "--details"],
                     ["git", "mcp", "--key", uid[:-1] + "3", "--repo", self.env["HOME"]],
                     ["pass", "mcp", "--item", uid[:-1] + "3", "--operation", "https-basic",
                      "--target", "staging.example.invalid"]]:
            result = subprocess.run([BUILD / "chain", *verb, "--agent", "proof", "--vault", uid, "--json-errors"],
                                    env=self.env, input=b"", capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertEqual(json.loads(result.stderr)["error"]["code"], "denied")
            self.assertFalse(history.exists())

        # Existing read connections still negotiate and reply to ping, but
        # must not allocate a history for an unknown launcher-supplied UUID.
        frames = [
            dict(id=1, method="initialize", params=dict(protocolVersion="2025-11-25", capabilities={},
                                                       clientInfo=dict(name="fixture", version="1"))),
            dict(method="notifications/initialized", params={}),
            dict(id=2, method="tools/call", params=dict(name="chain_audit", arguments={})),
            dict(id=3, method="ping", params={}),
        ]
        data = "".join(json.dumps(dict(jsonrpc="2.0", **frame)) + "\n" for frame in frames)
        output = subprocess.check_output([BUILD / "chain", "mcp", "--agent", "proof", "--vault", uid],
                                         env=self.env, input=data.encode(), timeout=5)
        rows = {r["id"]: r["result"] for r in map(json.loads, output.splitlines())}
        self.assertEqual(rows[2]["structuredContent"]["error"]["code"], "denied")
        self.assertEqual(rows[3], {})
        self.assertFalse(history.exists())


if __name__ == "__main__":
    unittest.main()
