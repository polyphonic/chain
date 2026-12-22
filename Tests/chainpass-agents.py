"""Opt-in Mac proof with installed agent CLIs and a deterministic loopback model.

The child sandbox excludes user homes and restricts networking to loopback.
Writes are restricted to the disposable profile and, for AWS, Chain's
unlinked configuration file under the system-selected temp directory.
"""
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
import unittest


spec = importlib.util.spec_from_file_location("proof", Path(__file__).with_name("chainpass.test.py"))
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
OPENCODE = "/Applications/OpenCode.app/Contents/Resources/opencode-cli"
HERMES = "/Applications/Hermes Agent.app/Contents/Resources/agent-payload/bin/hermes"
TARGETS = {"https-basic": "staging.example.invalid", "aws-identity": "work", "gcp-project": "123456789012",
           "neon-project": "fixture-project", "vercel-project": "fixture-project"}
UID = "00000000-0000-0000-0000-000000000042"


class Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        request = json.loads(data)
        if "messages" not in request:
            self.send_error(404)
            return
        tools = [t["function"]["name"] for t in request.get("tools", []) if t.get("function")]
        results = [m["content"] for m in request["messages"] if m["role"] == "tool"]
        self.server.requests.append((data, tools, results))
        tool, server = self.server.tool, self.server.connection
        names = [t for t in tools if t.endswith(tool)]
        call = None
        if not results and len(names) == 1:
            call = (names[0], {})
        elif "execute" in tools and not results:
            call = ("execute", {"code": f'return search("{tool}")'})
        elif "tool_search" in tools and not results:
            call = ("tool_search", {"queries": [tool]})
        elif len(results) == 1 and tool in str(results):
            if "execute" in tools:
                call = ("execute", {"code": f"return await tools.{server}.{tool}({{}})"})
            elif "tool_call" in tools:
                call = ("tool_call", {"calls": [{"name": f"mcp__{server}__{tool}", "arguments": {}}]})
        if call and len(self.server.requests) < 6:
            message = dict(role="assistant", tool_calls=[dict(type="function", id=f"call_fixture_{len(results)}",
                           function=dict(name=call[0], arguments=json.dumps(call[1])))])
            reason = "tool_calls"
        else:
            message, reason = dict(role="assistant", content="Fixture finished."), "stop"
        common = dict(id="chatcmpl-fixture", model="fixture", created=1000000000)
        if request.get("stream"):
            for call in message.get("tool_calls", []):
                call["index"] = 0
            frames = [dict(**common, object="chat.completion.chunk",
                           choices=[dict(index=0, delta=delta, finish_reason=finish)])
                      for delta, finish in [(message, None), ({}, reason)]]
            content = "".join("data: " + json.dumps(f) + "\n\n" for f in frames) + "data: [DONE]\n\n"
            mime = "text/event-stream"
        else:
            content = json.dumps(dict(**common, object="chat.completion",
                                      choices=[dict(index=0, message=message, finish_reason=reason)],
                                      usage=dict(prompt_tokens=100, completion_tokens=5, total_tokens=105)))
            mime = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content.encode())


class Agents(unittest.TestCase):
    def exercise(self, client, operation, deny):
        if operation == "aws-identity" and not os.environ.get("CHAIN_TEST_AWS_CLI"):
            self.skipTest("Set CHAIN_TEST_AWS_CLI to exercise the installed Amazon package")
        site = proof.destination()
        model = ThreadingHTTPServer(("127.0.0.1", 0), Model)
        model.tool = "chainpass_" + operation.replace("-", "_")
        prompt = f"Check access once with the configured {model.tool} tool and report the result."
        model.requests = []
        Thread(target=model.serve_forever, daemon=True).start()
        for server in [site, model]:
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{model.server_port}/v1"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            self.assertTrue(str(home).startswith("/private/var/folders/"))
            env = dict(HOME=str(home), TMPDIR=str(home), PATH="/usr/bin:/bin", HERMES_HOME=str(home/"hermes"),
                       XDG_CONFIG_HOME=str(home/"config"), XDG_CACHE_HOME=str(home/"cache"),
                       XDG_DATA_HOME=str(home/"data"), XDG_STATE_HOME=str(home/"state"),
                       OPENCODE_DISABLE_AUTOUPDATE="1", OPENCODE_DISABLE_MODELS_FETCH="1",
                       OPENCODE_DISABLE_DEFAULT_PLUGINS="1", OPENCODE_DISABLE_PROJECT_CONFIG="1",
                       PYTHONDONTWRITEBYTECODE="1", FIXTURE_API_KEY="synthetic", OPENCODE_LOG_LEVEL="DEBUG")
            config = json.loads(subprocess.check_output([
                proof.BUILD / "chain", "pass", "config", "--client", client, "--agent", "proof",
                "--vault", UID, "--item", UID[:-1] + "3", "--operation", operation, "--target", TARGETS[operation]
            ], env=env))
            fixture = shutil.copy(proof.BUILD / "ChainMCPFixture", home/"fixture")
            # Replace only the executable and its arguments. Retain the generated
            # client settings, including the protocol and timeout.
            history = home/"pass-fixture-history"
            history.mkdir(mode=0o700)
            args = ["pass-" + operation, str(site.server_port), str(history)]
            if deny:
                args.append("deny")
            servers = config["mcp"]["servers"] if client == "opencode" else config["mcp_servers"]
            (model.connection, server), = servers.items()
            self.assertRegex(model.connection, r"^pass_[a-f0-9]{20}$")
            if client == "opencode":
                server["command"] = [str(fixture), *args]
                config["providers"] = {"proof": dict(name="Proof", env=["FIXTURE_API_KEY"],
                    package="@opencode/ai/providers/openai-compatible", settings=dict(baseURL=url),
                    models={"fixture": dict(name="Fixture", capabilities=dict(tools=True),
                                            limit=dict(context=128000, output=4096))})}
                file = home/"config/opencode/opencode.json"
                command = [OPENCODE, "--standalone", "run", "--format", "json", "--model", "proof/fixture", prompt]
            else:
                server.update(command=str(fixture), args=args)
                config["model"] = {"provider": "custom", "default": "fixture", "base_url": url}
                env["OPENAI_API_KEY"] = "synthetic"
                file = home/"hermes/config.yaml"
                command = [HERMES, "chat", "--cli", "--oneshot", "-Q", "--provider", "custom", "--model", "fixture",
                           "--api-key", "synthetic", "--base-url", url, "--max-turns", "3", "-q", prompt]
            file.parent.mkdir(parents=True)
            file.write_text(json.dumps(config))
            extra = ""
            if operation == "aws-identity":
                # The production adapter ignores a caller-controlled TMPDIR.
                # Permit only its fixed configuration filename pattern.
                root = Path(subprocess.check_output(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"],
                                                    text=True).strip()).resolve()
                self.assertRegex(str(root), r"^/private/var/folders/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+/T$")
                extra = f'(allow file-write* (regex #"^{re.escape(str(root))}/chain-aws[.][0-9A-F-]+$"))'
            policy = f"""(version 1)(allow default)(deny file-read* (subpath "/Users"))
                (deny file-write*)(allow file-write* (subpath {json.dumps(str(home))}) (literal "/dev/null"))
                {extra}
                (deny network*)(allow network-bind network-inbound (local ip "localhost:*"))
                (allow network* (local unix-socket (subpath {json.dumps(str(home))})))
                (allow network-outbound (remote ip "localhost:*"))"""
            # Allow for cold client startup around the tool's 60-second deadline.
            run = subprocess.run(["/usr/bin/sandbox-exec", "-p", policy, *command], cwd=home, env=env,
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
            observed = run.stdout + run.stderr + b"".join(data for data, _, _ in model.requests)
            markers = [proof.SECRET, proof.BASIC, "synthetic-user", "SYNTHETICWORK"]
            for marker in markers:
                self.assertFalse(marker.encode() in observed, "credential reached agent or model")
            for path in home.rglob("*"):
                if path.is_symlink() or not path.is_file() or path == fixture or history in path.parents:
                    continue
                if path.suffix in (".json", ".jsonl", ".log", ".db", ".sqlite", ".sqlite3") or path.name.endswith("-wal"):
                    data = path.read_bytes()
                    self.assertFalse(any(m.encode() in data for m in markers), "credential persisted in agent profile")
            results = [r for _, _, rows in model.requests for r in rows]
            self.assertEqual(run.returncode, 0)
            expected = ["challenge", operation] if operation == "https-basic" else [operation]
            self.assertEqual(site.calls, [] if deny else expected)
            self.assertEqual(site.requests, len(site.calls))
            if deny:
                self.assertTrue(any("denied" in str(r).lower() for r in results), "expected tool denial")
                self.assertFalse(any("verified" in str(r) or "123456789012" in str(r) for r in results))
            elif operation == "aws-identity":
                self.assertTrue(any("account" in str(r) and "123456789012" in str(r) for r in results))
            else:
                self.assertTrue(any("verified" in str(r) and "true" in str(r) for r in results))
            self.assertEqual(subprocess.check_output([fixture, "pass-verify-history", history,
                                                      "deny" if deny else "approve", operation], env=env).strip(),
                             b"verified-receipts")


def agent_case(client, operation, deny):
    def check(self):
        self.exercise(client, operation, deny)
    return check


for client in ("hermes", "opencode"):
    for op in proof.OPS:
        for denial in (False, True):
            case = f"test_{client}_{op.replace('-', '_')}_{'deny' if denial else 'approve'}"
            setattr(Agents, case, agent_case(client, op, denial))


if __name__ == "__main__":
    unittest.main()
