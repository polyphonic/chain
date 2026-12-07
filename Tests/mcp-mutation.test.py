#!/usr/bin/env python3
"""Deterministic mutation corpus for two explicitly supplied memory-only MCP fixtures.

Usage: python3 Tests/mcp-mutation.test.py SWIFT_FIXTURE RUST_FIXTURE NEW_OUTPUT_DIR
Never pass the production CLI: this harness requires ChainMCPFixture's deny mode.
Each child has CPU/output/wall-time limits and is reaped on interruption.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import signal
import subprocess
import sys
import tempfile
import time

SEED = 20261113
MARKER = "synthetic-mutation-private-argument"
FIXTURE_SECRET = b"synthetic-mcp-secret"


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


INITIALIZE = encoded({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "mutation-fixture", "version": "1"}}})
READY = encoded({"jsonrpc": "2.0", "method": "notifications/initialized"})
PING = encoded({"jsonrpc": "2.0", "id": 99, "method": "ping"})


def corpus():
    seeds = [encoded({"jsonrpc": "2.0", "id": 7, "method": method, "params": params})
             for method, params in [
                 ("ping", {}), ("tools/list", {}),
                 ("tools/call", {"name": "chain_read", "arguments": {
                     "id": "00000000-0000-0000-0000-000000000042", "field": "value"}}),
                 ("tools/call", {"name": "chain_read", "arguments": {"value": MARKER}}),
                 ("tools/call", {"name": "chain_grant", "arguments": {"value": MARKER}}),
                 ("synthetic-unknown-method", {"value": MARKER})]]
    cases = [("control-" + str(i), seed) for i, seed in enumerate(seeds)]
    for identifier in [b'true', b'null', b'[]', b'{}', b'1e999', b'-0', b'-0.0',
                       b'9007199254740991', b'9007199254740992', b'9223372036854775807',
                       b'18446744073709551615', b'"\\ud800"', b'"\\udfff"',
                       b'1e-999', b'1e308', b'1e309', b'-1e309', b'"\\ud83d\\ude00"']:
        cases.append(("identifier-" + identifier.decode(), b'{"jsonrpc":"2.0","id":' + identifier + b',"method":"ping"}'))
    cases.extend([
        ("duplicate-id", b'{"jsonrpc":"2.0","id":7,"i\\u0064":8,"method":"ping"}'),
        ("duplicate-method", b'{"jsonrpc":"2.0","id":7,"method":"ping","method":"tools/list"}'),
        ("canonical-key-collision", '{"jsonrpc":"2.0","id":7,"method":"ping","params":{"é":1,"é":2}}'.encode()),
        ("depth-64", b'[' * 64 + b'0' + b']' * 64),
        ("depth-65", b'[' * 65 + b'0' + b']' * 65),
        ("frame-at-limit", b' ' * (1048576 - len(seeds[0])) + seeds[0]),
        ("frame-over-limit", b' ' * (1048577 - len(seeds[0])) + seeds[0]),
        ("nul-byte", seeds[0] + b'\0'),
        ("invalid-utf8", seeds[0] + b'\xff\xc0\xaf'),
        ("bomless-utf16", seeds[0].decode().encode('utf-16-le')),
        ("utf8-bom", b'\xef\xbb\xbf' + seeds[0]),
        ("empty", b''), ("truncated-string", b'{"jsonrpc":"2.0'),
        ("bare-cr", seeds[0] + b'\r'),
    ])
    for value in [b'"\\ud800"', b'"\\udfff"', b'1e999', b'["\\ud800"]', b'-1e309', b'{"array":[-1e999]}']:
        for method in [b'notifications/initialized', b'notifications/cancelled']:
            cases.append((method.decode() + "-" + value.decode(), b'{"jsonrpc":"2.0","method":"' + method +
                          b'","params":{"requestId":7,"unused":' + value + b'}}'))
    values = [None, True, False, 0, 1, -1, 1.5, 1e308, -1e308, "", "synthetic", [], {}, [1],
              {"unused": MARKER}, "é", "é", "\x1b[31m"]
    for path in [["jsonrpc"], ["id"], ["method"], ["params"], ["params", "name"],
                 ["params", "arguments"], ["params", "arguments", "id"],
                 ["params", "arguments", "field"], ["params", "_meta"], ["ignored"]]:
        for index, value in enumerate(values):
            frame = json.loads(seeds[2]); parent = frame
            for key in path[:-1]:
                parent = parent[key]
            parent[path[-1]] = value
            cases.append(("typed-" + ".".join(path) + "-" + str(index), encoded(frame)))
    randomizer = random.Random(SEED)
    replacements = [b'\0', b'\xff', b'\xc0\xaf', b'"', b'\\', b'\n', b'\r', b':', b',', b'[', b']',
                    b'{', b'}', b'null', b'1e999', b'\\ud800', b'\x1b[31m', 'é'.encode()]
    for index in range(600):
        value = bytearray(randomizer.choice(seeds))
        for _ in range(randomizer.randint(1, 4)):
            position = randomizer.randrange(len(value) + 1)
            action = randomizer.randrange(3)
            if action == 0 and position < len(value):
                del value[position:position + randomizer.randint(1, 8)]
            elif action == 1:
                value[position:position] = randomizer.choice(replacements)
            elif position < len(value):
                value[position] = randomizer.randrange(256)
        cases.append((f"mutation-{index:04}", bytes(value)))
    budgets = [("flat-" + str(size), {"unused": {f"key{i}": 0 for i in range(size)}})
               for size in [1000, 10000, 50000]]
    budgets.append(("wide-array", {"unused": [None] * 150000}))
    budgets += [("combining-key-" + str(size), {"x" + "\u0315" * size + "\u0300" * size: 0})
                for size in [1000, 10000, 100000]]
    budgets.append(("legal-combining-keys", {f"key{i:04}" + "\u0315" * 250 + "\u0300" * 250: 0 for i in range(950)}))
    for name, params in budgets:
        cases.append(("budget-" + name, encoded({"jsonrpc": "2.0", "id": 7, "method": "ping", "params": params})))
    combining = "\u0315" * 100000 + "\u0300" * 100000
    for key, prefix in [("jsonrpc", "2.0"), ("method", "ping"), ("id", "synthetic")]:
        frame = {"jsonrpc": "2.0", "id": 7, "method": "ping"}
        frame[key] = prefix + combining
        cases.append(("budget-identifier-" + key, encoded(frame)))
    cases.append(("budget-identifier-tool", encoded({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                  "params": {"name": "chain_read" + combining, "arguments": {}}})))
    for key in ["category", "search"]:
        cases.append(("budget-argument-" + key, encoded({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                      "params": {"name": "chain_list", "arguments": {key: "password" + combining}}})))
    for sign in [b'', b'-']:
        cases.append(("budget-number-" + ("negative" if sign else "positive"),
                      b'{"jsonrpc":"2.0","id":7,"method":"ping","params":{"unused":' + sign + b'9' * 500000 + b'}}'))
    for index, arguments in enumerate([{"limit": 1}, {"limit": 100}, {"limit": 1.0},
                                      {"limit": 2, "cursor": "AAAAAAAA-0000-0000-0000-000000000001"}]):
        cases.append((f"pagination-valid-{index}", encoded({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "chain_list", "arguments": arguments}})))
    for index, arguments in enumerate([{"limit": None}, {"limit": True}, {"limit": False}, {"limit": 0}, {"limit": -1},
                                      {"limit": 101}, {"limit": 1.5}, {"limit": "1"}, {"limit": []}, {"limit": {}},
                                      {"limit": 1e308}, {"limit": 1e-308}, {"limit": 1, "cursor": None},
                                      {"limit": 1, "cursor": True}, {"limit": 1, "cursor": []}, {"limit": 1, "cursor": combining},
                                      {"cursor": "AAAAAAAA-0000-0000-0000-000000000001"}]):
        cases.append((f"pagination-invalid-{index}", encoded({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "chain_list", "arguments": arguments}})))
    for index, args in enumerate([{'limit': 1, 'includeFields': True}, {'limit': 100, 'includeFields': False}]):
        cases.append((f'pagination-valid-fields-{index}', encoded({'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': 'chain_list', 'arguments': args}})))
    for index, args in enumerate([{'includeFields': True}, {'includeFields': False}, {'limit': 1, 'includeFields': 1},
                                  {'limit': 1, 'includeFields': None}, {'limit': 1, 'includeFields': 'true'}]):
        cases.append((f'pagination-invalid-fields-{index}', encoded({'jsonrpc': '2.0', 'id': 7, 'method': 'tools/call', 'params': {'name': 'chain_list', 'arguments': args}})))
    return cases


def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (3, 4))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024, 2 * 1024 * 1024))


def run(binary, frame):
    payload = INITIALIZE + b'\n'
    requests = b'\n'.join([READY, frame, PING]) + b'\n'
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        child = subprocess.Popen([str(binary), "deny"], stdin=subprocess.PIPE, stdout=output, stderr=errors,
                                 start_new_session=True, preexec_fn=child_limits)
        start = time.monotonic()
        try:
            # Keep stdin open until the sentinel response: EOF deliberately
            # cancels active MCP work and can otherwise hide large-frame paths.
            os.set_blocking(child.stdin.fileno(), False)
            written = read_offset = 0
            pending = b''
            sentinel = initialized = False
            while child.poll() is None and not (sentinel and written == len(payload)):
                if time.monotonic() - start >= 5:
                    raise TimeoutError("Synthetic MCP response deadline")
                if written < len(payload):
                    try:
                        written += os.write(child.stdin.fileno(), payload[written:written + 8192])
                    except BlockingIOError:
                        pass
                    except BrokenPipeError:
                        break
                # pread leaves the child's shared output-file offset untouched.
                chunk = os.pread(output.fileno(), 65536, read_offset)
                read_offset += len(chunk); pending += chunk
                while b'\n' in pending:
                    line, pending = pending.split(b'\n', 1)
                    row = json.loads(line)
                    if not initialized:
                        assert row.get("id") == 1 and "result" in row, "Fixture initialization failed"
                        initialized = True; payload = requests; written = 0
                    else:
                        sentinel |= row.get("id") == 99
                time.sleep(0.002)
            child.stdin.close()
            child.wait(timeout=max(0.1, 5 - (time.monotonic() - start)))
            assert child.returncode != 0 or sentinel, "Successful child omitted the final ping"
        except BaseException:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)
            raise
        output.seek(0); errors.seek(0)
        out, err = output.read(2 * 1024 * 1024), errors.read(2 * 1024 * 1024)
    assert child.returncode in {0, 1}, ("unexpected child termination", child.returncode)
    assert FIXTURE_SECRET not in out + err, "Denied fixture disclosed its secret"
    assert b'\x1b' not in out + err, "Raw terminal control in response"
    assert err in {b'', b'fixture: invalidInput\n'}, ("unexpected diagnostic", err[:100])
    frames = [json.loads(line) for line in out.splitlines()]
    for row in frames:
        assert isinstance(row, dict) and row.get("jsonrpc") == "2.0", "Invalid response envelope"
        # Valid JSON-RPC IDs may be echoed. Arguments must not enter results/errors.
        assert MARKER not in json.dumps({k: v for k, v in row.items() if k != "id"}), "Argument leaked in response"
    return {"status": child.returncode, "responses": frames, "stderr": err.decode()}, time.monotonic() - start


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    swift, rust = [Path(value).resolve(strict=True) for value in sys.argv[1:3]]
    output = Path(sys.argv[3]).absolute()
    os.umask(0o077); output.mkdir(parents=False, exist_ok=False)
    cases = corpus(); corpus_hash = hashlib.sha256()
    elapsed, differences, budgets = [], [], []
    for index, (name, frame) in enumerate(cases):
        corpus_hash.update(len(frame).to_bytes(8, "big") + frame)
        a = b = None
        try:
            a, first = run(swift, frame); b, second = run(rust, frame)
            elapsed += [first, second]
            if name.startswith("budget-"):
                budgets.append({"name": name, "bytes": len(frame), "swift_seconds": round(first, 4),
                                "rust_seconds": round(second, 4), "swift_status": a["status"], "rust_status": b["status"]})
            if a != b:
                differences.append({"name": name, "index": index})
                (output / f"difference-{index}.bin").write_bytes(frame)
                (output / f"difference-{index}.json").write_text(json.dumps({"swift": a, "rust": b}, indent=2) + "\n")
            if name == "control-0":
                assert a["status"] == 0 and any(row.get("id") == 7 and row.get("result") == {} for row in a["responses"])
            if name == "control-2":
                assert any(row.get("id") == 7 and row.get("result", {}).get("isError") for row in a["responses"])
            if name.startswith("pagination-"):
                result = next(row["result"] for row in a["responses"] if row.get("id") == 7)
                if name.startswith("pagination-valid-"):
                    assert not result.get("isError") and json.loads(result["content"][0]["text"]) == {"items": [], "nextCursor": None}
                else:
                    assert result.get("isError") and result["content"][0]["text"] == "invalidInput"
            if name.startswith("budget-combining-key-") or name.startswith("budget-number-"):
                assert any(row.get("error", {}).get("code") == -32700 for row in a["responses"])
            elif name.startswith("budget-identifier-"):
                code = {"jsonrpc": -32600, "id": -32600, "method": -32601, "tool": -32602}[name.removeprefix("budget-identifier-")]
                assert any(row.get("error", {}).get("code") == code for row in a["responses"])
            elif name.startswith("budget-argument-"):
                assert any(row.get("id") == 7 and row.get("result", {}).get("isError") for row in a["responses"])
            elif name.startswith("budget-") or name == "frame-at-limit":
                assert any(row.get("id") == 7 and row.get("result") == {} for row in a["responses"])
        except BaseException:
            (output / "failure.bin").write_bytes(frame)
            (output / "failure-name.txt").write_text(name + "\n")
            if a is not None and b is not None:
                (output / "failure-results.json").write_text(json.dumps({"swift": a, "rust": b}, indent=2) + "\n")
            raise
        if (index + 1) % 100 == 0:
            print(f"Processed {index + 1}/{len(cases)} synthetic cases", flush=True)
    report = {"schema": 1, "seed": SEED, "cases": len(cases), "processes": len(elapsed),
              "corpus_sha256": corpus_hash.hexdigest(), "maximum_process_seconds": round(max(elapsed), 4),
              "swift_sha256": hashlib.sha256(swift.read_bytes()).hexdigest(),
              "rust_sha256": hashlib.sha256(rust.read_bytes()).hexdigest(),
              "storage": "memory-only; no grants", "scope": "Deterministic mutation smoke test; not coverage-guided fuzzing",
              "differences": differences, "budgets": budgets, "initialization_completed_before_case": True,
              "stdin_closed_only_after_sentinel": True}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(cases)} cases completed; {len(differences)} observable differences; no crash, hang or denied-secret disclosure")
    if differences:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
