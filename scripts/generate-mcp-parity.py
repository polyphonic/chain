#!/usr/bin/env python3
"""Write synthetic MCP session corpora (stdlib only). The golden responses
were recorded from the retired Swift engine and are frozen; the Rust MCP core
must reproduce them.
Tool calls run against an empty synthetic store, so outcomes are deterministic."""
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "Tests/Fixtures/parity/mcp.input.json"
rng = random.Random(20261112)
init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "synthetic", "version": "1"}}}
ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
call = lambda i, name, args=None, **extra: {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": dict({"name": name, **({} if args is None else {"arguments": args})}, **extra)}
frames = [
    init, ready, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, {"jsonrpc": "2.0", "id": "s", "method": "ping"},
    call(3, "chain_list"), call(4, "chain_list", {"search": "x", "category": "password"}), call(5, "chain_list", {"category": "nope"}),
    call(6, "chain_list", {"search": 1}), call(7, "chain_list", {"other": 1}), call(8, "chain_list", {"search": "s" * 257}),
    call(9, "chain_read", {"id": "6F9619FF-8B86-D011-B42D-00C04FC964FF", "field": "username"}), call(10, "chain_read", {"id": "bad", "field": "u"}),
    call(11, "chain_read", {"id": "6F9619FF-8B86-D011-B42D-00C04FC964FF"}), call(12, "chain_read", {"id": "6F9619FF-8B86-D011-B42D-00C04FC964FF", "field": ""}),
    call(13, "chain_read", {"id": "6F9619FF-8B86-D011-B42D-00C04FC964FF", "field": "f" * 65}), call(14, "chain_audit", {"x": 1}),
    call(15, "chain_grant", {}), call(16, "chain_list", [1]), {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {}},
    {"jsonrpc": "2.0", "id": 18, "method": "tools/call", "params": {"name": "chain_list", "extra": 1}}, {"jsonrpc": "2.0", "id": 19, "method": "tools/list", "params": {"cursor": "x"}},
    {"jsonrpc": "2.0", "id": 20, "method": "resources/list"}, {"jsonrpc": "2.0", "id": 21, "method": "initialize", "params": init["params"]},
    {"jsonrpc": "2.0", "id": True, "method": "ping"}, {"jsonrpc": "2.0", "id": 1.5, "method": "ping"}, {"jsonrpc": "2.0", "id": 9007199254740992, "method": "ping"},
    {"jsonrpc": "2.0", "id": "i" * 257, "method": "ping"}, {"jsonrpc": "1.0", "id": 22, "method": "ping"}, {"jsonrpc": "2.0", "id": 23},
    {"jsonrpc": "2.0", "id": 24, "method": "ping", "params": [1]}, [1, 2], {"jsonrpc": "2.0", "id": None, "method": "ping"},
    {"jsonrpc": "2.0", "id": 2.0, "method": "ping"}, {"jsonrpc": "2.0", "id": "a/b\"\\", "method": "ping"}, {"jsonrpc": "2.0", "id": -7, "method": "ping"},
]
raw = ["not json", "", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",}", "{\"a\":1,\"a\":2}"]
sessions = []
sessions.append([json.dumps(f) for f in frames] + raw)
# Before initialization and partial handshakes.
sessions.append([json.dumps(f) for f in [call(1, "chain_list"), {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, init, call(3, "chain_list"),
                                         {"jsonrpc": "2.0", "method": "notifications/initialized", "params": [1]}, call(4, "chain_list"), ready, call(5, "chain_list")]])
sessions.append([json.dumps(f) for f in [dict(init, params=dict(init["params"], protocolVersion="2024-01-01")), ready, call(2, "chain_list")]])
sessions.append([json.dumps(f) for f in [dict(init, params={"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "x"}}), init, ready]])
# Randomized frames built from the pieces above.
for _ in range(25):
    sessions.append([json.dumps(rng.choice(frames)) if rng.random() < 0.9 else rng.choice(raw) for _ in range(rng.randint(3, 12))])
# Each page-argument case gets a fresh budget and initialized empty store.
for args in [{"includeFields": True}, {"includeFields": False}, {"limit": 1, "includeFields": True},
             {"limit": 1, "includeFields": False}, {"limit": 1, "includeFields": 1}, {"limit": 1, "includeFields": None},
             {"limit": 1, "includeFields": "true"}, {"limit": 1}, {"limit": 100}, {"limit": 1.0}, {"limit": 0}, {"limit": 101},
             {"limit": True}, {"limit": None}, {"limit": "1"}, {"limit": 1.5},
             {"limit": 2, "cursor": "AAAAAAAA-0000-0000-0000-000000000001"},
             {"limit": 2, "cursor": "aaaaaaaa-0000-0000-0000-000000000001"},
             {"cursor": "AAAAAAAA-0000-0000-0000-000000000001"},
             {"limit": 2, "cursor": None}, {"limit": 2, "cursor": "invalid"}]:
    sessions.append([json.dumps(f) for f in [init, ready, call(2, "chain_list", args)]])
OUT.write_text(json.dumps({"version": 1, "sessions": sessions}, indent=1) + "\n")
print(f"Wrote {len(sessions)} synthetic MCP sessions to {OUT.relative_to(ROOT)}")
