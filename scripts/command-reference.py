#!/usr/bin/env python3
"""Refresh the command and tool lists from built binaries. No vault access."""
import argparse
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/command-reference.md"


def catalog(binary, edition, check=False):
    data = json.loads(subprocess.check_output([binary, "help", "--json"], cwd=ROOT))
    assert data["edition"] == edition
    rows = {row["name"]: row for row in data["commands"]}
    assert len(rows) == len(data["commands"])
    if check:
        for name, row in rows.items():
            assert row["path"] == name.split(), name
            assert all(flag in row["usage"] for flag in row["flags"]), name
            page = json.loads(subprocess.check_output([binary, "help", *row["path"], "--json"], cwd=ROOT))
            assert page["edition"] == edition and row in page["commands"], (edition, name)
    return rows


def tools(mode, scoped=False):
    caps = {"experimental": {"chain/scoped-read": {"version": "1"}}} if scoped else {}
    frames = [
        {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
         "clientInfo": {"name": "command-reference", "version": "1"}, "capabilities": caps}},
        {"method": "notifications/initialized"},
        {"id": 2, "method": "tools/list"},
    ]
    with subprocess.Popen([".build/debug/ChainMCPFixture", mode], cwd=ROOT, text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
        try:
            for frame in frames:
                print(json.dumps({"jsonrpc": "2.0", **frame}), file=client.stdin, flush=True)
                if "id" in frame:
                    response = json.loads(client.stdout.readline())
                    assert response["id"] == frame["id"] and "result" in response
            return {t["name"]: t["inputSchema"] for t in response["result"]["tools"]}
        finally:
            client.stdin.close()
            client.wait(timeout=5)


def parameter(key, spec, required):
    kind = spec.get("format", spec["type"])
    if "enum" in spec:
        kind = "category below"
    elif "maximum" in spec:
        kind += f" {spec['minimum']} to {spec['maximum']}"
    elif "maxLength" in spec:
        kind += f", {spec.get('minLength', 0)} to {spec['maxLength']} UTF-8 bytes"
    return f"`{key}` ({'required' if key in required else 'optional'}, {kind})"


def render(check=False):
    mac = catalog("dist/chain", "macos", check)
    portable = catalog("dist/chain-tui", "portable", check)
    assert portable.keys() <= mac.keys()
    normal, git = tools("automatic"), tools("git-only")
    assert set(normal) == {"chain_list", "chain_read", "chain_audit"}
    assert set(git) == {"chain_git_commit"}
    passes = {}
    for operation in ["aws-identity", "https-basic", "vercel-project", "neon-project", "gcp-project"]:
        profile = tools("pass-" + operation)
        assert set(profile) == {"chainpass_" + operation.replace("-", "_")}
        passes.update(profile)
    assert tools("automatic", scoped=True) == {"chain_read": normal["chain_read"]}
    categories = normal["chain_list"]["properties"]["category"]["enum"]
    # The owner can browse the archive. The agent's chain_list schema omits it.
    owner = json.loads(subprocess.check_output(["dist/chain", "capabilities", "--json"], cwd=ROOT))["categories"]
    assert owner.count("archived") == 1 and [c for c in owner if c != "archived"] == categories
    lines = [f"The Mac catalog has {len(mac)} commands. The portable catalog has {len(portable)}, "
             f"including {sum(k.startswith('db ') for k in portable)} database commands. "
             "These counts exclude aliases and startup shortcuts.",
             "", "### MCP arguments", ""]
    for name, schema in {**normal, **git, **passes}.items():
        assert schema["additionalProperties"] is False
        args = [parameter(k, v, schema.get("required", [])) for k, v in schema["properties"].items()]
        lines.append(f"- `{name}`: " + ("; ".join(args) if args else "empty object `{}`") + ".")
    lines += ["", "### Categories", "", ", ".join(f"`{v}`" for v in categories) + ".",
              "", "These are the `chain_list` filters. The owner CLI also recognizes `archived`.",
              "", "### CLI by task", "",
              "Entries marked **Both** accept the same syntax on Mac and portable builds. "
              "Unmarked entries require the Mac CLI. See [file vaults](#file-vaults) for clipboard requirements."]
    group = None
    for name, row in mac.items():
        if row["group"] != group:
            group = row["group"]
            lines += ["", f"#### {group}", ""]
        other = portable.get(name)
        shared = other and other["usage"] == row["usage"]
        prefix = "**Both** " if shared else ""
        alias = f" Alias: `chain {row['shortcut']}`." if row.get("shortcut") else ""
        lines.append(f"- {prefix}`{row['usage']}`: {row['summary']}.{alias}")
        if other and not shared:
            lines.append(f"- **Portable** `{other['usage']}`: {other['summary']}.")
    return "\n".join(lines).strip()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    text = DOC.read_text()
    start, end = "<!-- catalog:start -->", "<!-- catalog:end -->"
    before, rest = text.split(start)
    _, after = rest.split(end)
    updated = before + start + "\n\n" + render(args.check) + "\n\n" + end + after
    if args.check:
        if text != updated:
            raise SystemExit("Command reference is stale. Run python3 scripts/command-reference.py")
    else:
        DOC.write_text(updated)
