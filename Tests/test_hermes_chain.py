"""Run with Hermes' Python and its test kit on PYTHONPATH (see the plugin README)."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from tests.secret_sources.conformance import SecretSourceConformance
from tests.tools.test_browser_vault_plugin_isolation import page

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


plugin = load("chain_hermes_test_plugin", ROOT / "integrations/hermes-chain/__init__.py")


class TestSource(SecretSourceConformance):
    @pytest.fixture
    def source(self):
        return plugin.ChainSource()


def test_plugin_refuses_unnegotiated_backend_before_sending_field_reference(tmp_path):
    from chain_hermes_test_plugin.client import ChainError, read_fields

    # A legacy server supports the same MCP version but not the scoped-read profile.
    after_init = tmp_path / "after-init"
    server = """
import json, sys
request = json.loads(sys.stdin.readline())
print(json.dumps({"jsonrpc": "2.0", "id": request["id"],
                  "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}), flush=True)
with open(sys.argv[1], "w") as log:
    log.write(sys.stdin.read())
"""
    with pytest.raises(ChainError):
        read_fields([sys.executable, "-c", server, str(after_init)],
                    {"TEST": ("00000000-0000-4000-8000-000000000042", "value")}, timeout=5)
    assert after_init.read_text() == ""


def test_local_plugin_discovery(tmp_path, monkeypatch):
    from agent.secret_sources.registry import list_plugin_sources
    from agent.vault_backend_registry import enabled_plugin_backends
    from hermes_cli.plugins import PluginManager
    from hermes_constants import reset_hermes_home_override, set_hermes_home_override

    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    token = set_hermes_home_override(tmp_path)
    manager = PluginManager(scope_key=str(tmp_path))
    try:
        shutil.copytree(ROOT / "integrations/hermes-chain", tmp_path / "plugins/hermes-chain")
        (tmp_path / "config.yaml").write_text("plugins:\n  enabled: [hermes-chain]\n")
        manager.discover_and_load()
        assert any(s.name == "chain" for s in list_plugin_sources())
        assert not any(b.name == "chain" for b in enabled_plugin_backends({"chain": {"enabled": True}}))
    finally:
        manager.unload()
        reset_hermes_home_override(token)


@pytest.mark.parametrize("backend, expected", [
    ("keychain", "--vault {vault} mcp"),
    ("keepass", "mcp --db {vault}"),
])
def test_startup_against_chain_stdio(tmp_path, backend, expected):
    fixture = Path(os.environ.get("CHAIN_MCP_FIXTURE", ROOT / ".build/debug/ChainMCPFixture")).resolve()
    assert fixture.is_file(), "Build ChainMCPFixture before running the adapter suite"
    item = "00000000-0000-0000-0000-000000000042"
    vault = "00000000-0000-4000-8000-000000000001"
    launcher = tmp_path / "fixture"
    launcher.write_text('#!/bin/sh\n[ "$*" = "' + expected.format(vault=vault) +
                        ' --agent hermes-startup --no-prompt" ] || exit 1\nexec ' +
                        shlex.quote(str(fixture)) + ' automatic\n')
    launcher.chmod(0o700)
    source = plugin.ChainSource()
    cfg = dict(enabled=True, binary=str(launcher), backend=backend, vault_id=vault,
               env={"SYNTHETIC_KEY": item + "/value"})
    assert source.fetch(cfg, tmp_path).secrets == {"SYNTHETIC_KEY": "synthetic-mcp-secret"}
    cfg["env"]["UNGRANTED"] = item + "/username"
    denied = source.fetch(cfg, tmp_path)
    assert not denied.ok and not denied.secrets


@pytest.fixture
def vault(tmp_path, request, monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("Use an isolated Linux PTY for sharing. A fresh Mac vault denies agent access.")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    home = tmp_path / "chain"
    monkeypatch.setenv("CHAIN_HOME", str(home))
    proof = load("chain_owner_terminal_test", ROOT / "Tests/rust-vault-selection.test.py")
    proof.VaultSelection.setUpClass()
    owner = proof.Terminal(home)

    def enter(prompt, answer=""):
        owner.expect(prompt)
        owner.line(answer)

    try:
        owner.create(tmp_path / "fixture.kdbx")
        item = re.search(rb"Entry ([0-9a-f-]{36})", owner.output)[1].decode()
        catalog = json.loads((home / "vault-catalog.json").read_text())
        cfg = {"enabled": True, "backend": "keepass", "binary": str(proof.BINARY),
               "vault_id": catalog["selected"]}
        for label, field, approval in [("hermes-startup", "username", "1"),
                                       ("hermes-startup", "password", "2"),
                                       ("hermes-fill", "password", "1")]:
            owner.menu("Agent permissions")
            owner.factors()
            owner.menu("Grant one field")
            owner.menu("Synthetic login")
            owner.menu(field)
            enter("Agent launcher name: ", label)
            enter("(1–1440): ", getattr(request, "param", "10"))
            mode = "Automatic" if approval == "1" else "Ask on each read"
            owner.menu(mode)
            owner.expect("Launcher (unverified): " + label)
            owner.expect("Field: " + field)
            owner.notice("Approval: " + mode)
            enter("Type GRANT to confirm: ", "GRANT")
            owner.notice("Granted ")

        def share(label):
            owner.menu("Open agent sharing window")
            owner.factors()
            enter("Exact agent launcher name: ", label)
            owner.expect("MCP command: ")

        def revoke(label):
            owner.menu("Agent permissions")
            owner.factors()
            owner.menu("Revoke by agent")
            enter("Agent launcher name: ", label)
            for _ in range(2):
                # The grant review displays canonical uppercase item IDs.
                owner.notice(item.upper())
            enter("Type REVOKE to confirm: ", "REVOKE")
            owner.notice("Revoked ")

        yield cfg, item, share, revoke, owner, proof.SECRET.decode()
    finally:
        owner.close()


def test_owner_to_hermes(vault, tmp_path, monkeypatch, caplog, page):
    from agent.vault_backends.plugin import PluginLoginBackend
    from chain_hermes_test_plugin.browser import ChainLogins
    from tools import browser_vault_tool
    from tools.browser_vault_context import snapshot_refusal

    cfg, item, share, revoke, owner, expected = vault
    source = plugin.ChainSource()

    def fetch(*fields):
        return source.fetch(dict(cfg, env={f.upper(): f"{item}/{f}" for f in fields}), tmp_path)

    share("hermes-startup")
    assert fetch("username").secrets == {"USERNAME": "synthetic-user"}
    denied = fetch("username", "password")
    assert not denied.ok and not denied.secrets
    assert not fetch("notes").ok
    from chain_hermes_test_plugin.client import ChainError, command, read_fields

    # A prompt-required grant still offers native approval in interactive mode.
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(read_fields, command(cfg, "hermes-startup", no_prompt=False),
                              {"test": (item, "password")}, timeout=15)
        owner.expect("Press y for device approval")
        assert owner.output.count(b"Press y for device approval") == 1
        os.write(owner.master, b"n")
        with pytest.raises(ChainError):
            pending.result()
    os.write(owner.master, b"q")
    revoke("hermes-startup")
    share("hermes-startup")
    denied = fetch("username")
    assert not denied.ok and not denied.secrets
    os.write(owner.master, b"q")
    share("hermes-fill")
    origin = "https://fixture.example"
    backend = ChainLogins()
    settings = dict(cfg, logins={item: origin})
    monkeypatch.setattr(backend, "_configuration", lambda: settings)
    wrapped = PluginLoginBackend("chain", backend)
    [meta] = wrapped.list_items()
    assert expected not in repr(meta)
    # Exercise Hermes' actual fill and result redaction with a synthetic
    # password field. Only the page boundary is simulated; no CDP or real login.
    monkeypatch.setattr(browser_vault_tool, "_typing_channel", lambda task: (None, None, None))
    monkeypatch.setattr("agent.redact._REDACT_ENABLED", True)
    settings["logins"][item] = "https://other.example"
    with wrapped.fill_context():
        assert snapshot_refusal(wrapped, meta.id, meta, origin)
    settings["logins"][item] = origin
    with wrapped.fill_context():
        # A subsequent profile/config change cannot redirect this in-flight fill.
        settings["logins"].clear()
        settings["binary"] = "/no/such/binary"
        assert snapshot_refusal(wrapped, meta.id, meta, "https://other.example")
        assert snapshot_refusal(wrapped, meta.id, meta, origin) is None
        reply = browser_vault_tool._fill_bound_page(wrapped, meta.id, meta, origin, "synthetic", "12345678")
    assert json.loads(reply)["success"]
    assert any(expected in js for js in page.secret_evals)
    assert expected not in reply and expected not in caplog.text
    os.write(owner.master, b"q")
    owner.expect("Select   Enter Open")
    settings.update(cfg, logins={item: origin})
    with wrapped.fill_context(), pytest.raises(RuntimeError, match="login backend failed"):
        wrapped.resolve_password(meta.id)


@pytest.mark.skipif(os.environ.get("CHAIN_TEST_GRANT_EXPIRY") != "1", reason="requires one real minute")
@pytest.mark.parametrize("vault", ["1"], indirect=True)
def test_open_window_refuses_after_grant_expires(vault, tmp_path):
    cfg, item, share, _, owner, _ = vault
    share("hermes-startup")
    source = plugin.ChainSource()
    mapping = dict(cfg, env={"TEST_USERNAME": f"{item}/username"})
    assert source.fetch(mapping, tmp_path).ok
    # Keep the five-minute owner window open beyond the one-minute grant.
    time.sleep(61)
    denied = source.fetch(mapping, tmp_path)
    assert not denied.ok and not denied.secrets
    os.write(owner.master, b"q")
    owner.expect("Select   Enter Open")
    assert b"Press y for device approval" not in owner.output
