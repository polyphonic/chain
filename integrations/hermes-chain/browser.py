from contextlib import contextmanager
from contextvars import ContextVar
import re

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultItemMeta, normalize_origin

from .client import command, read_fields, uuid_text


class ChainLogins(LoginBackend):
    name = "chain"
    prefix = "chain:"
    display_name = "Chain"

    def __init__(self):
        self._active = ContextVar("chain_fill", default=None)

    @staticmethod
    def _configuration():
        from hermes_cli.config import load_config_readonly

        return load_config_readonly().get("vault", {}).get("chain", {})

    def _snapshot(self):
        cfg = self._configuration()
        rows = {}
        if cfg.get("enabled") is not True:
            return None, rows
        argv = command(cfg, "hermes-fill", no_prompt=False)
        for item, origin in cfg.get("logins", {}).items():
            # Bind one owner-configured DNS origin (no URL paths, userinfo,
            # wildcards, queries or lookalike suffix matching).
            if not isinstance(origin, str) or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]+)?", origin):
                raise ValueError("Expected an exact HTTPS origin.")
            origin = normalize_origin(origin)
            handle = f"chain:{cfg['backend']}:{uuid_text(cfg['vault_id'])}:{uuid_text(item)}"
            rows[handle] = VaultItemMeta(id=handle, kind="login", label=origin, origin=origin,
                                         allowed_origins=(origin,), created_at="")
        return argv, rows

    @contextmanager
    def fill_context(self):
        token = self._active.set(self._snapshot())
        try:
            yield
        finally:
            self._active.reset(token)

    def list_items(self):
        return list(self._snapshot()[1].values())

    def get_meta(self, handle):
        return (self._active.get() or self._snapshot())[1].get(handle)

    def resolve_password(self, handle):
        snapshot = self._active.get()
        if snapshot is None or handle not in snapshot[1]:
            raise ValueError("An origin-checked Chain fill is required.")
        return read_fields(snapshot[0], {"login": (handle.rsplit(":", 1)[1], "password")},
                           timeout=45)["login"]
