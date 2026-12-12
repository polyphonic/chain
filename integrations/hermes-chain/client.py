"""A private stdio client. Only the Chain agent interface is reachable."""
import json
import os
from pathlib import Path
import re
import subprocess
from threading import Timer
from uuid import UUID

from agent.secret_sources import base
from agent.secret_sources.base import ErrorKind

SCOPED_READ = "io.polyphonic.chain/scoped-read"


def _provider_env():
    if hasattr(base, "build_minimal_provider_env"):
        return base.build_minimal_provider_env()
    # Older SecretSource v1 hosts expose the per-fetch view but not the filter.
    source = base.get_source_environment()
    keys = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "APPDATA", "LOCALAPPDATA",
            "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "XDG_CONFIG_HOME",
            "XDG_DATA_HOME", "XDG_RUNTIME_DIR")
    return {key: source[key] for key in keys if key in source} | {"NO_COLOR": "1"}


class ChainError(Exception):
    def __init__(self, kind):
        self.kind = kind
        super().__init__("Chain could not supply the requested field.")


def uuid_text(value):
    if not isinstance(value, str):
        raise ValueError
    canonical = str(UUID(value))
    if canonical != value.lower():
        raise ValueError
    return canonical


def reference(value):
    if not isinstance(value, str):
        raise ValueError
    item, sep, field = value.partition("/")
    if not sep or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", field):
        raise ValueError
    return uuid_text(item), field


def command(cfg, agent, *, no_prompt):
    binary = cfg.get("binary")
    if not isinstance(binary, str) or not os.path.isabs(binary):
        raise ChainError(ErrorKind.NOT_CONFIGURED)
    if not Path(binary).is_file() or not os.access(binary, os.X_OK):
        raise ChainError(ErrorKind.BINARY_MISSING)
    vault = uuid_text(cfg.get("vault_id"))
    if cfg.get("backend") == "kdbx":
        args = ["mcp", "--kdbx-vault", vault]
    elif cfg.get("backend") == "keychain":
        args = ["--vault", vault, "mcp"]
    else:
        raise ValueError
    return [binary, *args, "--agent", agent] + (["--no-prompt"] if no_prompt else [])


def _send(pipe, method, params, sequence=None):
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if sequence is not None:
        message["id"] = sequence
    pipe.write(json.dumps(message).encode() + b"\n")
    pipe.flush()


def _result(pipe, sequence):
    line = pipe.readline(1_048_578)
    if not line.endswith(b"\n") or len(line) > 1_048_577:
        raise ChainError(ErrorKind.INTERNAL)
    reply = json.loads(line)
    if reply.get("jsonrpc") != "2.0" or reply.get("id") != sequence or "error" in reply:
        raise ChainError(ErrorKind.INTERNAL)
    return reply["result"]


def read_fields(argv, mappings, *, timeout):
    """Keep stdin open through each response: Chain cancels disclosure on EOF.

    One deadline covers the whole batch, including a stalled provider. No
    response body, child stderr or environment value is used as a diagnostic.
    """
    with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=_provider_env()) as proc:
        timer = Timer(timeout, proc.kill)
        timer.start()
        try:
            version = "2025-11-25"
            profile = {"version": "1"}
            _send(proc.stdin, "initialize", {"protocolVersion": version,
                  "capabilities": {"experimental": {SCOPED_READ: profile}},
                  "clientInfo": {"name": "hermes-chain", "version": "1"}}, 1)
            response = _result(proc.stdout, 1)
            if (response.get("protocolVersion") != version
                    or response.get("capabilities", {}).get("experimental", {}).get(SCOPED_READ) != profile):
                raise ChainError(ErrorKind.INTERNAL)
            _send(proc.stdin, "notifications/initialized", {})
            values = {}
            for seq, (name, (item, field)) in enumerate(mappings.items(), start=2):
                _send(proc.stdin, "tools/call", {"name": "chain_read",
                      "arguments": {"id": item, "field": field}}, seq)
                result = _result(proc.stdout, seq)
                if result.get("isError"):
                    raise ChainError(ErrorKind.AUTH_FAILED)
                (part,) = result["content"]
                if part["type"] != "text":
                    raise ChainError(ErrorKind.INTERNAL)
                value = json.loads(part["text"])["value"]
                if not isinstance(value, str) or not value or "\0" in value:
                    raise ChainError(ErrorKind.EMPTY_VALUE)
                values[name] = value
            return values
        finally:
            timer.cancel()
            timer.join()
            # EOF lets the transport finish the disclosure and exit normally.
            try:
                proc.stdin.close()
                proc.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()
