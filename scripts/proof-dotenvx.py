#!/usr/bin/env python3
"""Prove the installed dotenvx engine with disposable fixtures, not Keychain custody."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

os.umask(0o077)
engine = shutil.which("dotenvx")
if not engine:
    raise SystemExit("Install dotenvx to run this optional engine proof.")
environment = {key: value for key, value in os.environ.items() if key in ("PATH", "HOME", "USER", "TMPDIR", "LANG")}
environment.update(DOTENVX_NO_ARMOR="true", DOTENVX_QUIET="true")
with tempfile.TemporaryDirectory(prefix="chain-dotenvx-proof-") as temporary:
    root = Path(temporary)
    source = root / ".env"
    source.write_text('CHAIN_FIXTURE="synthetic-only"\n')
    encrypted = subprocess.run([engine, "encrypt", "--no-native", "--no-armor", "-f", str(source)], cwd=root, env=environment, capture_output=True)
    assert encrypted.returncode == 0, "Engine encryption failed (diagnostics intentionally suppressed)"
    assert "encrypted:" in source.read_text()
    assert "synthetic-only" not in source.read_text()
    # This separate proof deliberately uses a disposable file key, never real credentials.
    result = subprocess.run([engine, "run", "--strict", "--no-native", "--no-armor", "-f", str(source), "--", "/usr/bin/printenv", "CHAIN_FIXTURE"], cwd=root, env=environment, capture_output=True)
    assert result.returncode == 0
    assert result.stdout.strip().endswith(b"synthetic-only")
    version = subprocess.check_output([engine, "--version"], env=environment, text=True).strip()
    print(json.dumps({"engine": "dotenvx", "version": version, "encryptionRoundTrip": "passed", "keychainCustody": "not-tested-by-this-proof"}))
