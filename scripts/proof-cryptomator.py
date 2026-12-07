#!/usr/bin/env python3
"""Exercise an explicitly supplied upstream engine using disposable synthetic files.

Authenticate the engine distribution separately before running. This neither
downloads nor installs an engine, mounts a filesystem, nor accesses Chain custody.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "chain-synthetic-file-vault-proof-only"
MOUNTER = "org.cryptomator.frontend.webdav.mount.FallbackMounter"
PAYLOAD = bytes(i % 251 for i in range(131073))


def digest_tree(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(base, name, method="GET", data=None, headers=None):
    url = base + urllib.parse.quote(name)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(urllib.request.Request(url, data=data, method=method, headers=headers or {}), timeout=10) as response:
            return response.status, response.read(262144)
    except urllib.error.HTTPError as error:
        with error:
            return error.code, error.read(262144)


class Engine:
    def __init__(self, executable, vault, log, password=PASSWORD):
        self.lines, self.events = [], queue.Queue()
        allowed = {key: value for key, value in os.environ.items()
                   if key in {"HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG", "LC_ALL", "TERM"}}
        self.process = subprocess.Popen([str(executable), "unlock", "--password:stdin",
            "--mounter=" + MOUNTER, "--loopbackPort=0", str(vault)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=allowed, start_new_session=True)
        def read():
            with log.open("w") as output:
                for line in self.process.stdout:
                    output.write(line); output.flush()
                    self.lines.append(line); self.events.put(line)
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()
        try:
            self.process.stdin.write(password + "\n"); self.process.stdin.close()
        except BaseException:
            self.close()
            raise

    def ready(self):
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                line = self.events.get(timeout=0.1)
            except queue.Empty:
                if self.process.poll() is not None:
                    break
                continue
            match = re.search(r"http://(?:localhost|127\.0\.0\.1):\d+/[a-zA-Z0-9-]+", line)
            if match:
                parsed = urllib.parse.urlsplit(match.group())
                listeners = subprocess.check_output(["/usr/sbin/lsof", "-nP", "-a", "-p",
                    str(self.process.pid), "-iTCP", "-sTCP:LISTEN", "-Fn"], text=True, timeout=5)
                addresses = [row[1:] for row in listeners.splitlines() if row.startswith("n")]
                assert addresses and all(address == "127.0.0.1:" + str(parsed.port) for address in addresses), addresses
                # Avoid proxies and ambiguous IPv6 resolution; preserve the random vault path.
                self.url = f"http://127.0.0.1:{parsed.port}{parsed.path}/"
                return self.url
        raise RuntimeError("Synthetic WebDAV server did not become ready; inspect its private log")

    def refused(self):
        code = self.process.wait(timeout=25)
        self.reader.join(timeout=3)
        assert code != 0 and not any("http://localhost:" in line or "http://127.0.0.1:" in line for line in self.lines)

    def close(self, abrupt=False):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL if abrupt else signal.SIGTERM)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)
            raise RuntimeError("Upstream process needed forced cleanup")
        self.reader.join(timeout=3)
        assert not self.reader.is_alive(), "Engine output reader did not stop"
        self.process.stdout.close()
        return self.process.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--jdk", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    engine, jdk, output = args.engine.resolve(strict=True), args.jdk.resolve(strict=True), args.output.absolute()
    if not output.is_relative_to(ROOT / ".build"):
        parser.error("Output must be a new directory under this repository's ignored .build")
    os.umask(0o077)
    output.mkdir(parents=False, exist_ok=False)
    classes = output / "classes"; classes.mkdir()
    app = engine.parent.parent / "app"
    classpath = os.pathsep.join(map(str, [app / "mods/*", app / "*"]))
    subprocess.run([str(jdk / "bin/javac"), "--release", "21", "-cp", classpath,
                    "-d", str(classes), str(ROOT / "Tests/CryptomatorFixture.java")], check=True, timeout=30)
    def fixture(mode, vault):
        with (output / (mode + ".log")).open("w") as log:
            subprocess.run([str(jdk / "bin/java"), "-cp", str(classes) + os.pathsep + classpath,
                            "CryptomatorFixture", mode, str(vault)], input=PASSWORD + "\n",
                           text=True, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=30)
    @contextlib.contextmanager
    def running(vault, name, password=PASSWORD):
        instance = Engine(engine, vault, output / (name + ".log"), password)
        try:
            yield instance
        finally:
            instance.close()
    results = []
    def passed(name):
        results.append(name); print("PASS " + name, flush=True)
    vault = output / "synthetic-vault"
    fixture("create", vault)
    passed("create format-8 vault with upstream public APIs")
    original = digest_tree(vault)
    with running(vault, "wrong-password", "synthetic-wrong-password") as process:
        process.refused()
    assert digest_tree(vault) == original
    passed("wrong password refused before serving; encrypted bytes unchanged")
    broken = output / "broken-config"; shutil.copytree(vault, broken)
    config = broken / "vault.cryptomator"; config.write_bytes(b"synthetic-invalid-config")
    original_broken = digest_tree(broken)
    with running(broken, "corrupt-config") as process:
        process.refused()
    assert digest_tree(broken) == original_broken
    passed("corrupt config refused before serving; encrypted bytes unchanged")
    with running(vault, "webdav") as process:
        base = process.ready()
        assert request(base, "from-upstream.txt") == (200, b"Chain synthetic upstream fixture\n")
        assert request(base, "synthetic café.txt") == (200, b"Unicode filename fixture\n")
        passed("loopback-only WebDAV reads upstream ASCII and Unicode files")
        assert request(base, "from-webdav.bin", "PUT", PAYLOAD)[0] in {201, 204}
        assert request(base, "from-webdav.bin") == (200, PAYLOAD)
        passed("131073-byte WebDAV write/read retains exact bytes")
        assert request(base, "temporary.txt", "PUT", b"synthetic rename and delete")[0] in {201, 204}
        assert request(base, "temporary.txt", "MOVE", headers={"Destination": base + "moved.txt"})[0] in {201, 204}
        assert request(base, "moved.txt", "DELETE")[0] == 204
        assert request(base, "moved.txt")[0] == 404
        passed("WebDAV move and delete persist")
    fixture("verify", vault)
    passed("upstream public API independently reads WebDAV-written bytes after shutdown")
    with running(vault, "reopen") as process:
        base = process.ready()
        assert request(base, "from-webdav.bin") == (200, PAYLOAD)
        assert request(base, "interrupted.bin", "PUT", PAYLOAD)[0] in {201, 204}
        process.close(abrupt=True)
    with running(vault, "after-interruption") as process:
        base = process.ready()
        assert request(base, "from-webdav.bin") == (200, PAYLOAD)
        assert request(base, "interrupted.bin") == (200, PAYLOAD)
    passed("completed writes survive abrupt engine termination and reopening")
    corrupt = output / "corrupt-content"; shutil.copytree(vault, corrupt)
    for file in (corrupt / "d").rglob("*"):
        if file.is_file() and file.suffix == ".c9r":
            data = bytearray(file.read_bytes()); data[-1] ^= 1; file.write_bytes(data)
    with running(corrupt, "corrupt-content") as process:
        base = process.ready()
        code, body = request(base, "from-upstream.txt")
        assert code >= 400 and body != b"Chain synthetic upstream fixture\n"
    passed("tampered encrypted content fails instead of returning original plaintext")
    report = {"schema": 1, "synthetic_only": True, "native_custody_accessed": False,
              "filesystem_mounted": False, "engine_sha256": hashlib.sha256(engine.read_bytes()).hexdigest(),
              "passed": results, "count": len(results),
              "limitations": ["No Chain owner-session or Keychain acceptance", "No FUSE or busy-unmount proof",
                              "SIGTERM exit 143 is not proof of graceful unmount", "No native Intel hardware or mobile proof"]}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(results)} checks passed; private evidence: {output / 'report.json'}")


if __name__ == "__main__":
    main()
