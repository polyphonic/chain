"""Run real Git and Gpg4win against a disposable worktree, key and KDBX."""
import os
from pathlib import Path
import re
import runpy
import select
import subprocess
import time
import unittest

fixtures = runpy.run_path(str(Path(__file__).with_name("windows-signers.test.py")))
BIN, MASTER = fixtures["BIN"], fixtures["MASTER"]
GIT = Path(r"C:\Program Files\Git\cmd\git.exe")


@unittest.skipUnless(os.name == "nt", "Requires Git for Windows and Gpg4win")
class Git(unittest.TestCase):
    helper = fixtures["Signers"]
    stop = helper.stop
    gpg = helper.gpg
    cli = helper.cli
    discover = helper.discover
    command = helper.command

    def setUp(self):
        self.helper.setUp(self)
        self.gpg("--quick-generate-key", "Fixture <fixture@example.invalid>", "ed25519", "cert", "1d")
        self.primary = self.discover("--json")["keys"][0]["fingerprint"]
        self.gpg("--quick-add-key", self.primary, "ed25519", "sign", "1d")
        self.signer = self.discover("--json")["keys"][1]["fingerprint"]
        self.gpg("--quick-add-key", self.primary, "ed25519", "sign", "1d")
        self.db = self.root / "Vault.kdbx"
        self.cli("db", "create", self.db)
        self.image = self.db.read_bytes()
        self.command(("link", "Review", "--fingerprint", self.signer, "--file", self.db))
        self.repo = self.root / "Work tree é"
        self.repo.mkdir()
        profile = self.root / "Profile"
        profile.mkdir()
        self.env = {k: v for k, v in self.env.items() if not k.upper().startswith("GIT_")}
        self.env.update(HOME=str(profile), USERPROFILE=str(profile), GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL="NUL", GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")
        self.git("init", "-q", "-b", "main", "--template=")
        self.git("config", "user.name", "Owner Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "gpg.program", "missing-program.exe")
        self.git("config", "gpg.format", "ssh")
        self.stage("Initial")
        self.args = [str(BIN), "git", "commit", "--key", "Review", "-m", "Update fixture", "--file", str(self.db)]

    def git(self, *args):
        proc = subprocess.run([GIT, *args], cwd=self.repo, env=self.env, stdin=subprocess.DEVNULL, timeout=10,
                              capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(proc.returncode, 0, "Fixture Git operation failed")
        return proc.stdout

    def stage(self, message):
        (self.repo / "example.txt").write_text(message + "\n", encoding="utf-8")
        self.git("add", "example.txt")

    def run_commit(self, mode="approve", change=None):
        from winpty import Backend, PtyProcess
        tree = self.git("write-tree").strip().decode()
        env = dict(self.env, GIT_DIR=str(self.root / "missing.git"), GIT_INDEX_FILE=str(self.root / "absent"),
                   GIT_AUTHOR_NAME="Caller override", GIT_CONFIG_COUNT="2")
        terminal = PtyProcess.spawn(self.args, env=env, dimensions=(50, 200), backend=Backend.ConPTY, cwd=str(self.repo))
        transcript = ""

        def expect(marker, send=None):
            nonlocal transcript
            deadline = time.monotonic() + (70 if mode == "timeout" else 20)
            while marker not in transcript:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([terminal.fileobj], [], [], remaining)[0]:
                    self.fail("Missing prompt: " + marker)
                try:
                    transcript += terminal.read(8192)
                except EOFError:
                    self.fail("Owner command ended before: " + marker)
                transcript = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", transcript)
                self.assertFalse(any(s in transcript for s in (MASTER, "PRIVATE KEY", "private-keys-v1.d", "Caller override")))
            if send is not None:
                terminal.write(send + "\r")

        try:
            expect("Master password:", "wrong" if mode == "password" else MASTER)
            expect("Key file path", "")
            if mode != "password":
                expect("Type ALLOW")
                for text in ["local hooks", self.signer, "Update fixture", "Work tree"]:
                    self.assertIn(text, transcript)
                terminal.write({"cancel": "\x1b", "queued": "ALLOW\rALLOW\r"}.get(mode, "ALLOW\r"))
            if mode not in ("password", "cancel", "queued", "invalid", "timeout"):
                transcript = ""
                expect("Type ALLOW")
                for text in ["Sign this exact Git commit", self.signer, self.primary, "refs/heads/main", "SHA-256:",
                             "Owner Fixture <fixture@example.invalid>", "Update fixture", "Parent:", tree]:
                    self.assertIn(text, transcript)
                if change:
                    change()
                terminal.write("\x1b" if mode == "deny" else "ALLOW\r")
            if mode == "approve":
                expect('"commit":')
                self.assertIn(self.git("rev-parse", "HEAD").strip().decode(), transcript)
            else:
                expect("Could not confirm the signed commit")
        finally:
            terminal.close(True)

    def verify(self):
        raw = self.git("cat-file", "commit", "HEAD")
        prefix, rest = raw.split(b"\ngpgsig-sha256 " if b"\ngpgsig-sha256 " in raw else b"\ngpgsig ")
        armor, suffix = rest.split(b"\n\n", 1)
        signature = self.root / "commit.asc"
        signature.write_bytes(armor.replace(b"\n ", b"\n") + b"\n")
        status = self.gpg("--status-fd=1", "--verify", signature, "-", data=prefix + b"\n\n" + suffix)
        valid, = [s for s in status.splitlines() if s.startswith(b"[GNUPG:] VALIDSIG ")]
        self.assertTrue(valid.split()[2] == self.signer.encode() and valid.split()[-1] == self.primary.encode())
        self.assertTrue(self.db.read_bytes() == self.image)
        self.assertEqual(self.git("config", "gpg.program").strip(), b"missing-program.exe")
        self.assertEqual(self.git("config", "gpg.format").strip(), b"ssh")

    def test_sha256_repository(self):
        self.repo = self.root / "Work tree SHA256"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main", "--template=", "--object-format=sha256")
        self.git("config", "user.name", "Owner Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "gpg.program", "missing-program.exe")
        self.git("config", "gpg.format", "ssh")
        self.stage("SHA-256 fixture")
        self.run_commit()
        self.verify()
        self.assertEqual(len(self.git("rev-parse", "HEAD").strip()), 64)

    def test_initial_and_single_parent(self):
        self.run_commit()
        self.verify()
        self.run_commit("invalid")
        self.stage("Second")
        self.run_commit()
        self.verify()
        self.assertEqual(self.git("rev-list", "--count", "HEAD").strip(), b"2")
        linked = self.root / "Work tree linked"
        self.git("worktree", "add", "-q", "-b", "main-linked", linked)
        self.repo = linked
        self.stage("Linked worktree")
        self.run_commit()
        self.verify()
        self.assertEqual(self.git("rev-list", "--count", "HEAD").strip(), b"3")

    def test_replaced_head_is_not_success(self):
        hooks = self.repo / ".git/hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "post-commit").write_bytes(b"#!/bin/sh\ngit symbolic-ref HEAD refs/heads/changed\n")
        self.run_commit("changed")
        self.assertEqual(self.git("symbolic-ref", "HEAD").strip(), b"refs/heads/changed")
        self.assertEqual(self.git("rev-list", "--count", "main").strip(), b"1")

    def test_parent_and_audit_rechecked_during_approval(self):
        self.run_commit()
        parent = self.git("rev-parse", "HEAD").strip().decode()
        self.stage("Second")
        other = self.git("commit-tree", "HEAD^{tree}", "-m", "Other parent").strip().decode()
        self.run_commit("changed", lambda: self.git("update-ref", "HEAD", other, parent))
        self.assertEqual(self.git("rev-parse", "HEAD").strip().decode(), other)
        history, = (self.catalog / "History Keys").glob("KeePass-*.key")
        self.run_commit("changed", lambda: history.rename(history.with_suffix(".saved")))
        self.assertEqual(self.git("rev-parse", "HEAD").strip().decode(), other)
        self.assertTrue(self.db.read_bytes() == self.image)

    def test_hook_timeout(self):
        hooks = self.repo / ".git/hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "pre-commit").write_bytes(b"#!/bin/sh\necho started >ran\nsleep 65\necho finished >ran\n")
        before = time.monotonic()
        self.run_commit("timeout")
        self.assertTrue(58 <= time.monotonic() - before < 70)
        self.assertEqual((self.repo / "ran").read_text().strip(), "started")
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")

    def test_reject_before_and_after_hooks(self):
        marker = self.repo / "ran"
        hooks = self.repo / ".git/hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "pre-commit").write_bytes(b"#!/bin/sh\necho yes >ran\n")
        for mode in ("cancel", "password"):
            self.run_commit(mode)
            self.assertFalse(marker.exists())
        self.run_commit("deny")
        self.assertTrue(marker.exists())
        self.run_commit("queued")
        (hooks / "commit-msg").write_bytes(b'#!/bin/sh\necho Changed >"$1"\n')
        self.run_commit("invalid")
        (hooks / "commit-msg").unlink()
        self.run_commit("changed", lambda: self.stage("Modified"))
        self.run_commit("changed", lambda: self.git("symbolic-ref", "HEAD", "refs/heads/other"))
        self.git("symbolic-ref", "HEAD", "refs/heads/main")
        self.run_commit("changed", lambda: self.db.write_bytes(b"changed"))
        self.db.write_bytes(self.image)
        link, = self.catalog.rglob("signers.v1.dat")
        self.run_commit("changed", link.unlink)
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")

    def test_pipes_only_cannot_approve(self):
        for args, env in [(self.args, self.env), (self.args + ["--stdin-json"], self.env),
                          ([BIN, "--status-fd=2", "-bsau", self.signer],
                           dict(self.env, CHAIN_GIT_SIGN="00000000-0000-4000-8000-000000000000"))]:
            result = subprocess.run(args, env=env, cwd=self.repo, timeout=5, input=b"ALLOW\rALLOW\r",
                                    capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
            self.assertTrue(result.returncode and not result.stdout and b"Master password" not in result.stderr)
        self.assertEqual(self.git("for-each-ref", "refs/heads"), b"")


if __name__ == "__main__":
    unittest.main()
