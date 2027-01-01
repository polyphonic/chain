"""Exercise owner-only Gpg4win links in an isolated ConPTY and a disposable home."""
import json
import os
from pathlib import Path
import re
import runpy
import select
import subprocess
import time
import unittest

fixtures = runpy.run_path(str(Path(__file__).with_name("windows-discovery.test.py")))
BIN = fixtures["BIN"]
helper = fixtures["Discovery"]
MASTER = "Synthetic owner factor only"


@unittest.skipUnless(os.name == "nt", "Windows and Gpg4win required")
class Signers(unittest.TestCase):
    setUp = helper.setUp
    stop = helper.stop
    gpg = helper.gpg
    discover = helper.discover

    def cli(self, *args, reject=False):
        result = subprocess.run([BIN, *args, "--stdin-json"], env=self.env, cwd=self.root, timeout=20,
                                input=json.dumps(dict(masterPassword=MASTER)).encode(),
                                capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertFalse(any(s in result.stdout + result.stderr for s in (MASTER.encode(), b"PRIVATE KEY")))
        if reject:
            self.assertTrue(result.returncode and not result.stdout)
            return
        self.assertTrue(result.returncode == 0 and not result.stderr)
        return json.loads(result.stdout)

    def command(self, args, mode="approve", before=None):
        from winpty import Backend, PtyProcess
        terminal = PtyProcess.spawn([str(BIN), "key", *map(str, args)], env=self.env,
                                    dimensions=(42, 180), backend=Backend.ConPTY, cwd=str(self.root))
        transcript = ""

        def expect(marker, send=None):
            nonlocal transcript
            end = time.monotonic() + 15
            while marker not in re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", transcript):
                left = end - time.monotonic()
                if left <= 0 or not select.select([terminal.fileobj], [], [], left)[0]:
                    self.fail("Missing signing link prompt: " + marker)
                try:
                    transcript += terminal.read(8192)
                except EOFError:
                    self.fail("Owner command ended early: " + marker)
                self.assertFalse(any(s in transcript for s in (MASTER, "PRIVATE KEY", "private-keys-v1.d")))
            if send is not None:
                terminal.write(send + "\r")

        try:
            expect("Master password:", "wrong" if mode == "password" else MASTER)
            expect("Key file path", "\rALLOW" if mode == "queued" else "")
            if mode not in ("password", "queued", "invalid"):
                expect("Type ALLOW")
                if before:
                    before()
                terminal.write({"cancel": "\x1b", "deny": "NO\r"}.get(mode, "ALLOW\r"))
            if mode == "approve":
                expect('"removed":' if args[0] == "unlink" else '"revision":')
            else:
                expect("Could not complete the signing link request")
        finally:
            terminal.close(True)

    def test_review_recheck_restart_and_remove(self):
        self.gpg("--quick-generate-key", "Chain Fixture <fixture@example.invalid>", "ed25519", "cert", "1d")
        primary = self.discover("--json")["keys"][0]["fingerprint"]
        self.gpg("--quick-add-key", primary, "ed25519", "sign", "1d")
        signing = self.discover("--json")["keys"][1]["fingerprint"]
        self.gpg("--quick-add-key", primary, "ed25519", "sign", "1d")
        second = self.discover("--json")["keys"][2]["fingerprint"]
        public = self.gpg("--export", primary)
        db = self.root / "Test vault.kdbx"
        self.cli("db", "create", db)
        image = db.read_bytes()
        ls = ("key", "list", "--links", "--file", db)
        link = ("link", "Fixture", "--fingerprint", signing, "--home", self.ring, "--file", db)
        self.cli("key", *link, reject=True)
        for mode in ["cancel", "deny", "password", "queued"]:
            self.command(link, mode)
        self.command(("link", "Fixture", "--fingerprint", primary, "--file", db), "invalid")
        self.command(("link", "-invalid", *link[2:]), "invalid")
        self.assertFalse(self.cli(*ls))
        self.command(link, "changed", lambda: db.write_bytes(b"changed"))
        db.write_bytes(image)
        self.assertFalse(self.cli(*ls))
        original = self.root / "held"

        def replace_profile():
            self.stop(self.ring)
            self.ring.rename(original)
            self.ring.mkdir()

        self.command(link, "changed", replace_profile)
        self.ring.rmdir()
        original.rename(self.ring)
        self.assertFalse(self.cli(*ls))
        self.command(link)
        row, = self.cli(*ls)
        self.assertTrue(row["link"]["fingerprint"] == signing and row["link"]["primary"] == primary)
        self.assertEqual(row["link"]["name"], "Fixture")
        self.assertFalse(self.cli("key", "list", "--files", "--file", db))
        self.assertFalse(self.cli("db", "list", db))
        self.assertTrue(db.read_bytes() == image)
        self.assertFalse(list(self.catalog.rglob("grants.json")))
        saved, = self.catalog.rglob("signers.v1.dat")
        sealed = saved.read_bytes()
        self.assertFalse(any(s in sealed for s in (primary.encode(), signing.encode(), b"Fixture")))
        self.command(("link", "Another", *link[2:]), "invalid")
        self.command(("link", "fIXTURE", "--fingerprint", second, *link[4:]), "invalid")
        self.assertTrue(saved.read_bytes() == sealed)
        history, = (self.catalog / "History Keys").glob("KeePass-*.key")
        history.rename(history.with_suffix(".saved"))
        try:
            self.cli(*ls, reject=True)
            self.command(("link", "Other", "--fingerprint", second, *link[4:]), "invalid")
            self.assertTrue(saved.read_bytes() == sealed)
        finally:
            history.with_suffix(".saved").rename(history)
        saved.write_bytes(sealed[:-1])
        self.cli(*ls, reject=True)
        saved.write_bytes(sealed)
        other = self.root / "Other.kdbx"
        vault = self.cli("db", "create", other)["vault"]
        # Opening Access creates the per-registration permissions directory.
        self.assertFalse(self.cli("key", "list", "--file", other, "--links"))
        folder = self.catalog / "permissions" / vault.lower()
        self.assertTrue(folder.is_dir())
        (folder / saved.name).write_bytes(sealed)
        self.cli("key", "list", "--file", other, "--links", reject=True)
        db.write_bytes(other.read_bytes())
        self.cli(*ls, reject=True)
        db.write_bytes(image)
        unlink = ("unlink", row["id"], "--file", db, "--expected-revision", row["revision"])
        self.command((*unlink[:-1], "0" * 64), "invalid")
        self.command(unlink, "deny")
        self.assertTrue(self.cli(*ls) == [row])
        self.command(("link", "Second", "--fingerprint", second, *link[4:]), "changed",
                     lambda: self.gpg("--yes", "--delete-secret-keys", primary))
        self.assertTrue(self.cli(*ls) == [row])
        self.stop(self.ring)
        self.ring.rename(original)
        try:
            self.assertTrue(self.cli(*ls) == [row])
            self.command(unlink)
            self.assertFalse(self.cli(*ls))
            self.command(unlink, "invalid")
        finally:
            original.rename(self.ring)
        self.assertTrue(db.read_bytes() == image)
        self.assertTrue(self.gpg("--export", primary) == public)
        audit = self.cli("db", "audit", db)
        self.assertTrue({"create", "delete"} <= {e["operation"] for e in audit
                        if e.get("itemID", "").lower() == row["id"].lower() and e["outcome"] == "succeeded"})
        self.assertFalse(any(s in json.dumps(audit) for s in (primary, signing, "Fixture")))


del helper
if __name__ == "__main__":
    unittest.main()
