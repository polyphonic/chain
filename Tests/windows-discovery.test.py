"""Inspect only disposable Gpg4win homes. Never ask for a personal key."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

BIN = Path(os.environ["CHAIN_KDBX_BINARY"]).resolve(strict=True)
GPG = Path(r"C:\Program Files\GnuPG\bin")


@unittest.skipUnless(os.name == "nt", "Requires Windows and Gpg4win")
class Discovery(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.ring = self.root / "Test home é"
        self.ring.mkdir()
        self.catalog = self.root / "catalog"
        self.env = dict(os.environ, CHAIN_HOME=str(self.catalog), GNUPGHOME=str(self.ring))
        self.addCleanup(self.stop, self.ring)

    def stop(self, ring):
        subprocess.run([GPG / "gpgconf.exe", "--homedir", ring, "--kill", "all"],
                       cwd=GPG, env=dict(self.env, GNUPGHOME=str(ring)), capture_output=True, timeout=15, check=True)

    def gpg(self, *args, data=b""):
        cmd = [GPG / "gpg.exe", "--homedir", self.ring, "--no-options", "--batch", "--no-tty",
               "--disable-dirmngr", "--no-auto-key-retrieve", "--no-auto-key-import", "--no-auto-key-locate",
               "--pinentry-mode", "loopback", "--passphrase", "", *args]
        result = subprocess.run(cmd, cwd=GPG, env=self.env, input=data, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, "Disposable GnuPG operation failed")
        return result.stdout

    def discover(self, *args, reject=False):
        result = subprocess.run([BIN, "key", "discover", *args], env=self.env, cwd=self.root,
                                input=b"", capture_output=True, timeout=35)
        self.assertFalse(self.catalog.exists())
        self.assertFalse(any(s in result.stdout + result.stderr for s in [b"PRIVATE KEY", b"KEYGRIP", b"private-keys-v1.d"]))
        if reject:
            self.assertTrue(result.returncode and not result.stdout)
            return
        self.assertEqual(result.returncode, 0, "Discovery failed for the isolated keyring")
        self.assertFalse(result.stderr)
        return json.loads(result.stdout)

    def test_public_inventory(self):
        self.gpg("--quick-generate-key", "Chain Fixture <fixture@example.invalid>", "ed25519", "cert", "1d")
        listing = ["--with-colons", "--with-secret", "--with-subkey-fingerprint", "--list-keys"]

        def fingerprints():
            return [row.split(":")[9] for row in self.gpg(*listing).decode().splitlines() if row.startswith("fpr:")]

        primary, = fingerprints()
        self.gpg("--quick-add-key", primary, "ed25519", "sign", "1d")
        self.gpg("--quick-add-key", primary, "cv25519", "encrypt", "1d")
        _, signing, encryption = fingerprints()
        public = self.gpg("--export", primary)
        for name in ("gpg.exe", "gpgconf.exe", "pinentry.exe"):
            (self.root / name).write_bytes(b"synthetic decoy")
        self.env["PATH"] = str(self.root) + os.pathsep + self.env["PATH"]
        result = self.discover("--home", self.ring, "--provider", "gpg4win", "--json")
        self.assertEqual(result["source"]["provider"], "gpg4win")
        self.assertTrue(Path(result["source"]["home"]).samefile(self.ring))
        self.assertTrue(Path(result["source"]["program"]).samefile(GPG / "gpg.exe"))
        rows = result["keys"]
        self.assertTrue([row["fingerprint"] for row in rows] == [primary, signing, encryption])
        self.assertTrue(all(row["primary"] == primary and "Chain Fixture" in row["identity"] for row in rows))
        self.assertEqual([row["status"] for row in rows], ["cannot sign", "signer", "cannot sign"])
        self.assertTrue(self.discover("--json")["keys"] == rows)
        self.assertTrue(self.gpg("--export", primary) == public)
        self.gpg("--yes", "--delete-secret-keys", primary)
        self.assertFalse(any(row["status"] in ("signer", "token") for row in self.discover("--json")["keys"]))

    def test_reject_untrusted_sources_before_listing(self):
        path = self.ring
        for args in [(), ("--provider", "unknown"), ("--home", "."), ("--home", path, "--home", path),
                     ("--home", self.root / "absent"), ("--file", path), ("--json", "--json")]:
            self.discover(*args, reject=True)
        self.assertFalse(list(path.iterdir()))
        self.assertFalse((self.root / "absent").exists())
        self.gpg("--quick-generate-key", "Fixture <example@example.invalid>", "ed25519", "sign", "1d")
        self.stop(path)
        self.assertEqual(self.discover("--home", path, "--json")["keys"][0]["status"], "signer")
        self.stop(path)
        for broken in (str(path) + "\\.", str(path) + " ", str(path) + ":stream",
                       str(path) + "\\..", "\\\\?\\" + str(path)):
            self.discover("--home", broken, reject=True)
        key, = (path / "private-keys-v1.d").glob("*.key")
        sibling = self.root / "sibling"
        os.link(key, sibling)
        self.discover("--home", path, reject=True)
        sibling.unlink()
        junction = self.root / "junction"
        subprocess.run([os.environ["SystemRoot"] + r"\System32\cmd.exe", "/d", "/c", "mklink", "/J", junction, path],
                       capture_output=True, timeout=10, check=True)
        try:
            self.discover("--home", junction, reject=True)
        finally:
            junction.rmdir()
        ringfile = next(name for name in [path / "pubring.kbx", path / "public-keys.d/pubring.db"] if name.is_file())
        link = self.root / "second"
        os.link(ringfile, link)
        self.discover("--home", path, reject=True)
        link.unlink()
        self.assertEqual(self.discover("--home", path, "--json")["keys"][0]["status"], "signer")
        self.stop(path)
        subprocess.run([os.environ["SystemRoot"] + r"\System32\icacls.exe", path, "/grant", "*S-1-1-0:(W)"],
                       capture_output=True, timeout=10, check=True)
        self.discover("--home", path, reject=True)


if __name__ == "__main__":
    unittest.main()
