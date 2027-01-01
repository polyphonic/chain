"""Cold owner operations. A signed Mac terminal requires a disposable account."""
import base64
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("CHAIN_KDBX_BINARY", ROOT / "target/release/chain-tui"))
SIGNED = os.environ.get("CHAIN_EXPECT_ENCRYPTED_HISTORY") == "1"
MASTER = "synthetic-master-terminal-only"
LOGIN = "synthetic-login-secret"


class KeePassCommands(unittest.TestCase):
    def assert_private_export(self, path):
        if os.name != "nt":
            self.assertEqual(path.stat().st_mode & 0o077, 0)
            return
        self.assertEqual(path.stat().st_nlink, 1)
        self.assertFalse(path.lstat().st_file_attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
        # Compare SIDs so this also works on localized editions of Windows.
        check = r"""
        $ErrorActionPreference = 'Stop'
        $acl = Get-Acl -LiteralPath $env:CHAIN_TEST_EXPORT
        $sid = [Security.Principal.SecurityIdentifier]
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($acl.GetOwner($sid).Value -ne $user) { throw 'Wrong export owner' }
        $allowed = @($user, 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-3-4')
        $rules = $acl.GetAccessRules($true, $true, $sid)
        if (!$rules.Count) { throw 'Missing export DACL' }
        foreach ($ace in $rules) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $allowed) {
                throw 'Overly broad export DACL'
            }
        }
        """
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", check],
                       env=dict(os.environ, CHAIN_TEST_EXPORT=str(path)), check=True, timeout=15)

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.file = self.root / "Synthetic.kdbx"
        self.home = self.root / "device"

    def command(self, verb, *args, path=None, record=None, password=MASTER, reject=False, raw=None):
        payload = {"masterPassword": password}
        if record is not None:
            payload["record"] = record
        result = subprocess.run([BINARY, "kdbx", verb, path or self.file, *args, "--stdin-json"],
                                input=raw or json.dumps(payload), capture_output=True, text=True,
                                env=dict(os.environ, CHAIN_HOME=str(self.home)), timeout=30)
        self.assertNotIn(MASTER, result.stderr + result.stdout)
        self.assertNotIn(LOGIN, result.stderr)
        if reject:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            return
        if verb != "get" and not (verb == "show" and "--reveal" in args):
            self.assertNotIn(LOGIN, result.stdout)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    @unittest.skipIf(SIGNED, "Standalone catalog. The signed helper uses the app group.")
    def test_command_aliases_are_local_and_do_not_change_ciphertext(self):
        files = [self.root / name for name in ('My Company.kdbx', 'My-Company.kdbx')]
        ids = [self.command("create", path=file)["vault"] for file in files]
        before = [file.read_bytes() for file in files]
        def vault(*args):
            return subprocess.run([BINARY, "vault", *args], capture_output=True, text=True,
                                  env=dict(os.environ, CHAIN_HOME=str(self.home)), timeout=10)
        def rows():
            result = vault("list", "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertEqual([r["alias"] for r in rows()], ["my-company", "my-company-2"])
        self.assertNotEqual(vault("alias", "--db", ids[1], "--name", "my-company").returncode, 0)
        self.assertEqual(vault("alias", "--db", "my-company", "--name", "work").returncode, 0)
        self.assertNotEqual(vault("alias", "--db", "my-company", "--name", "oops").returncode, 0)
        self.assertEqual([r["id"] for r in rows()], ids)
        self.assertEqual([r["alias"] for r in rows()], ["work", "my-company-2"])
        registry = self.home / "Vault Aliases" / "aliases-v1.json"
        registry.write_text("corrupt")
        self.assertEqual([r["id"] for r in rows()], ids)
        self.assertTrue(all(not row.get("alias") for row in rows()))
        self.assertNotEqual(vault("alias", "--db", "work", "--name", "new").returncode, 0)
        self.assertEqual(registry.read_text(), "corrupt")
        self.assertEqual([file.read_bytes() for file in files], before)

    @unittest.skipIf(SIGNED, "Uses the standalone portable catalog")
    def test_portable_agent_config_pins_a_registration_without_unlocking(self):
        registration = self.command("create")["vault"]
        self.file.unlink()  # A launcher only needs the registration.
        env = dict(os.environ, CHAIN_HOME=str(self.home))

        def config(selector, *extra):
            return subprocess.run(
                [BINARY, "agent", "config", "--agent", "fixture", "--client", "hermes",
                 "--db", selector, *extra], stdin=subprocess.DEVNULL,
                capture_output=True, text=True, env=env, timeout=10)

        key = f"chain-db-{registration}-fixture"
        for selector in ("synthetic", registration):
            result = config(selector)
            self.assertEqual(result.returncode, 0, result.stderr)
            server = json.loads(result.stdout)["mcp_servers"][key]
            self.assertEqual(Path(server["command"]), BINARY.resolve())
            self.assertEqual(server["args"], ["mcp", "--db", registration, "--agent", "fixture"])
        for invalid in [("unknown",), ("00000000-0000-4000-8000-000000000042",),
                        (str(self.file),), ("synthetic", "--db", registration)]:
            result = config(*invalid)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
        self.assertFalse(self.file.exists())

    def test_key_backup_is_explicit_redacted_and_bound_to_the_reviewed_image(self):
        self.command("create")
        source = self.root / "synthetic-private-source.data"
        packet = base64.b64encode(b"\xc5\x06\x04\0\0\0\0\x01")
        data = b"-----BEGIN PGP PRIVATE KEY BLOCK-----\r\n\r\n" + packet + b"\r\n-----END PGP PRIVATE KEY BLOCK-----\r\n"

        def key(*args, reject=False):
            result = subprocess.run([BINARY, "key", *args, "--file", self.file, "--stdin-json"],
                                    input=json.dumps({"masterPassword": MASTER}), capture_output=True, text=True,
                                    env=dict(os.environ, CHAIN_HOME=str(self.home)), timeout=30)
            for value in (MASTER, packet.decode(), base64.b64encode(data).decode(), source.name, "keySourceV1"):
                self.assertNotIn(value, result.stdout + result.stderr)
            if reject:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

        for invalid in (b"", b"synthetic", data + data, bytes(8193)):
            source.write_bytes(invalid)
            source.chmod(0o600)
            key("import", source, "--label", "Backup", reject=True)
        source.write_bytes(data)
        if os.name == "posix":
            source.chmod(0o644)
            key("import", source, "--label", "Backup", reject=True)
            source.chmod(0o600)
        if os.name == "nt":
            shared = self.root / "inherited access"
            shared.mkdir()
            icacls = Path(os.environ["SystemRoot"]) / "System32/icacls.exe"
            subprocess.run([icacls, shared, "/grant", "*S-1-1-0:(OI)(CI)R"],
                           capture_output=True, check=True, timeout=10)
            exposed = shared / "fixture.asc"
            exposed.write_bytes(data)
            key("import", exposed, "--label", "Backup", reject=True)
        link = self.root / "link.asc"
        link.symlink_to(source)
        key("import", link, "--label", "Backup", reject=True)
        link.unlink()
        os.link(source, link)
        key("import", source, "--label", "Backup", reject=True)
        link.unlink()
        if sys.platform == "darwin":
            subprocess.run(["/bin/chmod", "+a", "everyone allow read", source], check=True)
            key("import", source, "--label", "Backup", reject=True)
            subprocess.run(["/bin/chmod", "-N", source], check=True)
        self.assertEqual(key("list", "--json"), [])
        ident = key("import", source, "--label", "Backup")["id"]
        key("import", source, "--label", "Backup", reject=True)
        first, = key("list", "--files", "--json")
        self.assertEqual(first, {"id": ident, "label": "Backup", "revision": first["revision"]})
        other = self.command("add", record={"version": 1, "label": "Note", "category": "secure-note",
                                            "fields": {"value": "synthetic"}})["id"]
        destination = self.root / "private-export"
        export = ("export", ident, "--output", destination, "--expected-revision")
        key(*export, first["revision"], "--reveal", reject=True)
        key("export", other, "--output", destination, "--expected-revision",
            self.command("inspect", other)["revision"], "--reveal", reject=True)
        row, = key("list")
        key(*export, row["revision"], reject=True)
        self.assertFalse(destination.exists())
        self.assertEqual(key(*export, row["revision"], "--reveal"), {"exported": True})
        self.assertEqual(destination.read_bytes(), data)
        self.assert_private_export(destination)
        if os.name == "nt":
            target = shared / "export.asc"
            key("export", ident, "--output", target, "--expected-revision", row["revision"], "--reveal", reject=True)
            self.assertFalse(target.exists())
        destination.write_bytes(b"keep")
        key(*export, row["revision"], "--reveal", reject=True)
        self.assertEqual(destination.read_bytes(), b"keep")
        self.assertEqual(source.read_bytes(), data)
        companion = self.root / "unbound.txt"
        companion.write_bytes(b"another attachment")
        self.command("attachment-import", ident, companion, "--expected-revision", row["revision"])
        row, = key("list")
        partial = self.root / "partial"
        key("export", ident, "--output", partial, "--expected-revision", row["revision"], "--reveal", reject=True)
        self.assertFalse(partial.exists())
        self.command("attachment-rm", ident, companion.name, "--expected-revision", row["revision"], "--yes")
        row, = key("list")
        self.command("delete", ident, "--expected-revision", row["revision"], "--yes")
        self.assertEqual(key("list"), [])

    def test_file_and_key_size_boundaries(self):
        self.command("create")
        maximum = 16 * 1024 * 1024
        for size in [0, 8192, 8193, 16384, 16385, maximum, maximum + 1]:
            for kind in ["file", "key"]:
                with self.subTest(size=size, kind=kind):
                    source = self.root / ("sample.pdf" if kind == "file" else "boundary.gpg")
                    # Synthetic signatures for format recognition only.
                    header = b"%PDF-1.7\n" if kind == "file" else b"\xc5\x06\x04\0\0\0\0\x01"
                    source.write_bytes(header + bytes(size - len(header)) if size else b"")
                    source.chmod(0o600)
                    label = f"{kind}-{size}"
                    verb = "import-file" if kind == "file" else "key-import"
                    if size > maximum or (kind == "key" and not size):
                        before = self.file.read_bytes()
                        self.command(verb, source, "--label", label, reject=True)
                        self.assertEqual(self.file.read_bytes(), before)
                        self.assertEqual(source.stat().st_size, size)
                        continue
                    ident = self.command(verb, source, "--label", label)["id"]
                    row = self.command("inspect", ident)
                    self.assertEqual(row["attachments"], [{"name": source.name, "bytes": size}])
                    dest = self.root / label
                    args = ("key-export", ident) if kind == "key" else ("attachment-export", ident, source.name)
                    self.command(*args, "--output", dest, "--expected-revision", row["revision"], "--reveal")
                    self.assertTrue(dest.read_bytes() == source.read_bytes())
                    if size <= 16385:
                        raw = self.command("attachment", ident, "--field", "attachment", "--reveal")
                        self.assertTrue(base64.b64decode(raw["data"]) == source.read_bytes())

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_document_only_entry_and_large_binaries(self):
        self.command("create")
        def xc(verb, *args):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", self.file, *args],
                                    input=MASTER + "\n", capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected " + verb)
            return result.stdout
        xc("add", "External")
        external = self.root / "large.bin"
        external.write_bytes(bytes(range(256)) * 65537)
        xc("attachment-import", "External", external.name, external)
        row, = self.command("list")
        self.assertEqual(row["category"], "secure-note")
        self.command("attachment-export", row["id"], external.name, "--output", self.root / "from-xc",
                     "--expected-revision", row["revision"], "--reveal")
        self.assertTrue((self.root / "from-xc").read_bytes() == external.read_bytes())
        extra = self.root / "extra.txt"
        extra.write_bytes(b"sample\r\n" * 3000)
        self.command("attachment-import", row["id"], extra, "--expected-revision", row["revision"])
        self.assertEqual(xc("show", "-a", "Notes", "External").strip(), "")
        xc("attachment-export", "External", extra.name, self.root / "to-xc")
        self.assertEqual((self.root / "to-xc").read_bytes(), extra.read_bytes())
        xc("attachment-export", "External", external.name, self.root / "retained")
        self.assertTrue((self.root / "retained").read_bytes() == external.read_bytes())
        self.command("import-file", extra, "--label", "Standalone")
        xc("attachment-export", "Standalone", extra.name, self.root / "standalone")
        self.assertEqual((self.root / "standalone").read_bytes(), extra.read_bytes())

        # An editor can replace an older inline-sized binary without updating
        # Chain's descriptor. The old review must not release the replacement.
        small = self.root / "small.bin"
        small.write_bytes(b"original")
        item = self.command("import-file", small, "--label", "Replaced")["id"]
        old = self.command("inspect", item)["revision"]
        subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], "attachment-import", "-q", "-f",
                        self.file, "Replaced", small.name, external], input=MASTER + "\n", text=True,
                       capture_output=True, check=True, timeout=60)
        new = self.command("inspect", item)["revision"]
        self.assertNotEqual(new, old)
        output = self.root / "updated"
        export = ("attachment-export", item, small.name, "--output", output, "--expected-revision")
        self.command(*export, old, "--reveal", reject=True)
        self.assertFalse(output.exists())
        self.command(*export, new, "--reveal")
        self.assertTrue(output.read_bytes() == external.read_bytes())

    def test_shared_file_scope_and_reviewed_favorites(self):
        self.command("create")
        entry = self.command("add", record={"version": 1, "label": "Mail", "category": "login",
                                             "fields": {"password": LOGIN, "username": "sample"}})["id"]
        def scoped(*args, reject=False):
            result = subprocess.run([BINARY, "--vault", self.file, *args, "--stdin-json"],
                                    input=json.dumps({"masterPassword": MASTER}), capture_output=True, text=True,
                                    env=dict(os.environ, CHAIN_HOME=str(self.home)), timeout=30)
            for value in (MASTER, LOGIN):
                self.assertNotIn(value, result.stdout + result.stderr)
            if reject:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertEqual(scoped("ls", "--category", "totp", "--json"), [])
        self.assertEqual(scoped("search", "Mai", "--category", "login")[0]["id"], entry)
        root = next(row for row in scoped("group", "list") if row["root"])
        self.assertEqual(scoped("ls", "--group", root["id"])[0]["id"], entry)
        first = scoped("favorite", "get", entry)
        self.assertFalse(first["favorite"])
        scoped("favorite", "add", entry, "--expected-revision", first["revision"])
        scoped("favorite", "remove", entry, "--expected-revision", first["revision"], reject=True)
        favorite, = scoped("favorite", "list")
        self.assertEqual(favorite["item"]["id"], entry)
        scoped("favorite", "remove", entry, "--expected-revision", favorite["revision"])
        self.assertEqual(scoped("favorite", "list"), [])
        self.assertEqual(self.command("list")[0]["id"], entry)

    def test_composite_file_commands_use_the_same_reviews_and_aliases(self):
        self.command("create")
        entry = self.command("add", record={"version": 1, "label": "Fixture", "category": "login",
                                             "fields": {"password": LOGIN}})["id"]
        def composite(noun, action, *args, scoped=False, reject=False):
            prefix = ["--vault", self.file, noun, action] if scoped else ["db", noun, action, self.file]
            result = subprocess.run([BINARY, *prefix, *args, "--stdin-json"], capture_output=True, text=True,
                env=dict(os.environ, CHAIN_HOME=str(self.home)), input=json.dumps({"masterPassword": MASTER}), timeout=30)
            for secret in (LOGIN, MASTER):
                self.assertNotIn(secret, result.stdout + result.stderr)
            if reject:
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertEqual(composite("folder", "list"), self.command("folders"))
        self.assertEqual(composite("group", "list"), self.command("groups"))
        def review():
            return ["--expected-revision", self.command("show", entry)["revision"]]
        composite("favorite", "add", entry, *review())
        composite("favorite", "delete", entry, *review(), scoped=True)
        self.assertEqual(composite("favorite", "list"), [])
        source = self.root / "demo.txt"
        source.write_text("synthetic")
        stale = review()
        composite("attachment", "add", entry, source, *stale)
        composite("attachment", "rm", entry, source.name, *stale, "--yes", reject=True)
        composite("attachment", "delete", entry, source.name, *review(), "--yes", scoped=True)
        self.assertEqual(self.command("show", entry)["attachments"], [])
        self.command("rm", entry, *review(), "--yes")
        trash = composite("trash", "list")
        self.assertEqual([row["id"] for row in trash], [entry])
        self.assertEqual(composite("trash", "list", scoped=True), trash)
        if os.name == "nt":
            self.assertEqual(composite("recycle-bin", "list"), trash)
            self.assertEqual(composite("recycle-bin", "list", scoped=True), trash)
            self.assertEqual(self.command("list", "--recycle-bin"), trash)
            self.command("list", "--trash", "--recycle-bin", reject=True)
        composite("trash", "restore", entry, "--expected-revision", trash[0]["revision"])
        self.assertEqual(composite("trash", "list"), [])

    def test_archive_is_reversible_and_separate_from_trash(self):
        self.command("create")
        item = self.command("add", record={"version": 1, "category": "login", "label": "Synthetic",
                                            "fields": {"password": LOGIN}})["id"]
        revision = self.command("inspect", item)["revision"]
        review = (item, "--expected-revision", revision)
        self.command("archive-move", *review, reject=True)
        archived = self.command("archive-move", *review, "--yes")["revision"]
        self.assertEqual(self.command("list"), [])
        self.assertEqual(self.command("list", "--trash"), [])
        self.assertEqual(self.command("archive-list"), [{"id": item, "label": "Synthetic",
                         "category": "archived", "originalCategory": "login", "revision": archived}])
        self.command("get", item, "--field", "password", "--reveal", reject=True)
        self.command("purge", item, "--expected-revision", archived, "--yes", reject=True)
        self.command("archive-restore", *review, "--yes", reject=True)
        self.command("archive-restore", item, "--expected-revision", archived, "--yes")
        self.assertEqual(self.command("archive-list"), [])
        self.assertEqual(self.command("get", item, "--field", "password", "--reveal")["value"], LOGIN)

    def test_lifecycle(self):
        self.command("create")
        self.command("create", reject=True)
        self.command("list", password="synthetic-wrong", reject=True)
        self.assertEqual(self.command("list"), [])
        record = {"version": 1, "category": "login", "label": "Synthetic café",
                  "fields": {"password": LOGIN, "username": "fixture"}}
        item = self.command("add", record=record)["id"]
        old = self.command("inspect", item)
        self.assertEqual(old["label"], record["label"])
        self.command("get", item, "--field", "password", reject=True)
        get = (item, "--field", "password", "--reveal")
        self.assertEqual(self.command("get", *get)["value"], LOGIN)
        self.assertTrue(any(e["operation"] == "read" and e["outcome"] == "succeeded"
                            and e["itemID"].lower() == item for e in self.command("audit")))
        self.assertIn("upload", self.command("status"))
        record["fields"]["password"] += "-edited"
        edit = (item, "--expected-revision", old["revision"])
        current = self.command("edit", *edit, record=record)["revision"]
        self.assertNotEqual(old["revision"], current)
        saved = self.file.read_bytes()
        self.command("edit", *edit, record=record, reject=True)
        self.command("delete", *edit, "--yes", reject=True)
        self.assertEqual(self.file.read_bytes(), saved)
        self.assertEqual(self.command("get", *get)["value"], LOGIN + "-edited")
        backup, recovered = self.root / "backup.kdbx", self.root / "recovered.kdbx"
        self.command("backup", backup)
        self.assertEqual(backup.read_bytes(), saved)
        self.command("backup", backup, reject=True)
        self.command("recover", self.file, path=backup, reject=True)
        self.command("recover", recovered, path=backup)
        self.assertEqual(self.command("get", *get, path=recovered)["value"], LOGIN + "-edited")
        self.command("delete", item, "--expected-revision", current, reject=True)
        trash = self.command("delete", item, "--expected-revision", current, "--yes")["revision"]
        self.assertEqual(self.command("list"), [])
        self.assertEqual(self.command("list", "--trash")[0]["id"], item)
        self.command("get", *get, reject=True)
        live = self.command("restore", item, "--expected-revision", trash)["revision"]
        self.command("purge", item, "--expected-revision", live, "--yes", reject=True)
        trash = self.command("delete", item, "--expected-revision", live, "--yes")["revision"]
        self.command("purge", item, "--expected-revision", trash, "--yes")
        self.assertEqual(self.command("list", "--trash"), [])
        self.assertFalse(list(self.root.glob("Synthetic.*.backup.kdbx")))
        versions = self.command("status")["localBackups"]
        self.assertTrue(versions)
        self.assertTrue(all(Path(p).parent.name == "KeePass" for p in versions))
        source = Path(versions[0])
        target = self.root / "From inventory.kdbx"
        self.command("recover", target, path=source, password="synthetic-wrong", reject=True)
        self.assertFalse(target.exists())
        self.command("recover", target, path=source)
        self.assertEqual(self.command("list", "--trash", path=target)[0]["id"], item)
        self.assertEqual(self.command("list", "--trash"), [])
        for file in self.root.rglob("*"):
            if file.is_file():
                data = file.read_bytes()
                self.assertFalse(LOGIN.encode() in data or MASTER.encode() in data)

    def test_input_and_registration_fail_closed(self):
        self.command("create", raw='{"masterPassword":"one","masterPassword":"two"}', reject=True)
        self.command("create", password="tiny", reject=True)
        self.command("create", raw=" " * 1048577, reject=True)
        self.command("create", "--vault", "00000000-0000-0000-0000-000000000002", reject=True)
        self.assertFalse(self.file.exists())
        self.command("create")
        alias = self.root / "alias.kdbx"
        alias.symlink_to(self.file)
        self.home = self.root / "second"
        self.command("list", path=alias, reject=True)
        self.command("list", password="bad", reject=True)
        self.assertFalse((self.home / "vault-catalog.json").exists())
        self.assertEqual(self.command("list"), [])

    def test_reject_linked_lock_file_before_edit(self):
        self.command("create")
        original = self.file.read_bytes()
        lock = Path(str(self.file) + ".chainlock")
        lock.unlink(missing_ok=True)
        unrelated = self.root / "unrelated"
        unrelated.write_bytes(b"preserve")
        record = {"version": 1, "category": "login", "label": "Fixture", "fields": {"password": LOGIN}}
        for create in (lock.hardlink_to, lock.symlink_to):
            create(unrelated)
            self.command("add", record=record, reject=True)
            self.assertEqual(self.file.read_bytes(), original)
            self.assertEqual(unrelated.read_bytes(), b"preserve")
            lock.unlink()
        self.command("add", record=record)

    def test_review_covers_file_and_title_collisions(self):
        self.command("create")
        record = {"version": 1, "category": "login", "label": "Café",
                  "fields": {"password": LOGIN, "username": "synthetic-owner"}}
        item = self.command("add", record=record)["id"]
        row, = self.command("search", "CAFE")
        self.assertEqual(row["id"], item)
        self.assertEqual(self.command("search", "synthetic-owner"), [row])
        self.assertEqual(self.command("search", "login-secret"), [])
        record["label"] = "cafe\u0301"
        self.command("add", record=record, reject=True)
        # A second editor updates the file without changing this item's revision.
        original = self.home
        self.home = self.root / "other"
        self.command("add", "--allow-duplicate", record=record)
        self.home = original
        current = self.file.read_bytes()
        self.command("edit", item, "--expected-revision", row["revision"], record=record, reject=True)
        self.assertEqual(self.file.read_bytes(), current)
        self.assertEqual(len(self.command("list")), 2)
        self.assertNotEqual(self.command("inspect", item)["revision"], row["revision"])

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_recycle_bin_does_not_break_the_active_library(self):
        self.command("create")
        def add(label):
            return self.command("add", record={"version": 1, "category": "login",
                                                "label": label, "fields": {"password": LOGIN}})["id"]
        active = add("Current")
        removed = add("Previous")
        self.command("favorite-add", active, "--expected-revision", self.command("inspect", active)["revision"])
        subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], "rm", "-q", self.file, "Previous"],
                       input=MASTER + "\n", text=True, capture_output=True, check=True, timeout=30)
        original = self.file.read_bytes()
        self.assertEqual([f["item"]["id"] for f in self.command("favorites")], [active])
        self.assertEqual([r["id"] for r in self.command("list")], [active])
        self.assertEqual(self.command("info")["unsupported"], 0)
        self.assertEqual(self.command("list", "--trash"), [])
        self.command("favorite-get", removed, reject=True)
        self.command("get", removed, "--field", "password", "--reveal", reject=True)
        self.assertEqual(self.file.read_bytes(), original)
        self.assertNotEqual(add("Previous"), removed)

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_unsupported_keepassxc_entry_does_not_block_reviewed_favorites(self):
        self.command("create")
        active = self.command("add", record={"version": 1, "category": "login",
                                             "label": "Current", "fields": {"password": LOGIN}})["id"]
        self.command("favorite-add", active, "--expected-revision", self.command("inspect", active)["revision"])
        subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], "add", "-q", self.file, "Empty"],
                       input=MASTER + "\n", text=True, capture_output=True, check=True, timeout=30)
        original = self.file.read_bytes()
        unsupported, = [row for row in self.command("list") if row.get("unsupported")]
        self.assertEqual(self.command("info")["unsupported"], 1)
        self.command("favorite-get", unsupported["id"], reject=True)
        favorite, = self.command("favorites")
        self.assertEqual(favorite, self.command("favorite-get", active))
        self.assertEqual(self.file.read_bytes(), original)

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_roundtrip_and_conflict(self):
        def xc(verb, *args, password=None):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", *args, self.file, "Example"],
                                    input=MASTER + "\n" + (password + "\n" if password else ""),
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected the database or operation")
            return result.stdout.rstrip("\n")

        self.command("create")
        record = {"version": 1, "category": "login", "label": "Example",
                  "fields": {"password": LOGIN, "username": "synthetic"}}
        item = self.command("add", record=record)["id"]
        initial = self.command("inspect", item)["revision"]
        self.assertEqual(xc("show", "-s", "-a", "Password"), LOGIN)
        xc("edit", "-p", password=LOGIN + "-external")
        self.assertEqual(self.command("get", item, "--field", "password", "--reveal")["value"], LOGIN + "-external")
        changed = self.file.read_bytes()
        self.command("edit", item, "--expected-revision", initial, record=record, reject=True)
        self.assertEqual(self.file.read_bytes(), changed)
        reviewed = self.command("inspect", item)["revision"]
        self.command("edit", item, "--expected-revision", reviewed, record=record)
        self.assertEqual(xc("show", "-s", "-a", "Password"), LOGIN)
        token = self.command("show", item)["revision"]
        self.command("edit", item, "--field", "password", "--expected-revision", token,
                     raw=json.dumps({"masterPassword": MASTER, "value": LOGIN + "-rotated"}))
        self.assertEqual(xc("show", "-s", "-a", "Password"), LOGIN + "-rotated")
        self.assertEqual(xc("show", "-a", "UserName"), "synthetic")

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_login_fields_tags_and_attachment_survive_both_editors(self):
        def xc(verb, *args):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", self.file, *args],
                                    input=(MASTER + "\n").encode(), capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected the operation")
            return result.stdout

        self.command("create")
        fields = {"username": "synthetic", "password": LOGIN, "url": "https://example.test/signin",
                  "notes": "Ordinary notes", "otp": "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP",
                  "support": "synthetic extra"}
        tags = ["Engineering", "Studio"]
        item = self.command("add", record={"version": 2, "category": "login", "label": "Example",
                                          "fields": fields, "tags": tags,
                                          "fieldTypes": {"otp": "mfa", "support": "password"}})["id"]
        source = self.root / "recovery_codes.txt"
        source.write_bytes(b"fixture-only\n")
        xc("attachment-import", "Example", source.name, source)
        xc("edit", "--username", "edited", "Example")
        self.assertEqual(self.command("get", item, "--field", "username", "--reveal")["value"], "edited")
        revision = self.command("show", item)["revision"]
        self.command("edit", item, "--field", "password", "--expected-revision", revision,
                     raw=json.dumps({"masterPassword": MASTER, "value": LOGIN + "-edited"}))
        entry = ET.fromstring(xc("export")).find("./Root/Group/Entry")
        self.assertIsNotNone(entry)
        values = {s.findtext("Key"): s.findtext("Value") for s in entry.findall("String")}
        for key, expected in {"Title": "Example", "Password": LOGIN + "-edited", "UserName": "edited",
                              "URL": fields["url"], "Notes": fields["notes"], "otp": fields["otp"],
                              "support": fields["support"]}.items():
            self.assertTrue(values.get(key) == expected, f"Lost or changed {key}")
        self.assertNotIn("Chain.support", values)
        self.assertEqual(set(re.split(r"[,;\t]", entry.findtext("Tags"))), set(tags))
        target = self.root / "readback"
        xc("attachment-export", "Example", source.name, target)
        self.assertEqual(target.read_bytes(), source.read_bytes())

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_preserves_auto_type_plugin_data_and_other_otp_fields(self):
        def xc(verb, *args):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", *args],
                                    input=((MASTER + "\n") * 2).encode(), capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected " + verb)
            return result.stdout

        self.command("create")
        item = self.command("add", record={"version": 1, "category": "login", "label": "Example",
                                           "fields": {"password": LOGIN}})["id"]
        tree = ET.fromstring(xc("export", self.file))
        entry = tree.find("./Root/Group/Entry")
        auto = entry.find("AutoType")
        if auto is None:
            auto = ET.SubElement(entry, "AutoType")
            ET.SubElement(auto, "Enabled").text = "True"
            ET.SubElement(auto, "DataTransferObfuscation").text = "0"
        for window, sequence in [("Fixture *", "{USERNAME}{TAB}{PASSWORD}"), ("Other", "{PASSWORD}{ENTER}")]:
            association = ET.SubElement(auto, "Association")
            ET.SubElement(association, "Window").text = window
            ET.SubElement(association, "KeystrokeSequence").text = sequence
        custom = entry.find("CustomData")
        if custom is None:
            custom = ET.SubElement(entry, "CustomData")
        extension = ET.SubElement(custom, "Item")
        ET.SubElement(extension, "Key").text = "example.test.plugin"
        ET.SubElement(extension, "Value").text = "opaque fixture"
        extras = {"TimeOtp-Secret-Base32": "JBSWY3DPEHPK3PXP", "TimeOtp-Period": "60",
                  "TOTP Seed": "JBSWY3DPEHPK3PXP", "TOTP Settings": "30;6", "Vendor Field": "fixture"}
        for key, value in extras.items():
            field = ET.SubElement(entry, "String")
            ET.SubElement(field, "Key").text = key
            ET.SubElement(field, "Value", ProtectInMemory="True").text = value
        xml = self.root / "fixture.xml"
        imported = self.root / "Imported.kdbx"
        xml.write_bytes(ET.tostring(tree, encoding="utf-8", xml_declaration=True))
        try:
            xc("import", "-p", xml, imported)
        finally:
            xml.unlink()

        def readback():
            current = ET.fromstring(xc("export", imported)).find("./Root/Group/Entry")
            associations = [(a.findtext("Window"), a.findtext("KeystrokeSequence"))
                            for a in current.findall("AutoType/Association")]
            plugin = {a.findtext("Key"): a.findtext("Value") for a in current.findall("CustomData/Item")}
            fields = {a.findtext("Key"): a.findtext("Value") for a in current.findall("String")}
            return associations, plugin.get("example.test.plugin"), fields

        before, plugin, values = readback()
        self.assertEqual(len(before), 2)
        self.assertEqual(plugin, "opaque fixture")
        self.assertTrue(all(values.get(k) == v for k, v in extras.items()))
        revision = self.command("show", item, path=imported)["revision"]
        self.command("edit", item, "--field", "password", "--expected-revision", revision, path=imported,
                     raw=json.dumps({"masterPassword": MASTER, "value": LOGIN + "-edited"}))
        after, preserved, result = readback()
        self.assertEqual(before, after)
        self.assertEqual(plugin, preserved)
        self.assertTrue(all(result.get(k) == v for k, v in extras.items()))
        self.assertTrue(result.get("Password") == LOGIN + "-edited")

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_group_roundtrip(self):
        def xc(verb, *args):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", self.file, *args],
                                    input=MASTER + "\n", capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected the group operation")
            return result.stdout.splitlines()

        self.command("create")
        item = self.command("add", record={"version": 1, "category": "login", "label": "Example",
                                           "fields": {"password": LOGIN}})["id"]
        root, = self.command("groups")
        group = self.command("mkdir", root["id"], "--name", "Team", "--expected-revision", root["revision"])["id"]
        token = self.command("show", item)["revision"]
        self.command("mv", item, group, "--expected-revision", token, "--yes")
        self.assertIn("Example", xc("ls", "Team"))
        xc("mkdir", "Other")
        xc("mv", "Team/Example", "Other")
        other, = [g for g in self.command("groups") if g["path"].endswith(" / Other")]
        moved, = self.command("ls", "--group", other["id"])
        self.assertEqual((moved["id"], moved["groupID"]), (item, other["id"]))
        self.assertEqual(self.command("show", item, "--field", "password", "--reveal")["value"], LOGIN)

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_native_entry_key_file_and_binary(self):
        factor = self.root / "Synthetic.key"
        factor.write_bytes(bytes(range(32)))
        data = {"masterPassword": MASTER, "keyFile": str(factor)}
        key_only = json.dumps(dict(data, masterPassword=""))
        self.command("create", raw=key_only, reject=True)
        self.assertFalse(self.file.exists())
        self.command("create", raw=json.dumps(data))
        self.command("list", raw=key_only, reject=True)

        def xc(verb, *args, options=()):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", "-k", factor, *options,
                                     self.file, "External", *args], input=f"{MASTER}\n{LOGIN}\n",
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected the key file or operation")
            return result.stdout.rstrip("\n")

        source, exported = self.root / "source", self.root / "exported"
        source.write_bytes(b"\x00synthetic\r\n\xff")
        xc("add", options=["-p"])
        xc("attachment-import", "binary", source)
        self.command("list", reject=True)
        row, = self.command("list", raw=json.dumps(data))
        get = (row["id"], "--field", "password", "--reveal")
        self.assertEqual(self.command("get", *get, raw=json.dumps(data))["value"], LOGIN)
        factors = json.dumps(data)
        self.command("attachment-export", row["id"], "binary", "--output", self.root / "readback",
                     "--expected-revision", row["revision"], "--reveal", raw=factors)
        self.assertEqual((self.root / "readback").read_bytes(), source.read_bytes())
        data["record"] = {"version": 1, "label": "External", "category": "login",
                          "fields": {"password": LOGIN + "-edited"}}
        self.command("edit", row["id"], "--expected-revision", row["revision"], raw=json.dumps(data))
        self.assertEqual(xc("show", options=["-s", "-a", "Password"]), LOGIN + "-edited")
        xc("attachment-export", "binary", exported)
        self.assertEqual(exported.read_bytes(), source.read_bytes())
        latest = self.command("show", row["id"], raw=factors)
        other = self.root / "Chain.bin"
        other.write_bytes(bytes(range(256)) * 64)
        self.command("attachment-import", row["id"], other, "--expected-revision", latest["revision"], raw=factors)
        xc("attachment-export", other.name, self.root / "xc-readback")
        self.assertEqual((self.root / "xc-readback").read_bytes(), other.read_bytes())
        current = self.command("show", row["id"], raw=factors)
        self.command("attachment-rm", row["id"], other.name, "--expected-revision", current["revision"], "--yes", raw=factors)
        xc("attachment-export", "binary", self.root / "xc-retained")
        self.assertEqual((self.root / "xc-retained").read_bytes(), source.read_bytes())
        self.assertEqual([a["name"] for a in self.command("show", row["id"], raw=factors)["attachments"]], ["binary"])

    def test_capacity_diagnostic_does_not_consume_history(self):
        self.command("create")
        initial = self.command("status")["history"]
        self.assertEqual(initial, self.command("status")["history"])
        self.command("add", record={"version": 1, "label": "Example", "category": "login",
                                    "fields": {"password": LOGIN}})
        self.command("list")
        current = self.command("status")["history"]
        if SIGNED or os.name == "nt":
            for snapshot in (initial, current):
                self.assertIsNone(snapshot["accessSlotsRemaining"])
                self.assertIsNone(snapshot["editSlotsRemaining"])
                self.assertIn(snapshot["capacityPercent"], range(101))
            rows = self.command("audit")
            self.assertCountEqual([(r["operation"], r["outcome"]) for r in rows if r["operation"] != "audit"],
                                  [(op, status) for op in ("create", "list") for status in ("started", "succeeded")])
            self.assertFalse((self.home / "edit-audit").exists())
            self.assertFalse(list(self.home.glob("permissions/*/audit")))
        else:
            self.assertEqual(initial["accessSlotsRemaining"] - current["accessSlotsRemaining"], 2)
            self.assertEqual(initial["editSlotsRemaining"] - current["editSlotsRemaining"], 1)

    @unittest.skipUnless(SIGNED, "Requires the signed Mac terminal and encrypted history")
    def test_signed_history_follows_the_authenticated_source_across_registrations(self):
        first = self.command("create")["vault"]
        record = {"version": 1, "category": "login", "label": "Shared file", "fields": {"password": LOGIN}}
        item = self.command("add", record=record)["id"]
        original = self.home
        self.home = self.root / "other"
        rows = self.command("audit")
        create, = [r for r in rows if r["operation"] == "create" and r["outcome"] == "succeeded"]
        self.assertEqual(create["itemID"].lower(), item)
        other, = json.loads((self.home / "vault-catalog.json").read_text())["entries"]
        self.assertNotEqual(other["id"], first)
        token = self.command("inspect", item)["revision"]
        record["label"] = "Reviewed"
        self.command("edit", item, "--expected-revision", token, record=record)
        self.home = original
        self.assertIn(create, self.command("audit"))
        self.assertEqual(self.command("inspect", item)["label"], "Reviewed")
        copy = self.root / "Copy.kdbx"
        copy.write_bytes(self.file.read_bytes())
        self.assertFalse(any(r["operation"] != "audit" for r in self.command("audit", path=copy)))

    def test_typed_records_survive_reopen_and_keep_secrets_out_of_search(self):
        self.command("create")
        for category, fields, key in [
            ("login", {"password": LOGIN}, "password"),
            ("api-key", {"value": LOGIN + "z" * 1024}, "value"),
            ("secure-note", {"value": "Résumé\n" + LOGIN + "\n下書き"}, "value"),
            ("card", {"number": "4242424242424242", "expiry": "10/2030"}, "number"),
        ]:
            with self.subTest(category=category):
                record = {"version": 1, "category": category, "label": "Résumé " + category,
                          "tags": ["Fixture"], "fields": fields}
                item = self.command("add", record=record)["id"]
                self.assertEqual(self.command("get", item, "--field", key, "--reveal")["value"], fields[key])
                self.assertEqual(self.command("inspect", item)["category"], category)
        self.assertEqual(len(self.command("search", "fixture")), 4)
        self.assertEqual(len(self.command("search", "resume")), 4)
        self.assertEqual(self.command("search", "\u0301"), [])
        self.assertEqual(self.command("search", LOGIN), [])
        self.assertEqual(self.command("search", "424242"), [])

    @unittest.skipUnless(os.name == "nt", "Windows command catalog")
    def test_reviewed_tag_edit_and_exact_filters(self):
        self.command("create")
        item = self.command("add", record={"version": 2, "label": "Synthetic", "category": "login",
                                           "fields": {"password": LOGIN}, "tags": ["Example"]})["id"]
        self.assertNotIn("tags", self.command("inspect", item))
        old = self.command("inspect", item, "--tags")
        self.assertEqual(old["tags"], ["Example"])
        edit = (item, "--tags", "--expected-revision", old["revision"])
        tags = ["Café", "Team"]
        payload = json.dumps(dict(masterPassword=MASTER, tags=tags))
        before = self.file.read_bytes()
        for bad in [None, "Team", [123], [""], ["a"] * 33, ["bad\nline"]]:
            self.command("edit", *edit, reject=True, raw=json.dumps(dict(masterPassword=MASTER, tags=bad)))
        self.command("edit", *edit, "--field", "password", raw=payload, reject=True)
        self.command("edit", *edit, raw=json.dumps(dict(masterPassword=MASTER, tags=tags, value="x")), reject=True)
        self.command("edit", item, "--expected-revision", old["revision"], raw=payload, reject=True)
        self.assertTrue(self.file.read_bytes() == before)
        saved = self.command("edit", *edit, raw=payload)
        self.command("edit", *edit, raw=payload, reject=True)
        self.assertEqual(self.command("inspect", item, "--tags")["tags"], tags)
        self.assertEqual(self.command("list", "--tag", "Teamwork"), [])
        self.assertEqual(self.command("list", "--tag", "Tea"), [])
        self.assertEqual(self.command("list", "--tag", "team"), [])
        self.command("list", "--tag", "Team", "--recycle-bin", reject=True)
        row, = self.command("search", "cafe", "--tag", "Team", "--folder", old["groupID"])
        self.assertEqual(row["id"], item)
        self.assertEqual(row["revision"], saved["revision"])
        self.command("edit", item, "--tags", "--expected-revision", row["revision"],
                     raw=json.dumps(dict(masterPassword=MASTER, tags=[])))
        self.assertEqual(self.command("inspect", item, "--tags")["tags"], [])
        self.assertTrue(self.command("get", item, "--field", "password", "--reveal")["value"] == LOGIN)

    def test_field_edit_preserves_unselected_values_and_rejects_stale_or_mixed_input(self):
        self.command("create")
        seed = "JBSWY3DPEHPK3PXP"
        record = {"version": 2, "category": "login", "label": "Synthetic", "tags": ["Example"],
                  "fields": {"password": LOGIN, "username": "owner", "otp": seed}, "fieldTypes": {"otp": "mfa"}}
        item = self.command("add", record=record)["id"]
        old = self.command("show", item)
        edit = (item, "--expected-revision", old["revision"])
        replacement = " " + LOGIN + "-e\u0301-密碼 "
        payload = json.dumps({"masterPassword": MASTER, "value": replacement})
        before = self.file.read_bytes()
        for bad in [None, 123, "", "invalid\npassword"]:
            self.command("edit", *edit, "--field", "password", reject=True,
                         raw=json.dumps({"masterPassword": MASTER, "value": bad}))
        self.command("edit", *edit, "--field", "password", record=record, reject=True)
        self.command("edit", *edit, "--field", "password", reject=True,
                     raw=json.dumps({"masterPassword": MASTER, "value": replacement, "record": record}))
        self.command("edit", *edit, "--field", "missing", raw=payload, reject=True)
        self.command("edit", *edit, raw=payload, reject=True)
        self.command("ls", raw=payload, reject=True)
        self.assertEqual(before, self.file.read_bytes())
        saved = self.command("edit", *edit, "--field", "password", raw=payload)
        self.assertNotEqual(old["revision"], saved["revision"])
        self.command("edit", *edit, "--field", "username", raw=payload, reject=True)
        row, = self.command("search", "example")
        self.assertEqual(row["revision"], saved["revision"])
        self.assertEqual(self.command("get", item, "--field", "username", "--reveal")["value"], "owner")
        self.assertEqual(self.command("get", item, "--field", "password", "--reveal")["value"], replacement)
        self.assertRegex(self.command("show", item, "--field", "otp", "--reveal")["value"], r"^\d{6}$")
        self.assertRegex(self.command("show", item, "--totp", "--reveal")["value"], r"^\d{6}$")
        codes = self.command("ls", "--codes")
        self.assertEqual([row["id"] for row in codes], [item])
        self.assertNotIn(seed, json.dumps(codes))
        self.assertNotIn(seed, json.dumps(self.command("audit")))

    def test_environment_file_is_a_separate_attachment(self):
        self.command("create")
        file = {"name": ".env.development", "data": base64.b64encode(b"A=synthetic\r\nB=\n").decode()}
        source = self.root / file["name"]
        source.write_bytes(base64.b64decode(file["data"]))
        item = self.command("import-file", source, "--label", "Synthetic environment")["id"]
        source.write_bytes(b"x" * (16 * 1024 * 1024 + 1))
        self.command("import-file", source, "--label", "Too large", reject=True)
        source.unlink()
        read = (item, "--field", "attachment")
        self.command("attachment", *read, reject=True)
        self.command("get", *read, "--reveal", reject=True)
        self.command("attachment", item, "--field", "value", "--reveal", reject=True)
        self.command("attachment-rm", item, file["name"], "--expected-revision", self.command("show", item)["revision"], "--yes", reject=True)
        self.assertEqual(self.command("attachment", *read, "--reveal"), file)
        self.assertEqual(len(self.command("list")), 1)

    def test_show_stats_health_and_trash_shortcuts(self):
        self.command("db-create")
        ids = [self.command("add", record={"version": 1, "label": label, "category": "login",
                                           "fields": {"password": LOGIN}})["id"]
               for label in ["Synthetic first", "Synthetic second"]]
        seed = "JBSWY3DPEHPK3PXP"
        otp = self.command("add", record={"version": 1, "label": "Synthetic OTP", "category": "totp",
                                          "fields": {"value": seed, "account": "example:owner"}})["id"]
        self.assertEqual(self.command("ls"), self.command("list"))
        self.assertEqual([row["id"] for row in self.command("list", "--codes")], [otp])
        self.command("list", "--codes", "--category", "login", reject=True)
        self.command("list", "--codes", "--trash", reject=True)
        row = self.command("show", ids[0])
        self.assertEqual(row, self.command("inspect", ids[0]))
        self.command("show", ids[0], "--field", "password", reject=True)
        self.assertEqual(self.command("show", ids[0], "--field", "password", "--reveal")["value"], LOGIN)
        self.command("show", ids[0], "--totp", "--reveal", reject=True)
        self.command("show", otp, "--totp", reject=True)
        code = self.command("show", otp, "--totp", "--reveal")
        self.assertRegex(code["value"], r"^\d{6}$")
        self.assertTrue(-2 < code["expiresAt"] - time.time() <= 30)
        self.assertNotIn(seed, json.dumps(code))
        self.assertRegex(self.command("get", otp, "--field", "value", "--reveal")["value"], r"^\d{6}$")
        slots = self.command("status")["history"]["accessSlotsRemaining"]
        info = self.command("db-info")
        self.assertEqual(info["categories"], {"login": 2, "totp": 1})
        self.assertGreaterEqual(info["groups"], 1)
        self.assertNotIn("Synthetic", json.dumps(info))
        report = self.command("analyze")
        self.assertEqual(report["checked"], 2)
        self.assertFalse(report["breachChecked"])
        self.assertEqual(set(report["reuseGroups"][0]), set(ids))
        self.assertEqual({row["itemID"] for row in report["findings"]}, set(ids))
        if SIGNED or os.name == "nt":
            self.assertIsNone(slots)
            self.assertIsNone(self.command("status")["history"]["accessSlotsRemaining"])
        else:
            self.assertEqual(self.command("status")["history"]["accessSlotsRemaining"], slots - 4)
        self.assertNotIn("Synthetic", json.dumps(report))
        self.command("analyze", "--breaches", reject=True)
        remove = (ids[0], "--expected-revision", row["revision"])
        self.command("rm", *remove, reject=True)
        trash = self.command("rm", *remove, "--yes")["revision"]
        self.command("rm", ids[0], "--expected-revision", trash, "--yes", reject=True)
        self.assertEqual(self.command("ls", "--trash")[0]["id"], ids[0])
        self.assertEqual(self.command("db-info")["trash"], 1)
        self.assertEqual(self.command("analyze")["checked"], 1)

    def test_native_groups_bind_review_to_group_and_file(self):
        self.command("create")
        item = self.command("add", record={"version": 1, "label": "Synthetic", "category": "login",
                                           "fields": {"password": LOGIN}})["id"]
        root, = self.command("groups")
        self.assertTrue(root["root"])
        self.command("rmdir", root["id"], "--expected-revision", root["revision"], "--yes", reject=True)
        create = ("mkdir", root["id"], "--name", "Team", "--expected-revision", root["revision"])
        group = self.command(*create)["id"]
        self.command(*create, reject=True)

        def groups():
            return {row["id"]: row for row in self.command("folders")}

        rows = groups()
        rename = ("folder-rename", group, "--name", "Work", "--expected-revision")
        self.command(*rename, rows[root["id"]]["revision"], reject=True)
        self.command(*rename, rows[group]["revision"])
        self.assertTrue(groups()[group]["path"].endswith(" / Work"))
        self.assertEqual(self.command("ls", "--group", group), [])
        current, = self.command("ls", "--group", root["id"])
        move = ("mv", item, group, "--expected-revision", current["revision"])
        self.command(*move, reject=True)
        self.command(*move, "--yes")
        self.command(*move, "--yes", reject=True)
        self.assertEqual(self.command("ls", "--group", root["id"]), [])
        moved, = self.command("ls", "--group", group)
        self.assertEqual((moved["id"], moved["groupID"]), (item, group))
        remove = ("rmdir", group, "--expected-revision")
        self.command(*remove, groups()[group]["revision"], "--yes", reject=True)
        self.command("mv", item, root["id"], "--expected-revision", moved["revision"], "--yes")
        review = groups()[group]["revision"]
        self.command(*remove, review, reject=True)
        self.command(*remove, review, "--yes")
        self.assertEqual(set(groups()), {root["id"]})
        self.command("ls", "--group", group, reject=True)
        self.assertEqual(self.command("show", item)["groupID"], root["id"])
        self.assertEqual(self.command("get", item, "--field", "password", "--reveal")["value"], LOGIN)

    def test_native_binary_attachment_needs_review_and_never_overwrites(self):
        self.command("create")
        item = self.command("add", record={"version": 1, "label": "Synthetic", "category": "login",
                                           "fields": {"password": LOGIN}})["id"]
        source = self.root / "Synthetic file.bin"
        data = bytes(range(256)) * 64
        source.write_bytes(data)
        old = self.command("show", item)["revision"]
        self.command("attachment-import", item, source, "--expected-revision", old)
        row = self.command("show", item)
        self.assertEqual(row["attachments"], [{"name": source.name, "bytes": len(data)}])
        self.assertNotEqual(row["revision"], old)
        saved = self.file.read_bytes()
        self.command("attachment-import", item, source, "--expected-revision", row["revision"], reject=True)
        self.assertEqual(self.file.read_bytes(), saved)
        source.unlink()
        export = ("attachment-export", item, source.name, "--output", source, "--expected-revision")
        self.command(*export, old, "--reveal", reject=True)
        self.command(*export, row["revision"], reject=True)
        self.assertFalse(source.exists())
        self.command(*export, row["revision"], "--reveal")
        self.assertEqual(source.read_bytes(), data)
        self.assert_private_export(source)
        source.write_bytes(b"preserve")
        self.command(*export, row["revision"], "--reveal", reject=True)
        self.assertEqual(source.read_bytes(), b"preserve")
        remove = ("attachment-rm", item, source.name, "--expected-revision")
        self.command(*remove, old, "--yes", reject=True)
        self.command(*remove, row["revision"], reject=True)
        self.command(*remove, row["revision"], "--yes")
        self.assertEqual(self.command("show", item)["attachments"], [])
        self.assertEqual(self.command("get", item, "--field", "password", "--reveal")["value"], LOGIN)

    def test_change_factors_and_preserve_previous_copy(self):
        self.command("create")
        token = self.command("db-info")["revision"]
        keyfile = self.root / "synthetic.key"
        keyfile.write_bytes(bytes(range(32)))
        new = {"masterPassword": "synthetic-new-password", "keyFile": str(keyfile)}
        change = json.dumps({"masterPassword": MASTER, "newFactors": new})
        args = ("db-edit", "--expected-revision", token)
        self.command(*args, raw=change, reject=True)
        self.command(*args, "--yes", reject=True)
        self.command(*args, "--yes", raw=change)
        self.command("list", reject=True)
        self.command("list", password=new["masterPassword"], reject=True)
        self.assertEqual(self.command("list", raw=json.dumps(new)), [])
        previous, = self.command("status", raw=json.dumps(new))["localBackups"]
        self.assertEqual(self.command("list", path=Path(previous)), [])
        revert = json.dumps(dict(new, newFactors={"masterPassword": MASTER}))
        self.command(*args, "--yes", raw=revert, reject=True)
        self.command("db-edit", "--expected-revision", self.command("db-info", raw=json.dumps(new))["revision"], "--yes", raw=revert)
        self.assertEqual(self.command("list"), [])

    def test_csv_preview_checks_projected_and_combined_document_limits(self):
        self.command("create")
        csv = self.root / "synthetic.csv"
        args = ("import", csv, "--format", "generic-csv")
        def rows(start, end):
            csv.write_text("title,url,username,password\n" + "".join(
                f"Example {i},https://example.test,account-{i},{LOGIN}\n" for i in range(start, end)))

        def too_large(start, end):
            rows(start, end)
            before = self.file.read_bytes()
            preview = self.command(*args)
            self.assertEqual(len(preview["rows"]), end - start)
            self.assertFalse(preview["canApply"])
            self.assertTrue(preview["documentLimit"])
            self.command(*args, "--apply", "--expected-revision", preview["revision"], reject=True)
            self.assertTrue(self.file.read_bytes() == before)

        too_large(0, 5000)
        rows(0, 4097)
        preview = self.command(*args)
        self.assertTrue(preview["canApply"])
        self.assertNotIn("documentLimit", preview)
        applied = self.command(*args, "--apply", "--expected-revision", preview["revision"])
        self.assertEqual(applied["imported"], 4097)
        too_large(4097, 5000)
        rows(0, 4097)
        preview = self.command(*args)
        self.assertFalse(preview["canApply"])
        self.assertNotIn("documentLimit", preview)
        self.assertTrue(all(row["status"] == "unchanged" for row in preview["rows"]))

    def test_csv_review_is_bound_to_both_images(self):
        self.command("create")
        csv = self.root / "synthetic.csv"
        data = "title,password\nSynthetic," + LOGIN + "\n"
        csv.write_text(data)
        args = ("import", csv, "--format", "generic-csv")
        preview = self.command(*args)
        self.assertTrue(preview["canApply"])
        self.assertEqual(preview["rows"], [{"row": 2, "status": "insert"}])
        self.command(*args, "--apply", reject=True)
        apply = (*args, "--apply", "--expected-revision", preview["revision"])
        csv.write_text(data.replace("Synthetic", "Other"))
        self.command(*apply, reject=True)
        self.assertEqual(self.command("list"), [])
        csv.write_text(data)
        self.assertEqual(self.command(*apply)["imported"], 1)
        self.command(*apply, reject=True)
        self.assertFalse(self.command(*args)["canApply"])
        item, = self.command("list")
        self.assertEqual(self.command("get", item["id"], "--field", "password", "--reveal")["value"], LOGIN)

    def test_merge_uses_independent_factors_and_refuses_stale_or_conflicting_edits(self):
        self.command("create")
        base, other, out = [self.root / (n + ".kdbx") for n in ("base", "other", "merged")]
        for target in (base, other):
            self.command("backup", target)
        new = {"masterPassword": "synthetic-other-master"}
        self.command("db-edit", "--expected-revision", self.command("db-info", path=other)["revision"], "--yes",
                     path=other, raw=json.dumps({"masterPassword": MASTER, "newFactors": new}))
        for vault, title, password in [(self.file, "A", MASTER), (other, "B", new["masterPassword"])]:
            self.command("add", record={"version": 1, "label": title, "category": "login", "fields": {"password": LOGIN}},
                         path=vault, password=password)
        request = json.dumps({"masterPassword": MASTER, "otherFactors": new, "baseFactors": {"masterPassword": MASTER}})
        args = ("merge", other, "--base", base, "--output", out)
        self.command(*args, reject=True)
        preview = self.command(*args, raw=request)
        self.assertFalse(out.exists())
        self.assertEqual(len(preview["otherOnly"]), 1)
        apply = ("--apply", "--expected-revision", preview["revision"])
        self.command(*args[:-1], self.root / "different.kdbx", *apply, raw=request, reject=True)
        original = [v.read_bytes() for v in (self.file, base, other)]
        self.command(*args, *apply, raw=request)
        self.assertEqual({r["label"] for r in self.command("list", path=out)}, {"A", "B"})
        self.command(*args, *apply, raw=request, reject=True)
        self.assertEqual(original, [v.read_bytes() for v in (self.file, base, other)])
        self.command("add", record={"version": 1, "label": "C", "category": "login", "fields": {"password": LOGIN}})
        out.unlink()
        self.command(*args, *apply, raw=request, reject=True)
        self.assertFalse(out.exists())

    def test_merge_rejects_two_edits_to_the_same_entry(self):
        self.command("create")
        item = self.command("add", record={"version": 1, "label": "Shared", "category": "login",
                                          "fields": {"password": LOGIN}})["id"]
        base, other, out = [self.root / (name + ".kdbx") for name in ("base", "other", "merged")]
        for destination in (base, other):
            self.command("backup", destination)
        for target, suffix in [(self.file, "left"), (other, "right")]:
            token = self.command("show", item, path=target)["revision"]
            self.command("edit", item, "--field", "password", "--expected-revision", token, path=target,
                         raw=json.dumps({"masterPassword": MASTER, "value": LOGIN + suffix}))
        factors = {"masterPassword": MASTER}
        self.command("merge", other, "--base", base, "--output", out, reject=True,
                     raw=json.dumps(dict(factors, baseFactors=factors, otherFactors=factors)))
        self.assertFalse(out.exists())

    def test_generation_requires_explicit_disclosure(self):
        def run(*args):
            return subprocess.run([BINARY, "generate", *args], capture_output=True, text=True,
                                  env=dict(os.environ, CHAIN_HOME=str(self.home)), timeout=10)
        for args in [(), ("--kind", "pin", "--words", "6", "--reveal"), ("--length", "0", "--reveal")]:
            result = run(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        self.assertEqual(len(json.loads(run("--reveal").stdout)["value"]), 24)
        self.assertRegex(json.loads(run("--kind", "pin", "--reveal").stdout)["value"], r"^\d{6}$")
        self.assertEqual(len(json.loads(run("--kind", "passphrase", "--reveal").stdout)["value"].split("-")), 6)

    def test_key_file_is_required_after_reopen_and_recovery(self):
        factor = self.root / "Synthetic.key"
        factor.write_bytes(bytes(range(32)))
        payload = json.dumps({"masterPassword": MASTER, "keyFile": str(factor)})
        self.command("create", raw=payload)
        self.command("list", reject=True)
        backup, recovered = self.root / "backup.kdbx", self.root / "recovered.kdbx"
        self.command("backup", backup, raw=payload)
        factor.write_bytes(bytes(reversed(range(32))))
        self.command("list", raw=payload, reject=True)
        self.command("recover", recovered, raw=payload, path=backup, reject=True)
        self.assertFalse(recovered.exists())
        factor.write_bytes(bytes(range(32)))
        self.command("recover", recovered, raw=payload, path=backup)
        self.assertEqual(self.command("list", path=recovered, raw=payload), [])
        factor.unlink()
        self.command("list", path=recovered, raw=payload, reject=True)


if __name__ == "__main__":
    unittest.main()
