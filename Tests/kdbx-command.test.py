"""Cold owner operations in separate CLI processes, without a system keyring."""
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("CHAIN_KDBX_BINARY", ROOT / "rust/target/release/chain"))
MASTER = "synthetic-master-terminal-only"
LOGIN = "synthetic-login-secret"


class KeePassCommands(unittest.TestCase):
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
        if verb != "get":
            self.assertNotIn(LOGIN, result.stdout)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_lifecycle(self):
        self.command("create")
        self.command("create", reject=True)
        self.command("list", password="synthetic-wrong", reject=True)
        self.assertEqual(self.command("list"), [])
        record = {"version": 1, "category": "password", "label": "Synthetic café",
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
        self.assertTrue(list(self.root.glob("Synthetic.*.backup.kdbx")))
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

    def test_review_covers_file_and_title_collisions(self):
        self.command("create")
        record = {"version": 1, "category": "password", "label": "Café",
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
    def test_keepassxc_roundtrip_and_conflict(self):
        def xc(verb, *args, password=None):
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", *args, self.file, "Example"],
                                    input=MASTER + "\n" + (password + "\n" if password else ""),
                                    capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, "KeePassXC rejected the database or operation")
            return result.stdout.rstrip("\n")

        self.command("create")
        record = {"version": 1, "category": "password", "label": "Example",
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

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Set CHAIN_KEEPASSXC_CLI for external editor proof")
    def test_keepassxc_native_entry_key_file_and_binary(self):
        factor = self.root / "Synthetic.key"
        factor.write_bytes(bytes(range(32)))
        data = {"masterPassword": MASTER, "keyFile": str(factor)}
        self.command("create", raw=json.dumps(data))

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
        data["record"] = {"version": 1, "label": "External", "category": "password",
                          "fields": {"password": LOGIN + "-edited"}}
        self.command("edit", row["id"], "--expected-revision", row["revision"], raw=json.dumps(data))
        self.assertEqual(xc("show", options=["-s", "-a", "Password"]), LOGIN + "-edited")
        xc("attachment-export", "binary", exported)
        self.assertEqual(exported.read_bytes(), source.read_bytes())

    def test_capacity_diagnostic_does_not_consume_history(self):
        self.command("create")
        initial = self.command("status")["history"]
        self.assertEqual(initial, self.command("status")["history"])
        self.command("add", record={"version": 1, "label": "Example", "category": "password",
                                    "fields": {"password": LOGIN}})
        self.command("list")
        current = self.command("status")["history"]
        self.assertEqual(initial["accessSlotsRemaining"] - current["accessSlotsRemaining"], 2)
        self.assertEqual(initial["editSlotsRemaining"] - current["editSlotsRemaining"], 1)

    def test_typed_records_survive_reopen_and_keep_secrets_out_of_search(self):
        self.command("create")
        for category, fields, key in [
            ("password", {"password": LOGIN}, "password"),
            ("api-key", {"value": LOGIN + "z" * 1024}, "value"),
            ("secure-note", {"value": "Résumé\n" + LOGIN + "\n下書き"}, "value"),
            ("credit-card", {"number": "4242424242424242", "expiryMonth": "10", "expiryYear": "2030"}, "number"),
        ]:
            with self.subTest(category=category):
                record = {"version": 1, "category": category, "label": "Résumé " + category,
                          "tags": ["Fixture"], "fields": fields}
                item = self.command("add", record=record)["id"]
                self.assertEqual(self.command("get", item, "--field", key, "--reveal")["value"], fields[key])
                self.assertEqual(self.command("inspect", item)["category"], category)
        self.assertEqual(len(self.command("search", "fixture")), 4)
        self.assertEqual(self.command("search", LOGIN), [])
        self.assertEqual(self.command("search", "424242"), [])

    def test_environment_file_is_a_separate_attachment(self):
        self.command("create")
        file = {"name": ".env.development", "data": base64.b64encode(b"A=synthetic\r\nB=\n").decode()}
        source = self.root / file["name"]
        source.write_bytes(base64.b64decode(file["data"]))
        item = self.command("import-file", source, "--label", "Synthetic environment")["id"]
        source.write_bytes(b"x" * 8193)
        self.command("import-file", source, "--label", "Too large", reject=True)
        source.unlink()
        read = (item, "--field", "attachment")
        self.command("attachment", *read, reject=True)
        self.command("get", *read, "--reveal", reject=True)
        self.command("attachment", item, "--field", "value", "--reveal", reject=True)
        self.assertEqual(self.command("attachment", *read, "--reveal"), file)
        self.assertEqual(len(self.command("list")), 1)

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
