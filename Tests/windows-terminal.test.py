"""Run the synthetic terminal in ConPTY with pywinpty 3.1.2 and requirements-tui.txt."""
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import time
import unittest
import uuid

BIN = Path(os.environ.get("CHAIN_KDBX_BINARY", Path(__file__).resolve().parents[1] / "target/release/chain-tui.exe"))
ROWS, COLS = 35, 120


def rendered(transcript):
    # ConPTY can leave unchanged characters in place across frames.
    import pyte
    screen = pyte.Screen(COLS, ROWS)
    pyte.Stream(screen).feed(transcript)
    return "\n".join(screen.display)


@unittest.skipUnless(os.name == "nt", "Windows only")
class WindowsTerminal(unittest.TestCase):
    def test_windows_command_wording(self):
        def help_text(*topic):
            return subprocess.check_output([BIN, "help", *topic], encoding="utf-8")

        catalog = help_text("--json")
        commands = json.loads(catalog)["commands"]
        names = {command["name"] for command in commands}
        self.assertFalse(any(name.split()[0] == "windows" for name in names))
        self.assertTrue({"db recycle-bin list",
                         "db recycle-bin restore", "db recycle-bin purge"} <= names)
        self.assertIn("--recycle-bin", help_text("db", "list"))
        self.assertIn("key discover", names)
        discovery = help_text("key", "discover")
        for text in ("--home", "gpg4win", "GNUPGHOME"):
            self.assertIn(text, discovery)
        self.assertIn("--links", help_text("key", "list"))
        self.assertIn("--link", help_text("key", "sign"))
        self.assertIn("git commit", names)
        self.assertIn("agent access", names)
        for text in ("--device", "--db", "resume", "pause"):
            self.assertIn(text, help_text("agent", "access"))
        git = help_text("git", "commit")
        for text in ("--key", "--file", "hooks", "ALLOW", "120 UTF-8 bytes"):
            self.assertIn(text, git)
        self.assertNotIn("--stdin-json", git)
        for verb in ("link", "unlink"):
            self.assertIn("key " + verb, names)
            self.assertIn("ALLOW", help_text("key", verb))
            self.assertNotIn("--stdin-json", help_text("key", verb))
        self.assertIn("key aws-process", names)
        aws = help_text("key", "aws-process")
        self.assertIn("credential_process", aws)
        self.assertIn("ALLOW", aws)
        self.assertNotIn("--stdin-json", aws)
        self.assertIn("key ssh-add", names)
        ssh = help_text("key", "ssh-add")
        for text in ("15 minutes", "Git for Windows", "SSH_AUTH_SOCK", "ALLOW"):
            self.assertIn(text, ssh)
        self.assertNotIn("--stdin-json", ssh)
        for page in [catalog, help_text("--all"), *(help_text(*cmd["path"]) for cmd in commands)]:
            self.assertNotRegex(page, r"(?i)\b(trash(?:ed)?|keychain|macOS|Mac|iCloud|Finder|Touch ID|Face ID)\b|/path/|⌘")
        self.assertEqual(help_text("db", "trash"), help_text("db", "recycle-bin"))
        for verb in ("list", "restore", "purge"):
            self.assertEqual(help_text("db", "trash", verb), help_text("db", "recycle-bin", verb))

    def terminal(self, home, *args):
        try:
            from winpty import Backend, PtyProcess
        except ImportError:
            self.skipTest("Requires pywinpty")
        terminal = PtyProcess.spawn([str(BIN), *args], backend=Backend.ConPTY,
                                    dimensions=(ROWS, COLS), env=dict(os.environ, CHAIN_HOME=home))
        self.addCleanup(terminal.close, True)
        transcript = ""

        def expect(marker, key=None, timeout=6):
            nonlocal transcript
            if key is not None:
                terminal.write(key)
            received = ""
            end = time.monotonic() + timeout
            while True:
                remaining = end - time.monotonic()
                visible = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", received)
                matched = marker in received or marker in visible
                if remaining <= 0 or not select.select([terminal.fileobj], [], [], min(remaining, .2) if matched else remaining)[0]:
                    if matched:
                        return received
                    self.fail(f"Missing terminal marker: {marker!r}")
                try:
                    chunk = terminal.read(8192)
                except EOFError:
                    if matched:
                        return received
                    self.fail("Terminal exited before the expected frame")
                received += chunk
                transcript += chunk
        return terminal, expect, lambda: transcript

    def test_demo_search_resize_lock_and_restore(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        terminal, expect, capture = self.terminal(home, "tui", "--demo")

        expect("Example login")
        expect("Results", "/")
        expect("Wi-Fi", "wifi")
        expect("login", "\x1b")
        terminal.setwinsize(28, 96)
        expect("\x1b[6n")
        # Ctrl-L tears down the current renderer before drawing the lock frame.
        # ConPTY may buffer that frame until the next input.
        locked = expect("\x1b[?1049l", "\x0c")
        closed = expect("\x1b[?1049l", "q")
        self.assertIn("LOCKED", locked + closed)
        transcript = capture()
        self.assertNotRegex(transcript, r"(?i)\b(Touch ID|Keychain|this Mac|Trash)\b")
        self.assertIn("\x1b[?25h", transcript)
        for secret in ("synthetic-test-only", "demo-wifi-only", "not-a-real-private-key"):
            self.assertFalse(secret in transcript)

    def fixture(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        home = str(root / "device")
        file = str(root / "Fixture.kdbx")
        master, secret = "synthetic-master-only", "synthetic-protected-field"

        def db(verb, *args, **extra):
            result = subprocess.run([BIN, "db", verb, file, *args, "--stdin-json"],
                                    input=json.dumps(dict(masterPassword=master, **extra)).encode(),
                                    env=dict(os.environ, CHAIN_HOME=home), capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, verb)
            return json.loads(result.stdout)

        db("create")
        return root, home, file, master, secret, db

    def open_library(self, home, file, master, marker):
        terminal, expect, capture = self.terminal(home, file)
        expect("Enter Unlock")
        expect("Master password", "\r")
        expect("Key file path", master + "\r")
        expect(marker, "\r")
        return terminal, expect, capture

    def test_agent_switches_require_a_fresh_review(self):
        root, home, file, master, secret, db = self.fixture()
        catalog = Path(home) / "vault-catalog.json"
        vault = json.loads(catalog.read_bytes())["entries"][0]["id"]
        before = Path(file).read_bytes()

        def device(action):
            return json.loads(subprocess.check_output([BIN, "agent", "access", action, "--device"],
                env=dict(os.environ, CHAIN_HOME=home), stdin=subprocess.DEVNULL, timeout=10))["paused"]

        def access(action, mode="ok"):
            args = ["agent", "access", action]
            if action == "resume":
                args.append("--device")
            args.extend(["--db", vault])
            result = subprocess.run([BIN, *args], env=dict(os.environ, CHAIN_HOME=home), capture_output=True,
                                    input=b"ALLOW\r", timeout=10)
            self.assertTrue(result.returncode and not result.stdout)
            ui, expect, capture = self.terminal(home, *args)
            try:
                expect("Master password:")
                expect("Key file path", ("wrong" if mode == "wrong" else master) + "\r")
                if mode in ("wrong", "queued"):
                    expect("Check agent access status", "\rALLOW\r" if mode == "queued" else "\r")
                    return
                if action == "status":
                    expect('"active":', "\r")
                else:
                    expect("Type ALLOW", "\r")
                    if mode == "stale":
                        self.assertTrue(device("pause"))
                    if mode != "ok":
                        expect("Check agent access status", "\x1b" if mode == "cancel" else "ALLOW\r")
                        return
                    expect('"active":', "ALLOW\r")
                return tuple(f'"{key}":true' in capture() for key in ("enabled","paused","active"))
            finally:
                self.assertFalse(master in capture() or secret in capture())
                ui.close(True)

        self.assertEqual(access("status"), (False,False,False))
        access("enable","cancel")
        access("enable","queued")
        self.assertEqual(access("status"), (False,False,False))
        self.assertEqual(access("enable"), (True,False,True))
        self.assertTrue(device("pause"))
        access("resume","wrong")
        access("resume","stale")
        self.assertTrue(device("status"))
        self.assertEqual(access("disable"), (False,True,False))
        self.assertEqual(access("enable"), (True,True,False))
        self.assertEqual(access("resume"), (True,False,True))
        self.assertFalse(device("status"))
        self.assertTrue(Path(file).read_bytes() == before)

    def test_keepass_terminal_preferences_survive_restart(self):
        _, home, file, master, _, _ = self.fixture()
        idle = Path(home) / "terminal-idle.json"
        appearance = Path(home) / "terminal-appearance.json"

        def save(general, keys):
            terminal, expect, capture = self.open_library(home, file, master, "All items")
            expect("General", ",")
            if general:
                expect("Lock after inactivity", "\r")
            else:
                expect("Theme", "\x1b[B\r")
            if keys:
                terminal.write(keys)
            expect("Enter Unlock", "\r")
            expect("\x1b[?1049l", "q")
            self.assertFalse(master in capture())

        save(True, "\x1b[A" * 2)
        self.assertEqual(idle.read_bytes(), b"60")
        save(False, "\x1b[C\t\x1b[C")
        expected = {"version": 1, "accent": "999", "light": True}
        self.assertEqual(json.loads(appearance.read_bytes()), expected)
        save(False, "")
        self.assertEqual(json.loads(appearance.read_bytes()), expected)
        save(False, "\x1b[D")
        self.assertEqual(json.loads(appearance.read_bytes()), {**expected, "accent": "18k"})
        save(True, "")
        self.assertEqual(idle.read_bytes(), b"60")
        idle.write_bytes(b"86400")
        save(True, "")
        self.assertEqual(idle.read_bytes(), b"300")

    def test_keepass_access_activity(self):
        _, home, file, master, secret, db = self.fixture()
        item = db("add", record=dict(version=1, label="Example", category="login", fields={"password": secret}))["id"]
        _, expect, capture = self.open_library(home, file, master, "All items")
        expect("Encrypted history", "Y")
        expect("Search activity", "\r")
        expect("Create item", item + "\r")
        expect("Request details", "\x1b[B" * 3 + "\r")
        expect("Create item", "\r")
        expect("Enter Unlock", "\x1b")
        self.assertFalse(secret in capture() or master in capture())

    def test_keepass_activity_pages_after_legacy_import(self):
        _, home, file, master, _, db = self.fixture()
        vault, = json.loads((Path(home) / "vault-catalog.json").read_bytes())["entries"]
        edits = Path(home) / "edit-audit"
        edits.mkdir()
        item = str(uuid.uuid4())
        for n in range(208):
            event = dict(version=1, operation="record.create", vault=vault["id"],
                         record=item, status="saved", time=1700000000 + n)
            (edits / f"{uuid.uuid4()}.json").write_text(json.dumps(event))
        before = db("audit", "--item", item, "--limit", "400")
        self.assertEqual(len(before), 208)
        _, expect, capture = self.open_library(home, file, master, "All items")
        expect("Page 1", "Y")
        for action, page in (("Load older activity", 2), ("Load older activity", 3),
                             ("Previous page", 2), ("Refresh", 1)):
            expect(f"Page {page}", "/" + action.lower() + "\r\r")
            self.assertTrue(f"Page {page} ·" in rendered(capture()))
        expect("Enter Unlock", "\x1b")
        expect("\x1b[?1049l", "q")
        self.assertFalse(master in capture())
        self.assertEqual(db("audit", "--item", item, "--limit", "400"), before)

    @unittest.skipUnless(os.environ.get("CHAIN_TEST_IDLE") == "1", "Set CHAIN_TEST_IDLE=1 for the one-minute lock test")
    def test_keepass_idle_locks_folder_picker(self):
        _, home, file, master, _, _ = self.fixture()
        (Path(home) / "terminal-idle.json").write_bytes(b"60")
        _, expect, capture = self.open_library(home, file, master, "All items")
        expect("All groups and tags", "\x1bOR")
        started = time.monotonic()
        expect("Enter Unlock", timeout=72)
        self.assertGreater(time.monotonic() - started, 55)
        expect("\x1b[?1049l", "q")
        self.assertFalse(master in capture())

    def test_keepass_new_file_and_key_backup(self):
        root, home, file, master, _, db = self.fixture()
        for name, kind, data in [("fixture.bin", "file", b"synthetic-file-payload"),
                                 ("fixture.gpg", "private key", b"\xc5\x06\x04\0\0\0\0\x01synthetic-key-payload")]:
            source = root / name
            source.write_bytes(data)
            terminal, expect, capture = self.open_library(home, file, master, "All items")
            expect("New item", "n")
            expect(kind, "/" + kind)
            terminal.write("\r")
            expect("path", "\r")
            expect("Title:", str(source) + "\r")
            expect("Master password", kind + "\r")
            expect("Key file path", master + "\r")
            expect("Original file retained", "\r")
            expect("Enter Unlock", "\r")
            expect("\x1b[?1049l", "q")
            self.assertFalse(any(word in capture() for word in (master, "synthetic-key-payload", "synthetic-file-payload")))
            row, = db("search", kind)
            details = db("inspect", row["id"])
            self.assertEqual(details["attachments"], [{"name": name, "bytes": len(data)}])
            output = root / ("export-" + name)
            if kind == "private key":
                key, = db("key-list")
                self.assertEqual(key["id"], row["id"])
                args = ("key-export", row["id"])
            else:
                self.assertEqual(db("key-list"), [])
                args = ("attachment-export", row["id"], name)
            db(*args, "--output", output, "--expected-revision", details["revision"], "--reveal")
            self.assertTrue(output.read_bytes() == data == source.read_bytes())

    def select_action(self, terminal, expect, action):
        # ConPTY sends only changed cells. The reveal hint can leave part
        # of "Enter Actions" in place when focus moves to the details pane.
        expect("Items", "\r")
        expect("Back", "\r")
        expect(action, "/" + action)
        terminal.write("\r\x1b[B")

    def test_keepass_recovery_code_waits_for_confirmation(self):
        _, home, file, master, secret, db = self.fixture()
        item = db("add", record={"version": 1, "label": "Fixture", "category": "recovery-code",
                                 "fields": {"value": secret}})["id"]
        for confirm in (False, True):
            terminal, expect, capture = self.open_library(home, file, master, "Available")
            expect("Choose", "r")
            self.assertFalse(secret in capture())
            self.select_action(terminal, expect, "recovery")
            expect(item, "\r")
            self.assertFalse(secret in capture())
            if confirm:
                expect(secret, "USE\r")
                self.assertTrue(db("recovery-code-list")[0]["used"])
            expect("Enter Unlock", "\r")
            expect("\x1b[?1049l", "q")
            self.assertFalse(master in capture())
            self.assertEqual(secret in capture(), confirm)
            self.assertEqual(db("recovery-code-list")[0]["used"], confirm)
        _, expect, capture = self.open_library(home, file, master, "Used")
        expect("Choose", "r")
        expect("Items", "\r")
        actions = expect("Back", "\r")
        self.assertFalse("recovery" in actions or secret in capture())
        expect("Enter Unlock", "\x0c")
        expect("\x1b[?1049l", "q")

    def test_keepass_delete_permanently_checks_selected_id(self):
        _, home, file, master, secret, db = self.fixture()
        items = set()
        for _ in range(2):
            item = db("add", "--allow-duplicate", record={"version": 1, "label": "Duplicate",
                      "category": "login", "fields": {"password": secret}})["id"]
            db("delete", item, "--expected-revision", db("show", item)["revision"], "--yes")
            items.add(item)
        for confirm in (False, True):
            terminal, expect, capture = self.open_library(home, file, master, "All items")
            expect("Duplicate", "3")
            self.select_action(terminal, expect, "permanently")
            prompt = expect("Type PURGE", "\r")
            selected, = [item for item in items if item in prompt]
            other, = items - {selected}
            expect("Enter Unlock", "PURGE " + (selected if confirm else other) + "\r")
            expect("\x1b[?1049l", "q")
            self.assertFalse(master in capture() or secret in capture())
            self.assertEqual({row["id"] for row in db("list", "--recycle-bin")}, {other} if confirm else items)
        terminal, expect, _ = self.open_library(home, file, master, "All items")
        expect("Duplicate", "3")
        self.select_action(terminal, expect, "restore")
        expect("Enter Unlock", "\r")
        expect("\x1b[?1049l", "q")
        self.assertEqual([row["id"] for row in db("list")], [other])
        self.assertEqual(db("list", "--recycle-bin"), [])

    def test_keepass_filter_and_edit_selected_tags(self):
        _, home, file, master, secret, db = self.fixture()

        def add(tag):
            return db("add", "--allow-duplicate", record={
                "version": 2, "category": "login", "label": "Same title",
                "fields": {"password": secret}, "tags": [tag]})["id"]
        other, target = add("Alpha"), add("Zulu")
        terminal, expect, capture = self.open_library(home, file, master, "Same title")
        expect("Tag: Zulu", "\x1bOR")
        terminal.write("\x1b[B" * 3)
        self.assertTrue("Zulu" in expect("All items", "\r"))
        self.assertTrue("No" in expect("missing", "/missing"))
        expect("Zulu", "\x1b")
        expect("Enter Actions", "\r")
        expect("Choose", "\r")
        expect("tags", "/tags")
        terminal.write("\r\x1b[B")
        expect("Tags separated", "\r")
        expect("Enter Unlock", "Revised\r")
        expect("\x1b[?1049l", "q")
        self.assertFalse(any(value in capture() for value in (master, secret)))
        self.assertEqual(db("inspect", target, "--tags")["tags"], ["Revised"])
        self.assertEqual(db("inspect", other, "--tags")["tags"], ["Alpha"])

    def test_keepass_move_between_identically_named_folders(self):
        _, home, file, master, secret, db = self.fixture()
        for _ in range(2):
            root = db("groups")[0]
            db("mkdir", root["id"], "--name", "Team", "--expected-revision", root["revision"])
        root, first, second = db("folders")
        self.assertEqual(first["path"], second["path"])

        def add(group):
            item = db("add", "--allow-duplicate", record={
                "version": 2, "category": "login", "label": "Same title",
                "fields": {"password": secret}})["id"]
            db("mv", item, group["id"], "--yes", "--expected-revision", db("show", item)["revision"])
            return item

        other, target = add(first), add(second)
        terminal, expect, capture = self.open_library(home, file, master, "Same title")
        expect("Team", "\x1bOR")
        terminal.write("\x1b[B" * 2)
        expect("All items", "\r")
        expect("Enter Actions", "\r")
        expect("Choose", "\r")
        expect("group", "/group")
        terminal.write("\r\x1b[B")
        expect("Destination group", "\r")
        # Root is the first destination. The review must name the filtered item.
        expect(target, "\r")
        expect("Type MOVE", "\r")
        expect("Saved locally", "MOVE\r")
        expect("Enter Unlock", "\r")
        expect("\x1b[?1049l", "q")
        self.assertFalse(any(value in capture() for value in (master, secret)))
        self.assertEqual(db("show", target)["groupID"], root["id"])
        self.assertEqual(db("show", other)["groupID"], first["id"])
        self.assertEqual(db("list", "--group", second["id"]), [])

    @unittest.skipUnless(os.environ.get("CHAIN_KEEPASSXC_CLI"), "Requires KeePassXC CLI")
    def test_keepass_files_includes_passwordless_document(self):
        root, home, file, master, secret, db = self.fixture()
        db("add", record={"version": 1, "category": "login", "label": "A login",
                          "fields": {"password": secret}})
        source = root / "fixture.bin"
        source.write_bytes(b"synthetic-file-payload")
        # The type filter is available when Files contains at least two kinds.
        standalone = root / "standalone.bin"
        standalone.write_bytes(b"standalone-only")
        db("import-file", standalone, "--label", "Standalone")
        for verb, args in [("add", []), ("attachment-import", [source.name, source])]:
            result = subprocess.run([os.environ["CHAIN_KEEPASSXC_CLI"], verb, "-q", file, "Document", *args],
                                    input=master + "\n", text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, verb)
        self.assertEqual(db("search", "synthetic-file-payload"), [])
        _, expect, capture = self.open_library(home, file, master, "A login")
        # Either document may be selected first. The Attachments filter
        # selects the KeePassXC entry even when the standalone file sorts first.
        expect("Files", "\x1b[D" + "\x1b[B" * 5)
        expect("Attachments", "]")
        visible = rendered(capture())
        self.assertTrue("Document" in visible and "fixture.bin (22 bytes)" in visible)
        self.assertFalse("standalone.bin" in visible)
        expect("Enter Actions", "\x1b[C\r")
        expect("Choose", "\r")
        expect("Export", "/Export")
        expect("Enter Unlock", "\x0c")
        expect("\x1b[?1049l", "q")
        self.assertFalse(any(value in capture() for value in (master, secret, "synthetic-file-payload", "standalone-only")))


if __name__ == "__main__":
    unittest.main()
