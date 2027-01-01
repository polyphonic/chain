"""Exercise OpenTUI with a controlling terminal and synthetic vaults only."""
import json
import os
from pathlib import Path
import runpy
import shlex
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
harness = runpy.run_path(str(ROOT / "Tests/rust-tui.test.py"))
Harness = harness["TerminalHarness"]
BINARY = Path(os.environ.get("CHAIN_TERMINAL_BINARY", ROOT / "target/release/chain-tui"))
CLI = os.environ.get("CHAIN_TEST_BINARY")


def terminal_test(fn):
    fn.binary = BINARY
    return fn


def suspend_and_resume(test, keyboard=False):
    if keyboard:
        test.send(b"\x1a")
    else:
        os.kill(test.process.pid, signal.SIGTSTP)
    deadline = time.monotonic() + 5
    while not os.waitpid(test.process.pid, os.WUNTRACED | os.WNOHANG)[0]:
        test.drain(0.05)
        if time.monotonic() >= deadline:
            test.fail("Terminal did not suspend")
    try:
        local = termios.ECHO | termios.ICANON
        test.assertEqual(termios.tcgetattr(test.slave)[3] & local, test.original[3] & local)
    finally:
        os.kill(test.process.pid, signal.SIGCONT)


def menu_test(fn):
    fn.binary = Path(CLI).resolve() if CLI else BINARY
    return fn


class CommandMenuTests(Harness):
    marker = "Commands"
    arguments = ["menu"] if CLI else ["--mac-command-menu"]

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, CHAIN_HOME=str(self.home)))
        super().setUp()

    def prepare_screen(self):
        method = getattr(self, self._testMethodName)
        if getattr(method, "terminal_environment", {}).get("TERM_PROGRAM") == "Apple_Terminal":
            self.resize(42, 20)
            self.stream.feed("Earlier shell output\r\nPrevious result")
            # Answer the cursor query so the footer starts below existing output.
            self.screen.write_process_input = lambda reply: os.write(self.master, reply.encode())

    def close_menu(self, key):
        self.send(key)
        self.reap(5)
        self.drain()
        self.assertEqual(self.process.returncode, 0)
        self.assertEqual(termios.tcgetattr(self.master), self.original)
        self.assertNotIn(b"\x1b[?1049h", self.output)
        self.assertEqual(list(self.home.iterdir()), [])

    @menu_test
    @harness["terminal_environment"](TERM_PROGRAM="Apple_Terminal")
    def test_terminal_app_keeps_shell_output_without_printing_capability_queries(self):
        self.until("Esc Close")
        self.assertEqual([line.rstrip() for line in self.screen.display[:2]],
                         ["Earlier shell output", "Previous result"])
        self.assertNotIn("+q4d73", self.text())
        self.assertNotIn("Gi=31337", self.text())
        self.close_menu(b"\x1b")
        self.assertEqual(self.text().rstrip(), "Earlier shell output".ljust(42) + "\nPrevious result")
        self.stream.feed("\r\n" + "x" * 42 + "wrapped")
        self.assertIn("x" * 42 + "\nwrapped", self.text())

    @menu_test
    def test_filter_and_open_help_without_running_anything(self):
        self.send(b"grant")
        self.until("chain grant list [--agent NAME]")
        self.send(b"\x1b[B")
        self.until("chain grant preview --agent build")
        self.close_menu(b"\r")
        self.assertIn("USAGE", self.text())
        self.assertIn("--approve-on-use", self.text())
        self.assertNotIn("Esc Close", self.text())

    @menu_test
    def test_find_vault_and_read_instructions_without_disclosing(self):
        self.send(b"switch vault")
        self.until("chain vault list [--json]")
        self.send(b"\x15get value")
        self.until("chain item get ID --field FIELD --reveal")
        self.close_menu(b"\r")
        self.assertIn("chain --vault UUID get ID --field password --reveal", self.text())

    @menu_test
    def test_compact_no_matches_and_cancel(self):
        self.resize(42, 16)
        self.until("Enter Help")
        self.send(b"no-such-command\r")
        self.until("No matches")
        self.close_menu(b"\x1b")
        self.assertNotIn("USAGE", self.text())

    @menu_test
    def test_interrupt_before_opening_destructive_help(self):
        self.send(b"vault delete")
        self.until("chain vault delete --yes")
        self.close_menu(b"\x03")
        self.assertNotIn("USAGE", self.text())


class WorkspaceTests(Harness):
    marker = "Item details"

    @terminal_test
    def test_demo_editor_keeps_library_and_pinned_trash(self):
        self.resize(120, 45)
        self.drain(0.4)
        def sidebar():
            return [line[:20] for line in self.screen.display]
        bottom = next(i for i, row in enumerate(sidebar()) if "Recycle Bin" in row)
        self.assertTrue(sidebar()[bottom+1].startswith("╰"))
        self.send(b"e")
        self.until("Edit demo title")
        self.assertIn("Recycle Bin", sidebar()[bottom])
        self.assertIn("Keys", "\n".join(sidebar()))
        self.send(b"\x1b")
        self.until("All items · 5")
        self.assertIn("Recycle Bin", sidebar()[bottom])
        self.finish()

    @terminal_test
    def test_terminate_in_library_restores_terminal(self):
        self.process.terminate()
        self.finish(key=None)

    @terminal_test
    def test_library_locks_after_suspend(self):
        suspend_and_resume(self, keyboard=True)
        self.until("Demo locked")
        self.finish()

    @terminal_test
    def test_filter_mouse_selection_favorites_and_compact_layout(self):
        self.until("All items · 5")
        self.send(b"/no-such-item")
        self.until("No matching items")
        self.send(b"\x1b")
        self.until("All items · 5")
        # Click the second row as painted, independent of terminal font metrics.
        y = next(i for i, line in enumerate(self.screen.display, 1) if "Example Wi-Fi" in line)
        self.send(f"\x1b[<0;24;{y}M\x1b[<0;24;{y}m".encode())
        self.until("ssid")
        self.send(b"*")
        self.until("All items · 5")
        self.send(b"2")
        self.until("Favorites · 1")
        self.until("Example Wi-Fi")
        self.resize(52, 20)
        self.until("ssid")
        self.send(b"\x1b[D")
        self.until("─ Library ")
        self.assertNotIn("─ Item det", self.text())
        self.send(b"\x1b[C")
        self.until("ssid")
        self.assertNotIn("demo-wifi-only", self.output.decode(errors="ignore"))
        self.send(b"\x0c")
        self.resize(100, 30)
        self.until("Demo locked")
        self.finish()


@unittest.skipUnless(sys.platform == "darwin", "Apple owner fixture requires macOS")
class OwnerWorkspaceTests(Harness):
    marker = "Apple Keychain vault"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = Path(directory.name)
        helper = home / "fixture"
        fixture = ROOT / ".build/debug/ChainOwnerFixture"
        helper.write_text("#!/bin/sh\nexec " + shlex.quote(str(fixture)) + ' --tui-fixture "$@"\n')
        helper.chmod(0o700)
        self.arguments = ["--live", "--helper", str(helper)]
        self.enterContext(patch.dict(os.environ, CHAIN_HOME=str(home)))
        super().setUp()

    @terminal_test
    def test_access_activity_from_the_unlocked_library(self):
        self.send(b"\r")
        self.until("Synthetic Login")
        self.send(b"Y")
        self.until("ACCESS ACTIVITY")
        self.assertNotIn("synthetic-live-secret", self.text())
        self.send(b"\x1b")
        self.finish()

    @terminal_test
    def test_folders_and_review_precede_bottom_aligned_trash(self):
        self.send(b"\r")
        self.until("Synthetic Login")
        labels = ["All items", "Favorites", "Logins", "Wallet", "Secrets",
                  "Files", "Codes", "Notes", "Passkeys", "Keys", "Licenses", "Groups",
                  "Manage groups", "Review", "Overview", "Password health", "Access activity", "Agent access", "Recycle Bin"]
        rail = [line[:20] for line in self.screen.display]
        positions = [next(i for i, line in enumerate(rail) if label in line) for label in labels]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(positions[-1], 25)
        self.assertTrue(rail[positions[-1]+1].startswith("╰"))
        cell = self.screen.buffer[positions[-1]][rail[positions[-1]].index("Recycle Bin")]
        self.assertGreater(int(cell.fg[:2], 16), int(cell.fg[2:4], 16))
        self.send(b"\x1b[D" + b"\x1b[B" * 9)
        self.until("Keys · 0")
        self.send(b"\x1b[B")
        self.until("Licenses · 0")
        self.send(b"\x1b[B")
        self.until("Manage groups · 0")
        self.send(b"\x1b[B")
        self.until("Vault overview")
        self.send(b"\x1b[B")
        self.until("Password health · 0")
        self.send(b"\x1b[B" * 3)
        self.until("Archive · 0")
        # Archive scrolls into view above the pinned Recycle Bin.
        self.assertIn("Archive", self.screen.display[positions[-1] - 1][:20])
        self.assertIn("Recycle Bin", self.screen.display[positions[-1]][:20])
        self.send(b"\x1b[B")
        self.until("Recycle Bin · 0")
        self.send(b"\x1b[A")
        self.until("Archive · 0")
        self.send(b"\x1b[A")
        self.until("Agent access ·")
        self.send(b"\x1b[A" * 4 + b"\r")
        self.until("GROUPS")
        self.send(b"\x0c")
        self.finish()

    @terminal_test
    def test_reveal_and_compact_library_keep_trash_in_place(self):
        self.send(b"\r")
        self.until("synthetic-user")
        def row(label):
            return next(i for i, line in enumerate(self.screen.display) if label in line[:20])
        bottom = row("Recycle Bin")
        self.send(b"r")
        self.until("synthetic-live-secret")
        self.assertEqual(row("Recycle Bin"), bottom)
        self.assertLess(row("Keys"), bottom)
        self.send(b"\x1b")
        self.until("Fields hidden")
        self.resize(58, 16)
        self.drain(0.3)
        self.send(b"\x1b[D")
        self.until("─ Library ")
        y = row("Recycle Bin") + 1
        self.send(f"\x1b[<0;7;{y}M\x1b[<0;7;{y}m".encode())
        self.drain(0.3)
        if "─ Library " in self.text():
            self.send(b"\x1b[C")
        self.until("Recycle Bin · 0")
        self.assertNotIn("synthetic-live-secret", self.text())
        self.finish()

    @terminal_test
    def test_short_rail_pins_trash_while_scrolling(self):
        self.send(b"\r")
        self.until("Synthetic Login")
        self.resize(100, 18)
        self.drain(0.4)
        def trash_row():
            return next(i for i, line in enumerate(self.screen.display) if "Recycle Bin" in line[:20])
        bottom = trash_row()
        self.assertGreater(bottom, 9)
        self.send(b"\x1b[D" + b"\x1b[B" * 9)
        self.until("Keys · 0")
        self.assertEqual(bottom, trash_row())
        self.send(b"\x1b[B" * 7)
        self.until("Archive · 0")
        self.send(b"\x1b[B")
        self.until("Recycle Bin · 0")
        self.assertEqual(bottom, trash_row())
        selected = self.screen.buffer[bottom][self.screen.display[bottom].index("Recycle Bin")]
        self.assertEqual(selected.fg, "ffffff")
        self.assertGreater(int(selected.bg[:2], 16), int(selected.bg[2:4], 16))
        self.send(b"\x1b[A")
        self.until("Archive · 0")
        self.send(b"\x1b[A")
        self.until("Agent access ·")
        self.assertEqual(bottom, trash_row())
        self.send(b"\x1b[A\r")
        self.until("ACCESS ACTIVITY")
        self.send(b"\x1b")
        self.finish()

    @terminal_test
    def test_arrows_edit_search_and_choose_a_new_item_type(self):
        self.send(b"\r")
        self.until("Synthetic Login")
        # Insert a missing letter without navigating away from the input.
        self.send(b"\x06Lgin\x1b[D\x1b[D\x1b[Do")
        self.until("Login")
        self.send(b"\x1b[B")
        self.until("All items · 1")
        self.assertNotIn("Synthetic OTP", self.text())
        self.send(b"\x1b[C")
        self.until("Enter Actions")
        self.send(b"\x1b[D")
        self.until("All items · 1")
        self.assertIn("Login", self.screen.display[2])
        self.send(b"\x1b")
        self.until("All items · 2")
        self.send(b"\x0e")
        self.until("New item")
        self.send(b"\x1b[B")
        self.until("▶ Secure Notes")
        self.send(b"\x1b[A")
        self.until("▶ Logins")
        self.send(b"\r")
        self.until("Type a title")
        self.send(b"Synthetic draft\x1b[Bsynthetic-user\x1b[Bsynthetic-password-only")
        self.until("synthetic-user")
        self.assertNotIn(b"synthetic-password-only", self.output)
        self.send(b"\x0c")
        self.until("Locked")
        self.finish()

    @terminal_test
    def test_clickable_actions_follow_selection_and_never_cover_a_review(self):
        self.send(b"\r")
        self.until("synthetic-user")
        y, line = next((i, line) for i, line in enumerate(self.screen.display, 1) if "F2 Actions" in line)
        x = line.index("Actions") + 1
        click = f"\x1b[<0;{x};{y}M\x1b[<0;{x};{y}m".encode()
        self.send(click)
        self.until("▶ /  Find an item")
        self.send(b"\x1b")
        self.send(b"r")
        self.until("synthetic-live-secret")
        self.send(b"r")
        self.drain(0.3)
        self.assertNotIn("synthetic-live-secret", self.text())
        self.send(b"\x0c")
        self.until("Locked")
        self.finish()

    @terminal_test
    def test_open_reviewed_record_and_lock_from_library(self):
        self.send(b"\r")
        self.until("Item details")
        self.send(b"/Synthetic Login\r")
        self.until("All items · 1")
        sessions = self.output.count(b"\x1b[?1049h")
        self.send(b"\r")
        self.until("Enter Actions")
        self.assertIn("All items · 1", self.text())
        self.assertIn("synthetic-user", self.text())
        self.assertEqual(sessions, self.output.count(b"\x1b[?1049h"))
        self.send(b"r")
        self.until("synthetic-live-secret")
        self.send(b"r")
        self.until("Fields hidden")
        self.assertNotIn("synthetic-live-secret", self.text())
        self.send(b"\x1b[D")
        self.send(b"\x1b")
        self.until("All items · 2")
        self.send(b"\x1b[D\x1b[B")
        self.until("Favorites ·")
        self.send(b"\x1b[A\x1b[C\x1b[B")
        self.until("Algorithm")
        self.send(b"\x1b[C")
        self.until("Enter Actions")
        self.assertEqual(sessions, self.output.count(b"\x1b[?1049h"))
        self.send(b"\x1b[O")  # terminal loses focus
        self.until("Vault locked")
        self.assertNotIn("synthetic-live-secret", self.text())
        self.finish()


class KeePassWorkspaceTests(Harness):
    marker = "Unlock vault"
    master_password = b"synthetic-master-terminal-only"
    secret = b"synthetic-entry-terminal-only"

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        home, path = root / "catalog", root / "fixture.kdbx"
        self.enterContext(patch.dict(os.environ, CHAIN_HOME=str(home)))
        seed = type(self)(self._testMethodName)
        try:
            seed.create_file(path)
        finally:
            seed.doCleanups()
        # Populate extra fixtures before starting the reader, so it opens the
        # current file and catalog revisions.
        def add(*args, **fields):
            subprocess.run([BINARY, "--vault", str(path), *args, "--stdin-json"],
                           input=json.dumps({"masterPassword": self.master_password.decode(), **fields}),
                           capture_output=True, text=True, check=True, timeout=30)
        test = getattr(self, self._testMethodName)
        if getattr(test, "native_login", False):
            subprocess.run([os.environ["KEEPASSXC_CLI"], "add", "-p", "-u", "tester", path, "Native login"],
                           input=self.master_password + b"\n" + self.secret + b"\n",
                           capture_output=True, check=True, timeout=30)
            self.original_kdbx = path.read_bytes()
        if getattr(test, "inline_login", False):
            add("add", record={"version": 2, "label": "Test login", "category": "login", "tags": ["Sample"],
                               "fields": {"otp": "JBSWY3DPEHPK3PXP", "password": "synthetic-only-password"},
                               "fieldTypes": {"otp": "mfa"}})
        for name, title, data in getattr(test, "files", []):
            source = root / name
            source.write_bytes(data)
            add("attachment", "import", str(source), "--label", title)
        self.arguments = ["--kdbx", str(path)]
        super().setUp()

    def create_file(self, path):
        self.marker = "Open a KeePass file"
        self.arguments = ["--vaults"]
        if sys.platform == "darwin":
            self.arguments.extend(["--helper", ROOT / "Tests/empty-vault-list.sh"])
        super().setUp()
        self.send(b"/Create a KeePass vault\r\r")
        self.answer("Vault name:", b"Synthetic library")
        self.answer("File path", os.fsencode(path))
        self.answer("New master password (hidden):", self.master_password)
        self.answer("Confirm master password (hidden):", self.master_password)
        self.answer("Key file path", b"")
        self.answer("Saved locally", b"")
        self.until("Synthetic library")
        self.send(b"\r")
        self.unlock()
        self.send(b"n")
        self.until("New item")
        self.send(b"/Wi-Fi\r\r")
        self.until("Type a title")
        self.send(b"Guest network\tFixture\t\t" + self.secret + b"\x13")
        self.until("y save")
        self.send(b"y")
        self.factors()
        self.until("Unlock vault")
        # Reopen through the file-manager entry point and a second process.
        self.send(b"\x1b")
        self.until("D Set default")
        self.assertIn("Synthetic library", self.text())
        self.finish()
        self.assertNotIn(self.secret, self.output)
        self.assertNotIn(self.master_password, self.output)

    def answer(self, label, value):
        self.until(label)
        self.send(value + b"\r")

    def factors(self):
        self.answer("Master password (hidden):", self.master_password)
        self.answer("Key file path", b"")

    def unlock(self):
        self.until("Unlock vault")
        self.send(b"\r")
        self.factors()
        if sys.platform == "darwin" and not getattr(self, "declined_touch_id", False):
            self.answer("Use quick unlock for the rest of this session?", b"n")
            self.declined_touch_id = True
        self.until("Item details")

    def show_qr(self):
        self.send(b"\r")
        self.until("↑↓ Scroll")
        self.send(b"\r")
        self.until("Show Wi-Fi QR")
        self.send(b"\x1b[B\r")
        self.until("Any key hides")
        self.assertIn("▀", self.text())

    @terminal_test
    def test_activity_and_agent_access_from_file_library(self):
        self.unlock()
        self.send(b"Y")
        self.until("Recent access activity")
        self.assertNotIn(self.secret, self.output)
        self.send(b"\r")
        self.unlock()
        self.send(b"A")
        self.until("Agent permissions")
        self.assertNotIn(self.master_password, self.output)
        self.send(b"\x1b")
        self.until("Unlock vault")
        self.finish()

    @terminal_test
    def test_idle_setting_persists_and_relocks_the_file_library(self):
        self.unlock()
        self.send(b",")
        self.until("General")
        self.send(b"\r")
        self.until("Lock after inactivity")
        for minutes in (1, 2, 5, 10, 15, 30):
            self.assertIn(f"{minutes} min", self.text())
        self.send(b"/30 min\r\r")
        self.until("Unlock vault")
        preference = Path(os.environ["CHAIN_HOME"]) / "terminal-idle.json"
        self.assertEqual(preference.read_bytes(), b"1800")
        self.assertEqual(preference.stat().st_mode & 0o777, 0o600)
        self.unlock()
        self.send(b",")
        self.until("General")
        self.send(b"\r")
        self.until("Current")
        self.send(b"\r")
        self.until("Unlock vault")
        self.assertEqual(preference.read_bytes(), b"1800")
        self.finish()

    @terminal_test
    def test_settings_and_vault_manager_from_file_library(self):
        self.unlock()
        self.send(b",")
        self.until("Appearance")
        self.until("General")
        self.send(b"\x1b")
        self.until("Unlock vault")
        self.unlock()
        self.send(b"V")
        self.until("My vaults")
        self.send(b",")
        self.until("Appearance")
        self.assertNotIn(self.master_password, self.output)
        self.finish()

    @unittest.skipUnless(os.environ.get("KEEPASSXC_CLI"), "Requires KeePassXC")
    @terminal_test
    def test_browsing_a_native_login_preserves_the_encrypted_file(self):
        self.unlock()
        self.send(b"/Native login\r")
        self.until("All items · 1")
        self.assertIn("Native login", self.text())
        self.send(b"\x1b")
        self.until("All items · 2")
        self.finish()
        self.assertNotIn(self.secret, self.output)
        self.assertTrue(Path(self.arguments[1]).read_bytes() == self.original_kdbx, "Browsing rewrote the KDBX")

    test_browsing_a_native_login_preserves_the_encrypted_file.native_login = True

    @terminal_test
    def test_clearing_search_keeps_the_selected_login_and_masks_its_fields(self):
        self.unlock()
        self.send(b"/Test login\r")
        self.until("All items · 1")
        self.until("Tags  Sample")
        self.send(b"\x1b")
        self.until("All items · 2")
        self.assertIn("Tags  Sample", self.text())
        self.assertNotIn(b"synthetic-only-password", self.output)
        self.assertNotIn(b"JBSWY", self.output)
        self.finish()
    test_clearing_search_keeps_the_selected_login_and_masks_its_fields.inline_login = True

    @terminal_test
    def test_secrets_contains_wifi_and_codes_only_reveals_inline_code(self):
        self.unlock()
        self.send(b"\x1b[D" + b"\x1b[B" * 4)
        self.until("Secrets · 1")
        self.assertIn("Guest network", self.text())
        self.send(b"\x1b[B\x1b[B\x1b[C")
        self.until("Codes · 1")
        self.until("Tags  Sample")
        while time.time() % 30 > 27:
            self.drain(.25)
        self.send(b"r")
        self.until("r Hide")
        self.assertRegex(self.text(), r"\b\d{6}\b")
        self.send(b"r")
        self.until("Tags  Sample")
        self.assertNotIn(b"synthetic-only-password", self.output)
        self.assertNotIn(b"JBSWY", self.output)
        self.finish()
    test_secrets_contains_wifi_and_codes_only_reveals_inline_code.inline_login = True

    @terminal_test
    def test_files_filter_attachments_binary_and_text_and_keep_markdown_in_notes(self):
        self.unlock()
        self.send(b"\x1b[D" + b"\x1b[B" * 5)
        # KeePass stores the Markdown note as an attachment on its own entry.
        self.until("Files · 3")
        self.send(b"]")
        self.until("Attachments · 1")
        self.assertIn("Test markdown", self.text())
        self.assertIn("fixture.md", self.text())
        self.send(b"]")
        self.until("Binary · 1")
        self.assertIn("Test binary", self.text())
        self.send(b"]")
        self.until("Text · 1")
        self.assertIn("Test environment", self.text())
        self.send(b"\x1b[B\x1b[B")
        self.until("Notes · 1")
        self.assertIn("Test markdown", self.text())
        self.assertNotIn(b"private-payload", self.output)
        self.finish()
    test_files_filter_attachments_binary_and_text_and_keep_markdown_in_notes.files = [
        (".env.dev.md", "Test environment", b"KEY=private-payload"),
        ("fixture.bin", "Test binary", b"\xffprivate-payload"),
        ("fixture.md", "Test markdown", b"# private-payload"),
    ]

    @terminal_test
    def test_keys_preserve_file_membership_and_hide_contents(self):
        self.unlock()
        self.send(b"\x1b[D" + b"\x1b[B" * 5)
        self.until("Files · 2")
        self.send(b"\x1b[B" * 4)
        self.until("Keys · 1")
        self.assertIn("SSH fixture", self.text())
        self.assertNotIn("Ordinary fixture", self.text())
        self.assertNotIn(b"private-payload", self.output)
        self.finish()
    test_keys_preserve_file_membership_and_hide_contents.files = [
        ("id_ed25519", "SSH fixture", b"private-payload"),
        ("fixture.txt", "Ordinary fixture", b"private-payload"),
    ]

    @terminal_test
    def test_reveal_toggle_keeps_the_same_unlocked_file_session(self):
        self.unlock()
        self.assertNotIn(self.secret, self.output)
        self.send(b"r")
        self.until(self.secret.decode())
        self.send(b"r")
        self.until("••••")
        self.assertNotIn(self.secret.decode(), self.text())
        self.send(b"r")
        self.until(self.secret.decode())
        self.send(b"\x0c")
        self.until("Unlock vault")
        self.assertNotIn(self.secret.decode(), self.text())
        self.finish()

    @terminal_test
    def test_review_favorite_reopen_and_show_wifi_qr(self):
        self.unlock()
        self.send(b"/Fixture\r")  # Search the SSID without rendering it.
        self.until("All items · 1")
        self.send(b"*")
        self.unlock()
        self.send(b"2")
        self.until("Favorites · 1")
        sessions = self.output.count(b"\x1b[?1049h")
        self.send(b"\x1b[C\r")
        self.until("Show Wi-Fi QR")
        self.assertIn("Favorites · 1", self.text())
        self.send(b"\x1b")
        self.until("↑↓ Scroll")
        self.send(b"\x1b[D")
        self.until("Enter Open")
        self.assertIn("Guest network", self.text())
        self.resize(60, 16)
        self.drain(.3)
        self.send(b"\x1b[D")
        self.until("─ Library ")
        self.send(b"\x1b[C")
        self.until("Favorites · 1")
        self.resize(100, 30)
        self.until("Item details")
        self.assertEqual(sessions, self.output.count(b"\x1b[?1049h"))
        self.show_qr()
        self.resize(70, 24)
        self.until("Unlock vault")
        self.assertNotIn("▀", self.text())
        self.assertNotIn(self.secret, self.output)
        self.assertNotIn(self.master_password, self.output)
        self.finish()

    @terminal_test
    def test_qr_expiry_and_suspend_require_unlock(self):
        self.unlock()
        self.show_qr()
        self.drain(20)
        self.until("Unlock vault")
        self.assertNotIn("▀", self.text())
        self.unlock()
        self.show_qr()
        suspend_and_resume(self)
        self.until("Unlock vault")
        self.assertNotIn("▀", self.text())
        self.assertNotIn(self.secret, self.output)
        self.finish()


if __name__ == "__main__":
    unittest.main()
