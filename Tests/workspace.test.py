"""Exercise OpenTUI with a controlling terminal and synthetic vaults only."""
import os
from pathlib import Path
import runpy
import shlex
import signal
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
Harness = runpy.run_path(str(ROOT / "Tests/rust-tui.test.py"))["TerminalHarness"]
BINARY = Path(os.environ.get("CHAIN_TERMINAL_BINARY", ROOT / "rust/target/release/chain"))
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

    def close_menu(self, key):
        self.send(key)
        self.reap(5)
        self.drain()
        self.assertEqual(self.process.returncode, 0)
        self.assertEqual(termios.tcgetattr(self.master), self.original)
        self.assertNotIn(b"\x1b[?1049h", self.output)
        self.assertEqual(list(self.home.iterdir()), [])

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
    def test_trash_is_separate_but_one_step_from_licenses(self):
        self.send(b"\r")
        self.until("Synthetic Login")
        labels = ["All items", "Favorites", "Logins", "Wallet", "Developer", "Secrets",
                  "Files", "Codes", "Notes", ".env Files", "Passkeys", "Licenses", "Trash"]
        rail = [line[:20] for line in self.screen.display]
        positions = [next(i for i, line in enumerate(rail) if label in line) for label in labels]
        self.assertEqual(positions, sorted(positions))
        self.assertGreater(positions[-1] - positions[-2], 1)
        self.send(b"\x1b[D" + b"\x1b[B" * 11)
        self.until("Licenses · 0")
        self.send(b"\x1b[B")
        self.until("Trash · 0")
        self.send(b"\x1b[A")
        self.until("Licenses · 0")
        self.send(b"\x0c")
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
        self.until("y reveal")
        self.send(click)
        self.assertIn("y reveal", self.text())
        self.assertNotIn(b"synthetic-live-secret", self.output)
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
        self.until("y reveal")
        self.send(b"\x1b")
        self.until("All items · 1")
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
        self.assertNotIn(b"synthetic-live-secret", self.output)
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
            self.answer("Use Touch ID for later unlocks", b"n")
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
