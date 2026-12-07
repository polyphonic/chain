"""Real PTY proof of hidden input/cancellation. Synthetic data only; no auth bypass.

Every case ends before LocalAuthentication or Keychain access. Native persistence
is independently tested by the opt-in Swift test on CI's disposable Keychain.
"""
import errno
import faulthandler
import os
import pty
import select
import subprocess
import tempfile
import termios
import time
import unittest
from pathlib import Path

BINARY = str(Path(os.environ.get('CHAIN_TEST_BINARY', 'dist/chain')).resolve())
COMMAND = [BINARY, "login", "add", "--label", "Synthetic GitHub", "--url", "https://github.com"]
LAUNCHER = str(Path(".build/terminal-launch").resolve())


class TerminalTests(unittest.TestCase):
    def setUp(self):
        # Cover native PTY calls as well as our Python polling loops. If a host
        # blocks inside libc, report the exact frame instead of hanging CI.
        faulthandler.dump_traceback_later(30, exit=True)

    def tearDown(self):
        faulthandler.cancel_dump_traceback_later()

    def session(self, responses, expected=None, command=None):
        with tempfile.TemporaryDirectory(prefix="chain-terminal-") as directory:
            terminal, slave = pty.openpty()
            process = subprocess.Popen([LAUNCHER, os.ttyname(slave), *(command or COMMAND)],
                                       stdin=subprocess.DEVNULL,
                                       env={**os.environ, "CHAIN_HOME": directory})
            os.set_blocking(terminal, False)
            output = b""
            try:
                def until(marker):
                    nonlocal output
                    deadline = time.monotonic() + 10
                    while marker not in output:
                        if time.monotonic() > deadline:
                            self.fail("Timed out waiting for synthetic prompt/result")
                        if select.select([terminal], [], [], 0.1)[0]:
                            try:
                                chunk = os.read(terminal, 8192)
                            except BlockingIOError:
                                continue
                            except OSError as error:
                                if error.errno == errno.EIO:
                                    self.fail(f"Synthetic test process ended before prompt/result: {output!r}")
                                raise
                            if not chunk:
                                self.fail(f"Synthetic test process ended before prompt/result: {output!r}")
                            output += chunk
                        elif process.poll() is not None:
                            self.fail(f"Synthetic test process exited before prompt/result: {output!r}")

                for marker, value in responses:
                    until(marker)
                    attributes = termios.tcgetattr(terminal)
                    self.assertFalse(attributes[3] & termios.ECHO)
                    self.assertTrue(attributes[3] & termios.ISIG)
                    self.assertEqual(attributes[6][termios.VINTR], b"\x03")
                    self.assertEqual(os.tcgetpgrp(terminal), process.pid)
                    os.write(terminal, value)
                if expected:
                    until(expected)
                # Keep draining output while waiting for exit: Darwin's
                # tcsetattr(TCSAFLUSH) waits for terminal output to drain before
                # restoring echo. Waiting without reading deadlocks cancellation.
                deadline = time.monotonic() + 10
                while process.poll() is None:
                    if time.monotonic() > deadline:
                        self.fail(f"Synthetic prompt process did not exit: {output!r}")
                    if select.select([terminal], [], [], 0.05)[0]:
                        try:
                            output += os.read(terminal, 8192)
                        except BlockingIOError:
                            continue
                status = process.returncode
                # libc must restore echo even after Ctrl-C or a validation error.
                self.assertTrue(termios.tcgetattr(terminal)[3] & termios.ECHO)
                for _, value in responses:
                    if len(value.strip()) > 1:
                        self.assertNotIn(value.strip(), output)
                self.assertNotEqual(status, 0)
                return output
            finally:
                os.close(terminal)
                os.close(slave)
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=2)

    def test_mismatched_passwords_are_hidden_and_not_saved(self):
        self.session([
            (b"Username (hidden): ", b"synthetic-github-user\n"),
            (b"Password (hidden): ", b"synthetic-private-password\n"),
            (b"Confirm password (hidden): ", b"synthetic-different-password\n"),
        ], b"confirmationMismatch")

    def test_cancellation_restores_echo(self):
        self.session([
            (b"Username (hidden): ", b"synthetic-github-user\n"),
            (b"Password (hidden): ", b"\x03"),
        ])

    def test_unicode_confirmation_requires_exact_bytes(self):
        self.session([
            (b"Username (hidden): ", b"synthetic-github-user\n"),
            (b"Password (hidden): ", "synthetic-e\u0301\n".encode()),
            (b"Confirm password (hidden): ", "synthetic-\u00e9\n".encode()),
        ], b"confirmationMismatch")

    def test_oversized_username_is_rejected_without_echo(self):
        self.session([(b"Username (hidden): ", b"x" * 257 + b"\n")], b"invalidInput")

    def test_no_terminal_never_falls_back_to_echoed_stdin(self):
        with tempfile.TemporaryDirectory(prefix="chain-no-terminal-") as directory:
            result = subprocess.run(COMMAND, input=b"synthetic\n", capture_output=True,
                                    start_new_session=True, timeout=10,
                                    env={**os.environ, "CHAIN_HOME": directory})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"terminalRequired", result.stderr)
            self.assertNotIn(b"synthetic", result.stdout)

    def test_native_libc_cancellation_baseline(self):
        self.session([(b"Probe (hidden): ", b"\x03")], command=["--probe"])


if __name__ == "__main__":
    Path(".build").mkdir(exist_ok=True)
    subprocess.run(["xcrun", "clang", "-Wall", "-Wextra", "-Werror",
                    "Tests/terminal-launch.c", "-o", LAUNCHER], check=True, timeout=30)
    unittest.main(verbosity=2)
