"""Command discovery, terminal output and private prompts. Synthetic data only.

Every case ends before LocalAuthentication or Keychain access. Native persistence
is independently tested by the opt-in Swift test on CI's disposable Keychain.
"""
import errno
import faulthandler
import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import tempfile
import termios
import time
import unittest
from pathlib import Path

BINARY = str(Path(os.environ.get('CHAIN_TEST_BINARY', 'dist/chain')).resolve())
COMMAND = [BINARY, "login", "add", "--label", "Synthetic GitHub", "--url", "https://github.com"]
LAUNCHER = str(Path(".build/terminal-launch").resolve())


class ConsoleTests(unittest.TestCase):
    def test_every_command_rejects_an_unknown_flag_without_echo_or_storage(self):
        with tempfile.TemporaryDirectory(prefix="chain-flags-") as directory:
            env = dict(HOME=directory, CHAIN_HOME=directory, PATH="/usr/bin:/bin", LANG="en_US.UTF-8")
            def invoke(*args):
                return subprocess.run([BINARY, *args], env=env, cwd=directory, input=b"", capture_output=True, timeout=10)
            commands = json.loads(invoke("help", "--json").stdout)["commands"]
            self.assertTrue(commands)
            for command in commands:
                with self.subTest(command=command["name"]):
                    response = invoke(*command["path"], "--unsupported-synthetic-private-flag")
                    self.assertEqual(response.returncode, 1)
                    self.assertEqual(response.stdout, b"")
                    self.assertTrue(response.stderr)
                    self.assertNotIn(b"synthetic-private", response.stderr)
                    self.assertNotIn(b"\x1b", response.stderr)
                    self.assertEqual(os.listdir(directory), [])

    def test_piped_discovery_is_scoped_and_storage_free(self):
        with tempfile.TemporaryDirectory(prefix="chain-discovery-") as home:
            env = {**os.environ, "CHAIN_HOME": home, "TERM": "xterm-256color", "FORCE_COLOR": "1"}

            def read(*args):
                result = subprocess.run([BINARY, *args], input="", text=True, capture_output=True, env=env, timeout=5)
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertNotIn("\x1b", result.stdout)
                return result.stdout

            overview = read("--help")
            self.assertIn("chain menu", overview)
            self.assertIn("chain vault list", overview)
            self.assertIn("chain show ID", overview)
            self.assertIn("chain db info FILE", overview)
            self.assertNotRegex(overview, "--reveal|--apply")
            self.assertEqual(read("menu"), read("help", "--all"))
            catalog = json.loads(read("help", "--json"))
            self.assertEqual(catalog["edition"], "macos")
            self.assertEqual(catalog["schemaVersion"], 1)
            self.assertEqual(catalog["version"], read("-V").strip())
            items = json.loads(read("help", "item", "--json"))["commands"]
            self.assertTrue(all(c["path"][0] == "item" for c in items))
            inspect = next(c for c in items if c.get("shortcut") == "inspect")
            self.assertEqual(inspect["path"], ["item", "inspect"])
            self.assertEqual(json.loads(read("inspect", "--help", "--json"))["commands"], [inspect])
            get = next(c for c in items if c["name"] == "item get")
            self.assertIn("--reveal", get["flags"])
            self.assertEqual(json.loads(read("get", "--help", "--json"))["commands"], [get])
            self.assertEqual(read("get", "--help"), read("item", "get", "--help"))
            self.assertEqual(read("help", "grant", "preview"), read("grant", "preview", "--help"))
            self.assertEqual(read("demo"), read("demo", "--json"))
            invalid = subprocess.run([BINARY, "--json-errors", "help", "item", "synthetic-private"],
                                     input="", text=True, capture_output=True, env=env, timeout=5)
            self.assertEqual((invalid.returncode, invalid.stdout), (1, ""))
            self.assertEqual(json.loads(invalid.stderr)["error"]["code"], "invalidInput")
            self.assertNotRegex(invalid.stderr, "synthetic-private|Try ")
            self.assertEqual(os.listdir(home), [])

    def console(self, *args, columns=80, **env):
        with tempfile.TemporaryDirectory(prefix="chain-console-") as directory:
            master, slave = pty.openpty()
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, columns, 0, 0))
                environment = {**os.environ, "CHAIN_HOME": directory, "TERM": "xterm-256color",
                               "NO_COLOR": "1", "CLICOLOR": "1", **env}
                # Drain during the write: even one page of styled text can fill a Darwin PTY.
                output = b""
                deadline = time.monotonic() + 5
                with subprocess.Popen([BINARY, *args], stdin=slave, stdout=slave,
                                      stderr=subprocess.PIPE, env=environment) as process:
                    while time.monotonic() < deadline:
                        if select.select([master], [], [], 0.05)[0]:
                            output += os.read(master, 8192)
                        elif process.poll() is not None:
                            self.assertEqual(os.listdir(directory), [])
                            return process.returncode, output.decode(), process.stderr.read().decode()
                    process.kill()
                    self.fail("Console command did not exit")
            finally:
                os.close(master)
                os.close(slave)

    def test_human_console_and_explicit_json(self):
        status, output, errors = self.console("demo")
        self.assertEqual((status, errors), (0, ""))
        self.assertIn("Denied by default", output)
        self.assertNotIn("\x1b", output)
        for flag in ["--json", "--json-errors"]:
            status, output, errors = self.console("demo", flag)
            self.assertEqual((status, errors), (0, ""))
            self.assertEqual(json.loads(output)["revocation"], "passed")

    def test_help_layout_and_safe_usage_hints(self):
        colored = self.console("--help", NO_COLOR="")[1]
        self.assertIn("\x1b[1mChain\x1b[0m", colored)
        plain = self.console("--help")[1].splitlines()
        styled = colored.splitlines()
        for i in range(4):
            self.assertEqual(styled[i][:10], plain[i][:10])
            self.assertRegex(styled[i], r"^  [\u2800-\u28ff]{8}(?:   |$)")
        self.assertLessEqual(len(colored.splitlines()), 23)
        for settings in [{"CLICOLOR": "0"}, {"TERM": "dumb"}]:
            self.assertNotIn("\x1b", self.console("--help", NO_COLOR="", **settings)[1])
        self.assertEqual(json.loads(self.console("help", "item", "--json", NO_COLOR="")[1])["edition"], "macos")
        status, output, errors = self.console("-h", columns=40)
        self.assertEqual((status, errors), (0, ""))
        self.assertIn("Chain v", output)
        self.assertTrue(all(len(line) <= 40 for line in output.splitlines()))
        self.assertNotIn("\x1b", output)
        self.assertIn("chain item create", self.console("item")[1])
        status, output, errors = self.console("item", "synthetic-private")
        self.assertEqual((status, output), (1, ""))
        self.assertIn("Try chain help item", errors)
        self.assertNotIn("synthetic-private", errors)


class TerminalTests(unittest.TestCase):
    def setUp(self):
        # Cover native PTY calls as well as our Python polling loops. If a host
        # blocks inside libc, report the exact frame instead of hanging CI.
        faulthandler.dump_traceback_later(30, exit=True)

    def tearDown(self):
        faulthandler.cancel_dump_traceback_later()

    def session(self, responses, expected=None, command=None):
        with tempfile.TemporaryDirectory(prefix="chain-tui-") as directory:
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
