"""Real PTY proof for the isolated Rust demo; never opens a user vault."""
import codecs
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import struct
import subprocess
import termios
import time
import unittest
import pyte

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get('CHAIN_TERMINAL_BINARY', ROOT / 'rust/target/release/chain-tui'))
LAUNCHER = ROOT / '.build/rust-tui-launch'

COLOR_VARIABLES = ('NO_COLOR', 'COLORTERM', 'FORCE_COLOR', 'CLICOLOR', 'CLICOLOR_FORCE', 'TERM_PROGRAM', 'TERM_PROGRAM_VERSION')

def terminal_environment(**values):
    """Run a test under exact colour-related variables (others are removed)."""
    def decorate(method):
        method.terminal_environment = values
        return method
    return decorate

class TerminalHarness(unittest.TestCase):
    arguments = ['--demo']
    marker = 'SYNTHETIC DEMO'
    def prepare_screen(self):
        """Allow tests to seed shell text or answer terminal queries before startup."""

    @classmethod
    def setUpClass(cls):
        LAUNCHER.parent.mkdir(exist_ok=True)
        # Build privately, then rename: concurrent suites never run a half-written launcher.
        staging = LAUNCHER.with_name(f'{LAUNCHER.name}.{os.getpid()}')
        subprocess.run(['cc', str(ROOT / 'Tests/terminal-launch.c'), '-o', str(staging)], check=True)
        os.replace(staging, LAUNCHER)

    def setUp(self):
        self.master, self.slave = pty.openpty()
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 100, 0, 0))
        self.original = termios.tcgetattr(self.master)
        self.screen = pyte.Screen(100, 30)
        self.stream = pyte.Stream(self.screen)
        self.prepare_screen()
        self.decoder = codecs.getincrementaldecoder('utf-8')('replace')
        self.output = b''
        # Colour depth comes only from the test, never from the developer's shell.
        environment = {k: v for k, v in os.environ.items() if k not in COLOR_VARIABLES}
        environment['TERM'] = 'xterm-256color'
        environment.update(getattr(getattr(self, self._testMethodName), 'terminal_environment', {}))
        binary = getattr(getattr(self, self._testMethodName), 'binary', BINARY)
        self.process = subprocess.Popen([str(LAUNCHER), os.ttyname(self.slave), str(binary), *self.arguments],
                                        stdin=subprocess.DEVNULL, env=environment)
        self.addCleanup(self.cleanup_terminal)
        self.until(self.marker)

    def reap(self, timeout):
        # Keep reading the PTY: an exiting process may block flushing unread
        # terminal output, so a bare wait() can time out under load.
        deadline = time.monotonic() + timeout
        while self.process.poll() is None:
            if time.monotonic() > deadline: raise subprocess.TimeoutExpired(self.process.args, timeout)
            self.drain(0.05)

    def cleanup_terminal(self):
        if self.process.poll() is None: self.process.kill()
        self.reap(5)
        if self.master >= 0: os.close(self.master)
        if self.slave >= 0: os.close(self.slave)

    def drain(self, duration=0.15):
        if self.master < 0:
            time.sleep(duration); return
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            if select.select([self.master], [], [], 0.02)[0]:
                chunk = os.read(self.master, 65536)
                self.output += chunk
                self.stream.feed(self.decoder.decode(chunk))

    def text(self): return '\n'.join(self.screen.display)

    def until(self, text):
        deadline = time.monotonic() + 5
        while text not in self.text():
            self.drain(0.05)
            if time.monotonic() > deadline or self.process.poll() is not None:
                self.fail(f'Missing {text!r}: {self.text()}')
        self.drain()

    def send(self, data):
        os.write(self.master, data)
        self.drain()

    def finish(self, key=b'q'):
        if key: self.send(key)
        deadline = time.monotonic() + 5
        while self.process.poll() is None and time.monotonic() < deadline: self.drain(0.05)
        self.process.wait(timeout=1); self.drain()
        self.assertEqual(self.process.returncode, 0)
        self.assertEqual(termios.tcgetattr(self.master), self.original)
        self.assertIn(b'\x1b[?1049l', self.output)
        self.assertIn(b'\x1b[?2004l', self.output)

    def disconnect_terminal(self):
        # Simulate closing the terminal window, not a key or graceful quit command.
        os.close(self.master); self.master = -1
        self.process.wait(timeout=3)
        self.assertIn(self.process.returncode, (0,1))

    def resize(self, width, height):
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))
        self.screen.resize(lines=height, columns=width)

class RustTerminalTests(TerminalHarness):
    @terminal_environment(TERM_PROGRAM='Apple_Terminal', NO_COLOR='1')
    def test_terminal_app_keeps_queries_off_the_shell_and_clears_on_shrink(self):
        self.until('Fields hidden')
        self.send(b'r')
        self.until('synthetic-test-only')
        mark = len(self.output)
        self.resize(54, 19)
        self.until('Fields hidden')
        self.assertNotIn(b'synthetic-test-only', self.output[mark:])
        self.assertIn(b'\x1b[2J', self.output[mark:])
        self.assertTrue(self.screen.display[2].endswith('╮'))
        self.assertTrue(self.screen.display[-4].endswith('╯'))
        self.send(b'\x1b[O')
        self.until('Demo locked')
        self.send(b'\r')
        self.until('Demo unlocked.')
        self.finish()
        # Terminal.app prints unsupported DECRQM, XTGETTCAP and Kitty queries.
        # The primary screen must never receive those bytes, even on re-entry.
        alternate = False
        for seq in self.output.split(b'\x1b'):
            if seq.startswith(b'[?1049h'):
                self.assertFalse(alternate)
                alternate = True
            elif seq.startswith(b'[?1049l'):
                self.assertTrue(alternate)
                alternate = False
            elif not alternate:
                self.assertFalse(seq.startswith((b'P+q', b'_G')) or b'$p' in seq)
        self.assertFalse(alternate)

    @terminal_environment(TERM_PROGRAM='Apple_Terminal', NO_COLOR='1')
    def test_minimum_size_keeps_lock_instructions_and_shortcuts_visible(self):
        self.resize(50, 12)
        self.until('Q Quit')
        self.send(b'\x0c')
        self.until('Demo locked')
        self.assertIn('Enter to unlock demo', self.text())
        self.assertIn('The demo needs no password or Touch ID.', self.text())
        self.assertNotIn('synthetic-user', self.text())
        self.send(b'\r')
        self.until('Demo unlocked.')
        self.assertIn('Ctrl-L Lock', self.screen.display[-1])
        self.assertIn('Q Quit', self.screen.display[-1])
        self.finish()

    def test_demo_uses_the_three_pane_layout_and_compacts_when_narrow(self):
        self.until('Synthetic Demo Vault'); self.until('Library'); self.until('All items · 5')
        self.until('Item details'); self.until('Fields hidden')
        self.assertNotIn('synthetic-test-only', self.text())
        self.resize(70, 24); self.drain(0.5)
        self.assertNotIn('─ Library ', self.text()); self.until('All items · 5')
        self.finish()

    def test_terminal_hangup_exits_without_an_orphaned_input_loop(self):
        self.disconnect_terminal()

    def test_mask_reveal_lock_and_restore(self):
        self.assertNotIn('synthetic-test-only', self.text())
        self.send(b'r'); self.until('synthetic-test-only')
        self.send(b'r'); self.until('Fields hidden')
        self.assertNotIn('synthetic-test-only', self.text())
        self.send(b'r'); self.until('synthetic-test-only')
        self.send(b'l'); self.until('Demo locked')
        self.assertNotIn('synthetic-user', self.text())
        self.send(b'\r'); self.until('Demo unlocked')
        self.assertNotIn('synthetic-test-only', self.text())
        self.finish()

    def test_resize_hides_a_revealed_entry(self):
        self.send(b'r'); self.until('synthetic-test-only')
        os.kill(self.process.pid, signal.SIGSTOP)
        os.waitpid(self.process.pid, os.WUNTRACED)
        try:
            self.resize(20, 5); os.write(self.master, b'y')
        finally:
            os.kill(self.process.pid, signal.SIGCONT)
        self.until('Resize to')
        self.resize(100, 30); self.until('SYNTHETIC DEMO')
        self.send(b'y'); self.assertNotIn('synthetic-test-only', self.text())
        self.assertNotIn('y reveal', self.text())
        self.finish()

    def test_bracketed_paste_cannot_reveal(self):
        self.send(b'\x1b[200~r\n\x1b[201~')
        self.assertNotIn('synthetic-test-only', self.text())
        self.finish()

    def test_unicode_search_and_in_memory_edit(self):
        self.send(b'/'); self.send('旅行'.encode()); self.send(b'\r')
        self.send(b'e'); self.until('Edit demo title')
        self.send(b'\x1b[200~' + ' • 🔑'.encode() + b'\x1b[201~')
        self.send(b'\r'); self.until('Demo title changed in memory only.')
        self.assertIn('旅行', self.text())
        self.finish()

    def test_countdown_advances_without_input(self):
        self.send(b'jjj'); self.until('Refreshes in')
        before = self.text(); self.drain(1.2)
        self.assertNotEqual(before, self.text())
        self.assertNotIn('12345678901234567890', self.text())
        self.finish()

    def test_sigterm_restores_terminal(self):
        self.process.terminate(); self.finish(key=None)

    def test_ctrl_c_restores_terminal(self):
        self.finish(key=b'\x03')

    def test_sigquit_restores_terminal(self):
        os.kill(self.process.pid, signal.SIGQUIT); self.finish(key=None)

    def test_sighup_signal_restores_terminal(self):
        os.kill(self.process.pid, signal.SIGHUP); self.finish(key=None)

    def test_suspend_restores_terminal_then_resume_relocks_and_redraws(self):
        self.send(b'r'); self.until('synthetic-test-only')
        os.kill(self.process.pid, signal.SIGTSTP); self.drain(0.8)
        self.assertIsNone(self.process.poll())
        stopped = termios.tcgetattr(self.master)
        # Ignore PENDIN, which the kernel may set while input is pending.
        self.assertEqual(stopped[3] & ~0x20000000, self.original[3] & ~0x20000000)
        self.assertEqual(stopped[:3], self.original[:3])
        suspended = self.output.rsplit(b'\x1b[?1049l', 1)
        self.assertEqual(len(suspended), 2, 'alternate screen left while stopped')
        self.assertIn(b'\x1b[?2004l', self.output); self.assertIn(b'\x1b[?25h', self.output)
        os.kill(self.process.pid, signal.SIGCONT); self.until('Demo locked')
        self.assertIn(b'\x1b[?1049h', self.output.rsplit(b'\x1b[?1049l', 1)[1], 're-entered the alternate screen')
        self.assertNotIn('synthetic-test-only', self.text())
        self.send(b'\r'); self.until('Demo unlocked'); self.finish()

    def test_noninteractive_and_implicit_modes_refused(self):
        for args in [[], ['--demo'], ['--vault', 'Personal']]:
            result = subprocess.run([str(BINARY), *args], input=b'', capture_output=True, timeout=3)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b'\x1b', result.stdout)
        self.finish()

if __name__ == '__main__': unittest.main()
