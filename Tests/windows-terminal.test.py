"""Run the synthetic terminal in an isolated ConPTY (pywinpty 3.1.2)."""
import os
from pathlib import Path
import select
import tempfile
import time
import unittest

BIN = Path(os.environ.get("CHAIN_KDBX_BINARY", Path(__file__).resolve().parents[1] / "rust/target/release/chain-tui.exe"))


@unittest.skipUnless(os.name == "nt", "Windows only")
class WindowsTerminal(unittest.TestCase):
    def test_demo_search_resize_lock_and_restore(self):
        try:
            from winpty import Backend, PtyProcess
        except ImportError:
            self.skipTest("Requires pywinpty")
        home = self.enterContext(tempfile.TemporaryDirectory())
        terminal = PtyProcess.spawn([str(BIN), "tui", "--demo"], backend=Backend.ConPTY,
                                    dimensions=(35, 120), env=dict(os.environ, CHAIN_HOME=home))
        self.addCleanup(terminal.close, True)
        transcript = ""

        def expect(marker, key=None):
            nonlocal transcript
            if key is not None:
                terminal.write(key)
            received = ""
            end = time.monotonic() + 6
            while True:
                remaining = end - time.monotonic()
                matched = marker in received
                if remaining <= 0 or not select.select([terminal.fileobj], [], [], min(remaining, .2) if matched else remaining)[0]:
                    if matched:
                        return received
                    self.fail(f"Missing demo marker: {marker!r} in {received[-180:]!r}")
                try:
                    chunk = terminal.read(8192)
                except EOFError:
                    if matched:
                        return received
                    self.fail("Terminal exited before the expected frame")
                received += chunk
                transcript += chunk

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
        self.assertIn("\x1b[?25h", transcript)
        for secret in ("synthetic-test-only", "demo-wifi-only", "not-a-real-private-key"):
            self.assertNotIn(secret, transcript)


if __name__ == "__main__":
    unittest.main()
