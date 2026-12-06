"""Local release-build latency gate. Synthetic demo only; no native credentials.

Run on an otherwise idle Mac after building: make test-tui-performance.
CHAIN_TUI_BINARY can select a build for before/after comparison. Debug builds
are intentionally not exempt from the budget, so they reproduce the slowdown.
"""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess
import termios
import time
import unittest

spec = importlib.util.spec_from_file_location('terminal_tests', 'Tests/rust-tui.test.py')
terminal_tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(terminal_tests)
if os.environ.get('CHAIN_TUI_BINARY'):
    terminal_tests.BINARY = Path(os.environ['CHAIN_TUI_BINARY']).resolve()


class TerminalPerformanceTests(unittest.TestCase):
    def test_search_response_at_normal_and_large_sizes(self):
        results = []
        for width, height in [(110, 28), (180, 60)]:
            terminal = terminal_tests.RustTerminalTests('test_demo_uses_the_three_pane_layout_and_compacts_when_narrow')
            started = time.monotonic()
            terminal.setUp()
            try:
                startup_ms = (time.monotonic() - started) * 1000
                fcntl.ioctl(terminal.slave, termios.TIOCSWINSZ,
                            struct.pack('HHHH', height, width, 0, 0))
                terminal.screen.resize(lines=height, columns=width)
                # Allow the resize event and initial layout to settle. Typing
                # itself is measured without sleeps or a per-key debounce.
                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline:
                    terminal.drain()
                terminal.send(b'/')
                samples, query = [], ''
                for character in 'abcdefghijkl':
                    query += character
                    started = time.monotonic()
                    os.write(terminal.master, character.encode())
                    while query not in '\n'.join(terminal.screen.display):
                        terminal.drain(0.005)
                        self.assertIsNone(terminal.process.poll())
                        self.assertLess(time.monotonic() - started, 5,
                                        'Synthetic search did not respond within five seconds')
                    samples.append(round((time.monotonic() - started) * 1000, 2))
                results.append({'size': [width, height], 'startup_ms': round(startup_ms),
                                'key_response_ms': samples,
                                'median_ms': round(statistics.median(samples), 2),
                                'max_ms': max(samples)})
                terminal.send(b'\x1b')
                terminal.finish()
            finally:
                terminal.tearDown()
        print(json.dumps(results, indent=2), flush=True)
        for result in results:
            with self.subTest(size=result['size']):
                self.assertLess(result['median_ms'], 100, 'Median search latency exceeds 100 ms')
                self.assertLess(result['max_ms'], 250, 'A search response exceeds 250 ms')


if __name__ == '__main__':
    Path('.build').mkdir(exist_ok=True)
    subprocess.run(['xcrun', 'clang', '-Wall', '-Wextra', '-Werror',
                    'Tests/terminal-launch.c', '-o', terminal_tests.LAUNCHER], check=True)
    unittest.main(verbosity=2)
