"""Run the synthetic demo through an installed npm or Homebrew launcher."""
import os
from pathlib import Path
import runpy
import sys
import unittest


def main():
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        raise SystemExit('Usage: python3 Tests/installed-terminal.test.py /path/to/bin/chain')
    # Use the command as installed, including the npm shim or Homebrew symlink.
    os.environ['CHAIN_TERMINAL_BINARY'] = str(Path(sys.argv[1]).absolute())
    terminal = runpy.run_path(str(Path(__file__).with_name('rust-tui.test.py')))['RustTerminalTests']
    terminal.arguments = ['tui', '--demo']
    # Signal tests in the full suite target the renderer PID directly. Here the
    # foreground process may be Node, so exercise the interface via the PTY.
    suite = unittest.TestSuite(terminal(name) for name in [
        'test_demo_uses_the_three_pane_layout_and_compacts_when_narrow',
        'test_minimum_size_keeps_lock_instructions_and_shortcuts_visible',
        'test_mask_reveal_lock_and_restore',
        'test_unicode_search_and_in_memory_edit',
        'test_bracketed_paste_cannot_reveal',
    ])
    if not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful():
        raise SystemExit(1)


if __name__ == '__main__':
    main()
