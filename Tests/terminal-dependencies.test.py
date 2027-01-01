"""Check target-specific Cargo features and the macOS OpenTUI build inputs."""
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('opentui_macos', ROOT / 'scripts/opentui_macos.py')
opentui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(opentui)


class TerminalDependencies(unittest.TestCase):
    def test_only_the_mac_application_library_enables_usb(self):
        usb = {'rusb', 'libusb1-sys', 'nusb', 'challenge_response'}
        for package, target, expected in [
            ('chain-engine', 'aarch64-apple-darwin', set()),
            ('chain-tui', 'aarch64-apple-darwin', set()),
            ('chain-apple-library', 'aarch64-apple-darwin', {'nusb', 'challenge_response'}),
            ('chain-apple-library', 'aarch64-apple-ios', set()),
            ('chain-apple-library', 'aarch64-apple-ios-sim', set()),
        ]:
            with self.subTest(package=package, target=target):
                tree = subprocess.check_output([
                    'cargo', '+1.89.0', 'tree', '--manifest-path', ROOT / 'Cargo.toml',
                    '--locked', '--offline', '-p', package, '--target', target,
                    '--edges', 'normal,build', '--prefix', 'none',
                ], text=True)
                self.assertEqual({line.split()[0] for line in tree.splitlines()} & usb, expected)

    def test_native_sources_reject_changes_and_links_before_building(self):
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp)
            source = native / 'build.zig'
            source.write_bytes(b'synthetic')
            pin = hashlib.sha256(b'build.zig\0' + opentui.digest(source)).hexdigest()
            with patch.object(opentui, 'NATIVE_SHA256', pin):
                opentui.check_sources(native)
                source.write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'differ'):
                    opentui.check_sources(native)
                (native / 'link').symlink_to(source)
                with self.assertRaisesRegex(ValueError, 'link'):
                    opentui.check_sources(native)

    def test_cache_rejects_video_and_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp)
            lib = native / 'libopentui.a'
            header = native / 'opentui.h'
            for contents in (b'synthetic', b'_avcodec_open2'):
                lib.write_bytes(b'!<arch>\n' + contents)
                (native / 'sha256').write_text(opentui.digest(lib).hex())
                if contents == b'synthetic':
                    with self.assertRaisesRegex(ValueError, 'Unexpected'):
                        opentui.verify_library(native)
                    header.write_bytes(b'synthetic')
                    opentui.verify_library(native)
                    lib.write_bytes(b'!<arch>\nchanged')
                with self.assertRaisesRegex(ValueError, 'Unexpected'):
                    opentui.verify_library(native)


if __name__ == '__main__':
    unittest.main()
