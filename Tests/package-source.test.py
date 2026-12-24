"""Check the source download with synthetic files, without running a native build."""
import os
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
write_archive = runpy.run_path(ROOT / 'scripts/package-source.py')['write_archive']


class SourceArchiveTests(unittest.TestCase):
    def test_metadata_is_portable_and_executable_bits_survive(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            root = work / 'chain-source'
            root.mkdir(mode=0o700)
            script = root / 'build.sh'
            script.write_bytes(b'#!/bin/sh\n')
            script.chmod(0o700)
            text = root / 'README.md'
            text.write_bytes(b'synthetic\n')
            text.chmod(0o600)
            first, second = work / 'one.gz', work / 'two.gz'
            write_archive(root, first)
            os.utime(script, (1, 1))
            text.chmod(0o644)
            write_archive(root, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as archive:
                for entry in archive:
                    self.assertEqual((entry.uid, entry.gid, entry.uname, entry.gname), (0, 0, '', ''))
                    self.assertEqual(entry.mtime, 0)
                self.assertEqual(archive.getmember('chain-source').mode, 0o755)
                self.assertEqual(archive.getmember('chain-source/build.sh').mode, 0o755)
                self.assertEqual(archive.getmember('chain-source/README.md').mode, 0o644)
                self.assertEqual(archive.extractfile('chain-source/README.md').read(), text.read_bytes())
            with self.assertRaises(FileExistsError):
                write_archive(root, first)

    def test_symlinks_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            root = work / 'chain-source'
            root.mkdir()
            (root / 'link').symlink_to('../outside')
            with self.assertRaisesRegex(ValueError, 'only source files'):
                write_archive(root, work / 'source.gz')


if __name__ == '__main__':
    unittest.main()
