import importlib.util
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('publication_scan', ROOT / 'scripts/scan-publication.py')
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


class PublicationScanTests(unittest.TestCase):
    def archive(self, names):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED) as archive:
            for name, value in names:
                archive.writestr(name, value)
        return data.getvalue()

    def test_archives_are_flattened_without_following_member_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = scan.Snapshot(Path(temporary))
            snapshot.add('synthetic.zip', self.archive([('nested/file.txt', 'synthetic fixture')]))
            member = next(row for row in snapshot.entries if row['input'].endswith('!/nested/file.txt'))
            self.assertEqual((Path(temporary) / member['snapshot']).read_text(), 'synthetic fixture')
            self.assertFalse((Path(temporary) / 'nested').exists())

    def test_path_traversal_and_tar_links_fail_closed(self):
        for name in ['../outside', '/absolute', 'nested/../../outside', 'windows\\outside']:
            with tempfile.TemporaryDirectory() as temporary:
                with self.assertRaises(ValueError):
                    scan.Snapshot(Path(temporary)).add('synthetic.zip', self.archive([(name, 'synthetic')]))
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode='w:gz') as archive:
            member = tarfile.TarInfo('link'); member.type = tarfile.SYMTYPE; member.linkname = '../outside'
            archive.addfile(member)
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                scan.Snapshot(Path(temporary)).add('synthetic.tgz', data.getvalue())

    def test_encrypted_and_unparsed_archives_are_not_reported_clean(self):
        data = bytearray(self.archive([('synthetic.txt', 'synthetic')]))
        data[6] |= 1
        directory = data.index(b'PK\x01\x02'); data[directory + 8] |= 1
        for archive in [bytes(data), b'PK\x03\x04invalid', b'Rar!synthetic']:
            with tempfile.TemporaryDirectory() as temporary:
                with self.assertRaises(ValueError):
                    scan.Snapshot(Path(temporary)).add('synthetic-archive', archive)

    def test_decompression_depth_size_and_directory_count_are_bounded(self):
        data = self.archive([('payload.txt', 'synthetic')])
        for _ in range(scan.MAX_DEPTH):
            data = self.archive([('nested.zip', data)])
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                scan.Snapshot(Path(temporary)).add('nested.zip', data)
        for limits, archive in [
            ({'MAX_FILE': 1000}, self.archive([('large.txt', 'x' * 1001)])),
            ({'MAX_ENTRIES': 2}, self.archive([('a/', ''), ('b/', ''), ('c/', '')])),
            ({'MAX_TOTAL': 100}, b'x' * 101),
        ]:
            with tempfile.TemporaryDirectory() as temporary, patch.multiple(scan, **limits):
                with self.assertRaises(ValueError):
                    scan.Snapshot(Path(temporary)).add('synthetic', archive)

    def test_only_top_level_source_archive_has_a_larger_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            member = tarfile.TarInfo('p256_point.br.c.inc')
            member.size = 13
            path = root / 'chain-0.5.0-beta.1-source.tar.gz'
            with tarfile.open(path, 'w:gz') as tar:
                tar.addfile(member, io.BytesIO(b'synthetic C++'))
            with patch.object(scan, 'MAX_FILE', 64), patch.object(scan, 'MAX_SOURCE', 4096):
                with self.assertRaises(ValueError):
                    scan.read_regular(path)
                snap = scan.Snapshot(root)
                scan.add_artifact(snap, path, path.name)
                self.assertTrue(any(row['input'].endswith('.br.c.inc') and row['snapshot'].endswith('.txt')
                                    for row in snap.entries))
                with self.assertRaises(ValueError):
                    snap.add('artifact:' + path.name, path.read_bytes(), depth=1)
                with self.assertRaises(ValueError):
                    scan.add_artifact(snap, path, 'other.tgz')
                with self.assertRaises(ValueError):
                    scan.add_artifact(snap, path, path.name)
                for bounds in [{'MAX_SOURCE': path.stat().st_size - 1},
                               {'SOURCE_TOTAL': path.stat().st_size + member.size - 1},
                               {'SOURCE_ENTRIES': 1}]:
                    with patch.multiple(scan, **bounds), self.assertRaises(ValueError):
                        scan.add_artifact(scan.Snapshot(root), path, path.name)
                path.write_bytes(b'not a tar archive' * 10)
                with self.assertRaises(ValueError):
                    scan.add_artifact(scan.Snapshot(root), path, path.name)

    def test_gzip_fixtures_are_checked_with_the_same_limits_as_tar_members(self):
        import gzip
        data = gzip.compress(b'fixture') + gzip.compress(b' content')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            snapshot = scan.Snapshot(root)
            snapshot.add('example.gz', data)
            self.assertTrue(any((root / row['snapshot']).read_bytes() == b'fixture content'
                                for row in snapshot.entries))
            with patch.object(scan, 'MAX_FILE', 80), self.assertRaises(ValueError):
                scan.Snapshot(root).add('example.gz', gzip.compress(b'x' * 81))
            with patch.object(scan, 'MAX_DEPTH', 1), self.assertRaises(ValueError):
                scan.Snapshot(root).add('example.gz', gzip.compress(data))
            with self.assertRaises((ValueError, EOFError, OSError)):
                scan.Snapshot(root).add('example.gz', data[:-3])

    def test_scanner_read_error_invalidates_empty_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'dir.json').write_text('[]')
            for diagnostic in [b'ERR unexpected failure', b'could not read file: brotli']:
                result = scan.subprocess.CompletedProcess([], 0, b'', diagnostic)
                with patch.object(scan.subprocess, 'run', return_value=result), self.assertRaises(ValueError):
                    scan.scan('scanner', 'dir', root, root, root/'config', root/'ignore', root)

    def test_input_symlinks_and_fifo_are_rejected_without_waiting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root / 'file').write_text('synthetic')
            (root / 'link').symlink_to(root / 'file'); os.mkfifo(root / 'fifo')
            started = time.monotonic()
            for path in [root / 'link', root / 'fifo']:
                with self.assertRaises((ValueError, OSError)):
                    scan.read_regular(path)
            self.assertLess(time.monotonic() - started, 1)

    def test_binary_payload_gets_a_text_projection(self):
        with tempfile.TemporaryDirectory() as temporary:
            snapshot = scan.Snapshot(Path(temporary))
            snapshot.add('binary', b'\x00\xffsynthetic printable value\x00')
            projection = next(row for row in snapshot.entries if row['input'].endswith('#printable-strings'))
            self.assertTrue(projection['snapshot'].endswith('.txt'))
            self.assertIn('synthetic printable value', (Path(temporary) / projection['snapshot']).read_text())

    def test_real_scanner_detects_synthetic_token_and_redacts_reports(self):
        scanner = ROOT / '.build/security-tools/gitleaks'
        self.assertEqual(scan.digest(scan.read_regular(scanner)), scan.SCANNER_SHA256)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); inputs = root / 'inputs'; inputs.mkdir()
            output = root / 'reports'; output.mkdir()
            config = root / 'default.toml'; config.write_text('[extend]\nuseDefault = true\n')
            ignore = root / 'ignore'; ignore.write_text('')
            fake = 'ghp_' + 'AbCd0123' * 4 + 'wXyZ'
            (inputs / 'fixture.txt').write_text('synthetic_token = "' + fake + '"')
            self.assertGreater(scan.scan(scanner, 'dir', inputs, output, config, ignore, root), 0)
            report = (output / 'dir.json').read_text()
            self.assertNotIn(fake, report); self.assertNotIn(fake, (output / 'dir.log').read_text())
            self.assertTrue(all(row['Secret'] == 'REDACTED' for row in json.loads(report)))

    def test_changed_source_artifact_refs_or_untracked_files_invalidate_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            # Match the canonical Git root even when macOS puts TMPDIR under /var.
            root = Path(temporary).resolve()
            for name in ['source', 'artifact']:
                (root / name).write_bytes(b'synthetic')
            inventory = {'refs': ['refs/heads/main synthetic'], 'head': 'synthetic',
                         'workingTree': [{'path': 'source', 'sha256': scan.digest(b'synthetic')}],
                         'artifacts': [{'path': 'artifact', 'sha256': scan.digest(b'synthetic')}]}
            replies = [b'refs/heads/main synthetic\n', b'synthetic\n', b'source\0', b'']
            with patch.object(scan, 'git', side_effect=replies):
                scan.verify_inventory(root, inventory)
            for name in ['source', 'artifact']:
                (root / name).write_bytes(b'changed')
                with patch.object(scan, 'git', side_effect=replies), self.assertRaises(ValueError):
                    scan.verify_inventory(root, inventory)
                (root / name).write_bytes(b'synthetic')
            for index, value in [(0, b'changed-ref\n'), (1, b'changed-head\n'),
                                 (2, b'other-file\0'), (3, b'untracked\0')]:
                changed = list(replies); changed[index] = value
                with patch.object(scan, 'git', side_effect=changed), self.assertRaises(ValueError):
                    scan.verify_inventory(root, inventory)


if __name__ == '__main__':
    unittest.main(verbosity=2)
