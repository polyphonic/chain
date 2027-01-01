"""Exercise release verification with disposable keys and an isolated GnuPG home."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class ReleaseSignatures(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix='sig-')
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        home = root / 'gpg'
        home.mkdir(mode=0o700)
        self.env = dict(os.environ, HOME=str(root), GNUPGHOME=str(home))
        self.addCleanup(subprocess.run, ['gpgconf', '--homedir', home, '--kill', 'all'], env=self.env)
        checkout = root / 'trusted source'
        self.keys = checkout / 'packaging/signing'
        self.keys.mkdir(parents=True)
        self.script = checkout / 'scripts/release-signatures.mjs'
        self.script.parent.mkdir()
        shutil.copyfile(Path(__file__).resolve().parents[1] / 'scripts' / self.script.name, self.script)
        (checkout / 'package.json').write_text('{"version":"1.2.3-test.1"}')
        self.assets = root / 'downloads'
        self.assets.mkdir()
        self.archive = self.assets / 'chain-1.2.3-test.1.tgz'
        self.archive.write_bytes(b'synthetic package')
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.source = self.assets / 'chain-1.2.3-test.1-source.tar.gz'
        self.windows = self.assets / 'chain-1.2.3-test.1-windows-x64.zip'
        self.source.write_bytes(b'synthetic source')
        self.windows.write_bytes(b'synthetic windows')
        self.digests = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.source, self.windows)]
        self.manifest = self.assets / 'SHA256SUMS'
        self.pgp = self.assets / 'SHA256SUMS.asc'
        self.ml = self.assets / 'SHA256SUMS.ml-dsa-87'
        self.private = root / 'synthetic.key'

        # Neither test identity is usable outside this temporary directory.
        self.gpg('--quick-generate-key', 'Synthetic releases', 'ed25519', 'cert', '1y')
        primary = next(line.split(':')[9] for line in self.gpg('--with-colons', '--list-keys')
                       .decode().splitlines() if line.startswith('fpr:'))
        self.gpg('--quick-add-key', primary, 'ed25519', 'sign', '1y')
        (self.keys / 'chain-release.asc').write_bytes(self.gpg('--armor', '--export', primary))
        self.command('openssl', 'genpkey', '-algorithm', 'ML-DSA-87', '-aes-256-cbc',
                     '-pass', 'stdin', '-out', self.private)
        self.private.chmod(0o600)
        self.command('openssl', 'pkey', '-in', self.private, '-pubout', '-out', self.keys / 'chain-ml-dsa-87.pub')

    def command(self, *args, success=True):
        result = subprocess.run(args, env=self.env, capture_output=True, timeout=20,
                                input=b'synthetic-test-only\n', start_new_session=True)
        self.assertEqual(result.returncode == 0, success, result.stderr.decode())
        return result.stdout

    def gpg(self, *args):
        return self.command('gpg', '--no-options', '--batch', '--pinentry-mode', 'loopback',
                            '--passphrase', '', *args)

    def sign(self, digest=None, success=True):
        self.command('node', self.script, 'sign', self.assets, digest or self.digest, *self.digests, self.private, success=success)

    def verify(self, success):
        self.command('node', self.script, 'verify', self.assets, success=success)

    def test_requires_all_reviewed_digests(self):
        for i in range(2):
            original = self.digests[i]
            self.digests[i] = '0' * 64
            self.sign(success=False)
            self.assertFalse(self.manifest.exists())
            self.digests[i] = original

    def test_signs_only_the_reviewed_digest_and_preserves_existing_signatures(self):
        self.sign('0' * 64, success=False)
        self.private.chmod(0o644)
        self.sign(success=False)
        self.private.chmod(0o600)
        self.assertFalse(self.manifest.exists())
        self.sign()
        self.assertEqual(self.manifest.read_text(), ''.join(
            f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n'
            for p in (self.archive, self.source, self.windows)))
        self.sign(success=False)
        self.verify(True)
        self.gpg('--verify', self.pgp, self.manifest)
        self.command('openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey',
                     self.keys / 'chain-ml-dsa-87.pub', '-sigfile', self.ml, '-in', self.manifest)

    def test_requires_both_signatures_exact_name_and_unmodified_bytes(self):
        self.sign()
        for path in (self.archive, self.source, self.windows, self.manifest, self.pgp, self.ml):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                path.unlink()
                self.verify(False)
                path.write_bytes(bytes([original[0] ^ 1]) + original[1:])
                self.verify(False)
                path.write_bytes(original)
        # Even two genuine signatures cannot authorize a different file list.
        self.manifest.write_text(f'{self.digest}  ../different.tgz\n')
        self.pgp.write_bytes(self.gpg('--armor', '--digest-algo', 'SHA512', '--output', '-',
                                       '--detach-sign', self.manifest))
        self.command('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', self.private,
                     '-in', self.manifest, '-out', self.ml)
        self.verify(False)

    def test_ignores_other_trusted_signers_and_replacement_keys_in_downloads(self):
        self.sign()
        self.gpg('--quick-generate-key', 'Other synthetic signer', 'ed25519', 'sign', '1y')
        (self.assets / 'chain-release.asc').write_bytes(self.gpg('--armor', '--export', 'Other synthetic'))
        original = self.pgp.read_bytes()
        self.pgp.write_bytes(self.gpg('--local-user', 'Other synthetic', '--armor', '--digest-algo',
                                       'SHA512', '--output', '-', '--detach-sign', self.manifest))
        self.verify(False)
        self.pgp.write_bytes(original)
        self.command('openssl', 'genpkey', '-algorithm', 'ML-DSA-87', '-out', self.private)
        self.command('openssl', 'pkey', '-in', self.private, '-pubout', '-out', self.assets / 'chain-ml-dsa-87.pub')
        self.command('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', self.private,
                     '-in', self.manifest, '-out', self.ml)
        self.verify(False)


if __name__ == '__main__':
    unittest.main()
