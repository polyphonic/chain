#!/usr/bin/env python3
"""Real terminal first-run/KDBX proof. All data and passwords are synthetic."""
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import signal
import struct
import sys
import subprocess
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get('CHAIN_TERMINAL_BINARY', ROOT / 'target/release/chain-tui'))
SIGNED = os.environ.get('CHAIN_EXPECT_ENCRYPTED_HISTORY') == '1'
FILE_VAULT = 'Synthetic KeePass'
PASSWORD = b'synthetic-master-terminal-only'
SECRET = b'synthetic-entry-terminal-only'
FILE_MARKER = b'synthetic-file-contents'


class Terminal:
    def __init__(self, directory, *args, binary=None):
        # Open the manager even when a startup vault is set. Startup tests
        # pass --startup explicitly. Keep Mac helper discovery isolated.
        if not args and binary is None:
            args = ('--vaults',)
            if sys.platform == 'darwin':
                args += ('--helper', ROOT / 'Tests/empty-vault-list.sh')
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 100, 0, 0))
        self.buffer = b''
        self.output = b''
        # Run the same OpenTUI workflow on a low-color terminal.
        env = dict(os.environ, CHAIN_HOME=str(directory), TERM='dumb')
        # Existing launcher gives readpassphrase a controlling terminal.
        self.child = subprocess.Popen([str(ROOT / '.build/rust-tui-launch'), os.ttyname(slave), str(binary or BINARY), *args],
                                      stdin=slave, stdout=slave, stderr=slave, env=env)
        os.close(slave)

    def read_output(self, label, until):
        while time.monotonic() < until:
            if select.select([self.master], [], [], 0.1)[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    data = b''
                if not data:
                    raise AssertionError('Terminal exited before expected state: ' + label)
                self.buffer += data
                self.output += data
                return data
        raise AssertionError('Missing expected terminal state: ' + label)

    def expect(self, needle, timeout=15):
        until = time.monotonic() + timeout
        while needle.encode() not in self.buffer:
            self.read_output(needle, until)
        self.buffer = self.buffer.split(needle.encode(), 1)[1]

    def expect_screen(self, *labels, timeout=15):
        # OpenTUI repaints changed cells, so a visible label can span multiple writes.
        import pyte
        screen = pyte.Screen(100, 30)
        stream = pyte.ByteStream(screen)
        stream.feed(self.output)
        until = time.monotonic() + timeout
        while not all(label in '\n'.join(screen.display) for label in labels):
            stream.feed(self.read_output(', '.join(labels), until))
        self.buffer = b''

    def line(self, value=b''):
        if isinstance(value, str):
            value = value.encode()
        os.write(self.master, value + b'\r')

    def menu(self, label):
        self.expect('Select   Enter Open')
        os.write(self.master, b'/' + label.encode() + b'\r\r')

    def answer(self, label, value=b''):
        self.expect(label)
        self.line(value)

    def notice(self, label):
        self.expect(label)
        self.answer('Enter Continue')

    def factors(self):
        self.answer('Master password (hidden):', PASSWORD)
        self.answer('Key file path')

    def tools(self):
        self.expect('Enter Unlock')
        os.write(self.master, b'\x1bOQ')

    def create(self, path):
        self.menu('Create a KeePass vault')
        self.answer('Vault name:', FILE_VAULT)
        self.answer('File path', str(path))
        self.answer('New master password (hidden):', PASSWORD)
        self.answer('Confirm master password (hidden):', PASSWORD)
        self.answer('Key file path')
        self.notice('Saved locally')
        self.menu(FILE_VAULT)
        self.tools()
        self.menu('Add login')
        self.answer('Title:', 'Synthetic login')
        self.answer('Username:', 'synthetic-user')
        self.answer('Entry password (hidden):', SECRET)
        self.factors()
        self.notice('Entry ')
        self.notice('Saved locally;')

    def exit_tools(self, catalog=True):
        self.expect('Select   Enter Open')
        os.write(self.master, b'q')
        self.expect('Enter Unlock')
        os.write(self.master, b'q')
        if catalog:
            self.expect('Select   Enter Open')
            os.write(self.master, b'q')

    def wait_exit(self, timeout=5):
        until = time.monotonic() + timeout
        while self.child.poll() is None and time.monotonic() < until:
            if select.select([self.master], [], [], 0.05)[0]:
                try:
                    self.output += os.read(self.master, 65536)
                except OSError:
                    break
        return self.child.wait(timeout=3)

    def close(self):
        if self.child.poll() is None:
            self.child.send_signal(signal.SIGTERM)
            try:
                self.wait_exit(timeout=3)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.wait_exit(timeout=3)
        os.close(self.master)
        # Never include captured terminal output in failures.
        assert PASSWORD not in self.output and SECRET not in self.output, 'Secret was echoed'
        assert FILE_MARKER not in self.output, 'Attachment contents were echoed'


class VaultSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / '.build').mkdir(exist_ok=True)
        launcher = ROOT / '.build/rust-tui-launch'
        staging = launcher.with_suffix(f'.{os.getpid()}')
        subprocess.run(['cc', str(ROOT / 'Tests/terminal-launch.c'), '-o', str(staging)], check=True)
        os.replace(staging, launcher)

    def test_startup_vault_is_explicit_cancelable_and_removable(self):
        with tempfile.TemporaryDirectory(prefix='chain-startup-') as tmp:
            home = Path(tmp) / 'catalog'
            file = Path(tmp).resolve() / 'Synthetic.kdbx'
            subprocess.run([BINARY, 'kdbx', 'create', file, '--stdin-json'], check=True,
                           input=json.dumps({'masterPassword':PASSWORD.decode()}).encode(),
                           env=dict(os.environ, CHAIN_HOME=str(home)), capture_output=True)
            catalog = home / 'vault-catalog.json'
            original = file.read_bytes()
            self.assertNotIn('startup', json.loads(catalog.read_text()))
            t = Terminal(home)
            try:
                t.expect('D Set default')
                os.write(t.master,b'd')
                t.expect('D Clear default')
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()
            data = json.loads(catalog.read_text())
            self.assertEqual(data['startup'],data['entries'][0]['id'])
            startup = ('--startup', '--helper', ROOT / 'Tests/empty-vault-list.sh') if sys.platform == 'darwin' else ('--startup',)
            t = Terminal(home,*startup)
            try:
                t.expect('Master password (hidden):')
                self.assertNotIn(b'My vaults',t.output)
                self.assertNotIn(b'Enter Unlock',t.output)
                os.write(t.master,b'\x1b')
                t.expect('My vaults')
                t.expect('D Clear default')
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()
            moved = file.with_suffix('.moved')
            file.rename(moved)
            t = Terminal(home,*startup)
            try:
                t.notice('no replacement was created')
                t.expect('My vaults')
                self.assertFalse(file.exists())
                self.assertNotIn(b'Master password',t.output)
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()
            moved.rename(file)
            t = Terminal(home)
            try:
                t.expect('D Clear default')
                os.write(t.master,b'r')
                t.expect('Keep in list')
                t.menu('Remove from list')
                t.expect('0 registered')
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()
            data = json.loads(catalog.read_text())
            self.assertNotIn('startup',data)
            self.assertEqual(data['entries'],[])
            self.assertEqual(file.read_bytes(),original)

    def test_direct_unlock_requires_key_file_and_completes_its_path(self):
        with tempfile.TemporaryDirectory(prefix='chain-factors-') as tmp:
            root = Path(tmp).resolve()
            home, vault, key = root / 'catalog', root / 'Synthetic.kdbx', root / 'extra-factor.key'
            key.write_bytes(bytes(range(32)))
            subprocess.run([BINARY, 'kdbx', 'create', vault, '--stdin-json'], check=True,
                           input=json.dumps({'masterPassword': PASSWORD.decode(), 'keyFile': str(key)}).encode(),
                           env=dict(os.environ, CHAIN_HOME=str(home)), capture_output=True)
            t = Terminal(home)
            try:
                t.expect('D Set default')
                os.write(t.master, b'd')
                t.expect('D Clear default')
                os.write(t.master, b'q')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            startup = ('--startup', '--helper', ROOT / 'Tests/empty-vault-list.sh') if sys.platform == 'darwin' else ('--startup',)
            for include_key in (False, True):
                t = Terminal(home, *startup)
                try:
                    t.expect('Include key file')
                    if include_key:
                        os.write(t.master, b'\x1bOR')
                        t.expect(' required')
                    t.line(PASSWORD)
                    if include_key:
                        t.answer('Key file path', os.fsencode(root / 'extra-fac') + b'\t')
                        if sys.platform == 'darwin':
                            t.answer('Use quick unlock for the rest of this session?', b'n')
                        t.expect('Item details')
                        os.write(t.master, b'\x0c')
                        t.expect('Enter Unlock')
                        os.write(t.master, b'q')
                    else:
                        t.notice('Nothing was automatically retried')
                        self.assertNotIn(b'Item details', t.output)
                    t.expect('My vaults')
                    os.write(t.master, b'q')
                    self.assertEqual(t.wait_exit(), 0)
                finally:
                    t.close()

    @unittest.skipUnless(sys.platform == 'darwin', 'Mac discovery')
    def test_native_file_requires_selection_and_never_becomes_an_apple_vault(self):
        with tempfile.TemporaryDirectory(prefix='chain-mixed-') as tmp:
            root = Path(tmp).resolve()
            home, file = root / 'catalog', root / 'Native.kdbx'
            subprocess.run([BINARY, 'db', 'create', file, '--stdin-json'], check=True,
                           input=json.dumps({'masterPassword': PASSWORD.decode()}).encode(),
                           env=dict(os.environ, CHAIN_HOME=str(root / 'fixture')), capture_output=True)
            original = file.read_bytes()
            apple = '00000000-0000-4000-8000-000000000123'
            native = '00000000-0000-4000-8000-000000000456'
            rows = [{'id': apple, 'name': 'Synthetic Apple', 'backend': 'keychain'},
                    {'id': native, 'name': 'Synthetic file', 'backend': 'keepass',
                     'path': str(file), 'nativeOnly': True}]
            helper = root / 'helper'
            helper.write_text('#!/bin/sh\n[ "$*" = "vault list" ] || exit 3\n'
                              'exec /bin/cat "${0%/*}/descriptors.json"\n')
            helper.chmod(0o700)
            (root / 'descriptors.json').write_text(json.dumps(rows))
            catalog = home / 'vault-catalog.json'
            t = Terminal(home, '--vaults', '--helper', helper)
            try:
                t.expect('Synthetic file')
                before = json.loads(catalog.read_text())
                self.assertEqual([e['location']['vault'] for e in before['entries']], [apple])
                self.assertIsNone(before['selected'])
                t.menu('Synthetic file')
                t.expect('Enter Unlock')
                after = json.loads(catalog.read_text())
                self.assertEqual(len(after['entries']), 2)
                added = after['entries'][1]
                self.assertNotEqual(added['id'], native)
                self.assertEqual(added['location']['backend'], 'kdbx')
                self.assertEqual(added['location']['path'], str(file))
                self.assertEqual(after['selected'], added['id'])
                self.assertNotIn('startup', after)
                os.write(t.master, b'q')
                t.expect('My vaults')
                os.write(t.master, b'q')
                self.assertEqual(t.wait_exit(), 0)
                self.assertEqual(file.read_bytes(), original)
            finally:
                t.close()

            rows[1].update(name='Renamed sample', nativeOnly=False, id=added['id'], macDefault=True)
            (root / 'descriptors.json').write_text(json.dumps(rows))
            t = Terminal(home, '--vaults', '--helper', helper)
            try:
                t.expect('Renamed sample')
                t.expect('Mac default')
                refreshed = json.loads(catalog.read_text())
                after['entries'][1]['name'] = 'Renamed sample'
                self.assertEqual(refreshed, after)
                self.assertEqual(file.read_bytes(), original)
                os.write(t.master, b'q')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()

            t = Terminal(home, '--startup', '--helper', helper)
            try:
                t.expect('Master password (hidden):')
                self.assertEqual(json.loads(catalog.read_text()), after)
                self.assertEqual(file.read_bytes(), original)
            finally:
                t.close()

    @unittest.skipUnless(sys.platform == 'darwin', 'Mac signing links')
    def test_review_an_openpgp_signer(self):
        with tempfile.TemporaryDirectory(prefix='chain-openpgp-') as tmp:
            root = Path(tmp)
            helper = root / 'helper'
            vault = '00000000-0000-4000-8000-000000000123'
            fp = 'ABCDEF01' * 5
            row = {'id': vault, 'name': 'Synthetic vault', 'createdAt': '2026-11-25T12:00:00Z', 'schemaVersion': 1}
            source = {'provider': 'macgpg', 'program': '/usr/local/MacGPG2/bin/gpg', 'home': '/synthetic/ring'}
            inventory = {'source': source, 'keys': [{'identity': 'Synthetic signer', 'fingerprint': fp, 'primary': 'A' * 40, 'status': 'signer'}]}
            links = [{'id': '00000000-0000-4000-8000-000000000045', 'link': {'name': 'work', 'fingerprint': fp, 'source': source}}]
            helper.write_text(f'''#!/bin/sh
case "$*" in
  "vault list") echo '{json.dumps([row])}' ;;
  "key discover --json") echo '{json.dumps(inventory)}' ;;
  "key link work --fingerprint {fp} --provider macgpg --home /synthetic/ring --vault {vault}")
    echo linked > "$CHAIN_HOME/link-proof"
    echo '{{}}' ;;
  "key list --vault {vault} --json") echo '{json.dumps(links)}' ;;
  "git commit --key work -m test message --vault {vault}")
    echo committed > "$CHAIN_HOME/commit-proof"
    echo '{{"commit":"{'b' * 40}"}}' ;;
  *) exit 3 ;;
esac
''')
            helper.chmod(0o700)
            t = Terminal(root / 'catalog', '--vaults', '--helper', helper)
            try:
                t.menu('OpenPGP signing')
                t.menu('Synthetic vault')
                t.menu('Find a signer')
                t.menu('Synthetic signer')
                t.expect('Review OpenPGP link')
                t.expect(fp)
                self.assertFalse((root / 'catalog/link-proof').exists())
                t.answer('Enter Continue')
                t.answer('Signer name', 'work')
                t.notice('Signer linked')
                self.assertTrue((root / 'catalog/link-proof').exists())
                t.menu('OpenPGP signing')
                t.menu('Synthetic vault')
                t.menu('Linked signers')
                t.menu('work')
                t.notice('OpenPGP signer')
                self.assertFalse((root / 'catalog/commit-proof').exists())
                t.menu('Commit staged changes')
                t.answer('Commit message', 'test message')
                t.notice('Signed commit')
                self.assertTrue((root / 'catalog/commit-proof').exists())
                t.expect('registered')
                os.write(t.master, b'q')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()

    @unittest.skipUnless(sys.platform=='darwin','Mac discovery')
    def test_forgotten_apple_vault_requires_deliberate_refresh(self):
        with tempfile.TemporaryDirectory(prefix='chain-forget-') as tmp:
            home = Path(tmp) / 'catalog'
            helper = Path(tmp) / 'helper'
            row = {'id':'00000000-0000-4000-8000-000000000123','name':'Synthetic hidden','createdAt':'2026-11-25T12:00:00Z','schemaVersion':1}
            helper.write_text("#!/bin/sh\n[ \"$*\" = 'vault list' ] || exit 3\necho '"+json.dumps([row])+"'\n")
            helper.chmod(0o700)
            t = Terminal(home,'--vaults','--helper',helper)
            try:
                t.expect('Synthetic hidden')
                os.write(t.master,b'r')
                t.expect('Keep in list')
                t.menu('Remove from list')
                t.expect('0 registered')
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()
            t = Terminal(home,'--startup','--helper',helper)
            try:
                t.expect('0 registered')
                t.menu('Refresh Apple vaults')
                t.expect('Synthetic hidden')
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()

    @unittest.skipUnless(sys.platform == 'darwin', 'Mac owner fixture')
    def test_default_keychain_attempts_once_and_returns_to_manager_on_cancel(self):
        with tempfile.TemporaryDirectory(prefix='chain-owner-startup-') as tmp:
            home = Path(tmp) / 'catalog'
            helper = Path(tmp) / 'helper'
            attempts = Path(tmp) / 'attempts'
            fixture = shlex.quote(str(ROOT / '.build/debug/ChainOwnerFixture'))
            for cancel in (False, True):
                flags = '--cancel-auth' if cancel else ''
                helper.write_text(f'''#!/bin/sh
if [ "$*" = "vault list" ]; then exec {fixture} "$@"; fi
echo attempt >> {shlex.quote(str(attempts))}
exec {fixture} --tui-fixture {flags} "$@"
''')
                helper.chmod(0o700)
                if not cancel:
                    t = Terminal(home, '--vaults', '--helper', helper)
                    try:
                        t.expect('D Set default')
                        os.write(t.master, b'd')
                        t.expect('D Clear default')
                        os.write(t.master, b'q')
                        self.assertEqual(t.wait_exit(), 0)
                        self.assertFalse(attempts.exists())
                    finally:
                        t.close()
                t = Terminal(home, '--startup', '--helper', helper)
                try:
                    if cancel:
                        t.expect('D Clear default')
                        self.assertNotIn(b'Synthetic Login', t.output)
                    else:
                        t.expect('Synthetic Login')
                        self.assertNotIn(b'My vaults', t.output)
                        os.write(t.master, b'\x0c')
                        t.expect('Locked')
                    os.write(t.master, b'q')
                    self.assertEqual(t.wait_exit(), 0)
                    self.assertEqual(attempts.read_text().splitlines(), ['attempt'])
                    attempts.unlink()
                finally:
                    t.close()

    def test_manager_appearance_migrates_silver_and_saves_system(self):
        with tempfile.TemporaryDirectory(prefix='chain-appearance-') as tmp:
            home=Path(tmp)
            prefs=home/'terminal-appearance.json'
            prefs.write_text(json.dumps({'version':1,'accent':'Silver','light':False}))
            prefs.chmod(0o600)
            t=Terminal(home)
            try:
                t.expect('Select   Enter Open')
                os.write(t.master,b',')
                t.expect_screen('General', 'Appearance')
                os.write(t.master,b'\x1b[B\r')
                t.expect('Appearance')
                t.expect('Enter Save')
                os.write(t.master,b'\t\x1b[D\x1b[D\r')
                t.expect('Select   Enter Open')
                os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(),0)
            finally:
                t.close()
            self.assertEqual(json.loads(prefs.read_text()),{'version':1,'accent':'999','light':None})

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('CHAIN_SIGNED_SELECTOR_FIXTURE'),
                         'Requires a signed CLI bundle with a synthetic vault-list executable')
    def test_packaged_terminal_discovers_its_own_signed_helper(self):
        app = Path(os.environ['CHAIN_SIGNED_SELECTOR_FIXTURE']).resolve()
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            catalog = Path(tmp) / 'catalog'
            terminal = app / 'Contents/MacOS/chain-tui'
            t = Terminal(catalog, binary=terminal)
            try:
                t.expect('Select   Enter Open')
                self.assertTrue(b'Synthetic packaged vault' in t.output,
                                'The selector must discover the helper inside its own signed bundle')
                entry, = json.loads((catalog / 'vault-catalog.json').read_text())['entries']
                self.assertEqual(Path(entry['location']['helper']), app / 'Contents/MacOS/chain')
                self.assertTrue(entry['location']['account'])
                os.write(t.master,b'q'); self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            # The other signed executable in the same bundle is not the owner.
            t = Terminal(Path(tmp) / 'wrong-helper', '--vaults', '--helper', terminal, binary=terminal)
            try:
                t.notice('Could not verify the Apple helper signature and Keychain scope')
                t.expect('Select   Enter Open'); os.write(t.master,b'q'); self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()

    @unittest.skipUnless(sys.platform == 'darwin' and os.environ.get('CHAIN_SIGNED_SELECTOR_FIXTURE'),
                         'Requires a synthetic guardian with no system clipboard access')
    def test_signed_clip_returns_only_a_receipt_and_converts_typed_otp(self):
        # The signed fixture only accepts synthetic text and 6/8 digit codes.
        # It rejects the seed and never writes to the general pasteboard.
        terminal = Path(os.environ['CHAIN_SIGNED_SELECTOR_FIXTURE']) / 'Contents/MacOS/chain-tui'
        with tempfile.TemporaryDirectory(prefix='chain-clip-') as tmp:
            root = Path(tmp).resolve()
            def call(verb, *args, record=None, reject=False):
                body = {'masterPassword': PASSWORD.decode()}
                if record:
                    body['record'] = record
                result = subprocess.run([terminal, 'kdbx', verb, root / 'Test.kdbx', *args, '--stdin-json'],
                                        input=json.dumps(body).encode(), env=dict(os.environ, CHAIN_HOME=str(root / 'catalog')),
                                        capture_output=True, timeout=30)
                for marker in (PASSWORD, SECRET, b'JBSWY3DPEHPK3PXP'):
                    self.assertNotIn(marker, result.stdout + result.stderr)
                if reject:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b'')
                    return
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)
            call('create')
            item = call('add', record={'version': 2, 'label': 'Synthetic', 'category': 'password',
                                       'fields': {'password': SECRET.decode(), 'otp': 'JBSWY3DPEHPK3PXP'},
                                       'fieldTypes': {'otp': 'mfa'}})['id']
            for field in ('password', 'otp'):
                self.assertEqual(call('clip', item, '--field', field), {'copied': True})
            self.assertEqual(call('clip', item, '--totp'), {'copied': True})
            standalone = call('add', record={'version': 1, 'label': 'Fixture code', 'category': 'totp',
                                             'fields': {'value': 'JBSWY3DPEHPK3PXP'}})['id']
            self.assertEqual(call('clip', standalone, '--totp'), {'copied': True})
            plain = call('add', record={'version': 1, 'label': 'No code', 'category': 'password',
                                        'fields': {'password': SECRET.decode()}})['id']
            self.assertEqual({row['id'] for row in call('ls', '--codes', '--json')}, {item, standalone})
            call('clip', plain, '--totp', reject=True)
            call('clip', item, '--field', 'password', '--reveal', reject=True)

    @unittest.skipUnless(sys.platform == 'darwin', 'Mac document folder')
    def test_default_cloud_filename_and_alternate_location(self):
        with tempfile.TemporaryDirectory(prefix='chain-location-') as tmp:
            root = Path(tmp).resolve()
            cloud = root / ('long-directory-' * 7)
            cloud.mkdir()
            helper = root / 'folder'
            helper.write_text(
                '#!/usr/bin/env python3\nimport json, sys\n'
                'if sys.argv[1:] == ["vault", "list"]: print("[]")\n'
                f'elif sys.argv[1:] == ["vault", "drive-folder"]: print(json.dumps({{"path": {str(cloud)!r}}}))\n'
                'else: sys.exit(1)\n')
            helper.chmod(0o700)
            for alternate in (False, True):
                target = (root if alternate else cloud) / 'Synthetic location.kdbx'
                t = Terminal(root / str(alternate), '--vaults', '--helper', helper)
                try:
                    t.expect('Create in iCloud Drive')
                    t.answer('Select   Enter Open')
                    t.answer('Vault name:', 'Synthetic location')
                    t.expect('Save in Chain on iCloud Drive')
                    t.expect(target.name)
                    if alternate:
                        t.menu('Enter a path')
                        t.answer('File path', str(target))
                    else:
                        t.answer('Select   Enter Open')
                    t.answer('New master password (hidden):', PASSWORD)
                    t.answer('Confirm master password (hidden):', PASSWORD)
                    t.answer('Key file path')
                    t.notice('Saved locally')
                    t.expect('Select   Enter Open')
                    os.write(t.master, b'q')
                    self.assertEqual(t.wait_exit(), 0)
                    self.assertTrue(target.is_file())
                finally:
                    t.close()

    def test_one_shot_hidden_factors_and_library_file_tools(self):
        with tempfile.TemporaryDirectory(prefix='chain-commands-') as tmp:
            root = Path(tmp).resolve()
            path, home = root / 'Example.kdbx', root / 'catalog'
            t = Terminal(home, 'kdbx', 'create', path)
            try:
                t.answer('New master password (hidden):', PASSWORD)
                t.answer('Confirm master password (hidden):', PASSWORD)
                t.answer('Key file path')
                t.expect('{"vault":')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            source, backup = root / '.env', root / 'copy.kdbx'
            source.write_bytes(b'EXAMPLE=' + FILE_MARKER + b'\r\n' + b'# test\r\n' * 4096)
            key = root / 'sample.gpg'
            key.write_bytes(b'\xc5\x06\x04\0\0\0\0\x01' + bytes(32768))
            key.chmod(0o600)
            exported = root / 'export.env'

            def export(terminal, confirmation):
                terminal.menu('Export attachment')
                terminal.factors()
                terminal.menu('Synthetic environment')
                terminal.expect('.env')
                terminal.answer('Select   Enter Open')
                terminal.answer('New attachment output path:', str(exported))
                terminal.answer('Type EXPORT', confirmation)

            t = Terminal(home, '--kdbx', path)
            try:
                t.tools()
                t.menu('Import a file'); t.factors()
                t.answer('File path to store (up to 16 MiB, original stays in place)', str(source))
                t.answer('Title:', 'Synthetic environment')
                t.notice('Original file retained')
                t.menu('Import a private key backup'); t.factors()
                t.answer('Private OpenPGP or OpenSSH file', str(key))
                t.answer('Title:', 'Synthetic key')
                t.notice('Original file retained')
                export(t, 'cancel')
                t.expect('Select   Enter Open')
                self.assertFalse(exported.exists())
                os.write(t.master, b'q')
                t.tools()
                export(t, 'EXPORT')
                t.notice('Attachment saved to')
                self.assertEqual(exported.read_bytes(), source.read_bytes())
                self.assertEqual(exported.stat().st_mode & 0o077, 0)
                t.menu('Save encrypted backup'); t.factors()
                t.answer('File path', str(backup))
                t.notice('Encrypted backup saved')
                t.menu('Check history capacity'); t.factors()
                t.notice('Encrypted history on this device' if SIGNED else 'receipt slots left in this vault')
                t.exit_tools(catalog=False)
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            self.assertEqual(backup.read_bytes(), path.read_bytes())
            exported.write_bytes(b'preserve existing file')
            t = Terminal(home, '--kdbx', path)
            try:
                t.tools()
                export(t, 'EXPORT')
                self.assertNotEqual(t.wait_exit(), 0)
                self.assertEqual(exported.read_bytes(), b'preserve existing file')
            finally:
                t.close()
            t = Terminal(home, 'kdbx', 'list', backup)
            try:
                t.factors()
                t.expect('Synthetic environment')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()

    def test_create_edit_reopen_move_missing_and_no_replacement(self):
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            root = Path(tmp)
            home = root / 'catalog'
            path = root / 'synthetic.kdbx'
            t = Terminal(home)
            try:
                t.create(path)
                self.assertTrue(path.is_file())
                self.assertIn(FILE_VAULT.encode(), t.output)
                # The location wraps inside the new detail pane.
                self.assertTrue(path.name.encode() in t.output)
                t.exit_tools()
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            catalog = json.loads((home / 'vault-catalog.json').read_text())
            self.assertEqual(catalog['selected'], catalog['entries'][0]['id'])
            moved = root / 'Moved résumé.KDBX'
            path.rename(moved)
            t = Terminal(home)
            try:
                t.answer('Select   Enter Open')  # remembered selection
                t.notice('no replacement was created')
                self.assertNotIn(b'Master password', t.output)
                self.assertFalse(path.exists())
                t.menu('Locate a moved file'); t.menu(FILE_VAULT)
                t.answer('File path',str(moved))
                t.notice('Location updated')
                t.menu(FILE_VAULT); t.tools()
                t.menu('Change entry password'); t.factors()
                t.menu('Synthetic login')
                t.answer('Entry password (hidden):', b'synthetic-reviewed-edit')
                t.notice('Saved locally; encrypted predecessor retained.')
                self.assertNotIn(b'synthetic-reviewed-edit', t.output)
                receipts = [json.loads(p.read_text()) for p in (home / 'edit-audit').glob('*.json')]
                if SIGNED:
                    self.assertFalse((home / 'edit-audit').exists())
                    self.assertFalse(list(home.glob('permissions/*/audit')))
                    t.menu('Recent access activity'); t.factors()
                    t.notice('human  update  succeeded')
                else:
                    self.assertCountEqual([r['operation'] for r in receipts], ['record.create', 'record.password.edit'])
                    self.assertEqual(len({r['record'] for r in receipts}), 1)
                for evidence in receipts:
                    self.assertIn(evidence['record'].encode(), t.output)
                    self.assertEqual(evidence['vault'], catalog['selected'])
                    self.assertEqual(evidence['status'], 'saved')
                    self.assertEqual(evidence['version'], 1)
                    self.assertEqual(set(evidence), {'version', 'vault', 'record', 'status', 'time', 'operation'})
                t.exit_tools()
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            self.assertFalse(path.exists())
            self.assertTrue(moved.is_file())

            # Explorer's Open with supplies the file as one argument, including spaces.
            t = Terminal(home, str(moved))
            try:
                t.answer('Enter Unlock'); t.factors()
                if sys.platform == 'darwin':
                    t.answer('Use quick unlock for the rest of this session?', 'n')
                t.expect('Synthetic login'); os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()

    def test_library_field_change_invalidates_cli_review(self):
        with tempfile.TemporaryDirectory(prefix='chain-field-') as tmp:
            root = Path(tmp).resolve()
            path, home = root / 'Synthetic.kdbx', root / 'catalog'

            def command(verb, *args, **values):
                return subprocess.run([BINARY, 'kdbx', verb, path, *args, '--stdin-json'],
                                      input=json.dumps({'masterPassword': PASSWORD.decode(), **values}),
                                      env=dict(os.environ, CHAIN_HOME=str(home)),
                                      capture_output=True, text=True, timeout=30)

            t = Terminal(home)
            try:
                t.create(path)
                row, = json.loads(command('ls').stdout)
                t.menu('Edit field'); t.factors()
                t.menu('Synthetic login'); t.menu('username')
                t.answer('New field value (hidden):', 'synthetic-renamed')
                t.notice('Saved locally; encrypted predecessor retained.')
                self.assertNotIn(b'synthetic-renamed', t.output)
                t.exit_tools()
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            stale = command('edit', row['id'], '--field', 'username', '--expected-revision',
                            row['revision'], value='synthetic-stale')
            self.assertNotEqual(stale.returncode, 0)
            self.assertEqual(stale.stdout, '')
            for key, value in [('username', 'synthetic-renamed'), ('password', SECRET.decode())]:
                result = command('show', row['id'], '--field', key, '--reveal')
                self.assertEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout)['value'], value)

    def test_file_mcp_aliases_select_one_database(self):
        vault = '00000000-0000-0000-0000-000000000042'
        frames = [
            dict(jsonrpc='2.0', id=1, method='initialize', params=dict(protocolVersion='2025-11-25',
                 capabilities={}, clientInfo=dict(name='synthetic', version='1'))),
            dict(jsonrpc='2.0', method='notifications/initialized', params={}),
            dict(jsonrpc='2.0', id=2, method='tools/list', params={}),
        ]
        data = ''.join(json.dumps(frame) + '\n' for frame in frames).encode()
        with tempfile.TemporaryDirectory(prefix='chain-file-mcp-') as tmp:
            catalog = Path(tmp) / 'vault-catalog.json'
            catalog.write_text(json.dumps(dict(version=1, entries=[
                dict(id=vault, name='My Company', location=dict(backend='kdbx', path=str(Path(tmp) / 'Fixture.kdbx')))
            ])))
            catalog.chmod(0o600)
            def run(*flags):
                return subprocess.run([BINARY, 'mcp', *flags, '--agent', 'fixture-agent', '--no-prompt'],
                                      input=data, capture_output=True, timeout=8,
                                      env=dict(os.environ, CHAIN_HOME=tmp))
            for option in ('--db', '--kdbx-vault'):
                result = run(option, vault)
                self.assertEqual(result.returncode, 0, result.stderr)
                init, tools = map(json.loads, result.stdout.splitlines())
                self.assertEqual(init['result']['protocolVersion'], '2025-11-25')
                self.assertEqual({tool['name'] for tool in tools['result']['tools']},
                                 {'chain_list', 'chain_read', 'chain_audit'})
                alias = run(option, 'my-company')
                self.assertEqual(alias.returncode, 0, alias.stderr)
                self.assertEqual(alias.stdout, result.stdout)
            for flags in [('--db', vault, '--kdbx-vault', vault), ('--kdbx-vault', vault, '--db', vault),
                          ('--db', vault, '--db', vault), ('--db', 'invalid')]:
                result = run(*flags)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')

    def test_device_grant_and_sharing_policy(self):
        with tempfile.TemporaryDirectory(prefix='chain-grants-') as tmp:
            root = Path(tmp)
            home = root / 'catalog'
            owner = Terminal(home)
            agent = None

            def factors():
                owner.expect('Master password (hidden): '); owner.line(PASSWORD)
                owner.expect('Key file path'); owner.line()

            def frame(method, params, sequence=None):
                payload = dict(jsonrpc='2.0', method=method, params=params)
                if sequence is not None:
                    payload['id'] = sequence
                agent.stdin.write((json.dumps(payload) + '\n').encode())
                agent.stdin.flush()
                if sequence is not None:
                    self.assertTrue(select.select([agent.stdout], [], [], 8)[0], 'MCP reply timed out')
                    reply = json.loads(agent.stdout.readline())
                    self.assertEqual(reply['id'], sequence)
                    return reply['result']

            def tool(name, args, sequence):
                return frame('tools/call', dict(name=name, arguments=args), sequence)

            try:
                owner.create(root/'synthetic.kdbx')
                item = re.search(rb'Entry ([0-9a-f-]{36})', owner.output).group(1).decode()
                vault = json.loads((home / 'vault-catalog.json').read_text())['selected']
                owner.menu('Agent permissions'); owner.factors()
                owner.menu('Grant one field')
                owner.menu('Synthetic login')
                owner.menu('username')
                owner.answer('Agent launcher name: ', 'fixture-agent')
                owner.expect('(1–1440): '); owner.line('10')
                owner.menu('Automatic')
                owner.expect('Launcher (unverified): fixture-agent')
                owner.expect('Field: username')
                owner.expect('Record: Synthetic login')
                owner.expect('Duration: 10 minutes')
                owner.notice('Approval: Automatic')
                owner.expect('Type GRANT to confirm: '); owner.line('GRANT')
                owner.notice('Granted ')
                owner.menu('Open agent sharing window'); owner.factors()
                owner.expect('Exact agent launcher name: '); owner.line('fixture-agent')
                # A new Mac vault has no device-local sharing permission. Never
                # change the operator's Mac preferences in this unattended test.
                if sys.platform == 'darwin':
                    owner.notice('Access denied')
                    owner.expect('Select   Enter Open')
                    self.assertNotIn(b'MCP command:', owner.output)
                    os.write(owner.master,b'q')
                    self.assertEqual(owner.wait_exit(), 0)
                    return
                owner.expect('MCP command: ')
                agent = subprocess.Popen([str(BINARY),'mcp','--db',vault,'--agent','fixture-agent'],
                                         stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
                frame('initialize', dict(protocolVersion='2025-11-25',capabilities={},clientInfo=dict(name='synthetic',version='1')), 1)
                frame('notifications/initialized', {})
                rows = json.loads(tool('chain_list', {}, 2)['content'][0]['text'])
                self.assertEqual([r['id'].lower() for r in rows], [item])
                value = tool('chain_read', dict(id=item,field='username'), 3)
                self.assertEqual(json.loads(value['content'][0]['text']), {'value':'synthetic-user'})
                self.assertTrue(tool('chain_read',dict(id=item,field='password'),4)['isError'])
                audit = json.loads(tool('chain_audit',{},5)['content'][0]['text'])
                self.assertTrue(audit and all(row['actor']=='agent:fixture-agent' for row in audit))
                self.assertFalse(any('synthetic-user' in json.dumps(row) for row in audit))
                os.write(owner.master,b'q')
                self.assertTrue(tool('chain_read',dict(id=item,field='username'),6)['isError'])
                owner.menu('Recent access activity'); owner.factors()
                # The key-file prompt also contains "Enter Continue".
                owner.expect('Recent access activity')
                begin = len(owner.output) - len(owner.buffer)
                owner.expect('Enter Continue')
                activity = owner.output[begin:]
                self.assertIn(b'human  grant  succeeded', activity)
                self.assertIn(b'agent:fixture-agent  read  succeeded', activity)
                self.assertIn(b'agent:fixture-agent  read  denied', activity)
                self.assertNotIn(b'synthetic-user', activity)
            finally:
                if agent is not None:
                    agent.stdin.close()
                    try:
                        agent.wait(timeout=3)
                    finally:
                        if agent.poll() is None: agent.kill(); agent.wait()
                        agent.stdout.close()
                owner.close()

    def test_invalid_file_argument_does_not_register_or_prompt_for_factors(self):
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            root = Path(tmp)
            bad = root / 'invalid.KDBX'
            bad.write_bytes(b'synthetic wrong format')
            t = Terminal(root / 'catalog', str(bad))
            try:
                t.expect('Choose a KeePass KDBX database')
                self.assertNotEqual(t.wait_exit(), 0)
                self.assertNotIn(b'Master password', t.output)
                self.assertFalse((root / 'catalog/vault-catalog.json').exists())
                self.assertEqual(bad.read_bytes(), b'synthetic wrong format')
            finally:
                t.close()

    @unittest.skipUnless(sys.platform == 'darwin', 'Apple Keychain catalog')
    def test_live_helper_resolves_only_keychain_aliases(self):
        with tempfile.TemporaryDirectory(prefix='chain-live-alias-') as tmp:
            root = Path(tmp)
            helper = root / 'fixture'
            helper.write_text('#!/bin/sh\n[ "$1" = vault ] && [ "$2" = list ] || exit 3\n'
                              'exec /bin/cat "${0%/*}/descriptors.json"\n')
            helper.chmod(0o700)
            rows = [{"name": "Synthetic", "id": "00000000-0000-4000-8000-000000000123",
                     "alias": "work", "backend": "keychain"}]
            descriptors = root / 'descriptors.json'
            for backend in ['keychain', 'keepass']:
                rows[0]['backend'] = backend
                descriptors.write_text(json.dumps(rows))
                t = Terminal(root / 'catalog', '--live', '--helper', str(helper), '--vault', 'work')
                try:
                    if backend == 'keychain':
                        t.expect('Apple Keychain vault')
                        os.write(t.master, b'q')
                        self.assertEqual(t.wait_exit(), 0)
                    else:
                        t.expect('chain vault list')
                        self.assertNotEqual(t.wait_exit(), 0)
                finally:
                    t.close()

    @unittest.skipUnless(sys.platform == 'darwin', 'Apple Keychain catalog')
    def test_discovery_is_account_scoped_and_preserves_selection_on_refresh_or_failure(self):
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            root = Path(tmp)
            home = root / 'catalog'
            names = root / 'descriptors.json'
            uuid = '00000000-0000-4000-8000-000000000123'

            def descriptor(name):
                return {'id': uuid, 'name': name, 'createdAt': '2026-11-25T12:00:00Z', 'schemaVersion': 1}

            def fixture(account):
                helper = root / account
                helper.write_text('#!/bin/sh\n[ "$#" = 2 ] && [ "$1" = vault ] && [ "$2" = list ] || exit 3\n'
                                  'exec /bin/cat "${0%/*}/descriptors.json"\n')
                helper.chmod(0o700)
                return str(helper)

            first, second = fixture('account-one'), fixture('account-two')
            names.write_text(json.dumps([descriptor('Synthetic personal')]))
            t = Terminal(home, '--vaults', '--helper', first)
            try:
                t.expect('Synthetic personal')
                t.menu('Refresh Apple vaults'); t.expect('Select   Enter Open'); os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            catalog = home / 'vault-catalog.json'
            data = json.loads(catalog.read_text())
            self.assertEqual(len(data['entries']), 1)
            self.assertIsNone(data['selected'])
            data['selected'] = data['entries'][0]['id']
            catalog.write_text(json.dumps(data))
            names.write_text(json.dumps([descriptor('Synthetic second account')]))
            t = Terminal(home, '--vaults', '--helper', second)
            try:
                t.expect('Synthetic second account')
                before = catalog.read_bytes()
                names.write_text('invalid synthetic helper response')
                t.menu('Refresh Apple vaults'); t.notice('Could not list Apple Keychain vaults'); t.expect('Select   Enter Open')
                self.assertEqual(catalog.read_bytes(), before)
                os.write(t.master,b'q'); self.assertEqual(t.wait_exit(), 0)
            finally:
                t.close()
            final = json.loads(catalog.read_text())
            self.assertEqual(final['selected'], data['selected'])
            self.assertEqual(len(final['entries']), 2)
            self.assertEqual(len({e['location']['helper'] for e in final['entries']}), 2)

    @unittest.skipUnless(sys.platform == 'darwin', 'Apple Keychain catalog')
    def test_unresponsive_helper_does_not_block_file_vault_selection(self):
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            root = Path(tmp)
            helper = root / 'slow-helper'
            helper.write_text('#!/bin/sh\nexec /bin/sleep 30\n')
            helper.chmod(0o700)
            t = Terminal(root / 'catalog', '--vaults', '--helper', str(helper))
            try:
                t.expect('Could not list Apple Keychain vaults', timeout=12)
                t.answer('Enter Continue'); t.expect('Select   Enter Open'); os.write(t.master,b'q')
                self.assertEqual(t.wait_exit(), 0)
                self.assertFalse((root / 'catalog/vault-catalog.json').exists())
            finally:
                t.close()

    def test_interrupt_hidden_prompt_restores_terminal_and_creates_nothing(self):
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            root = Path(tmp)
            path = root / 'cancelled.kdbx'
            t = Terminal(root / 'catalog')
            try:
                t.menu('Create a KeePass vault'); t.answer('Vault name:', 'Cancelled')
                t.expect('File path'); t.line(str(path))
                t.expect('New master password (hidden): ')
                self.assertFalse(termios.tcgetattr(t.master)[3] & termios.ECHO)
                os.write(t.master, b'\x03')
                self.assertEqual(t.wait_exit(), 0)
                self.assertTrue(termios.tcgetattr(t.master)[3] & termios.ECHO)
                self.assertFalse(path.exists())
                self.assertFalse((root / 'catalog/vault-catalog.json').exists())
            finally:
                t.close()

    def test_bad_catalog_does_not_become_first_run(self):
        with tempfile.TemporaryDirectory(prefix='chain-selector-') as tmp:
            home = Path(tmp)
            catalog = home / 'vault-catalog.json'
            catalog.write_text('{malformed')
            t = Terminal(home)
            try:
                t.expect('Cannot read catalog')
                self.assertNotEqual(t.wait_exit(), 0)
                self.assertEqual(catalog.read_text(), '{malformed')
                self.assertNotIn(b'Create KeePass-compatible vault', t.output)
            finally:
                t.close()


if __name__ == '__main__':
    unittest.main()
