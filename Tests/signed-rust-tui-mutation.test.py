#!/usr/bin/env python3
"""Manual native Keychain mutation acceptance for the terminal's owner tools.

Runs the Rust TUI against a signed, current Chain helper and a dedicated test
vault whose name starts with "Chain Acceptance Test". The person only approves
the native Touch ID or Mac password prompt. Every entry it creates is named
"Acceptance <run id> …" and is permanently deleted again before it locks.

Refuses the default vault, any vault whose name is not an explicit test-vault
name (checked on screen before the first change), and any terminal state it
cannot verify. It never prints terminal contents or credential values and writes
only a metadata receipt (evidence.json). The values it stores are synthetic.

Rehearsal against the synthetic fixture helper (no Keychain, no Touch ID):
  --rehearsal --clipboard-state FILE, with a helper wrapper that runs
  ChainOwnerFixture --tui-fixture --acceptance-fixture and exports
  CHAIN_TEST_CLIPBOARD=FILE.
"""
import argparse
import codecs
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import secrets
import struct
import subprocess
import termios
import time
import uuid
import pyte

TEST_PREFIX = 'Chain Acceptance Test'
DEFAULT_VAULT = '00000000-0000-0000-0000-000000000002'

parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('--binary', required=True, type=Path, help='release chain-terminal')
parser.add_argument('--helper', required=True, type=Path, help='signed current Chain helper (absolute path)')
parser.add_argument('--vault', required=True, help='UUID of the dedicated test vault')
parser.add_argument('--vault-name', required=True, help=f'exact name of that vault; must start with "{TEST_PREFIX}"')
parser.add_argument('--output', required=True, type=Path, help='new directory for the metadata receipt')
parser.add_argument('--rehearsal', action='store_true', help='synthetic fixture helper; skips Keychain-only checks')
parser.add_argument('--clipboard-state', type=Path, help='rehearsal only: CHAIN_TEST_CLIPBOARD state file')
args = parser.parse_args()

vault = str(uuid.UUID(args.vault)).lower()
if vault == DEFAULT_VAULT:
    raise SystemExit('Refusing the default vault. Use a dedicated test vault.')
if not args.vault_name.startswith(TEST_PREFIX) or any(c in args.vault_name for c in '\r\n'):
    raise SystemExit(f'Refusing a vault not named "{TEST_PREFIX} …".')
if not args.helper.is_absolute() or not args.binary.exists():
    raise SystemExit('Pass an absolute --helper path and an existing --binary.')
if args.rehearsal != bool(args.clipboard_state):
    raise SystemExit('--rehearsal and --clipboard-state go together.')

run = secrets.token_hex(3)
LOGIN, RECOVERY, OTP = (f'Acceptance {run} Login', f'Acceptance {run} Recovery', f'Acceptance {run} OTP')
PASSWORD = f'synthetic-acceptance-{run}-one'
UPDATED = f'synthetic-acceptance-{run}-two'
CODE = f'synthetic-acceptance-{run}-code'
SEED = 'JBSWY3DPEHPK3PXP'  # Public RFC test seed; never a real account.

os.umask(0o077)
output = args.output.resolve(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
root = Path(__file__).resolve().parents[1]
launcher = output / 'pty-launch'
subprocess.run(['cc', str(root / 'Tests/terminal-launch.c'), '-o', str(launcher)], check=True)
master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 110, 0, 0))
original = termios.tcgetattr(master)
screen = pyte.Screen(110, 30); stream = pyte.Stream(screen)
decoder = codecs.getincrementaldecoder('utf-8')('replace')
environment = {key: value for key, value in os.environ.items() if not key.startswith(('CHAIN_', 'SWIFTTUI_'))}
environment.update(CHAIN_HOME=str(output / 'home'), TERM='xterm', NO_COLOR='1')
process = subprocess.Popen([str(launcher), os.ttyname(slave), str(args.binary.resolve()), '--live',
                            '--helper', str(args.helper), '--vault', vault], stdin=subprocess.DEVNULL, env=environment)
checks, stage, created = [], 'terminal startup', []
FAILURES = ['Incompatible owner response.', 'Owner helper disconnected.', 'The owner helper stopped.',
            'This vault is not initialized.', 'not set up yet']


def text(): return '\n'.join(screen.display)


def drain(duration=.1):
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        if select.select([master], [], [], .025)[0]:
            try: stream.feed(decoder.decode(os.read(master, 65536)))
            except OSError: return


def until(marker, timeout=10):
    deadline = time.monotonic() + timeout
    while marker not in text():
        drain()
        if any(status in text() for status in FAILURES):
            raise RuntimeError('owner session closed')
        if time.monotonic() > deadline or process.poll() is not None:
            raise RuntimeError('checkpoint did not complete')
    drain(.3)


def send(value, settle=.2): os.write(master, value); drain(settle)
def passed(label): checks.append(label); print('PASS ' + label, flush=True)


def browse(section, label):
    """Open a category and select the row titled `label` (never by position alone)."""
    send(b'\x1b'); send(section)
    for _ in range(200):
        # The details pane (last pane) starts with the selected entry's full title;
        # list rows may be truncated or carry a favourite marker.
        if any(line.split('││')[-1].startswith(label) for line in screen.display if '││' in line):
            return
        send(b'j', .1)
    raise RuntimeError('entry not found')


def save():
    send(b'\x13'); until('Save these changes?'); send(b'y'); until('Saved and verified')


def purge(section, label):
    browse(section, label); send(b'd'); until('Type DELETE:'); send(b'DELETE\r'); until('Moved to Recently Deleted')
    browse(b'T', label); send(b'd'); until('This cannot be undone.'); send(b'DELETE\r'); until('Permanently deleted and verified')
    created.remove(label)


def clipboard_matches(state):
    if args.rehearsal:
        return args.clipboard_state.exists() and args.clipboard_state.read_text() == state
    pasted = subprocess.check_output(['/usr/bin/pbpaste', '-pboard', 'general'], timeout=5)
    return pasted == (UPDATED.encode() if state == 'copied' else b'')


try:
    until('Apple Keychain vault')
    stage = 'native unlock'
    print('ACTION: approve the Touch ID or Mac password prompt for the test vault.', flush=True)
    send(b'\r'); until('Item details', 75)
    send(b'\x1bOQ'); until('Actions for this selection'); send(b'\x1b')
    header = screen.display[0]
    if args.vault_name not in header or not header.split('/', 1)[-1].strip().startswith(TEST_PREFIX):
        raise RuntimeError('unlocked vault is not the named test vault')
    passed('unlocked the named test vault through the signed owner helper')

    stage = 'create a login'
    send(b'\x1b'); send(b'2'); send(b'n'); until('Type a title')
    send(LOGIN.encode() + b'\tsynthetic.acceptance\t' + PASSWORD.encode()); created.append(LOGIN); save()
    passed('created a login (validated and saved)')

    stage = 'edit and reveal'
    browse(b'2', LOGIN); send(b'e'); until('Edit entry'); send(b'\t\t\x15' + UPDATED.encode()); save()
    browse(b'2', LOGIN); send(b'r'); until('y reveal'); send(b'y'); until(UPDATED); send(b'\x1b')
    passed('edited the password and revealed the saved value')

    stage = 'favourite, tags and folder'
    browse(b'2', LOGIN); send(b'*'); until('Added to favorites.')
    browse(b'2', LOGIN); send(b'#'); until('Tags for'); send(b'acceptance\r'); until('Saved and verified')
    browse(b'2', LOGIN); send(b'F'); until('Unfiled (clear folder)'); send(b'\r'); until('Folder updated and verified')
    passed('favourite, tag and folder changes saved and verified')

    stage = 'copy with expiry'
    browse(b'2', LOGIN); send(b'c'); until('Copy field')
    for _ in range(12):
        if re.search(r'›\s+Password\b', text(), re.IGNORECASE): break
        send(b'\x1b[B')
    else: raise RuntimeError('could not select password field')
    send(b'\r'); until('Copied locally')
    if not clipboard_matches('copied'): raise RuntimeError('clipboard did not contain the selected field')
    deadline = time.monotonic() + 40
    while not clipboard_matches('cleared'):
        drain(.5)
        if time.monotonic() > deadline: raise RuntimeError('clipboard did not clear')
    passed('copied a field and the clipboard cleared on expiry')

    stage = 'grant and revoke'
    browse(b'2', LOGIN); send(b'A'); until('AGENT ACCESS'); send(b'n'); until('Client label')
    send(b'acceptance-agent\r'); until('Fields to share'); send(b'username\r'); until('Minutes of access')
    send(b'\r'); until('Require your approval'); send(b'\r'); until('Type GRANT:'); send(b'GRANT\r')
    until('acceptance-agent · username'); send(b'\r'); until('Type REVOKE:'); send(b'REVOKE\r')
    until('Grant revoked and verified'); send(b'\x1b')
    passed('created a temporary on-use grant and revoked it')

    stage = 'recovery code'
    send(b'\x1b'); send(b'C'); send(b'n'); until('Type a title')
    send(RECOVERY.encode() + b'\t' + CODE.encode() + b'\tAcceptance Service\tacceptance'); created.append(RECOVERY); save()
    browse(b'C', RECOVERY); send(b'U'); until('Type USE:'); send(b'USE\r'); until('Recovery code · USED'); send(b'\x1b')
    passed('stored a recovery code and used it once')

    stage = 'OTP'
    send(b'\x1b'); send(b'6'); send(b'n'); until('Type a title')
    send(OTP.encode() + b'\t'); send(b'\x1b[200~otpauth://totp/Acceptance:' + run.encode() + b'?secret=' + SEED.encode() + b'&issuer=Acceptance\x1b[201~')
    send(b'\x13'); until('OTP profile imported'); created.append(OTP); save()
    browse(b'6', OTP); send(b'o'); until('Code:')
    if not re.search(r'Code: \d{6}', text()) or SEED in text(): raise RuntimeError('code view')
    send(b'\x1b'); passed('enrolled an OTP and showed a current code without its seed')

    stage = 'delete, restore and purge'
    browse(b'2', LOGIN); send(b'd'); until('Type DELETE:'); send(b'DELETE\r'); until('Moved to Recently Deleted')
    browse(b'T', LOGIN); send(b'u'); until('Type RESTORE:'); send(b'RESTORE\r'); until('Restored.')
    for section, label in [(b'2', LOGIN), (b'C', RECOVERY), (b'6', OTP)]:
        purge(section, label)
    passed('moved to Recently Deleted, restored, then permanently deleted every created entry')

    stage = 'lock and exit'
    send(b'l'); until('Locked. Enter to unlock')
    if UPDATED in text() or CODE in text(): raise RuntimeError('value visible after lock')
    send(b'q'); process.wait(timeout=5); drain()
    if process.returncode != 0 or termios.tcgetattr(master) != original: raise RuntimeError('terminal not restored')
    passed('locked, quit and restored the terminal')

    if not args.rehearsal:
        stage = 'audit receipts'
        result = subprocess.run([str(args.helper), '--vault', vault, 'audit'], env=environment,
                                capture_output=True, check=True, timeout=75)
        events = json.loads(result.stdout)
        auth = [event for event in events if event['operation'] == 'authentication']
        if sum(event['outcome'] == 'succeeded' for event in auth) != 1: raise RuntimeError('expected one authentication')
        passed('one native authentication for the whole run')
    (output / 'evidence.json').write_text(json.dumps({'complete': True, 'synthetic': True, 'rehearsal': args.rehearsal,
                                                       'run': run, 'checks': checks}, indent=2) + '\n')
except Exception:
    (output / 'evidence.json').write_text(json.dumps({'complete': False, 'synthetic': True, 'rehearsal': args.rehearsal,
                                                       'run': run, 'checks': checks, 'stage': stage,
                                                       'leftoverEntries': created}, indent=2) + '\n')
    if args.rehearsal:  # Synthetic fixture only: show the screen to diagnose a rehearsal.
        print(text(), flush=True)
    shown = 'the synthetic rehearsal screen is shown above' if args.rehearsal else 'no terminal contents or values were logged'
    print(f'FAIL Rust terminal mutation acceptance at {stage}; {shown}.', flush=True)
    if created:
        print(f'Entries from run {run} may remain in the test vault: {", ".join(created)}. Delete them there.', flush=True)
    raise SystemExit(1)
finally:
    if process.poll() is None:
        try: send(b'\x0cq'); process.wait(timeout=3)
        except Exception: process.kill(); process.wait(timeout=3)
    os.close(master); os.close(slave)
