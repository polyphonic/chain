#!/usr/bin/env python3
"""Manual native Keychain acceptance, read-only against a retained synthetic test vault.

Requires one human OS approval. Never dumps terminal contents, credentials or raw
helper errors. The Personal vault is explicitly excluded.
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
import struct
import subprocess
import termios
import time
import uuid
import pyte

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary', required=True, type=Path)
parser.add_argument('--helper', required=True, type=Path)
parser.add_argument('--manifest', required=True, type=Path)
parser.add_argument('--output', required=True, type=Path)
parser.add_argument('--mac-password', action='store_true', help='Choose the terminal password shortcut; enter the Mac login password only in the system dialog.')
args = parser.parse_args()
manifest = json.loads(args.manifest.read_text())
assert manifest['complete'] is True and manifest['retainedForRecovery'] is True
vault = str(uuid.UUID(manifest['vault']))
assert vault != '00000000-0000-0000-0000-000000000002'
assert all(key in manifest['ids'] for key in ['login', 'otp'])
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
environment.update(CHAIN_HOME=str(output/'audit'), TERM='xterm-256color')
process = subprocess.Popen([str(launcher), os.ttyname(slave), str(args.binary.resolve()), '--live', '--helper', str(args.helper.resolve()), '--vault', vault], stdin=subprocess.DEVNULL, env=environment)
checks = []
stage = 'terminal startup'
def text(): return '\n'.join(screen.display)
def drain(duration=.1):
    deadline = time.monotonic()+duration
    while time.monotonic()<deadline:
        if select.select([master], [], [], .025)[0]:
            try: stream.feed(decoder.decode(os.read(master,65536)))
            except OSError: return

def until(marker, timeout=10):
    deadline = time.monotonic()+timeout
    while marker not in text():
        drain()
        if any(status in text() for status in ['Incompatible owner response.', 'Owner helper disconnected.', 'The owner helper stopped.', 'This vault is not initialized.']):
            raise RuntimeError('Owner session closed')
        if time.monotonic()>deadline or process.poll() is not None:
            raise RuntimeError('Signed terminal checkpoint did not complete')
    drain()

def send(value): os.write(master,value); drain()
def passed(label): checks.append(label); print('PASS '+label,flush=True)
def find(label):
    until('Item details')
    send(b'/'+label.encode()+b'\r')
    until('All items · 1')
    until(label)
    send(b'\r')
    until('Enter Actions')
try:
    until('Apple Keychain vault')
    stage = 'native unlock and metadata'
    if args.mac_password:
        until('P Mac Password')
        print('ACTION: enter your Mac login password in the system dialog for the synthetic vault.', flush=True)
        send(b'p')
    else:
        print('ACTION: approve the initial Touch ID or Mac password prompt for the synthetic test vault.',flush=True)
        send(b'\r')
    until('Item details',75)
    passed('authenticated native vault through signed owner helper')
    stage = 'repeated credential reveal'
    find('Synthetic Signed Login')
    assert 'synthetic-updated-password-ONLY' not in text()
    for _ in range(2):
        send(b'r'); until('y reveal'); send(b'y'); until('synthetic-updated-password-ONLY')
        send(b'\x1b')
        send(b'\x1bOR')
        until('Item details')
        if _ == 0: find('Synthetic Signed Login')
    passed('repeated credential reveals in one owner unlock')
    stage = 'linked OTP reveal'
    find('Synthetic Signed OTP'); send(b'r'); until('y reveal'); send(b'y'); until('Code:')
    assert re.search(r'Code: \d{6}',text())
    assert 'JBSWY3DPEHPK3PXP' not in text()
    passed('current OTP code and countdown without displaying its seed')
    stage = 'lock and audit verification'
    send(b'l'); until('Locked. Enter to unlock')
    assert 'synthetic-updated-password-ONLY' not in text() and not re.search(r'Code: \d{6}',text())
    send(b'q'); process.wait(timeout=5); drain()
    assert process.returncode==0 and termios.tcgetattr(master)==original
    print('ACTION: approve the signed audit reader if macOS requests it.', flush=True)
    result = subprocess.run([str(args.helper.resolve()), '--vault', vault, 'audit'], env=environment,
                            capture_output=True, check=True, timeout=75)
    events = json.loads(result.stdout)
    assert all(marker not in result.stdout for marker in [b'synthetic-updated-password-ONLY', b'JBSWY3DPEHPK3PXP'])
    auth = [event for event in events if event['operation']=='authentication']
    assert sum(event['outcome']=='started' for event in auth)==1
    assert sum(event['outcome']=='succeeded' for event in auth)==1
    assert any(event['operation']=='read' and event['outcome']=='succeeded' for event in events)
    passed('one authentication, read-only audit receipts, lock and terminal restoration')
    (output/'evidence.json').write_text(json.dumps({'complete':True,'synthetic':True,'readOnly':True,'checks':checks},indent=2)+'\n')
except Exception:
    (output/'evidence.json').write_text(json.dumps({'complete':False,'synthetic':True,'readOnly':True,'checks':checks,'stage':stage},indent=2)+'\n')
    print('FAIL signed Rust terminal acceptance at '+stage+'; no terminal contents or credentials were logged.',flush=True)
    raise SystemExit(1)
finally:
    if process.poll() is None:
        try: send(b'lq'); process.wait(timeout=3)
        except Exception: process.kill(); process.wait(timeout=3)
    os.close(master); os.close(slave)
