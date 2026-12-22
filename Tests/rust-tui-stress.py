#!/usr/bin/env python3
"""Seeded random-input stress for the Rust TUI (synthetic data only).

Feeds the release `chain-tui` in demo mode or in owner mode against the
synthetic fixture helper with bursts of printable keys, control keys, function
keys, Esc/Tab/arrows, bracketed pastes, mouse events, focus changes and resizes
between 20×5 and 200×60. After every burst it checks that the process is alive,
redraws after a resize within a bound, does not spin the CPU while idle, and (in
owner mode) that Ctrl-L locks with no fixture secret left on screen. On exit the
terminal must be restored. A failure prints its seed and burst so it replays:

  python3 Tests/rust-tui-stress.py --mode owner --seed 1234 --bursts 30
"""
import argparse
import os
from pathlib import Path
import pty
import random
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import fcntl
import time
import shlex

import pyte

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / 'rust/target/release/chain-tui'
FIXTURE = ROOT / '.build/debug/ChainOwnerFixture'
LAUNCHER = ROOT / '.build/rust-tui-launch'
SECRETS = ['synthetic-live-secret', 'synthetic-wifi-pass', 'synthetic-test-only', 'GEZDGNBVGY3TQOJQ', 'synthetic note body']
# Keep the random stream inside the synthetic library. V opens the real vault
# manager, where a later Escape can exit. Preserve seed positions for replay.
PRINTABLE = 'abcdefghijkmnoprstuvwxyzABCDEFGHIJKLMNOPRSTUVWXYZ0123456789/*#,?- .:_@'
SPECIAL = [b'\r', b'\t', b'\x1b[Z', b'\x7f', b'\x1b[A', b'\x1b[B', b'\x1b[C', b'\x1b[D', b'\x1b[5~', b'\x1b[6~',
           b'\x1b[H', b'\x1b[F', b'\x1bOP', b'\x1bOQ', b'\x1bOR', b'\x1bOS', b'\x1b[15~', b'\x1b[17~', b'\x1b[24~',
           b'\x13', b'\x15', b'\x01', b'\x05', b'\x0b', b'\x1a', b'\x07']
ESCAPE = b'\x1b'


class Failure(Exception):
    pass


class Run:
    def __init__(self, mode, seed, home):
        self.mode, self.seed, self.home = mode, seed, home
        self.rng = random.Random(seed)
        self.cols, self.rows = 100, 30
        self.master, self.slave = pty.openpty()
        self.resize_pty()
        self.original = termios.tcgetattr(self.master)
        self.screen = pyte.Screen(self.cols, self.rows); self.stream = pyte.ByteStream(self.screen)
        self.output = b''
        arguments = ['--demo']
        if mode == 'owner':
            helper = Path(home) / 'helper'
            helper.write_text('#!/bin/sh\nexport CHAIN_TEST_CLIPBOARD=' + shlex.quote(str(Path(home) / 'clipboard')) +
                              '\nexec ' + shlex.join([str(FIXTURE), '--tui-fixture', '--access-fixture', '--wifi-fixture']) + ' "$@"\n')
            helper.chmod(0o700)
            arguments = ['--live', '--helper', str(helper)]
        environment = {k: v for k, v in os.environ.items() if k not in ('NO_COLOR', 'COLORTERM')}
        environment.update(TERM='xterm-256color', CHAIN_HOME=home)
        self.process = subprocess.Popen([str(LAUNCHER), os.ttyname(self.slave), str(BINARY), *arguments],
                                        stdin=subprocess.DEVNULL, env=environment)

    def resize_pty(self):
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', self.rows, self.cols, 0, 0))

    def drain(self, duration=0.05):
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            # The random stream includes Ctrl-Z. Resume an actual job-control
            # stop as a shell would, after checking the terminal was released.
            if self.process.returncode is None:
                pid, status = os.waitpid(self.process.pid, os.WUNTRACED | os.WNOHANG)
                if pid and os.WIFSTOPPED(status):
                    local = termios.ECHO | termios.ICANON
                    if termios.tcgetattr(self.master)[3] & local != self.original[3] & local:
                        raise Failure('suspend: terminal mode not restored')
                    os.kill(self.process.pid, signal.SIGCONT)
                elif pid:
                    self.process.returncode = os.waitstatus_to_exitcode(status)
            if select.select([self.master], [], [], 0.01)[0]:
                try: chunk = os.read(self.master, 1 << 16)
                except OSError: return
                self.output += chunk; self.stream.feed(chunk)

    def text(self): return '\n'.join(self.screen.display)

    def send(self, data):
        os.write(self.master, data); self.drain(0.01)

    def resize(self, cols, rows):
        self.cols, self.rows = cols, rows
        self.screen.resize(rows, cols); self.resize_pty()
        if self.process.poll() is None: os.kill(self.process.pid, signal.SIGWINCH)

    def event(self):
        r = self.rng.random()
        if r < 0.45:
            key = self.rng.choice(PRINTABLE)
            self.send(b'v' if key == 'V' and self.mode == 'owner' else key.encode())
        elif r < 0.75: self.send(self.rng.choice(SPECIAL))
        elif r < 0.80: self.send(ESCAPE); self.drain(0.06)
        elif r < 0.86:
            text = ''.join(self.rng.choice(PRINTABLE + '\n\t') for _ in range(self.rng.randint(0, 40)))
            self.send(b'\x1b[200~' + text.encode() + b'\x1b[201~')
        elif r < 0.92:
            x, y = self.rng.randint(1, self.cols), self.rng.randint(1, self.rows)
            button = self.rng.choice([0, 0, 0, 64, 65])
            self.send(f'\x1b[<{button};{x};{y}M'.encode())
            if button == 0: self.send(f'\x1b[<0;{x};{y}m'.encode())
        elif r < 0.95: self.send(self.rng.choice([b'\x1b[O', b'\x1b[I']))
        else: self.resize(self.rng.randint(20, 200), self.rng.randint(5, 60))

    def alive(self, where):
        if self.process.poll() is not None:
            raise Failure(f'{where}: process exited with {self.process.returncode}')

    def responsive(self, where):
        # A resize must produce a redraw within the bound, whatever is open.
        before = len(self.output)
        self.resize(self.rng.randint(60, 140), self.rng.randint(16, 40))
        deadline = time.monotonic() + 2.0
        while len(self.output) == before:
            self.drain(0.05)
            if time.monotonic() > deadline: raise Failure(f'{where}: no redraw within 2 s of a resize')
            self.alive(where)

    def cpu_seconds(self):
        out = subprocess.run(['ps', '-o', 'cputime=', '-p', str(self.process.pid)], capture_output=True, text=True).stdout.strip()
        if not out: return 0.0
        parts = [float(p) for p in out.replace('-', ':').split(':')]
        total = 0.0
        for p in parts: total = total * 60 + p
        return total

    def idle(self, where):
        self.drain(0.3)
        start = self.cpu_seconds(); self.drain(2.0)
        used = self.cpu_seconds() - start
        if used > 0.6: raise Failure(f'{where}: {used:.2f} s CPU in 2 s idle')

    def locked_clean(self, where):
        if self.mode != 'owner': return
        self.resize(100, 30); self.drain(0.3)
        self.send(b'\x0c')
        deadline = time.monotonic() + 3
        while 'Locked' not in self.text():
            self.drain(0.05)
            if time.monotonic() > deadline: raise Failure(f'{where}: Ctrl-L did not lock')
        for secret in SECRETS:
            if secret in self.text(): raise Failure(f'{where}: secret on screen after lock')
        self.send(b'\r')  # The fixture unlocks without a prompt.
        deadline = time.monotonic() + 5
        # Relocking clears the query, but the last category may still be active.
        while '─ Library ' not in self.text() or '─ Item details ' not in self.text():
            self.drain(0.05)
            # Like a person, press Enter again while the previous helper exits.
            if 'Previous session is closing' in self.text(): self.drain(0.25); self.send(b'\r')
            if time.monotonic() > deadline:
                if os.environ.get('STRESS_DEBUG'): print(self.text())
                raise Failure(f'{where}: unlock did not complete')

    def finish(self):
        if self.process.poll() is None:
            self.send(b'\x03')
            deadline = time.monotonic() + 5
            while self.process.poll() is None and time.monotonic() < deadline: self.drain(0.05)
        if self.process.poll() is None:
            self.process.kill(); self.process.wait(5); raise Failure('exit: Ctrl-C did not quit')
        self.drain(0.2)
        if termios.tcgetattr(self.master) != self.original: raise Failure('exit: terminal mode not restored')
        for sequence in (b'\x1b[?1049l', b'\x1b[?25h', b'\x1b[?2004l'):
            if sequence not in self.output[-4096:]: raise Failure(f'exit: missing {sequence!r}')

    def close(self):
        if self.process.poll() is None: self.process.kill(); self.process.wait(5)
        os.close(self.master); os.close(self.slave)


def run_seed(mode, seed, bursts, events):
    with tempfile.TemporaryDirectory(prefix='chain-stress-') as home:
        run = Run(mode, seed, home)
        try:
            deadline = time.monotonic() + 10
            while 'CHAIN' not in run.text():
                run.drain(0.05)
                if time.monotonic() > deadline: raise Failure('startup: no first frame')
            if mode == 'owner':
                run.send(b'\r')
                deadline = time.monotonic() + 5
                while 'All items ·' not in run.text() and 'empty' not in run.text():
                    run.drain(0.05)
                    if time.monotonic() > deadline: raise Failure('startup: unlock did not complete')
            for burst in range(bursts):
                where = f'seed {seed} burst {burst}'
                for i in range(events):
                    try:
                        run.event()
                    except OSError as error:
                        raise Failure(f'{where} event {i}: PTY error {error.errno}, exit {run.process.poll()}') from error
                run.drain(0.2); run.alive(where); run.responsive(where)
                if burst % 5 == 4: run.idle(where); run.locked_clean(where)
            run.finish()
            return None
        except Failure as failure:
            return str(failure)
        finally:
            run.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--mode', choices=['demo', 'owner'], required=True)
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--seeds', type=int, default=1, help='consecutive seeds starting at --seed')
    parser.add_argument('--bursts', type=int, default=20)
    parser.add_argument('--events', type=int, default=40)
    args = parser.parse_args()
    staging = LAUNCHER.with_name(f'{LAUNCHER.name}.{os.getpid()}')
    subprocess.run(['cc', str(ROOT / 'Tests/terminal-launch.c'), '-o', str(staging)], check=True)
    os.replace(staging, LAUNCHER)
    failures = 0
    for seed in range(args.seed, args.seed + args.seeds):
        started = time.monotonic()
        problem = run_seed(args.mode, seed, args.bursts, args.events)
        status = 'FAIL ' + problem if problem else 'ok'
        print(f'{args.mode} seed {seed}: {status} ({time.monotonic() - started:.0f} s)', flush=True)
        failures += bool(problem)
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
