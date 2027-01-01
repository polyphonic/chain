#!/usr/bin/env python3
"""Compare a trusted checkout or tarball with the installed Homebrew release."""
import argparse
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def exercise(label, binary, bundle, demo, tests):
    version = output(binary, '--version')
    build = 'local development'
    if bundle:
        info = plistlib.loads((bundle / 'Contents/Info.plist').read_bytes())
        if info['ChainVersion'] != version:
            raise SystemExit(f'{label}: launcher and app version differ')
        build = 'Apple build ' + info['CFBundleVersion']
    print(f'{label}: {version} ({build}) • {binary}', flush=True)
    probe = json.loads(output(binary, 'engine', 'self-test', '--require-rust'))
    if not (probe['passed'] and probe['synthetic'] and not probe['storageAccessed']):
        raise SystemExit('The synthetic engine self-test did not pass')
    if tests:
        subprocess.run([ROOT / '.build/tui-venv/bin/python', ROOT / 'Tests/installed-terminal.test.py', binary], check=True)
    if demo:
        subprocess.run([binary, 'tui', '--demo'], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument('--npm', action='store_true', help='install chain@latest globally in a disposable prefix')
    where.add_argument('--package', type=Path, help='locally reviewed, signed npm tarball')
    where.add_argument('--dev', type=Path, help='trusted development checkout with a fresh dist/chain')
    parser.add_argument('--demo', action='store_true', help='open only the comparison build in demo mode')
    parser.add_argument('--tests', action='store_true', help='exercise both launchers in synthetic terminals')
    options = parser.parse_args()
    # Both formulas link the same command. Use the installed keg without
    # triggering an automatic tap or fetching an unpublished formula.
    launcher = Path('/opt/homebrew/bin/chain')
    if not launcher.is_symlink():
        parser.error('Install the CLI with Homebrew before running this comparison')
    prefix = (launcher.parent / launcher.readlink()).parent.parent.resolve(strict=True)
    if prefix.parent not in (Path('/opt/homebrew/Cellar/chain'), Path('/opt/homebrew/Cellar/tap')):
        parser.error('Expected the Chain CLI from polyphonic/tap/chain or polyphonic/chain/tap')
    app = prefix / 'libexec/Chain.app'
    exercise('Homebrew', prefix / 'bin/chain', app, False, options.tests)
    if options.dev:
        binary = options.dev.resolve() / 'dist/chain'
        if not binary.is_file() or binary.is_symlink():
            parser.error('Run node scripts/build-native.mjs --development in the development checkout first')
        exercise('Checkout', binary, None, options.demo, options.tests)
        return
    with tempfile.TemporaryDirectory(prefix='chain-npm-') as temp:
        package = options.package.resolve(strict=True) if options.package else 'chain@latest'
        subprocess.run(['npm', 'install', '-g', '--prefix', temp, '--ignore-scripts', '--no-audit',
                        '--no-fund', '--registry=https://registry.npmjs.org/', package], check=True)
        root = Path(temp)
        candidate = root / 'lib/node_modules/chain/dist/Chain.app'
        subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', '-R=anchor apple generic and identifier "chain.cli" and certificate leaf[subject.OU] = "492532F47M"', candidate], check=True)
        subprocess.run(['/usr/sbin/spctl', '--assess', '--type', 'execute', candidate], check=True)
        if options.npm:
            subprocess.run(['diff', '-qr', app, candidate], check=True)
        exercise('npm' if options.npm else 'Candidate', root / 'bin/chain', candidate, options.demo, options.tests)


if __name__ == '__main__':
    main()
