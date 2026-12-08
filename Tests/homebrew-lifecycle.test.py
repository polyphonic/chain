#!/usr/bin/env python3
"""Exercise the draft cask with synthetic apps in a separate Homebrew prefix.

Requires an already installed Homebrew. Copies its code/runtime; never updates
it, publishes a tap, launches Chain or changes Gatekeeper/quarantine settings.
This is package lifecycle evidence, not signature or native custody acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import signal
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New private evidence directory')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    installed = shutil.which('brew')
    if installed is None:
        raise RuntimeError('Install Homebrew separately before running this proof')
    if Path('/etc/homebrew/brew.env').exists():
        raise RuntimeError('System brew.env must be reviewed before isolated lifecycle testing')
    prefix = output / 'prefix'
    env = {key: os.environ[key] for key in ['PATH', 'HOME', 'USER', 'LOGNAME', 'TMPDIR', 'LANG'] if key in os.environ}
    env.update(HOMEBREW_NO_AUTO_UPDATE='1', HOMEBREW_NO_ANALYTICS='1',
               HOMEBREW_NO_INSTALL_CLEANUP='1', HOMEBREW_NO_ENV_HINTS='1')
    for key, name in [('HOMEBREW_CACHE', 'cache'), ('HOMEBREW_LOGS', 'logs'),
                      ('HOMEBREW_TEMP', 'temp'), ('HOMEBREW_USER_CONFIG_HOME', 'config')]:
        directory = output / name
        directory.mkdir()
        env[key] = str(directory)
    step = 0

    def run(command, *, failure=False, timeout=60):
        nonlocal step
        step += 1
        with subprocess.Popen(list(map(str, command)), env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, start_new_session=True) as process:
            try:
                text, _ = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    text, _ = process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    text, _ = process.communicate(timeout=5)
                (output / f'{step:02d}.log').write_text(text)
                raise RuntimeError(f'Step {step:02d} timed out; process group stopped') from None
            (output / f'{step:02d}.log').write_text(text)
            if (process.returncode == 0) == failure:
                raise RuntimeError(f'Unexpected exit {process.returncode}; inspect step {step:02d}.log')
            return text

    source = Path(run([installed, '--repository']).strip()).resolve()
    run(['git', 'clone', '--local', '--no-hardlinks', '--quiet', source, prefix])
    run(['/usr/bin/ditto', source / 'Library/Homebrew/vendor', prefix / 'Library/Homebrew/vendor'], timeout=120)
    brew = prefix / 'bin/brew'
    assert Path(run([brew, '--prefix']).strip()).resolve() == prefix
    assert Path(run([brew, '--caskroom']).strip()).resolve() == prefix / 'Caskroom'
    assert Path(run([brew, '--cellar']).strip()).resolve() == prefix / 'Cellar'
    brew_version = run([brew, '--version']).splitlines()[0]
    print('Verified separate Homebrew prefix, Cellar and Caskroom', flush=True)

    apps = output / 'Applications'
    apps.mkdir()
    preserved = output / 'external-data'
    preserved.mkdir()
    history = preserved / 'audit.jsonl'
    history.write_text('{"synthetic":"preserve-on-uninstall"}\n')
    history_bytes = history.read_bytes()
    tap = prefix / 'Library/Taps/chain-proof/homebrew-fixture'
    casks = tap / 'Casks'
    casks.mkdir(parents=True)
    cask = casks / 'chain.rb'
    installed_app = apps / 'Chain.app'
    installed_binary = prefix / 'bin/chain'
    token = 'chain-proof/fixture/chain'
    archive_digests = {}

    def prepare(version, *, wrong_checksum=False):
        payload = output / f'payload-{version}'
        contents = payload / 'Chain.app/Contents'
        executable = contents / 'MacOS/chain'
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_text(f'#!/bin/sh\n# Synthetic packaging fixture: no storage or subprocesses.\nprintf "%s\\n" "synthetic-homebrew-{version}"\n')
        executable.chmod(0o755)
        (contents / 'Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': 'io.polyphonic.chain.synthetic.homebrew-proof',
            'CFBundleExecutable': 'chain', 'CFBundleName': 'Chain', 'CFBundlePackageType': 'APPL',
            'CFBundleShortVersionString': version, 'CFBundleVersion': version.split('.')[-1],
        }))
        for name in ['LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.txt']:
            shutil.copyfile(ROOT / name, payload / name)
        archive = output / f'Chain-{version}-synthetic.zip'
        run(['/usr/bin/ditto', '-c', '-k', payload, archive])
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive_digests[version] = digest
        draft = output / f'draft-{version}-{wrong_checksum}.rb'
        run(['node', ROOT / 'scripts/generate-homebrew.mjs', version, '0' * 64 if wrong_checksum else digest, draft])
        text = draft.read_text()
        url = 'https://github.com/polyphonic/chain/releases/download/v#{version}/Chain-#{version}-macos-universal.zip'
        assert text.count(url) == 1
        cask.write_text(text.replace(url, archive.as_uri()))
        return executable.read_bytes()

    def install(*, failure=False):
        return run([brew, 'install', '--cask', token, f'--appdir={apps}'], failure=failure, timeout=120)

    first = prepare('0.0.0-synthetic.1', wrong_checksum=True)
    install(failure=True)
    assert not installed_app.exists() and not installed_binary.exists()
    print('Wrong checksum refused before installation', flush=True)
    # Reuse the same archive so only the cask checksum changes.
    cask.write_text(cask.read_text().replace('0' * 64, archive_digests['0.0.0-synthetic.1']))
    installed_binary.write_text('synthetic-preexisting-command\n')
    before = installed_binary.read_bytes()
    install(failure=True)
    assert installed_binary.read_bytes() == before and not installed_app.exists()
    installed_binary.unlink()
    print('Existing command preserved and failed install rolled back', flush=True)
    install()
    assert installed_binary.is_symlink() and installed_binary.resolve() == installed_app / 'Contents/MacOS/chain'
    assert installed_binary.read_bytes() == first
    assert plistlib.loads((installed_app / 'Contents/Info.plist').read_bytes())['CFBundleShortVersionString'] == '0.0.0-synthetic.1'
    print('Synthetic cask installed with its complete application bundle', flush=True)
    second = prepare('0.0.0-synthetic.2')
    run([brew, 'upgrade', '--cask', token, f'--appdir={apps}'], timeout=120)
    assert installed_binary.read_bytes() == second and first != second
    assert plistlib.loads((installed_app / 'Contents/Info.plist').read_bytes())['CFBundleShortVersionString'] == '0.0.0-synthetic.2'
    assert history.read_bytes() == history_bytes
    print('Upgrade replaced the payload and preserved external state', flush=True)
    run([brew, 'uninstall', '--cask', token], timeout=120)
    assert not installed_app.exists() and not installed_binary.exists() and not installed_binary.is_symlink()
    assert history.read_bytes() == history_bytes
    report = {'homebrew': brew_version, 'syntheticOnly': True, 'signatureVerified': False, 'payloadLaunched': False,
              'nativeCustodyAccessed': False, 'checks': ['checksum refusal', 'existing command refusal and rollback',
              'install', 'upgrade', 'uninstall', 'external state preserved'], 'archiveSHA256': archive_digests}
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Uninstall removed the app/link and preserved external state; report.json written', flush=True)


if __name__ == '__main__':
    main()
