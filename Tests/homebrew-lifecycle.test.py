#!/usr/bin/env python3
"""Exercise the CLI formula with synthetic npm packs in a separate Homebrew prefix.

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
NOTICES = ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.txt', 'core/THIRD_PARTY_NOTICES.md')
SKILL = ('skills/chain/SKILL.md', 'skills/chain/scripts/setup.mjs',
         '.cursor-plugin/plugin.json', 'packaging/brand/assets/chain-mark-flat-gold.svg',
         '.claude-plugin/marketplace.json', '.claude-plugin/plugin.json')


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
    env = {key: os.environ[key] for key in ['PATH', 'USER', 'LOGNAME', 'TMPDIR', 'LANG'] if key in os.environ}
    env.update(HOMEBREW_NO_AUTO_UPDATE='1', HOMEBREW_NO_ANALYTICS='1',
               HOMEBREW_NO_INSTALL_CLEANUP='1', HOMEBREW_NO_ENV_HINTS='1')
    for key, name in [('HOME', 'home'), ('HOMEBREW_CACHE', 'cache'), ('HOMEBREW_LOGS', 'logs'),
                      ('HOMEBREW_TEMP', 'temp'), ('XDG_CONFIG_HOME', 'config')]:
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
    # Newer brew requires its signed package index even for an unrelated local
    # tap. Seed only the public index, never the user's taps or download cache.
    for index in (Path.home() / 'Library/Caches/Homebrew/api/internal').glob('packages.*.jws.json'):
        target = output / 'cache/api/internal' / index.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(index, target)
    run(['git', 'clone', '--local', '--no-hardlinks', '--quiet', source, prefix])
    run(['/usr/bin/ditto', source / 'Library/Homebrew/vendor', prefix / 'Library/Homebrew/vendor'], timeout=120)
    brew = prefix / 'bin/brew'
    assert Path(run([brew, '--prefix']).strip()).resolve() == prefix
    assert Path(run([brew, '--cellar']).strip()).resolve() == prefix / 'Cellar'
    brew_version = run([brew, '--version']).splitlines()[0]
    print('Verified separate Homebrew prefix and Cellar', flush=True)

    preserved = output / 'external-data'
    preserved.mkdir()
    history = preserved / 'audit.jsonl'
    history.write_text('{"synthetic":"preserve-on-uninstall"}\n')
    history_bytes = history.read_bytes()
    tap = prefix / 'Library/Taps/polyphonic/homebrew-tap'
    formula = tap / 'Formula/chain.rb'
    formula.parent.mkdir(parents=True)
    cellar = prefix / 'Cellar/chain'
    installed_binary = prefix / 'bin/chain'
    token = 'polyphonic/tap/chain'
    archive_digests = {}

    def prepare(version, *, wrong_checksum=False):
        payload = output / f'payload-{version}'
        contents = payload / 'dist/Chain.app/Contents'
        executable = contents / 'MacOS/chain'
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_text(f'#!/bin/sh\n# Synthetic packaging fixture: no storage or subprocesses.\nprintf "%s\\n" "{version}"\n')
        executable.chmod(0o755)
        terminal = contents / 'MacOS/chain-tui'
        terminal.write_text(f'synthetic terminal {version}')
        terminal.chmod(0o755)
        (contents / 'embedded.provisionprofile').write_text('synthetic invalid profile')
        (contents / 'Info.plist').write_bytes(plistlib.dumps({
            'CFBundleIdentifier': 'chain.cli.synthetic.homebrew-proof',
            'CFBundleExecutable': 'chain', 'CFBundleName': 'Chain', 'CFBundlePackageType': 'APPL',
            'CFBundleShortVersionString': version.split('-')[0], 'CFBundleVersion': version.split('.')[-1],
            'ChainVersion': version, 'ChainKeychainAccessGroup': 'SYNTHETIC.chain.key',
            'ChainKeychainNamespace': 'chain.synthetic.homebrew-proof',
        }))
        (payload / 'core').mkdir()
        for name in SKILL:
            (payload / name).parent.mkdir(parents=True, exist_ok=True)
            (payload / name).write_text(f'Synthetic {version} {name}')
        for name in NOTICES:
            shutil.copyfile(ROOT / name, payload / name)
        (payload / 'package.json').write_text(json.dumps({'name': 'chain', 'version': version}))
        run(['node', '--input-type=module', '-e',
             'const { inspectPackage } = await import(process.argv[1]); inspectPackage(process.argv[2]);',
             (ROOT / 'scripts/package-layout.mjs').as_uri(), payload])
        archive = output / f'chain-{version}.tgz'
        run(['npm', 'pack', '--offline', '--ignore-scripts', '--pack-destination', output, payload])
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive_digests[version] = digest
        draft = output / f'draft-{version}-{wrong_checksum}.rb'
        run(['node', ROOT / 'scripts/generate-homebrew.mjs', version, '0' * 64 if wrong_checksum else digest, draft])
        text = draft.read_text()
        url = f'https://registry.npmjs.org/chain/-/chain-{version}.tgz'
        assert text.count(url) == 1
        formula.write_text(text.replace(url, archive.as_uri()))
        return {path.relative_to(contents): path.read_bytes() for path in contents.rglob('*') if path.is_file()}

    def install(*, failure=False):
        return run([brew, 'install', token], failure=failure, timeout=120)

    def check_install(version, expected):
        contents = cellar / version / 'libexec/Chain.app/Contents'
        assert installed_binary.is_symlink() and installed_binary.resolve() == contents / 'MacOS/chain'
        for path, data in expected.items():
            assert (contents / path).read_bytes() == data, path
        assert os.access(installed_binary, os.X_OK) and os.access(contents / 'MacOS/chain-tui', os.X_OK)
        assert not os.path.lexists(prefix / 'bin/chain-tui')
        for name in SKILL:
            assert (cellar / version / 'share/chain' / name).read_text() == f'Synthetic {version} {name}'
        for name in NOTICES:
            assert (cellar / version / Path(name).name).read_bytes() == (ROOT / name).read_bytes()
        run([brew, 'test', token])

    first = prepare('0.0.0-synthetic.1', wrong_checksum=True)
    assert 'checksum' in install(failure=True).lower()
    assert not cellar.exists() and not installed_binary.exists()
    print('Wrong checksum refused before installation', flush=True)
    # Reuse the same archive so only the formula checksum changes.
    formula.write_text(formula.read_text().replace('0' * 64, archive_digests['0.0.0-synthetic.1']))
    installed_binary.write_text('synthetic-preexisting-command\n')
    before = installed_binary.read_bytes()
    assert 'link' in install(failure=True).lower()
    assert installed_binary.read_bytes() == before
    # A formula can be installed but unlinked after a name conflict.
    if cellar.exists():
        run([brew, 'uninstall', token])
    assert installed_binary.read_bytes() == before
    installed_binary.unlink()
    print('Existing command preserved after link conflict', flush=True)
    install()
    check_install('0.0.0-synthetic.1', first)
    print('Synthetic formula linked the CLI and kept its bundle in libexec', flush=True)
    second = prepare('0.0.0-synthetic.2')
    run([brew, 'upgrade', token], timeout=120)
    assert first != second
    check_install('0.0.0-synthetic.2', second)
    assert history.read_bytes() == history_bytes
    print('Upgrade replaced the payload and preserved external state', flush=True)
    # Automatic cleanup is disabled for the isolated prefix.
    run([brew, 'cleanup', token])
    run([brew, 'uninstall', token], timeout=120)
    assert not cellar.exists() and not installed_binary.exists() and not installed_binary.is_symlink()
    assert history.read_bytes() == history_bytes
    legacy = prefix / 'Library/Taps/polyphonic/homebrew-chain/Formula/tap.rb'
    legacy.parent.mkdir(parents=True)
    legacy.write_text(formula.read_text().replace('class Chain < Formula', 'class Tap < Formula'))
    token = 'polyphonic/chain/tap'
    cellar = prefix / 'Cellar/tap'
    install()
    check_install('0.0.0-synthetic.2', second)
    run([brew, 'uninstall', token], timeout=120)
    assert not cellar.exists() and not installed_binary.is_symlink() and history.read_bytes() == history_bytes
    print('Original tap still installs the same CLI alongside a checkout of the new tap', flush=True)
    report = {'homebrew': brew_version, 'syntheticOnly': True, 'signatureVerified': False, 'payloadLaunched': True,
              'nativeCustodyAccessed': False, 'checks': ['checksum refusal', 'existing command preserved',
               'install', 'version', 'upgrade', 'uninstall', 'original tap', 'external state preserved'], 'archiveSHA256': archive_digests}
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Uninstall removed the CLI and preserved external state; report.json written', flush=True)


if __name__ == '__main__':
    main()
