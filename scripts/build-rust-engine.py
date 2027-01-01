#!/usr/bin/env python3
"""Build Chain's Rust engine from locked source; never download a binary or publish.

Requires cargo/rustup targets and Xcode. Generated artifacts stay outside Git.
Use --apple to include iOS device/simulator slices as well as arm64 macOS.
--if-stale skips the build when the engine's sources, lockfile and this script
are unchanged since the last build (the build steps call it that way).
"""
import argparse
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*args, **kwargs):
    subprocess.run(list(map(str, args)), check=True, **kwargs)


def inputs_digest(apple):
    """Content hash of everything the engine library is built from."""
    digest = hashlib.sha256(b'apple' if apple else b'macos')
    # Never reuse an engine built without the CLI's source path remapping.
    flags = os.environ.get('CARGO_ENCODED_RUSTFLAGS', os.environ.get('RUSTFLAGS', ''))
    digest.update(flags.encode() + b'\0')
    files = [ROOT / 'Cargo.toml', ROOT / 'Cargo.lock', ROOT / 'rust-toolchain.toml', Path(__file__).resolve()]
    for crate in ['core/crates/chain-engine', 'core/crates/chain-audit', 'core/crates/chain-vault',
                  'apple/chain-apple-library', 'core/vendor/keepass', 'core/vendor/challenge_response']:
        files += sorted(path for path in (ROOT / crate).rglob('*') if path.is_file())
    for path in files:
        digest.update(str(path.relative_to(ROOT)).encode() + b'\0' + path.read_bytes() + b'\0')
    return digest.hexdigest()


def apple_library(directory, target, platform, exports, symbols):
    """Resolve both Rust APIs in one object, then hide SQLCipher and Rust internals."""
    sdk, linker_platform, minimum = {
        'macos': ('macosx', 'macos', '15.0'),
        'ios': ('iphoneos', 'ios', '17.0'),
        'ios-simulator': ('iphonesimulator', 'ios-simulator', '17.0'),
    }[platform]
    sdk_version = subprocess.check_output(['xcrun', '--sdk', sdk, '--show-sdk-version'], text=True).strip()
    # Apple SDK versions can include a patch component; ld accepts the SDK version directly.
    arch = 'arm64' if target.startswith('aarch64') else 'x86_64'
    obj, archive = directory / f'{target}.o', directory / f'{target}.a'
    source = ROOT / 'target' / target / 'release/libchain_apple_library.a'
    roots = [argument for symbol in symbols for argument in ('-u', symbol)]
    run('xcrun', 'ld', '-r', '-arch', arch, '-platform_version', linker_platform, minimum, sdk_version,
        '-exported_symbols_list', exports, *roots, source, '-o', obj)
    run('xcrun', 'libtool', '-static', '-o', archive, obj)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apple', action='store_true')
    parser.add_argument('--if-stale', action='store_true', help='Do nothing when the engine is already built from these sources')
    args = parser.parse_args()
    stamp = ROOT / 'Artifacts/ChainRustEngine.inputs'
    digest = inputs_digest(args.apple)
    if args.if_stale and (ROOT / 'Artifacts/ChainRustEngine.xcframework').is_dir() and stamp.is_file():
        # Terminal tests can use the Mac slice of an existing Apple build.
        # Replacing it would drop the iOS libraries used by Xcode.
        previous = stamp.read_text()
        if previous == digest or (not args.apple and previous == inputs_digest(True)):
            return
    if shutil.which('cargo') is None or shutil.which('rustup') is None:
        parser.error('Chain builds its Rust engine with cargo. Install Rust with rustup (https://rustup.rs), then build again.')
    groups = [('macos', ['aarch64-apple-darwin'])]
    if args.apple:
        groups += [('ios', ['aarch64-apple-ios']),
                   ('ios-simulator', ['aarch64-apple-ios-sim', 'x86_64-apple-ios'])]
    installed = subprocess.check_output(['rustup', 'target', 'list', '--installed'], text=True).split()
    required = [target for _, targets in groups for target in targets]
    missing = [target for target in required if target not in installed]
    if missing:
        parser.error('Chain\'s Rust engine needs these Rust targets. Install them once with: rustup target add ' + ' '.join(missing))
    env = os.environ.copy()
    env.update(MACOSX_DEPLOYMENT_TARGET='15.0', IPHONEOS_DEPLOYMENT_TARGET='17.0')
    # Build independently of the invoking application's inherited SDK/target settings.
    env.pop('SDKROOT', None)
    env['CARGO_TARGET_DIR'] = str(ROOT / 'target')
    for target in required:
        run('cargo', 'build', '--manifest-path', ROOT / 'Cargo.toml', '--locked',
            '--release', '--lib', '-p', 'chain-apple-library', '--target', target, env=env)
    artifacts = ROOT / 'Artifacts'
    artifacts.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='rust-engine-', dir=artifacts) as directory:
        temp = Path(directory)
        headers = temp / 'include'
        shutil.copytree(ROOT / 'core/crates/chain-engine/include', headers)
        shutil.copyfile(ROOT / 'core/crates/chain-audit/include/ChainAudit.h', headers / 'ChainAudit.h')
        shutil.copyfile(ROOT / 'core/crates/chain-vault/include/ChainDocument.h', headers / 'ChainDocument.h')
        with (headers / 'module.modulemap').open('a') as modules:
            modules.write((ROOT / 'core/crates/chain-audit/include/module.modulemap').read_text())
            modules.write((ROOT / 'core/crates/chain-vault/include/module.modulemap').read_text())
        # Every documented C function is a link root. Other clients in the app
        # can still link Apple's sqlite3 without binding to our SQLCipher.
        symbols = sorted({'_' + name for header in headers.glob('*.h')
                           for name in re.findall(r'\b(chain_(?:engine|audit|document)_\w+)\s*\(', header.read_text())})
        exports = temp / 'exports.txt'
        exports.write_text('\n'.join(symbols) + '\n')
        command = ['xcodebuild', '-create-xcframework']
        for platform, targets in groups:
            library = temp / platform / 'libChainRustEngine.a'
            library.parent.mkdir()
            inputs = [apple_library(temp, target, platform, exports, symbols) for target in targets]
            if len(inputs) == 1:
                shutil.copyfile(inputs[0], library)
            else:
                run('xcrun', 'lipo', '-create', *inputs, '-output', library)
            command += ['-library', library, '-headers', headers]
        output = temp / 'ChainRustEngine.xcframework'
        run(*command, '-output', output)
        destination = artifacts / output.name
        if destination.exists():
            shutil.rmtree(destination)
        output.rename(destination)
    stamp.write_text(digest)
    print('Built Artifacts/ChainRustEngine.xcframework.')


if __name__ == '__main__':
    main()
