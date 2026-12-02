"""Link and exercise the public audit header with an isolated synthetic store."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CRATE = ROOT / 'rust/chain-audit'


def main():
    libraries = (['-framework', 'CoreFoundation', '-framework', 'Security']
                 if sys.platform == 'darwin' else ['-lcrypto', '-ldl', '-lpthread', '-lm'])
    if sys.argv[1:] == ['--xcframework']:
        packaged = ROOT / 'Artifacts/ChainRustEngine.xcframework/macos-arm64_x86_64'
        headers, archive = packaged / 'Headers', packaged / 'libChainRustEngine.a'
        # The packaged KDBX adapter includes Swift object code. Unlike a Swift
        # app link, a C consumer must supply the toolchain's runtime search paths.
        target = json.loads(subprocess.check_output(['xcrun', '--sdk', 'macosx', 'swiftc',
                                                     '-print-target-info'], text=True))
        libraries.extend('-L' + path for path in target['paths']['runtimeLibraryPaths'])
        libraries.extend(['-DCHAIN_TEST_APPLE_PACKAGE', '-lsqlite3'])
    elif not sys.argv[1:]:
        subprocess.run(['cargo', 'build', '--locked', '--manifest-path', ROOT / 'rust/Cargo.toml',
                        '-p', 'chain-audit', '--target-dir', ROOT / 'rust/target'], check=True)
        headers, archive = CRATE / 'include', ROOT / 'rust/target/debug/libchain_audit.a'
    else:
        raise SystemExit('usage: rust-audit-abi.test.py [--xcframework]')
    with tempfile.TemporaryDirectory(prefix='chain-audit-abi-') as directory:
        binary = Path(directory) / 'native-owner'
        subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-std=c11', '-Wall', '-Werror',
                        '-I', headers, CRATE / 'tests/native_owner.c', archive, *libraries, '-o', binary], check=True)
        store = Path(directory) / 'store'
        store.mkdir(mode=0o700)
        subprocess.run([binary, store], check=True)
    print('Native audit ABI passed, including owner disclosure, denial and filtered receipts.')


if __name__ == '__main__':
    main()
