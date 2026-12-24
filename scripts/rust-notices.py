#!/usr/bin/env python3
"""Regenerate dependency notices from locked, locally fetched registry sources."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
metadata = json.loads(subprocess.check_output([
    'cargo', '+1.89.0', 'metadata', '--offline', '--locked', '--format-version', '1',
    '--manifest-path', str(ROOT / 'rust/Cargo.toml'),
], text=True))
sections = ['# Rust dependency notices\n\n'
            'Locked engine and terminal dependencies, including target-specific sources.\n'
            'Regenerate with `python3 scripts/rust-notices.py` after `cargo fetch --locked`\n'
            'from the Rust workspace. Full upstream license texts follow.\n']
for package in sorted(metadata['packages'], key=lambda p: (p['name'], p['version'])):
    if not package['source'] and package['name'] != 'keepass':
        continue
    directory = Path(package['manifest_path']).parent
    candidates = {p for p in directory.iterdir()
                  if p.is_file() and p.name.lower().startswith(('license', 'copying', 'notice', 'copyright'))}
    if package['license_file']:
        candidates.add(directory / package['license_file'])
    # Some upstream crates put additional component licenses in a LICENSES folder.
    for name in ['LICENSES', 'licenses']:
        folder = directory / name
        if folder.is_dir():
            candidates.update(p for p in folder.rglob('*') if p.is_file())
    if package['name'] == 'sqlcipher-src':
        candidates.update((directory / 'sqlcipher').glob('LICENSE-*'))
    if package['name'] == 'openssl-src':
        candidates.add(directory / 'openssl/LICENSE.txt')
    license_note = None
    if package['name'] == 'libusb1-sys':
        if package['version'] != '0.7.0':
            raise SystemExit('Review the bundled libusb version and license')
        candidates.update([directory / 'libusb/COPYING', directory / 'libusb/AUTHORS'])
        license_note = ('The MIT license covers the Rust bindings. The macOS build statically links '
                        'libusb 1.0.27 (LGPL-2.1-or-later) from the libusb directory of this crate. '
                        'See libusb/AUTHORS and libusb/COPYING below.')
    license_root = directory
    if not candidates and package['name'] == 'proc-macro-hack-impl':
        parent = next(p for p in metadata['packages'] if p['name'] == 'proc-macro-hack'
                      and p['repository'] == package['repository'] and p['version'] == package['version']
                      and p['license'] == package['license'])
        license_root = Path(parent['manifest_path']).parent
        candidates = set(license_root.glob('LICENSE*'))
    if not candidates and package['name'] in ['winapi-i686-pc-windows-gnu', 'winapi-x86_64-pc-windows-gnu']:
        # These import-library packages omit license files in their archive.
        # Use the licensed parent from the same locked upstream repository.
        parent = next(p for p in metadata['packages'] if p['name'] == 'winapi' and p['version'] == '0.3.9')
        if parent['repository'] != package['repository']:
            raise SystemExit('Unexpected winapi license source')
        license_root = Path(parent['manifest_path']).parent
        candidates = {p for p in license_root.glob('LICENSE*') if p.is_file()}
    if not candidates and (package['name'], package['version']) == ('rsqlite-vfs', '0.2.0'):
        parent = next(p for p in metadata['packages'] if p['name'] == 'sqlite-wasm-rs' and p['version'] == '0.6.3')
        if parent['repository'] != package['repository'] or parent['license'] != package['license']:
            raise SystemExit('Unexpected rsqlite-vfs license source')
        license_root = Path(parent['manifest_path']).parent
        candidates = {license_root / 'LICENSE'}
        license_note = 'The archive omits the workspace license. The locked parent text matches the release commit: https://github.com/Spxg/sqlite-wasm-rs/blob/3d8318430bacd7d6a1aafdf5b5e54fb0fee8d451/LICENSE.'
    if not candidates and (package['name'], package['version'], package['license']) == ('blake2b_simd', '1.0.5', 'MIT'):
        license_root = ROOT / 'rust/licenses'
        candidates = {license_root / 'blake2b_simd-1.0.5.txt'}
        license_note = 'Archive omits its license. Text retrieved from the exact published source commit: https://github.com/oconnor663/blake2_simd/blob/47714dc3c424e82213d7f2eb4a833e3843017be5/LICENSE.'
    if not candidates and (package['name'], package['version'], package['license']) in [
        ('block-modes', '0.9.1', 'MIT OR Apache-2.0'),
        ('r-efi', '5.3.0', 'MIT OR Apache-2.0 OR LGPL-2.1-or-later'),
        ('r-efi', '6.0.0', 'MIT OR Apache-2.0 OR LGPL-2.1-or-later'),
    ]:
        donor = next(p for p in metadata['packages'] if p['name'] == 'fs2' and p['version'] == '0.4.3')
        license_root = Path(donor['manifest_path']).parent
        candidates = {license_root / 'LICENSE-APACHE'}
        if 'Apache License' not in next(iter(candidates)).read_text():
            raise SystemExit('Missing standard Apache-2.0 legal text')
        license_note = 'The registry archive declares Apache-2.0 as an available license but omits its text. Distributed under that option; identical standard Apache-2.0 legal text supplied from locked fs2 0.4.3. Upstream attribution: ' + ', '.join(package['authors']) + '.'
    if not candidates and (package['name'], package['version'], package['license'], package['repository']) == (
            'bitcoin_hashes', '0.14.101', 'CC0-1.0', 'https://github.com/rust-bitcoin/rust-bitcoin'):
        # This archive declares CC0 in Cargo.toml and each source header but
        # omits its legal text. CC0 is a standard universal dedication, without
        # package-specific attribution. Supply the same full legal text from
        # the pinned direct dependency, not an inferred license or live URL.
        donor = next(p for p in metadata['packages'] if p['name'] == 'bip39' and p['version'] == '3.0.0')
        if donor['license'] != 'CC0-1.0':
            raise SystemExit('Unexpected CC0 notice source')
        license_root = Path(donor['manifest_path']).parent
        candidates = {license_root / 'LICENSE'}
        if 'CC0 1.0 Universal' not in next(iter(candidates)).read_text():
            raise SystemExit('Missing universal CC0 text')
        license_note = 'The registry archive omits the full CC0 text declared by its manifest/source headers. The identical universal legal code is supplied by locked bip39 3.0.0; no license is inferred.'
    if not candidates:
        raise SystemExit(f"Missing license text: {package['name']} {package['version']}")
    name, version = package['name'], package['version']
    sections.append(f"\n## {name} {version}\n\nLicense: {package['license'] or 'See upstream text'}. "
                    f"Source: https://crates.io/crates/{name}/{version}\n")
    if license_note:
        sections.append('\n' + license_note + '\n')
    elif license_root != directory:
        sections.append(f"\nLicense texts supplied by the locked {parent['name']} {parent['version']} parent from the same upstream repository.\n")
    for path in sorted(candidates):
        sections.append(f'\n{path.relative_to(license_root)}\n\n```text\n{chr(10).join(line.rstrip() for line in path.read_text().splitlines()).rstrip()}\n```\n')
    if name == 'opentui-sys':
        # The static library bundles components not shipped in the Rust crate.
        # Use one pinned release archive so the notices don't vary by build host.
        native = Path(subprocess.check_output(
            ['sh', str(ROOT / 'scripts/opentui-native.sh'), 'darwin-arm64'], text=True).strip())
        if b'deflate 1.4 Copyright' not in (native / 'libopentui.a').read_bytes():
            raise SystemExit('Review the zlib version in the OpenTUI release and update the source archive.')
        sections.append('\nOpenTUI 0.9.17 for Apple silicon contains zlib 1.4. Its tagged build script '
                        'and static library agree. The upstream FFMPEG-SOURCE.md below still names 1.3.2. '
                        'Use `zlib-1.4.tar.gz` (SHA-256 `02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584`) '
                        'from the Chain source archive to rebuild it.\n')
        supplied = {p.name for p in candidates}
        for path in sorted(native.iterdir()):
            if path.name not in supplied and path.name.startswith(('LICENSE', 'AUTHORS', 'PATENTS', 'FFMPEG-SOURCE')):
                text = '\n'.join(line.rstrip() for line in path.read_text().splitlines())
                sections.append(f'\n{path.name}\n\n```text\n{text.rstrip()}\n```\n')
(ROOT / 'rust/THIRD_PARTY_NOTICES.md').write_text(''.join(sections))
print('Updated locked Rust dependency notices.')
