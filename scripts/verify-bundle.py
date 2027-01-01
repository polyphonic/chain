#!/usr/bin/env python3
"""Verify the shipped CLI's profile and entitlements; never sign or submit it."""
import argparse
import importlib.util
from pathlib import Path
import plistlib
import re
import subprocess


def run(args):
    return subprocess.run(args, check=True, capture_output=True, timeout=30).stdout


def verify_runtime(executable):
    if run(['/usr/bin/lipo', '-archs', str(executable)]).split() != [b'arm64']:
        raise ValueError(f'{executable.name} must contain only arm64 code.')
    # The npm bundle ships no dynamic libraries or private Swift runtime.
    listing = run(['/usr/bin/otool', '-L', str(executable)]).decode()
    libraries = [line.strip() for line in listing.splitlines() if line.startswith('\t')]
    if not libraries or any(not path.startswith(('/usr/lib/', '/System/Library/')) for path in libraries):
        raise ValueError(f'{executable.name} must link directly to macOS system libraries.')
    # Check the finished binaries even when the verifier is on a different Mac.
    data = executable.read_bytes()
    if re.search(rb'/Users/[^/\0\r\n]+/', data):
        raise ValueError(f'{executable.name} contains a local account path. Rebuild before release.')
    # otool cannot identify code linked from a static archive. Catch accidental
    # use of the upstream video build or the Mac app's USB feature here too.
    if any(marker in data for marker in (b'libusb_', b'challenge_response', b'nusb::', b'/nusb-', b'FFmpeg',
                                         b'avcodec_', b'avformat_', b'av_frame_')):
        raise ValueError(f'{executable.name} contains a USB or video library. Rebuild before release.')


def verify(bundle, *, storage_probe=False, release=False):
    info = plistlib.loads((bundle / 'Contents/Info.plist').read_bytes())
    profile = plistlib.loads(run(['/usr/bin/security', 'cms', '-D', '-i', str(bundle / 'Contents/embedded.provisionprofile')]))
    if 'OSX' not in profile.get('Platform', []):
        raise ValueError('A macOS distribution profile is required.')
    spec = importlib.util.spec_from_file_location('chain_signing', Path(__file__).with_name('build-signed.py'))
    signing = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(signing)
    identifier = info['CFBundleIdentifier']
    required_identifier = signing.PROBE_IDENTIFIERS['proof'] if storage_probe and not release else signing.DEFAULT_BUNDLE_ID
    if identifier != required_identifier or (storage_probe and release):
        raise ValueError('The bundle identifier does not match the requested CLI or test probe.')
    expected_info, expected = signing.configuration(profile, identifier, info['ChainKeychainAccessGroup'],
                                         info['ChainKeychainNamespace'], False, version=info['ChainVersion'])
    for key in ('CFBundleName', 'CFBundleDisplayName', 'NSUbiquitousContainers', 'CFBundleIconFile', 'ChainAuditAppGroup'):
        if info.get(key) != expected_info.get(key):
            raise ValueError('Container declaration differs from the signed account configuration.')
    if 'CFBundleIconFile' in expected_info and not (bundle / 'Contents/Resources' / expected_info['CFBundleIconFile']).is_file():
        raise ValueError('Missing Chain document-container app icon.')
    team = expected['com.apple.developer.team-identifier']
    if release and signing.DOCUMENT_CONTAINER not in expected_info.get('NSUbiquitousContainers', {}):
        raise ValueError('Public releases require the shared Chain document container.')
    if release and info.get('CFBundleVersion') != expected_info['CFBundleVersion']:
        raise ValueError('Rebuild the CLI with the current Apple build number before release.')
    def requirement(bundle_id):
        return f'=anchor apple generic and identifier "{bundle_id}" and certificate leaf[subject.OU] = "{team}"'
    run(['/usr/bin/codesign', '--verify', '--strict', '-R', requirement(identifier), str(bundle)])
    terminal = bundle / 'Contents/MacOS' / signing.TUI_EXECUTABLE
    if storage_probe:
        if terminal.exists():
            raise ValueError('Expected a standalone storage proof bundle.')
    else:
        run(['/usr/bin/codesign', '--verify', '--strict', '--all-architectures', '-R', requirement(signing.TUI_IDENTIFIER), str(terminal)])
        if release:
            verify_runtime(bundle / 'Contents/MacOS/chain')
            verify_runtime(terminal)
    actual = plistlib.loads(run(['/usr/bin/codesign', '--display', '--entitlements', ':-', str(bundle)]))
    # Standalone CLI only: reject debugging, sandbox inheritance, unexpected groups,
    # and all other entitlements rather than silently widening the release contract.
    if actual != expected:
        raise ValueError('Signed entitlements differ from the standalone CLI profile contract.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bundle', type=Path)
    parser.add_argument('--storage-probe', action='store_true', help='Verify a standalone .proof storage acceptance bundle')
    parser.add_argument('--release', action='store_true', help='Require the production Polyphonic CLI identity')
    args = parser.parse_args()
    verify(args.bundle.resolve(), storage_probe=args.storage_probe, release=args.release)
