#!/usr/bin/env python3
"""Prepare a local Chain Codes archive. Only --notarize submits a copy to Apple."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
RULE = ('=anchor apple generic and identifier "io.polyphonic.chain.codes" and '
        'certificate leaf[subject.OU] = "492532F47M" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists')


def run(*args):
    subprocess.run(args, check=True, cwd=ROOT)


def verify(app, *, release=False):
    contents = app / 'Contents'
    helper = contents / 'Helpers/Chain.app'
    run('codesign', '--verify', '--deep', '--strict', '--all-architectures', '-R', RULE, app)
    run(sys.executable, 'scripts/verify-bundle.py', '--release', helper)
    info = plistlib.loads((contents / 'Info.plist').read_bytes())
    if info != plistlib.loads((ROOT / 'Codes/Info.plist').read_bytes()):
        raise ValueError('Build the app from the current Codes/Info.plist.')
    version, build = info['CFBundleShortVersionString'], info['CFBundleVersion']
    if not re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}', version) or not re.fullmatch(r'[1-9][0-9]*', build):
        raise ValueError('Expected a numeric x.y.z version and positive build number.')
    for path in ('LICENSE', 'NOTICE', 'THIRD_PARTY_NOTICES.txt', 'rust/THIRD_PARTY_NOTICES.md'):
        if (contents / 'Resources/Notices' / path).read_bytes() != (ROOT / path).read_bytes():
            raise ValueError(f'Unexpected notice: {path}')
    binary = contents / 'MacOS/ChainCodes'
    for exe in (binary, helper / 'Contents/MacOS/chain', helper / 'Contents/MacOS/chain-terminal'):
        for architecture in ('arm64', 'x86_64'):
            run('xcrun', 'lipo', exe, '-verify_arch', architecture)
        signature = subprocess.check_output(['codesign', '-dv', '--verbose=4', exe], stderr=subprocess.STDOUT)
        if b'Authority=Developer ID Application:' not in signature or b'(runtime)' not in signature or b'Timestamp=' not in signature:
            raise ValueError(f'Expected a timestamped Developer ID signature with hardened runtime for {exe.name}')
    run(binary, '--self-test')
    if release:
        run('xcrun', 'stapler', 'validate', app)
        result = subprocess.check_output(['spctl', '--assess', '--type', 'execute', '--verbose=2', app],
                                         stderr=subprocess.STDOUT)
        if b'source=Notarized Developer ID' not in result:
            raise ValueError('Gatekeeper did not confirm notarization.')
    return version, build


def archive(app, destination):
    run('/usr/bin/ditto', '-c', '-k', '--keepParent', app, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app', type=Path)
    parser.add_argument('output', type=Path, help='New directory for one candidate')
    parser.add_argument('--notarize', metavar='KEYCHAIN_PROFILE', help='Submit to Apple, staple and check Gatekeeper')
    parser.add_argument('--base-url', default='https://downloads.example.invalid/chain-codes')
    args = parser.parse_args()
    if args.notarize is not None and not args.notarize.strip():
        parser.error('Specify a saved notarytool profile or omit --notarize for a local rehearsal.')
    base = args.base_url.rstrip('/')
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~-]+)*', base):
        parser.error('Use an HTTPS download directory without credentials, query or fragment.')
    if args.notarize and '.invalid' in base:
        parser.error('Specify the approved --base-url for a notarized build.')
    app = args.app.resolve(strict=True)
    if app.name != 'Chain Codes.app':
        parser.error('Pass the signed Chain Codes.app bundle.')
    version, build = verify(app)
    output = args.output.resolve()
    if output.is_relative_to(app):
        parser.error('Keep release files outside the signed bundle.')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    stem = f'Chain-Codes-{version}-{build}'
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        work = Path(temporary)
        candidate = work / app.name
        run('/usr/bin/ditto', app, candidate)
        if args.notarize:
            submission = work / 'submission.zip'
            archive(candidate, submission)
            response = subprocess.check_output(['xcrun', 'notarytool', 'submit', submission,
                                                '--keychain-profile', args.notarize, '--wait', '--output-format', 'json'])
            receipt = json.loads(response)
            (output / 'notarization.json').write_bytes(response)
            if receipt.get('status') != 'Accepted':
                raise ValueError('Apple did not accept this build. Check notarization.json for the submission ID.')
            run('xcrun', 'stapler', 'staple', candidate)
        package = work / (stem + ('.zip' if args.notarize else '-local.zip'))
        archive(candidate, package)
        unpacked = work / 'check'
        run('/usr/bin/ditto', '-x', '-k', package, unpacked)
        verify(unpacked / app.name, release=bool(args.notarize))
        digest = hashlib.sha256(package.read_bytes()).hexdigest()
        cask = work / ('chain-codes.rb' if args.notarize else 'chain-codes.rb.draft')
        cask.write_text(f'''cask "chain-codes" do
  version "{version},{build}"
  sha256 "{digest}"

  url "{base}/Chain-Codes-#{{version.csv.first}}-#{{version.csv.second}}{"" if args.notarize else "-local"}.zip"
  name "Chain Codes"
  desc "Copy one-time codes from Chain and KeePass vaults in the menu bar"
  homepage "https://chainpasswords.com/"

  depends_on macos: :tahoe

  app "Chain Codes.app"

  uninstall quit: "io.polyphonic.chain.codes"
end
''')
        run('ruby', '-c', cask)
        (output / 'SHA256SUMS').write_text(f'{digest}  {package.name}\n')
        package.rename(output / package.name)
        cask.rename(output / cask.name)
    print('Local rehearsal only.' if not args.notarize else 'Notarized candidate ready for review.', 'Nothing published.')


if __name__ == '__main__':
    main()
