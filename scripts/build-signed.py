#!/usr/bin/env python3
"""Wrap a CLI in a provisioned app, optionally for embedding in a sandboxed parent.

No certificate is created, imported or exported. The operator supplies existing assets.
See docs/apple-signing.md for native acceptance checks.
"""
import argparse
import datetime
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
TEAM = '492532F47M'
DEFAULT_BUNDLE_ID = 'chain.cli'
# A standalone code signature, independent of the CLI's provisioned App ID.
TUI_IDENTIFIER = 'chain.tui'
TUI_EXECUTABLE = 'chain-tui'
DOCUMENT_CONTAINER = 'iCloud.chain'
# iCloud tracks container metadata by Apple build number, even when a
# prerelease keeps the same npm version. Increment for each shipping build.
BUNDLE_BUILD = '17'
DEFAULT_NAMESPACE = 'chain.v1'
ACCESS_GROUP = TEAM + '.chain.key'
# Synthetic acceptance probes need an independent app identity for denial tests.
PROBE_IDENTIFIERS = {'proof': 'chain.proof', 'isolation': 'chain.isolation'}


def configuration(profile, bundle_id, access_group, namespace, sandbox_inherit, now=None, version=None):
    """Validate against the helper's profile, not an assumed Team ID prefix."""
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    version = version or json.loads((Path(__file__).resolve().parents[1] / 'package.json').read_text())['version']
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?', version):
        raise ValueError('A semantic package version is required.')
    core_version = version.split('-')[0]
    allowed = profile.get('Entitlements', {})
    team = allowed.get('com.apple.developer.team-identifier')
    if not team or profile.get('ExpirationDate', datetime.datetime.min) <= now:
        raise ValueError('A nonexpired macOS profile with a team identifier is required.')
    prefixes = profile.get('ApplicationIdentifierPrefix', [])
    if not prefixes or not isinstance(prefixes[0], str):
        raise ValueError('Profile must include ApplicationIdentifierPrefix.')
    prefix = prefixes[0].rstrip('.')
    application_id = f'{prefix}.{bundle_id}'
    group = ACCESS_GROUP + '.isolation' if bundle_id == PROBE_IDENTIFIERS['isolation'] else ACCESS_GROUP
    if (team != TEAM or prefix != TEAM or namespace != DEFAULT_NAMESPACE or access_group != group
            or bundle_id not in (DEFAULT_BUNDLE_ID, *PROBE_IDENTIFIERS.values())):
        raise ValueError('Profile and bundle must match the Polyphonic signing configuration.')
    if not fnmatch.fnmatchcase(application_id, allowed.get('com.apple.application-identifier', '')):
        raise ValueError('Profile does not authorize this helper bundle identifier.')
    if not any(fnmatch.fnmatchcase(group, item) for item in allowed.get('keychain-access-groups', [])):
        raise ValueError('Profile does not authorize the requested Keychain access group.')
    entitlements = {'com.apple.application-identifier': application_id,
                    'com.apple.developer.team-identifier': team, 'keychain-access-groups': [group]}
    if sandbox_inherit:
        # Exactly these two App Sandbox entitlements; restricted Keychain capabilities remain separately provisioned.
        entitlements.update({'com.apple.security.app-sandbox': True, 'com.apple.security.inherit': True})
    info = {'CFBundleIdentifier': bundle_id, 'CFBundleExecutable': 'chain', 'CFBundleName': 'Chain',
            'CFBundleDisplayName': 'Chain',
            'CFBundlePackageType': 'APPL', 'CFBundleVersion': BUNDLE_BUILD, 'CFBundleShortVersionString': core_version,
            'ChainVersion': version,
            'LSMinimumSystemVersion': '15.0', 'LSUIElement': True,
            'ChainKeychainNamespace': namespace, 'ChainKeychainAccessGroup': group}
    if not sandbox_inherit and not bundle_id.endswith(('.proof', '.isolation')):
        audit_group = 'group.chain.hub'
        if audit_group not in allowed.get('com.apple.security.application-groups', []):
            raise ValueError('The CLI profile must authorize group.chain.hub.')
        entitlements['com.apple.security.application-groups'] = [audit_group]
        info['ChainAuditAppGroup'] = audit_group
    container = DOCUMENT_CONTAINER
    icloud = 'com.apple.developer.icloud-container-identifiers'
    ubiquity = 'com.apple.developer.ubiquity-container-identifiers'
    services = 'com.apple.developer.icloud-services'
    allowed_services = allowed.get(services, [])
    if isinstance(allowed_services, str):
        allowed_services = [allowed_services]
    if (bundle_id == DEFAULT_BUNDLE_ID and not sandbox_inherit and container in allowed.get(icloud, []) and
            container in allowed.get(ubiquity, []) and
            ('CloudDocuments' in allowed_services or '*' in allowed_services)):
        entitlements.update({icloud: [container], ubiquity: [container], services: ['CloudDocuments']})
        info['CFBundleIconFile'] = 'Chain.icns'
        info['NSUbiquitousContainers'] = {container: {
            'NSUbiquitousContainerName': 'Chain',
            'NSUbiquitousContainerIsDocumentScopePublic': True,
            'NSUbiquitousContainerSupportedFolderLevels': 'Any'}}
    return info, entitlements


PROFILE_DIRECTORIES = [Path.home() / 'Library/Developer/Xcode/UserData/Provisioning Profiles',
                       Path.home() / 'Library/MobileDevice/Provisioning Profiles']


def describe(path, profile):
    allowed = profile.get('Entitlements', {})
    expires = profile.get('ExpirationDate')
    return (f'{path.name}: {profile.get("Name")} ({allowed.get("com.apple.application-identifier") or allowed.get("application-identifier")}, '
            f'{"/".join(profile.get("Platform", []))}, expires {expires.date() if isinstance(expires, datetime.datetime) else "?"})')


def select_profile(profiles, bundle_id, access_group, team, device=None, now=None):
    """The one installed profile that can sign this helper; stop listing what was found otherwise."""
    matches = [(path, profile) for path, profile in profiles
               if not check_profile(profile, bundle_id, access_group, team, device, now)[1]]
    # An exact App ID profile can authorize the CLI's document container;
    # the team's wildcard development profile cannot.
    exact = [(path, profile) for path, profile in matches
             if profile['Entitlements'].get('com.apple.application-identifier')
             == f"{profile['ApplicationIdentifierPrefix'][0].rstrip('.')}.{bundle_id}"]
    if exact:
        matches = exact
    if len(matches) == 1:
        return matches[0]
    found = '; '.join(describe(path, profile) for path, profile in profiles) or 'no profiles'
    if not matches:
        raise ValueError(f'No installed provisioning profile signs {bundle_id} with access group {access_group or "(default)"} '
                         f'for team {team} on this Mac. Found: {found}. Create one in Xcode or set CHAIN_SIGNING_PROFILE.')
    raise ValueError(f'Several provisioning profiles match: {"; ".join(describe(p, pr) for p, pr in matches)}. '
                     'Set CHAIN_SIGNING_PROFILE to choose one.')


def select_identity(profile, installed):
    """The installed code-signing identity whose certificate is inside the profile (by SHA-1)."""
    allowed = {hashlib.sha1(certificate).hexdigest().upper() for certificate in profile.get('DeveloperCertificates', [])}
    matches = [(digest, name) for digest, name in installed if digest.upper() in allowed]
    if len(matches) == 1:
        return matches[0]
    listed = '; '.join(name for _, name in installed) or 'none'
    if not matches:
        raise ValueError(f'No installed signing identity has a certificate in this profile. Installed: {listed}. '
                         'Install the certificate (Xcode > Settings > Accounts) or set CHAIN_SIGNING_IDENTITY.')
    raise ValueError(f'Several installed identities match this profile: {"; ".join(name for _, name in matches)}. '
                     'Set CHAIN_SIGNING_IDENTITY to choose one.')


def installed_profiles():
    found = []
    for directory in PROFILE_DIRECTORIES:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob('*.provisionprofile')):
            try:
                found.append((path, plistlib.loads(decode_profile(path))))
            except (subprocess.CalledProcessError, ValueError):
                continue
    return found


def installed_identities():
    try:
        output = subprocess.run(['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning'],
                                check=True, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    return re.findall(r'^\s*\d+\) ([0-9A-F]{40}) "([^"]+)"', output, re.MULTILINE)


def decode_profile(path):
    return subprocess.run(['/usr/bin/security', 'cms', '-D', '-i', str(path)], check=True, capture_output=True).stdout


def check_profile(profile, bundle_id, access_group, team=None, device=None, now=None):
    """What the provisioning profile allows, and every reason it cannot sign this helper. Never signs."""
    now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    allowed = profile.get('Entitlements', {})
    prefixes = profile.get('ApplicationIdentifierPrefix') or ['']
    prefix = str(prefixes[0]).rstrip('.')
    application_id = f'{prefix}.{bundle_id}'
    group = access_group
    expires = profile.get('ExpirationDate')
    platforms = profile.get('Platform', [])
    devices = profile.get('ProvisionedDevices')
    report = {
        'name': profile.get('Name'), 'team': allowed.get('com.apple.developer.team-identifier'),
        'expires': expires.isoformat() if isinstance(expires, datetime.datetime) else None,
        'platform': platforms, 'applicationIdentifier': allowed.get('com.apple.application-identifier'),
        'keychainAccessGroups': allowed.get('keychain-access-groups', []),
        'allowsBundleID': fnmatch.fnmatchcase(application_id, allowed.get('com.apple.application-identifier', '')),
        'allowsAccessGroup': any(fnmatch.fnmatchcase(group, item) for item in allowed.get('keychain-access-groups', [])),
        'thisMacIncluded': None if profile.get('ProvisionsAllDevices') or devices is None or device is None else device in devices,
    }
    problems = []
    if not isinstance(expires, datetime.datetime) or expires <= now:
        problems.append('the provisioning profile has expired')
    if 'OSX' not in platforms:
        problems.append(f'the provisioning profile is for {", ".join(platforms)}, not macOS')
    if team and report['team'] != team:
        problems.append(f'the provisioning profile is for team {report["team"]}, not {team}')
    if not report['allowsBundleID']:
        problems.append(f'the provisioning profile does not allow bundle ID {bundle_id} (it allows {report["applicationIdentifier"]})')
    if not report['allowsAccessGroup']:
        problems.append(f'the provisioning profile does not allow access group {group}')
    if report['thisMacIncluded'] is False:
        problems.append('this Mac is not among the provisioning profile\'s devices')
    report['accessGroup'] = group
    return report, problems


def this_mac():
    """The provisioning UDID of this Mac, if macOS reports one (read-only)."""
    try:
        data = json.loads(subprocess.run(['/usr/sbin/system_profiler', 'SPHardwareDataType', '-json'],
                                         check=True, capture_output=True, text=True).stdout)
        return data['SPHardwareDataType'][0].get('provisioning_UDID')
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, IndexError):
        return None


def identity_installed(identity):
    try:
        found = subprocess.run(['/usr/bin/security', 'find-identity', '-v', '-p', 'codesigning'],
                               check=True, capture_output=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return f'"{identity}"' in found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true', help='Print what would be used and every validation result; sign nothing')
    parser.add_argument('--identity', default=os.environ.get('CHAIN_SIGNING_IDENTITY'))
    parser.add_argument('--profile', type=Path, default=os.environ.get('CHAIN_SIGNING_PROFILE'))
    parser.add_argument('--binary', default=Path('dist/chain'), type=Path)
    parser.add_argument('--tui', '--terminal', dest='terminal', type=Path, help='Rust chain-tui executable to sign and embed alongside the owner')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--test-probe', choices=PROBE_IDENTIFIERS, help='Sign a synthetic acceptance probe instead of the CLI')
    parser.add_argument('--sandbox-inherit', action='store_true', help='Build a child helper for a sandboxed containing app')
    args = parser.parse_args()
    if any(os.environ.get(key) for key in ('CHAIN_SIGNING', 'CHAIN_SIGNING_TEAM', 'CHAIN_SIGNING_BUNDLE_ID',
                                           'CHAIN_SIGNING_ACCESS_GROUP', 'CHAIN_SIGNING_NAMESPACE')):
        parser.error('Remove legacy signing overrides before building the Polyphonic CLI.')
    if args.terminal and args.sandbox_inherit:
        parser.error('A sandbox-inheriting child helper cannot include the desktop terminal.')
    args.bundle_id = PROBE_IDENTIFIERS.get(args.test_probe, DEFAULT_BUNDLE_ID)
    args.access_group = ACCESS_GROUP + '.isolation' if args.test_probe == 'isolation' else ACCESS_GROUP
    args.namespace = DEFAULT_NAMESPACE
    if args.test_probe and (not args.output or args.binary.name == 'chain' or args.sandbox_inherit or args.terminal):
        parser.error('A test probe needs its own --binary and --output, without a terminal or sandbox inheritance.')
    mac = this_mac()
    identity_name = None
    sources = {'profile': 'set' if args.profile else 'found', 'identity': 'set' if args.identity else 'found'}
    try:
        if args.profile:
            args.profile = args.profile.expanduser()
            if not args.profile.is_file():
                parser.error(f'Provisioning profile not found: {args.profile}')
            profile = plistlib.loads(decode_profile(args.profile))
        else:
            args.profile, profile = select_profile(installed_profiles(), args.bundle_id, args.access_group, TEAM, mac)
        if args.identity == '-':
            parser.error('Ad-hoc signing cannot authorize iCloud Keychain access.')
        identities = installed_identities()
        if args.identity:
            identities = [(digest, name) for digest, name in identities
                          if digest == args.identity.upper() or name == args.identity]
        args.identity, identity_name = select_identity(profile, identities)
    except ValueError as error:
        parser.error(str(error))
    args.output = args.output or Path('dist/Chain.app')
    if not args.dry_run and args.output.exists():
        parser.error('Output already exists; choose a new --output to preserve the previous signed build.')
    report, problems = check_profile(profile, args.bundle_id, args.access_group, TEAM, mac)
    if not problems:
        try:
            info, entitlements = configuration(profile, args.bundle_id, args.access_group, args.namespace, args.sandbox_inherit)
        except ValueError as error:
            problems.append(str(error))
    if not args.binary.is_file():
        problems.append(f'the binary to sign does not exist at {args.binary} (run make build first)')
    terminal = args.terminal
    if terminal is None and args.binary.name == 'chain' and not args.sandbox_inherit:
        terminal = args.binary.with_name(TUI_EXECUTABLE)
    if terminal is not None and not terminal.is_file():
        problems.append(f'Rust terminal is missing at {terminal} (run make build first)')
    if args.dry_run:
        print(json.dumps({
            'identity': identity_name or args.identity, 'identityHash': args.identity if identity_name else None,
            'identityFrom': sources.get('identity', 'set'), 'identityInstalled': identity_installed(identity_name or args.identity),
            'provisioningProfile': str(args.profile), 'profileFrom': sources.get('profile', 'set'),
            'team': TEAM, 'bundleID': args.bundle_id, 'accessGroup': report.pop('accessGroup'),
            'namespace': args.namespace, 'binary': {'path': str(args.binary), 'exists': args.binary.is_file()},
            'terminal': str(terminal) if terminal else None,
            'tuiIdentifier': TUI_IDENTIFIER if terminal else None,
            'output': {'path': str(args.output), 'exists': args.output.exists()},
            'profile': report, 'problems': problems, 'wouldSign': not problems,
        }, indent=2))
        print('Dry run: nothing was signed.')
        raise SystemExit(1 if problems else 0)
    if problems:
        parser.error(f'Cannot sign with {args.profile}: ' + '; '.join(problems) + '.')
    os.umask(0o077)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='chain-sign-', dir=args.output.parent) as temporary:
        bundle = Path(temporary) / 'Chain.app'
        contents = bundle / 'Contents'
        executable = contents / 'MacOS' / 'chain'
        executable.parent.mkdir(parents=True)
        shutil.copyfile(args.binary, executable)
        executable.chmod(0o755)
        if terminal is not None:
            companion = executable.with_name(TUI_EXECUTABLE)
            shutil.copyfile(terminal, companion)
            companion.chmod(0o755)
            subprocess.run(['/usr/bin/codesign', '--force', '--sign', args.identity, '--identifier', TUI_IDENTIFIER,
                            '--options', 'runtime', '--timestamp', str(companion)], check=True)
        shutil.copyfile(args.profile, contents / 'embedded.provisionprofile')
        if 'CFBundleIconFile' in info:
            resources = contents / 'Resources'
            resources.mkdir()
            artwork = ROOT / 'packaging/brand/AppIcon.icon'
            subprocess.run(['xcrun', 'actool', '--compile', temporary, '--platform', 'macosx',
                            '--target-device', 'mac', '--minimum-deployment-target', info['LSMinimumSystemVersion'],
                            '--app-icon', 'AppIcon', '--output-partial-info-plist', str(Path(temporary) / 'icons.plist'),
                            str(artwork)], check=True, stdout=subprocess.DEVNULL)
            shutil.copyfile(Path(temporary) / 'AppIcon.icns', resources / info['CFBundleIconFile'])
        (contents / 'Info.plist').write_bytes(plistlib.dumps(info))
        (contents / 'PkgInfo').write_bytes(b'APPL????')
        entitlements_file = Path(temporary) / 'entitlements.plist'
        entitlements_file.write_bytes(plistlib.dumps(entitlements))
        subprocess.run(['/usr/bin/codesign', '--force', '--sign', args.identity, '--options', 'runtime', '--timestamp',
                        '--entitlements', str(entitlements_file), str(bundle)], check=True)
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '--verbose=2', str(bundle)], check=True)
        bundle.rename(args.output)
    print(f'Signed helper: {args.output}')
    print('CLI host bundle: signing does not notarize it or create the graphical Chain app. See docs/apple-signing.md.')
    print('Sign the containing app after embedding. Signature verification does not prove sandbox access or iCloud replication.')


if __name__ == '__main__':
    main()
