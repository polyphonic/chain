import datetime
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('chain_signing', Path(__file__).resolve().parents[1] / 'scripts/build-signed.py')
SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/build-signed.py'
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class RuntimeTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('verify_bundle', SCRIPT.with_name('verify-bundle.py'))
        self.verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.verifier)

    def test_release_requires_only_apple_silicon(self):
        for archs in (b'x86_64', b'arm64 x86_64', b''):
            with self.subTest(archs=archs), patch.object(self.verifier, 'run', return_value=archs):
                with self.assertRaisesRegex(ValueError, 'arm64'):
                    self.verifier.verify_runtime(Path('chain-tui'))

    def test_release_requires_system_libraries(self):
        for name in ('chain', 'chain-tui'):
            listing = f'{name}:\n\t/usr/lib/swift/libswiftCore.dylib (compatibility version 1.0.0)\n'.encode()
            with patch.object(self.verifier, 'run', side_effect=[b'arm64\n', listing]), \
                    patch.object(Path, 'read_bytes', return_value=b'/chain-build/cargo/registry/'):
                self.verifier.verify_runtime(Path(name))
            with patch.object(self.verifier, 'run', side_effect=[b'arm64\n', listing.replace(b'/usr/lib/swift/', b'@rpath/')]):
                with self.assertRaisesRegex(ValueError, 'system libraries'):
                    self.verifier.verify_runtime(Path(name))

    def test_release_rejects_paths_from_another_build_account(self):
        listing = b'chain:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n'
        for name in ('chain', 'chain-tui'):
            payload = b'/Users/runner/_work/opentui/opentui/\0/Users/Synthetic Builder/.cargo/registry/'
            with patch.object(self.verifier, 'run', side_effect=[b'arm64\n', listing]), \
                    patch.object(Path, 'read_bytes', return_value=payload):
                with self.assertRaisesRegex(ValueError, 'local account path') as error:
                    self.verifier.verify_runtime(Path(name))
                self.assertNotIn('Synthetic Builder', str(error.exception))

    def test_release_rejects_static_video_and_usb_components(self):
        listing = b'chain:\n\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n'
        for name in ('chain', 'chain-tui'):
            for marker in (b'_libusb_open', b'nusb::', b'/nusb-0.2.9/', b'_avcodec_open2', b'_avformat_open_input', b'FFmpeg'):
                with self.subTest(name=name, marker=marker), \
                        patch.object(self.verifier, 'run', side_effect=[b'arm64\n', listing]), \
                        patch.object(Path, 'read_bytes', return_value=marker):
                    with self.assertRaisesRegex(ValueError, 'USB or video'):
                        self.verifier.verify_runtime(Path(name))


class SigningTests(unittest.TestCase):
    def test_terminal_signature_is_independent_of_the_provisioned_host(self):
        self.assertEqual(module.TUI_EXECUTABLE, 'chain-tui')
        self.assertEqual(module.TUI_IDENTIFIER, 'chain.tui')
        profile = self.profile()
        profile['Entitlements']['com.apple.application-identifier'] = module.TEAM + '.' + module.TUI_IDENTIFIER
        with self.assertRaisesRegex(ValueError, 'Polyphonic'):
            module.configuration(profile, module.TUI_IDENTIFIER, module.ACCESS_GROUP, module.DEFAULT_NAMESPACE, False)

    def profile(self):
        return {'ApplicationIdentifierPrefix': ['492532F47M'], 'ExpirationDate': datetime.datetime(2099, 1, 1),
                'Entitlements': {'com.apple.developer.team-identifier': '492532F47M',
                                 'com.apple.application-identifier': '492532F47M.chain.cli',
                                 'com.apple.security.application-groups': ['group.chain.hub'],
                                 'keychain-access-groups': ['492532F47M.chain.key']}}

    def test_helper_uses_profile_prefix_and_shared_group(self):
        info, entitlements = module.configuration(self.profile(), 'chain.cli', '492532F47M.chain.key', 'chain.v1', True, version='1.2.3-beta.4')
        self.assertEqual(entitlements['com.apple.application-identifier'], '492532F47M.chain.cli')
        self.assertEqual(entitlements['com.apple.developer.team-identifier'], '492532F47M')
        self.assertEqual(entitlements['keychain-access-groups'], ['492532F47M.chain.key'])
        self.assertEqual(info['ChainKeychainAccessGroup'], '492532F47M.chain.key')
        self.assertEqual(info['ChainVersion'], '1.2.3-beta.4')
        self.assertEqual(info['CFBundleShortVersionString'], '1.2.3')
        self.assertEqual({k for k in entitlements if k.startswith('com.apple.security.')}, {'com.apple.security.app-sandbox', 'com.apple.security.inherit'})

    def test_standalone_host_requires_registered_app_group(self):
        profile = self.profile()
        profile['Entitlements']['com.apple.security.application-groups'] = [module.TEAM + '.*']
        with self.assertRaisesRegex(ValueError, 'group.chain.hub'):
            module.configuration(profile, 'chain.cli', module.ACCESS_GROUP, module.DEFAULT_NAMESPACE, False)

    def test_receipt_group_is_limited_to_standalone_hosts(self):
        team = module.TEAM
        for suffix, inherit in [('.cli', False), ('.proof', False), ('.isolation', False), ('.cli', True)]:
            profile = self.profile()
            bundle = 'chain' + suffix
            access_group = module.ACCESS_GROUP + '.isolation' if suffix == '.isolation' else module.ACCESS_GROUP
            profile['Entitlements'].update({'com.apple.application-identifier': team + '.' + bundle,
                                            'keychain-access-groups': [access_group]})
            info, signed = module.configuration(profile, bundle, access_group, module.DEFAULT_NAMESPACE, inherit)
            group = 'group.chain.hub'
            if suffix in ('.proof', '.isolation') or inherit:
                self.assertNotIn('ChainAuditAppGroup', info)
                self.assertNotIn('com.apple.security.application-groups', signed)
            else:
                self.assertEqual(info['ChainAuditAppGroup'], group)
                self.assertEqual(signed['com.apple.security.application-groups'], [group])


    def test_document_folder_requires_the_specific_account_container(self):
        profile = self.profile()
        bundle = 'chain.cli'
        container = 'iCloud.chain'
        cloud = {'com.apple.developer.icloud-container-identifiers': [container],
                 'com.apple.developer.ubiquity-container-identifiers': [container],
                 'com.apple.developer.icloud-services': ['CloudDocuments']}
        profile['Entitlements'].update(cloud)
        def configuration():
            return module.configuration(profile, bundle, '492532F47M.chain.key', 'chain.v1', False)
        info, authorized = configuration()
        self.assertEqual(info['NSUbiquitousContainers'][container]['NSUbiquitousContainerName'], 'Chain')
        # Finder can use the name of whichever client registered the container last.
        self.assertEqual(info['CFBundleName'], 'Chain')
        self.assertEqual(info['CFBundleDisplayName'], 'Chain')
        # The original host published its old bundle name at build 0.1.0.
        self.assertGreater(tuple(map(int, info['CFBundleVersion'].split('.'))), (0, 1, 0))
        self.assertTrue(info['NSUbiquitousContainers'][container]['NSUbiquitousContainerIsDocumentScopePublic'])
        self.assertEqual(authorized['com.apple.developer.icloud-services'], ['CloudDocuments'])
        profile['Entitlements']['com.apple.developer.icloud-services'] = '*'
        _, authorized = configuration()
        self.assertEqual(authorized['com.apple.developer.icloud-services'], ['CloudDocuments'])
        profile['Entitlements']['com.apple.developer.ubiquity-container-identifiers'] = ['iCloud.other.account']
        info, authorized = configuration()
        self.assertNotIn('NSUbiquitousContainers', info)
        self.assertNotIn('com.apple.developer.icloud-services', authorized)
        for key in ('com.apple.developer.icloud-container-identifiers', 'com.apple.developer.ubiquity-container-identifiers'):
            profile['Entitlements'][key] = ['iCloud.chain.gui']
        info, authorized = configuration()
        self.assertNotIn('NSUbiquitousContainers', info)
        self.assertNotIn('com.apple.developer.icloud-services', authorized)

    def test_wrong_group_bundle_prefix_and_expired_profiles_fail(self):
        for bundle, group in [('other.bundle', '492532F47M.chain.key'),
                              ('chain.cli', 'OTHER.chain.key'),
                              ('chain.cli', '492532F47M.*'),
                              ('chain.cli', '$(AppIdentifierPrefix)chain.key')]:
            with self.assertRaises(ValueError):
                module.configuration(self.profile(), bundle, group, 'chain.v1', True)
        profile = self.profile(); profile['ExpirationDate'] = datetime.datetime(2000, 1, 1)
        with self.assertRaises(ValueError):
            module.configuration(profile, 'chain.cli', '492532F47M.chain.key', 'chain.v1', True)

    def test_foreign_team_is_rejected_even_with_a_wildcard_profile(self):
        profile = self.profile()
        profile['Entitlements'].update({'com.apple.developer.team-identifier': 'OTHERTEAM1',
                                        'com.apple.application-identifier': '*', 'keychain-access-groups': ['*']})
        with self.assertRaisesRegex(ValueError, 'Polyphonic'):
            module.configuration(profile, module.DEFAULT_BUNDLE_ID, module.ACCESS_GROUP, module.DEFAULT_NAMESPACE, False)

class ProfileDiscoveryTests(unittest.TestCase):
    def provisioning(self, application='SYNTHTEAM1.io.example.chain', certificates=(b'synthetic-cert-a',), **changes):
        profile = {'Name': 'Synthetic Development', 'Platform': ['OSX'], 'ApplicationIdentifierPrefix': ['SYNTHTEAM1'],
                   'ExpirationDate': datetime.datetime(2099, 1, 1), 'ProvisionedDevices': ['SYNTHETIC-MAC'],
                   'DeveloperCertificates': list(certificates),
                   'Entitlements': {'com.apple.developer.team-identifier': 'SYNTHTEAM1',
                                    'com.apple.application-identifier': application,
                                    'keychain-access-groups': ['SYNTHTEAM1.*']}}
        profile.update(changes)
        return profile

    def test_profile_discovery_needs_exactly_one_match(self):
        group = 'SYNTHTEAM1.io.example.chain.shared'
        good = (Path('/synthetic/good.provisionprofile'), self.provisioning())
        other = (Path('/synthetic/other.provisionprofile'), self.provisioning(application='SYNTHTEAM1.io.example.other'))
        ios = (Path('/synthetic/ios.provisionprofile'), self.provisioning(Platform=['iOS']))
        expired = (Path('/synthetic/old.provisionprofile'), self.provisioning(ExpirationDate=datetime.datetime(2000, 1, 1)))
        self.assertEqual(module.select_profile([other, good, ios, expired], 'io.example.chain', group, 'SYNTHTEAM1', 'SYNTHETIC-MAC'), good)
        wildcard = (Path('/synthetic/wildcard.provisionprofile'), self.provisioning(application='SYNTHTEAM1.*'))
        self.assertEqual(module.select_profile([wildcard, good], 'io.example.chain', group, 'SYNTHTEAM1', 'SYNTHETIC-MAC'), good)
        with self.assertRaises(ValueError) as none:
            module.select_profile([other, ios, expired], 'io.example.chain', group, 'SYNTHTEAM1', 'SYNTHETIC-MAC')
        self.assertIn('No installed provisioning profile signs io.example.chain', str(none.exception))
        self.assertIn('other.provisionprofile', str(none.exception))
        with self.assertRaises(ValueError) as none_at_all:
            module.select_profile([], 'io.example.chain', group, 'SYNTHTEAM1', 'SYNTHETIC-MAC')
        self.assertIn('Found: no profiles', str(none_at_all.exception))
        twin = (Path('/synthetic/twin.provisionprofile'), self.provisioning())
        with self.assertRaises(ValueError) as several:
            module.select_profile([good, twin], 'io.example.chain', group, 'SYNTHTEAM1', 'SYNTHETIC-MAC')
        self.assertIn('Several provisioning profiles match', str(several.exception))
        self.assertIn('CHAIN_SIGNING_PROFILE', str(several.exception))
        # A profile for another Mac is not a match.
        with self.assertRaises(ValueError):
            module.select_profile([good], 'io.example.chain', group, 'SYNTHTEAM1', 'ANOTHER-MAC')

    def test_identity_discovery_matches_a_certificate_in_the_profile(self):
        import hashlib
        a, b = hashlib.sha1(b'synthetic-cert-a').hexdigest().upper(), hashlib.sha1(b'synthetic-cert-b').hexdigest().upper()
        installed = [(b, 'Apple Development: Synthetic Other (OTHER00001)'), (a, 'Apple Development: Synthetic Person (SYNTH12345)')]
        self.assertEqual(module.select_identity(self.provisioning(), installed), (a, 'Apple Development: Synthetic Person (SYNTH12345)'))
        with self.assertRaises(ValueError) as none:
            module.select_identity(self.provisioning(certificates=(b'synthetic-cert-c',)), installed)
        self.assertIn('Installed: Apple Development: Synthetic Other', str(none.exception))
        with self.assertRaises(ValueError) as several:
            module.select_identity(self.provisioning(certificates=(b'synthetic-cert-a', b'synthetic-cert-b')), installed)
        self.assertIn('CHAIN_SIGNING_IDENTITY', str(several.exception))

    def test_profile_checks_name_every_mismatch(self):
        group = 'SYNTHTEAM1.io.example.chain.shared'
        report, problems = module.check_profile(self.provisioning(), 'io.example.chain', group, 'SYNTHTEAM1', 'SYNTHETIC-MAC')
        self.assertEqual(problems, [])
        self.assertEqual((report['team'], report['allowsBundleID'], report['allowsAccessGroup'], report['thisMacIncluded']),
                         ('SYNTHTEAM1', True, True, True))
        cases = [
            (self.provisioning(ExpirationDate=datetime.datetime(2000, 1, 1)), 'io.example.chain', group, 'SYNTHTEAM1', 'expired'),
            (self.provisioning(), 'io.example.chain', group, 'OTHERTEAM1', 'team SYNTHTEAM1, not OTHERTEAM1'),
            (self.provisioning(), 'io.example.other', group, None, 'does not allow bundle ID io.example.other'),
            (self.provisioning(), 'io.example.chain', 'OTHERTEAM1.io.example.chain', None, 'does not allow access group'),
            (self.provisioning(Platform=['iOS']), 'io.example.chain', group, None, 'for iOS, not macOS'),
        ]
        for profile, bundle, access, team, message in cases:
            _, problems = module.check_profile(profile, bundle, access, team, 'SYNTHETIC-MAC')
            self.assertTrue(any(message in problem for problem in problems), (message, problems))
        report, _ = module.check_profile(self.provisioning(ProvisionsAllDevices=True), 'io.example.chain', group, None, 'ANOTHER-MAC')
        self.assertIsNone(report['thisMacIncluded'])

    def run_script(self, *arguments, **environment):
        env = {key: value for key, value in os.environ.items() if not key.startswith('CHAIN_SIGNING')}
        env.update(environment)
        return subprocess.run([sys.executable, str(SCRIPT), *arguments], capture_output=True, text=True, env=env)

    def test_the_script_refuses_before_any_signing_step(self):
        for flag in ('--bundle-id', '--access-group', '--namespace', '--signing'):
            result = self.run_script(flag, 'invalid', '--dry-run')
            self.assertEqual(result.returncode, 2)
            self.assertIn('unrecognized arguments', result.stderr)
        result = self.run_script('--dry-run', CHAIN_SIGNING_PROFILE='/synthetic/missing.provisionprofile')
        self.assertIn('Provisioning profile not found:', result.stderr)
        result = self.run_script('--dry-run', CHAIN_SIGNING_TEAM='OTHERTEAM1')
        self.assertIn('Remove legacy signing overrides', result.stderr)

class EverydayTargetTests(unittest.TestCase):
    """`make preview` and `make production` stay thin commands over the existing scripts (expansion only)."""
    def make(self, *arguments, check=True):
        return subprocess.run(['make', '-n', '--no-print-directory', '-C', str(SCRIPT.parents[1]), *arguments],
                              capture_output=True, text=True, check=check)

    def test_help_is_the_default_and_lists_the_two_commands_first(self):
        shown = subprocess.run(['make', '--no-print-directory', '-C', str(SCRIPT.parents[1])],
                               capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertIn('make preview', shown[1]); self.assertIn('make production ', shown[2])

    def test_preview_only_builds_and_opens_the_synthetic_demo(self):
        plan = self.make('preview').stdout
        self.assertIn('-p chain-tui', plan); self.assertIn('target/release/chain-tui --demo', plan)
        for unwanted in ('build-signed.py', 'CHAIN_ENGINE', '--live'):
            self.assertNotIn(unwanted, plan)

    def test_obsolete_account_selection_cannot_open_the_shared_vault(self):
        run = self.make('production', 'SIGNING=obsolete', check=False)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('Remove SIGNING', run.stderr)

    def test_production_signs_a_rust_engine_build_checks_it_and_opens_the_vault(self):
        steps = [line for line in self.make('production').stdout.splitlines() if line.strip()]
        order = ['node scripts/build-native.mjs',
                 'build-signed.py --output dist/polyphonic/Chain.next.app',
                 'engine self-test --require-rust', 'mv dist/polyphonic/Chain.next.app dist/polyphonic/Chain.app', 'Contents/MacOS/chain tui']
        positions = [next(i for i, line in enumerate(steps) if needle in line) for needle in order]
        self.assertEqual(positions, sorted(positions), steps)
        self.assertEqual(steps[-1], 'dist/polyphonic/Chain.app/Contents/MacOS/chain tui')
        self.assertIn('Rust engine self-test failed; the terminal app was not opened', '\n'.join(steps))

    def test_run_rust_remains_an_alias(self):
        self.assertIn('preview', self.make('run-rust').stdout)

if __name__ == '__main__':
    unittest.main()
