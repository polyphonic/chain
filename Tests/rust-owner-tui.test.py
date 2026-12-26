"""Rust UI -> native owner protocol, exclusively synthetic MemoryStore fixtures."""
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import tempfile
import time
import unittest

spec = importlib.util.spec_from_file_location('terminal_harness', Path(__file__).with_name('rust-tui.test.py'))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


def fixture_flags(*flags):
    def decorate(method):
        method.fixture_flags = flags
        return method
    return decorate

def launch(saved_vault=None, vault=None):
    def decorate(method):
        method.saved_vault, method.explicit_vault = saved_vault, vault
        return method
    return decorate

# Test-only build with the off-by-default `test-panic` feature (F12 panics).
PANIC_BINARY = harness.ROOT / '.build/rust-panic/release/chain-tui'

def panic_build(method):
    method.binary = PANIC_BINARY
    return method

SECOND_VAULT = '00000000-0000-0000-0000-0000000000a2'
UNSET_VAULT = '00000000-0000-0000-0000-0000000000a9'

def open_home(method):
    method.open_home = True
    return method

def fault_mode(mode):
    def decorate(method):
        method.fault_mode = mode
        return method
    return decorate

class RustOwnerTerminalTests(harness.TerminalHarness):
    marker = 'Apple Keychain vault'

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        environment = dict(os.environ, CARGO_TARGET_DIR=str(harness.ROOT / '.build/rust-panic'))
        environment['PATH'] = os.path.expanduser('~/.cargo/bin') + os.pathsep + environment.get('PATH', '')
        harness.subprocess.run(['cargo', 'build', '--locked', '--release', '--quiet', '--manifest-path',
                                str(harness.ROOT / 'rust/Cargo.toml'), '-p', 'chain-tui', '--features', 'test-panic'],
                               check=True, env=environment)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='chain-rust-owner-')
        self.addCleanup(self.directory.cleanup)
        self.pid_file = Path(self.directory.name) / 'helper.pid'
        helper = Path(self.directory.name) / 'owner-helper'
        flags = getattr(getattr(self, self._testMethodName), 'fixture_flags', ())
        fixture = Path(os.environ.get('CHAIN_OWNER_FIXTURE_BINARY', harness.ROOT / '.build/debug/ChainOwnerFixture')).resolve()
        mode = getattr(getattr(self, self._testMethodName), 'fault_mode', None)
        self.method_log = Path(self.directory.name) / 'methods.log'
        if mode:
            config = Path(self.directory.name) / 'config.json'
            config.write_text(json.dumps({'mode': mode, 'log': str(self.method_log)}))
            command = ['/usr/bin/python3', str(harness.ROOT / 'Tests/rust-owner-faults.py'), str(config)]
        else: command = [str(fixture), '--tui-fixture', *flags]
        self.clipboard_log = Path(self.directory.name) / 'clipboard-state'
        helper.write_text('#!/bin/sh\nexport CHAIN_TEST_CLIPBOARD=' + shlex.quote(str(self.clipboard_log)) + '\nif [ "$1" != "clipboard-lease" ]; then\nprintf \'%s\' "$$" > ' + shlex.quote(str(self.pid_file)) + '\nfi\nexec ' +
                          shlex.join(command) + ' "$@"\n')
        helper.chmod(0o700)
        self.arguments = ['--live', '--helper', str(helper)]
        method = getattr(self, self._testMethodName)
        if getattr(method, 'explicit_vault', None): self.arguments += ['--vault', method.explicit_vault]
        self.vault_file = Path(self.directory.name) / 'terminal-vault.json'
        if getattr(method, 'saved_vault', None):
            self.vault_file.write_text(json.dumps({'version': 1, 'vault': method.saved_vault}))
        # Saved terminal appearance goes to this synthetic home, never the user's.
        self.previous_home = os.environ.get('CHAIN_HOME')
        os.environ['CHAIN_HOME'] = self.directory.name
        if getattr(method, 'open_home', False):
            os.chmod(self.directory.name, 0o755)  # as earlier builds left it
        self.addCleanup(self.restore_home)
        super().setUp()

    def restore_home(self):
        if self.previous_home is None: os.environ.pop('CHAIN_HOME', None)
        else: os.environ['CHAIN_HOME'] = self.previous_home

    def unlock(self):
        self.assertNotIn('Synthetic Login', self.text())
        self.send(b'\r'); self.until('Synthetic Owner Vault')
        self.until('Synthetic Login')
        self.until('All items ·')

    def helper_started(self):
        deadline = time.monotonic() + 5
        while not self.pid_file.exists() or not self.pid_file.read_text():
            self.drain(0.05)
            if time.monotonic() >= deadline: self.fail('Fixture helper did not start')

    def helper_stopped(self):
        pid = int(self.pid_file.read_text())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try: os.kill(pid, 0)
            except ProcessLookupError: return
            self.drain(0.05)
        self.fail('Owner helper was not reaped after locking')

    def test_real_owner_unlock_reveal_refresh_lock_and_reconnect(self):
        self.assertFalse(self.pid_file.exists())
        self.unlock()
        self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'\x1b'); self.until('Fields hidden')
        self.send(b'R'); self.until('Vault titles refreshed')
        self.send(b'l'); self.until('Locked. Enter to unlock')
        self.assertNotIn('Synthetic Login', self.text()); self.helper_stopped()
        self.send(b'\r'); self.until('Synthetic Owner Vault'); self.send(b'\r')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_helper_death_while_revealed_locks_and_clears_the_screen(self):
        self.unlock(); self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally'); self.clipboard_state('copied')
        self.send(b'r'); self.until('synthetic-live-secret')
        self.helper_started(); os.kill(int(self.pid_file.read_text()), signal.SIGKILL)
        self.until('The owner helper stopped. Locked; Enter reconnects.'); self.assertNotIn('synthetic-live-secret', self.text())
        self.assertNotIn('Choose a current signed', self.text())
        self.assertNotIn('Synthetic Login', self.text()); self.clipboard_state('cleared')
        self.send(b'\r'); self.until('Synthetic Owner Vault'); self.send(b'\r'); self.send(b'l'); self.helper_stopped(); self.finish()

    @panic_build
    @fixture_flags('--access-fixture')
    def test_panic_restores_terminal_hides_values_and_clears_clipboard(self):
        self.assertNotIn(b'synthetic test-only panic', harness.BINARY.read_bytes(), 'release build has no trigger')
        self.assertIn(b'synthetic test-only panic', PANIC_BINARY.read_bytes())
        self.unlock(); self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally')
        self.clipboard_state('copied')
        self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'\x1b[24~')
        self.reap(5); self.drain()
        self.assertNotEqual(self.process.returncode, 0)
        self.assertEqual(harness.termios.tcgetattr(self.master), self.original, 'cooked mode and echo restored')
        tail = self.output.rsplit(b'synthetic-live-secret', 1)[1]
        for sequence in (b'\x1b[?1049l', b'\x1b[?25h', b'\x1b[?2004l', b'\x1b[?1000l'):
            self.assertIn(sequence, tail)
        self.assertNotIn(b'synthetic-live-secret', self.output.rsplit(b'\x1b[?1049l', 1)[1], 'nothing secret on the main screen')
        self.clipboard_state('cleared'); self.helper_stopped()

    @fixture_flags('--hostile-fixture')
    def test_hostile_synced_records_never_reach_the_terminal_raw(self):
        # Each injected sequence must be dropped before rendering; the TUI's own
        # escapes are different and are not matched by these exact payloads.
        injected = [b'\x1b]52;', b'\x1b]8;;https://example.invalid', b'\xc2\x9b', b'\xc2\x9d', b'\xe2\x80\xae',
                    b'\x1b[1;1H\x1b[2Kforged', b'\x1b[8mhidden', b'\x1b[5m', b'\x1b[31mred', b'\x07']
        self.unlock(); self.send(b'/Hostile'); self.until('Hostile')
        self.send(b'\r'); self.send(b'\x1b'); self.send(b'7'); self.until('Hostile')
        self.send(b'r'); self.until('hidden')
        self.send(b'\x1b'); self.send(b'2'); self.until('Hostile Login')
        self.send(b'j'); self.send(b'k'); self.drain(0.5); self.until('forged')
        self.send(b'r'); self.until('synthetic-hostile-pass'); self.send(b'\x1b')
        self.send(b'#'); self.drain(0.5); self.send(b'\x1b')
        # OpenTUI terminates its own color queries and fixed title/cursor
        # updates with BEL. Strip only these exact commands, keeping any BEL
        # from a record or from an unrecognized command in the assertion.
        output = re.sub(rb'\x1b\](?:10;\?|11;\?|0;Chain|0;|12;default|12;#d7d75f|112)\x07', b'', self.output)
        for payload in injected:
            self.assertNotIn(payload, output, payload)
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_otp_requests_code_without_seed_and_expires(self):
        self.unlock(); self.send(b'/OTP\r')
        self.send(b'r'); self.until('Code:')
        self.assertRegex(self.text(), r'Code: \d{6}')
        self.assertIn('Expires in', self.text())
        self.assertNotIn('GEZDGNBV', self.output.decode('utf-8', 'replace'))
        self.drain(10.2); self.assertNotRegex(self.text(), r'Code: \d{6}')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_resize_conceals_disclosure(self):
        self.unlock(); self.send(b'r'); self.until('synthetic-live-secret')
        os.kill(self.process.pid, signal.SIGSTOP); os.waitpid(self.process.pid, os.WUNTRACED)
        try:
            self.resize(20, 5); os.write(self.master, b'y')
        finally: os.kill(self.process.pid, signal.SIGCONT)
        self.until('Resize to'); self.resize(100, 30); self.until('Apple Keychain vault')
        self.send(b'y'); self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_paste_cannot_approve_and_focus_loss_hides(self):
        self.unlock(); self.send(b'\x1b[200~r\n\x1b[201~'); self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'\x1b[O'); self.until('Fields hidden while away')
        self.assertNotIn('synthetic-live-secret', self.text()); self.send(b'l'); self.helper_stopped(); self.finish()

    @fixture_flags('--stalled-auth')
    def test_lock_cancels_stalled_authentication_without_late_unlock(self):
        self.send(b'\r'); self.until('Approve the system prompt'); self.helper_started()
        start = time.monotonic(); self.send(b'l'); self.until('Locked. Enter to unlock')
        self.assertLess(time.monotonic() - start, 1)
        self.helper_stopped(); self.drain(0.4)
        self.assertNotIn('Synthetic Login', self.text()); self.finish()

    @fixture_flags('--short-idle')
    def test_native_idle_lock_clears_metadata_without_poll_activity(self):
        self.send(b'\r'); self.drain(1)
        self.assertNotIn('Synthetic Login', self.text())
        self.helper_stopped(); self.finish()

    @fixture_flags('--stalled-auth')
    def test_password_shortcut_requests_password_only_and_can_cancel(self):
        self.until('P Mac Password')
        self.send(b'p'); self.until('Enter your Mac password'); self.helper_started()
        argv = harness.subprocess.check_output(['ps', '-p', self.pid_file.read_text(), '-o', 'command='], text=True)
        self.assertIn('--mac-password', argv.split())
        self.send(b'\x1b'); self.helper_stopped()
        self.assertNotIn('Synthetic Login', self.text())
        self.finish()

    def test_quit_terminates_owner_helper(self):
        self.unlock(); self.finish(); self.helper_stopped()

    def test_sigterm_terminates_helper_and_restores_terminal(self):
        self.unlock(); self.process.terminate(); self.finish(key=None); self.helper_stopped()

    @open_home
    def test_a_data_folder_others_can_read_is_made_private_before_unlock(self):
        self.assertEqual(os.stat(self.directory.name).st_mode & 0o777, 0o700, 'tightened at start')
        self.unlock(); self.assertIn('Synthetic Owner Vault', self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('startup-audit-failure')
    def test_a_helper_that_cannot_start_says_why_instead_of_staying_silent(self):
        self.send(b'\r'); self.until('Chain\'s data folder must be private')
        self.assertIn('chmod 700', self.text()); self.assertNotIn('synthetic', self.text())
        self.finish()

    @fault_mode('duplicate')
    def test_ambiguous_response_closes_without_authentication(self):
        self.send(b'\r'); self.until('Incompatible owner response'); self.helper_stopped()
        self.assertNotIn('session.unlock', self.method_log.read_text()); self.finish()

    @fault_mode('wrong-id')
    def test_mismatched_response_id_closes(self):
        self.send(b'\r'); self.until('Incompatible owner response'); self.helper_stopped(); self.finish()

    @fault_mode('wrong-vault')
    def test_wrong_vault_binding_never_shows_records(self):
        self.send(b'\r'); self.until('Incompatible owner response'); self.helper_stopped()
        self.assertNotIn('record.list', self.method_log.read_text()); self.finish()

    @fault_mode('oversize')
    def test_oversized_response_is_bounded_and_helper_is_killed(self):
        self.send(b'\r'); self.until('Incompatible owner response'); self.helper_stopped(); self.finish()

    @fault_mode('stalled')
    def test_local_lock_remains_responsive_when_helper_sends_nothing(self):
        self.send(b'\r'); self.until('Approve the system prompt'); self.helper_started()
        before = time.monotonic(); self.send(b'l'); self.until('Locked. Enter to unlock')
        self.assertLess(time.monotonic() - before, 1); self.helper_stopped(); self.finish()

    @fault_mode('late-read')
    def test_second_reveal_key_cancels_inflight_disclosure(self):
        self.unlock(); self.send(b'rr')
        self.drain(1.2)
        self.assertNotIn(b'synthetic-live-secret', self.output)
        self.assertEqual(self.method_log.read_text().splitlines().count('session.unlock'), 1)
        self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('late-read')
    def test_resize_discards_late_read_without_extra_unlock(self):
        self.unlock(); self.send(b'r')
        self.resize(20, 5); self.until('Resize to'); self.resize(100, 30)
        self.drain(1); self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'R'); self.until('Vault titles refreshed')
        self.assertEqual(self.method_log.read_text().splitlines().count('session.unlock'), 1)
        self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('bad-id-record')
    def test_mismatched_secret_response_is_never_displayed(self):
        self.unlock(); self.send(b'r')
        self.until('Incompatible owner response')
        self.assertNotIn(b'synthetic-live-secret', self.output); self.helper_stopped(); self.finish()

    @fault_mode('expired-otp')
    def test_expired_code_does_not_force_another_authentication(self):
        self.send(b'\r'); self.until('Synthetic OTP'); self.send(b'\r')
        self.send(b'r'); self.until('record changed')
        self.assertNotIn('Code: 123456', self.text())
        self.send(b'R'); self.until('Vault titles refreshed')
        self.assertEqual(self.method_log.read_text().splitlines().count('session.unlock'), 1)
        self.send(b'l'); self.helper_stopped(); self.finish()


    def test_edit_save_retains_record_and_masks_password_draft(self):
        self.unlock(); self.send(b'e'); self.until('Edit entry')
        self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'\t\t\x15synthetic-replacement'); self.assertNotIn('synthetic-replacement', self.text())
        self.send(b'\x13'); self.until('Save these changes?'); self.send(b'y'); self.until('Saved and verified')
        self.send(b'r'); self.until('synthetic-replacement')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_cancelled_edit_does_not_change_stored_fields(self):
        self.unlock(); self.send(b'e'); self.until('Edit entry')
        self.send(b'\t\t\x15synthetic-discarded'); self.send(b'\x1b'); self.send(b'\x1b'); self.until('Discard unsaved changes?'); self.send(b'\r'); self.until('Draft discarded')
        self.send(b'r'); self.until('synthetic-live-secret')
        self.assertNotIn('synthetic-discarded', self.text()); self.send(b'l'); self.helper_stopped(); self.finish()

    def clipboard_state(self, state):
        deadline=time.monotonic()+5
        while not self.clipboard_log.exists() or self.clipboard_log.read_text()!=state:
            self.drain(.05)
            if time.monotonic()>deadline: self.fail('Synthetic clipboard state did not reach '+state)

    def test_copy_stays_available_on_focus_switch_and_clears_on_lock(self):
        self.unlock(); self.send(b'c'); self.until('Copy field')
        self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'\r'); self.until('Copied locally'); self.clipboard_state('copied')
        self.send(b'\x1b[O'); self.until('Fields hidden while away'); self.clipboard_state('copied')
        self.send(b'l'); self.until('Locked. Enter to unlock'); self.clipboard_state('cleared'); self.helper_stopped(); self.finish()

    def test_copy_guardian_clears_after_terminal_crash(self):
        self.unlock(); self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally')
        self.clipboard_state('copied'); self.process.kill(); self.reap(5)
        self.clipboard_state('cleared')

    def test_edit_resize_cancels_save_confirmation(self):
        self.unlock(); self.send(b'e'); self.until('Edit entry'); self.send(b'\t\t\x15synthetic-discarded\x13'); self.until('Save these changes?')
        self.resize(20,5); self.until('Resize to'); self.send(b'y'); self.resize(110,30); self.until('Edit entry')
        self.assertNotIn('Save these changes?', self.text()); self.send(b'\x1b'); self.until('Discard unsaved changes?'); self.send(b'\r'); self.until('Draft discarded')
        self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'l'); self.helper_stopped(); self.finish()


    @fault_mode('save-conflict')
    def test_conflict_preserves_draft_but_prevents_overwriting(self):
        self.unlock(); self.send(b'e'); self.until('Edit entry'); self.send(b'\t\t\x15synthetic-new\x13'); self.until('Save these changes?')
        self.send(b'y'); self.until('A newer version exists'); self.send(b'\x13y')
        self.assertEqual(self.method_log.read_text().splitlines().count('record.password.edit'),1)
        self.send(b'\x1b'); self.until('Discard unsaved changes?'); self.send(b'\r'); self.until('Draft discarded'); self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('save-after-write-conflict')
    def test_password_changed_during_readback_is_uncertain(self):
        self.test_lost_save_response_locks_without_retrying()

    @fault_mode('lost-save')
    def test_lost_save_response_locks_without_retrying(self):
        self.unlock(); self.send(b'e'); self.until('Edit entry'); self.send(b'\t\t\x15synthetic-new\x13'); self.until('Save these changes?')
        self.send(b'y'); self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('record.password.edit'),1)
        self.assertNotIn('synthetic-new',self.text()); self.helper_stopped(); self.finish()


    @fixture_flags('--legacy-tui-fixture')
    def test_legacy_revision_records_copy_and_save_without_recreation(self):
        self.unlock(); self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally'); self.clipboard_state('copied')
        self.send(b'e'); self.until('Edit entry'); self.send(b'\t\t\x15synthetic-legacy-update\x13'); self.until('Save these changes?')
        self.send(b'y'); self.until('Saved and verified'); self.send(b'r'); self.until('synthetic-legacy-update')
        self.send(b'l'); self.clipboard_state('cleared'); self.helper_stopped(); self.finish()

    def test_copy_field_mouse_target_uses_field_under_pointer(self):
        self.unlock(); self.send(b'c'); self.until('Copy field')
        y, line = next((i, line) for i, line in enumerate(self.screen.display, 1) if '› Password' in line)
        self.send(f'\x1b[<0;{line.index("Password")+1};{y}M'.encode())
        self.until('Copied locally'); self.clipboard_state('copied')
        self.send(b'l'); self.clipboard_state('cleared'); self.helper_stopped(); self.finish()


    def test_resize_cancels_copy_field_selection(self):
        self.unlock(); self.send(b'c'); self.until('Copy field')
        self.resize(20,5); self.until('Resize to'); self.send(b'\r'); self.resize(110,30)
        self.assertFalse(self.clipboard_log.exists()); self.assertNotIn('Copy field',self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_three_panes_show_public_fields_and_direct_copy_without_reveal(self):
        self.unlock(); self.until('synthetic-user')
        self.assertIn('─ Library ',self.text()); self.assertIn('All items · 2',self.text()); self.assertIn('Item details',self.text())
        self.assertNotIn(b'synthetic-live-secret',self.output)
        # Password label/value occupy rows 10 and 11 in the detail pane.
        self.send(b'\x1b[<0;55;11M'); self.until('Copied locally'); self.clipboard_state('copied')
        self.assertNotIn(b'synthetic-live-secret',self.output)
        self.send(b'l'); self.clipboard_state('cleared'); self.helper_stopped(); self.finish()

    def test_category_shortcuts_fuzzy_search_and_empty_results(self):
        self.unlock(); self.send(b'3'); self.until('With MFA · 1')
        self.assertIn('Synthetic Login',self.text()); self.assertNotIn('Synthetic OTP',self.text())
        self.send(b'6'); self.until('Synthetic OTP'); self.assertNotIn('Synthetic Login',self.text())
        self.send(b'7'); self.until('No entries in this category')
        self.send(b'1'); self.send(b'SyLg\r'); self.until('Synthetic Login'); self.assertNotIn('Synthetic OTP',self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_enter_searches_metadata_but_never_secret_values(self):
        self.unlock(); self.send(b'/synthetic-user'); self.until('No matching entries')
        self.send(b'\r'); self.until('Search complete'); self.until('Synthetic Login')
        self.assertNotIn('Synthetic OTP', self.text()); self.assertNotIn('synthetic-live-secret', self.text())
        # Editing the query drops metadata matches until Enter searches again.
        self.send(b'/synthetic-user'); self.until('No matching entries')
        self.send(b'\r'); self.until('Search complete'); self.until('Synthetic Login')
        # Secret values are never matched.
        self.send(b'/synthetic-live-secret\r'); self.until('Search complete'); self.until('No matching entries')
        self.send(b'l'); self.helper_stopped(); self.until('Locked'); self.assertNotIn('Synthetic Login', self.text())
        self.finish()

    def test_local_password_check_lists_concerns_without_values(self):
        self.unlock(); self.send(b'2n'); self.until('New entry')
        self.send(b'\x15Synthetic Weak Login\t\t\x15password1'); self.save_draft()
        self.send(b'h'); self.until('LOCAL PASSWORD CHECK'); self.until('2 logins checked')
        self.until('Synthetic Weak Login'); self.until('Shorter than 12 characters')
        self.assertIn('Contains a common password pattern', self.text())
        self.assertIn('No network request. Breaches not checked.', self.text())
        self.assertNotIn(b'password1', self.output); self.assertNotIn(b'synthetic-live-secret', self.output)
        self.send(b'\x1b'); self.drain(0.3); self.assertNotIn('Shorter than 12', self.text())
        self.send(b'h'); self.until('Shorter than 12 characters')
        self.resize(90, 28); self.drain(0.3); self.assertNotIn('Shorter than 12', self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_action_menu_runs_shortcuts_through_their_own_reviews(self):
        self.unlock(); self.send(b'\x1bOQ'); self.until('ACTIONS'); self.until('Edit selected item')
        self.until('Filter titles while typing'); self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'\x1b'); self.drain(0.3); self.assertNotIn('ACTIONS', self.text())
        self.send(b'\x1bOQ'); self.until('ACTIONS'); self.resize(90, 28); self.drain(0.3); self.assertNotIn('ACTIONS', self.text())
        self.resize(100, 30); self.drain(0.3)
        # Choosing Reveal is the explicit gesture.
        self.send(b'\x1bOQ'); self.until('ACTIONS'); self.send(b'jjjj'); self.until('Show values for up to 10 seconds')
        self.send(b'\r'); self.until('synthetic-live-secret'); self.send(b'\x1b')
        self.send(b'\x1bOQ'); self.until('ACTIONS'); self.send(b'e'); self.drain(0.3)
        self.assertIn('ACTIONS', self.text()); self.assertNotIn('Edit entry', self.text())  # only Enter runs
        self.send(b'l'); self.until('Locked'); self.assertNotIn('ACTIONS', self.text())  # lock always wins
        self.helper_stopped(); self.finish()

    def test_help_scrolls_in_an_80_by_24_window(self):
        self.resize(80, 24); self.unlock(); self.send(b'?'); self.until('KEYBOARD HELP ▼ more')
        self.assertNotIn('Esc closes', self.text())
        self.send(b'\x1b[6~\x1b[6~'); self.until('Esc closes'); self.assertIn('▲', self.text())
        self.send(b'\x1b'); self.drain(0.3); self.assertNotIn('KEYBOARD HELP', self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    @fixture_flags('--access-fixture')
    def test_compact_layout_shows_prompts_panels_and_reveals(self):
        self.resize(60, 16); self.send(b'\r'); self.until('Synthetic Owner Vault')
        self.until('Synthetic Login'); self.until('All items ·')
        self.send(b'#'); self.until('Tags for Synthetic Login'); self.send(b'\x1b'); self.drain(0.3)
        self.assertNotIn('Tags for', self.text()); self.until('All items ·')
        self.send(b'A'); self.until('AGENT ACCESS'); self.until('synthetic-agent'); self.send(b'\x1b'); self.drain(0.3)
        self.send(b'\x1bOQ'); self.until('ACTIONS'); self.until('Filter titles'); self.send(b'\x1b'); self.drain(0.3)
        self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'\x1b'); self.drain(0.3); self.assertNotIn('synthetic-live-secret', self.text()); self.until('All items ·')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_new_entry_can_be_typed_straight_through_at_80_by_24(self):
        self.resize(80, 24); self.unlock(); self.send(b'9n'); self.until('Type a title')
        self.send(b'Home Wi-Fi\tSynthetic Net\t\tsynthetic-pass-123')
        self.assertNotIn('Field type:', self.text()); self.assertNotIn(b'synthetic-pass-123', self.output)
        self.save_draft(); self.until('Home Wi-Fi')
        self.send(b'Q'); self.until('Enlarge the window'); self.send(b'l'); self.helper_stopped(); self.finish()

    @fixture_flags('--access-fixture', '--vault-catalog')
    def test_panels_and_prompts_work_in_an_80_by_24_terminal(self):
        self.resize(80, 24); self.unlock(); self.assertNotIn('loc\n', self.text())
        self.assertIn('Ctrl-L Lock', self.text()); self.assertIn('F1 Help', self.text())
        self.assertIn('V Vaults', self.text()); self.assertIn('q Quit', self.text())
        self.send(b'F'); self.until('Synthetic Work'); self.assertNotIn('Resize to review', self.text()); self.send(b'\x1b')
        self.send(b'h'); self.until('logins checked'); self.send(b'\x1b')
        self.send(b'\x1bOQ'); self.until('Filter titles'); self.send(b'\x1b')
        self.send(b'#'); self.until('Tags for Synthetic Login'); self.send(b'\x1b')
        self.send(b'v'); self.until('Synthetic Second Vault'); self.assertNotIn('Resize to review', self.text()); self.send(b'\x1b')
        self.send(b'A'); self.until('synthetic-agent · username'); self.send(b'\r'); self.until('Type REVOKE:')
        self.send(b'REVOKE\r'); self.until('Grant revoked and verified'); self.until('No agent grants for this item.')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def colour_navigation_and_review(self):
        # Selection, a typed review, the action menu and lock in one run.
        self.unlock(); self.send(b'A'); self.until('synthetic-agent · username')
        self.send(b'\r'); self.until('Type REVOKE:'); self.send(b'\x1b'); self.drain(0.3)
        self.send(b'\x1bOQ'); self.until('ACTIONS'); self.assertIn('▶ /  Find an item', self.text())
        self.send(b'\x1b'); self.drain(0.3); self.send(b'l'); self.until('Locked')
        self.assertNotIn('Synthetic Login', self.text()); self.finish()
        return [[int(v) for v in re.split(rb'[;:]', code) if v] for code in re.findall(rb'\x1b\[([0-9;:]*)m', self.output)]

    @fixture_flags('--access-fixture')
    @harness.terminal_environment(NO_COLOR='1', FORCE_COLOR='3', COLORTERM='truecolor')
    def test_no_color_emits_no_colour_and_keeps_selection_review_and_lock(self):
        for values in self.colour_navigation_and_review():
            # SGR 39/49 restore the user's default foreground/background.
            self.assertFalse(any(v in range(30, 39) or v in range(40,49) or v in range(90, 108) for v in values), values)

    @fixture_flags('--access-fixture')
    @harness.terminal_environment(TERM='xterm')
    def test_16_colour_terminal_gets_only_classic_colour_codes(self):
        codes = self.colour_navigation_and_review()
        self.assertFalse(any(38 in values or 48 in values for values in codes), 'no extended colours')
        self.assertTrue(any(any(v in range(90, 98) for v in values) for values in codes), 'bright accents used')

    @fixture_flags('--access-fixture')
    @harness.terminal_environment(TERM='xterm-256color')
    def test_256_colour_terminal_like_terminal_app_gets_no_truecolor(self):
        output = self.colour_navigation_and_review() and self.output
        self.assertNotRegex(output, rb'\x1b\[[0-9;:]*(?:38|48)[;:]2[;:]')
        self.assertRegex(output, rb'\x1b\[[0-9;:]*(?:38|48);5;')

    @fixture_flags('--access-fixture')
    @harness.terminal_environment(TERM='xterm-256color', COLORTERM='truecolor')
    def test_truecolor_terminal_gets_24_bit_colour(self):
        output = self.colour_navigation_and_review() and self.output
        self.assertRegex(output, rb'\x1b\[[0-9;:]*(?:38|48);2;')

    @harness.terminal_environment(TERM='xterm-256color', COLORTERM='truecolor')
    def test_metal_contrast_and_neutral_surfaces_survive_detail_and_edit(self):
        def check_surfaces():
            for row in self.screen.buffer.values():
                for cell in row.values():
                    if cell.bg in ('e5c45b', 'c3c8d0', '735819', '505864'):
                        if cell.data.strip():
                            self.assertEqual(cell.fg, '000000' if cell.bg in ('e5c45b','c3c8d0') else 'ffffff')
                    else:
                        self.assertIn(cell.bg, ('08090b','151619','444444','d7d7d7','fafafa','ffffff'))

        self.unlock(); self.until('synthetic-user')
        initial = self.screen.buffer[0][0].bg
        for metal in (('e5c45b' if initial == '08090b' else '735819'), '505864'):
            y, line = next((i, line) for i, line in enumerate(self.screen.display) if '▶ Synthetic Login' in line)
            self.assertEqual(self.screen.buffer[y][line.index('Synthetic Login')].bg, metal)
            check_surfaces()
            self.send(b'\r'); self.until('Enter Actions'); check_surfaces()
            self.send(b'\x05'); self.until('Edit entry'); check_surfaces()
            self.send(b'\x1b'); self.send(b'\x1b')
            if metal != '505864':
                self.send(b',\x1b[A\x1b[C\r')
                self.until('Appearance saved')
                self.assertEqual(self.screen.buffer[0][0].bg, 'fafafa')
        self.assertNotIn(b'synthetic-live-secret', self.output)
        self.send(b'\x0c'); self.helper_stopped(); self.finish()

    def test_compact_panes_keep_navigation_and_copy_usable(self):
        self.unlock(); self.resize(60,16); self.until('All items · 2')
        self.assertNotIn('─ Library ',self.text()); self.assertNotIn('─ Item details ', self.text())
        self.send(b'\x1b[C'); self.until('─ Item details '); self.until('Password')
        self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally'); self.clipboard_state('copied')
        self.send(b'\x0c'); self.helper_stopped(); self.clipboard_state('cleared'); self.finish()

    def test_appearance_and_help_never_reveal_or_change_records(self):
        self.unlock(); self.send(b','); self.until('APPEARANCE'); self.until('999')
        self.send(b'\x1b[Bm\r'); self.until('Appearance saved for future sessions')
        self.send(b'?'); self.until('KEYBOARD HELP'); self.send(b'\x1b')
        self.until('synthetic-user'); self.assertNotIn(b'synthetic-live-secret',self.output)
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_delete_restore_and_purge_preserve_data_without_resurrecting_links(self):
        self.unlock(); self.send(b'd'); self.until('Type DELETE:')
        self.send(b'DELETE\r'); self.until('Moved to Trash')
        self.assertNotIn('Synthetic Login',self.text())
        self.send(b'T'); self.until('Recovery ends:')
        self.assertNotIn(b'synthetic-live-secret',self.output)
        self.send(b'u'); self.until('Type RESTORE:'); self.send(b'RESTORE\r'); self.until('Restored.')
        self.send(b'3'); self.until('No entries in this category')
        self.send(b'2'); self.until('synthetic-user'); self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'd'); self.until('Type DELETE:'); self.send(b'DELETE\r'); self.until('Moved to Trash')
        self.send(b'T'); self.until('Recovery ends:'); self.send(b'd'); self.until('This cannot be undone.')
        self.send(b'DELETE\r'); self.until('Permanently deleted and verified'); self.until('Nothing in Trash')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_delete_confirmation_rejects_paste_and_resize_cancels_typed_approval(self):
        self.unlock(); self.send(b'd'); self.until('Type DELETE:')
        self.send(b'\x1b[200~DELETE\r\x1b[201~'); self.send(b'\r')
        self.assertIn('Type DELETE:',self.text()); self.assertNotIn('Moved to Trash',self.text())
        self.send(b'DELETE'); self.resize(20,5); self.until('Resize to'); self.send(b'\r'); self.resize(100,30)
        self.until('Synthetic Login'); self.assertNotIn('Type DELETE:',self.text()); self.send(b'g'); self.until('Vault titles refreshed')
        self.assertIn('Synthetic Login',self.text()); self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('trash-conflict')
    def test_delete_conflict_never_retries_the_changed_record(self):
        self.unlock(); self.send(b'd'); self.until('Type DELETE:'); self.send(b'DELETE\r'); self.until('record changed')
        self.send(b'\r'); self.assertEqual(self.method_log.read_text().splitlines().count('trash.move'),1)
        self.assertIn('Synthetic Login',self.text()); self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('trash-lost')
    def test_lost_delete_receipt_locks_without_replaying_write(self):
        self.unlock(); self.send(b'd'); self.until('Type DELETE:'); self.send(b'DELETE\r'); self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('trash.move'),1)
        self.assertNotIn('Synthetic Login',self.text()); self.helper_stopped(); self.finish()

    def test_terminal_hangup_closes_owner_and_releases_clipboard(self):
        self.unlock(); self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally')
        self.clipboard_state('copied'); self.disconnect_terminal()
        self.clipboard_state('cleared'); self.helper_stopped()

    def new_login(self, title='Synthetic New Login'):
        self.send(b'2n'); self.until('New entry'); self.send(b'\x15'+title.encode()+b'\t\t\x15synthetic-new-password')

    def save_draft(self):
        self.send(b'\x13'); self.until('Save these changes?'); self.send(b'y'); self.until('Saved and verified')

    def test_new_login_validates_before_save_and_preserves_optional_username(self):
        self.unlock(); self.send(b'2n'); self.until('New entry'); self.send(b'\x13'); self.until('Title is required')
        self.send(b'\x15Synthetic New Login\t\t\x15synthetic-new-password'); self.save_draft()
        self.assertNotIn(b'synthetic-new-password',self.output)
        self.send(b'r'); self.until('synthetic-new-password')
        self.send(b'l');self.helper_stopped();self.finish()

    def test_multiline_note_and_custom_secret_field_round_trip(self):
        self.unlock();self.send(b'7n');self.until('New entry');self.send(b'\x15Synthetic Note\t\x15')
        self.send(b'\x1b[200~first line\nsecond line\x1b[201~');self.save_draft();self.send(b'e');self.until('Edit entry')
        self.send(b'\ta');self.until('New field name:');self.send(b'customSecret\r');self.until('Field type:')
        self.send(b'\x1b[B\r');self.send(b'\x15synthetic-custom-secret');self.save_draft()
        self.assertNotIn(b'synthetic-custom-secret',self.output)
        self.send(b'r');self.until('synthetic-custom-secret');self.until('first line')
        self.send(b'l');self.helper_stopped();self.finish()

    def test_generator_populates_concealed_form_without_saving_automatically(self):
        self.unlock();self.send(b'2n');self.until('New entry');self.send(b'\x15Synthetic Generated\t\t');self.send(b'\x1b');self.send(b'g');self.until('Generate password')
        self.send(b'\r');self.until('Generated into concealed field');self.assertNotIn('Saved and verified',self.text());self.save_draft()
        self.send(b'l');self.helper_stopped();self.finish()

    def test_otp_uri_import_code_countdown_and_direct_copy(self):
        self.unlock();self.send(b'6n');self.until('New entry');self.send(b'\x15Synthetic Fresh OTP\t\x15')
        self.send(b'\x1b[200~otpauth://totp/Synthetic:owner?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic&algorithm=SHA256&digits=8&period=60\x1b[201~')
        self.send(b'\x13');self.until('OTP profile imported');self.save_draft()
        # Codes correctly conceal at expiry; start well inside a 60-second period.
        while time.time() % 60 > 45: self.drain(0.25)
        self.send(b'o');self.until('Code:')
        self.assertRegex(self.text(),r'Code: \d{8}');self.assertNotIn(b'JBSWY',self.output)
        before=self.text();self.drain(1.2);self.assertNotEqual(before,self.text())
        self.send(b'\x1b[<0;55;7M');self.until('Copied locally');self.clipboard_state('copied')
        self.send(b'l');self.clipboard_state('cleared');self.helper_stopped();self.finish()

    def test_linked_codes_and_reviewed_unlink_preserve_seed_identity(self):
        def show_current_code():
            # This test checks linkage. Avoid a valid expiry between keypress and PTY read.
            while time.time() % 30 > 25:
                self.drain(0.1)
            self.send(b'o')
            self.until('Code:')

        self.unlock();show_current_code();self.assertRegex(self.text(),r'Code: \d{6}')
        self.assertNotIn(b'GEZDGNBV',self.output);self.send(b'6');self.until('Synthetic OTP');self.send(b'L');self.until('Link OTP')
        self.send(b'\r');self.until('Change OTP link?');self.send(b'y');self.until('OTP link saved')
        self.send(b'3');self.until('No entries in this category');self.send(b'6');self.until('Synthetic OTP');show_current_code()
        self.send(b'L');self.until('Link OTP');self.send(b'\x1b[B\r');self.until('Change OTP link?');self.send(b'y');self.until('OTP link saved')
        self.send(b'3');self.until('Synthetic Login');show_current_code()
        self.send(b'l');self.helper_stopped();self.finish()

    def test_card_wifi_api_and_recovery_forms_use_native_validation(self):
        self.unlock()
        for category, title, fields in [
            (b'4', 'Synthetic Card', [b'', b'4111111111111111', b'12', b'2030']),
            (b'9', 'Synthetic WiFi', [b'Synthetic Network', None, b'synthetic-wifi-password']),
            (b'8', 'Synthetic API', [b'synthetic-api-key']),
            (b'C', 'Synthetic Recovery Code', [b'synthetic-recovery-code']),
        ]:
            with self.subTest(category=category):
                self.send(category+b'n');self.until('New entry');self.send(b'\x15'+title.encode())
                for value in fields:
                    self.send(b'\t')
                    if value is not None: self.send(b'\x15'+value)
                self.save_draft();self.until(title)
        self.assertNotIn(b'synthetic-wifi-password',self.output)
        self.assertNotIn(b'synthetic-api-key',self.output)
        self.assertNotIn(b'synthetic-recovery-code',self.output)
        self.send(b'l');self.helper_stopped();self.finish()

    def test_wallet_phrase_requires_visible_word_review_before_save(self):
        self.unlock();self.send(b'5n');self.until('New entry');self.send(b'\x15Synthetic Recovery Phrase\t\x15')
        self.send(b'\x1b[200~'+b' '.join([b'abandon']*11+[b'about'])+b'\x1b[201~')
        self.send(b'\t\x15bip39-english\x1b');self.until('12 words · BIP-39 ✓')
        self.send(b'\x13');self.until('Review Recovery phrase');self.until('checksum valid');self.assertNotIn(b'abandon',self.output)
        self.send(b'\r');self.assertNotIn('Save these changes?',self.text())
        for index in range(1,13):
            self.until(f'{index}/12 words');self.send(b'r');self.until('abandon' if index<12 else 'about');self.send(b'\r')
        self.until('Save these changes?');self.send(b'y');self.until('Saved and verified')
        self.send(b'l');self.helper_stopped();self.finish()

    def test_wallet_entry_reports_format_and_numbered_review_without_words(self):
        # Public BIP-39 test vector with a deliberately wrong final word (checksum mismatch).
        wrong = b' '.join([b'abandon'] * 12)
        self.unlock(); self.send(b'5n'); self.until('New entry'); self.send(b'\x15Synthetic Wallet Phrase\t\x15')
        self.send(b'\x1b[200~' + wrong + b'\x1b[201~'); self.send(b'\t\x15bip39-english\x1b')
        self.until('12 words · BIP-39 checksum ✗'); self.until('not a 25th word')
        self.send(b'\x13'); self.until('Review Recovery phrase'); self.until(' 1›'); self.until('checksum does not match')
        self.assertNotIn(b'abandon', self.output)
        self.send(b'\x1b'); self.send(b'\x1b'); self.until('Discard unsaved changes'); self.send(b'\r')
        self.until('Draft discarded'); self.send(b'l'); self.helper_stopped(); self.finish()

    def test_link_confirmation_cannot_be_pasted_or_hidden_after_resize(self):
        self.unlock();self.send(b'6');self.until('Synthetic OTP');self.send(b'L');self.until('Link OTP');self.send(b'\r');self.until('Change OTP link?')
        self.send(b'\x1b[200~y\x1b[201~');self.assertIn('Change OTP link?',self.text())
        self.resize(48,10);self.until('Resize to');self.send(b'y');self.resize(100,30);self.until('─ Library ');self.send(b'3');self.until('Synthetic Login')
        self.send(b'l');self.helper_stopped();self.finish()

    @fault_mode('lost-create')
    def test_lost_creation_receipt_locks_without_replaying_insert(self):
        self.unlock();self.new_login();self.send(b'\x13');self.until('Save these changes?');self.send(b'y');self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('record.create'),1)
        self.assertNotIn('synthetic-new-password',self.text());self.helper_stopped();self.finish()

    @fault_mode('late-validation')
    def test_resize_discards_late_validation_without_losing_draft(self):
        self.unlock();self.new_login();self.send(b'\x13');self.resize(48,10);self.drain(0.9);self.resize(100,30)
        self.until('New entry');self.assertNotIn('Save these changes?',self.text())
        self.send(b'\x13');self.until('Save these changes?');self.send(b'\x0c');self.helper_stopped();self.finish()

    def test_inline_mfa_field_generates_code_without_rendering_seed(self):
        self.unlock();self.send(b'e');self.until('Edit entry');self.send(b'a');self.until('New field name:');self.send(b'otp\r');self.until('Field type:')
        self.send(b'\x1b[B\x1b[B\x1b[B\r');self.send(b'\x15JBSWY3DPEHPK3PXP');self.save_draft()
        # Codes correctly hide at expiry; ask inside a 30-second period with time to spare.
        while time.time() % 30 > 22: self.drain(0.25)
        self.send(b'o');self.until('Code:');self.assertRegex(self.text(),r'Code: \d{6}');self.assertNotIn(b'JBSWY',self.output)
        self.assertIn('Synthetic OTP',self.text())
        self.send(b'6');self.until('Codes · 2')
        self.until('▶ Synthetic Login')
        self.send(b'r');self.until('Code:')
        self.assertRegex(self.text(),r'Code: \d{6}')
        self.assertNotIn(b'synthetic-live-secret',self.output)
        self.assertNotIn(b'JBSWY',self.output)
        self.send(b'l');self.helper_stopped();self.finish()

    def test_named_field_rejection_moves_the_cursor_to_that_field(self):
        # The owner names only the field; the value typed there is never echoed back.
        self.unlock();self.send(b'4n');self.until('New entry')
        self.send(b'\x15Synthetic Card Retry\t\t\x154111111111111111\t\x1513\t\x152030\t\x13')
        self.until('Check the expiry month. Nothing was retried.');self.assertIn('New entry',self.text())
        self.assertNotIn('Save these changes?',self.text())
        self.send(b'\x1512');self.save_draft();self.until('Synthetic Card Retry')
        self.send(b'l');self.helper_stopped();self.finish()

    def test_native_validation_failure_retains_the_correctable_draft(self):
        self.unlock();self.send(b'9n');self.until('New entry');self.send(b'\x15Synthetic WiFi Retry\t\x15Synthetic Network\t\t\x15short\x13')
        self.until('Check the password. Nothing was retried.');self.assertIn('New entry',self.text());self.assertNotIn('Save these changes?',self.text())
        self.send(b'\x15synthetic-corrected-password');self.save_draft();self.until('Synthetic WiFi Retry')
        self.assertNotIn(b'synthetic-corrected-password',self.output);self.send(b'l');self.helper_stopped();self.finish()

    def new_recovery(self):
        self.unlock(); self.send(b'Cn'); self.until('New entry')
        self.send(b'\x15Synthetic Recovery\t\x15synthetic-once-only\t\x15Synthetic Service\t\x15synthetic-account')
        self.save_draft(); self.until('U use recovery code')
        self.assertNotIn(b'synthetic-once-only', self.output)

    def review_recovery(self):
        self.send(b'U'); self.until('Use this recovery code?'); self.until('Type USE:')

    def consume_recovery(self):
        self.review_recovery(); self.send(b'USE\r'); self.until('Recovery code marked used'); self.until('synthetic-once-only')

    def test_unused_recovery_requires_review_for_reveal_copy_and_edit(self):
        self.new_recovery()
        for key in (b'r', b'c'):
            self.send(key)
            self.assertNotIn(b'synthetic-once-only', self.output)
            self.until('Use this recovery code?')
            self.send(b'\x1b'); self.until('U use recovery code')
        self.send(b'e'); self.until('Edit entry')
        self.send(b'\x1b[Br'); self.until('Use the recovery code from the library')
        self.assertNotIn(b'synthetic-once-only', self.output)
        self.assertFalse(self.clipboard_log.exists())
        self.send(b'\x1b'); self.until('U use recovery code')
        self.consume_recovery()
        self.send(b'r'); self.until('Already used')
        self.assertNotIn('synthetic-once-only', self.text())
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_recovery_use_marks_used_then_reveals_and_copies_without_using_again(self):
        self.new_recovery(); self.consume_recovery(); self.until('Recovery code · USED')
        self.send(b'U'); self.until('Already used. Press r'); self.send(b'c'); self.until('Copied locally'); self.clipboard_state('copied')
        self.assertNotIn('synthetic-once-only',self.text());self.until('Already used')
        self.send(b'U');self.until('Already used. Press r');self.send(b'e');self.until('Edit entry')
        self.send(b'\x15Synthetic Renamed Recovery');self.save_draft();self.send(b'r')
        self.until('synthetic-once-only');self.until('synthetic-account');self.until('Synthetic Service')
        self.send(b'l');self.clipboard_state('cleared');self.helper_stopped();self.finish()

    def test_recovery_review_cancellation_paste_resize_and_focus_do_not_consume(self):
        self.new_recovery();self.review_recovery();self.send(b'\x1b[200~USE\n\x1b[201~')
        self.assertNotIn(b'synthetic-once-only',self.output)
        self.send(b'\x1b');self.until('U use recovery code');self.review_recovery();self.send(b'US')
        self.resize(48,10);self.until('Resize to');self.send(b'E\r');self.resize(100,30);self.until('─ Library ')
        self.assertNotIn('Use this recovery code?',self.text());self.assertNotIn(b'synthetic-once-only',self.output)
        self.review_recovery();self.send(b'\x1b[O');self.until('Fields hidden while away');self.send(b'USE\r')
        self.assertNotIn(b'synthetic-once-only',self.output);self.send(b'\x1b[I');self.send(b'\x1b');self.consume_recovery()
        self.send(b'l');self.helper_stopped();self.finish()

    def test_recovery_reveal_expires_and_used_code_remains_reviewable(self):
        self.new_recovery();self.consume_recovery();self.drain(20.1)
        self.assertNotIn('synthetic-once-only',self.text());self.until('Already used')
        self.send(b'r');self.until('synthetic-once-only')
        self.send(b'\x1b');self.until('Already used');self.assertNotIn('synthetic-once-only',self.text())
        self.send(b'c');self.until('Copied locally');self.clipboard_state('copied')
        self.send(b'l');self.clipboard_state('cleared');self.helper_stopped();self.finish()

    def test_recovery_click_copy_uses_the_consumed_value(self):
        self.new_recovery();self.consume_recovery()
        y, line = next((i, line) for i, line in enumerate(self.screen.display, 1) if 'synthetic-once-only' in line)
        self.send(f'\x1b[<0;{line.index("synthetic-once-only")+1};{y}M'.encode())
        self.until('Copied locally');self.clipboard_state('copied')
        self.send(b'l');self.clipboard_state('cleared');self.helper_stopped();self.finish()

    def fault_recovery(self):
        self.unlock();self.review_recovery();self.send(b'USE\r')

    @fault_mode('recovery-conflict')
    def test_recovery_conflict_never_discloses_or_retries(self):
        self.fault_recovery();self.until('The record changed')
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.assertNotIn(b'synthetic-once-only',self.output);self.send(b'l');self.helper_stopped();self.finish()

    @fault_mode('recovery-lost')
    def test_recovery_lost_receipt_locks_without_replaying_use(self):
        self.fault_recovery();self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.assertNotIn(b'synthetic-once-only',self.output);self.helper_stopped();self.finish()

    @fault_mode('recovery-bad-receipt')
    def test_recovery_unconfirmed_receipt_never_releases_code(self):
        self.fault_recovery();self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.assertNotIn(b'synthetic-once-only',self.output);self.helper_stopped();self.finish()

    @fault_mode('recovery-bad-state')
    def test_recovery_failed_state_readback_never_releases_code(self):
        self.fault_recovery();self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.assertNotIn(b'synthetic-once-only',self.output);self.helper_stopped();self.finish()

    @fault_mode('recovery-missing-readback')
    def test_recovery_missing_refreshed_record_never_releases_code(self):
        self.fault_recovery();self.until('Save result unconfirmed')
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.assertNotIn(b'synthetic-once-only',self.output);self.helper_stopped();self.finish()

    @fault_mode('recovery-late')
    def test_recovery_focus_loss_hides_completed_use_without_replaying_it(self):
        self.fault_recovery();self.send(b'\x1b[O');self.until('Recovery code marked used. Value hidden')
        self.assertNotIn(b'synthetic-once-only',self.output)
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.send(b'\x1b[I');self.send(b'l');self.helper_stopped();self.finish()

    @fault_mode('recovery-late')
    def test_recovery_lock_during_use_discards_late_result(self):
        self.fault_recovery();self.send(b'\x0c');self.until('Save result unconfirmed');self.drain(1)
        self.assertNotIn(b'synthetic-once-only',self.output)
        self.assertEqual(self.method_log.read_text().splitlines().count('recoveryCode.use'),1)
        self.helper_stopped();self.finish()


    def test_favorite_toggle_marks_and_clears_selected_entry(self):
        self.unlock()
        self.send(b'*'); self.until('Added to favorites.'); self.until('★ Synthetic Login')
        self.assertNotIn('synthetic-live-secret', self.text())
        self.send(b'*'); self.until('Removed from favorites.')
        self.assertNotIn('★ Synthetic Login', self.text())
        self.finish()

    @fixture_flags('--access-fixture')
    def test_folder_assignment_moves_only_the_reference(self):
        self.unlock()
        self.send(b'F'); self.until('Synthetic Work'); self.until('Unfiled (clear folder)')
        self.send(b'j\r'); self.until('Folder updated and verified. Credentials unchanged.')
        self.send(b'F'); self.until('Synthetic Work')
        self.send(b'\r'); self.until('Folder updated and verified. Credentials unchanged.')
        self.send(b'r'); self.until('synthetic-live-secret')
        self.finish()

    @fixture_flags('--access-fixture')
    def test_agent_access_revoke_needs_visible_typed_review_and_refuses_paste(self):
        self.unlock()
        self.send(b'A'); self.until('synthetic-agent · username')
        self.until('WARNING: standing access until revoked'); self.until('Launcher labels are not verified')
        self.send(b'\r'); self.until('Type REVOKE:')
        self.send(b'\x1b[200~REVOKE\r\x1b[201~'); self.drain(0.5)
        self.assertIn('Type REVOKE:', self.text()); self.assertNotIn('Grant revoked', self.text())
        self.resize(60, 14); self.drain(0.5); self.resize(100, 30); self.drain(0.5)
        self.assertNotIn('Type REVOKE:', self.text())
        self.send(b'A'); self.until('synthetic-agent · username')
        self.send(b'\r'); self.until('Type REVOKE:')
        self.send(b'REVOK\r'); self.drain(0.3); self.assertNotIn('Grant revoked', self.text())
        self.send(b'E\r'); self.until('Grant revoked and verified'); self.until('No agent grants for this item.')
        self.finish()

    @fixture_flags('--access-fixture')
    def test_client_revocation_reviews_exact_grants_and_refuses_paste(self):
        self.unlock(); self.drain(0.5)
        self.send(b'A'); self.until('synthetic-agent · username')
        self.send(b'c'); self.until('Client label'); self.send(b'other-agent\r')
        self.until('No matching client grants in this vault.')
        self.send(b'A'); self.until('synthetic-agent · username'); self.send(b'c'); self.until('Client label')
        self.send(b'synthetic-agent\r'); self.until('Type REVOKE:'); self.until('Remove 1 grant(s)')
        self.until('Other client-specific grants stay in place.'); self.until('Launcher labels are not verified')
        self.send(b'\x1b[200~REVOKE\x1b[201~\r'); self.drain(0.4)
        self.assertIn('Type REVOKE:', self.text()); self.assertNotIn('Client access revoked', self.text())
        self.resize(60, 14); self.drain(0.4); self.resize(100, 30); self.drain(0.4)
        self.assertNotIn('Type REVOKE:', self.text())
        self.send(b'A'); self.until('synthetic-agent · username'); self.send(b'c'); self.until('Client label')
        self.send(b'synthetic-agent\r'); self.until('Type REVOKE:')
        self.send(b'REVOK\r'); self.drain(0.3); self.assertNotIn('Client access revoked', self.text())
        self.send(b'E\r'); self.until('Client access revoked and verified')
        self.send(b'A'); self.until('No agent grants for this item.')
        self.finish()

    @fixture_flags('--access-fixture')
    def test_client_revocation_names_shared_grants_and_needs_revoke_shared(self):
        self.unlock(); self.drain(0.5)
        self.send(b'A'); self.until('synthetic-agent · username'); self.send(b'n'); self.until('Client label')
        self.send(b'*\r'); self.until('Fields to share'); self.send(b'username\r'); self.until('Minutes of access')
        self.send(b'\r'); self.until('Require your approval'); self.send(b'\r'); self.until('Type GRANT:')
        self.send(b'GRANT\r'); self.until('ANY agent · username')
        self.send(b'c'); self.until('Client label'); self.send(b'synthetic-agent\r')
        self.until('Type REVOKE SHARED:'); self.until('Remove 2 grant(s)'); self.until('OTHER clients lose')
        self.send(b'REVOKE\r'); self.drain(0.3); self.assertNotIn('Client access revoked', self.text())
        self.send(b' SHARED\r'); self.until('Client access revoked and verified')
        self.send(b'A'); self.until('No agent grants for this item.')
        self.finish()

    @fixture_flags('--wifi-fixture')
    def test_wifi_qr_shows_hides_and_exports_a_new_private_png(self):
        self.resize(120, 40); self.unlock(); self.send(b'9'); self.until('Synthetic Wi-Fi')
        self.send(b'Q'); self.until('Wi-Fi QR · contains network password'); self.assertIn('█', self.text())
        self.assertNotIn(b'synthetic-wifi-pass', self.output)
        self.send(b'\x1b'); self.drain(0.3); self.assertNotIn('contains network password', self.text())
        self.send(b'Q'); self.until('contains network password')
        self.send(b'\x1b[O'); self.until('Fields hidden while away'); self.assertNotIn('█', self.text())
        destination = Path(self.directory.name) / 'wifi.png'
        self.send(b'X'); self.until('new absolute PNG path'); self.send(str(destination).encode() + b'\r')
        self.until('Type EXPORT:'); self.until('contains the network password')
        self.send(b'\x1b[200~EXPORT\x1b[201~\r'); self.drain(0.4); self.assertFalse(destination.exists())
        self.send(b'EXPORT\r'); self.until('Wi-Fi QR exported')
        data = destination.read_bytes(); self.assertTrue(data.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.send(b'X'); self.until('new absolute PNG path'); self.send(str(destination).encode() + b'\r')
        self.until('Type EXPORT:'); self.send(b'EXPORT\r'); self.drain(0.6)
        self.assertNotIn('Wi-Fi QR exported', self.text()); self.assertEqual(destination.read_bytes(), data)
        self.resize(70, 20); self.drain(0.3); self.send(b'Q'); self.until('Enlarge the window')
        self.assertNotIn('█', self.text()); self.send(b'l'); self.helper_stopped(); self.finish()

    @fixture_flags('--wifi-fixture')
    def test_wifi_qr_covers_the_content_in_an_80_column_terminal(self):
        self.resize(80, 34); self.unlock(); self.send(b'9'); self.until('Synthetic Wi-Fi')
        self.send(b'Q'); self.until('Contains network password'); self.assertIn('█', self.text())
        self.assertNotIn('Enlarge the window', self.text()); self.assertNotIn(b'synthetic-wifi-pass', self.output)
        self.send(b'\x1b'); self.drain(0.3); self.assertNotIn('█', self.text())
        self.resize(80, 24); self.drain(0.3); self.send(b'Q'); self.until('Enlarge the window')
        self.send(b'l'); self.helper_stopped(); self.finish()

    @fixture_flags('--vault-catalog')
    def test_vault_switch_locks_then_opens_only_the_selected_vault(self):
        self.unlock()
        self.send(b'v'); self.until('Synthetic Second Vault'); self.until('· current')
        self.send(b'j\r'); self.until('Vault selected')
        self.assertNotIn('Synthetic Login', self.text())
        self.helper_stopped()
        self.send(b'\r'); self.until('Synthetic Second Vault'); self.until('Synthetic Second Note')
        self.assertNotIn('Synthetic Login', self.text())
        self.send(b'\r'); self.finish()

    def test_appearance_is_saved_privately_for_future_sessions(self):
        self.unlock()
        self.send(b','); self.until('Enter saves for future sessions')
        self.send(b'\x1b[Bm\r'); self.until('Appearance saved for future sessions.')
        saved = Path(self.directory.name) / 'terminal-appearance.json'
        self.assertEqual(json.loads(saved.read_text()), {'version': 1, 'accent': '999', 'light': True})
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.finish()


    def test_tags_edit_preserves_the_record_and_prefills_current_tags(self):
        self.unlock(); self.drain(0.5)
        self.send(b'#'); self.until('Tags for Synthetic Login')
        self.send(b'work, synthetic-tag\r'); self.until('Saved and verified')
        self.drain(0.5); self.send(b'#'); self.until('> work, synthetic-tag')
        self.send(b'\x1b'); self.until('Cancelled. Nothing changed.')
        self.send(b'r'); self.until('synthetic-live-secret')
        self.send(b'#'); self.until('Tags for Synthetic Login'); self.send(b'\x0c'); self.until('Locked')
        self.assertNotIn('Tags for Synthetic Login', self.text()); self.helper_stopped()
        self.finish()

    def test_oversize_keychain_file_stops_before_review(self):
        source = Path(self.directory.name) / 'oversize.bin'
        source.write_bytes(bytes(16385))
        self.unlock()
        self.send(b'I'); self.until('16 KiB max')
        self.send(b'jjjjjj\r'); self.until('Keychain up to 16 KiB')
        self.send(str(source).encode() + b'\r')
        self.until('Keychain files can be up to 16 KiB')
        self.assertNotIn('Title for this file', self.text())
        self.assertEqual(source.read_bytes(), bytes(16385))
        self.finish()

    @fixture_flags('--access-fixture')
    def test_attachment_export_writes_a_new_private_file_and_never_overwrites(self):
        self.unlock(); self.send(b'j'); self.drain(0.6)
        self.send(b'X'); self.until('Attachment field to export (file)')
        self.send(b'\r'); self.until('absolute path (never')
        target = Path(self.directory.name) / 'exported.txt'
        self.send(b'\x1b[200~' + str(target).encode() + b'\x1b[201~'); self.send(b'\r')
        self.until('Attachment exported to a new private file')
        self.assertEqual(target.read_bytes(), b'synthetic attachment bytes')
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        target.write_bytes(b'owner file')
        self.drain(0.3); self.send(b'X'); self.until('Attachment field to export'); self.send(b'\r'); self.until('absolute path (never')
        self.send(str(target).encode() + b'\r'); self.until('Check the field values')
        self.assertEqual(target.read_bytes(), b'owner file')
        self.assertNotIn('synthetic attachment bytes', self.text())
        self.finish()

    @fixture_flags('--access-fixture')
    def test_grant_creation_needs_readable_fields_and_a_typed_review(self):
        self.unlock(); self.drain(0.5)
        self.send(b'A'); self.until('synthetic-agent · username')
        self.send(b'n'); self.until('Client label')
        self.send(b'bad label\r'); self.until('Client labels are 1')
        self.send(b'A'); self.until('synthetic-agent · username'); self.send(b'n'); self.until('Client label')
        self.send(b'synthetic-two\r'); self.until('Fields to share')
        self.send(b'username\r'); self.until('Minutes of access')
        self.send(b'\r'); self.until('Require your approval')
        self.send(b'\r'); self.until('Type GRANT:'); self.until('Lifetime: 15 minute(s)')
        self.until('Approval: fresh owner approval on every use')
        self.send(b'\x1b[200~GRANT\x1b[201~\r'); self.drain(0.4)
        self.assertIn('Type GRANT:', self.text()); self.assertNotIn('synthetic-two ·', self.text())
        self.send(b'GRAN\r'); self.drain(0.3); self.assertIn('Type GRANT:', self.text())
        self.send(b'T\r'); self.until('synthetic-two · username'); self.until('synthetic-agent · username')
        self.assertNotIn('synthetic-live-secret', self.text())
        self.finish()

    @fixture_flags('--vault-catalog')
    def test_vault_rename_and_create_open_only_the_named_vault(self):
        self.unlock()
        self.send(b'v'); self.until('Synthetic Second Vault')
        self.send(b'r'); self.until('New name for this vault')
        self.send(b'Synthetic Renamed\r'); self.until('Vault renamed and verified'); self.until('Synthetic Renamed')
        self.send(b'\x1b'); self.send(b'v'); self.until('Synthetic Second Vault')
        self.send(b'n'); self.until('Name for the new vault')
        self.send(b'Synthetic Created\r'); self.until('New vault named')
        self.helper_stopped(); self.assertNotIn('Synthetic Login', self.text())
        self.send(b'\r'); self.until('Synthetic Created')
        self.assertNotIn('Synthetic Login', self.text())
        self.send(b'\r'); self.finish()

    @fixture_flags('--vault-catalog')
    def test_vault_delete_needs_an_empty_vault_and_a_typed_review(self):
        self.unlock()
        self.send(b'v'); self.until('Synthetic Second Vault'); self.send(b'D'); self.until('default vault cannot be deleted')
        # A non-empty vault is refused by the helper and stays.
        self.send(b'v'); self.until('Synthetic Second Vault'); self.send(b'j\r'); self.until('Vault selected')
        self.helper_stopped(); self.send(b'\r'); self.until('Synthetic Second Note'); self.send(b'\r')
        self.send(b'v'); self.until('Synthetic Owner Vault'); self.send(b'D'); self.until('Type DELETE:')
        self.until('Only an empty vault can be deleted')
        self.send(b'\x1b[200~DELETE\x1b[201~\r'); self.drain(0.4); self.assertIn('Type DELETE:', self.text())
        self.send(b'DELETE\r'); self.drain(0.8)
        self.assertNotIn('Empty vault deleted', self.text()); self.assertIn('Synthetic Second Note', self.text())
        # A new, empty vault can be deleted; the default vault opens next.
        self.send(b'v'); self.until('Synthetic Second Vault'); self.send(b'n'); self.until('Name for the new vault')
        self.send(b'Synthetic Temporary\r'); self.until('New vault named'); self.helper_stopped()
        self.send(b'\r'); self.until('Press n to add the first item.')
        self.send(b'\x1bOQ'); self.until('ACTIONS'); self.send(b'\x1b')
        self.send(b'v'); self.until('VAULTS'); self.send(b'D'); self.until('Type DELETE:')
        self.send(b'DELETE\r'); self.until('Empty vault deleted'); self.helper_stopped()
        self.send(b'\r'); self.until('Synthetic Owner Vault'); self.until('Synthetic Login')
        self.send(b'\r'); self.finish()

    @fixture_flags('--vault-catalog')
    def test_opened_vault_is_remembered_privately_by_id_only(self):
        self.unlock(); self.assertEqual(json.loads(self.vault_file.read_text())['vault'], '00000000-0000-0000-0000-000000000002')
        self.send(b'v'); self.until('Synthetic Second Vault'); self.send(b'j\r'); self.until('Vault selected')
        self.helper_stopped(); self.send(b'\r'); self.until('Synthetic Second Note')
        self.assertEqual(json.loads(self.vault_file.read_text()), {'version': 1, 'vault': SECOND_VAULT})
        self.assertEqual(self.vault_file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn('Synthetic', self.vault_file.read_text())
        self.send(b'\r'); self.finish()

    @fixture_flags('--vault-catalog')
    @launch(saved_vault=SECOND_VAULT)
    def test_next_launch_opens_the_remembered_vault(self):
        self.send(b'\r'); self.until('Synthetic Second Note'); self.until('Synthetic Second Vault')
        self.assertNotIn('Synthetic Login', self.text()); self.send(b'\r'); self.finish()

    @fixture_flags('--vault-catalog')
    @launch(saved_vault=UNSET_VAULT)
    def test_missing_remembered_vault_falls_back_to_the_default_and_says_so(self):
        self.send(b'\r'); self.until('last-used vault is not set up')
        self.assertEqual(json.loads(self.vault_file.read_text())['vault'], '00000000-0000-0000-0000-000000000002')
        self.send(b'\r'); self.until('Synthetic Owner Vault'); self.until('Synthetic Login'); self.send(b'\r'); self.finish()

    @fixture_flags('--vault-catalog')
    @launch(vault=UNSET_VAULT)
    def test_uninitialized_vault_offers_to_name_and_create_it(self):
        self.send(b'\r'); self.until('not set up yet. Press n'); self.helper_stopped()
        self.send(b'n'); self.until('Name for the new vault'); self.send(b'\x1b'); self.drain(0.3)
        self.assertNotIn('Name for the new vault', self.text())
        self.send(b'n'); self.until('Name for the new vault'); self.send(b'Synthetic Fresh\r')
        self.until('Enter authenticates, creates and opens it'); self.send(b'\r'); self.until('Synthetic Fresh')
        self.assertEqual(json.loads(self.vault_file.read_text())['vault'], UNSET_VAULT)
        self.send(b'\r'); self.finish()

    @fixture_flags('--vault-catalog')
    @launch(vault=UNSET_VAULT)
    def test_fresh_user_can_add_the_first_login_with_n_after_creating_a_vault(self):
        self.send(b'\r'); self.until('not set up yet. Press n'); self.helper_stopped()
        self.send(b'n'); self.until('Name for the new vault'); self.send(b'Synthetic Home\r')
        self.until('Enter authenticates'); self.send(b'\r'); self.until('Press n to add the first item.')
        self.send(b'n'); self.until('New item'); self.send(b'\r')
        self.until('Type a title'); self.assertNotIn('/ n', self.text())
        self.send(b'Example Mail\tsynthetic.user\tsynthetic-pass-123'); self.save_draft()
        self.until('Example Mail'); self.send(b'/mail'); self.until('All items · 1')
        self.send(b'\r'); self.send(b'r'); self.until('synthetic-pass-123')
        self.send(b'\x1b'); self.send(b'c'); self.until('Copy field'); self.send(b'\r'); self.until('Copied locally')
        self.send(b'l'); self.until('Locked'); self.clipboard_state('cleared'); self.helper_stopped(); self.finish()

    def test_non_executable_helper_gets_a_clear_message(self):
        helper = Path(self.arguments[2]); helper.chmod(0o600)
        self.send(b'\r'); self.until('helper is not an executable file'); self.assertFalse(self.pid_file.exists())
        helper.chmod(0o700); self.send(b'\r'); self.until('Synthetic Owner Vault'); self.until('Synthetic Login')
        self.send(b'\r'); self.finish()

    def test_qr_image_opens_an_unsaved_otp_draft(self):
        image = Path(self.directory.name) / 'otp.png'
        image.write_bytes((harness.ROOT / 'Tests/Fixtures/totp-synthetic.png').read_bytes()); image.chmod(0o600)
        self.unlock()
        self.send(b'Q'); self.until('Private QR image path')
        self.send(b'relative.png\r'); self.until('Choose an absolute image path')
        self.send(b'Q'); self.until('Private QR image path')
        self.send(b'\x1b[200~' + str(image).encode() + b'\x1b[201~\r')
        self.until('QR decoded into an unsaved OTP draft')
        self.until('Example')
        self.send(b'\x1b'); self.send(b'\x1b'); self.until('Discard unsaved changes?'); self.send(b'\r'); self.until('Draft discarded')
        self.assertNotIn('Synthetic OTP Example', self.text())
        self.finish()


    def test_authenticator_uri_is_hidden_reviewed_then_saved_linked(self):
        uri = b'otpauth://totp/Synthetic:synthetic-user?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic'
        self.unlock(); self.send(b'm'); self.until('Paste the otpauth://totp URI for Synthetic Login')
        self.send(b'\x1b[200~' + uri + b'\x1b[201~'); self.until('characters, hidden')
        self.assertNotIn(b'JBSWY3DP', self.output)
        self.send(b'\r'); self.until('Add an authenticator to Synthetic Login?'); self.until('Issuer: Synthetic')
        self.until('Account: synthetic-user'); self.until('Saved as: Synthetic Login MFA')
        self.send(b'\x1b'); self.drain(0.3); self.send(b'6'); self.until('Synthetic OTP')
        self.assertNotIn('Synthetic Login MFA', self.text())  # cancelled review saved nothing
        self.send(b'2'); self.until('Synthetic Login'); self.send(b'm'); self.until('Paste the otpauth')
        self.send(b'\x1b[200~' + uri + b'\x1b[201~\r'); self.until('Issuer: Synthetic')
        self.send(b'\r'); self.until('Authenticator saved and linked'); self.assertNotIn(b'JBSWY3DP', self.output)
        self.send(b'6'); self.until('Synthetic Login MFA')
        self.send(b'2'); self.until('Synthetic Login'); self.send(b'o'); self.until('Codes expire automatically')
        self.send(b'm'); self.until('Paste the otpauth'); self.send(b'not-a-uri\r'); self.until('Check the field values')
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_authenticator_qr_for_a_login_is_reviewed_then_linked(self):
        image = Path(self.directory.name) / 'otp.png'
        image.write_bytes((harness.ROOT / 'Tests/Fixtures/totp-synthetic.png').read_bytes()); image.chmod(0o600)
        self.unlock(); self.send(b'M'); self.until('Private QR image path (absolute')
        self.send(str(image).encode() + b'\r'); self.until('Issuer: Example')
        self.resize(90, 28); self.drain(0.3); self.assertNotIn('Issuer: Example', self.text())  # resize cancels the review
        self.resize(100, 30); self.drain(0.3); self.send(b'M'); self.until('Private QR image path')
        self.send(str(image).encode() + b'\r'); self.until('Issuer: Example')
        self.send(b'\r'); self.until('Authenticator saved and linked')
        self.send(b'6'); self.until('Synthetic Login MFA'); self.send(b'l'); self.helper_stopped(); self.finish()

    @fault_mode('mfa-link-fails')
    def test_failed_authenticator_link_is_reported_and_never_retried(self):
        self.unlock(); self.send(b'M'); self.until('Private QR image path')
        self.send(b'/synthetic/never-read.png\r'); self.until('Issuer: Example')
        self.send(b'\r'); self.until('Authenticator saved but NOT linked')
        log = self.method_log.read_text().splitlines()
        self.assertEqual(log.count('record.create'), 1); self.assertEqual(log.count('totp.link'), 1)
        self.send(b'l'); self.helper_stopped(); self.finish()

    def test_editor_caret_stays_visible_in_long_values(self):
        self.unlock(); self.send(b'e'); self.until('Edit entry')
        long = 'Synthetic-' + 'abcdefghij' * 12 + '-tail'
        self.send(b'\r\x15'); self.send(b'\x1b[200~' + long.encode() + b'\x1b[201~'); self.drain(0.4)
        self.assertIn('-tail▏', self.text()); self.assertIn('…', self.text())
        self.assertNotIn('Synthetic-abcdefghij', self.text())
        self.send(b'\x1b[H'); self.drain(0.4)
        self.assertIn('▏Synthetic-abcdefghij', self.text()); self.assertNotIn('-tail▏', self.text())
        self.send(b'\x1b'); self.send(b'\x1b'); self.until('Discard unsaved changes?'); self.send(b'\r'); self.until('Draft discarded')
        self.finish()

if __name__ == '__main__': unittest.main()
