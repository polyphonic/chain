#!/usr/bin/env python3
"""Manual signed-host acceptance. Real Keychain, fresh synthetic vault, OS approval.

Never part of unattended CI. --output must be a new private directory. Failed
runs retain their isolated test vault and metadata manifest for reconciliation.
No credential response or native error detail is printed or written to evidence.
"""
import argparse
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import uuid


class ProofFailure(Exception):
    pass


def check(condition, label):
    if not condition:
        raise ProofFailure(label)


class Client:
    def __init__(self, binary, vault, home, agent=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(('CHAIN_', 'SWIFTTUI_'))}
        env['CHAIN_HOME'] = str(home)
        args = [str(binary), '--vault', vault, '--json-errors']
        args += ['serve', '--stdio'] if agent is None else ['mcp', '--agent', agent]
        self.child = subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.responses = queue.Queue()
        self.serial = 0
        self.diagnostics = bytearray()
        def read():
            for line in self.child.stdout:
                try: self.responses.put(json.loads(line))
                except Exception: self.responses.put("malformed")
            self.responses.put(None)
        def errors():
            for chunk in iter(lambda: self.child.stderr.read(4096), b''):
                if len(self.diagnostics) < 65536: self.diagnostics.extend(chunk)
        threading.Thread(target=read, daemon=True).start()
        threading.Thread(target=errors, daemon=True).start()

    def call(self, method, params=None):
        self.serial += 1
        self.child.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': self.serial, 'method': method, 'params': params or {}})+'\n').encode())
        self.child.stdin.flush()
        try: response = self.responses.get(timeout=65)
        except queue.Empty: raise ProofFailure('response timeout: '+method) from None
        if response is None:
            raise ProofFailure(f"helper closed stdout during {method} (exit {self.child.poll()})")
        check(isinstance(response, dict) and response.get('id') == self.serial, 'response framing: '+method)
        return response

    def ok(self, method, params=None):
        response = self.call(method, params)
        check('result' in response, 'operation failed: '+method+' ('+str(response.get('error', {}).get('data', {}).get('code', 'protocol'))+')')
        return response['result']

    def denied(self, method, params=None, code='authenticationRequired'):
        response = self.call(method, params)
        check(response.get('error', {}).get('data', {}).get('code') == code, 'expected denial: '+method)

    def tool(self, name, arguments=None):
        return self.ok('tools/call', {'name': name, 'arguments': arguments or {}})

    def close(self):
        self.child.stdin.close()
        try: self.child.wait(timeout=6)
        except subprocess.TimeoutExpired: self.child.kill(); self.child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    check(binary.parent.name == 'MacOS' and (binary.parent.parent/'embedded.provisionprofile').is_file(), 'requires provisioned bundled CLI')
    subprocess.run(['codesign', '--verify', '--strict', str(binary.parent.parent.parent)], check=True, capture_output=True)
    os.umask(0o077)
    output = args.output.resolve(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    home = output/'audit'; home.mkdir(mode=0o700)
    vault = str(uuid.uuid4())
    def access(action):
        result = subprocess.run([str(binary), 'agent', 'access', action, '--vault', vault],
                                capture_output=True, timeout=65)
        check(result.returncode == 0, 'CLI agent access '+action)
        return json.loads(result.stdout)
    ids = {key: str(uuid.uuid4()) for key in ['login', 'note', 'wallet', 'otp', 'folder']}
    manifest = {'vault': vault, 'ids': ids, 'binary': str(binary), 'checks': [], 'complete': False}
    def save(): (output/'evidence.json').write_text(json.dumps(manifest, indent=2)+'\n')
    def passed(label):
        manifest['checks'].append(label); save(); print('PASS '+label, flush=True)
    save()
    clients = []
    owner = Client(binary, vault, home); clients.append(owner)
    try:
        owner.denied('vault.snapshot')
        passed('owner starts locked')
        print('ACTION: approve macOS authentication for the isolated signed-host test.', flush=True)
        check(owner.ok('session.unlock')['locked'] is False, 'unlock')
        name = 'Synthetic Signed Acceptance ' + vault[:8]
        owner.ok('vault.initialize', {'name': name})
        check(owner.ok('vault.snapshot')['records'] == [], 'fresh vault')
        passed('authenticated fresh vault')
        contract = json.loads((Path(__file__).parent/'Fixtures/password-edit.json').read_text())
        login = {'version': 3, 'label': 'Synthetic Signed Login', 'category': 'password',
                 'fields': {'username': contract['username'], 'password': contract['original'], 'url': 'https://example.test/private?token=synthetic'},
                 'tags': ['synthetic'], 'metadata': {'chain': {'favorite': True}}}
        first = owner.ok('record.create', {'id': ids['login'], 'record': login})
        check(owner.ok('record.get', {'id': ids['login']}) == first, 'exact readback')
        owner.denied('record.create', {'id': ids['login'], 'record': login}, 'conflict')
        replacement = {**login, 'fields': {**login['fields'], 'password': contract['replacement']}}
        edit = {'id': ids['login'], 'expectedRevision': first['revision']}
        for value in contract['invalid']:
            owner.denied('record.password.edit', {**edit, 'password': value}, 'invalidInput')
        receipt = owner.ok('record.password.edit', {**edit, 'password': contract['replacement']})
        second = owner.ok('record.get', {'id': ids['login']})
        check(receipt == second['item']['summary'] and second['revision'] != first['revision'], 'metadata-only receipt and revision rotation')
        check(second['item']['fields'] == replacement['fields'] and second['item']['metadata'] == first['item']['metadata']
              and second['item']['tags'] == first['item']['tags'], 'password delta and unrelated fields')
        owner.denied('record.password.edit', {**edit, 'password': contract['original']}, 'conflict')
        check(owner.ok('record.get', {'id': ids['login']}) == second, 'stale edit preserved saved record')
        owner.denied('record.delete', {'id': ids['login'], 'expectedRevision': first['revision']}, 'conflict')
        passed('persistent password edit, metadata-only receipt and stale mutation denial')
        # Keep the downstream signed TUI and agent fixtures stable.
        replacement = {**login, 'fields': {**login['fields'], 'password': 'synthetic-updated-password-ONLY'}}
        local = {**replacement, 'version': 4, 'storagePolicy': 'localOnly'}
        owner.denied('record.replace', {'id': ids['login'], 'record': local, 'expectedRevision': second['revision']}, 'conflict')
        owner.denied('record.replace', {'id': ids['login'], 'record': local, 'expectedRevision': second['revision'], 'allowStoragePolicyChange': True}, 'localCustodyUnsupported')
        fourth = owner.ok('record.replace', {'id': ids['login'], 'record': replacement, 'expectedRevision': second['revision']})
        check(fourth['item']['fields'] == replacement['fields'], 'synced replacement preserves values')
        note = {'version': 4, 'storagePolicy': 'localOnly', 'label': 'Synthetic Local Note', 'category': 'secure-note', 'fields': {'value': ' Synthetic e\u0301\n第二行 🔐 '}}
        owner.denied('record.create', {'id': ids['note'], 'record': note}, 'localCustodyUnsupported')
        note.pop('storagePolicy')
        note['version'] = 1
        passed('device-only creation and downgrade denied')
        wallet = {'version': 3, 'label': 'Synthetic Wallet', 'category': 'wallet-recovery', 'fieldTypes': {key: 'password' for key in ['recoveryPhrase', 'mnemonicPassphrase', 'privateKey']}, 'fields': {'recoveryPhrase': ' synthetic  phrase\nexact spacing ', 'mnemonicPassphrase': ' synthetic e\u0301 ', 'privateKey': 'synthetic-opaque-key', 'keyFormat': 'opaque', 'network': 'synthetic-network', 'ens': 'synthetic.eth'}}
        for key, record in [('note', note), ('wallet', wallet)]:
            result = owner.ok('record.create', {'id': ids[key], 'record': record})
            check(result['item']['fields'] == record['fields'], 'typed exact readback: '+key)
        owner.ok('folder.replace', {'folders': [{'id': ids['folder'], 'name': 'Synthetic', 'symbol': 'folder', 'color': 'purple'}], 'expectedRevision': None})
        owner.ok('folder.assign', {'id': ids['login'], 'folderID': ids['folder'], 'expectedRevision': fourth['revision']})
        passed('Unicode notes, wallet fields and folder persistence')
        owner.ok('totp.import', {'id': ids['otp'], 'loginID': ids['login'], 'label': 'Synthetic Signed OTP', 'uri': 'otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP'})
        check(len(owner.ok('totp.get', {'id': ids['otp']})['code']) == 6, 'OTP generation')
        for key, field in [('otp', 'value'), ('wallet', 'privateKey')]:
            owner.denied('grant.create', {'agent': 'signed-proof', 'itemIDs': [ids[key]], 'fields': [field], 'ttlSeconds': 60}, 'denied')
        identities = owner.ok('autofill.identities')
        check(len(identities) == 1 and 'private?token' not in json.dumps(identities), 'autofill origin redaction')
        check(len(owner.ok('record.search', {'query': 'example.test'})) == 1, 'metadata search')
        check(owner.ok('record.search', {'query': replacement['fields']['password']}) == [], 'secret search denied')
        passed('OTP linkage, protected grant denial and metadata-only projection')
        mcp = Client(binary, vault, home, 'signed-proof'); clients.append(mcp)
        mcp.ok('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {}, 'clientInfo': {'name': 'signed-proof', 'version': '1'}})
        mcp.child.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); mcp.child.stdin.flush()
        check(mcp.tool('chain_read', {'id': ids['login'], 'field': 'username'}).get('isError') is True, 'MCP default denial')
        state = access('status')
        check(not state['vaultEnabled'] and state['deviceEnabled'], 'requires a fresh vault on an unpaused test Mac')
        grant = owner.ok('grant.create', {'agent': 'signed-proof', 'itemIDs': [ids['login']], 'fields': ['username'], 'ttlSeconds': 300})
        try:
            read = {'id': ids['login'], 'field': 'username'}
            check(mcp.tool('chain_read', read).get('isError') is True, 'new vault denies agent reads even with a grant')
            print('ACTION: approve enabling and then disabling agent access for the synthetic vault.', flush=True)
            try:
                check(access('enable')['active'], 'CLI enable')
                allowed = mcp.tool('chain_read', read)
                check(not allowed.get('isError') and 'synthetic-user' in json.dumps(allowed), 'MCP exact grant read')
                check(mcp.tool('chain_read', {'id': ids['login'], 'field': 'password'}).get('isError') is True, 'MCP other field denial')
            finally:
                check(not access('disable')['vaultEnabled'], 'CLI disable')
            check(mcp.tool('chain_read', read).get('isError') is True, 'live MCP session denied after disable')
            passed('CLI enabled one granted field and stopped further reads in the same MCP session')
        finally:
            owner.ok('grant.revokeReviewed', {'expected': grant})
        check(mcp.tool('chain_read', {'id': ids['login'], 'field': 'username'}).get('isError') is True, 'MCP revocation')
        passed('new vault denied MCP disclosure; temporary grant revoked')
        owner.ok('vault.rename', {'name': 'Synthetic Signed Acceptance Renamed'})
        snapshot = owner.ok('vault.snapshot')
        check(len(snapshot['records']) == 4 and len(snapshot['folders']) == 1, 'snapshot and rename')
        owner.ok('session.lock'); owner.denied('record.get', {'id': ids['login']})
        passed('explicit lock denies formerly authorized reads')
        # Keep only synthetic fixtures for the separate backup/recovery proof.
        manifest['complete'] = True; manifest['retainedForRecovery'] = True; save()
        passed('owner run complete; synthetic vault retained for recovery checks')
    except Exception as error:
        label = str(error) if isinstance(error, ProofFailure) else type(error).__name__
        manifest['failure'] = label; save(); print('FAIL '+label, flush=True)
        raise SystemExit(1) from None
    finally:
        for client in clients: client.close()


if __name__ == '__main__': main()
