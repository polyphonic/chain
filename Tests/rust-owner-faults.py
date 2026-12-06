#!/usr/bin/env python3
"""Adversarial synthetic helper for Rust terminal tests; never installed with Chain."""
import datetime
import json
from pathlib import Path
import sys
import time

config = json.loads(Path(sys.argv[1]).read_text())
mode = config['mode']
if mode == 'startup-audit-failure':
    # As the real helper does when its audit folder is readable by others.
    sys.stderr.write('{"error":{"code":"auditFailure","mayHaveCommitted":false,"message":"synthetic"}}\n')
    sys.exit(1)
vault = '00000000-0000-0000-0000-000000000002'
item = {'id': '00000000-0000-0000-0000-000000000100', 'label': 'Synthetic Login', 'category': 'password',
        'createdAt': '2026-01-01T00:00:00Z', 'updatedAt': '2026-01-01T00:00:00Z'}
consumed = False
if mode.startswith('recovery-'): item.update(category='recovery-code', revision='00000000-0000-0000-0000-000000000200')
if mode == 'expired-otp': item.update(label='Synthetic OTP', category='totp')
status = {'locked': False, 'idleTimeoutSeconds': 300, 'maximumSessionSeconds': 3600}
methods = ['session.unlock', 'session.status', 'session.activity', 'record.list', 'record.get', 'totp.get', 'vault.status','record.validate', 'record.create']
if mode.startswith('trash-'): methods.extend(['record.inspect','trash.move'])
if mode.startswith('recovery-'): methods.extend(['record.inspect','recoveryCode.use'])
if mode == 'mfa-link-fails': methods.extend(['record.inspect','totp.decodeQR','totp.link'])
created = []
otp_fields = {'value': 'GEZDGNBVGY3TQOJQ', 'issuer': 'Example', 'account': 'synthetic', 'algorithm': 'SHA1', 'digits': '6', 'period': '30'}
for line in sys.stdin.buffer:
    request = json.loads(line)
    method, request_id = request['method'], request['id']
    with open(config['log'], 'a') as log: log.write(method + '\n')
    if method == 'initialize':
        if mode == 'duplicate':
            print('{"jsonrpc":"2.0","id":%d,"result":{},"result":{}}' % request_id, flush=True)
            continue
        if mode == 'oversize':
            sys.stdout.buffer.write(b'x' * (17 * 1024 * 1024 + 2)); sys.stdout.buffer.flush(); continue
        if mode == 'stalled': time.sleep(120)
        result = {'protocolVersion': 1, 'ownerSession': True, 'methods': methods}
        if mode == 'wrong-id': request_id += 1
    elif method.startswith('session.'):
        result = status
    elif method == 'vault.status':
        result = {'initialized': True, 'descriptor': {'id': vault if mode != 'wrong-vault' else vault[:-1] + '3', 'name': 'Synthetic Owner Vault'}}
    elif method == 'record.list': result = [] if consumed and mode == 'recovery-missing-readback' else [item] + created
    elif method == 'totp.decodeQR':
        draft = {'id': '00000000-0000-0000-0000-0000000000d1', 'label': 'OTP draft', 'category': 'totp',
                 'createdAt': '2026-01-01T00:00:00Z', 'updatedAt': '2026-01-01T00:00:00Z'}
        result = {'revision': 'legacy-' + '0' * 64, 'item': {'schemaVersion': 1, 'summary': draft, 'fields': otp_fields, 'tags': []}}
    elif method == 'totp.link':
        print(json.dumps({'jsonrpc':'2.0','id':request_id,'error':{'code':-32009,'message':'Conflict','data':{'code':'conflict'}}}),flush=True)
        continue
    elif method == 'record.get':
        if mode == 'late-read': time.sleep(0.8)
        result = {'revision': 'legacy-' + '0' * 64, 'item': {'schemaVersion': 1, 'summary': item, 'fields': {'password': 'synthetic-live-secret'}, 'tags': []}}
        if mode.startswith('recovery-'):
            result={'revision':item['revision'],'item':{'schemaVersion':1,'summary':item,'fields':{'value':'synthetic-once-only','state':'used' if consumed and mode != 'recovery-bad-state' else 'available'},'tags':[]}}
        if mode == 'bad-id-record': request_id += 1
    elif method == 'record.validate':
        if mode == 'late-validation': time.sleep(0.8)
        result = {'valid':True,'id':request['params'].get('id',item['id'])}
    elif method == 'record.inspect':
        result = {'item':item,'revision':'legacy-'+'0'*64,'fields':['password'],'tags':[],'fieldTypes':{'password':'password'}}
        if mode.startswith('recovery-'):
            result={'item':item,'revision':item['revision'],'fields':['value','state'],'tags':[],'fieldTypes':{'value':'password','state':'plaintext'}}
    elif method == 'recoveryCode.use':
        if mode == 'recovery-conflict':
            print(json.dumps({'jsonrpc':'2.0','id':request_id,'error':{'code':-32009,'message':'Conflict','data':{'code':'conflict'}}}),flush=True)
            continue
        if mode == 'recovery-lost': sys.exit(0)
        if mode == 'recovery-late': time.sleep(0.8)
        consumed=True
        item['revision']='00000000-0000-0000-0000-000000000201'
        item['updatedAt']='2026-01-01T00:00:01Z'
        result={'code':'synthetic-once-only','state':'used' if mode != 'recovery-bad-receipt' else 'available'}
    elif method == 'trash.move':
        if mode == 'trash-lost': sys.exit(0)
        print(json.dumps({'jsonrpc':'2.0','id':request_id,'error':{'code':-32009,'message':'Conflict','data':{'code':'conflict'}}}),flush=True)
        continue
    elif method == 'record.create':
        if mode == 'lost-create': sys.exit(0)
        if mode == 'mfa-link-fails':
            record = request['params']['record']
            summary = {'id': request['params']['id'], 'label': record['label'], 'category': 'totp',
                       'createdAt': '2026-01-01T00:00:02Z', 'updatedAt': '2026-01-01T00:00:02Z'}
            created.append(summary)
            result = {'revision': 'legacy-' + '1' * 64, 'item': {'schemaVersion': record['version'], 'summary': summary,
                      'fields': record['fields'], 'fieldTypes': record.get('fieldTypes', {}), 'tags': record['tags'],
                      'metadata': record.get('metadata', {})}}
            print(json.dumps({'jsonrpc': '2.0', 'id': request_id, 'result': result}), flush=True)
            continue
        raise RuntimeError('Unexpected creation mode')
    elif method == 'record.password.edit':
        if mode == 'lost-save': sys.exit(0)
        if mode in ('save-conflict', 'save-after-write-conflict'):
            print(json.dumps({'jsonrpc':'2.0','id':request_id,'error':{'code':-32009,'message':'Conflict','data':{'code':'conflict','mayHaveCommitted':mode == 'save-after-write-conflict'}}}),flush=True)
            continue
        raise RuntimeError('Unexpected replacement mode')
    elif method == 'totp.get':
        expires = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=2)
        result = {'code': '123456', 'algorithm': 'SHA1', 'period': 30, 'digits': 6, 'expiresAt': expires.strftime('%Y-%m-%dT%H:%M:%SZ')}
    else: raise RuntimeError('Unexpected test method')
    print(json.dumps({'jsonrpc': '2.0', 'id': request_id, 'result': result}), flush=True)
