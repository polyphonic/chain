#!/usr/bin/env python3
"""Manual real CLI encrypted-backup/recovery proof; synthetic signed-host vault only."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import uuid

spec = importlib.util.spec_from_file_location('signed_host', Path(__file__).with_name('signed-host.test.py'))
host = importlib.util.module_from_spec(spec); spec.loader.exec_module(host)

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--binary', required=True, type=Path)
p.add_argument('--manifest', required=True, type=Path)
p.add_argument('--output', required=True, type=Path)
a = p.parse_args()
manifest = json.loads(a.manifest.read_text())
host.check(manifest['complete'] and manifest['retainedForRecovery'], 'requires completed synthetic test fixture')
binary = a.binary.resolve(strict=True)
os.umask(0o077)
root = a.output.resolve(); root.mkdir(mode=0o700, parents=True, exist_ok=False)
home = root/'audit'; home.mkdir(mode=0o700)
source, target = manifest['vault'], str(uuid.uuid4())
password = 'synthetic-recovery-password-only-2026'
checks = []; clients = []
evidence = {'source': source, 'target': target, 'checks': checks, 'complete': False}
def save(): (root/'evidence.json').write_text(json.dumps(evidence, indent=2)+'\n')
def passed(label): checks.append(label); save(); print('PASS '+label, flush=True)
def cli(vault, args, stdin=None, success=True, reader=None):
    before = {row['id'] for row in reader.ok('audit.list')} if reader else set()
    print('ACTION: approve macOS authentication for '+args[0]+'.', flush=True)
    env = {k:v for k,v in os.environ.items() if not k.startswith(('CHAIN_', 'SWIFTTUI_'))}
    env['CHAIN_HOME'] = str(home)
    run = subprocess.run([str(binary), '--vault', vault, '--json-errors', *args],
                         input=stdin, capture_output=True, text=True, timeout=90, env=env)
    host.check((run.returncode==0)==success, 'CLI result: '+args[0])
    if success: return json.loads(run.stdout)
    host.check(not run.stdout and password not in run.stderr, 'redacted failure: '+args[0])
    after = [row for row in reader.ok('audit.list') if row['id'] not in before]
    host.check(any(e['operation']=='authentication' and e['outcome']=='succeeded' for e in after), 'failure must follow successful authentication')
    host.check(any(e['operation']=='restore' and e['outcome']=='failed' for e in after), 'failure must exercise restore engine')
save()
try:
    owner = host.Client(binary, source, home); clients.append(owner)
    print('ACTION: approve source snapshot and temporary synthetic grant.', flush=True)
    owner.ok('session.unlock')
    snapshot = owner.ok('vault.snapshot')
    host.check(len(snapshot['records'])==4, 'expected synthetic record count')
    grant = owner.ok('grant.create', {'agent':'signed-recovery-proof', 'itemIDs':[manifest['ids']['login']], 'fields':['username'], 'ttlSeconds':120})
    archive = root/'synthetic.aea'
    result = cli(source, ['backup', '--output', str(archive), '--password-stdin'], password+'\n')
    host.check(result['verified'] and result['records']==5, 'backup readback and record count')
    host.check(archive.stat().st_mode & 0o077 == 0, 'private archive permissions')
    owner.ok('grant.revokeReviewed', {'expected':grant}); owner.ok('session.lock'); owner.close(); clients.remove(owner)
    passed('real CLI backup verified, private file, source grant revoked')
    cli(target, ['setup', '--name', 'Synthetic Signed Recovery'])
    restored = host.Client(binary, target, home); clients.append(restored)
    print('ACTION: approve recovery verification; this session checks failed and successful restores.', flush=True)
    restored.ok('session.unlock')
    cli(target, ['restore','--file',str(archive),'--apply','--password-stdin'], 'synthetic-wrong-password-only\n', False, restored)
    corrupt = root/'corrupted.aea'
    data = bytearray(archive.read_bytes()); data[len(data)//2] ^= 0xff; corrupt.write_bytes(data)
    cli(target, ['restore','--file',str(corrupt),'--apply','--password-stdin'], password+'\n', False, restored)
    # Verify failed restores did not create records before trying the valid archive.
    host.check(restored.ok('vault.snapshot')['records']==[], 'failed restore wrote no records')
    passed('wrong password and corrupted archive rejected without writes')
    plan = cli(target, ['restore','--file',str(archive),'--apply','--password-stdin'], password+'\n')
    host.check(len(plan['insert'])==5 and not plan['conflicts'] and plan['activeOrStoredGrants']==0, 'restore insert plan')
    actual = restored.ok('vault.snapshot')
    by_id = lambda records: {r['item']['summary']['id'].lower():r for r in records}
    host.check(by_id(actual['records'])==by_id(snapshot['records']), 'all restored record bytes/revisions')
    host.check(actual['folders']==snapshot['folders'] and actual['folderRevision']==snapshot['folderRevision'], 'restored folders')
    host.check(restored.ok('grant.list')==[], 'grants excluded')
    passed('fresh-vault restore retains records, Unicode, wallets, OTP links, folders and storage policy; no grants')
    plan = cli(target, ['restore','--file',str(archive),'--apply','--password-stdin'], password+'\n')
    host.check(not plan['insert'] and len(plan['unchanged'])==5 and not plan['conflicts'], 'idempotent rerun')
    host.check(by_id(restored.ok('vault.snapshot')['records'])==by_id(snapshot['records']), 'idempotent contents')
    passed('repeated restore is idempotent')
    restored.ok('session.lock')
    evidence['complete']=True; save()
except Exception as error:
    evidence['failure']=str(error) if isinstance(error, host.ProofFailure) else type(error).__name__
    save(); print('FAIL '+evidence['failure'], flush=True); raise SystemExit(1) from None
finally:
    for client in clients: client.close()
