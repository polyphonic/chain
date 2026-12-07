#!/usr/bin/env python3
"""Manual signed MCP grant, expiry, approval and cancellation acceptance."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

spec = importlib.util.spec_from_file_location('signed_host', Path(__file__).with_name('signed-host.test.py'))
host = importlib.util.module_from_spec(spec); spec.loader.exec_module(host)
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--binary', type=Path, required=True)
p.add_argument('--manifest', type=Path, required=True)
p.add_argument('--probe', type=Path, required=True)
p.add_argument('--isolated-probe', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args(); manifest=json.loads(a.manifest.read_text())
host.check(manifest['complete'] and manifest['retainedForRecovery'], 'requires synthetic fixture')
os.umask(0o077); root=a.output.resolve(); root.mkdir(parents=True, mode=0o700, exist_ok=False)
home=root/'audit'; home.mkdir(mode=0o700)
binary=a.binary.resolve(); vault=manifest['vault']; item=manifest['ids']['login']; checks=[]; clients=[]
evidence={'checks':checks,'complete':False}
def save(): (root/'evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
def passed(label): checks.append(label); save(); print('PASS '+label,flush=True)
def agent(name, selected=vault):
    c=host.Client(binary,selected,home,name); clients.append(c)
    c.ok('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'signed-proof','version':'1'}})
    c.child.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'); c.child.stdin.flush(); return c
args={'id':item,'field':'username'}
save()
try:
    owner=host.Client(binary,vault,home); clients.append(owner)
    print('ACTION: approve owner session for synthetic agent-permission checks.',flush=True)
    owner.ok('session.unlock')
    mcp=agent('signed-agent-proof')
    grant=owner.ok('grant.create',{'agent':'signed-agent-proof','itemIDs':[item],'fields':['username'],'ttlSeconds':120})
    rows=json.loads(subprocess.run([str(a.probe.resolve()),vault],check=True,capture_output=True).stdout)
    native={row['id']:row for section in rows if section['kind']=='grant' for row in section['rows']}
    row=native[grant['id'].lower()]
    host.check(row['synchronizable'] is False and row['accessible']=='aku','device-bound native grant attributes')
    denied=json.loads(subprocess.run([str(a.isolated_probe.resolve()),vault],check=True,capture_output=True).stdout)
    host.check(all(section['status']==-34018 and not section['rows'] for section in denied),'unentitled client denial')
    (root/'attributes.json').write_text(json.dumps(rows,indent=2)+'\n')
    passed('actual grants are non-synchronizable and device-only; unrelated signed client denied')
    other=agent('signed-other-agent')
    host.check(other.tool('chain_read',args).get('isError') is True,'other agent denial')
    wrong=agent('signed-agent-proof',str(uuid.uuid4()))
    host.check(wrong.tool('chain_read',args).get('isError') is True,'other vault denial')
    restarted=agent('signed-agent-proof')
    host.check(not restarted.tool('chain_read',args).get('isError'),'grant persists across process restart')
    owner.ok('grant.revokeReviewed',{'expected':grant})
    host.check(restarted.tool('chain_read',args).get('isError') is True,'revocation in restarted process')
    passed('cross-agent/cross-vault denial, process restart and live revocation')
    grant=owner.ok('grant.create',{'agent':'signed-agent-proof','itemIDs':[item],'fields':['username'],'ttlSeconds':2})
    host.check(not mcp.tool('chain_read',args).get('isError'),'temporary grant read')
    time.sleep(2.2)
    host.check(mcp.tool('chain_read',args).get('isError') is True,'native grant expiry')
    owner.ok('grant.revokeReviewed',{'expected':grant})
    passed('expired native grant denied in the same MCP connection')
    grant=owner.ok('grant.create',{'agent':'signed-agent-proof','itemIDs':[item],'fields':['username'],'ttlSeconds':120,'approval':'onUse'})
    print('ACTION: approve the explicit one-time agent username read.',flush=True)
    host.check(not mcp.tool('chain_read',args).get('isError'),'native on-use approval')
    passed('explicit on-use read succeeds after native owner approval')
    # Send a second read, then cancel it through the real MCP transport. No
    # cancelled credential response may precede the following ping response.
    mcp.serial+=1; pending=mcp.serial
    mcp.child.stdin.write((json.dumps({'jsonrpc':'2.0','id':pending,'method':'tools/call','params':{'name':'chain_read','arguments':args}})+'\n').encode());mcp.child.stdin.flush()
    time.sleep(.3)
    mcp.child.stdin.write((json.dumps({'jsonrpc':'2.0','method':'notifications/cancelled','params':{'requestId':pending}})+'\n').encode());mcp.child.stdin.flush()
    host.check(mcp.ok('ping')=={},'cancelled read leaked a response')
    owner.ok('grant.revokeReviewed',{'expected':grant})
    host.check(mcp.tool('chain_read',args).get('isError') is True,'revoked on-use permission')
    passed('MCP cancellation suppresses disclosure and revocation prevents later reads')
    events = owner.ok('audit.list')
    host.check(any(row['actor'] == 'agent:signed-agent-proof' for row in events), 'missing agent receipts')
    for secret in ['synthetic-user','synthetic-updated-password-ONLY','synthetic-opaque-key']:
        host.check(secret not in json.dumps(events),'audit contains a fixture value')
    owner.ok('session.lock')
    passed('native agent audit excludes credential values')
    evidence['complete']=True;save()
except Exception as error:
    evidence['failure']=str(error) if isinstance(error,host.ProofFailure) else type(error).__name__
    save();print('FAIL '+evidence['failure'],flush=True);raise SystemExit(1) from None
finally:
    for client in clients:client.close()
