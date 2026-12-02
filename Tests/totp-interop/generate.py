#!/usr/bin/env python3
"""Generate/check synthetic vectors using pinned PyOTP, independently of Chain."""
import argparse
import base64
import hashlib
import importlib.metadata
import json
from pathlib import Path
import pyotp

parser = argparse.ArgumentParser()
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
assert importlib.metadata.version('pyotp') == '2.10.0'
profiles = []
for algorithm in ['SHA1', 'SHA256', 'SHA512']:
    for digits in [6, 8]:
        for period in [30, 60]:
            # Deterministic synthetic bytes, never obtained from a vault.
            secret = base64.b32encode(b'chain-synthetic-otp-interop-only!!').decode().rstrip('=')
            otp = pyotp.TOTP(secret, digits=digits, digest=getattr(hashlib, algorithm.lower()),
                             interval=period, issuer='Chain Synthetic', name='test+otp@example.invalid')
            uri = otp.provisioning_uri()
            parsed = pyotp.parse_uri(uri)
            times = [0, period - 1, period, period + 1, 1234567890, 2000000000, 20000000000]
            codes = [{'time': time, 'code': otp.at(time)} for time in times]
            assert all(parsed.at(row['time']) == row['code'] for row in codes)
            profiles.append(dict(algorithm=algorithm, digits=digits, period=period, secret=secret,
                                 issuer=otp.issuer, account=otp.name, uri=uri, codes=codes))
document = json.dumps({'generator': 'PyOTP 2.10.0', 'synthetic': True, 'profiles': profiles}, indent=2) + '\n'
destination = Path(__file__).resolve().parents[1] / 'Fixtures/totp-pyotp.json'
if args.check:
    assert destination.read_text() == document, 'Independent OTP fixtures drifted'
else:
    destination.write_text(document)
print(f'PyOTP: {len(profiles)} profiles, {sum(len(p["codes"]) for p in profiles)} code/URI vectors verified.')
