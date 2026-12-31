#!/usr/bin/env python3
"""Compare synthetic CSV, OTP and record mutations through memory-only owner fixtures.

Usage: python3 Tests/owner-parser-mutation.test.py SWIFT_FIXTURE RUST_FIXTURE NEW_OUTPUT_DIR
Each child is initialized and unlocked using the fixture's simulated authenticator.
Preview/parse must leave records and grants empty; no native credentials are used.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import selectors
import subprocess
import sys
import tempfile
import time

SEED = 20261115
OTP = 'otpauth://totp/Synthetic:person?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic'


def corpus():
    rng = random.Random(SEED)
    seeds = [('totp.parse', {'uri': OTP}),
        ('import.preview', {'format': 'generic-csv', 'csv': 'title,password,username,url\nSynthetic,synthetic-only,person,https://example.invalid\n'}),
        ('import.preview', {'format': 'apple-csv', 'csv': 'Title,URL,Username,Password,OTPAuth\nSynthetic,https://example.invalid,person,synthetic-only,' + OTP + '\n'}),
        ('import.preview', {'format': 'chrome-csv', 'csv': 'name,url,username,password,note\nSynthetic,https://example.invalid,person,synthetic-only,note\n'}),
        ('import.preview', {'format': 'firefox-csv', 'csv': 'url,username,password\nhttps://example.invalid,person,synthetic-only\n'})]
    cases = [('control-' + str(i), method, params) for i, (method, params) in enumerate(seeds)]
    tokens = ['"', ',', '\r', '\n', '\0', '\t', '%', '%00', '%FF', '%C0%AF', '%E2%9C%93', '&', '=', ':', '/', '?', '#', '+', 'é', 'e\u0301', '\u0315', '\u001b', ' ', '\ufeff']
    for i, (method, params) in enumerate(seeds):
        key = 'uri' if method == 'totp.parse' else 'csv'
        for index in range(100):
            value = params[key]
            for _ in range(rng.randrange(1, 5)):
                position = rng.randrange(len(value) + 1); token = rng.choice(tokens)
                if rng.randrange(2):
                    value = value[:position] + token + value[position:]
                else:
                    value = value[:position] + value[min(len(value), position + rng.randrange(1, 8)):]
            cases.append((f'mutate-{i}-{index}', method, dict(params, **{key: value})))
    # Validation is read-only. Use a fixed synthetic ID so both fixture
    # configurations return the same receipt for a valid draft.
    draft = {'version': 3, 'label': 'Synthetic', 'category': 'login',
             'fields': {'password': 'synthetic-only'}, 'metadata': {'chain': {'favorite': True}}}
    def validate(name, record):
        cases.append((name, 'record.validate', {
            'id': '00000000-0000-4000-8000-000000000123', 'record': record}))
    validate('control-record', draft)
    nested = 'synthetic-only'
    for _ in range(72):
        nested = {'child': nested}
    for key in [*draft, 'tags', 'fieldTypes', 'unexpected']:
        for index, value in enumerate([None, False, -1, '\0', '\x1b[31m', 'e\u0301' * 512,
                                       [], {}, ['synthetic-only'] * 2048, nested]):
            prefix = 'overdepth' if value is nested else 'record'
            validate(f'{prefix}-{key}-{index}', dict(draft, **{key: value}))
    return cases


def limits():
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def request(child, identifier, method, params, *, overdepth=False):
    payload = (json.dumps({'jsonrpc': '2.0', 'id': identifier, 'method': method, 'params': params}, ensure_ascii=False) + '\n').encode()
    deadline = time.monotonic() + 5
    os.set_blocking(child.stdin.fileno(), False)
    position = 0
    while position < len(payload):
        if time.monotonic() >= deadline:
            raise TimeoutError('Synthetic owner request deadline')
        try:
            position += os.write(child.stdin.fileno(), payload[position:])
        except BlockingIOError:
            time.sleep(0.002)
    os.set_blocking(child.stdout.fileno(), False)
    raw = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ)
        while not raw.endswith(b'\n'):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise TimeoutError('Synthetic owner response deadline')
            chunk = os.read(child.stdout.fileno(), 65536)
            assert chunk, 'Owner exited before response'
            raw.extend(chunk)
            assert len(raw) <= 1048576, 'Excessive response'
    assert b'\x1b' not in raw, 'Raw terminal control in response'
    result = json.loads(raw)
    assert result.get('jsonrpc') == '2.0'
    if overdepth:
        # The envelope failed parsing before the request ID could be trusted.
        assert result['id'] is None and result['error']['code'] == -32700
        assert result['error']['data']['mayHaveCommitted'] is False
    else:
        assert result['id'] == identifier
    return result


def run(binary, method, params, *, overdepth=False):
    with tempfile.TemporaryFile() as errors:
        child = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, preexec_fn=limits)
        start = time.monotonic()
        try:
            assert 'result' in request(child, 1, 'initialize', {})
            assert 'result' in request(child, 2, 'session.unlock', {})
            result = request(child, 3, method, params, overdepth=overdepth)
            assert request(child, 4, 'record.list', {})['result'] == []
            assert request(child, 5, 'grant.list', {})['result'] == []
            if 'error' in result:
                text = json.dumps(result)
                assert 'synthetic-only' not in text and 'JBSWY3DPEHPK3PXP' not in text, 'Input disclosed in error'
            # OTP drafts generate fresh identities/timestamps. Compare all other
            # fields exactly; values, labels and validation errors remain visible.
            if method == 'totp.parse' and 'result' in result:
                result['result'].pop('revision')
                for key in ['id', 'revision', 'createdAt', 'updatedAt']:
                    result['result']['item']['summary'].pop(key)
            child.stdin.close(); child.wait(timeout=2)
            errors.seek(0)
            assert child.returncode == 0 and errors.read(1048577) == b''
            return result, time.monotonic() - start
        finally:
            if child.poll() is None:
                child.kill(); child.wait(timeout=2)
            child.stdout.close()
            if not child.stdin.closed:
                child.stdin.close()


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    binaries = [Path(p).resolve(strict=True) for p in sys.argv[1:3]]
    assert all(p.name == 'ChainOwnerFixture' for p in binaries), 'memory-only fixtures required'
    output = Path(sys.argv[3]).absolute()
    os.umask(0o077); output.mkdir(parents=False, exist_ok=False)
    cases = corpus(); differences = []; durations = []; digest = hashlib.sha256()
    for index, (name, method, params) in enumerate(cases):
        digest.update(json.dumps([name, method, params], ensure_ascii=False, sort_keys=True).encode() + b'\n')
        responses = []
        try:
            for binary in binaries:
                result, elapsed = run(binary, method, params, overdepth=name.startswith('overdepth-'))
                responses.append(result); durations.append(elapsed)
                if name.startswith('control-'):
                    assert 'result' in result, 'Valid control failed'
            if responses[0] != responses[1]:
                differences.append(name)
                (output / f'difference-{index}.json').write_text(json.dumps({'case': name, 'method': method, 'params': params, 'responses': responses}, indent=2) + '\n')
        except BaseException:
            (output / 'failure.json').write_text(json.dumps({'case': name, 'method': method, 'params': params, 'responses': responses}, indent=2) + '\n')
            raise
        if (index + 1) % 100 == 0:
            print(f'Processed {index + 1}/{len(cases)} synthetic owner parser cases', flush=True)
    report = {'schema': 1, 'seed': SEED, 'cases': len(cases), 'processes': len(durations),
        'maximum_process_seconds': round(max(durations), 4), 'differences': differences,
        'corpus_sha256': digest.hexdigest(), 'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'binaries': {engine: hashlib.sha256(binary.read_bytes()).hexdigest() for engine, binary in zip(['swift', 'rust'], binaries)},
        'scope': 'Deterministic CSV, OTP and record mutations over real owner stdio; simulated authentication and memory-only storage',
        'limits': {'cpu_seconds_per_child': 3, 'wall_seconds_per_request': 5, 'stderr_file_bytes': 1048576},
        'all_previews_left_records_and_grants_empty': True}
    (output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(f'{len(cases)} cases completed; {len(differences)} observable differences')
    assert not differences, 'Owner parser engine differences'


if __name__ == '__main__':
    main()
