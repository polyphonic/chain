#!/usr/bin/env python3
"""Mutate a fresh synthetic Apple Encrypted Archive in bounded child processes.

Usage: python3 Tests/archive-mutation.test.py SWIFT_FIXTURE RUST_FIXTURE NEW_OUTPUT_DIR
Supply only ChainArchiveFixture binaries. No Keychain, authentication or live vaults.
The encrypted seed is randomized by Apple; retain it and the seed to reproduce.
"""
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import signal
import subprocess
import sys
import tempfile
import time

SEED = 20261115
PASSWORD = b"synthetic-archive-mutation-password"
MARKER = b"synthetic-archive-only"


def child_limits():
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(binary, operation, path=None):
    args = [str(binary), operation] + ([str(path)] if path else [])
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        child = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=output, stderr=errors,
                                 start_new_session=True, preexec_fn=child_limits)
        start = time.monotonic()
        try:
            child.wait(timeout=8)
        except BaseException:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=2)
            raise
        elapsed = time.monotonic() - start
        output.seek(0); errors.seek(0)
        out, err = output.read(65537), errors.read(65537)
    assert child.returncode == 0, ("unexpected child termination", child.returncode)
    assert len(out) <= 65536 and len(err) <= 65536, "excessive parser diagnostics"
    assert MARKER not in out + err and PASSWORD not in out + err, "synthetic plaintext disclosure"
    assert b'\x1b' not in out + err, "raw terminal control in diagnostics"
    # Framework messages are not copied into the evidence report or terminal.
    result = json.loads(out)
    return result, elapsed, {"bytes": len(err), "sha256": hashlib.sha256(err).hexdigest()}


def corpus(original):
    rng = random.Random(SEED)
    cases = [("valid", original, "decrypt"), ("wrong-password", original, "wrong-password")]
    for size in sorted({0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128,
                        255, 256, 511, 512, 1023, len(original) // 2, len(original) - 1}):
        if size < len(original):
            cases.append((f"truncate-{size}", original[:size], "decrypt"))
    offsets = list(range(min(128, len(original))))
    offsets += rng.sample(range(128, len(original)), min(64, len(original) - 128))
    for offset in offsets:
        changed = bytearray(original); changed[offset] ^= 1 << rng.randrange(8)
        cases.append((f"bit-{offset}", bytes(changed), "decrypt"))
    for index in range(16):
        offset = rng.randrange(len(original)); length = rng.randrange(1, 17)
        changed = original[:offset] + original[min(len(original), offset + length):]
        cases.append((f"delete-{index}-{offset}-{length}", changed, "decrypt"))
    for index in range(12):
        size = rng.randrange(1, 2049)
        cases.append((f"random-{index}", bytes(rng.getrandbits(8) for _ in range(size)), "decrypt"))
    for name, suffix in [("zero", b'\0'), ("garbage", b'synthetic-trailing-data'), ("archive", original)]:
        cases.append(("append-" + name, original + suffix, "decrypt"))
    return cases


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    binaries = [Path(value).resolve(strict=True) for value in sys.argv[1:3]]
    assert all(binary.name == "ChainArchiveFixture" for binary in binaries), "test-only fixture required"
    output = Path(sys.argv[3]).absolute()
    os.umask(0o077); output.mkdir(parents=False, exist_ok=False)
    for binary in binaries:
        identity, _, _ = run(binary, "identity")
        assert identity == {"fixture": "ChainArchiveFixture", "version": 1}
    original_path = output / "synthetic-seed.aea"
    result, _, _ = run(binaries[0], "encrypt", original_path)
    assert result == {"status": "created"}
    original = original_path.read_bytes()
    assert MARKER not in original and PASSWORD not in original
    candidate = output / "candidate.aea"
    rows, differences, accepted_mutations, durations = [], [], [], []
    corpus_hash = hashlib.sha256()
    cases = corpus(original)
    for index, (name, data, operation) in enumerate(cases):
        candidate.write_bytes(data)
        corpus_hash.update(len(data).to_bytes(8, "big") + data + operation.encode())
        responses = []
        try:
            for engine, binary in zip(["swift", "rust"], binaries):
                result, elapsed, diagnostic = run(binary, operation, candidate)
                durations.append(elapsed); responses.append(result)
                assert result.get("status") in {"accepted", "rejected"}, "invalid fixture response"
                if result["status"] == "accepted":
                    assert result.get("matchesSynthetic") is True, "changed plaintext accepted"
                    if name != "valid":
                        accepted_mutations.append({"case": name, "engine": engine})
                else:
                    assert set(result) == {"status", "code"}, "unexpected error fields"
                    assert result["code"] in {"invalidInput", "unsupported", "conflict", "storageFailure"}
                if name == "valid":
                    assert result["status"] == "accepted", "valid control failed"
                if name == "wrong-password" or name.startswith(("truncate-", "append-")):
                    assert result["status"] == "rejected", "incomplete or unauthenticated archive accepted"
                rows.append({"case": name, "engine": engine, "bytes": len(data), "result": result,
                             "seconds": round(elapsed, 4), "diagnostic": diagnostic})
            if responses[0] != responses[1]:
                differences.append(name)
        except BaseException:
            (output / "failure.json").write_text(json.dumps({"case": name, "index": index,
                "responses": responses, "candidate_sha256": hashlib.sha256(data).hexdigest()}, indent=2) + "\n")
            raise
        if (index + 1) % 25 == 0:
            print(f"Processed {index + 1}/{len(cases)} synthetic archive cases", flush=True)
    candidate.unlink()
    report = {"schema": 1, "seed": SEED, "cases": len(cases), "processes": len(durations),
              "scope": "Deterministic mutation test of Apple Encrypted Archive; no Keychain or native authentication",
              "limits": {"cpu_seconds": 5, "wall_seconds": 8, "output_file_bytes": 2 * 1024 * 1024},
              "seed_sha256": hashlib.sha256(original).hexdigest(), "seed_bytes": len(original),
              "corpus_sha256": corpus_hash.hexdigest(), "maximum_process_seconds": round(max(durations), 4),
              "binaries": {engine: hashlib.sha256(binary.read_bytes()).hexdigest()
                           for engine, binary in zip(["swift", "rust"], binaries)},
              "differences": differences, "accepted_mutations": accepted_mutations, "rows": rows}
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{len(cases)} cases completed; {len(differences)} engine differences; "
          f"{len(accepted_mutations)} mutated-archive acceptances retained for review")
    assert not differences, "engine behavior differs"
    assert not accepted_mutations, "mutated archives require investigation"


if __name__ == "__main__":
    main()
