#!/usr/bin/env python3
"""Byte-for-byte CLI behaviour of `chain` against a frozen golden record.

Usage: python3 Tests/cli-parity.test.py CHAIN
       python3 Tests/cli-parity.test.py --record CHAIN   # rewrite the golden; review the diff

Tests/Fixtures/parity/cli.expected.json was recorded from the retired Swift
engine, so every invocation keeps asserting the behaviour the Rust engine was
proven to match. Re-record only for an intended grammar or message change.

Every invocation is either a synthetic early command (help, version,
capabilities, engine self-test, demo) or deliberately invalid, so none reaches
native authentication, Keychain queries or a credential. A throwaway CHAIN_HOME
is used; stdin is closed.
"""
import json
import os
import subprocess
import sys
import tempfile

ID = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
FOLDERS = "00000000-0000-0000-0000-000000000003"
REV = "legacy-" + "0" * 64

# Synthetic early commands: output must match (the engine self-test reports
# its implementation, which differs by design and is compared separately).
SAFE = [["--help"], ["help"], ["item", "--help"], ["--version"], ["capabilities", "--json"], ["capabilities"], ["demo"],
        ["--json-errors", "--help"]]

# Valid command shapes from `chain --help`; each is only ever run with an
# invalidating mutation applied (see mutations below).
SHAPES = [
    ["wifi", "add", "--label", "L", "--ssid", "S", "--authentication", "WPA", "--stdin"], ["wifi", "list"],
    ["wifi", "qr", ID, "--output", "/tmp/x.png", "--reveal"], ["recovery-code", "add", "--label", "L", "--stdin"],
    ["recovery-code", "list"], ["recovery-code", "use", ID, "--yes", "--reveal"], ["trash", "list"], ["trash", "inspect", ID],
    ["trash", "restore", ID, "--yes", "--expected-revision", REV], ["trash", "purge", ID, "--yes"], ["search", "query"],
    ["favorite", "list"], ["favorite", "get", ID], ["favorite", "add", ID, "--expected-revision", REV],
    ["folder", "list"], ["folder", "create", "--name", "Work"], ["folder", "rename", ID, "--name", "W", "--expected-revision", REV],
    ["folder", "delete", ID, "--yes", "--expected-revision", REV], ["folder", "assign", ID, "--clear", "--expected-revision", REV],
    ["folder", "repair", "--yes", "--expected-revision", REV, "--preserve-as", ID], ["serve", "--stdio"],
    ["attachment", "export", ID, "--field", "f", "--output", "/tmp/a", "--reveal"], ["export", "--json", "--reveal", "--output", "/tmp/a"],
    ["export", "--json", "--reveal", "--output", "/tmp/a", "--format", "chain-json"],
    ["export", "--json", "--reveal", "--output", "/tmp/a", "--format", "snapshot-json"],
    ["import", "chain-json", "--stdin"], ["import", "chain-json", "--file", "/tmp/a", "--apply"],
    ["import", "apple-csv", "--stdin"], ["backup", "--output", "/tmp/b"], ["restore", "--file", "/tmp/b"],
    ["setup", "--name", "Personal"], ["login", "add", "--label", "L"], ["login", "list"], ["login", "verify", ID],
    ["vault", "init"], ["vault", "list"], ["vault", "create", "--name", "V"], ["vault", "rename", "--name", "V"],
    ["vault", "delete", "--yes"], ["vault", "migrate-legacy"], ["vault", "status"], ["secret", "list"],
    ["secret", "add", "--label", "L", "--category", "api-key", "--stdin"], ["secret", "get", ID, "--field", "value", "--reveal"],
    ["secret", "update", ID, "--field", "value", "--stdin"], ["secret", "totp", ID], ["secret", "delete", ID, "--yes"],
    ["grant", "add", "--agent", "a", "--items", ID, "--fields", "value", "--ttl", "900"], ["grant", "list"],
    ["grant", "preview", "--agent", "a", "--items", ID, "--fields", "value", "--ttl", "900"], ["grant", "revoke", ID],
    ["grant", "revoke-agent", "--agent", "a"], ["record", "add", "--stdin-json"], ["record", "replace", ID, "--stdin-json"],
    ["record", "get", ID, "--reveal"], ["record", "inspect", ID], ["security", "check"], ["generate", "--reveal"],
    ["totp", "import", "--label", "L", "--stdin"], ["totp", "link", ID, "--login", ID], ["totp", "unlink", ID],
    ["audit", "--limit", "5"], ["mcp", "--agent", "a"], ["init"], ["env", "migrate", "--file", "/tmp/.env"],
    ["env", "recover", "--stage", "/tmp/s"], ["files", "list"], ["files", "add", "/tmp/v", "--label", "L", "--stdin"],
    ["files", "mounters", "--engine", "/e"], ["files", "inspect", "/tmp/v"],
    ["files", "unlock", ID, "--engine", "/e", "--mount", "/m", "--mounter", "p"], ["item", "list"], ["item", "inspect", ID],
    ["files", "unlock", ID, "--engine", "/e", "--mounter", "org.cryptomator.frontend.webdav.mount.FallbackMounter"],
]
EXTRA_INVALID = [
    ["files", "unlock", ID, "--engine", "/e", "--mounter", "p"],
    ["files", "unlock", ID, "--engine", "/e", "--mounter", "org.cryptomator.frontend.webdav.mount.FallbackMounter", "--mount", "/m"],
    ["export", "--json", "--reveal", "--output", "/tmp/a", "--format", "unknown"],
    ["import", "snapshot-json", "--stdin"],
    ["import", "chain-json", "--stdin", "--file", "/tmp/a"],
    ["export", "--json", "--reveal"], ["export", "--json", "--reveal", "--output", ""],
    ["export", "--json", "--reveal", "--output", "/tmp/"],
    ["security", "check", "--breaches", "--breaches"], ["security", "check", "--breaches", "--url", "https://example.test"],
    ["bogus"], ["item", "bogus"], ["item"], ["--vault", "nope", "wifi", "list"], ["--namespace"], ["--namespace", "--vault", ID],
    ["--namespace", "bad namespace!", "wifi", "list"], ["--access-group", "a/b", "vault", "list"], ["engine"], ["engine", "self-test", "--x"],
    ["capabilities", "--x"], ["demo", "extra"], ["clipboard-lease"], ["tui", "--demo", "--x"], ["wifi"], ["wifi", "qr", "bad", "--output", "x", "--reveal"],
    ["trash", "inspect", FOLDERS], ["trash", "inspect", ID, "--expected-revision", "legacy-xyz"], ["trash", "restore", ID],
    ["search", " "], ["search", "q", "--category", "nope"], ["search", "q" * 257], ["favorite", "add", ID, "--expected-revision", "nope"],
    ["folder", "create", "--name", " "], ["folder", "assign", ID, "--clear", "--folder", ID, "--expected-revision", REV],
    ["import", "csv", "--stdin"], ["import", "apple-csv"], ["import", "apple-csv", "--stdin", "--file", "/x"],
    ["setup", "--url", "https://example.com"], ["setup", "--login", "L", "--url", "ftp://x"], ["setup", "--login", " "],
    ["login", "add", "--label", " "], ["secret", "add", "--label", "L", "--category", "bitcoin", "--stdin"],
    ["secret", "list", "--category", "nope"], ["grant", "add", "--items", ID, "--fields", "v", "--ttl", "9"],
    ["grant", "add", "--any-agent", "--agent", "a", "--items", ID, "--fields", "v", "--ttl", "9"],
    ["grant", "add", "--agent", "a", "--items", ID, "--fields", "v", "--ttl", "86401"],
    ["grant", "add", "--agent", "a", "--items", ID, "--fields", "v", "--ttl", "inf"],
    ["grant", "add", "--agent", "a", "--items", ID, "--fields", "v", "--until-revoked", "--long-lived"],
    ["grant", "add", "--agent", "a", "--items", ID, "--fields", "v", "--until-revoked", "--ttl", "5"],
    ["grant", "add", "--agent", "bad agent", "--items", ID, "--fields", "v", "--ttl", "9"],
    ["grant", "add", "--agent", "a", "--items", ",,", "--fields", "v", "--ttl", "9"],
    ["grant", "list", "--agent", "bad agent"], ["grant", "revoke-agent", "--agent", "a", "--yes"],
    ["grant", "revoke-agent", "--agent", "a", "--include-any-agent"], ["grant", "revoke-agent", "--agent", "a", "--expected-revision", "ab", "--yes"],
    ["record", "add", "--stdin-json", "--expected-revision", "x"], ["record", "replace", ID, "--stdin-json", "--allow-duplicate"],
    ["generate"], ["totp", "import", "--label", "L"], ["totp", "import", "--label", "L", "--stdin", "--qr-file", "/x"],
    ["audit", "--outcome", "maybe"], ["audit", "--limit", "0"], ["audit", "--limit", "x"], ["audit", "--actor", "robot"],
    ["audit", "--since", "2026-02-01T00:00:00Z", "--until", "2026-01-01T00:00:00Z"], ["audit", "--since", "yesterday"],
    ["env"], ["env", "run"], ["env", "migrate", "--file", "/x", "--recursive"], ["files", "mounters", "--engine", "relative"],
    ["files", "unlock", ID, "--engine", "e", "--mount", "/m", "--mounter", "p"], ["mcp"], ["serve"], ["export", "--json"],
    ["attachment", "export", ID, "--field", "", "--output", "/x", "--reveal"], ["vault", "delete"], ["vault", "bogus"],
]


def mutations(shape):
    """Invalid variants of a valid shape; never the shape itself."""
    yield shape + ["--unexpected-flag"]
    yield shape + ["unexpected-positional"]
    for index, value in enumerate(shape):
        if value.startswith("--") and index > 0:
            yield shape[:index] + shape[index + 1:]          # drop a flag (may make it incomplete)
    if ID in shape:
        yield [("not-a-uuid" if value == ID else value) for value in shape]


GOLDEN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Fixtures", "parity", "cli.expected.json")


def corpus():
    cases = [c for c in SAFE]
    for shape in SHAPES:
        cases += list(mutations(shape))
    cases += EXTRA_INVALID
    cases += [["--json-errors"] + c for c in cases if c not in SAFE][:120]
    seen, unique = set(), []
    for case in cases:
        key = json.dumps(case)
        if key not in seen:
            seen.add(key)
            unique.append(case)
    return unique


def observe(binary):
    """Every invocation's exit status, stdout and stderr, with the throwaway home normalised."""
    results = []
    with tempfile.TemporaryDirectory(prefix="chain-cli-parity-") as home:
        os.chmod(home, 0o700)
        # A parity run must never use a provisioned production helper.
        if ".app/" in os.path.realpath(binary):
            raise ValueError("Use the unbundled development test executable.")
        env = dict(os.environ, CHAIN_HOME=home, NO_COLOR="1")
        homes = sorted({home, os.path.realpath(home)}, key=len, reverse=True)

        def text(data):
            value = data.decode("utf-8")
            for path in homes:
                value = value.replace(path, "$CHAIN_HOME")
            return value

        def run(case):
            return subprocess.run([binary, *case], stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=20)

        for case in corpus():
            result = run(case)
            results.append({"args": case, "status": result.returncode, "stdout": text(result.stdout), "stderr": text(result.stderr)})
        receipt = json.loads(run(["engine", "self-test"]).stdout)
        implementation = receipt.pop("implementation")
    return results, receipt, implementation


def main():
    record = sys.argv[1:2] == ["--record"]
    binary = sys.argv[2] if record else sys.argv[1]
    results, receipt, implementation = observe(binary)
    # A dropped flag can make a shape complete and valid; such a run would
    # authenticate. The corpus must only ever contain rejected invocations.
    accepted = [r["args"] for r in results if r["args"] not in SAFE and r["status"] == 0]
    if accepted:
        print("Unexpectedly accepted; corpus must only contain rejected invocations:", accepted[:5])
        sys.exit(1)
    if record:
        with open(GOLDEN, "w", encoding="utf-8") as handle:
            json.dump({"note": "Synthetic invocations only; recorded from a Swift-engine chain before the Swift engine was retired.",
                       "cases": results, "selfTest": receipt}, handle, indent=1, ensure_ascii=False)
            handle.write("\n")
        print(f"Recorded {len(results)} invocations from the {implementation} engine to {GOLDEN}")
        return
    with open(GOLDEN, encoding="utf-8") as handle:
        golden = json.load(handle)
    failures = []
    expected = {json.dumps(case["args"]): case for case in golden["cases"]}
    if set(expected) != {json.dumps(r["args"]) for r in results}:
        failures.append("the corpus changed; re-record the golden and review the diff")
    for result in results:
        want = expected.get(json.dumps(result["args"]))
        if want and (want["status"], want["stdout"], want["stderr"]) != (result["status"], result["stdout"], result["stderr"]):
            failures.append(f"{result['args']}\n  expected: {want['status']} {want['stdout'][:200]!r} {want['stderr'][:300]!r}"
                            f"\n  actual:   {result['status']} {result['stdout'][:200]!r} {result['stderr'][:300]!r}")
    # The engine self-test must report the Rust engine and otherwise match the golden receipt.
    if implementation != "rust" or receipt != golden["selfTest"]:
        failures.append(f"engine self-test: {implementation} {receipt!r}, expected rust {golden['selfTest']!r}")
    ran = len(results) + 1
    if failures:
        print(f"{len(failures)} of {ran} invocations differ:")
        print("\n".join(failures[:40]))
        sys.exit(1)
    print(f"CLI parity: {ran} invocations identical to the golden record (stdout, stderr, exit status)")


if __name__ == "__main__":
    main()
