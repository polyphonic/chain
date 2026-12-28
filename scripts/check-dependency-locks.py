#!/usr/bin/env python3
"""Exercise clean dependency resolution without modifying the checkout's locks.

Each invocation uses disposable caches. Python also installs offline and proves
that a corrupted wheel is rejected; Swift proves stale requirements fail closed.
This checks resolution/integrity, not native execution or vulnerability status.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent


def run(args, *, cwd, env=None, failure=None):
    child = subprocess.Popen(list(map(str, args)), cwd=cwd, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, start_new_session=True)
    try:
        output, _ = child.communicate(timeout=600)
    except BaseException:
        os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
        raise
    result = subprocess.CompletedProcess(args, child.returncode, output)
    if failure:
        if result.returncode == 0 or failure not in result.stdout:
            raise RuntimeError(f"Expected {failure!r} from {args[0]}:\n{result.stdout}")
    elif result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}):\n{result.stdout}")
    return result.stdout


def copy(relative, destination):
    target = destination / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / relative, target)


def unchanged(path, original):
    if path.read_bytes() != original:
        raise RuntimeError(f"Lock drift: {path.name}")


def swift(work, triple):
    for relative in ("Package.swift", "Package.resolved",
                     "Tests/Consumer/Package.swift", "Tests/Consumer/Package.resolved"):
        copy(relative, work)
    # SwiftPM reads the local XCFramework metadata even during `resolve`.
    # Keep this source-only probe independent of an Xcode or Rust build.
    framework = work / "Artifacts/ChainRustEngine.xcframework"
    framework.mkdir(parents=True)
    (framework / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
        "AvailableLibraries": [{
            "LibraryIdentifier": "macos-arm64",
            "LibraryPath": "libChainRustEngine.a",
            "SupportedArchitectures": ["arm64"],
            "SupportedPlatform": "macos",
        }],
    }))
    env = dict(os.environ)
    options = ["--triple", triple] if triple else []
    packages = [work]
    if sys.platform == "darwin":
        packages.append(work / "Tests/Consumer")
    for index, package in enumerate(packages):
        lock = package / "Package.resolved"
        original = lock.read_bytes()
        command = ["swift", "package", "--package-path", package,
                   "--cache-path", work / f"cache-{index}", "--disable-dependency-cache",
                   "--force-resolved-versions", *options, "resolve"]
        run(command, cwd=work, env=env)
        unchanged(lock, original)
        pins = {p["identity"]: p["state"]["revision"] for p in json.loads(original)["pins"]}
        state = json.loads((package / ".build/workspace-state.json").read_text())
        resolved = {d["packageRef"]["identity"]: d["state"]["checkoutState"]["revision"]
                    for d in state["object"]["dependencies"]
                    if d["state"]["name"] == "sourceControlCheckout"}
        if resolved != pins:
            raise RuntimeError("Resolved checkout revisions do not match every committed pin")
        print(f"Swift {'root' if index == 0 else 'consumer'}: {len(pins)} exact revisions, lock unchanged", flush=True)
    manifest = work / "Package.swift"
    source = manifest.read_text()
    requirement = 'exact: "5.1.0"'
    if source.count(requirement) != 1:
        raise RuntimeError("Update the stale-lock probe for the current Crypto requirement")
    manifest.write_text(source.replace(requirement, 'exact: "0.0.0"'))
    run(["swift", "package", "--package-path", work, "--disable-dependency-cache",
         "--force-resolved-versions", *options, "resolve"], cwd=work, env=env,
        failure="automatic dependency resolution is disabled")
    unchanged(work / "Package.resolved", (ROOT / "Package.resolved").read_bytes())
    print("Swift stale requirement refused without rewriting the lock", flush=True)


def npm(work):
    for relative in (".", "Tests/host", "Tests/mcp-interop"):
        for filename in ("package.json", "package-lock.json"):
            copy(str(Path(relative) / filename), work)
    for package in (work, work / "Tests/host", work / "Tests/mcp-interop"):
        lock = package / "package-lock.json"
        original = lock.read_bytes()
        run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--cache", work / "npm-cache"], cwd=package)
        run(["npm", "ls", "--all", "--json"], cwd=package)
        unchanged(lock, original)
        print(f"npm {'root' if package == work else package.relative_to(work)}: clean locked install, complete dependency tree", flush=True)


def python(work, sdk):
    if sdk and (sys.version_info[:2] != (3, 12) or sys.platform != "darwin" or platform.machine() != "arm64"):
        raise RuntimeError("The SDK wheel lock supports CPython 3.12 on macOS arm64 only")
    requirements = [ROOT / "Tests/requirements-tui.txt", ROOT / "Tests/totp-interop/requirements.txt"]
    if sdk:
        requirements.append(ROOT / "Tests/host-python/requirements-macos-arm64-py312.txt")
    wheels = work / "wheels"
    wheels.mkdir()
    run([sys.executable, "-m", "venv", work / "venv"], cwd=work)
    interpreter = work / "venv/bin/python"
    args = [arg for req in requirements for arg in ("-r", req)]
    run([interpreter, "-m", "pip", "download", "--no-cache-dir", "--dest", wheels, *args], cwd=work)
    run([interpreter, "-m", "pip", "install", "--no-index", "--no-cache-dir", "--find-links", wheels, *args], cwd=work)
    run([interpreter, "-m", "pip", "check"], cwd=work)
    print(f"Python: {len(list(wheels.glob('*.whl')))} hashed wheels, offline install and dependency check passed", flush=True)
    wheel = next(wheels.glob("pyte-*.whl"))
    with wheel.open("ab") as output:
        output.write(b"synthetic-integrity-probe")
    run([interpreter, "-m", "pip", "install", "--no-index", "--no-cache-dir", "--force-reinstall",
         "--find-links", wheels, "-r", requirements[0]], cwd=work,
        failure="DO NOT MATCH THE HASHES")
    print("Python modified wheel refused by hash verification", flush=True)


def rust(work):
    copy("rust-toolchain.toml", work)
    for name in ("Cargo.toml", "Cargo.lock"):
        copy(name, work)
    for directory in ("core", "apple/chain-apple-library", "terminal/chain-tui", "windows/chain-windows"):
        shutil.copytree(ROOT / directory, work / directory, ignore=shutil.ignore_patterns("target"))
    lock = work / "Cargo.lock"
    original = lock.read_bytes()
    run(["cargo", "fetch", "--locked", "--manifest-path", work / "Cargo.toml"], cwd=work,
        env=dict(os.environ, CARGO_HOME=str(work / "cargo-cache")))
    unchanged(lock, original)
    print("Rust: clean locked registry fetch, Cargo.lock unchanged", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ecosystem", choices=["swift", "npm", "python", "rust"])
    parser.add_argument("--triple", help="Swift resolution target (does not execute target binaries)")
    parser.add_argument("--python-sdk", action="store_true", help="Include the macOS arm64 CPython 3.12 SDK lock")
    args = parser.parse_args()
    if args.triple and args.ecosystem != "swift":
        parser.error("--triple applies only to Swift")
    if args.python_sdk and args.ecosystem != "python":
        parser.error("--python-sdk applies only to Python")
    locks = [ROOT / p for p in ("Package.resolved", "Tests/Consumer/Package.resolved", "Cargo.lock",
                               "package-lock.json", "Tests/host/package-lock.json", "Tests/mcp-interop/package-lock.json", "Tests/requirements-tui.txt",
                               "Tests/totp-interop/requirements.txt", "Tests/host-python/requirements-macos-arm64-py312.txt")]
    before = {path: hashlib.sha256(path.read_bytes()).digest() for path in locks}
    with tempfile.TemporaryDirectory(prefix="chain-lock-proof-") as directory:
        work = Path(directory)
        if args.ecosystem == "swift":
            swift(work, args.triple)
        elif args.ecosystem == "python":
            python(work, args.python_sdk)
        else:
            {"npm": npm, "rust": rust}[args.ecosystem](work)
    if any(hashlib.sha256(path.read_bytes()).digest() != digest for path, digest in before.items()):
        raise RuntimeError("Checkout lock changed during proof; inspect concurrent edits")
    print("All checkout locks preserved byte-for-byte", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
