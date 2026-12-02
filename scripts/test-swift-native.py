#!/usr/bin/env python3
"""Run compiled XCTest bundles directly, with per-bundle deadlines and live output.

Compilation is a separate CI step. Direct XCTest invocation makes native-test
hangs visible and preserves every test bundle; this runner skips no fixtures.
"""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading


class RunnerError(Exception):
    """A missing or inconsistent native test runtime."""


def test_runtime(env):
    """Find XCTest in the selected Xcode and Swift Testing in the active compiler."""
    try:
        target = json.loads(subprocess.check_output(["swift", "-print-target-info"], text=True))
        paths = target["paths"]
        runtime_paths = [Path(path) for path in paths["runtimeLibraryPaths"]]
        resource = Path(paths["runtimeResourcePath"])
    except (OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError) as error:
        raise RunnerError(f"Cannot inspect active swift -print-target-info: {error}") from error

    # runtimeLibraryPaths can omit the compiler's Testing library (notably in
    # Swiftly releases). The compiler's resource directory is the authoritative
    # toolchain location; only add existing directories, never another toolchain.
    candidates = [resource / "macosx/testing", resource / "macosx", resource,
                  *(path / "testing" for path in runtime_paths), *runtime_paths]
    testing_dir = next((path for path in candidates if (path / "libTesting.dylib").is_file()), None)

    try:
        xctest = Path(subprocess.check_output(["xcrun", "--find", "xctest"], text=True).strip())
    except (OSError, subprocess.CalledProcessError) as error:
        raise RunnerError("xctest unavailable in selected Xcode; select a full Xcode with xcode-select or DEVELOPER_DIR") from error
    if not xctest.is_file():
        raise RunnerError(f"Selected Xcode xctest executable is missing: {xctest}")

    # xctest is in Developer/usr/bin. Its matching XCTest framework lives in
    # the macOS platform of that same Xcode, not in the Swiftly toolchain.
    developer = xctest.parent.parent.parent
    frameworks = developer / "Platforms/MacOSX.platform/Developer/Library/Frameworks"
    if not (frameworks / "XCTest.framework/XCTest").is_file():
        raise RunnerError(f"XCTest.framework missing from selected Xcode: {frameworks}; select a full Xcode")
    if testing_dir is None:
        # Apple's compiler links the Testing.framework supplied by its Xcode.
        # A Swiftly compiler must never silently load Xcode's different build.
        apple_resource = developer / "Toolchains/XcodeDefault.xctoolchain/usr/lib/swift"
        if resource != apple_resource or not (frameworks / "Testing.framework/Testing").is_file():
            raise RunnerError(
                "Swift Testing runtime missing for active compiler: libTesting.dylib "
                f"not found in {', '.join(map(str, candidates))}. Use the same Swift "
                "toolchain for swift build --build-tests and this runner; install "
                "Swift Testing for macOS or select its matching full Xcode."
            )

    # Preserve the platform library path from the upstream loader fix, including
    # XCTest/Testing support libraries shipped outside the compiler directories.
    library_paths = [*([testing_dir] if testing_dir else []), *runtime_paths,
                     frameworks.parent / "usr/lib"]
    library_paths.extend(Path(path) for path in env.get("DYLD_LIBRARY_PATH", "").split(os.pathsep) if path)
    env["DYLD_LIBRARY_PATH"] = os.pathsep.join(dict.fromkeys(map(str, library_paths)))
    env["DYLD_FRAMEWORK_PATH"] = os.pathsep.join(
        [str(frameworks), *filter(None, env.get("DYLD_FRAMEWORK_PATH", "").split(os.pathsep))]
    )
    return str(xctest)


class NativeProof:
    """Bounded evidence from XCTest output, not its exit code alone."""
    required = {'testKeychainIntegrationWhenRequested', 'testDotenvxNativeIntegrationWhenRequested'}

    def __init__(self):
        self.passed = set()
        self.executed = False
        self.skipped = False

    def observe(self, line):
        if re.search(r'Executed [1-9][0-9]* tests?', line):
            self.executed = True
        if ('Test Case ' in line and ' skipped ' in line) or re.search(r'\b[1-9][0-9]* (?:tests? )?skipped\b', line):
            self.skipped = True
        if 'Test Case ' in line and ' passed ' in line:
            self.passed.update(name for name in self.required if re.search(r'\b' + name + r'\b', line))

    def verify(self):
        if not self.executed or self.skipped or self.passed != self.required:
            raise RunnerError('Native proof incomplete: require executed tests, no skips, and passing Keychain/dotenvx integration cases')
        print('Native integration proof verified: executed tests, zero skips, Keychain and dotenvx passed', flush=True)


def run(binary_dir, require_native=False):
    binary_dir = Path(binary_dir).resolve()
    bundles = sorted(binary_dir.glob("*.xctest"))
    if not bundles:
        raise RunnerError("No compiled XCTest bundles; run swift build --build-tests first")
    env = dict(os.environ, NSUnbufferedIO="YES", CHAIN_OWNER_FIXTURE_BINARY=str(binary_dir / "ChainOwnerFixture"))
    xctest = test_runtime(env)
    proof = NativeProof()
    for bundle in bundles:
        print(f"Running {bundle.name}", flush=True)
        output = {'stdout': subprocess.PIPE, 'stderr': subprocess.STDOUT, 'text': True} if require_native else {}
        child = subprocess.Popen([xctest, str(bundle)], env=env, start_new_session=True, **output)
        reader = None
        if require_native:
            assert child.stdout is not None
            stream = child.stdout
            def relay():
                for line in stream:
                    print(line, end='', flush=True)
                    proof.observe(line)
            reader = threading.Thread(target=relay, daemon=True)
            reader.start()
        try:
            status = child.wait(timeout=180)
        except subprocess.TimeoutExpired:
            print(f"Timed out in {bundle.name}; terminating its synthetic fixture processes", flush=True)
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
            return 1
        except BaseException:
            # The caller may cancel CI while XCTest owns a separate process group.
            # Reap that group before the outer orchestrator restores the Keychain.
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
            raise
        if reader:
            reader.join(timeout=5)
            if reader.is_alive():
                raise RunnerError('Native output pipe remained open after XCTest exit')
        if status:
            return status
    if require_native:
        proof.verify()
    return 0


if __name__ == "__main__":
    def interrupted(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        arguments = [arg for arg in sys.argv[1:] if arg != '--require-native']
        sys.exit(run(arguments[0] if arguments else ".build/debug", require_native='--require-native' in sys.argv[1:]))
    except RunnerError as error:
        sys.exit(str(error))
