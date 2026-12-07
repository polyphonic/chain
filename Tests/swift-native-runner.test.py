"""Exercise the native runner with real Mach-O dependencies, without a Swift build."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform == "darwin", "Mach-O runtime proof requires macOS")
class NativeRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="chain-runner-proof-")
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        cls.products = cls.root / "products"
        (cls.products / "SyntheticTests.xctest").mkdir(parents=True)
        runtime = cls.root / "Synthetic Toolchain/usr/lib/swift/macosx"
        testing = runtime / "testing"
        existing = cls.root / "existing-runtime"
        for directory in (testing, existing):
            directory.mkdir(parents=True)
        clang = subprocess.check_output(["xcrun", "--find", "clang"], text=True).strip()
        sdk = subprocess.check_output(["xcrun", "--sdk", "macosx", "--show-sdk-path"], text=True).strip()
        for directory, name, symbol in (
            (testing, "Testing", "synthetic_testing"),
            (existing, "ExistingRuntime", "synthetic_existing"),
        ):
            source = cls.root / (name + ".c")
            source.write_text(f"int {symbol}(void) {{ return 42; }}\n")
            subprocess.run([clang, "-isysroot", sdk, "-dynamiclib", str(source), "-install_name",
                            f"@rpath/lib{name}.dylib", "-o", str(directory / f"lib{name}.dylib")], check=True)
        source = cls.root / "runner.c"
        source.write_text('''#include <stdio.h>
#include <stdlib.h>
int synthetic_testing(void);
int synthetic_existing(void);
int main(int argc, char **argv) {
    if (argc != 2 || synthetic_testing() != 42 || synthetic_existing() != 42) return 99;
    puts("Synthetic native dependencies loaded");
    const char *status = getenv("CHAIN_SYNTHETIC_RUNNER_STATUS");
    return status ? atoi(status) : 0;
}
''')
        developer = cls.root / "Synthetic Xcode.app/Contents/Developer"
        runner = developer / "usr/bin/xctest"
        runner.parent.mkdir(parents=True)
        framework = developer / "Platforms/MacOSX.platform/Developer/Library/Frameworks/XCTest.framework"
        framework.mkdir(parents=True)
        (framework / "XCTest").touch()
        subprocess.run([clang, "-isysroot", sdk, str(source), "-L" + str(testing), "-lTesting",
                        "-L" + str(existing), "-lExistingRuntime", "-o", str(runner)], check=True)
        tools = cls.root / "tools"
        tools.mkdir()
        # Stub tool discovery only. The launched executable and both dynamic
        # libraries are real: missing loader paths fail before main() runs.
        commands = {
            "swift": "print(" + repr(json.dumps({"paths": {
                "runtimeLibraryPaths": [str(runtime)],
                "runtimeResourcePath": str(runtime.parent),
            }})) + ")\n",
            "xcrun": "import sys\n" +
                      "if sys.argv[1:] == ['--find', 'xctest']: print(" + repr(str(runner)) + ")\n" +
                      "elif sys.argv[1:] == ['--sdk', 'macosx', '--show-sdk-platform-path']: print(" + repr(str(cls.root / "MacOSX.platform")) + ")\n" +
                      "else: sys.exit(2)\n",
        }
        for name, body in commands.items():
            path = tools / name
            path.write_text("#!" + sys.executable + "\n" + body)
            path.chmod(0o755)
        cls.environment = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
                               DYLD_LIBRARY_PATH=str(existing))
        cls.script = Path(__file__).resolve().parents[1] / "scripts/test-swift-native.py"

    def run_bundle(self, status=0):
        return subprocess.run([sys.executable, str(self.script), str(self.products)],
                              env=dict(self.environment, CHAIN_SYNTHETIC_RUNNER_STATUS=str(status)),
                              capture_output=True, text=True, timeout=30)

    def test_custom_toolchain_and_existing_runtime_both_load(self):
        result = self.run_bundle()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Synthetic native dependencies loaded", result.stdout)

    def test_native_bundle_failure_is_propagated(self):
        result = self.run_bundle(status=7)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
