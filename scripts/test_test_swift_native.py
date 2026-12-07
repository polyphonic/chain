"""Focused, synthetic tests for the direct native XCTest runner (no Swift tests)."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, call, patch
import json

SCRIPT = Path(__file__).with_name("test-swift-native.py")
spec = importlib.util.spec_from_file_location("native_runner", SCRIPT)
assert spec is not None and spec.loader is not None
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class NativeRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="chain-runtime-unit-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.resource = self.root / "swiftly/usr/lib/swift"
        self.runtime = self.root / "swiftly/usr/lib/swift/macosx-runtime"
        self.resource.mkdir(parents=True)
        self.runtime.mkdir(parents=True)
        self.xctest = self.root / "Xcode.app/Contents/Developer/usr/bin/xctest"
        self.xctest.parent.mkdir(parents=True)
        self.xctest.touch()
        self.framework = self.root / "Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/Library/Frameworks"
        (self.framework / "XCTest.framework").mkdir(parents=True)
        (self.framework / "XCTest.framework/XCTest").touch()
        self.target = json.dumps({"paths": {
            "runtimeResourcePath": str(self.resource),
            "runtimeLibraryPaths": [str(self.runtime)],
        }})

    def discovery(self):
        return patch.object(runner.subprocess, "check_output", side_effect=[self.target, str(self.xctest)])

    def test_swiftly_testing_library_outside_reported_runtime_path_is_first(self):
        testing = self.resource / "macosx/testing"
        testing.mkdir(parents=True)
        (testing / "libTesting.dylib").touch()
        env = {"DYLD_LIBRARY_PATH": "/previous/lib", "DYLD_FRAMEWORK_PATH": "/previous/frameworks"}
        with self.discovery():
            executable = runner.test_runtime(env)
        self.assertEqual(executable, str(self.xctest))
        self.assertEqual(env["DYLD_LIBRARY_PATH"].split(":"),
                         [str(testing), str(self.runtime), str(self.framework.parent / "usr/lib"), "/previous/lib"])
        self.assertEqual(env["DYLD_FRAMEWORK_PATH"].split(":"),
                         [str(self.framework), "/previous/frameworks"])

    def test_reported_runtime_library_path_works_for_apple_compiler(self):
        (self.runtime / "libTesting.dylib").touch()
        env = {}
        with self.discovery():
            runner.test_runtime(env)
        self.assertEqual(env["DYLD_LIBRARY_PATH"], str(self.runtime) + ":" + str(self.framework.parent / "usr/lib"))

    def test_missing_testing_library_fails_before_launch_with_toolchain_guidance(self):
        with self.discovery():
            with self.assertRaisesRegex(runner.RunnerError, "libTesting.dylib.*same Swift"):
                runner.test_runtime({})

    def test_matching_xcode_compiler_uses_testing_framework(self):
        apple_resource = self.root / "Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift"
        apple_resource.mkdir(parents=True)
        (self.framework / "Testing.framework").mkdir()
        (self.framework / "Testing.framework/Testing").touch()
        self.target = json.dumps({"paths": {
            "runtimeResourcePath": str(apple_resource),
            "runtimeLibraryPaths": [str(self.runtime)],
        }})
        env = {}
        with self.discovery():
            runner.test_runtime(env)
        self.assertEqual(env["DYLD_FRAMEWORK_PATH"], str(self.framework))
        self.assertEqual(env["DYLD_LIBRARY_PATH"], str(self.runtime) + ":" + str(self.framework.parent / "usr/lib"))

    def test_swiftly_cannot_fall_back_to_xcode_testing_framework(self):
        (self.framework / "Testing.framework").mkdir()
        (self.framework / "Testing.framework/Testing").touch()
        with self.discovery():
            with self.assertRaisesRegex(runner.RunnerError, "libTesting.dylib"):
                runner.test_runtime({})

    def test_command_line_tools_without_xctest_fails_actionably(self):
        (self.runtime / "libTesting.dylib").touch()
        with patch.object(runner.subprocess, "check_output", side_effect=[self.target, subprocess.CalledProcessError(1, "xcrun")]):
            with self.assertRaisesRegex(runner.RunnerError, "select a full Xcode"):
                runner.test_runtime({})

    def test_missing_matching_xctest_framework_fails(self):
        (self.runtime / "libTesting.dylib").touch()
        (self.framework / "XCTest.framework/XCTest").unlink()
        with self.discovery():
            with self.assertRaisesRegex(runner.RunnerError, "XCTest.framework missing"):
                runner.test_runtime({})

    def test_all_bundles_run_in_order_with_deadlines_and_live_output(self):
        for name in ("Z.xctest", "A.xctest"):
            (self.root / name).mkdir()
        children = [Mock(pid=123), Mock(pid=124)]
        for child in children:
            child.wait.return_value = 0
        with patch.object(runner, "test_runtime", return_value=str(self.xctest)), \
             patch.object(runner.subprocess, "Popen", side_effect=children) as popen:
            self.assertEqual(runner.run(self.root), 0)
        self.assertEqual([call.args[0][1] for call in popen.call_args_list],
                         [str(self.root.resolve() / "A.xctest"), str(self.root.resolve() / "Z.xctest")])
        for call, child in zip(popen.call_args_list, children):
            self.assertTrue(call.kwargs["start_new_session"])
            self.assertEqual(call.kwargs["env"]["CHAIN_OWNER_FIXTURE_BINARY"], str(self.root.resolve() / "ChainOwnerFixture"))
            child.wait.assert_called_once_with(timeout=180)

    def test_failed_bundle_stops_without_skipping_or_running_later_bundle(self):
        for name in ("A.xctest", "B.xctest"):
            (self.root / name).mkdir()
        child = Mock(pid=123)
        child.wait.return_value = 7
        with patch.object(runner, "test_runtime", return_value=str(self.xctest)), \
             patch.object(runner.subprocess, "Popen", return_value=child) as popen:
            self.assertEqual(runner.run(self.root), 7)
        popen.assert_called_once()

    def test_cancellation_reaps_separate_test_process_group(self):
        (self.root / "A.xctest").mkdir()
        child = Mock(pid=123)
        child.wait.side_effect = [SystemExit(143), 0]
        with patch.object(runner, "test_runtime", return_value=str(self.xctest)), \
             patch.object(runner.subprocess, "Popen", return_value=child), \
             patch.object(runner.os, "killpg") as killpg:
            with self.assertRaises(SystemExit):
                runner.run(self.root)
        killpg.assert_called_once_with(123, runner.signal.SIGTERM)
        self.assertEqual(child.wait.call_args_list[-1], call(timeout=3))

    def test_timeout_escalates_to_kill_after_grace_period(self):
        (self.root / "A.xctest").mkdir()
        child = Mock(pid=123)
        child.wait.side_effect = [subprocess.TimeoutExpired("xctest", 180),
                                  subprocess.TimeoutExpired("xctest", 5), 0]
        with patch.object(runner, "test_runtime", return_value=str(self.xctest)), \
             patch.object(runner.subprocess, "Popen", return_value=child), \
             patch.object(runner.os, "killpg") as killpg:
            self.assertEqual(runner.run(self.root), 1)
        self.assertEqual(killpg.call_args_list, [
            call(123, runner.signal.SIGTERM),
            call(123, runner.signal.SIGKILL),
        ])
        self.assertEqual(child.wait.call_count, 3)

    def test_timeout_terminates_process_group_and_does_not_start_next_bundle(self):
        for name in ("A.xctest", "B.xctest"):
            (self.root / name).mkdir()
        child = Mock(pid=123)
        child.wait.side_effect = [subprocess.TimeoutExpired("xctest", 180), 0]
        with patch.object(runner, "test_runtime", return_value=str(self.xctest)), \
             patch.object(runner.subprocess, "Popen", return_value=child) as popen, \
             patch.object(runner.os, "killpg") as killpg:
            self.assertEqual(runner.run(self.root), 1)
        popen.assert_called_once()
        killpg.assert_called_once_with(123, runner.signal.SIGTERM)
        self.assertEqual(child.wait.call_args_list[0].kwargs["timeout"], 180)
        self.assertEqual(child.wait.call_args_list[1].kwargs["timeout"], 5)


class NativeProofTests(unittest.TestCase):
    def test_required_executed_native_cases_pass(self):
        proof = runner.NativeProof()
        for name in proof.required:
            proof.observe(f"Test Case '-[SyntheticSuite {name}]' passed (0.01 seconds).")
        proof.observe('Executed 72 tests, with 0 failures (0 unexpected) in 1 seconds')
        proof.verify()

    def test_zero_tests_and_missing_native_cases_fail(self):
        for line in ('Executed 0 tests', 'Executed 72 tests'):
            proof = runner.NativeProof()
            proof.observe(line)
            with self.assertRaises(runner.RunnerError):
                proof.verify()

    def test_skip_fails_even_with_required_cases(self):
        for skipped in ("Test Case '-[Other testOptional]' skipped (0.001 seconds).", 'Executed 72 tests, with 1 test skipped'):
            proof = runner.NativeProof()
            for name in proof.required:
                proof.observe(f"Test Case '-[Suite {name}]' passed (0.1 seconds).")
            proof.observe('Executed 72 tests')
            proof.observe(skipped)
            with self.assertRaises(runner.RunnerError):
                proof.verify()


if __name__ == "__main__":
    unittest.main()
