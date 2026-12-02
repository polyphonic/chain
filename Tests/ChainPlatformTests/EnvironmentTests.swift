import XCTest
import ChainCore
@testable import ChainCLI

final class EnvironmentTests: XCTestCase {
    func testRecoveryAtEveryCommitBoundaryAndMovedProject() throws {
        let fm = FileManager.default
        for point in EnvironmentFiles.Checkpoint.allCases {
            let root = fm.temporaryDirectory.appendingPathComponent("chain-env-boundary-" + UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            defer { try? fm.removeItem(at: root) }
            let project = root.appendingPathComponent("project")
            try fm.createDirectory(at: project, withIntermediateDirectories: false)
            let file = project.appendingPathComponent(".env"), original = Data("HELLO=synthetic\n".utf8)
            try original.write(to: file)
            let script = root.appendingPathComponent("engine.sh")
            // A process double verifies transaction ordering, not upstream encryption.
            try Data("""
            case "$1" in
              encrypt) printf 'DOTENV_PUBLIC_KEY=synthetic\\nHELLO=encrypted:synthetic\\n' > .env
                       printf 'DOTENV_PRIVATE_KEY=synthetic\\n' > .env.keys ;;
              native) rm .env.keys ;;
              run) test ! -e .env.keys ;;
              *) exit 1 ;;
            esac
            """.utf8).write(to: script)
            let runner = ToolRunner(executable: URL(fileURLWithPath: "/bin/sh"), prefix: [script.path])
            XCTAssertThrowsError(try EnvironmentFiles.encrypt(file, runner: runner) { reached in
                if reached == point { throw ChainError.storageFailure }
            })
            if point != .committed { XCTAssertEqual(try Data(contentsOf: file), original) }
            let moved = root.appendingPathComponent("moved-project")
            try fm.moveItem(at: project, to: moved)
            let stage = try XCTUnwrap(fm.contentsOfDirectory(at: moved, includingPropertiesForKeys: nil)
                .first { $0.lastPathComponent.hasPrefix(".chain-env-") })
            XCTAssertEqual(try EnvironmentFiles.recoveryStatus(stage).status, point == .committed ? "already-committed" : "resumable")
            try EnvironmentFiles.resume(stage, runner: runner)
            let target = moved.appendingPathComponent(".env")
            XCTAssertNoThrow(try EnvironmentFiles.requireNativeCiphertext(target))
            XCTAssertFalse(fm.fileExists(atPath: stage.path))
            XCTAssertEqual(Set(try fm.contentsOfDirectory(atPath: moved.path)), [".env", ".chain-env.lock"])
        }
    }
    func testRecoveryNeverOverwritesAnEditMadeAfterVerification() throws {
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-edit-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env"), edited = Data("HELLO=synthetic-edited\n".utf8)
        try Data("HELLO=synthetic\n".utf8).write(to: file)
        let script = root.appendingPathComponent("engine.sh")
        try Data("if [ \"$1\" = encrypt ]; then printf 'DOTENV_PUBLIC_KEY=synthetic\\nHELLO=encrypted:synthetic\\n' > .env; fi\n".utf8).write(to: script)
        let runner = ToolRunner(executable: URL(fileURLWithPath: "/bin/sh"), prefix: [script.path])
        XCTAssertThrowsError(try EnvironmentFiles.encrypt(file, runner: runner) { point in
            if point == .verified { try edited.write(to: file) }
        }) { XCTAssertEqual($0 as? ChainError, .conflict) }
        XCTAssertEqual(try Data(contentsOf: file), edited)
    }
    func testDanglingFallbackKeySymlinkIsRejected() throws {
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-link-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env")
        try Data("DOTENV_PUBLIC_KEY=synthetic\nHELLO=encrypted:synthetic\n".utf8).write(to: file)
        try fm.createSymbolicLink(at: root.appendingPathComponent(".env.keys"), withDestinationURL: root.appendingPathComponent("missing"))
        XCTAssertThrowsError(try EnvironmentFiles.requireNativeCiphertext(file))
    }
    func testDiscoveryHonorsMonorepoBoundariesAndSymlinks() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("chain-env-test-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        for path in [".env", ".env.example", ".env.example.local", ".env.keys", ".env.keys.backup", "apps/web/.env.local", "apps/api/.env", "node_modules/pkg/.env", ".git/.env"] {
            let file = root.appendingPathComponent(path)
            try fm.createDirectory(at: file.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("HELLO=world\n".utf8).write(to: file)
        }
        try fm.createSymbolicLink(at: root.appendingPathComponent(".env.link"), withDestinationURL: root.appendingPathComponent(".env"))
        XCTAssertEqual(try EnvironmentFiles.candidates(root: root, recursive: false).count, 1)
        XCTAssertEqual(try EnvironmentFiles.candidates(root: root, recursive: true).count, 3)
    }
    func testFailedDependencyLeavesOriginalUntouched() throws {
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-fail-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env"), data = Data("HELLO=synthetic\n".utf8)
        try data.write(to: file)
        XCTAssertThrowsError(try EnvironmentFiles.encrypt(file, runner: ToolRunner(executable: URL(fileURLWithPath: "/usr/bin/false"), prefix: [])))
        XCTAssertEqual(try Data(contentsOf: file), data)
        XCTAssertTrue(fm.fileExists(atPath: root.appendingPathComponent(".chain-env.lock").path))
        // A retained inode is not a held lock: OS locks release on exit/failure.
        XCTAssertNoThrow(try EnvironmentFiles.locked(root) {})
    }
    func testPlaintextKeyFallbackIsRejectedAndRetainedForRecovery() throws {
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-fallback-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env"), original = Data("HELLO=synthetic\n".utf8)
        try original.write(to: file)
        let script = root.appendingPathComponent("fake-engine.sh")
        // Only a test double: emulate upstream's native-unavailable file fallback.
        try Data("printf 'DOTENV_PRIVATE_KEY=synthetic-recovery-only\\n' > .env.keys\n".utf8).write(to: script)
        let runner = ToolRunner(executable: URL(fileURLWithPath: "/bin/sh"), prefix: [script.path])
        XCTAssertThrowsError(try EnvironmentFiles.encrypt(file, runner: runner))
        XCTAssertEqual(try Data(contentsOf: file), original)
        let retained = try fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil).filter { $0.lastPathComponent.hasPrefix(".chain-env-") }
        XCTAssertEqual(retained.count, 1)
        XCTAssertTrue(fm.fileExists(atPath: retained[0].appendingPathComponent(".env.keys").path))
        let mode = try fm.attributesOfItem(atPath: retained[0].path)[.posixPermissions] as? NSNumber
        XCTAssertEqual(mode?.intValue, 0o700)
    }
    func testDotenvxNativeIntegrationWhenRequested() throws {
        guard ProcessInfo.processInfo.environment["CHAIN_DOTENVX_INTEGRATION"] == "1" else {
            throw XCTSkip("Set CHAIN_DOTENVX_INTEGRATION=1 with dotenvx and a disposable unlocked Keychain")
        }
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-native-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env")
        try Data("CHAIN_FIXTURE=synthetic-only\n".utf8).write(to: file)
        try EnvironmentFiles.encrypt(file, runner: ToolRunner.dotenvx())
        let result = try String(contentsOf: file, encoding: .utf8)
        XCTAssertTrue(result.contains("encrypted:"))
        XCTAssertFalse(result.contains("synthetic-only"))
        XCTAssertFalse(fm.fileExists(atPath: root.appendingPathComponent(".env.keys").path))
        XCTAssertEqual(Set(try fm.contentsOfDirectory(atPath: root.path)), [".env", ".chain-env.lock"])
        let node = try XCTUnwrap(ProcessInfo.processInfo.environment["CHAIN_NODE_BINARY"])
        let runner = try ToolRunner.dotenvx()
        for path in ["apps/web/.env.local", "apps/api/.env", "apps/api/.env.production", "packages/config/.env"] {
            let target = root.appendingPathComponent(path)
            try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("CHAIN_FIXTURE=synthetic-only\n".utf8).write(to: target)
            try EnvironmentFiles.encrypt(target, runner: runner)
            try runner.quiet(["run", "--strict", "-f", target.path, "--", node, "-e", "if(process.env.CHAIN_FIXTURE !== 'synthetic-only') process.exit(1)"], directory: root)
            XCTAssertThrowsError(try EnvironmentFiles.encrypt(target, runner: runner))
        }
        XCTAssertEqual(try EnvironmentFiles.candidates(root: root, recursive: true).count, 5)
        XCTAssertTrue(try EnvironmentFiles.candidates(root: root, recursive: true).allSatisfy { $0.status == "already-encrypted" })
        let mixed = root.appendingPathComponent("apps/api")
        // Upstream native pull retains Keychain custody and writes a recovery keyfile.
        // Use it only inside this disposable fixture to prove multi-key migration.
        for name in [".env", ".env.production"] {
            try runner.quiet(["native", "pull", "-f", name], directory: mixed)
        }
        XCTAssertThrowsError(try EnvironmentFiles.requireNativeCiphertext(mixed.appendingPathComponent(".env")))
        let migrated = try EnvironmentFiles.migrate([mixed.appendingPathComponent(".env"), mixed.appendingPathComponent(".env.production")], runner: runner)
        XCTAssertEqual(migrated.count, 2)
        XCTAssertTrue(migrated.allSatisfy { $0.status == "native-migration-verified" })
        XCTAssertNoThrow(try EnvironmentFiles.requireNativeCiphertext(mixed.appendingPathComponent(".env")))
        XCTAssertEqual(try EnvironmentFiles.migrate([mixed.appendingPathComponent(".env"), mixed.appendingPathComponent(".env.production")], runner: runner).count, 2)
    }
    func testRuntimeRejectsPlaintextAndFileKeyFallback() throws {
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-runtime-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env")
        try Data("HELLO=plaintext\n".utf8).write(to: file)
        XCTAssertThrowsError(try EnvironmentFiles.requireNativeCiphertext(file))
        // This verifies preflight only; the real engine must validate ciphertext.
        try Data("DOTENV_PUBLIC_KEY=test\nHELLO=encrypted:fixture\n".utf8).write(to: file)
        XCTAssertNoThrow(try EnvironmentFiles.requireNativeCiphertext(file))
        try Data("DOTENV_PRIVATE_KEY=synthetic\n".utf8).write(to: root.appendingPathComponent(".env.keys"))
        XCTAssertThrowsError(try EnvironmentFiles.requireNativeCiphertext(file))
    }
    func testRecoveryPreservesChangedOriginalAndRejectsConcurrentWriters() throws {
        let fm = FileManager.default, root = fm.temporaryDirectory.appendingPathComponent("chain-env-recovery-" + UUID().uuidString)
        try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: root) }
        let file = root.appendingPathComponent(".env"), original = Data("HELLO=synthetic\n".utf8)
        try original.write(to: file)
        let runner = ToolRunner(executable: URL(fileURLWithPath: "/usr/bin/false"), prefix: [])
        XCTAssertThrowsError(try EnvironmentFiles.encrypt(file, runner: runner))
        let stage = try XCTUnwrap(fm.contentsOfDirectory(at: root, includingPropertiesForKeys: nil).first { $0.lastPathComponent.hasPrefix(".chain-env-") })
        XCTAssertEqual(try EnvironmentFiles.recoveryStatus(stage).status, "resumable")
        try EnvironmentFiles.locked(root) {
            XCTAssertThrowsError(try EnvironmentFiles.encrypt(file, runner: runner))
            XCTAssertThrowsError(try EnvironmentFiles.resume(stage, runner: runner))
        }
        let changed = Data("HELLO=synthetic-changed\n".utf8); try changed.write(to: file)
        XCTAssertEqual(try EnvironmentFiles.recoveryStatus(stage).status, "original-changed")
        XCTAssertThrowsError(try EnvironmentFiles.resume(stage, runner: runner))
        XCTAssertEqual(try Data(contentsOf: file), changed)
        XCTAssertTrue(fm.fileExists(atPath: stage.path))
    }
}
