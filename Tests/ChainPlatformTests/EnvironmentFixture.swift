// Migration experiments run only against disposable test fixtures.
import Foundation
import ChainCore
import ChainApple
import Darwin
import CryptoKit

struct EnvironmentPlan: Codable {
    let path: String
    let status: String
}
struct EnvironmentMigration: Codable {
    let path: String
    let status: String
}

enum EnvironmentFiles {
    enum Checkpoint: CaseIterable { case staged, encrypted, migrated, verified, committed }
    struct RecoveryManifest: Codable {
        let version: Int
        let filename: String
        let originalSHA256: String
    }
    struct RecoveryStatus: Codable {
        let stage: String
        let file: String
        let status: String
    }
    private static func validatePath(_ url: URL) throws {
        guard url.isFileURL, !url.path(percentEncoded: false).unicodeScalars.contains(where: { $0.value == 0 }) else { throw ChainError.invalidInput }
    }
    static func locked<T>(_ parent: URL, body: () throws -> T) throws -> T {
        try validatePath(parent)
        let lock = parent.appendingPathComponent(".chain-env.lock")
        let fd = open(lock.path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard fd >= 0 else { throw ChainError.conflict }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == getuid(), info.st_nlink == 1, info.st_mode & 0o077 == 0,
              flock(fd, LOCK_EX | LOCK_NB) == 0 else { throw ChainError.conflict }
        defer { flock(fd, LOCK_UN) }
        // Keep the inode: unlinking a lock lets concurrent writers lock different files.
        return try body()
    }
    private static func hash(_ bytes: Data) -> String { SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined() }
    static func migrate(_ files: [URL], runner: ToolRunner) throws -> [EnvironmentMigration] {
        guard !files.isEmpty, files.count <= 1000 else { throw ChainError.invalidInput }
        let groups = Dictionary(grouping: files) { $0.deletingLastPathComponent() }
        var results: [EnvironmentMigration] = []
        for parent in groups.keys.sorted(by: { $0.path < $1.path }) {
            let group = groups[parent]!.sorted { $0.path < $1.path }
            try locked(parent) {
                // Migrate all keys in the directory before checking file custody:
                // upstream native up removes only the key for the selected file.
                for file in group {
                    let text = String(decoding: try regularBytes(file), as: UTF8.self)
                    guard text.contains("DOTENV_PUBLIC_KEY"), text.contains("encrypted:") else { throw ChainError.invalidInput }
                }
                for file in group { try runner.quiet(["native", "up", "-f", file.lastPathComponent], directory: parent) }
                for file in group {
                    try requireNativeCiphertext(file)
                    try runner.quiet(["run", "--strict", "--no-armor", "--no-1password", "--no-bitwarden", "-f", file.lastPathComponent, "--", "/usr/bin/true"], directory: parent)
                    results.append(EnvironmentMigration(path: file.path, status: "native-migration-verified"))
                }
            }
        }
        return results
    }
    private static func regularBytes(_ url: URL, limit: Int = 1_048_576) throws -> Data {
        try RegularInputFile.read(url, limit: limit)
    }
    private static func sync(_ url: URL, directory: Bool = false) throws {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (directory ? O_DIRECTORY : 0))
        guard fd >= 0 else { throw ChainError.storageFailure }
        defer { close(fd) }
        guard fsync(fd) == 0 else { throw ChainError.storageFailure }
    }
    static let excluded: Set<String> = ["node_modules", ".git", ".next", ".turbo", ".build", "dist", "build", "vendor"]
    static func requireNativeCiphertext(_ file: URL) throws {
        guard let source = String(data: try regularBytes(file), encoding: .utf8) else { throw ChainError.invalidInput }
        guard source.contains("DOTENV_PUBLIC_KEY"), source.contains("encrypted:") else { throw ChainError.invalidInput }
        let keys = file.deletingLastPathComponent().appendingPathComponent(".env.keys")
        var info = stat()
        if lstat(keys.path, &info) == 0 {
            guard let text = String(data: try regularBytes(keys), encoding: .utf8) else { throw ChainError.invalidInput }
            let rows = text.split(separator: "\n")
            guard rows.allSatisfy({ let line = $0.trimmingCharacters(in: .whitespaces); return line.isEmpty || line.hasPrefix("#") })
            else { throw ChainError.conflict }
        } else if errno != ENOENT { throw ChainError.invalidInput }
    }
    static func candidates(root: URL, recursive: Bool, deadline: ContinuousClock.Instant? = nil,
                           checkpoint: () throws -> Void = {}) throws -> [EnvironmentPlan] {
        let deadline = deadline ?? .now + .seconds(30)
        func check() throws {
            guard !Task.isCancelled else { throw ChainError.cancelled }
            guard ContinuousClock.now < deadline else { throw ChainError.expired }
            try checkpoint()
        }
        try check(); try validatePath(root)
        var info = stat()
        guard lstat(root.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFDIR else { throw ChainError.invalidInput }
        var failed = false
        // Iterate rather than materializing every directory's complete contents.
        guard let entries = FileManager.default.enumerator(at: root,
            includingPropertiesForKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey],
            options: [], errorHandler: { _, _ in failed = true; return false }) else { throw ChainError.invalidInput }
        var rows: [EnvironmentPlan] = [], visited = 0, bytes = 0
        while let url = entries.nextObject() as? URL {
            try check(); visited += 1
            guard visited <= 10_000 else { throw ChainError.invalidInput }
            let values = try url.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey, .isRegularFileKey])
            if values.isSymbolicLink == true { entries.skipDescendants(); continue }
            let name = url.lastPathComponent
            if values.isDirectory == true {
                if !recursive || excluded.contains(name) || name.hasPrefix(".") { entries.skipDescendants(); continue }
                guard entries.level < 32 else { throw ChainError.invalidInput }
            } else if values.isRegularFile == true, name == ".env" || name.hasPrefix(".env.") {
                let parts = Set(name.split(separator: ".").map(String.init))
                if !parts.isDisjoint(with: ["keys", "example", "sample", "template", "vault"]) { continue }
                guard rows.count < 1000 else { throw ChainError.invalidInput }
                let data = try regularBytes(url, limit: min(1_048_576, 16 * 1024 * 1024 - bytes))
                bytes += data.count
                try check()
                let source = String(decoding: data, as: UTF8.self)
                rows.append(EnvironmentPlan(path: url.path, status: source.contains("DOTENV_PUBLIC_KEY") || source.contains("encrypted:") ? "already-encrypted" : "plaintext"))
            }
        }
        try check()
        guard !failed else { throw ChainError.invalidInput }
        return rows.sorted { $0.path < $1.path }
    }

    /// Stages beside the original and explicitly migrates a staged file key to
    /// native custody. Failed migration retains recovery material and the original.
    static func encrypt(_ file: URL, runner: ToolRunner, checkpoint: ((Checkpoint) throws -> Void)? = nil) throws {
        try locked(file.deletingLastPathComponent()) { try encryptLocked(file, runner: runner, checkpoint: checkpoint) }
    }
    private static func encryptLocked(_ file: URL, runner: ToolRunner, checkpoint: ((Checkpoint) throws -> Void)?) throws {
        let fm = FileManager.default
        let parent = file.deletingLastPathComponent()
        var info = stat()
        guard lstat(file.path, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_nlink == 1,
              info.st_size <= 1_048_576 else { throw ChainError.invalidInput }
        let original = try regularBytes(file)
        let source = String(decoding: original, as: UTF8.self)
        guard !source.contains("DOTENV_PUBLIC_KEY"), !source.contains("encrypted:") else { throw ChainError.conflict }
        let stage = parent.appendingPathComponent(".chain-env-" + UUID().uuidString)
        try fm.createDirectory(at: stage, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        let staged = stage.appendingPathComponent(file.lastPathComponent)
        try original.write(to: staged, options: .withoutOverwriting)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: staged.path)
        let manifest = RecoveryManifest(version: 1, filename: file.lastPathComponent, originalSHA256: hash(original))
        try Codec.encode(manifest).write(to: stage.appendingPathComponent("recovery.json"), options: .withoutOverwriting)
        try sync(staged); try sync(stage.appendingPathComponent("recovery.json"))
        try sync(stage, directory: true); try sync(parent, directory: true)
        try checkpoint?(.staged)
        // dotenvx 2.38 chooses file custody without a TTY. Explicitly migrate
        // the private staged key; only verified native custody may be committed.
        try runner.quiet(["encrypt", "--no-armor", "-f", staged.lastPathComponent], directory: stage)
        try checkpoint?(.encrypted)
        let keys = stage.appendingPathComponent(".env.keys")
        if fm.fileExists(atPath: keys.path) {
            try runner.quiet(["native", "up", "-f", staged.lastPathComponent], directory: stage)
        }
        try requireNativeCiphertext(staged)
        try checkpoint?(.migrated)
        let encrypted = try regularBytes(staged)
        guard String(decoding: encrypted, as: UTF8.self).contains("DOTENV_PUBLIC_KEY") else { throw ChainError.storageFailure }
        try runner.quiet(["run", "--strict", "--no-armor", "--no-1password", "--no-bitwarden", "-f", staged.lastPathComponent, "--", "/usr/bin/true"], directory: stage)
        try sync(staged); try sync(stage, directory: true)
        try checkpoint?(.verified)
        guard try regularBytes(file) == original else { throw ChainError.conflict }
        try encrypted.write(to: file, options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        try sync(file); try sync(parent, directory: true)
        try checkpoint?(.committed)
        try fm.removeItem(at: stage)
        try sync(parent, directory: true)
    }

    static func recoveryStatus(_ stage: URL) throws -> RecoveryStatus {
        let manifest = try recoveryManifest(stage)
        let target = stage.deletingLastPathComponent().appendingPathComponent(manifest.filename)
        let original = try regularBytes(target)
        let staged = try regularBytes(stage.appendingPathComponent(manifest.filename))
        let status = original == staged && String(decoding: staged, as: UTF8.self).contains("encrypted:") ? "already-committed" :
            hash(original) == manifest.originalSHA256 ? "resumable" : "original-changed"
        return RecoveryStatus(stage: stage.path, file: manifest.filename, status: status)
    }
    private static func recoveryManifest(_ stage: URL) throws -> RecoveryManifest {
        try validatePath(stage)
        var info = stat()
        guard stage.lastPathComponent.hasPrefix(".chain-env-"),
              UUID(uuidString: String(stage.lastPathComponent.dropFirst(11))) != nil,
              lstat(stage.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o077 == 0 else { throw ChainError.invalidInput }
        let manifest = try Codec.decode(RecoveryManifest.self, regularBytes(stage.appendingPathComponent("recovery.json"), limit: 4096))
        guard manifest.version == 1, manifest.filename == ".env" || manifest.filename.hasPrefix(".env."),
              !manifest.filename.unicodeScalars.contains(where: { $0.value == 0 || $0.value == 47 }),
              manifest.originalSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
        else { throw ChainError.invalidInput }
        return manifest
    }
    static func resume(_ stage: URL, runner: ToolRunner) throws {
        try locked(stage.deletingLastPathComponent()) {
            let manifest = try recoveryManifest(stage), status = try recoveryStatus(stage)
            guard status.status != "original-changed" else { throw ChainError.conflict }
            let staged = stage.appendingPathComponent(manifest.filename), target = stage.deletingLastPathComponent().appendingPathComponent(manifest.filename)
            let text = String(decoding: try regularBytes(staged), as: UTF8.self)
            if !text.contains("DOTENV_PUBLIC_KEY") && !text.contains("encrypted:") {
                try runner.quiet(["encrypt", "--no-armor", "-f", manifest.filename], directory: stage)
            }
            if (try? requireNativeCiphertext(staged)) == nil {
                try runner.quiet(["native", "up", "-f", manifest.filename], directory: stage)
            }
            try requireNativeCiphertext(staged)
            try runner.quiet(["run", "--strict", "--no-armor", "--no-1password", "--no-bitwarden", "-f", manifest.filename, "--", "/usr/bin/true"], directory: stage)
            try sync(staged); try sync(stage, directory: true)
            let updatedStatus = try recoveryStatus(stage)
            guard updatedStatus.status != "original-changed" else { throw ChainError.conflict }
            if updatedStatus.status != "already-committed" {
                try regularBytes(staged).write(to: target, options: .atomic)
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: target.path)
            }
            try sync(target); try sync(stage.deletingLastPathComponent(), directory: true)
            try FileManager.default.removeItem(at: stage)
            try sync(stage.deletingLastPathComponent(), directory: true)
        }
    }
}

struct ToolRunner {
    let executable: URL
    let prefix: [String]

    static func dotenvx() throws -> ToolRunner {
        let env = ProcessInfo.processInfo.environment
        if let script = env["CHAIN_DOTENVX_SCRIPT"], let node = env["CHAIN_NODE_BINARY"],
           script.hasPrefix("/"), node.hasPrefix("/") {
            return ToolRunner(executable: URL(fileURLWithPath: node), prefix: [script])
        }
        // Native/source builds use an explicitly installed dependency.
        for path in ["/opt/homebrew/bin/dotenvx", "/usr/local/bin/dotenvx"] {
            if FileManager.default.isExecutableFile(atPath: path) { return ToolRunner(executable: URL(fileURLWithPath: path), prefix: []) }
        }
        throw ChainError.dependencyMissing
    }
    func process(_ arguments: [String], directory: URL?) -> Process {
        let process = Process(); process.executableURL = executable; process.arguments = prefix + arguments
        process.currentDirectoryURL = directory
        // Exclude inherited dotenvx bypass/cloud/debug settings and private keys.
        let inherited = ProcessInfo.processInfo.environment
        let allowed = ["HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG", "LC_ALL", "TERM"]
        process.environment = inherited.filter { allowed.contains($0.key) }
        process.environment?["DOTENVX_NO_ARMOR"] = "true"
        process.environment?["DOTENVX_NO_NATIVE"] = "false"
        process.environment?["DOTENVX_QUIET"] = "true"
        return process
    }
    func quiet(_ arguments: [String], directory: URL?, timeout: TimeInterval = 60) throws {
        guard timeout > 0, timeout <= 300, timeout.isFinite else { throw ChainError.invalidInput }
        let process = process(arguments, directory: directory)
        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        try process.run()
        if finished.wait(timeout: .now() + timeout) == .timedOut {
            if process.isRunning { process.terminate() }
            if finished.wait(timeout: .now() + 1) == .timedOut {
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
                _ = finished.wait(timeout: .now() + 1)
            }
            throw ChainError.processFailed
        }
        guard process.terminationStatus == 0 else { throw ChainError.processFailed }
    }
}
