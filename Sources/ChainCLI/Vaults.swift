import Foundation
import Darwin
import ChainCore
import ChainApple

struct ListedVault: Encodable {
    let id: UUID
    let name: String
    let backend: String
    let path: String?
    var nativeOnly: Bool?
    let createdAt: Date?
    let schemaVersion: Int?

    init(_ vault: VaultDescriptor) {
        id = vault.id; name = vault.name; backend = "keychain"; path = nil
        createdAt = vault.createdAt; schemaVersion = vault.schemaVersion
    }
    init(_ file: TerminalVaultIndex.File, alias: String? = nil) {
        id = file.id; name = alias ?? file.name; backend = "keepass"; path = file.path
        createdAt = nil; schemaVersion = nil
    }
}

enum Vaults {
    /// Only the terminal's exit-on-lock helper follows its private setting.
    /// Regular stdio owners retain the five-minute default.
    static func terminalIdleTimeout(environment: [String: String] = ProcessInfo.processInfo.environment) -> TimeInterval {
        guard let home = environment["HOME"], home.hasPrefix("/") else { return 300 }
        let base = environment["CHAIN_HOME"] ?? (home + "/Library/Application Support/Chain")
        guard base.hasPrefix("/") else { return 300 }
        let url = URL(filePath: base).appending(path: "terminal-idle.json")
        #if DEBUG || CHAIN_DEVELOPMENT
        var info = stat()
        if lstat(url.path, &info) == -1 && errno == ENOENT { return 3600 }
        #endif
        guard let data = try? RegularInputFile.read(url, limit: 4, privateOnly: true) else { return 300 }
        let raw = String(decoding: data, as: UTF8.self)
        #if DEBUG || CHAIN_DEVELOPMENT
        if raw == "3600" { return 3600 }
        #endif
        return [60, 120, 300, 600, 900, 1800].first { String($0) == raw }.map { TimeInterval($0) } ?? 300
    }

    @discardableResult static func registeredFiles() throws -> [ListedVault] {
        let env = ProcessInfo.processInfo.environment
        guard let home = env["HOME"], home.hasPrefix("/") else { throw ChainError.invalidInput }
        let base = env["CHAIN_HOME"] ?? (home + "/Library/Application Support/Chain")
        guard base.hasPrefix("/") else { throw ChainError.invalidInput }
        let index = try TerminalVaultIndex.read(at: URL(filePath: base))
        var native: [TerminalVaultIndex.File] = []
        // An override (including a test catalog) must never populate the shared app group.
        if env["CHAIN_HOME"] == nil, home == FileManager.default.homeDirectoryForCurrentUser.path,
           AppleAuditLocation.hostHasKeychainEntitlement,
           let group = Bundle.main.object(forInfoDictionaryKey: "ChainAuditAppGroup") as? String {
            try? index.share(in: group)
            native = (try? TerminalVaultIndex.nativeFiles(in: group)) ?? []
        }
        return listedFiles(index.files, native: native)
    }

    static func listedFiles(_ terminal: [TerminalVaultIndex.File], native: [TerminalVaultIndex.File]) -> [ListedVault] {
        // A matching address shares a display name only. The terminal's ID,
        // write review and access history belong to its own registration.
        var rows = terminal.map { ListedVault($0) }
        var paths = Set<String>()
        for file in native where paths.insert(file.path).inserted {
            if let i = terminal.firstIndex(where: { $0.path == file.path }) {
                rows[i] = ListedVault(terminal[i], alias: file.name)
                rows[i].nativeOnly = false
            } else {
                var row = ListedVault(file)
                row.nativeOnly = true
                rows.append(row)
            }
        }
        return rows
    }

    static func documentContainer() throws -> URL {
        let manager = FileManager.default
        guard let containers = Bundle.main.object(forInfoDictionaryKey: "NSUbiquitousContainers") as? [String: Any],
              containers.count == 1, let identifier = containers.keys.first else { throw ChainError.unsupported }
        guard let root = manager.url(forUbiquityContainerIdentifier: identifier) else { throw ChainError.syncUnavailable }
        let directory = root.appendingPathComponent("Documents", isDirectory: true)
        var coordination: NSError?
        var creation: Error?
        NSFileCoordinator().coordinate(writingItemAt: directory, options: [], error: &coordination) { url in
            do { try manager.createDirectory(at: url, withIntermediateDirectories: true) }
            catch { creation = error }
        }
        if let error = coordination ?? creation as NSError? { throw error }
        return directory
    }

    static let webDAVMounter = "org.cryptomator.frontend.webdav.mount.FallbackMounter"
    static func inspect(_ directory: URL) throws -> [String: String] {
        try requireLocalPath(directory)
        let values = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard values.isDirectory == true, values.isSymbolicLink != true else { throw ChainError.invalidInput }
        let marker = directory.appendingPathComponent("vault.cryptomator")
        let masterkey = directory.appendingPathComponent("masterkey.cryptomator")
        if FileManager.default.fileExists(atPath: marker.path) {
            for file in [marker, masterkey] {
                let attributes = try file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
                guard attributes.isRegularFile == true, attributes.isSymbolicLink != true,
                      (attributes.fileSize ?? Int.max) > 0, (attributes.fileSize ?? Int.max) <= 1_048_576
                else { throw ChainError.invalidInput }
            }
            return ["format": "cryptomator", "support": "external-engine", "verified": "false",
                    "reason": "Cryptomator validates password, config and format 8 on unlock; registration only checks local marker files."]
        }
        return ["format": "unknown", "support": "unsupported"]
    }

    static func process(engine: URL, arguments: [String]) throws -> Process {
        try requireLocalPath(engine)
        guard FileManager.default.isExecutableFile(atPath: engine.path) else { throw ChainError.dependencyMissing }
        let process = Process(); process.executableURL = engine; process.arguments = arguments
        let allowed = ["HOME", "USER", "LOGNAME", "TMPDIR", "PATH", "LANG", "LC_ALL", "TERM"]
        process.environment = ProcessInfo.processInfo.environment.filter { allowed.contains($0.key) }
        return process
    }

    private static func requireLocalPath(_ url: URL) throws {
        guard url.isFileURL, url.path.hasPrefix("/"), !url.path(percentEncoded: false).contains("\0") else { throw ChainError.invalidInput }
    }

    private static func stop(_ process: Process, finished: DispatchSemaphore) {
        if process.isRunning { process.terminate() }
        if finished.wait(timeout: .now() + 1) == .timedOut {
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            _ = finished.wait(timeout: .now() + 1)
        }
    }

    static func listMounters(engine: URL, timeout: TimeInterval = 15) throws {
        let process = try process(engine: engine, arguments: ["list-mounters"])
        try runDiscovery(process, timeout: timeout)
    }

    static func runDiscovery(_ process: Process, timeout: TimeInterval) throws {
        guard timeout.isFinite, timeout > 0, timeout <= 60 else { throw ChainError.invalidInput }
        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.standardOutput; process.standardError = FileHandle.standardError
        try process.run()
        if finished.wait(timeout: .now() + timeout) == .timedOut {
            stop(process, finished: finished)
            throw ChainError.processFailed
        }
        guard process.terminationStatus == 0 else { throw ChainError.processFailed }
    }

    /// Bound only delivery of the password line, not the foreground mount's
    /// lifetime. Never let a closed/non-reading engine block the caller here.
    static func writePassword(_ data: Data, to handle: FileHandle, timeout: TimeInterval = 5) throws {
        guard !data.isEmpty, data.count <= 16_385, timeout.isFinite, timeout > 0, timeout <= 30 else { throw ChainError.invalidInput }
        let fd = handle.fileDescriptor, flags = fcntl(handle.fileDescriptor, F_GETFL)
        guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0,
              fcntl(fd, F_SETNOSIGPIPE, 1) >= 0 else { throw ChainError.processFailed }
        let deadline = ContinuousClock.now.advanced(by: .seconds(timeout))
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                guard ContinuousClock.now < deadline else { throw ChainError.processFailed }
                let count = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count > 0 { offset += count; continue }
                if count < 0, errno == EINTR { continue }
                guard count < 0, [EAGAIN, EWOULDBLOCK].contains(errno) else { throw ChainError.processFailed }
                var ready = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                guard poll(&ready, 1, 25) >= 0 || errno == EINTR else { throw ChainError.processFailed }
            }
        }
    }

    static func unlock(directory: URL, mount: URL?, engine: URL, mounter: String, password: String) throws {
        try requireLocalPath(directory); try requireLocalPath(engine)
        if let mount { try requireLocalPath(mount) }
        guard try inspect(directory)["format"] == "cryptomator",
              FileManager.default.isExecutableFile(atPath: engine.path),
              mounter.utf8.count <= 256,
              mounter.range(of: "^[a-zA-Z0-9.]+\\z", options: .regularExpression) != nil,
              !password.isEmpty, !password.unicodeScalars.contains(where: { [0, 10, 13].contains($0.value) }), password.utf8.count <= 16_384
        else { throw ChainError.invalidInput }
        var arguments = ["unlock", "--password:stdin", "--mounter=" + mounter]
        if mounter == webDAVMounter {
            // The upstream fallback serves a loopback WebDAV URL and explicitly
            // rejects a mount point. Never pretend a local directory is mounted.
            guard mount == nil else { throw ChainError.invalidInput }
            arguments.append("--loopbackPort=0")
        } else {
            guard let mount else { throw ChainError.invalidInput }
            let values = try mount.resourceValues(forKeys: [.isSymbolicLinkKey, .isDirectoryKey])
            guard values.isDirectory == true, values.isSymbolicLink != true,
                  try FileManager.default.contentsOfDirectory(atPath: mount.path).isEmpty
            else { throw ChainError.invalidInput }
            arguments.append("--mountPoint=" + mount.path)
        }
        arguments.append(directory.standardizedFileURL.path)
        let process = try process(engine: engine, arguments: arguments)
        let input = Pipe(); process.standardInput = input
        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        // Mount URLs, filenames, and dependency diagnostics do not enter audit.
        // They are intentionally visible to the human terminal for mount lifecycle.
        process.standardOutput = FileHandle.standardError
        process.standardError = FileHandle.standardError
        try process.run()
        try? input.fileHandleForReading.close()
        do {
            try writePassword(Data((password + "\n").utf8), to: input.fileHandleForWriting)
        } catch {
            try? input.fileHandleForWriting.close()
            stop(process, finished: finished)
            throw ChainError.processFailed
        }
        try? input.fileHandleForWriting.close()
        process.waitUntilExit() // foreground lifetime; Ctrl-C asks the engine to unmount
        guard process.terminationStatus == 0 else { throw ChainError.processFailed }
    }
}
