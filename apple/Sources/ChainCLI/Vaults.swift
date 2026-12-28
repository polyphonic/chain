import Foundation
import Darwin
import ChainCore
import ChainApple

struct ListedVault: Encodable {
    let id: UUID
    let name: String
    var alias: String?
    var selector: VaultAliases.Entry { .init(id: id, name: name, keepass: backend == "keepass") }
    let backend: String
    let path: String?
    var nativeOnly: Bool?
    var macDefault: Bool?
    let createdAt: Date?
    let schemaVersion: Int?

    init(_ vault: VaultDescriptor) {
        id = vault.id; name = vault.name; backend = "keychain"; path = nil
        createdAt = vault.createdAt; schemaVersion = vault.schemaVersion
    }
    init(_ file: TerminalVaultIndex.File, displayName: String? = nil) {
        id = file.id; name = displayName ?? file.name; backend = "keepass"; path = file.path
        createdAt = nil; schemaVersion = nil
    }
}

enum Vaults {
    struct InventoryFailure: Error {
        enum Stage: String, Sendable {
            case keychain = "Chain couldn’t read the Keychain vault list. Run chain doctor in the signed-in Mac account."
            case history = "Chain couldn’t verify the vault list in access history. Check history before retrying."
            case catalog = "Chain couldn’t read the terminal vault catalog. Check CHAIN_HOME and the permissions on vault-catalog.json. Keep the original catalog."
        }
        let stage: Stage
        let problem: MachineError

        init(_ stage: Stage, _ error: Error) {
            self.stage = stage
            self.problem = MachineError(error, mayHaveCommitted: false)
        }
    }

    /// Keep the same history requirement as other owner operations. An empty
    /// signed namespace can discover files before the first Keychain enrollment.
    @MainActor static func list(vaultID: UUID) throws -> [ListedVault] {
        func files(_ apple: [VaultDescriptor]) throws -> [ListedVault] {
            do { return try registeredFiles(apple: apple.map(ListedVault.init)) }
            catch { throw InventoryFailure(.catalog, error) }
        }
        if AppleAuditLocation.hostHasKeychainEntitlement {
            let empty: Bool
            do { empty = try ChainCLI.keychainStore().vaults().isEmpty }
            catch { throw InventoryFailure(.keychain, error) }
            if empty { return try files([]) }
        }
        let apple: [VaultDescriptor]
        do {
            let controller = try ChainCLI.vault(id: vaultID).access
            apple = try controller.perform(.human, .vaultStatus) { try ChainCLI.keychainStore().vaults() }
        } catch {
            let history = error is AuditUnavailable || (error as? ChainError) == .auditFailure
            throw InventoryFailure(history ? .history : .keychain, error)
        }
        return try files(apple)
    }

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

    static func terminalIndex() throws -> TerminalVaultIndex {
        let env = ProcessInfo.processInfo.environment
        guard let home = env["HOME"], home.hasPrefix("/") else { throw ChainError.invalidInput }
        let base = env["CHAIN_HOME"] ?? (home + "/Library/Application Support/Chain")
        guard base.hasPrefix("/") else { throw ChainError.invalidInput }
        return try TerminalVaultIndex.read(at: URL(filePath: base))
    }

    @discardableResult static func registeredFiles(publish: Bool = true, apple: [ListedVault] = []) throws -> [ListedVault] {
        let index = try terminalIndex()
        let env = ProcessInfo.processInfo.environment
        var native: TerminalVaultIndex.NativeInventory?
        // An override (including a test catalog) must never populate the shared app group.
        if env["CHAIN_HOME"] == nil, env["HOME"] == FileManager.default.homeDirectoryForCurrentUser.path,
           AppleAuditLocation.hostHasKeychainEntitlement,
           let group = Bundle.main.object(forInfoDictionaryKey: "ChainAuditAppGroup") as? String {
            if publish { try? index.share(in: group) }
            native = try? TerminalVaultIndex.nativeInventory(in: group)
        }
        return listedFiles(index.files, native: native?.files ?? [], apple: apple, defaultOpenID: native?.defaultOpenID)
    }

    static func listedFiles(_ terminal: [TerminalVaultIndex.File], native: [TerminalVaultIndex.File],
                            apple: [ListedVault] = [], defaultOpenID: UUID? = nil) -> [ListedVault] {
        // A matching address shares a display name. History also requires an
        // authenticated root; write review and permissions stay registration-local.
        var rows = terminal.map { ListedVault($0) }
        var paths = Set<String>()
        var preferred = apple.first { $0.id == defaultOpenID }?.id
        for file in native where paths.insert(file.path).inserted {
            if let i = terminal.firstIndex(where: { $0.path == file.path }) {
                rows[i] = ListedVault(terminal[i], displayName: file.name)
                rows[i].nativeOnly = false
                if file.id == defaultOpenID { preferred = terminal[i].id }
            } else {
                var row = ListedVault(file)
                row.nativeOnly = true
                rows.append(row)
                if file.id == defaultOpenID { preferred = file.id }
            }
        }
        var result = apple + rows
        if let preferred, result.count(where: { $0.id == preferred }) == 1,
           let i = result.firstIndex(where: { $0.id == preferred }) {
            result[i].macDefault = true
        }
        return result
    }

    enum AliasError: Error { case unknown, unavailable, conflict }

    /// The signed Keychain namespace never follows a launcher-supplied HOME.
    /// An explicit terminal catalog gets an independent file-only namespace.
    static func aliasDirectory(keepass: Bool) throws -> URL {
        let env = ProcessInfo.processInfo.environment
        if AppleAuditLocation.hostHasKeychainEntitlement {
            guard let group = Bundle.main.object(forInfoDictionaryKey: "ChainAuditAppGroup") as? String,
                  group == "group.chain.hub",
                  let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
            else { throw AliasError.unavailable }
            if !keepass || env["CHAIN_HOME"] == shared.appending(path: "KeePass Access").path { return shared }
            if env["CHAIN_HOME"] == nil {
                guard env["HOME"] == FileManager.default.homeDirectoryForCurrentUser.path else { throw AliasError.unavailable }
                return shared
            }
        }
        guard let root = env["CHAIN_HOME"] ?? env["HOME"].map({ $0 + "/Library/Application Support/Chain" }),
              root.hasPrefix("/") else { throw AliasError.unavailable }
        return URL(filePath: root)
    }

    static func named(_ rows: [ListedVault], change: (VaultAliases.Entry, String)? = nil) throws -> [ListedVault] {
        var result = rows
        let groups = try Dictionary(grouping: rows.indices) { try aliasDirectory(keepass: rows[$0].backend == "keepass") }
        for (folder, indices) in groups {
            let entries = indices.map { rows[$0].selector }
            let edit = change.flatMap { edit in entries.contains { $0.key == edit.0.key } ? edit : nil }
            let names: [String: String]
            do { names = try VaultAliases(directory: folder).names(for: entries, changing: edit) }
            catch { throw edit == nil ? AliasError.unavailable : AliasError.conflict }
            for i in indices { result[i].alias = names[rows[i].selector.key] }
        }
        return result
    }

    @MainActor static func inventory(keepass: Bool) throws -> [ListedVault] {
        if keepass { return try registeredFiles(publish: false) }
        guard AppleAuditLocation.hostHasKeychainEntitlement else { throw AliasError.unknown }
        return try ChainCLI.keychainStore().vaults().map(ListedVault.init)
    }

    static func forDisplay(_ rows: [ListedVault]) -> [ListedVault] {
        do { return try named(rows) }
        catch {
            // Leave the UUIDs available for recovery, including grant revocation.
            try? FileHandle.standardError.write(contentsOf: Data("Local aliases unavailable. Use the listed UUIDs and check the alias directory.\n".utf8))
            return rows
        }
    }

    /// Resolve only vault selectors, once, before the UUID-only grammar checks
    /// references and command scope. Do not rewrite item IDs, file paths or URIs.
    @MainActor static func resolve(_ input: [String]) throws -> [String] {
        try resolve(input) { files in
            guard getenv("CHAIN_NAMESPACE") == nil, getenv("CHAIN_ACCESS_GROUP") == nil,
                  !input.contains(where: { JSONInput.matches($0, "--namespace") || JSONInput.matches($0, "--access-group") })
            else { throw ChainError.invalidInput }
            return try named(inventory(keepass: files))
        }
    }

    static func resolve(_ input: [String], lookup: (Bool) throws -> [ListedVault]) throws -> [String] {
        var words = input
        let flags = ["--vault", "--db", "--kdbx-vault"]
        let selectors = input.indices.filter { input[$0].utf8.count <= 12 && flags.contains(input[$0]) }
        guard selectors.count <= 1 else { throw ChainError.invalidInput }
        if let i = selectors.first, i + 1 < input.count {
            let value = input[i + 1]
            guard (1...64).contains(value.utf8.count), !value.hasPrefix("/"), !value.hasPrefix("--"),
                  UUID(uuidString: value) == nil else { return words }
            guard value.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }),
                  !value.hasPrefix("-"), !value.hasSuffix("-"), !value.contains("--") else { throw AliasError.unknown }
            let files = input[i] != "--vault"
            let rows = try lookup(files)
            guard let row = rows.first(where: { $0.alias == value }) else { throw AliasError.unknown }
            words[i + 1] = row.id.uuidString
        }
        return words
    }

    @MainActor static func initialized(_ descriptor: VaultDescriptor) -> ListedVault {
        let row = ListedVault(descriptor)
        // The vault was already created. A metadata failure must not encourage
        // the owner to create another vault or block access by UUID.
        if let registered = try? named([row]).first { return registered }
        try? FileHandle.standardError.write(contentsOf: Data("Vault saved. Use its UUID and check chain vault list for the alias.\n".utf8))
        return row
    }

    static func documentContainer() throws -> URL {
        try ChainDrive.documents(create: true)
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
