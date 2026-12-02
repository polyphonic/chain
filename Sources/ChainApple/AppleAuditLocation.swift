import ChainCore
import ChainAudit
import Foundation
import Security
import Darwin

/// One device-local receipt root per signed Keychain access group and namespace.
public enum AppleAuditLocation {
    public static func sharedRoot(group: String, configuration: KeychainConfiguration) throws -> URL {
#if os(macOS)
        // A nonsandboxed Mac process can receive a container URL without membership.
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil) as? [String],
              groups.contains(group) else { throw ChainError.auditFailure }
#endif
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { throw ChainError.auditFailure }
        var root = try scopedRoot(container: container, configuration: configuration)
        try prepare(root)
        var attributes = URLResourceValues()
        attributes.isExcludedFromBackup = true
        try root.setResourceValues(attributes)
        return root
    }

    static func scopedRoot(container: URL, configuration: KeychainConfiguration) throws -> URL {
        guard configuration.accessGroup != nil else { throw ChainError.invalidInput }
        let scope = try scopeName(configuration)
        return container.appendingPathComponent("Library/Application Support/Chain/Audit", isDirectory: true)
            .appendingPathComponent(scope, isDirectory: true)
    }

    static func prepare(_ url: URL) throws {
        guard url.isFileURL, !url.path(percentEncoded: false).contains("\0") else { throw ChainError.invalidInput }
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let fd = Darwin.open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ChainError.auditFailure }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_uid == getuid(), info.st_mode & 0o077 == 0 else { throw ChainError.auditFailure }
        try PrivateFilePermissions.requireNoACL(fd)
    }

    public static func open(root: URL, vaultID: UUID, configuration: KeychainConfiguration) throws -> RustAuditStore {
        // Container UUIDs can change after an iOS update. Use the stable group
        // scope or a bundle-relative path inside an app's private container.
        let scope = try scopeName(configuration)
        let location = try stableLocation(root, scope: scope, vaultID: vaultID, configuration: configuration)
        let recovery = AppleHistoryRecovery(root: root, scope: scope)
        if let generation = try recovery.generation(for: vaultID) {
            let store = try recoveryStore(recovery, pool: generation.pool, branch: generation.log.uuidString, vault: vaultID,
                                          base: location, scope: scope, configuration: configuration, existing: true)
            let marker = try keyAccount(location, vaultID)
            guard try store.legacyGap(source: marker, authorize: false) else { throw ChainError.auditFailure }
            return store
        }
        let account = try keyAccount(location, vaultID)
        let legacy = AppleAuditKey(configuration: configuration, account: account)
        // A separate service distinguishes the root key even for the default vault.
        let catalog = try AppleAuditKey(configuration: configuration, account: keyAccount(location, VaultDefaults.defaultID), isCatalogKey: true)
        return try open(root: root, vaultID: vaultID, scope: scope,
            custody: CatalogAuditKey(root: root, scope: scope, account: account, legacy: legacy, catalogKey: catalog))
    }
    private static func stableLocation(_ root: URL, scope: String, vaultID: UUID, configuration: KeychainConfiguration) throws -> String {
        let path = root.standardizedFileURL.path
        if path.hasSuffix("/Library/Application Support/Chain/Audit/" + scope) {
            return "group/" + scope
        } else {
#if os(iOS)
            let home = URL(fileURLWithPath: NSHomeDirectory()).standardizedFileURL.path + "/"
            return path.hasPrefix(home)
                ? (Bundle.main.bundleIdentifier ?? "chain") + "/" + String(path.dropFirst(home.count))
                : path
#elseif os(macOS)
            return try macLocation(root) { location in
                let catalog = try AppleAuditKey(configuration: configuration, account: keyAccount(location, VaultDefaults.defaultID), isCatalogKey: true)
                let legacy = try AppleAuditKey(configuration: configuration, account: keyAccount(location, vaultID))
                return try catalog.exists() || legacy.exists()
            }
#else
            return path
#endif
        }
    }
#if os(macOS)
    /// Foundation can drop `/private` only after a directory exists. Existing
    /// keys can therefore use either spelling of these system directories.
    static func macLocation(_ root: URL, enrolled: (String) throws -> Bool) throws -> String {
        let path = root.standardizedFileURL.path
        for alias in ["/var", "/tmp", "/etc"] {
            let physical = "/private" + alias
            guard path.hasPrefix(alias + "/") || path.hasPrefix(physical + "/") else { continue }
            guard (try? FileManager.default.destinationOfSymbolicLink(atPath: alias)) == "private" + alias
                    || (try? FileManager.default.destinationOfSymbolicLink(atPath: alias)) == physical
            else { return path }
            let short = path.hasPrefix(physical + "/") ? String(path.dropFirst("/private".count)) : path
            let long = "/private" + short
            guard try enrolled(long) else { return short }
            guard try !enrolled(short) else { throw ChainError.auditFailure }
            return long
        }
        return path
    }
#endif
    #if DEBUG
    /// Signed support probe: only exact item existence and filesystem metadata.
    public static func previousEnrollment(root: URL, vaultID: UUID, configuration: KeychainConfiguration) throws -> (key: Bool, database: Bool) {
        let scope = try scopeName(configuration)
        let account = try keyAccount(stableLocation(root, scope: scope, vaultID: vaultID, configuration: configuration), vaultID)
        let key = AppleAuditKey(configuration: configuration, account: account)
        let directory = vaultID == VaultDefaults.defaultID ? root : root.appendingPathComponent("vault-" + vaultID.uuidString.lowercased())
        let db = directory.appendingPathComponent("receipts-" + scope).appendingPathComponent("audit-" + vaultID.uuidString.lowercased() + ".db")
        var info = stat()
        let exists = lstat(db.path, &info) == 0
        guard exists || errno == ENOENT else { throw ChainError.auditFailure }
        return try (key.exists(), exists)
    }
    #endif
    /// Each process imports its own formerly private receipts. A surviving key
    /// with a missing enrolled database must still take the owner recovery path.
    public static func openShared(root: URL, previous: URL, vaultID: UUID, configuration: KeychainConfiguration) throws -> RustAuditStore {
        try openShared(root: root, previous: previous, vaultID: vaultID, configuration: configuration, authorizeGap: { false })
    }
    private static func openShared(root: URL, previous: URL, vaultID: UUID, configuration: KeychainConfiguration,
                                   authorizeGap: () -> Bool) throws -> RustAuditStore {
        let scope = try scopeName(configuration)
        let location = try stableLocation(previous, scope: scope, vaultID: vaultID, configuration: configuration)
        guard try location != stableLocation(root, scope: scope, vaultID: vaultID, configuration: configuration) else { throw ChainError.invalidInput }
        let directory = vaultID == VaultDefaults.defaultID ? previous : previous.appendingPathComponent("vault-" + vaultID.uuidString.lowercased())
        let account = try keyAccount(location, vaultID)
        let key = AppleAuditKey(configuration: configuration, account: account)
        let names: [String]
        do { names = try FileManager.default.contentsOfDirectory(atPath: directory.path) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile { names = [] }
        let hasFiles = names.contains { $0 == "receipts-" + scope || $0 == "audit.jsonl" || $0 == "audit.lock" || $0.hasPrefix("audit-") }
        let hasSource = try hasFiles || key.exists()
        let target = try open(root: root, vaultID: vaultID, configuration: configuration)
        if hasSource {
            let source: RustAuditStore
            do { source = try open(root: previous, vaultID: vaultID, configuration: configuration) }
            catch {
                guard try target.legacyGap(source: account, authorize: authorizeGap()) else { throw error }
                return target
            }
            var sequence: Int64 = 0
            while true {
                let page = try source.replicationBatch(after: sequence)
                if page.through == sequence { break }
                try target.mergeReplicationBatch(page.bytes)
                sequence = page.through
            }
        }
        return target
    }
    /// Preserve both stores and their keys. The caller must present the gap
    /// before asking for fresh device-owner authentication.
    @MainActor public static func acknowledgeLegacyGap(root: URL, previous: URL?, vaultID: UUID, configuration: KeychainConfiguration,
                                                       cancelled: @escaping @MainActor () -> Bool) async throws {
        let scope = try scopeName(configuration)
        let base = try stableLocation(root, scope: scope, vaultID: vaultID, configuration: configuration)
        if let previous, try base == stableLocation(previous, scope: scope, vaultID: vaultID, configuration: configuration) { throw ChainError.invalidInput }
        try await AppleDeviceAuthenticator().authenticate(cancelled: cancelled)
        guard !cancelled() else { throw ChainError.cancelled }
        let recovery = AppleHistoryRecovery(root: root, scope: scope)
        let generation = try recovery.generation(for: vaultID)
        do { _ = try open(root: root, vaultID: vaultID, configuration: configuration) }
        catch {
            let marker = try keyAccount(base, vaultID)
            _ = try recovery.repair(vault: vaultID, replacing: generation, cancelled: cancelled) { next in
                let store = try recoveryStore(recovery, pool: next.pool, branch: next.log.uuidString, vault: vaultID,
                                              base: base, scope: scope, configuration: configuration)
                guard !cancelled(), try store.legacyGap(source: marker, authorize: true) else { throw ChainError.auditFailure }
                return store
            }
        }
        if let previous {
            _ = try openShared(root: root, previous: previous, vaultID: vaultID, configuration: configuration,
                               authorizeGap: { !cancelled() })
        }
    }
    private static func scopeName(_ configuration: KeychainConfiguration) throws -> String {
        let group = Array((configuration.accessGroup ?? "").utf8), namespace = Array(configuration.namespace.utf8)
        var hex = [UInt8](repeating: 0, count: 64)
        guard chain_audit_apple_scope(group, group.count, namespace, namespace.count, &hex) == 0 else { throw ChainError.auditFailure }
        return String(decoding: hex, as: UTF8.self)
    }
    /// The app reopens the selected file with its original factors after owner
    /// authentication. Only a repeat failure of the same catalog entry permits repair.
    @MainActor public static func acknowledgeDocumentGap(root: URL, vault: UUID, configuration: KeychainConfiguration,
        cancelled: @escaping @MainActor () -> Bool, stillUnavailable: @MainActor () async throws -> Bool) async throws {
        let scope = try scopeName(configuration)
        let base = try stableLocation(root, scope: scope, vaultID: vault, configuration: configuration)
        guard base == "group/" + scope else { throw ChainError.invalidInput }
        let recovery = AppleHistoryRecovery(root: root, scope: scope, isDocument: true)
        let previous = try recovery.generation(for: vault)
        try await AppleDeviceAuthenticator().authenticate(cancelled: cancelled)
        guard !cancelled() else { throw ChainError.cancelled }
        guard try await stillUnavailable() else { return }
        let marker = try keyAccount(base + "/keepass", vault)
        try recovery.repair(vault: vault, replacing: previous, cancelled: cancelled) { next in
            let db = try recoveryStore(recovery, pool: next.pool, branch: next.log.uuidString, vault: vault,
                                       base: base, scope: scope, configuration: configuration)
            guard !cancelled(), try db.legacyGap(source: marker, authorize: true) else { throw ChainError.auditFailure }
        }
    }
    /// Recovered evidence has its own database; it never authorizes a local
    /// disclosure or changes the history of an unrelated working copy.
    public static func recoveredHistory(root: URL, archive: UUID, isDocument: Bool, source: UUID, configuration: KeychainConfiguration, accountScope: String) throws -> RustAuditStore {
        let scope = try scopeName(configuration)
        let accountScope = try keyAccount(accountScope, archive)
        let base = try stableLocation(root, scope: scope, vaultID: source, configuration: configuration)
        let branch = "recovered-" + (isDocument ? "file-" : "keychain-") + accountScope
        // Ordinarily all local logs and the rebuilt copy use the same catalog
        // key. After reinstall that catalog may be missing while its key survives.
        let row = try keyAccount("\(base)/\(branch)", source)
        let catalog = try AppleAuditKey(configuration: configuration, account: keyAccount(base, VaultDefaults.defaultID), isCatalogKey: true)
        let custody = CatalogAuditKey(root: root, scope: scope, account: row,
                                     legacy: AppleAuditKey(configuration: configuration, account: row), catalogKey: catalog)
        do { return try open(root: root.appendingPathComponent(branch), vaultID: source, scope: scope, custody: custody) }
        catch {
            let recovery = AppleHistoryRecovery(root: root, scope: scope)
            return try recoveryStore(recovery, pool: recovery.cachePool(), branch: branch, vault: source,
                                     base: base, scope: scope, configuration: configuration)
        }
    }

    private static func recoveryStore(_ recovery: AppleHistoryRecovery, pool: UUID, branch: String, vault: UUID,
                                      base: String, scope: String, configuration: KeychainConfiguration, existing: Bool = false) throws -> RustAuditStore {
        let root = recovery.poolDirectory(pool)
        let folder = root.appendingPathComponent(branch)
        if existing {
            let directory = vault == VaultDefaults.defaultID ? folder : folder.appendingPathComponent("vault-" + vault.uuidString.lowercased())
            let file = directory.appendingPathComponent("receipts-" + scope).appendingPathComponent("audit-" + vault.uuidString.lowercased() + ".db")
            var info = stat()
            guard lstat(file.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw ChainError.auditFailure }
        }
        try prepare(root)
        let location = "\(base)/recovery/\(pool.uuidString)"
        let row = try keyAccount("\(location)/\(branch)", vault)
        let catalog = try AppleAuditKey(configuration: configuration, account: keyAccount(location, VaultDefaults.defaultID), isCatalogKey: true)
        let custody = CatalogAuditKey(root: root, scope: scope, account: row,
                                     legacy: AppleAuditKey(configuration: configuration, account: row), catalogKey: catalog)
        return try open(root: folder, vaultID: vault, scope: scope, custody: custody)
    }

    /// Unsigned development builds only. A host entitled to the Keychain is refused,
    /// so a signed install always uses its device-bound key.
    public static func openDevelopment(root: URL, vaultID: UUID, configuration: KeychainConfiguration) throws -> RustAuditStore {
        try openDevelopment(root: root, vaultID: vaultID, configuration: configuration, entitled: hostHasKeychainEntitlement)
    }
    static func openDevelopment(root: URL, vaultID: UUID, configuration: KeychainConfiguration, entitled: Bool) throws -> RustAuditStore {
        guard !entitled else { throw ChainError.auditFailure }
        return try open(root: root, vaultID: vaultID, scope: scopeName(configuration),
            custody: DevelopmentAuditKey(directory: root, name: "development-audit-key-" + vaultID.uuidString.lowercased()))
    }
    /// True unless this process demonstrably has no Keychain entitlement.
    public static var hostHasKeychainEntitlement: Bool {
#if os(macOS)
        guard let task = SecTaskCreateFromSelf(nil) else { return true }
        return ["keychain-access-groups", "com.apple.application-identifier", "application-identifier"].contains {
            SecTaskCopyValueForEntitlement(task, $0 as CFString, nil) != nil
        }
#else
        return true
#endif
    }

    static func keyAccount(_ location: String, _ vault: UUID) throws -> String {
        let path = Array(location.utf8)
        var uuid = vault.uuid, hex = [UInt8](repeating: 0, count: 64)
        let status = withUnsafeBytes(of: &uuid) {
            chain_audit_apple_key_account(path, path.count, $0.bindMemory(to: UInt8.self).baseAddress, &hex)
        }
        guard status == 0 else { throw ChainError.auditFailure }
        return String(decoding: hex, as: UTF8.self)
    }

    static func open(root: URL, vaultID: UUID, scope: String, custody: any AuditKeyCustody) throws -> RustAuditStore {
        try prepare(root)
        let context = AuditKeyCallbacks(custody)
        let path = Array(root.path(percentEncoded: false).utf8), scopeBytes = Array(scope.utf8)
        var uuid = vaultID.uuid, handle: OpaquePointer?
        let status = withExtendedLifetime(context) {
            withUnsafeBytes(of: &uuid) { id in
                chain_audit_apple_enroll(path, path.count, scopeBytes, scopeBytes.count,
                    id.bindMemory(to: UInt8.self).baseAddress, Unmanaged.passUnretained(context).toOpaque(),
                    readAuditKey, saveAuditKey, &handle)
            }
        }
        guard status == 0, let handle else { throw ChainError.auditFailure }
        return RustAuditStore(enrolled: handle, vaultID: vaultID)
    }
}
