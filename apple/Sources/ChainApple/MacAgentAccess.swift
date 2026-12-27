#if os(macOS)
import ChainCore
import Foundation
import Security

/// Device policy shared by the native preferences, Keychain MCP and KeePass
/// sharing windows. It is independent of the selected vault and CHAIN_HOME.
public struct MacAgentAccess: Sendable {
    public enum Storage: String, Sendable { case keychain, keepass }
    private let directory: URL

    /// A container URL alone does not establish group membership on macOS.
    public init() throws {
        let group = "group.chain.hub"
        guard let task = SecTaskCreateFromSelf(nil),
              let groups = SecTaskCopyValueForEntitlement(task, "com.apple.security.application-groups" as CFString, nil) as? [String],
              groups.contains(group), Bundle.main.object(forInfoDictionaryKey: "ChainAuditAppGroup") as? String == group,
              let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { throw ChainError.denied }
        directory = url
    }

    init(directory: URL) { self.directory = directory }

    private var pauseFile: URL { directory.appending(path: "Agent Access Paused") }
    private func permissionFile(for vault: UUID, in storage: Storage) -> URL {
        directory.appending(path: "Agent Access \(storage.rawValue) \(vault.uuidString.lowercased())")
    }

    public func deviceEnabled() throws -> Bool {
        var info = stat()
        if lstat(pauseFile.path, &info) == 0 { return false }
        guard errno == ENOENT else { throw ChainError.denied }
        return true
    }

    public func vaultEnabled(_ vault: UUID, in storage: Storage) -> Bool {
        let url = permissionFile(for: vault, in: storage)
        var info = stat()
        return lstat(url.path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_uid == getuid()
    }

    public func requireEnabled(for vault: UUID, in storage: Storage) throws {
        guard try deviceEnabled(), vaultEnabled(vault, in: storage) else { throw ChainError.denied }
    }

    public func setVaultEnabled(_ enabled: Bool, for vault: UUID, in storage: Storage) throws {
        try setMarker(permissionFile(for: vault, in: storage), present: enabled)
    }

    public func setEnabled(_ enabled: Bool) throws {
        try setMarker(pauseFile, present: !enabled)
    }

    private func setMarker(_ url: URL, present: Bool) throws {
        if present { try Data().write(to: url, options: .atomic) }
        else if unlink(url.path) != 0 && errno != ENOENT { throw ChainError.storageFailure }
    }
}
#endif
