#if os(macOS)
import ChainCore
import Foundation

/// Device policy shared by the native preferences, Keychain MCP and KeePass
/// sharing windows. It is independent of the selected vault and CHAIN_HOME.
public enum MacAgentAccess {
    private static var pauseFile: URL {
        get throws {
            guard let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "492532F47M.io.polyphonic.chain.audit")
            else { throw ChainError.denied }
            return group.appending(path: "Agent Access Paused")
        }
    }

    public static func requireEnabled() throws {
        var info = stat()
        let result = lstat(try pauseFile.path, &info)
        guard result < 0 && errno == ENOENT else { throw ChainError.denied }
    }

    public enum Storage: String { case keychain, keepass }

    private static func permissionFile(for vault: UUID, in storage: Storage) throws -> URL {
        try pauseFile.deletingLastPathComponent()
            .appending(path: "Agent Access \(storage.rawValue) \(vault.uuidString.lowercased())")
    }

    public static func vaultEnabled(_ vault: UUID, in storage: Storage) -> Bool {
        guard let url = try? permissionFile(for: vault, in: storage) else { return false }
        var info = stat()
        return lstat(url.path, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_uid == getuid()
    }

    public static func requireEnabled(for vault: UUID) throws {
        try requireEnabled()
        guard vaultEnabled(vault, in: .keychain) else { throw ChainError.denied }
    }

    public static func setVaultEnabled(_ enabled: Bool, for vault: UUID, in storage: Storage) throws {
        let url = try permissionFile(for: vault, in: storage)
        if enabled {
            try Data().write(to: url, options: .atomic)
        } else {
            do { try FileManager.default.removeItem(at: url) }
            catch let error as CocoaError where error.code == .fileNoSuchFile {}
        }
    }

    public static func setEnabled(_ enabled: Bool) throws {
        let url = try pauseFile
        if enabled {
            do { try FileManager.default.removeItem(at: url) }
            catch let error as CocoaError where error.code == .fileNoSuchFile {}
        } else {
            try Data().write(to: url, options: .atomic)
        }
    }
}
#endif
