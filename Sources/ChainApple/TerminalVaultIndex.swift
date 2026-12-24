#if os(macOS)
import ChainCore
import Darwin
import Foundation

/// Discovery only. A file path is neither a sandbox bookmark nor proof that
/// the file at this address is still the one the owner unlocked.
public struct TerminalVaultIndex: Codable, Sendable {
    public struct File: Codable, Identifiable, Sendable {
        public let id: UUID
        public let name: String
        public let path: String
    }
    private enum Version: Int, Codable { case v1 = 1 }
    private var version = Version.v1
    public let files: [File]

    private struct Catalog: Decodable {
        struct Entry: Decodable {
            struct Location: Decodable { let backend: String; let path: String? }
            let id: UUID
            let name: String
            let location: Location
        }
        let version: Int
        let entries: [Entry]
    }

    public static func read(at directory: URL) throws -> Self {
        let url = directory.appending(path: "vault-catalog.json")
        var info = stat()
        if lstat(url.path, &info) == -1 && errno == ENOENT { return Self(files: []) }
        let data = try RegularInputFile.read(url, limit: 1_048_576, privateOnly: true)
        let catalog = try JSONDecoder().decode(Catalog.self, from: data)
        guard catalog.version == 1, catalog.entries.count <= 256 else { throw ChainError.invalidInput }
        var seen = Set<UUID>()
        let files = try catalog.entries.compactMap { entry -> File? in
            guard seen.insert(entry.id).inserted else { throw ChainError.invalidInput }
            guard entry.location.backend == "kdbx" else { return nil }
            guard let path = entry.location.path, path.hasPrefix("/"), !entry.name.isEmpty,
                  entry.name.utf8.count <= 256, path.rangeOfCharacter(from: .controlCharacters) == nil,
                  entry.name.rangeOfCharacter(from: .controlCharacters) == nil else { throw ChainError.invalidInput }
            return File(id: entry.id, name: entry.name, path: path)
        }
        return Self(files: files)
    }

    private static func address(_ group: String) throws -> URL {
        guard let root = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { throw ChainError.storageFailure }
        return root.appending(path: "Terminal Vaults.json")
    }
    public func share(in group: String) throws {
        let url = try Self.address(group)
        let data = try JSONEncoder().encode(self)
        if (try? RegularInputFile.read(url, limit: 1_048_576)) != data {
            try data.write(to: url, options: .atomic)
        }
    }
    public static func shared(in group: String) throws -> [File] {
        let data = try RegularInputFile.read(address(group), limit: 1_048_576)
        let files = try JSONDecoder().decode(Self.self, from: data).files
        guard files.count <= 256, Set(files.map(\.id)).count == files.count else { throw ChainError.invalidInput }
        return files.filter { $0.path.hasPrefix("/") && $0.path.lowercased().hasSuffix(".kdbx")
            && $0.path.rangeOfCharacter(from: .controlCharacters) == nil && !$0.name.isEmpty
            && $0.name.utf8.count <= 256 && $0.name.rangeOfCharacter(from: .controlCharacters) == nil }
    }

    public struct NativeInventory: Sendable {
        public let files: [File]
        public let defaultOpenID: UUID?
    }

    public static func nativeFiles(in group: String) throws -> [File] {
        try nativeInventory(in: group).files
    }

    /// Read only published addresses and an explicit launch choice. Never
    /// resolve another app's bookmarks or infer a default from AutoFill.
    public static func nativeInventory(in group: String) throws -> NativeInventory {
        let root = try address(group).deletingLastPathComponent()
        let data = try RegularInputFile.read(root.appending(path: "Vault Directory.json"), limit: 4_194_304)
        return try nativeInventory(data, root: root)
    }

    static func nativeFiles(_ data: Data, root: URL) throws -> [File] {
        try nativeInventory(data, root: root).files
    }

    static func nativeInventory(_ data: Data, root: URL) throws -> NativeInventory {
        struct Directory: Decodable {
            struct Location: Decodable {
                let id: UUID
                let name: String
                let storage: String
                let originalPath: String?
                let localFilename: String?
            }
            let version: Int
            let vaults: [Location]
            let defaultOpenID: UUID?
        }
        let directory = try JSONDecoder().decode(Directory.self, from: data)
        guard directory.version == 1 else { throw ChainError.unsupported }
        let locations = directory.vaults
        guard locations.count <= 256, Set(locations.map(\.id)).count == locations.count else { throw ChainError.invalidInput }
        let files = locations.compactMap { row -> File? in
            guard row.storage == "keepass", !row.name.isEmpty, row.name.utf8.count <= 256,
                  row.name.rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
            let path: String
            if let name = row.localFilename, name == (name as NSString).lastPathComponent {
                path = root.appending(path: "Local Vaults").appending(path: name).path
            } else if let original = row.originalPath { path = original }
            else { return nil }
            guard path.hasPrefix("/"), path.lowercased().hasSuffix(".kdbx"), URL(filePath: path).standardizedFileURL.path == path,
                  path.rangeOfCharacter(from: .controlCharacters) == nil else { return nil }
            return File(id: row.id, name: row.name, path: path)
        }
        let preferred = locations.first {
            $0.id == directory.defaultOpenID && ($0.storage == "keychain" || files.map(\.id).contains($0.id))
        }
        return NativeInventory(files: files, defaultOpenID: preferred?.id)
    }
}
#endif
