import ChainDocument
import Foundation

/// Local command selectors. Permissions and references always use the UUID.
public struct VaultAliases: Sendable {
    private let directory: URL
    public init(directory: URL) { self.directory = directory }

    public struct Entry: Sendable {
        public let key: String
        let name: String
        public init(id: UUID, name: String, keepass: Bool) {
            key = (keepass ? "keepass:" : "keychain:") + id.uuidString.lowercased()
            self.name = name
        }
    }

    private struct Request: Encodable {
        let vaults: [[String]]
        let change: [String]?
    }

    public func names(for entries: [Entry], changing change: (Entry, String)? = nil) throws -> [String: String] {
        guard directory.isFileURL, !directory.path.utf8.contains(0) else { throw ChainError.invalidInput }
        if entries.isEmpty && change == nil { return [:] }
        let request = Request(vaults: entries.map { [$0.key, $0.name] }, change: change.map { [$0.0.key, $0.1] })
        let json = String(decoding: try JSONEncoder().encode(request), as: UTF8.self)
        var result = Data()
        let ok = withUnsafeMutablePointer(to: &result) { output in
            chain_document_vault_aliases(directory.path, json, output) { context, bytes, count in
                guard let context, let bytes else { return }
                context.assumingMemoryBound(to: Data.self).pointee = Data(bytes: bytes, count: count)
            }
        }
        guard ok else { throw change == nil ? ChainError.storageFailure : ChainError.conflict }
        return try JSONDecoder().decode([String: String].self, from: result)
    }
}
