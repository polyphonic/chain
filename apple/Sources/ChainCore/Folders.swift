import Foundation

public struct VaultFolder: Codable, Equatable, Sendable {
    public static func isReserved(_ name: String) -> Bool {
        ["archive", "recycle bin", "categories"].contains(name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }
    public let id: UUID
    public var name: String
    public var symbol: String
    public var color: String
    public init(id: UUID = UUID(), name: String, symbol: String = "folder.fill", color: String = "graphite") throws {
        self.id = id; self.name = name; self.symbol = symbol; self.color = color; try validate()
    }
    public func validate() throws {
        for (value, limit) in [(name, 128), (symbol, 64), (color, 32)] {
            guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, value.utf8.count <= limit,
                  !value.unicodeScalars.contains(where: CharacterSet.controlCharacters.contains) else { throw ChainError.invalidInput }
        }
    }
}
public struct FolderSnapshot: Codable, Sendable {
    public let folders: [VaultFolder]
    public let revision: String?
}
public enum FolderCatalog {
    // A normal encrypted record keeps catalogs interoperable with backup/restore.
    public static let recordID = UUID(uuidString: "00000000-0000-0000-0000-000000000003")!
    public static let itemMetadataKey = "chain.folderID"
    static func requireUserID(_ id: UUID) throws {
        guard id != recordID else { throw ChainError.invalidInput }
    }
    static func requireUserRecord(_ item: SecretItem) throws {
        try requireUserID(item.summary.id)
        guard item.metadata["chain.system"] == nil, item.metadata[TrashRecord.key] == nil,
              item.metadata["chain.archive"] == nil, item.summary.category.isActive else { throw ChainError.invalidInput }
    }
    static func validateRestoredRecord(_ item: SecretItem) throws {
        try RustRecord.check(.validateRestored, item)
    }
    struct Payload: Codable { let version: Int; let folders: [VaultFolder] }
    static func decode(_ item: SecretItem) throws -> [VaultFolder] {
        return try Codec.decode([VaultFolder].self, RustRecord.call(.folders, RustRecord.encoded(item)))
    }
    static func validate(_ folders: [VaultFolder]) throws {
        guard folders.count <= 64, Set(folders.map(\.id)).count == folders.count else { throw ChainError.invalidInput }
        for folder in folders { try folder.validate() }
    }
}
public extension AccessController {
    /// Explicit human repair: preserve the malformed record before removing the
    /// reserved identity. A partial failure can leave both copies; never overwrite.
    func repairFolders(expectedRevision: String, preserveAs id: UUID, caller: Caller) throws -> RecordReceipt {
        try perform(caller, .update, item: FolderCatalog.recordID) {
            guard case .human = caller else { throw ChainError.denied }
            try FolderCatalog.requireUserID(id)
            let previous = try store.read(FolderCatalog.recordID)
            guard try RecordRevision.matches(previous.summary, expected: expectedRevision) else { throw ChainError.conflict }
            guard (try? FolderCatalog.decode(previous)) == nil else { throw ChainError.conflict }
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            var metadata = previous.metadata
            // Preserve the marker's value under an inert, non-system key.
            if let marker = metadata.removeValue(forKey: "chain.system") {
                guard metadata["chain.recoveredSystem"] == nil else { throw ChainError.conflict }
                metadata["chain.recoveredSystem"] = marker
            }
            var copy = try SecretItem(id: id, label: previous.summary.label, category: previous.summary.category,
                fields: previous.fields, tags: previous.tags, now: previous.summary.createdAt,
                fieldTypes: previous.fieldTypes, metadata: metadata, storagePolicy: previous.storagePolicy)
            copy.summary.linkedLoginID = previous.summary.linkedLoginID
            copy.summary.updatedAt = previous.summary.updatedAt
            try requireNoOrphanGrants(id)
            try store.insert(copy)
            guard try Codec.encode(store.read(id)) == Codec.encode(copy) else { throw ChainError.storageFailure }
            try revokeGrantsReferencing(FolderCatalog.recordID, caller: caller)
            try conditional.delete(FolderCatalog.recordID, matching: previous)
            return RecordReceipt(copy)
        }
    }
    func folders(caller: Caller) throws -> FolderSnapshot {
        var observed: ItemSummary?
        return try perform(caller, .read, item: FolderCatalog.recordID, validateReturn: {
            try self.requireFolderSnapshot(observed)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let item: SecretItem
            do { item = try store.read(FolderCatalog.recordID) }
            catch ChainError.notFound { return FolderSnapshot(folders: [], revision: nil) }
            observed = item.summary
            return try FolderSnapshot(folders: FolderCatalog.decode(item), revision: RecordRevision.token(item.summary))
        }
    }
    private func requireFolderSnapshot(_ observed: ItemSummary?) throws {
        if let observed { try requireCurrentRecord(observed) }
        else {
            try checkOperation()
            guard try !store.summaries().contains(where: { $0.id == FolderCatalog.recordID }) else { throw ChainError.conflict }
            try checkOperation()
        }
    }
    /// Atomic replacement of the small catalog. Removing a folder leaves existing
    /// item references intact; clients display missing IDs as Unfiled. No data is deleted.
    func replaceFolders(_ folders: [VaultFolder], expectedRevision: String?, caller: Caller) throws -> FolderSnapshot {
        var saved: ItemSummary?
        return try perform(caller, .update, item: FolderCatalog.recordID, validateReturn: {
            try self.requireFolderSnapshot(saved)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            try FolderCatalog.validate(folders)
            var previous: SecretItem?
            do { previous = try store.read(FolderCatalog.recordID) } catch ChainError.notFound { }
            let existing = try previous.map(FolderCatalog.decode) ?? []
            for folder in folders where VaultFolder.isReserved(folder.name) {
                guard existing.contains(where: { $0.id == folder.id && $0.name == folder.name }) else {
                    throw ChainError.invalidInput
                }
            }
            if let previous {
                guard let expectedRevision, try RecordRevision.matches(previous.summary, expected: expectedRevision) else { throw ChainError.conflict }
            } else { guard expectedRevision == nil else { throw ChainError.conflict } }
            if folders.isEmpty {
                if let previous {
                    guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
                    try revokeGrantsReferencing(FolderCatalog.recordID, caller: caller)
                    try conditional.delete(FolderCatalog.recordID, matching: previous)
                }
                return FolderSnapshot(folders: [], revision: nil)
            }
            let body = String(decoding: try Codec.encode(FolderCatalog.Payload(version: 1, folders: folders)), as: UTF8.self)
            var item = try SecretItem(id: FolderCatalog.recordID, label: "Chain groups", category: .secureNote,
                fields: ["value": body], now: previous?.summary.createdAt ?? Date(), metadata: ["chain.system": .string("folders")])
            item.summary.updatedAt = max(previous?.summary.updatedAt ?? item.summary.createdAt, Date())
            if let previous {
                guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
                try conditional.replace(item, matching: previous)
            } else { try requireNoOrphanGrants(item.summary.id); try store.insert(item) }
            guard try Codec.encode(store.read(item.summary.id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            saved = item.summary
            return try FolderSnapshot(folders: folders, revision: RecordRevision.token(item.summary))
        }
    }
    func assignFolder(_ folderID: UUID?, to id: UUID, expectedRevision: String, caller: Caller) throws -> RecordEnvelope {
        guard case .human = caller else { throw ChainError.denied }
        guard id != FolderCatalog.recordID else { throw ChainError.invalidInput }
        if let folderID { guard try folders(caller: caller).folders.contains(where: { $0.id == folderID }) else { throw ChainError.notFound } }
        let previous = try record(id, caller: caller)
        var metadata = previous.item.metadata
        metadata[FolderCatalog.itemMetadataKey] = folderID.map { .string($0.uuidString.lowercased()) }
        let item = previous.item
        let replacement = try CredentialRecord(label: item.summary.label, category: item.summary.category,
            fields: item.fields, tags: item.tags, fieldTypes: item.fieldTypes, metadata: metadata, storagePolicy: item.storagePolicy)
        _ = try replaceRecord(id, record: replacement, expectedRevision: expectedRevision, caller: caller)
        return try record(id, caller: caller)
    }
}
