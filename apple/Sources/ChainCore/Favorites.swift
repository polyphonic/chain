import Foundation

/// Existing native-app metadata remains the canonical favorite flag. This is
/// presentation state, never an authorization policy or an agent grant.
public enum FavoriteMetadata {
    public static func isFavorite(_ item: SecretItem) throws -> Bool {
        return try RustRecord.call(.favorite, RustRecord.encoded(item)) == Data("true".utf8)
    }
}

/// Safe output for CLI and owner clients: no fields or private metadata.
public struct FavoriteReceipt: Codable, Sendable {
    public let item: ItemSummary
    public let revision: String
    public let favorite: Bool
    init(_ item: SecretItem) throws {
        self.item = item.summary
        revision = try RecordRevision.token(item.summary)
        favorite = try FavoriteMetadata.isFavorite(item)
    }
}

package extension SecretItem {
    // The KeePass terminal uses the same display rule. It grants no permissions.
    var noteCollection: String? {
        get throws {
            guard summary.category == .secureNote else { return nil }
            let hint = try RustRecord.call(.noteKind, RustRecord.encoded(self))
            return hint.isEmpty ? nil : String(decoding: hint, as: UTF8.self)
        }
    }
}

package struct KeyFileSummary: Encodable, Sendable {
    package let id: UUID
    package let label: String
    package let storagePolicy: RecordStoragePolicy
    package let revision: String
}

struct LibraryRow: Encodable {
    let item: ItemSummary
    let favorite: Bool
    let collection: String?

    init(_ record: SecretItem) throws {
        item = record.summary
        favorite = try FavoriteMetadata.isFavorite(record)
        if item.category == .secureNote {
            collection = try record.noteCollection
        } else if item.category == .apiKey && record.metadata["chain"]?.object?["kind"]?.string == "secret" {
            collection = "secret"
        } else if item.category == .recoveryCode, record.fields["sourceFile"] != nil {
            collection = "recoveryFile"
        } else if record.hasInlineCode {
            collection = "loginWithCode"
        } else { collection = nil }
    }
}

public extension AccessController {
    /// List timers without generating codes or returning the reusable factors.
    func codeTimers(caller: Caller) throws -> [(summary: ItemSummary, period: Int)] {
        try mapLibrary(caller, limit: 10_000) { item in
            guard item.summary.category == .totp || item.hasInlineCode,
                  let profile = try? item.codeProfile() else { return nil }
            return (item.summary, profile.period)
        }
    }
    func codeItems(caller: Caller) throws -> [ItemSummary] {
        try mapLibrary(caller, limit: 10_000) { item in
            item.summary.category == .totp || item.hasInlineCode ? item.summary : nil
        }
    }
    internal func libraryRows() throws -> [LibraryRow] {
        try mapLibrary(.human, limit: 10_000, transform: LibraryRow.init)
    }
    package func keyFiles(caller: Caller) throws -> [KeyFileSummary] {
        try mapLibrary(caller, limit: 10_000, category: .secureNote) { item in
            guard try item.noteCollection == "keyFile" else { return nil }
            return try KeyFileSummary(id: item.summary.id, label: item.summary.label, storagePolicy: item.storagePolicy,
                                      revision: RecordRevision.token(item.summary))
        }
    }
    package func keyBackup(_ id: UUID, expectedRevision: String, caller: Caller) throws -> CredentialAttachment {
        try withHumanRecord(id, expectedRevision: expectedRevision, caller: caller) { item in
            guard try item.noteCollection == "keyFile", item.fieldType("attachment") == .attachment,
                  let value = item.fields["attachment"] else { throw ChainError.invalidInput }
            let file = try CredentialAttachment(value: value)
            guard !file.data.isEmpty, item.metadata["chain"]?.object?["keyFilesV1"] == nil,
                  !item.fieldTypes.contains(where: { $0.key != "attachment" && $0.value == .attachment }),
                  ["chainPublicKey", "chainPart2", "chainPart3", "chainPart4"].allSatisfy({ item.fields[$0] == nil }),
                  file.name.lowercased() != "chain-profile-1.part" else { throw ChainError.unsupported }
            return file
        }
    }
    func favorites(caller: Caller) throws -> [FavoriteReceipt] {
        let matches: [FavoriteReceipt] = try mapLibrary(caller, limit: 1000) { item in
            try FavoriteMetadata.isFavorite(item) ? FavoriteReceipt(item) : nil
        }
        return matches.sorted {
            let order = $0.item.label.localizedStandardCompare($1.item.label)
            return order == .orderedSame ? $0.item.id.uuidString < $1.item.id.uuidString : order == .orderedAscending
        }
    }
    private func mapLibrary<T>(_ caller: Caller, limit: Int, category: Category? = nil, transform: (SecretItem) throws -> T?) throws -> [T] {
        guard case .human = caller else { throw ChainError.denied }
        func summaries() throws -> [ItemSummary] {
            try checkOperation()
            let rows = try store.summaries().filter { $0.id != FolderCatalog.recordID && $0.category != .deleted }
            guard rows.count <= 10_000, Set(rows.map(\.id)).count == rows.count else { throw ChainError.invalidInput }
            return rows.sorted { $0.id.uuidString < $1.id.uuidString }
        }
        var before: [ItemSummary] = []
        return try perform(caller, .list, validateReturn: {
            guard try Codec.encode(before) == Codec.encode(summaries()) else { throw ChainError.conflict }
        }) {
            before = try summaries()
            var matches: [T] = [], bytes = 0
            for summary in before where category == nil || summary.category == category {
                try checkOperation()
                let item = try store.read(summary.id)
                guard try Codec.encode(item.summary) == Codec.encode(summary) else { throw ChainError.conflict }
                bytes += try Codec.encode(item).count
                guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                if let row = try transform(item) {
                    guard matches.count < limit else { throw ChainError.invalidInput }
                    matches.append(row)
                }
            }
            return matches
        }
    }
    func favorite(_ id: UUID, caller: Caller) throws -> FavoriteReceipt {
        var observed: ItemSummary?
        return try perform(caller, .read, item: id, validateReturn: {
            guard let observed else { throw ChainError.conflict }
            try self.requireCurrentRecord(observed)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let item = try activeRecord(id)
            try FolderCatalog.requireUserRecord(item)
            observed = item.summary
            return try FavoriteReceipt(item)
        }
    }
    func setFavorite(_ favorite: Bool, for id: UUID, expectedRevision: String, caller: Caller) throws -> FavoriteReceipt {
        var saved: ItemSummary?
        return try perform(caller, .update, item: id, validateReturn: {
            guard let saved else { throw ChainError.conflict }
            try self.requireCurrentRecord(saved)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let previous = try activeRecord(id)
            let item = try RustRecord.transition("favorite", previous, expected: expectedRevision, now: now(), arguments: ["favorite": .bool(favorite)])
            if item.summary.revision == previous.summary.revision { saved = previous.summary; return try FavoriteReceipt(previous) }
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            try checkOperation()
            try conditional.replace(item, matching: previous)
            guard try Codec.encode(store.read(id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            saved = item.summary
            return try FavoriteReceipt(item)
        }
    }
}
