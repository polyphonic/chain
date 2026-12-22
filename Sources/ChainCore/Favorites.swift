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

struct LibraryRow: Encodable {
    let item: ItemSummary
    let favorite: Bool
    let collection: String?

    // A presentation hint only. Never infer identity or permission from a filename.
    static func keyFilename(_ name: String) -> Bool {
        let base = (name as NSString).lastPathComponent.lowercased()
        return [".p8", ".mobileprovision", ".provisionprofile", ".pub", ".ppk", ".ssh",
                ".asc", ".pgp", ".gpg"].contains(where: base.hasSuffix)
            || ["id_ed25519", "id_ed25519_sk", "id_ecdsa", "id_ecdsa_sk", "id_rsa", "id_dsa"].contains(base)
    }

    init(_ record: SecretItem) throws {
        item = record.summary
        favorite = try FavoriteMetadata.isFavorite(record)
        if item.category == .secureNote, record.metadata["openPGPSignerV1"] != nil {
            collection = "signingLink"
        } else if item.category == .secureNote, record.fieldType("attachment") == .attachment,
           let raw = record.fields["attachment"], let file = try? CredentialAttachment(value: raw) {
            let name = file.name.lowercased()
            if record.metadata["chain"]?.object?["keySourceV1"] != nil || Self.keyFilename(name) {
                collection = "keyFile"
            } else if String(data: file.data, encoding: .utf8) == nil { collection = "binaryFile" }
            else if name.hasSuffix(".md") || name.hasSuffix(".markdown"), !name.hasPrefix(".env.") { collection = nil }
            else { collection = name == ".env" || name.hasPrefix(".env.") ? "environment" : "file" }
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
    func favorites(caller: Caller) throws -> [FavoriteReceipt] {
        let matches: [FavoriteReceipt] = try mapLibrary(caller, limit: 1000) { item in
            try FavoriteMetadata.isFavorite(item) ? FavoriteReceipt(item) : nil
        }
        return matches.sorted {
            let order = $0.item.label.localizedStandardCompare($1.item.label)
            return order == .orderedSame ? $0.item.id.uuidString < $1.item.id.uuidString : order == .orderedAscending
        }
    }
    private func mapLibrary<T>(_ caller: Caller, limit: Int, transform: (SecretItem) throws -> T?) throws -> [T] {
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
            for summary in before {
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
