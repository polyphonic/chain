import Foundation

public struct DeletedRecord: Codable, Sendable {
    public let item: ItemSummary
    public let originalCategory: Category
    public let deletedAt: Date
    public let expiresAt: Date
    public let canRestore: Bool
    public let revision: String
}

enum TrashRecord {
    static let key = "chain.trash"
    static func receipt(_ item: SecretItem, at time: Date) throws -> DeletedRecord {
        try Codec.decode(DeletedRecord.self, RustRecord.request(RustRecord.Operation.lifecycle.rawValue, .object([
            "action": .string("inspectTrash"), "previous": try .encoded(item), "now": .number(time.timeIntervalSince1970)
        ])))
    }
}

public extension AccessController {
    /// Metadata-only navigation: never decrypt every tombstone just to draw a list.
    func recentlyDeletedSummaries(caller: Caller) throws -> [ItemSummary] {
        var before: [ItemSummary] = []
        return try perform(caller, .list, validateReturn: {
            guard try Codec.encode(before) == Codec.encode(self.deletedSummarySnapshot()) else { throw ChainError.conflict }
        }) {
            guard case .human = caller else { throw ChainError.denied }
            before = try deletedSummarySnapshot()
            return before
        }
    }
    /// Recovery details for one explicitly selected tombstone. No retained fields escape.
    func inspectDeleted(_ id: UUID, expectedRevision: String, caller: Caller) throws -> DeletedRecord {
        var observed: ItemSummary?
        return try perform(caller, .read, item: id, validateReturn: {
            guard let observed else { throw ChainError.conflict }
            try self.requireCurrentRecord(observed)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let item = try store.read(id)
            guard try RecordRevision.matches(item.summary, expected: expectedRevision) else { throw ChainError.conflict }
            observed = item.summary
            return try TrashRecord.receipt(item, at: now())
        }
    }
    func recentlyDeleted(caller: Caller) throws -> [DeletedRecord] {
        var before: [ItemSummary] = []
        return try perform(caller, .list, validateReturn: {
            guard try Codec.encode(before) == Codec.encode(self.deletedSummarySnapshot()) else { throw ChainError.conflict }
            try self.checkOperation()
        }) {
            guard case .human = caller else { throw ChainError.denied }
            before = try deletedSummarySnapshot()
            var records: [DeletedRecord] = [], bytes = 0
            for summary in before {
                let record = try perform(caller, .read, item: summary.id) {
                    try checkOperation()
                    let item = try store.read(summary.id)
                    guard try Codec.encode(item.summary) == Codec.encode(summary) else { throw ChainError.conflict }
                    bytes += try Codec.encode(item).count
                    guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                    return try TrashRecord.receipt(item, at: now())
                }
                records.append(record)
            }
            return records.sorted {
                $0.deletedAt == $1.deletedAt ? $0.item.id.uuidString < $1.item.id.uuidString : $0.deletedAt > $1.deletedAt
            }
        }
    }
    private func deletedSummarySnapshot() throws -> [ItemSummary] {
        try checkOperation()
        let rows = try store.summaries().filter { $0.category == .deleted && $0.id != FolderCatalog.recordID }
        guard rows.count <= 10_000, Set(rows.map(\.id)).count == rows.count else { throw ChainError.invalidInput }
        try checkOperation()
        return rows.sorted { $0.id.uuidString < $1.id.uuidString }
    }
    @discardableResult
    func moveToTrash(_ id: UUID, expectedRevision: String, caller: Caller) throws -> DeletedRecord {
        var saved: SecretItem?
        return try perform(caller, .delete, item: id, validateReturn: { try self.requireStoredRecord(saved) }) {
            guard case .human = caller else { throw ChainError.denied }
            let previous = try store.read(id)
            let time = now()
            let item = try RustRecord.transition("trash", previous, expected: expectedRevision, now: time)
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            try revokeGrantsReferencing(id, caller: caller)
            try unlinkOTPsReferencing(id, caller: caller)
            try conditional.replace(item, matching: previous)
            saved = item
            return try TrashRecord.receipt(item, at: max(time, previous.summary.updatedAt))
        }
    }
    @discardableResult
    func restoreDeleted(_ id: UUID, expectedRevision: String, caller: Caller) throws -> RecordReceipt {
        var saved: SecretItem?
        return try perform(caller, .update, item: id, validateReturn: { try self.requireStoredRecord(saved) }) {
            guard case .human = caller else { throw ChainError.denied }
            let previous = try store.read(id)
            let item = try RustRecord.transition("restore", previous, expected: expectedRevision, now: now())
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            try revokeGrantsReferencing(id, caller: caller)
            try conditional.replace(item, matching: previous)
            saved = item
            return RecordReceipt(item)
        }
    }
    func purgeDeleted(_ id: UUID, expectedRevision: String, caller: Caller) throws {
        try perform(caller, .delete, item: id, validateReturn: { try self.requireRecordAbsent(id) }) {
            guard case .human = caller else { throw ChainError.denied }
            let previous = try store.read(id)
            try RustRecord.call(.trashMarker, RustRecord.encoded(previous))
            guard try RecordRevision.matches(previous.summary, expected: expectedRevision) else { throw ChainError.conflict }
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            try revokeGrantsReferencing(id, caller: caller)
            try conditional.delete(id, matching: previous)
        }
    }
}
