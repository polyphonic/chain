import Foundation

public enum TrashRetention: Int, Codable, CaseIterable, Sendable {
    case thirty = 30, sixty = 60, ninety = 90, year = 365, never = 0

    public var suffix: String {
        switch self {
        case .thirty: ""
        case .never: "Never"
        default: String(rawValue)
        }
    }
}

public struct ArchiveDetails: Codable, Sendable {
    public let category: Category
    public let tags: [String]
    public let folder: UUID?
}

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
    func inspectArchive(_ id: UUID, expectedRevision: String, caller: Caller) throws -> ArchiveDetails {
        var observed: ItemSummary?
        return try perform(caller, .read, item: id, validateReturn: {
            guard let observed else { throw ChainError.conflict }
            try self.requireCurrentRecord(observed)
        }) {
            guard case .human = caller else { throw ChainError.denied }
            let item = try store.read(id)
            guard item.summary.category == .archived, try RecordRevision.matches(item.summary, expected: expectedRevision),
                  let raw = item.metadata["chain.archive"]?.object?["category"]?.string,
                  let category = Category(rawValue: raw), category.isActive else { throw ChainError.conflict }
            observed = item.summary
            return ArchiveDetails(category: category, tags: item.tags,
                                  folder: item.metadata[FolderCatalog.itemMetadataKey]?.string.flatMap(UUID.init(uuidString:)))
        }
    }

    func archivedSummaries(caller: Caller) throws -> [ItemSummary] {
        var before: [ItemSummary] = []
        return try perform(caller, .list, validateReturn: {
            guard try before == self.inactiveSummaries(.archived) else { throw ChainError.conflict }
        }) {
            guard case .human = caller else { throw ChainError.denied }
            before = try inactiveSummaries(.archived)
            let archived = Set(before.map(\.id))
            return before.compactMap { row in
                guard let login = row.linkedLoginID else { return row }
                guard !archived.contains(login) else { return nil }
                // An interrupted write can leave only the code in Archive.
                var orphan = row
                orphan.linkedLoginID = nil
                return orphan
            }
        }
    }

    /// Keychain has no multi-item transaction. Hide codes before hiding a login,
    /// and restore the login first. A failed write leaves the remaining entries
    /// in Archive, with no grants, available for explicit recovery.
    @discardableResult
    func changeArchive(_ id: UUID, expectedRevision: String, restoring: Bool, caller: Caller) throws -> RecordReceipt {
        var saved = [SecretItem]()
        return try perform(caller, .update, item: id, validateReturn: {
            for item in saved { try self.requireStoredRecord(item) }
        }) {
            guard case .human = caller else { throw ChainError.denied }
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else {
                throw ChainError.unsupported
            }
            let previous = try store.read(id)
            let action = restoring ? "unarchive" : "archive"
            let time = now()
            var next = try RustRecord.transition(action, previous, expected: expectedRevision, now: time)
            guard restoring || previous.summary.linkedLoginID == nil else { throw ChainError.invalidInput }
            if let parent = next.summary.linkedLoginID {
                // A linked code is normally restored with its login. After an
                // interruption, recover it independently without guessing a link.
                guard try !store.summaries().contains(where: { $0.id == parent && $0.category == .archived }) else {
                    throw ChainError.invalidInput
                }
                next.summary.linkedLoginID = nil
            }
            var changes = [(SecretItem, SecretItem)]()
            if previous.summary.category == .login || next.summary.category == .login {
                let candidates = try store.summaries().filter {
                    $0.linkedLoginID == id && $0.category == (restoring ? .archived : .totp)
                }
                var bytes = 0
                for row in candidates where row.id != id {
                    try checkOperation()
                    let old = try store.read(row.id)
                    guard old.summary == row else { throw ChainError.conflict }
                    bytes += try Codec.encode(old).count
                    guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                    let code = try RustRecord.transition(action, old, expected: RecordRevision.token(row), now: time)
                    let active = restoring ? code : old
                    guard active.summary.category == .totp, active.summary.linkedLoginID == id,
                          active.storagePolicy == previous.storagePolicy else { throw ChainError.conflict }
                    changes.append((old, code))
                }
            }
            changes.insert((previous, next), at: restoring ? 0 : changes.count)
            for (old, _) in changes { try revokeGrantsReferencing(old.summary.id, caller: caller) }
            for (old, new) in changes {
                try checkOperation()
                if new.summary.category == .totp, let parent = new.summary.linkedLoginID {
                    try validateOTPLink(parent, policy: new.storagePolicy)
                }
                try conditional.replace(new, matching: old)
                saved.append(new)
            }
            return RecordReceipt(next)
        }
    }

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
        try inactiveSummaries(.deleted)
    }
    private func inactiveSummaries(_ category: Category) throws -> [ItemSummary] {
        try checkOperation()
        let rows = try store.summaries().filter { $0.category == category && $0.id != FolderCatalog.recordID }
        guard rows.count <= 10_000, Set(rows.map(\.id)).count == rows.count else { throw ChainError.invalidInput }
        try checkOperation()
        return rows.sorted { $0.id.uuidString < $1.id.uuidString }
    }
    @discardableResult
    func moveToTrash(_ id: UUID, expectedRevision: String, retention: TrashRetention = .thirty, caller: Caller) throws -> DeletedRecord {
        var saved: SecretItem?
        return try perform(caller, .delete, item: id, validateReturn: { try self.requireStoredRecord(saved) }) {
            guard case .human = caller else { throw ChainError.denied }
            let previous = try store.read(id)
            let time = now()
            let item = try RustRecord.transition("trash" + retention.suffix, previous, expected: expectedRevision, now: time)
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
