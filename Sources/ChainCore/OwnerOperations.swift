import Foundation
import Crypto

public extension AccessController {
    /// A login must not publish a link to a code held on another device,
    /// or copy a device-only seed into a synchronizing login on a later edit.
    internal func validateOTPLink(_ loginID: UUID, policy: RecordStoragePolicy) throws {
        try FolderCatalog.requireUserID(loginID)
        let login = try store.read(loginID)
        guard login.summary.category == .password else { throw ChainError.invalidInput }
        guard login.storagePolicy == policy else { throw ChainError.conflict }
    }

    /// A linked OTP is inserted as one record, after validating both URI and login.
    func importOTP(uri: String, label: String, id: UUID = UUID(), loginID: UUID? = nil, allowDuplicate: Bool = false, storagePolicy: RecordStoragePolicy = .iCloud, caller: Caller) throws -> RecordEnvelope {
        var saved: SecretItem?
        return try perform(caller, .create, item: id, validateReturn: { try self.requireStoredRecord(saved) }) {
            guard case .human = caller else { throw ChainError.denied }
            try FolderCatalog.requireUserID(id)
            let profile = try TOTPCredential(uri: uri).item(label: label, id: id)
            var item = try CredentialRecord(label: label, category: .totp, fields: profile.fields, fieldTypes: ["value": .mfa], storagePolicy: storagePolicy).item(id: id)
            try CredentialRecord.validate(item)
            if let loginID {
                try validateOTPLink(loginID, policy: item.storagePolicy)
                item.summary.linkedLoginID = loginID
            }
            if !allowDuplicate {
                guard try !CredentialImportIndex.hasDuplicate(item.summary, among: store.summaries()) else { throw ChainError.conflict }
            }
            try requireNoOrphanGrants(id)
            try store.insert(item)
            guard try Codec.encode(store.read(id)) == Codec.encode(item) else { throw ChainError.storageFailure }
            saved = item
            return try RecordEnvelope(item)
        }
    }
    /// Whole-record reads are human-only. MCP remains field-scoped.
    func record(_ id: UUID, caller: Caller) throws -> RecordEnvelope {
        try withHumanRecord(id, expectedRevision: nil, caller: caller) { try RecordEnvelope($0) }
    }
    /// Collection callers recheck the whole metadata snapshot after their final
    /// receipt. Avoid a full metadata scan per record inside those bounded loops.
    fileprivate func collectedRecord(_ summary: ItemSummary, caller: Caller) throws -> RecordEnvelope {
        try perform(caller, .read, item: summary.id) {
            guard case .human = caller else { throw ChainError.denied }
            let item = try activeRecord(summary.id)
            guard try Codec.encode(item.summary) == Codec.encode(summary) else { throw ChainError.conflict }
            return try RecordEnvelope(item)
        }
    }
    /// Polling checks metadata only; no secret values participate in this token.
    func changeToken(caller: Caller) throws -> String {
        guard case .human = caller else { throw ChainError.denied }
        var before: [ItemSummary] = []
        return try perform(caller, .list, validateReturn: {
            guard try before == self.snapshotSummaries() else { throw ChainError.conflict }
        }) {
            before = try snapshotSummaries()
            return try snapshotToken(before)
        }
    }
    private func snapshotSummaries() throws -> [ItemSummary] {
        try checkOperation()
        let rows = try store.summaries()
        try checkOperation()
        guard rows.count <= 10_000, Set(rows.map(\.id)).count == rows.count else { throw ChainError.invalidInput }
        return rows.sorted { $0.id.uuidString < $1.id.uuidString }
    }
    private func snapshotToken(_ rows: [ItemSummary]) throws -> String {
        SHA256.hash(data: try Codec.encode(rows)).map { String(format: "%02x", $0) }.joined()
    }
    /// A bounded snapshot, with a consistency check across the reads. Not a cloud transaction.
    func snapshot(caller: Caller) throws -> VaultSnapshot {
        guard case .human = caller else { throw ChainError.denied }
        var before: [ItemSummary] = []
        return try perform(caller, .read, validateReturn: {
            guard try before == self.snapshotSummaries() else { throw ChainError.conflict }
        }) {
            before = try snapshotSummaries()
            var records: [RecordEnvelope] = [], bytes = 0
            for summary in before where summary.id != FolderCatalog.recordID && summary.category != .deleted {
                try checkOperation()
                let value = try collectedRecord(summary, caller: caller)
                bytes += try Codec.encode(value).count
                guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                records.append(value)
            }
            let catalog = try folders(caller: caller)
            guard try before == snapshotSummaries() else { throw ChainError.conflict }
            return VaultSnapshot(records: records, changeToken: try snapshotToken(before), folders: catalog.folders, folderRevision: catalog.revision)
        }
    }
    func delete(_ id: UUID, expectedRevision: String, caller: Caller) throws {
        try perform(caller, .delete, item: id, validateReturn: { try self.requireRecordAbsent(id) }) {
            guard case .human = caller else { throw ChainError.denied }
            try FolderCatalog.requireUserID(id)
            let previous = try store.read(id)
            guard try RecordRevision.matches(previous.summary, expected: expectedRevision) else { throw ChainError.conflict }
            guard let conditional = store as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
            try revokeGrantsReferencing(id, caller: caller)
            try unlinkOTPsReferencing(id, caller: caller)
            try conditional.delete(id, matching: previous)
        }
    }
}

public struct AutoFillIdentity: Codable, Sendable {
    public let id: UUID
    public let label: String
    public let username: String
    public let website: String?
    public init(id: UUID, label: String, username: String, website: String?) {
        self.id = id; self.label = label; self.username = username; self.website = website
    }
    public static func publicMetadata(for item: SecretItem) throws -> Self {
        try Codec.decode(Self.self, RustRecord.call(.autoFillIdentity, Codec.encode(item)))
    }
}

/// Read-only integration surface. The signed extension authenticates before calling it.
/// It reads the canonical vault through shared policy; it cannot write or grant access.
public final class AutoFillReader {
    private let access: AccessController
    public init(access: AccessController) { self.access = access }
    public func identities() throws -> [AutoFillIdentity] {
        var before = ""
        return try access.perform(.human, .list, validateReturn: {
            guard before == (try self.access.changeToken(caller: .human)) else { throw ChainError.conflict }
        }) {
            before = try access.changeToken(caller: .human)
            let summaries = try access.list(.human).filter { $0.category == .password }
                .sorted { $0.id.uuidString < $1.id.uuidString }
            guard summaries.count <= 10_000 else { throw ChainError.invalidInput }
            var identities: [AutoFillIdentity] = [], bytes = 0
            for summary in summaries {
                let item = try access.collectedRecord(summary, caller: .human).item
                let encoded = try Codec.encode(item)
                bytes += encoded.count
                guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
                identities.append(try Codec.decode(AutoFillIdentity.self, RustRecord.call(.autoFillIdentity, encoded)))
            }
            return identities
        }
    }
    public func credential(_ id: UUID, expectedRevision: String? = nil) throws -> LoginCredential {
        try access.withHumanRecord(id, expectedRevision: expectedRevision, caller: .human) {
            try LoginCredential(item: $0)
        }
    }

}

/// A match request contains only service metadata and optional usernames.
public enum AutoFillSelection {
    public struct Candidate: Encodable {
        let id: UUID
        let website: String
        let username: String?
        let updated: Double

        public init(id: UUID, website: String, username: String?, updated: Date) {
            self.id = id; self.website = website; self.username = username
            self.updated = updated.timeIntervalSince1970
        }
    }
    public static func host(_ value: String) -> String? {
        guard let data = try? RustRecord.call(.autoFillHost, Data(value.utf8)) else { return nil }
        return String(data: data, encoding: .utf8)
    }
    public static func matches(_ services: [String], candidates: [Candidate], username: String? = nil) throws -> [(index: Int, score: Int)] {
        struct Request: Encodable { let services: [String]; let candidates: [Candidate]; let username: String? }
        let data = try RustRecord.call(.autoFillSelection, RustRecord.encoded(Request(services: services, candidates: candidates, username: username)))
        return try Codec.decode([[Int]].self, data).map { row in
            guard row.count == 2, candidates.indices.contains(row[0]), (1...2).contains(row[1]) else { throw ChainError.invalidInput }
            return (row[0], row[1])
        }
    }
}
