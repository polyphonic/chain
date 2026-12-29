import Foundation

/// Authenticated owner operations shared by an in-process Apple app session and
/// the macOS helper adapter. Never give an implementation to an untrusted agent.
@MainActor public protocol OwnerConnection: AnyObject {
    func request(_ method: String, params: [String: JSONValue]) async throws -> JSONValue
}

public struct OwnerOperationFailure: Error, Sendable {
    public let problem: MachineError
    public init(_ error: Error, mayHaveCommitted: Bool = false) {
        problem = MachineError(error, mayHaveCommitted: mayHaveCommitted)
    }
    public init(problem: MachineError) { self.problem = problem }
}

public extension OwnerConnection {
    func request(_ method: String) async throws -> JSONValue { try await request(method, params: [:]) }
    func snapshot() async throws -> VaultSnapshot { try await request("vault.snapshot").decoded(VaultSnapshot.self) }
    func record(_ id: UUID) async throws -> RecordEnvelope { try await request("record.get", params: ["id": .string(id.uuidString)]).decoded(RecordEnvelope.self) }
    func create(_ record: CredentialRecord, id: UUID, allowDuplicate: Bool = false) async throws -> RecordEnvelope {
        try await request("record.create", params: ["id": .string(id.uuidString), "record": .encoded(record), "allowDuplicate": .bool(allowDuplicate)]).decoded(RecordEnvelope.self)
    }
    func replace(_ record: CredentialRecord, id: UUID, expectedRevision: String, allowCategoryChange: Bool = false, allowStoragePolicyChange: Bool = false) async throws -> RecordEnvelope {
        try await request("record.replace", params: ["id": .string(id.uuidString), "record": .encoded(record), "expectedRevision": .string(expectedRevision), "allowCategoryChange": .bool(allowCategoryChange), "allowStoragePolicyChange": .bool(allowStoragePolicyChange)]).decoded(RecordEnvelope.self)
    }
    func editPassword(_ id: UUID, password: String, expectedRevision: String) async throws -> ItemSummary {
        try await request("record.password.edit", params: ["id": .string(id.uuidString), "password": .string(password), "expectedRevision": .string(expectedRevision)]).decoded(ItemSummary.self)
    }
    func delete(_ id: UUID, expectedRevision: String) async throws {
        _ = try await request("record.delete", params: ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)])
    }
    func records() async throws -> [ItemSummary] { try await request("record.list").decoded([ItemSummary].self) }
    func archivedSummaries() async throws -> [ItemSummary] {
        try await request("archive.summaries").decoded([ItemSummary].self)
    }
    func inspectArchive(_ id: UUID, expectedRevision: String) async throws -> ArchiveDetails {
        try await request("archive.inspect", params: ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)]).decoded(ArchiveDetails.self)
    }
    func changeArchive(_ id: UUID, expectedRevision: String, restoring: Bool) async throws -> RecordReceipt {
        try await request(restoring ? "archive.restore" : "archive.move", params: [
            "id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)
        ]).decoded(RecordReceipt.self)
    }
    func recentlyDeleted() async throws -> [DeletedRecord] { try await request("trash.list").decoded([DeletedRecord].self) }
    func recentlyDeletedSummaries() async throws -> [ItemSummary] { try await request("trash.summaries").decoded([ItemSummary].self) }
    func inspectDeleted(_ id: UUID, expectedRevision: String) async throws -> DeletedRecord {
        try await request("trash.inspect", params: ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)]).decoded(DeletedRecord.self)
    }
    func moveToTrash(_ id: UUID, expectedRevision: String, retention: TrashRetention = .thirty) async throws -> DeletedRecord {
        var params: [String: JSONValue] = ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)]
        if retention != .thirty { params["retentionDays"] = .integer(Int64(retention.rawValue)) }
        return try await request("trash.move", params: params).decoded(DeletedRecord.self)
    }
    func restoreDeleted(_ id: UUID, expectedRevision: String) async throws -> RecordReceipt {
        try await request("trash.restore", params: ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)]).decoded(RecordReceipt.self)
    }
    func purgeDeleted(_ id: UUID, expectedRevision: String) async throws {
        _ = try await request("trash.purge", params: ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)])
    }
    func consumeRecoveryCode(_ id: UUID, expectedRevision: String) async throws -> String {
        let result = try await request("recoveryCode.use", params: ["id": .string(id.uuidString), "expectedRevision": .string(expectedRevision)])
        guard let code = result.object?["code"]?.string else { throw ChainError.invalidInput }
        return code
    }
    func search(_ query: String, category: Category? = nil) async throws -> [ItemSummary] {
        var params: [String: JSONValue] = ["query": .string(query)]
        if let category { params["category"] = .string(category.rawValue) }
        return try await request("record.search", params: params).decoded([ItemSummary].self)
    }
    func passwordHealth() async throws -> PasswordHealthReport { try await request("security.check").decoded(PasswordHealthReport.self) }
    /// Safe suggestion metadata only. Explicit credential reads remain authenticated.
    func autoFillIdentities() async throws -> [AutoFillIdentity] { try await request("autofill.identities").decoded([AutoFillIdentity].self) }
    /// A failed apply may include problem.importProgress in OwnerOperationFailure.
    /// Inspect those IDs and preview again before retrying; no rollback is implied.
    func importCredentials(csv: String, format: CredentialImportFormat, apply: Bool = false) async throws -> [ImportRow] {
        try await request(apply ? "import.apply" : "import.preview", params: ["format": .string(format.rawValue), "csv": .string(csv)]).decoded([ImportRow].self)
    }
    func folders() async throws -> FolderSnapshot { try await request("folder.list").decoded(FolderSnapshot.self) }
    func favorites() async throws -> [FavoriteReceipt] { try await request("favorite.list").decoded([FavoriteReceipt].self) }
    func favorite(_ id: UUID) async throws -> FavoriteReceipt {
        try await request("favorite.get", params: ["id": .string(id.uuidString)]).decoded(FavoriteReceipt.self)
    }
    func setFavorite(_ favorite: Bool, for id: UUID, expectedRevision: String) async throws -> FavoriteReceipt {
        try await request("favorite.set", params: ["id": .string(id.uuidString), "favorite": .bool(favorite),
            "expectedRevision": .string(expectedRevision)]).decoded(FavoriteReceipt.self)
    }
    func replaceFolders(_ folders: [VaultFolder], expectedRevision: String?) async throws -> FolderSnapshot {
        try await request("folder.replace", params: ["folders": .encoded(folders), "expectedRevision": expectedRevision.map(JSONValue.string) ?? .null]).decoded(FolderSnapshot.self)
    }
    func assignFolder(_ folderID: UUID?, to id: UUID, expectedRevision: String) async throws -> RecordEnvelope {
        try await request("folder.assign", params: ["id": .string(id.uuidString), "folderID": folderID.map { .string($0.uuidString) } ?? .null,
            "expectedRevision": .string(expectedRevision)]).decoded(RecordEnvelope.self)
    }
    func repairFolders(expectedRevision: String, preserveAs id: UUID) async throws -> RecordReceipt {
        try await request("folder.repair", params: ["expectedRevision": .string(expectedRevision), "preserveAs": .string(id.uuidString)]).decoded(RecordReceipt.self)
    }
    func grants(agent: String? = nil) async throws -> [Grant] {
        try await request("grant.list", params: agent.map { ["agent": .string($0)] } ?? [:]).decoded([Grant].self)
    }
    func replaceItemGrants(_ id: UUID, expected: [Grant], desired: [Grant]) async throws -> [Grant] {
        try await request("grant.replaceForItem", params: ["id": .string(id.uuidString), "expected": .encoded(expected), "desired": .encoded(desired)]).decoded([Grant].self)
    }
    func revokeGrant(_ id: UUID) async throws { _ = try await request("grant.revoke", params: ["id": .string(id.uuidString)]) }
    /// Refuses a stale policy snapshot. Older helpers must advertise
    /// grant.revokeReviewed; never downgrade this call to ID-only revocation.
    func revokeGrant(_ expected: Grant) async throws {
        _ = try await request("grant.revokeReviewed", params: ["expected": .encoded(expected)])
    }
    func grantRevocationPlan(agent: String) async throws -> GrantRevocationPlan {
        try await request("grant.revocationPlan", params: ["agent": .string(agent)]).decoded(GrantRevocationPlan.self)
    }
    /// Inspect complete/remainingGrantIDs even when the RPC succeeds. Revocation
    /// is a checked sequence; an interruption may leave only part of it applied.
    func revokeAgentGrants(agent: String, expectedRevision: String, includeAnyAgent: Bool = false) async throws -> GrantRevocationReceipt {
        try await request("grant.revokeAgent", params: ["agent": .string(agent), "expectedRevision": .string(expectedRevision),
            "includeAnyAgent": .bool(includeAnyAgent)]).decoded(GrantRevocationReceipt.self)
    }
    func totp(_ id: UUID, expectedRevision: String? = nil) async throws -> TOTPReceipt {
        var params: [String: JSONValue] = ["id": .string(id.uuidString)]
        if let expectedRevision { params["expectedRevision"] = .string(expectedRevision) }
        return try await request("totp.get", params: params).decoded(TOTPReceipt.self)
    }
    func importOTP(uri: String, label: String, id: UUID, loginID: UUID? = nil, allowDuplicate: Bool = false, storagePolicy: RecordStoragePolicy = .iCloud) async throws -> RecordEnvelope {
        var params: [String: JSONValue] = ["id": .string(id.uuidString), "label": .string(label), "uri": .string(uri), "allowDuplicate": .bool(allowDuplicate)]
        if storagePolicy != .iCloud { params["storagePolicy"] = .string(storagePolicy.rawValue) }
        if let loginID { params["loginID"] = .string(loginID.uuidString) }
        return try await request("totp.import", params: params).decoded(RecordEnvelope.self)
    }
    func linkOTP(_ id: UUID, loginID: UUID?, expectedRevision: String) async throws -> RecordEnvelope {
        try await request("totp.link", params: ["id": .string(id.uuidString), "loginID": loginID.map { .string($0.uuidString) } ?? .null,
            "expectedRevision": .string(expectedRevision)]).decoded(RecordEnvelope.self)
    }
}
