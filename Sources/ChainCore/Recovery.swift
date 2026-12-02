import Foundation

extension SecretItem {
    /// Older apps cached the grant editor's state inside encrypted item
    /// metadata. Only the item's user-defined variable name belongs in a copy.
    func cloudCopy() throws -> Self {
        guard storagePolicy == .iCloud else { throw ChainError.invalidInput }
        guard var app = metadata["chain.app"]?.object, let access = app.removeValue(forKey: "agentAccess") else { return self }
        if let name = access.object?["variableName"]?.string, !name.isEmpty {
            app["agentAccess"] = .object(["variableName": .string(name)])
        }
        var copy = self
        copy.metadata["chain.app"] = .object(app)
        return copy
    }
}

/// Plaintext in memory only; RecoveryArchive seals it using Apple's encrypted archive.
/// This is a record schema, not a cryptographic format. Grants are never exported.
public struct RecoveryBundle: Codable, Sendable, CustomStringConvertible {
    public let format: String
    public let version: Int
    public let createdAt: Date
    public let items: [SecretItem]
    public var description: String { "RecoveryBundle(redacted)" }
    public init(items: [SecretItem], now: Date = Date()) throws {
        format = "polyphonic.chain.records"; version = 1; createdAt = now; self.items = items
        try validate()
    }
    enum CodingKeys: String, CodingKey { case format, version, createdAt, items }
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["format", "version", "createdAt", "items"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        format = try row.decode(String.self, forKey: .format); version = try row.decode(Int.self, forKey: .version)
        createdAt = try row.decode(Date.self, forKey: .createdAt); items = try row.decode([SecretItem].self, forKey: .items)
    }
    public func validate() throws {
        try validate(checkpoint: {})
    }
    func validate(checkpoint: () throws -> Void) throws {
        try checkpoint()
        // A single excess ID suffices for Rust to reject an oversized manifest.
        try RustRecord.request(RustRecord.Operation.recoveryManifest.rawValue, .object([
            "format": .string(format), "version": .integer(Int64(version)),
            "ids": .array(items.prefix(10_001).map { .string($0.summary.id.uuidString) })
        ]))
        // Decode through the bounded version-aware storage schema before writes.
        // Stop while collecting sizes rather than allocating one oversized array.
        var bytes = 2
        for (index, item) in items.enumerated() {
            try checkpoint()
            let encoded = try Codec.encode(item)
            bytes += encoded.count + (index == 0 ? 0 : 1)
            guard bytes <= 16 * 1024 * 1024 else { throw ChainError.invalidInput }
            try RustRecord.call(.decodeItem, encoded)
        }
        try checkpoint()
    }
}

public struct RestorePlan: Codable, Sendable {
    public let insert: [UUID]
    public let unchanged: [UUID]
    public let conflicts: [UUID]
    public let activeOrStoredGrants: Int
    public var canApply: Bool { conflicts.isEmpty && activeOrStoredGrants == 0 }
}

/// Metadata only. An incomplete attempt may already have reached storage.
public struct RecoveryRestoreAttempt: Codable, Sendable {
    public let id: UUID
    public let completed: Bool
}
public struct RecoveryRestoreProgress: Codable, Sendable {
    public let attempts: [RecoveryRestoreAttempt]
    public let unattemptedCount: Int
}
public struct RecoveryRestoreFailure: Error, Sendable, CustomStringConvertible {
    public let code: ChainError
    public let progress: RecoveryRestoreProgress
    public var description: String { "Record restoration interrupted; inspect attempted IDs and preview again before retrying." }
}

/// Shared through archive/migration wrappers so even their final receipt failure
/// cannot discard the identities of writes made by the nested restore.
final class RecoveryRestoreTracker {
    var attempts: [RecoveryRestoreAttempt] = []
    var plannedCount = 0
    var destination: RecoveryDestination?
}
struct RecoveryDestination {
    var summaries: [ItemSummary]
    let grants: [Grant]
}
func withRecoveryRestoreProgress<T>(_ body: (RecoveryRestoreTracker) throws -> T) throws -> T {
    let tracker = RecoveryRestoreTracker()
    do { return try body(tracker) }
    catch {
        guard !tracker.attempts.isEmpty else { throw error }
        let code: ChainError = error is CancellationError ? .cancelled : (error as? ChainError) ?? .storageFailure
        throw RecoveryRestoreFailure(code: code, progress: RecoveryRestoreProgress(
            attempts: tracker.attempts, unattemptedCount: tracker.plannedCount - tracker.attempts.count))
    }
}

public struct BackupReceipt: Codable, Sendable {
    public let verified: Bool
    public let records: Int
    public let scope: String
}
