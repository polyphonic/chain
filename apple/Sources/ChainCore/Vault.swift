import Foundation

/// One named Chain vault within its Keychain namespace/access group. This is a storage
/// contract, not a new encryption format or a copy of the Apple Passwords vault.
public struct VaultDescriptor: Codable, Equatable, Sendable {
    public let id: UUID
    public var name: String
    public let schemaVersion: Int
    public let createdAt: Date

    public init(id: UUID = UUID(), name: String, now: Date = Date()) throws {
        self.id = id; self.name = name; schemaVersion = 1; createdAt = now
        try validate()
    }
    public func validate() throws {
        guard schemaVersion == 1 else { throw ChainError.unsupported }
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              name.utf8.count <= 128, !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        else { throw ChainError.invalidInput }
    }
}

public protocol VaultStore: SecretStore {
    var identity: UUID? { get }
    func vaultDescriptor() throws -> VaultDescriptor
    func insertVaultDescriptor(_ descriptor: VaultDescriptor) throws
    func updateVaultDescriptor(_ descriptor: VaultDescriptor) throws
    func deleteVaultDescriptor() throws
}
public extension VaultStore {
    var identity: UUID? { nil }
    func updateVaultDescriptor(_ descriptor: VaultDescriptor) throws { throw ChainError.unsupported }
    func deleteVaultDescriptor() throws { throw ChainError.unsupported }
}

public struct VaultStatus: Codable, Sendable {
    public let initialized: Bool
    public let descriptor: VaultDescriptor?
    public let itemCount: Int
    public let grantCount: Int
}

/// Portable to Swift apps. Callers authenticate humans before initialization.
/// Every storage operation rechecks the descriptor; no runtime memory fallback.
/// Do not use the underlying adapter directly from a UI or MCP handler.
public final class OwnedVault: ConditionalSecretStore {
    private let backing: any VaultStore
    private let audit: any AuditSink
    private let recovery: (any RecoveryEngine)?
    public var access: AccessController { access(approveAgentAccess: nil) }
    public func access(approveAgentAccess: ((AgentAccessRequest) throws -> Void)?) -> AccessController {
        AccessController(store: self, audit: audit, recovery: recovery, approveAgentAccess: approveAgentAccess)
    }

    public init(store: any VaultStore, audit: any AuditSink, recovery: (any RecoveryEngine)? = nil) {
        backing = store; self.audit = audit; self.recovery = recovery
    }

    private func descriptor() throws -> VaultDescriptor {
        let value: VaultDescriptor
        do { value = try backing.vaultDescriptor() }
        catch ChainError.notFound { throw ChainError.vaultNotInitialized }
        guard value.schemaVersion == 1 else { throw ChainError.unsupported }
        return value
    }

    @discardableResult public func initialize(name: String = "Personal", caller: Caller) throws -> VaultDescriptor {
        try access.perform(caller, .vaultInitialize) {
            guard case .human = caller else { throw ChainError.denied }
            let proposed = try VaultDescriptor(id: backing.identity ?? UUID(), name: name)
            do { return try descriptor() }
            catch ChainError.vaultNotInitialized { /* adopt existing Chain-owned records */ }
            do { try backing.insertVaultDescriptor(proposed) }
            catch ChainError.conflict { return try descriptor() }
            let stored = try descriptor()
            // JSON dates have second precision; compare the persistent identity.
            guard stored.id == proposed.id, stored.name == proposed.name else { throw ChainError.storageFailure }
            return stored
        }
    }

    public func status(caller: Caller) throws -> VaultStatus {
        try access.perform(caller, .vaultStatus) {
            guard case .human = caller else { throw ChainError.denied }
            do {
                let value = try descriptor()
                return VaultStatus(initialized: true, descriptor: value,
                                   itemCount: try backing.summaries().count, grantCount: try backing.grants().count)
            } catch ChainError.vaultNotInitialized {
                return VaultStatus(initialized: false, descriptor: nil, itemCount: 0, grantCount: 0)
            }
        }
    }

    public func rename(_ name: String, caller: Caller) throws -> VaultDescriptor {
        try access.perform(caller, .vaultRename) {
            guard case .human = caller else { throw ChainError.denied }
            var value = try descriptor(); value.name = name; try value.validate()
            try backing.updateVaultDescriptor(value)
            let stored = try descriptor()
            guard stored == value else { throw ChainError.storageFailure }; return stored
        }
    }
    public struct DeletionReview: Equatable, Sendable {
        public let vault: VaultDescriptor
        fileprivate let rows: [ItemSummary]
        fileprivate let permissions: [Grant]
        public var recordCount: Int { rows.count }
        public var grantCount: Int { permissions.count }
    }

    public func reviewDeletion(caller: Caller) throws -> DeletionReview {
        try access.perform(caller, .vaultStatus) {
            guard case .human = caller else { throw ChainError.denied }
            let rows = try summaries().sorted { $0.id.uuidString < $1.id.uuidString }
            let permissions = try grants().sorted { $0.id.uuidString < $1.id.uuidString }
            guard Set(rows.map(\.id)).count == rows.count, Set(permissions.map(\.id)).count == permissions.count,
                  rows.allSatisfy({ $0.revision != nil }) else { throw ChainError.conflict }
            return try DeletionReview(vault: descriptor(), rows: rows, permissions: permissions)
        }
    }

    /// Native owner only. Revoke first and remove the descriptor last. A failed
    /// sequence can leave a partially emptied vault; require a fresh review.
    public func deleteReviewed(_ review: DeletionReview, caller: Caller) throws {
        guard case .human = caller else { throw ChainError.denied }
        guard supportsConditionalWrites, try reviewDeletion(caller: caller) == review else { throw ChainError.conflict }
        for grant in review.permissions {
            guard try descriptor() == review.vault else { throw ChainError.conflict }
            try access.revokeReviewedGrant(grant, caller: caller)
        }
        for row in review.rows {
            try access.perform(caller, .delete, item: row.id) {
                guard try descriptor() == review.vault, try grants().isEmpty else { throw ChainError.conflict }
                let current = try read(row.id)
                guard current.summary == row else { throw ChainError.conflict }
                try delete(row.id, matching: current)
            }
        }
        guard try descriptor() == review.vault else { throw ChainError.conflict }
        try deleteEmpty(caller: caller)
    }

    /// Empty-only deletion avoids a destructive multi-item cloud operation.
    /// The backend cannot transact, so a record or grant that arrives between the
    /// emptiness check and the descriptor deletion restores the descriptor rather
    /// than leaving an unreachable vault. Later inserts fail without a descriptor.
    public func deleteEmpty(caller: Caller) throws {
        try access.perform(caller, .vaultDelete) {
            guard case .human = caller else { throw ChainError.denied }
            let stored = try descriptor()
            guard try backing.summaries().isEmpty, try backing.grants().isEmpty else { throw ChainError.conflict }
            try backing.deleteVaultDescriptor()
            guard try backing.summaries().isEmpty, try backing.grants().isEmpty else {
                try backing.insertVaultDescriptor(stored)
                throw ChainError.conflict
            }
        }
    }
    public func summaries() throws -> [ItemSummary] { _ = try descriptor(); return try backing.summaries() }
    public func summary(_ id: UUID) throws -> ItemSummary? { _ = try descriptor(); return try backing.summary(id) }
    public func read(_ id: UUID) throws -> SecretItem { _ = try descriptor(); return try backing.read(id) }
    public func validateInsertion(_ item: SecretItem) throws { try backing.validateInsertion(item) }
    public func insert(_ item: SecretItem) throws { _ = try descriptor(); try backing.insert(item) }
    public func update(_ item: SecretItem) throws { _ = try descriptor(); try backing.update(item) }
    public func delete(_ id: UUID) throws { _ = try descriptor(); try backing.delete(id) }
    public var supportsConditionalWrites: Bool { (backing as? any ConditionalSecretStore)?.supportsConditionalWrites == true }
    public func replace(_ item: SecretItem, matching expected: SecretItem) throws {
        _ = try descriptor()
        guard let conditional = backing as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
        try conditional.replace(item, matching: expected)
    }
    public func delete(_ id: UUID, matching expected: SecretItem) throws {
        _ = try descriptor()
        guard let conditional = backing as? any ConditionalSecretStore, conditional.supportsConditionalWrites else { throw ChainError.unsupported }
        try conditional.delete(id, matching: expected)
    }
    public func grants() throws -> [Grant] { _ = try descriptor(); return try backing.grants() }
    public func insertGrant(_ grant: Grant) throws { _ = try descriptor(); try backing.insertGrant(grant) }
    public func revokeGrant(_ id: UUID) throws { _ = try descriptor(); try backing.revokeGrant(id) }
}

/// Reference and password live in an encrypted Chain-owned Keychain record.
/// Cryptomator alone interprets/encrypts the files at this location.
public struct CryptomatorVault: Sendable {
    public let directory: URL
    public let password: String
    public init(directory: URL, password: String) throws {
        guard directory.isFileURL, directory.path.hasPrefix("/"),
              !directory.path(percentEncoded: false).contains("\0"),
              !password.isEmpty, password.utf8.count <= 16_384,
              !password.unicodeScalars.contains(where: { [0, 10, 13].contains($0.value) })
        else { throw ChainError.invalidInput }
        self.directory = directory.standardizedFileURL; self.password = password
    }
    public func item(label: String) throws -> SecretItem {
        try SecretItem(label: label, category: .vaultPassword,
                       fields: ["value": password, "directory": directory.path, "engine": "cryptomator"])
    }
    public init(item: SecretItem) throws {
        guard item.summary.category == .vaultPassword, item.fields["engine"] == "cryptomator",
              let path = item.fields["directory"], path.hasPrefix("/"), let password = item.fields["value"]
        else { throw ChainError.invalidInput }
        try self.init(directory: URL(fileURLWithPath: path), password: password)
    }
}
