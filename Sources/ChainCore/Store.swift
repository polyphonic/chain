import Foundation

public protocol SecretStore: AnyObject {
    func summaries() throws -> [ItemSummary]
    func summary(_ id: UUID) throws -> ItemSummary?
    func read(_ id: UUID) throws -> SecretItem
    /// Preflight a batch before the first mutation. Stores still enforce this on insert.
    func validateInsertion(_ item: SecretItem) throws
    func insert(_ item: SecretItem) throws
    func update(_ item: SecretItem) throws
    func delete(_ id: UUID) throws
    func grants() throws -> [Grant]
    func insertGrant(_ grant: Grant) throws
    func revokeGrant(_ id: UUID) throws
}

public extension SecretStore {
    func validateInsertion(_ item: SecretItem) throws {}
    func summary(_ id: UUID) throws -> ItemSummary? {
        let matches = try summaries().filter { $0.id == id }
        guard matches.count <= 1 else { throw ChainError.conflict }
        return matches.first
    }
}

/// Atomic per-record comparison, implemented by native stores without a read/write race.
public protocol ConditionalSecretStore: SecretStore {
    var supportsConditionalWrites: Bool { get }
    func replace(_ item: SecretItem, matching expected: SecretItem) throws
    func delete(_ id: UUID, matching expected: SecretItem) throws
}
public extension ConditionalSecretStore { var supportsConditionalWrites: Bool { true } }

/// For deterministic tests and `chain demo` only; never selected by a runtime flag.
public final class MemoryStore: VaultStore, ConditionalSecretStore {
    private var items: [UUID: SecretItem] = [:]
    private var permissions: [UUID: Grant] = [:]
    private var descriptor: VaultDescriptor?
    public init() {}
    public func summaries() throws -> [ItemSummary] { items.values.map(\.summary) }
    public func read(_ id: UUID) throws -> SecretItem {
        guard let item = items[id] else { throw ChainError.notFound }; return item
    }
    public func insert(_ item: SecretItem) throws {
        guard items[item.summary.id] == nil else { throw ChainError.conflict }
        items[item.summary.id] = item
    }
    public func delete(_ id: UUID) throws {
        guard items.removeValue(forKey: id) != nil else { throw ChainError.notFound }
    }
    public func update(_ item: SecretItem) throws {
        guard items[item.summary.id] != nil else { throw ChainError.notFound }
        items[item.summary.id] = item
    }
    public func replace(_ item: SecretItem, matching expected: SecretItem) throws {
        guard item.summary.id == expected.summary.id,
              try Codec.encode(read(expected.summary.id)) == Codec.encode(expected) else { throw ChainError.conflict }
        try update(item)
    }
    public func delete(_ id: UUID, matching expected: SecretItem) throws {
        guard id == expected.summary.id, try Codec.encode(read(id)) == Codec.encode(expected) else { throw ChainError.conflict }
        try delete(id)
    }
    public func grants() throws -> [Grant] { Array(permissions.values) }
    public func insertGrant(_ grant: Grant) throws { permissions[grant.id] = grant }
    public func revokeGrant(_ id: UUID) throws {
        guard permissions.removeValue(forKey: id) != nil else { throw ChainError.notFound }
    }
    public func vaultDescriptor() throws -> VaultDescriptor {
        guard let descriptor else { throw ChainError.notFound }; return descriptor
    }
    public func updateVaultDescriptor(_ descriptor: VaultDescriptor) throws {
        guard self.descriptor?.id == descriptor.id else { throw ChainError.notFound }
        try descriptor.validate(); self.descriptor = descriptor
    }
    public func deleteVaultDescriptor() throws {
        guard items.isEmpty, permissions.isEmpty else { throw ChainError.conflict }
        guard descriptor != nil else { throw ChainError.notFound }; descriptor = nil
    }
    public func insertVaultDescriptor(_ descriptor: VaultDescriptor) throws {
        guard self.descriptor == nil else { throw ChainError.conflict }
        self.descriptor = descriptor
    }
}
