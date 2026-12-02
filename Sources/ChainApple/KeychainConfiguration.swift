import Foundation
import ChainCore

/// The same configuration must be used by the app, its extension and its signed helper.
/// Configuration selects an entitled namespace; it never confers entitlement or migrates data.
public struct KeychainConfiguration: Codable, Equatable, Sendable {
    public static let sharedAccessGroup = "492532F47M.io.polyphonic.chain"
    public let namespace: String
    public let accessGroup: String?
    public init(namespace: String = KeychainStore.defaultNamespace, accessGroup: String? = nil) throws {
        func valid(_ value: String) -> Bool {
            !value.isEmpty && value.utf8.count <= 256 && value.utf8.allSatisfy {
                (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || [45, 46, 95].contains($0)
            }
        }
        guard valid(namespace), accessGroup.map(valid) ?? true else { throw ChainError.invalidInput }
        self.namespace = namespace; self.accessGroup = accessGroup
    }
    enum CodingKeys: String, CodingKey { case namespace, accessGroup }
    public init(from decoder: Decoder) throws {
        let row = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(namespace: row.decode(String.self, forKey: .namespace), accessGroup: row.decodeIfPresent(String.self, forKey: .accessGroup))
    }
    public func store(vaultID: UUID = VaultDefaults.defaultID) -> KeychainStore {
        KeychainStore(namespace: namespace, accessGroup: accessGroup, vaultID: vaultID)
    }
    public func autoFillReader(vaultID: UUID = VaultDefaults.defaultID, audit: any AuditSink) -> AutoFillReader {
        let vault = OwnedVault(store: store(vaultID: vaultID), audit: audit)
        return AutoFillReader(access: vault.access)
    }
}
