import Foundation
import Security
import ChainCore

/// Uses only Chain's service namespace. Never queries the user's other Keychain items.
/// New credentials use iCloud Keychain. Existing device-only records remain
/// readable and editable without silently uploading their contents.
/// Authorization grants are deliberately device-local security state, not credentials.
public final class KeychainStore: VaultStore, VaultCatalog, ConditionalSecretStore {
    private enum Storage { case iCloud, disposableFixture }
    public static let defaultNamespace = KeychainNaming.namespace
    public static let defaultVaultID = VaultDefaults.defaultID
    public let identity: UUID?
    private let namespace: String
    private let accessGroup: String?
    private let storage: Storage
    public private(set) var lastStatus: OSStatus = errSecSuccess

    public init(namespace: String = KeychainStore.defaultNamespace, accessGroup: String? = nil,
                vaultID: UUID = KeychainStore.defaultVaultID) {
        self.namespace = namespace; self.accessGroup = accessGroup; storage = .iCloud
        identity = vaultID
    }

    /// Only the isolated CI keychain uses file-based storage.
    package init(disposableFixture namespace: String) {
        precondition(namespace.hasPrefix("chain.fixture."))
        self.namespace = namespace; accessGroup = nil; storage = .disposableFixture
        identity = nil
    }

    // Internal query construction is tested without weakening the production adapter.
    func query(_ kind: String, _ id: UUID? = nil, policy: RecordStoragePolicy? = .iCloud) -> [String: Any] {
        var service = namespace + ".keychain"
        if kind != "vault" {
            if let identity { service += "." + identity.uuidString.lowercased() }
            service += "." + kind
        }
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
        if let id { q[kSecAttrAccount as String] = id.uuidString.lowercased() }
        if let accessGroup { q[kSecAttrAccessGroup as String] = accessGroup }
        if storage == .iCloud {
            q[kSecUseDataProtectionKeychain as String] = true
            // The explicit fail policy also works when no LAContext service is available.
            // Never permit an agent metadata/read query to launch authentication UI.
            q[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
            if kind == "record", policy == nil { q[kSecAttrSynchronizable as String] = kSecAttrSynchronizableAny }
            else { q[kSecAttrSynchronizable as String] = kind != "grant" && policy != .localOnly }
        }
        return q
    }

    private func appKind(_ item: SecretItem) throws -> String? {
        switch try item.noteCollection {
        case "keyFile": return "Chain Key File"
        case "signingLink": return "Chain OpenPGP Link"
        default: break
        }
        return switch (item.summary.category, item.metadata["chain"]?.object?["kind"]?.string) {
        case (.apiKey, "secret"): "Chain Secret"
        case (.secureNote, "file"): item.fieldTypes["attachment"] == .attachment ? "Chain File" : nil
        default: nil
        }
    }
    func itemAttributes(_ item: SecretItem, vaultName: String) throws -> [String: Any] {
        try itemAttributes(item.summary, vaultName: vaultName, existingKind: appKind(item))
    }
    func itemAttributes(_ summary: ItemSummary, vaultName: String, existingKind: String? = nil) throws -> [String: Any] {
        // Keep concrete labels through a metadata-only vault rename. Never copy
        // arbitrary Keychain descriptions, attachment names or key data into labels.
        let display: String? = switch (summary.category, existingKind) {
        case (.apiKey, "Chain Secret"): "Secret"
        case (.secureNote, "Chain File"): "File"
        case (.secureNote, "Chain Key File"): "Key File"
        case (.secureNote, "Chain OpenPGP Link") where summary.storagePolicy == .localOnly: "OpenPGP Link"
        default: nil
        }
        let kind = display.map { "Chain " + $0 } ?? summary.category.keychainKind
        return [kSecAttrGeneric as String: try Codec.encode(summary),
         kSecAttrLabel as String: summary.id == FolderCatalog.recordID ? KeychainNaming.vault(vaultName) + " • Folders" : KeychainNaming.item(vault: vaultName, displayCategory: display ?? summary.category.keychainCategory, title: summary.label),
         kSecAttrDescription as String: summary.id == FolderCatalog.recordID ? "Chain Folder Catalog" : kind,
         kSecAttrComment as String: "vault:\(vaultName) category:\(summary.category.rawValue) id:\(summary.id.uuidString.lowercased()) schema:1"]
    }
    func storageAttributes(_ policy: RecordStoragePolicy) throws -> [String: Any] {
        if storage == .disposableFixture {
            guard policy == .iCloud else { throw ChainError.unsupported }
            return [:]
        }
        return [kSecAttrSynchronizable as String: policy == .iCloud,
                kSecAttrAccessible as String: policy == .iCloud ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
    }
    private func descriptorAttributes(_ descriptor: VaultDescriptor) throws -> [String: Any] {
        [kSecAttrGeneric as String: try Codec.encode(descriptor),
         kSecAttrLabel as String: KeychainNaming.vault(descriptor.name),
         kSecAttrDescription as String: "Chain Vault"]
    }
    private func check(_ status: OSStatus) throws {
        lastStatus = status
        switch status {
        case errSecSuccess: return
        case errSecItemNotFound: throw ChainError.notFound
        case errSecDuplicateItem: throw ChainError.conflict
        case errSecMissingEntitlement: throw ChainError.syncUnavailable
        case errSecNotAvailable where storage == .iCloud: throw ChainError.syncUnavailable
        case errSecAuthFailed, errSecUserCanceled, errSecInteractionNotAllowed: throw ChainError.authenticationRequired
        default: throw ChainError.storageFailure
        }
    }

    private func add<T: Encodable>(_ value: T, _ kind: String, _ id: UUID, attributes: [String: Any]) throws {
        guard let category = attributes[kSecAttrDescription as String] as? String,
              category.hasPrefix("Chain "), category.count > 6,
              let label = attributes[kSecAttrLabel as String] as? String, !label.isEmpty
        else { throw ChainError.invalidInput }
        var q = query(kind, id)
        q[kSecValueData as String] = try Codec.encode(value)
        if storage == .iCloud {
            q[kSecAttrAccessible as String] = kind == "grant" ? kSecAttrAccessibleWhenUnlockedThisDeviceOnly : kSecAttrAccessibleWhenUnlocked
        }
        q.merge(attributes) { _, new in new }
        try check(SecItemAdd(q as CFDictionary, nil))
    }

    public func summaries() throws -> [ItemSummary] {
        try itemRows().map(\.summary)
    }

    public func summary(_ id: UUID) throws -> ItemSummary? {
        let rows = try itemRows(id)
        guard let row = rows.first else { return nil }
        guard rows.count == 1, row.summary.id == id else { throw ChainError.conflict }
        return row.summary
    }

    private func itemRows(_ id: UUID? = nil) throws -> [(summary: ItemSummary, kind: String?)] {
        var q = query("record", id, policy: nil)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        try check(status)
        guard let rows = result as? [[String: Any]] else { throw ChainError.storageFailure }
        var ids = Set<UUID>()
        return try rows.map {
            guard let data = $0[kSecAttrGeneric as String] as? Data else { throw ChainError.storageFailure }
            let summary = try Codec.decode(ItemSummary.self, data)
            guard let account = $0[kSecAttrAccount as String] as? String,
                  UUID(uuidString: account) == summary.id, !summary.label.isEmpty,
                  summary.label.utf8.count <= 256, summary.updatedAt >= summary.createdAt else { throw ChainError.storageFailure }
            guard ids.insert(summary.id).inserted else { throw ChainError.conflict }
            if storage == .iCloud {
                guard ($0[kSecAttrSynchronizable as String] as? Bool ?? false) == (summary.storagePolicy != .localOnly) else { throw ChainError.storageFailure }
            }
            return (summary, $0[kSecAttrDescription as String] as? String)
        }.sorted { $0.0.createdAt < $1.0.createdAt }
    }

    /// Aggregate only, scoped to one initialized Chain vault. Other owner clients and
    /// iCloud can change its membership while the app has a different vault open.
    /// The attribute query reads no credential payload and never requests authentication UI.
    public func storedItemCount() throws -> Int {
        guard storage == .iCloud, identity != nil else { throw ChainError.unsupported }
        _ = try vaultDescriptor()
        let rows = try summaries()
        return rows.lazy.filter {
            $0.id != FolderCatalog.recordID && $0.linkedLoginID == nil
        }.count
    }

    public func read(_ id: UUID) throws -> SecretItem {
        var q = query("record", id, policy: nil); q[kSecReturnData as String] = true
        if storage == .iCloud { q[kSecReturnAttributes as String] = true }
        q[kSecMatchLimit as String] = storage == .iCloud ? kSecMatchLimitAll : kSecMatchLimitOne
        var result: CFTypeRef?
        try check(SecItemCopyMatching(q as CFDictionary, &result))
        let data: Data
        var attributes: [String: Any]?
        if storage == .iCloud {
            guard let rows = result as? [[String: Any]], !rows.isEmpty else { throw ChainError.storageFailure }
            // A conflicting UUID across sync classes is ambiguous; never return the first.
            guard rows.count == 1 else { throw ChainError.conflict }
            attributes = rows[0]
            guard let value = rows[0][kSecValueData as String] as? Data else { throw ChainError.storageFailure }; data = value
        } else {
            guard let value = result as? Data else { throw ChainError.storageFailure }; data = value
        }
        let item = try Codec.decode(SecretItem.self, data)
        guard item.summary.id == id else { throw ChainError.storageFailure }
        if let attributes {
            guard (attributes[kSecAttrSynchronizable as String] as? Bool ?? false) == (item.storagePolicy == .iCloud),
                  attributes[kSecAttrGeneric as String] as? Data == (try Codec.encode(item.summary)) else { throw ChainError.storageFailure }
        }
        return item
    }

    public func validateInsertion(_ item: SecretItem) throws {
        guard storage == .iCloud, item.storagePolicy != .iCloud else { return }
        // Only the Mac's GnuPG installation reference is device-bound.
        #if os(macOS)
        func validFingerprint(_ text: String) -> Bool {
            [40, 64].contains(text.utf8.count) && text.utf8.allSatisfy { (48...57).contains($0) || (65...70).contains($0) }
        }
        // A manual archive may include a signer that the owner has organized.
        // Allow only the normal folder and favorite metadata around the link.
        func hasValidOrganization() -> Bool {
            guard Set(item.metadata.keys).isSubset(of: ["openPGPSignerV1", "chain", FolderCatalog.itemMetadataKey]) else { return false }
            if let folder = item.metadata[FolderCatalog.itemMetadataKey] {
                guard let id = folder.string, UUID(uuidString: id) != nil else { return false }
            }
            if let app = item.metadata["chain"] {
                guard let object = app.object, object.count == 1, object["favorite"]?.bool != nil else { return false }
            }
            return true
        }
        if item.summary.category == .secureNote, item.fieldTypes.isEmpty, hasValidOrganization(),
           let link = item.metadata["openPGPSignerV1"]?.object,
           Set(link.keys) == ["name", "primary", "fingerprint", "source"],
           let name = link["name"]?.string, name.wholeMatch(of: /[A-Za-z0-9][A-Za-z0-9._-]{0,47}/) != nil,
           item.summary.label == "OpenPGP: " + name,
           let source = link["source"]?.object,
           Set(source.keys) == ["provider", "program", "home", "directoryID", "executableID"],
           let provider = source["provider"]?.string, ["homebrew", "macgpg", "macports"].contains(provider),
           source["program"]?.string?.hasPrefix("/") == true, source["home"]?.string?.hasPrefix("/") == true,
           source["directoryID"]?.string?.wholeMatch(of: /-?[0-9]+:[0-9]+/) != nil,
           source["executableID"]?.string?.wholeMatch(of: /-?[0-9]+:[0-9]+:[0-9]+:-?[0-9]+:[0-9]+/) != nil,
           let primary = link["primary"]?.string, validFingerprint(primary),
           let fingerprint = link["fingerprint"]?.string,
           item.fields == ["value": fingerprint],
           validFingerprint(fingerprint) { return }
        #endif
        throw ChainError.localCustodyUnsupported
    }

    public func insert(_ item: SecretItem) throws {
        try validateInsertion(item)
        _ = try Codec.decode(SecretItem.self, Codec.encode(item))
        do { _ = try read(item.summary.id); throw ChainError.conflict } catch ChainError.notFound { }
        var attributes = try itemAttributes(item, vaultName: vaultDescriptor().name)
        attributes.merge(try storageAttributes(item.storagePolicy)) { _, new in new }
        try add(item, "record", item.summary.id, attributes: attributes)
    }
    public func update(_ item: SecretItem) throws { try replace(item, matching: read(item.summary.id)) }
    public func delete(_ id: UUID) throws { try delete(id, matching: read(id)) }

    public func replace(_ item: SecretItem, matching expected: SecretItem) throws {
        guard item.summary.id == expected.summary.id else { throw ChainError.invalidInput }
        if storage == .iCloud, expected.storagePolicy == .iCloud, item.storagePolicy != .iCloud {
            throw ChainError.localCustodyUnsupported
        }
        _ = try Codec.decode(SecretItem.self, Codec.encode(item))
        var q = query("record", item.summary.id, policy: expected.storagePolicy)
        q[kSecAttrGeneric as String] = try Codec.encode(expected.summary)
        var attributes = try itemAttributes(item, vaultName: vaultDescriptor().name)
        attributes[kSecValueData as String] = try Codec.encode(item)
        attributes.merge(try storageAttributes(item.storagePolicy)) { _, new in new }
        let status = SecItemUpdate(q as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
    }
    public func delete(_ id: UUID, matching expected: SecretItem) throws {
        guard id == expected.summary.id else { throw ChainError.invalidInput }
        var q = query("record", id, policy: expected.storagePolicy); q[kSecAttrGeneric as String] = try Codec.encode(expected.summary)
        let status = SecItemDelete(q as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
    }
    public func grants() throws -> [Grant] {
        var q = query("grant")
        // The macOS file-based Keychain rejects returnData + matchLimitAll.
        // Enumerate only our grant accounts, then read each exact UUID.
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        try check(status)
        guard let rows = result as? [[String: Any]] else { throw ChainError.storageFailure }
        return try rows.compactMap { row in
            guard let account = row[kSecAttrAccount as String] as? String,
                  let id = UUID(uuidString: account) else { throw ChainError.storageFailure }
            var exact = query("grant", id)
            exact[kSecReturnData as String] = true
            exact[kSecMatchLimit as String] = kSecMatchLimitOne
            var value: CFTypeRef?
            let status = SecItemCopyMatching(exact as CFDictionary, &value)
            // Revocation between enumeration and read removes permission.
            if status == errSecItemNotFound { return nil }
            try check(status)
            guard let data = value as? Data else { throw ChainError.storageFailure }
            let grant = try Codec.decode(Grant.self, data)
            guard grant.id == id else { throw ChainError.storageFailure }
            return grant
        }
    }
    private func grantAttributes(_ grant: Grant, vaultName: String) -> [String: Any] {
        [kSecAttrLabel as String: KeychainNaming.vault(vaultName) + " • Permission • " + (grant.agent.isEmpty ? "All Agents" : grant.agent),
         kSecAttrDescription as String: "Chain Permission"]
    }
    public func insertGrant(_ grant: Grant) throws {
        let name = storage == .disposableFixture ? "Personal" : try vaultDescriptor().name
        try add(grant, "grant", grant.id, attributes: grantAttributes(grant, vaultName: name))
    }
    public func revokeGrant(_ id: UUID) throws { try check(SecItemDelete(query("grant", id) as CFDictionary)) }

    // Descriptor account for the isolated CI keychain.
    private static let descriptorAccount = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    public func vaultDescriptor() throws -> VaultDescriptor {
        var q = query("vault", identity ?? Self.descriptorAccount)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        try check(SecItemCopyMatching(q as CFDictionary, &result))
        guard let data = result as? Data else { throw ChainError.storageFailure }
        let descriptor = try Codec.decode(VaultDescriptor.self, data)
        try descriptor.validate()
        guard identity == nil || identity == descriptor.id else { throw ChainError.storageFailure }
        return descriptor
    }
    public func insertVaultDescriptor(_ descriptor: VaultDescriptor) throws {
        try descriptor.validate()
        guard identity == nil || identity == descriptor.id else { throw ChainError.invalidInput }
        try add(descriptor, "vault", identity ?? Self.descriptorAccount, attributes: descriptorAttributes(descriptor))
    }
    public func updateVaultDescriptor(_ descriptor: VaultDescriptor) throws {
        let previous = try vaultDescriptor()
        try descriptor.validate()
        guard descriptor.id == previous.id, descriptor.createdAt == previous.createdAt else { throw ChainError.conflict }
        var attributes = try descriptorAttributes(descriptor)
        attributes[kSecValueData as String] = try Codec.encode(descriptor)
        var selector = query("vault", identity ?? Self.descriptorAccount)
        selector[kSecAttrGeneric as String] = try Codec.encode(previous)
        let status = SecItemUpdate(selector as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
        // Metadata-only reindex. A failure is resumable by repeating rename; never rewrites secrets.
        for (summary, kind) in try itemRows() {
            var q = query("record", summary.id, policy: summary.storagePolicy ?? .iCloud)
            q[kSecAttrGeneric as String] = try Codec.encode(summary)
            var labels = try itemAttributes(summary, vaultName: descriptor.name, existingKind: kind)
            labels.removeValue(forKey: kSecAttrGeneric as String)
            // A concurrent record writer already uses the new descriptor. Never overwrite
            // its revision metadata with the stale summary captured by this rename.
            let status = SecItemUpdate(q as CFDictionary, labels as CFDictionary)
            if status != errSecItemNotFound { try check(status) }
        }
        try refreshGrantLabels(vaultName: descriptor.name)
    }
    /// Update only the display attributes of one authenticated, revision-bound key item.
    func keyLabelAttributes(_ item: SecretItem, vaultName: String) throws -> [String: Any] {
        let attributes = try itemAttributes(item, vaultName: vaultName)
        guard let kind = attributes[kSecAttrDescription as String] as? String,
              kind == "Chain Key File" || kind == "Chain OpenPGP Link",
              let label = attributes[kSecAttrLabel as String] as? String else { throw ChainError.invalidInput }
        return [kSecAttrDescription as String: kind, kSecAttrLabel as String: label]
    }
    package func refreshKeyLabel(matching item: SecretItem) throws {
        let id = item.summary.id
        let descriptor = try vaultDescriptor()
        let labels = try keyLabelAttributes(item, vaultName: descriptor.name)
        var selector = query("record", id, policy: item.storagePolicy)
        selector[kSecAttrGeneric as String] = try Codec.encode(item.summary)
        let status = SecItemUpdate(selector as CFDictionary, labels as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
        selector[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        try check(SecItemCopyMatching(selector as CFDictionary, &result))
        guard let saved = result as? [String: Any],
              labels.allSatisfy({ saved[$0.key] as? String == $0.value as? String }),
              try vaultDescriptor() == descriptor, try Codec.encode(read(id)) == Codec.encode(item)
        else { throw ChainError.conflict }
    }
    /// Refresh human-readable metadata without reading or rewriting credential values.
    /// Safe to repeat after an interrupted naming migration.
    public func refreshDisplayNames(reviewedItems: [SecretItem] = []) throws {
        let descriptor = try vaultDescriptor()
        var query = query("vault", identity ?? Self.descriptorAccount)
        query[kSecAttrGeneric as String] = try Codec.encode(descriptor)
        var attributes = try descriptorAttributes(descriptor)
        attributes.removeValue(forKey: kSecAttrGeneric as String)
        try check(SecItemUpdate(query as CFDictionary, attributes as CFDictionary))
        // Reuse the authenticated snapshot: files and named secrets share
        // storage categories with notes and API keys in the portable schema.
        let reviewed = Dictionary(reviewedItems.map { ($0.summary.id, $0) }, uniquingKeysWith: { first, _ in first })
        for (summary, oldKind) in try itemRows() {
            var query = self.query("record", summary.id, policy: summary.storagePolicy ?? .iCloud)
            query[kSecAttrGeneric as String] = try Codec.encode(summary)
            let kind: String?
            if let item = reviewed[summary.id], item.summary == summary { kind = try appKind(item) }
            else { kind = oldKind }
            var attributes = try itemAttributes(summary, vaultName: descriptor.name, existingKind: kind)
            attributes.removeValue(forKey: kSecAttrGeneric as String)
            let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
            if status != errSecItemNotFound { try check(status) }
        }
        try refreshGrantLabels(vaultName: descriptor.name)
    }
    private func refreshGrantLabels(vaultName: String) throws {
        for grant in try grants() {
            let status = SecItemUpdate(self.query("grant", grant.id) as CFDictionary,
                grantAttributes(grant, vaultName: vaultName) as CFDictionary)
            if status != errSecItemNotFound { try check(status) }
        }
    }
    public func deleteVaultDescriptor() throws {
        guard try summaries().isEmpty, try grants().isEmpty else { throw ChainError.conflict }
        let descriptor = try vaultDescriptor()
        var selector = query("vault", identity ?? Self.descriptorAccount)
        selector[kSecAttrGeneric as String] = try Codec.encode(descriptor)
        guard try summaries().isEmpty, try grants().isEmpty else { throw ChainError.conflict }
        let status = SecItemDelete(selector as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
    }
    /// Metadata-only catalog of this exact Chain namespace, never arbitrary Keychain items.
    public func vaults() throws -> [VaultDescriptor] {
        if storage == .disposableFixture {
            do { return [try vaultDescriptor()] } catch ChainError.notFound { return [] }
        }
        var q = query("vault"); q[kSecReturnAttributes as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        try check(status)
        guard let rows = result as? [[String: Any]] else { throw ChainError.storageFailure }
        return try rows.map { row in
            guard let data = row[kSecAttrGeneric as String] as? Data,
                  let account = row[kSecAttrAccount as String] as? String else { throw ChainError.storageFailure }
            let descriptor = try Codec.decode(VaultDescriptor.self, data)
            try descriptor.validate()
            guard UUID(uuidString: account) == descriptor.id else { throw ChainError.storageFailure }
            return descriptor
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}
