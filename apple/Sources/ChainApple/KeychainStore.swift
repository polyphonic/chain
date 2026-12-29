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
        try itemAttributes(item.summary, vaultName: vaultName, existingKind: appKind(item), schema: item.schemaVersion)
    }
    func itemAttributes(_ summary: ItemSummary, vaultName: String, existingKind: String? = nil,
                        schema: Int? = nil) throws -> [String: Any] {
        var attributes = itemDisplay(summary, vaultName: vaultName, existingKind: existingKind, schema: schema)
        attributes[kSecAttrGeneric as String] = try Codec.encode(summary)
        return attributes
    }

    private func itemDisplay(_ summary: ItemSummary, vaultName: String, existingKind: String?,
                             schema: Int?) -> [String: Any] {
        // Keep concrete labels through a metadata-only vault rename. Never copy
        // arbitrary Keychain descriptions, attachment names or key data into labels.
        let display: (name: String, category: String)? = switch (summary.category, existingKind) {
        case (.apiKey, "Chain Secret"): ("Secret", "secret")
        case (.secureNote, "Chain File"): ("File", "file")
        case (.secureNote, "Chain Key File"): ("Key File", "key-file")
        case (.secureNote, "Chain OpenPGP Link") where summary.storagePolicy == .localOnly: ("OpenPGP Link", "openpgp-link")
        default: nil
        }
        let kind = display.map { "Chain " + $0.name } ?? summary.category.keychainKind
        let category = summary.id == FolderCatalog.recordID ? "folder-catalog" : (display?.category ?? summary.category.rawValue)
        // A summary alone can't tell us the payload version. Comments never drive decoding.
        let version = schema.map { " schema:\($0)" } ?? ""
        let folders = summary.id == FolderCatalog.recordID
        let label = folders ? KeychainNaming.vault(vaultName) + " • Folders" :
            KeychainNaming.item(vault: vaultName, displayCategory: display?.name ?? summary.category.keychainCategory, title: summary.label)
        return [kSecAttrLabel as String: label,
                kSecAttrDescription as String: folders ? "Chain Folder Catalog" : kind,
                kSecAttrComment as String: "category:\(category)\(version)"]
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
         kSecAttrDescription as String: "Chain Vault",
         kSecAttrComment as String: "category:vault schema:\(descriptor.schemaVersion)"]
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
        try itemRows().map(\.summary).sorted { $0.createdAt < $1.createdAt }
    }

    static func storedSummary(_ data: Data) throws -> ItemSummary {
        do { return try Codec.decode(ItemSummary.self, data) }
        catch {
            var header = try Codec.decode([String: JSONValue].self, data)
            guard let old = header["category"]?.string, let current = legacyCategory(old),
                  try Codec.encode(header) == data else { throw error }
            header["category"] = .string(current.rawValue)
            let summary = try JSONValue.object(header).decoded(ItemSummary.self)
            guard try JSONValue.encoded(summary) == .object(header) else { throw ChainError.storageFailure }
            return summary
        }
    }

    // Only the Keychain adapter reads pre-login category names. New records,
    // imports, agent requests and the wire protocol keep the current schema.
    private static func legacyCategory(_ name: String) -> ChainCore.Category? {
        switch name {
        case "password": .login
        case "credit-card", "debit-card": .card
        default: nil
        }
    }

    static func storedRecord(_ data: Data, header: Data) throws -> SecretItem {
        if let item = try? Codec.decode(SecretItem.self, data) {
            guard try Codec.encode(item.summary) == header else { throw ChainError.storageFailure }
            if item.summary.category != .deleted ||
                legacyCategory(item.metadata["chain.trash"]?.object?["category"]?.string ?? "") == nil { return item }
        }
        let reviewed = try storedSummary(header)
        var body = try Codec.decode([String: JSONValue].self, data)
        guard var summary = body["summary"]?.object, try Codec.encode(summary) == header,
              var old = summary["category"]?.string else { throw ChainError.storageFailure }
        if reviewed.category == .deleted {
            guard var metadata = body["metadata"]?.object, var marker = metadata["chain.trash"]?.object,
                  let name = marker["category"]?.string, let kind = legacyCategory(name) else { throw ChainError.invalidInput }
            old = name
            marker["category"] = .string(kind.rawValue)
            metadata["chain.trash"] = .object(marker)
            body["metadata"] = .object(metadata)
        } else {
            guard legacyCategory(old) == reviewed.category else { throw ChainError.invalidInput }
            summary["category"] = .string(reviewed.category.rawValue)
            body["summary"] = .object(summary)
        }
        if legacyCategory(old) == .card {
            guard var fields = body["fields"]?.object, fields["expiry"] == nil, fields["cardType"] == nil,
                  let month = fields.removeValue(forKey: "expiryMonth")?.string,
                  (1...2).contains(month.utf8.count), month.utf8.allSatisfy({ (48...57).contains($0) }),
                  let m = Int(month), (1...12).contains(m),
                  let year = fields.removeValue(forKey: "expiryYear")?.string, year.utf8.count == 4,
                  year.utf8.allSatisfy({ (48...57).contains($0) }), let y = Int(year), y >= 2000
            else { throw ChainError.invalidInput }
            fields["expiry"] = .string(String(format: "%02d", m) + "/" + year)
            fields["cardType"] = .string(old == "credit-card" ? "credit" : "debit")
            body["fields"] = .object(fields)
            if var types = body["fieldTypes"]?.object {
                guard types["expiry"] == nil, types["cardType"] == nil else { throw ChainError.invalidInput }
                let parts = ["expiryMonth", "expiryYear"].compactMap { types.removeValue(forKey: $0) }
                guard parts.allSatisfy({ [.string("plaintext"), .string("number"), .string("password")].contains($0) })
                else { throw ChainError.invalidInput }
                if !parts.isEmpty { types["expiry"] = .string(parts.contains(.string("password")) ? "password" : "plaintext") }
                body["fieldTypes"] = .object(types)
            }
        }
        let item = try JSONValue.object(body).decoded(SecretItem.self)
        guard item.summary == reviewed else { throw ChainError.storageFailure }
        return item
    }

    // Match the exact stored revision, including the original category spelling.
    // A read alone must never rewrite a credential.
    private func matchingHeader(_ expected: SecretItem) throws -> Data {
        let canonical = try Codec.encode(expected.summary)
        guard storage == .iCloud, [.login, .card].contains(expected.summary.category) else { return canonical }
        let rows = try itemRows(expected.summary.id)
        guard rows.count == 1, let row = rows.first, row.summary == expected.summary,
              let header = row.attributes[kSecAttrGeneric as String] as? Data else { throw ChainError.conflict }
        if canonical != header {
            guard try read(expected.summary.id) == expected else { throw ChainError.conflict }
        }
        return header
    }

    public func summary(_ id: UUID) throws -> ItemSummary? {
        let rows = try itemRows(id)
        guard let row = rows.first else { return nil }
        guard rows.count == 1, row.summary.id == id else { throw ChainError.conflict }
        return row.summary
    }

    private typealias ItemRow = (summary: ItemSummary, attributes: [String: Any])
    private func itemRows(_ id: UUID? = nil) throws -> [ItemRow] {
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
            let summary = try Self.storedSummary(data)
            guard let account = $0[kSecAttrAccount as String] as? String,
                  UUID(uuidString: account) == summary.id, !summary.label.isEmpty,
                  summary.label.utf8.count <= 256, summary.updatedAt >= summary.createdAt else { throw ChainError.storageFailure }
            guard ids.insert(summary.id).inserted else { throw ChainError.conflict }
            if storage == .iCloud {
                guard ($0[kSecAttrSynchronizable as String] as? Bool ?? false) == (summary.storagePolicy != .localOnly) else { throw ChainError.storageFailure }
            }
            return (summary, $0)
        }
    }

    /// Aggregate only, scoped to one initialized Chain vault. Other owner clients and
    /// iCloud can change its membership while the app has a different vault open.
    /// The attribute query reads no credential payload and never requests authentication UI.
    public func storedItemCount() throws -> Int {
        guard storage == .iCloud, identity != nil else { throw ChainError.unsupported }
        _ = try vaultDescriptor()
        let rows = try itemRows()
        return rows.lazy.filter {
            $0.summary.id != FolderCatalog.recordID && $0.summary.linkedLoginID == nil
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
        let item: SecretItem
        if let attributes {
            guard let header = attributes[kSecAttrGeneric as String] as? Data else { throw ChainError.storageFailure }
            item = try Self.storedRecord(data, header: header)
            guard (attributes[kSecAttrSynchronizable as String] as? Bool ?? false) == (item.storagePolicy == .iCloud)
            else { throw ChainError.storageFailure }
        } else {
            item = try Codec.decode(SecretItem.self, data)
        }
        guard item.summary.id == id else { throw ChainError.storageFailure }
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
        q[kSecAttrGeneric as String] = try matchingHeader(expected)
        var attributes = try itemAttributes(item, vaultName: vaultDescriptor().name)
        attributes[kSecValueData as String] = try Codec.encode(item)
        attributes.merge(try storageAttributes(item.storagePolicy)) { _, new in new }
        let status = SecItemUpdate(q as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
    }
    public func delete(_ id: UUID, matching expected: SecretItem) throws {
        guard id == expected.summary.id else { throw ChainError.invalidInput }
        var q = query("record", id, policy: expected.storagePolicy); q[kSecAttrGeneric as String] = try matchingHeader(expected)
        let status = SecItemDelete(q as CFDictionary)
        if status == errSecItemNotFound { throw ChainError.conflict }
        try check(status)
    }
    public func grants() throws -> [Grant] {
        try grantRows().map(\.grant)
    }
    private func grantRows() throws -> [(grant: Grant, attributes: [String: Any])] {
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
            return (grant, row)
        }
    }
    private func grantAttributes(_ grant: Grant, vaultName: String) -> [String: Any] {
        [kSecAttrLabel as String: KeychainNaming.vault(vaultName) + " • Permission • " + (grant.agent.isEmpty ? "All Agents" : grant.agent),
         kSecAttrDescription as String: "Chain Permission",
         kSecAttrComment as String: "category:permission schema:\(grant.version)"]
    }
    public func insertGrant(_ grant: Grant) throws {
        let name = storage == .disposableFixture ? "Personal" : try vaultDescriptor().name
        try add(grant, "grant", grant.id, attributes: grantAttributes(grant, vaultName: name))
    }
    public func revokeGrant(_ id: UUID) throws { try check(SecItemDelete(query("grant", id) as CFDictionary)) }

    // Descriptor account for the isolated CI keychain.
    private static let descriptorAccount = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    public func vaultDescriptor() throws -> VaultDescriptor {
        try descriptorRow().descriptor
    }
    private func descriptorRow(includingAttributes: Bool = false) throws -> (descriptor: VaultDescriptor, attributes: [String: Any]) {
        var q = query("vault", identity ?? Self.descriptorAccount)
        if includingAttributes { q[kSecReturnAttributes as String] = true }
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        try check(SecItemCopyMatching(q as CFDictionary, &result))
        let attributes = result as? [String: Any] ?? [:]
        guard let data = includingAttributes ? attributes[kSecValueData as String] as? Data : result as? Data
        else { throw ChainError.storageFailure }
        let descriptor = try Codec.decode(VaultDescriptor.self, data)
        try descriptor.validate()
        guard identity == nil || identity == descriptor.id else { throw ChainError.storageFailure }
        return (descriptor, attributes)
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
        try refreshItemLabels(vaultName: descriptor.name, reviewedItems: [])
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
        let (descriptor, current) = try descriptorRow(includingAttributes: true)
        let attributes = try descriptorAttributes(descriptor)
        if let changes = Self.displayChanges(attributes, current: current) {
            var selector = query("vault", identity ?? Self.descriptorAccount)
            selector[kSecAttrGeneric as String] = attributes[kSecAttrGeneric as String]
            try check(SecItemUpdate(selector as CFDictionary, changes as CFDictionary))
        }
        try refreshItemLabels(vaultName: descriptor.name, reviewedItems: reviewedItems)
        try refreshGrantLabels(vaultName: descriptor.name)
    }

    // Never send the payload, revision or lookup keys in a display-only update.
    static func displayChanges(_ desired: [String: Any], current: [String: Any]) -> [String: String]? {
        var changes: [String: String] = [:]
        for key in [kSecAttrLabel, kSecAttrDescription, kSecAttrComment] {
            if let value = desired[key as String] as? String, current[key as String] as? String != value {
                changes[key as String] = value
            }
        }
        return changes.isEmpty ? nil : changes
    }

    func itemDisplayChanges(_ summary: ItemSummary, current: [String: Any], vaultName: String,
                            reviewed: SecretItem?) throws -> [String: String]? {
        let desired: [String: Any]
        if let reviewed, reviewed.summary == summary {
            desired = try itemDisplay(summary, vaultName: vaultName, existingKind: appKind(reviewed), schema: reviewed.schemaVersion)
        } else {
            var display = itemDisplay(summary, vaultName: vaultName,
                                      existingKind: current[kSecAttrDescription as String] as? String, schema: nil)
            // A metadata-only rename can't establish a version. Preserve an existing
            // version suffix, but drop legacy comments with repeated names and IDs.
            let key = kSecAttrComment as String
            if let old = current[key] as? String, let category = display[key] as? String,
               let version = old.split(separator: ":").last.flatMap({ Int($0) }), version > 0,
               old == "\(category) schema:\(version)" { display.removeValue(forKey: key) }
            desired = display
        }
        return Self.displayChanges(desired, current: current)
    }

    private func refreshItemLabels(vaultName: String, reviewedItems: [SecretItem]) throws {
        // Reuse the authenticated snapshot: files and named secrets share
        // storage categories with notes and API keys in the portable schema.
        let reviewed = Dictionary(reviewedItems.map { ($0.summary.id, $0) }, uniquingKeysWith: { first, _ in first })
        for (summary, current) in try itemRows() {
            guard let changes = try itemDisplayChanges(summary, current: current, vaultName: vaultName,
                                                       reviewed: reviewed[summary.id]) else { continue }
            // A concurrent writer may already have saved a newer revision.
            var selector = query("record", summary.id, policy: summary.storagePolicy ?? .iCloud)
            selector[kSecAttrGeneric as String] = current[kSecAttrGeneric as String]
            let status = SecItemUpdate(selector as CFDictionary, changes as CFDictionary)
            if status != errSecItemNotFound { try check(status) }
        }
    }
    private func refreshGrantLabels(vaultName: String) throws {
        for (grant, current) in try grantRows() {
            guard let changes = Self.displayChanges(grantAttributes(grant, vaultName: vaultName), current: current) else { continue }
            let status = SecItemUpdate(query("grant", grant.id) as CFDictionary, changes as CFDictionary)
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
