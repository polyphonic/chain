import Foundation

public enum Category: String, Codable, CaseIterable, Sendable {
    case login, secret, apiKey = "api-key", secureNote = "secure-note"
    case card, walletRecovery = "wallet-recovery", totp
    case environmentKey = "environment-key", vaultPassword = "vault-password"
    case wifi, recoveryCode = "recovery-code", deleted, archived, passkey
    case loyaltyCard = "loyalty-card", driversLicense = "drivers-license"
    case identityDocument = "identity-document", passport, bankAccount = "bank-account"
    case serverConnection = "server-connection", databaseConnection = "database-connection", softwareLicense = "software-license"

    public var isActive: Bool { self != .deleted && self != .archived }

    public var belongsToWallet: Bool {
        switch self {
        case .card, .walletRecovery, .loyaltyCard, .driversLicense, .identityDocument, .passport, .bankAccount: true
        default: false
        }
    }

    public var displayPath: String {
        switch self {
        case .login: "Logins"
        case .secret: "Secrets"
        case .apiKey: "Secrets / API Keys"
        case .secureNote: "Notes"
        case .card: "Wallet / Cards"
        case .walletRecovery: "Wallet / Recovery phrases"
        case .totp: "Codes"
        case .environmentKey: "Secrets / Environment keys"
        case .vaultPassword: "Secrets / File vaults"
        case .wifi: "Secrets / Wi-Fi"
        case .recoveryCode: "Codes / Recovery"
        case .deleted: "Recycle Bin"
        case .archived: "Archive"
        case .passkey: "Passkeys"
        case .loyaltyCard, .driversLicense, .identityDocument, .passport, .bankAccount: "Wallet / \(keychainCategory)"
        case .serverConnection, .databaseConnection: "Secrets / \(keychainCategory)"
        case .softwareLicense: "Licenses"
        }
    }

    // High-impact recovery/payment secrets cannot be delegated in the POC.
    public var agentReadable: Bool {
        RustPolicy.categoryReadable(self)
    }
}

public enum RecordStoragePolicy: String, Codable, Sendable { case iCloud, localOnly }

public struct ItemSummary: Codable, Equatable, Sendable {
    public let id: UUID
    public var label: String
    public let category: Category
    public let createdAt: Date
    public var updatedAt: Date
    public var linkedLoginID: UUID? = nil
    public var revision: UUID? = nil
    public var storagePolicy: RecordStoragePolicy? = nil
    enum CodingKeys: String, CodingKey { case id, label, category, createdAt, updatedAt, linkedLoginID, revision, storagePolicy }
}

extension ItemSummary {
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["id", "label", "category", "createdAt", "updatedAt", "linkedLoginID", "revision", "storagePolicy"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try row.decode(UUID.self, forKey: .id), label: try row.decode(String.self, forKey: .label),
            category: try row.decode(Category.self, forKey: .category), createdAt: try row.decode(Date.self, forKey: .createdAt),
            updatedAt: try row.decode(Date.self, forKey: .updatedAt), linkedLoginID: try row.decodeIfPresent(UUID.self, forKey: .linkedLoginID),
            revision: try row.decodeIfPresent(UUID.self, forKey: .revision), storagePolicy: try row.decodeIfPresent(RecordStoragePolicy.self, forKey: .storagePolicy))
    }
}

public struct SecretItem: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public var summary: ItemSummary
    public var fields: [String: String]
    public var tags: [String]
    public var fieldTypes: [String: CredentialFieldType]
    public var metadata: [String: JSONValue]
    public var storagePolicy: RecordStoragePolicy { summary.storagePolicy ?? .iCloud }

    public init(id: UUID = UUID(), label: String, category: Category,
                fields: [String: String], tags: [String] = [], now: Date = Date(),
                fieldTypes: [String: CredentialFieldType] = [:], metadata: [String: JSONValue] = [:], storagePolicy: RecordStoragePolicy = .iCloud) throws {
        summary = ItemSummary(id: id, label: label, category: category, createdAt: now, updatedAt: now)
        summary.revision = UUID()
        summary.storagePolicy = storagePolicy == .localOnly ? .localOnly : nil
        schemaVersion = storagePolicy == .localOnly ? 4 : !metadata.isEmpty ? 3 : fieldTypes.isEmpty ? 1 : 2
        self.fields = fields
        self.tags = tags; self.fieldTypes = fieldTypes; self.metadata = metadata
        // Rust applies the stored-record bounds, metadata and field-type rules.
        try RustRecord.check(.decodeItem, self)
    }

    public func encode(to encoder: Encoder) throws {
        var row = encoder.container(keyedBy: CodingKeys.self)
        try row.encode(schemaVersion, forKey: .schemaVersion); try row.encode(summary, forKey: .summary)
        try row.encode(fields, forKey: .fields); try row.encode(tags, forKey: .tags)
        if !fieldTypes.isEmpty { try row.encode(fieldTypes, forKey: .fieldTypes) }
        if !metadata.isEmpty { try row.encode(metadata, forKey: .metadata) }
    }

    enum CodingKeys: String, CodingKey { case schemaVersion, summary, fields, tags, fieldTypes, metadata }
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["schemaVersion", "summary", "fields", "tags", "fieldTypes", "metadata"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        let version = try row.decodeIfPresent(Int.self, forKey: .schemaVersion) ?? 1
        guard [1, 2, 3, 4].contains(version) else { throw ChainError.unsupported }
        let types = try row.decodeIfPresent([String: CredentialFieldType].self, forKey: .fieldTypes) ?? [:]
        let metadata = try row.decodeIfPresent([String: JSONValue].self, forKey: .metadata) ?? [:]
        let summary = try row.decode(ItemSummary.self, forKey: .summary)
        guard (version == 4) == (summary.storagePolicy == .localOnly) else { throw ChainError.invalidInput }
        guard version == 4 || (version == 3 && !metadata.isEmpty) || (version == 2 && !types.isEmpty && metadata.isEmpty) || (version == 1 && types.isEmpty && metadata.isEmpty) else { throw ChainError.invalidInput }
        try self.init(id: summary.id, label: summary.label, category: summary.category,
                      fields: row.decode([String: String].self, forKey: .fields),
                      tags: row.decode([String].self, forKey: .tags), now: summary.createdAt, fieldTypes: types, metadata: metadata, storagePolicy: summary.storagePolicy ?? .iCloud)
        guard summary.updatedAt >= summary.createdAt else { throw ChainError.invalidInput }
        if summary.linkedLoginID != nil, summary.category != .totp {
            guard summary.category == .archived, case .object(let marker) = metadata["chain.archive"],
                  marker["category"] == .string(Category.totp.rawValue) else { throw ChainError.invalidInput }
        }
        self.summary = summary
    }
}

public enum GrantAudience: String, Codable, Sendable { case exact, anyAgent }
public enum GrantLifetime: String, Codable, Sendable { case temporary, extended, untilRevoked }
public enum GrantApproval: String, Codable, Sendable { case automatic, onUse }

public struct Grant: Codable, Equatable, Sendable {
    public let version: Int
    public let id: UUID
    /// "*" is only valid with an explicitly versioned anyAgent audience.
    public let agent: String
    public let audience: GrantAudience
    public let lifetime: GrantLifetime
    public let approval: GrantApproval
    public let itemIDs: Set<UUID>
    public let fields: Set<String>
    public let expiresAt: Date?
    /// Old grants without an issuance time remain visible, but require reauthorization.
    public let issuedAt: Date?

    public init(agent: String, itemIDs: Set<UUID>, fields: Set<String>,
                expiresAt: Date, now: Date = Date()) throws {
        try self.init(agent: agent, audience: .exact, lifetime: .temporary, approval: .automatic,
                      itemIDs: itemIDs, fields: fields, expiresAt: expiresAt, now: now)
    }
    public init(agent: String?, audience: GrantAudience, lifetime: GrantLifetime = .temporary,
                approval: GrantApproval = .automatic, itemIDs: Set<UUID>, fields: Set<String>,
                expiresAt: Date?, now: Date = Date()) throws {
        id = UUID()
        let created = try RustRecord.request(RustAuthz.grantNew, .object([
            "id": .string(id.uuidString), "agent": agent.map(JSONValue.string) ?? .null,
            "audience": .string(audience.rawValue), "lifetime": .string(lifetime.rawValue),
            "approval": .string(approval.rawValue), "itemIDs": try .encoded(itemIDs),
            "fields": try .encoded(fields), "expiresAt": expiresAt.map { .number($0.timeIntervalSince1970) } ?? .null,
            "now": .number(now.timeIntervalSince1970)
        ]))
        version = try Codec.decode(Int.self, created)
        self.agent = agent ?? "*"; self.audience = audience
        self.lifetime = lifetime; self.approval = approval; self.itemIDs = itemIDs
        self.fields = fields; self.expiresAt = expiresAt; issuedAt = now
    }
    enum CodingKeys: String, CodingKey { case version, id, agent, audience, lifetime, approval, itemIDs, fields, expiresAt, issuedAt, authorizedAt }
    public func encode(to encoder: Encoder) throws {
        var row = encoder.container(keyedBy: CodingKeys.self)
        try row.encode(version, forKey: .version); try row.encode(id, forKey: .id)
        try row.encode(agent, forKey: .agent); try row.encode(audience, forKey: .audience)
        try row.encode(lifetime, forKey: .lifetime); try row.encode(approval, forKey: .approval)
        // Stable wire order is required for revision-bound revocation plans and
        // cross-process comparisons; Set iteration order is deliberately random.
        try row.encode(itemIDs.sorted { $0.uuidString < $1.uuidString }, forKey: .itemIDs)
        try row.encode(fields.sorted(), forKey: .fields)
        try row.encodeIfPresent(expiresAt, forKey: .expiresAt)
        // Old readers must NEVER silently ignore on-use approval or broader policy.
        // Their missing-issuedAt rule denies version 2 even if its TTL is short.
        try row.encodeIfPresent(issuedAt, forKey: version == 2 ? .authorizedAt : .issuedAt)
    }
    public init(from decoder: Decoder) throws {
        try decoder.requireOnlyKeys(["version", "id", "agent", "audience", "lifetime", "approval", "itemIDs", "fields", "expiresAt", "issuedAt", "authorizedAt"])
        let row = try decoder.container(keyedBy: CodingKeys.self)
        version = try row.decodeIfPresent(Int.self, forKey: .version) ?? 1
        id = try row.decode(UUID.self, forKey: .id); agent = try row.decode(String.self, forKey: .agent)
        guard agent.utf8.count <= JSONInput.maximumKeyBytes else { throw ChainError.invalidInput }
        audience = try row.decodeIfPresent(GrantAudience.self, forKey: .audience) ?? .exact
        lifetime = try row.decodeIfPresent(GrantLifetime.self, forKey: .lifetime) ?? .temporary
        approval = try row.decodeIfPresent(GrantApproval.self, forKey: .approval) ?? .automatic
        let ids = try row.decode([UUID].self, forKey: .itemIDs), names = try row.decode([String].self, forKey: .fields)
        guard ids.count <= 100, names.count <= 32,
              names.allSatisfy({ $0.utf8.count <= JSONInput.maximumKeyBytes }),
              Set(ids).count == ids.count, Set(names).count == names.count else { throw ChainError.invalidInput }
        itemIDs = Set(ids); fields = Set(names)
        expiresAt = try row.decodeIfPresent(Date.self, forKey: .expiresAt)
        if version == 2 {
            guard !row.contains(.issuedAt) else { throw ChainError.invalidInput }
            issuedAt = try row.decodeIfPresent(Date.self, forKey: .authorizedAt)
        } else {
            if version == 1 { guard !row.contains(.authorizedAt) else { throw ChainError.invalidInput } }
            issuedAt = try row.decodeIfPresent(Date.self, forKey: .issuedAt)
        }
    }
    public func valid(at time: Date) -> Bool {
        // Fail closed: an engine failure never makes a grant valid.
        guard let request = try? RustAuthz.grant(self), case .object(var fields) = request else { return false }
        fields["time"] = .number(time.timeIntervalSince1970)
        return (try? RustRecord.request(RustAuthz.grantValid, .object(fields))) == Data("true".utf8)
    }
    public func includes(agent candidate: String) -> Bool {
        Self.validAgent(candidate) && (audience == .anyAgent || agent == candidate)
    }
    public static func validAgent(_ value: String) -> Bool {
        RustPolicy.validAgent(value)
    }
}

/// A trusted native host approves this exact disclosure. No secret value is supplied.
public struct AgentAccessRequest: Sendable {
    public let agent: String
    public let item: ItemSummary
    public let field: String
    public let grantID: UUID
}

public enum Caller: Sendable {
    // Human authentication is the embedding application's responsibility.
    // The shipped CLI uses LocalAuthentication before selecting this case.
    case human
    case agent(String)
    public var auditName: String {
        switch self { case .human: "human"; case .agent(let id): "agent:\(id)" }
    }
}

public struct GrantPreview: Codable, Sendable {
    public let agent: String
    public let items: [ItemSummary]
    public let fields: [String]
    public let expiresAt: Date?
    public let audience: GrantAudience
    public let lifetime: GrantLifetime
    public let approval: GrantApproval
    public let disclosure: String
}

public enum Codec {
    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(value)
    }
    public static func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        try JSONInput.preflight(data)
        // Stored records are accepted or rejected by the Rust record engine first.
        if type == SecretItem.self { try RustRecord.call(.decodeItem, data) }
        if type == Grant.self { try RustRecord.call(RustAuthz.grantDecode, data) }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(type, from: data)
    }
}
