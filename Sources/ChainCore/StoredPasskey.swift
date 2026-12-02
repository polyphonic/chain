import Foundation

/// A passkey Chain made for a site: a P-256 key pair that signs WebAuthn
/// challenges. Stored like items, one keychain item each, synced through
/// iCloud Keychain so it works on the person's other devices.
public struct StoredPasskey: Identifiable, Codable, Hashable, Sendable, CustomStringConvertible {
    public var description: String { "StoredPasskey(redacted)" }
    public var id: UUID
    /// What the site uses to look the passkey up.
    public var credentialID: Data
    /// The site's relying party id, such as `github.com`.
    public var relyingParty: String
    public var userName: String
    /// The site's id for the account, handed back on every sign-in.
    public var userHandle: Data
    /// The P-256 private key's raw representation.
    public var privateKey: Data
    public var createdAt: Date
    public var lastUsedAt: Date?

    public init(id: UUID = UUID(), credentialID: Data, relyingParty: String, userName: String, userHandle: Data, privateKey: Data, createdAt: Date = .now, lastUsedAt: Date? = nil) {
        self.id = id
        self.credentialID = credentialID
        self.relyingParty = relyingParty
        self.userName = userName
        self.userHandle = userHandle
        self.privateKey = privateKey
        self.createdAt = createdAt
        self.lastUsedAt = lastUsedAt
    }
}

public extension StoredPasskey {
    func record(preserving previous: SecretItem? = nil) throws -> CredentialRecord {
        var metadata = previous?.metadata ?? [:]
        metadata["passkey.createdAtReferenceSeconds"] = .string(String(createdAt.timeIntervalSinceReferenceDate))
        metadata["passkey.lastUsedAtReferenceSeconds"] = lastUsedAt.map { .string(String($0.timeIntervalSinceReferenceDate)) }
        return try CredentialRecord(label: userName.isEmpty ? relyingParty : relyingParty + " — " + userName,
            category: .passkey, fields: ["credentialID": credentialID.base64EncodedString(),
                "relyingParty": relyingParty, "username": userName, "userHandle": userHandle.base64EncodedString(),
                "privateKey": privateKey.base64EncodedString()], tags: previous?.tags ?? [],
            fieldTypes: ["privateKey": .password], metadata: metadata, storagePolicy: previous?.storagePolicy ?? .iCloud)
    }
    init(item: SecretItem) throws {
        try CredentialRecord.validate(item)
        guard item.summary.category == .passkey,
              let credentialID = item.fields["credentialID"].flatMap({ Data(base64Encoded: $0) }),
              let handle = item.fields["userHandle"].flatMap({ Data(base64Encoded: $0) }),
              let key = item.fields["privateKey"].flatMap({ Data(base64Encoded: $0) }),
              let rp = item.fields["relyingParty"], let username = item.fields["username"]
        else { throw ChainError.invalidInput }
        func date(_ key: String) -> Date? {
            guard let text = item.metadata[key]?.string, let value = Double(text), value.isFinite else { return nil }
            return Date(timeIntervalSinceReferenceDate: value)
        }
        self.init(id: item.summary.id, credentialID: credentialID, relyingParty: rp, userName: username,
            userHandle: handle, privateKey: key,
            createdAt: date("passkey.createdAtReferenceSeconds") ?? item.summary.createdAt,
            lastUsedAt: date("passkey.lastUsedAtReferenceSeconds"))
    }
}

/// Public WebAuthn handoff data. The private signing key stays with the host.
public enum PasskeyEnvelope {
    private static func bytes(_ operation: RustRecord.Operation, _ fields: [String: JSONValue]) throws -> Data {
        let output = try RustRecord.request(operation.rawValue, .object(fields))
        guard let data = Data(base64Encoded: output) else { throw ChainError.invalidInput }
        return data
    }

    public static func registration(relyingParty: String, id: Data, publicKey: Data, backedUp: Bool = false) throws -> Data {
        try bytes(.passkeyRegistration, ["rp": .string(relyingParty), "id": .string(id.base64EncodedString()),
            "publicKey": .string(publicKey.base64EncodedString()), "backedUp": .bool(backedUp)])
    }

    public static func assertion(relyingParty: String, requestedRP: String, id: Data, hash: Data, allowed: [Data], backedUp: Bool = false) throws -> Data {
        try bytes(.passkeyAssertion, ["rp": .string(relyingParty), "requestedRP": .string(requestedRP),
            "id": .string(id.base64EncodedString()), "hash": .string(hash.base64EncodedString()),
            "allowed": .array(allowed.map { .string($0.base64EncodedString()) }), "backedUp": .bool(backedUp)])
    }
}
